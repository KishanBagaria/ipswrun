package emulator

import (
	"slices"
	"testing"
)

// instanceJobs is what a build has of a name: "one" for a job, "several" for one with
// MultipleInstances, "" for none.
type instanceJobs struct{ daemon, agent string }

// instanceMachine is a machine whose launchd has the jobs of a build, by name.
func instanceMachine(jobs map[string]*instanceJobs) *Machine {
	m := &Machine{services: map[string]*service{}, userServices: map[string]*service{}, clock: &clock{}}
	m.cfg.Launch = func(name string, system bool) (*Guest, error) {
		j := jobs[name]
		if j == nil {
			return nil, nil
		}
		is := j.agent
		if system {
			is = j.daemon
		}
		if is == "" {
			return nil, nil
		}
		raw := map[string]any{}
		if is == "several" {
			raw["MultipleInstances"] = true
		}
		return &Guest{Executable: "/x", Services: []string{name}, Job: &Job{Label: name, Agent: !system, plist: &launchdJob{raw: raw}}}, nil
	}
	return m
}

func instanceRequest(kind, handle uint64, id byte) *xpcDictionary {
	request := (&xpcDictionary{}).set("type", kind).set("handle", handle)
	if id != 0 {
		request.set("instance", xpcUUIDValue{0: id})
	}
	return request
}

// A lookup that names an instance of a job whose plist has MultipleInstances finds a service of
// that instance's own: the same for the same instance, by whichever domain it is asked in, another
// for another, and a new one once its process has ended, whose process is told the instance. Of a
// name an agent and a daemon have, one UUID is an instance of each, whichever is asked for first.
func TestInstanceService(t *testing.T) {
	const name, unused = "com.example.both", "com.example.daemon"
	m := instanceMachine(map[string]*instanceJobs{name: {"several", "several"}, unused: {"several", ""}})
	p := &Process{m: m}
	ask := func(name string, kind uint64, id byte, user bool) *service {
		s, err, known := m.instanceService(p, routineLookUpLegacy, name, instanceRequest(kind, 0, id), nil, user, nil)
		if s == nil || err != 0 || !known {
			t.Fatalf("%s, type %d, instance %d: %v, %d, %v", name, kind, id, s, err, known)
		}
		return s
	}
	daemon := ask(name, 1, 13, false) // the system's first, which does not hide the user's
	agent := ask(name, 7, 13, true)
	if daemon == agent || ask(name, 2, 13, true) != agent || ask(name, 1, 13, false) != daemon || ask(name, 7, 1, true) == agent {
		t.Error("the daemon's and the agent's instances are not each its own")
	}
	if key := name + " 0d000000000000000000000000000000"; m.userServices[key] != agent || m.services[key] != daemon {
		t.Errorf("the names: user %v, system %v", m.userServices, m.services)
	}
	if ask(unused, 7, 13, true) != ask(unused, 1, 13, false) {
		t.Error("a daemon's instance is another by the user's domain than by the system's")
	}
	if len(m.deferred) != 4 {
		t.Errorf("%d processes to be started, want 4", len(m.deferred))
	}
	agent.provider = &Process{exited: true}
	if ask(name, 7, 13, true) == agent {
		t.Error("an instance whose process has ended was not made anew")
	}
}

// The process of an instance, an agent's or a daemon's, is told which it is as LaunchInstanceID.
func TestInstanceEnvironment(t *testing.T) {
	m := instanceMachine(map[string]*instanceJobs{"com.example.both": {"several", "several"}})
	launch, started := m.cfg.Launch, []*Guest(nil)
	m.cfg.Launch = func(name string, system bool) (*Guest, error) {
		g, err := launch(name, system)
		started = append(started, g)
		return g, err
	}
	for _, user := range []bool{true, false} {
		m.instanceService(&Process{m: m}, routineLookUpLegacy, "com.example.both", instanceRequest(7, 0, 13), nil, user, nil)
		g := started[len(started)-1]
		if g.instance != " 0d000000000000000000000000000000" || g.userDomain != user || !slices.Equal(g.Env, []string{"LaunchInstanceID=0D000000-0000-0000-0000-000000000000"}) {
			t.Errorf("user %v: instance %q, user's %v, environment %q", user, g.instance, g.userDomain, g.Env)
		}
	}
}

// What launchd refuses of a lookup that names an instance, as measured (macOS 27.3).
func TestInstanceRefused(t *testing.T) {
	m := instanceMachine(map[string]*instanceJobs{"one": {"one", ""}, "hidden": {"several", "one"}, "several": {"several", ""}})
	program := &service{holder: &Process{}}
	for _, c := range []struct {
		name          string
		routine, kind uint64
		id            byte
		uid           uint32
		s             *service
		err           int64
	}{
		{"one", routineLookUpLegacy, 7, 1, 501, &service{}, 137},
		{"one", routineLookUp, 7, 1, 501, &service{}, 1105},
		{"hidden", routineLookUpLegacy, 2, 1, 501, &service{}, 137}, // by an agent that takes none
		{"program", routineLookUpLegacy, 7, 1, 501, program, 137},
		{"nobody", routineLookUpLegacy, 7, 1, 501, nil, 0},
		{"nobody", routineLookUpLegacy, 7, 0, 501, nil, eINVAL},
		{"several", routineLookUpLegacy, 7, 0, 501, &service{}, eINVAL},
		{"several", routineLookUp, 1, 1, 501, &service{}, 151},
		{"one", routineLookUp, 1, 1, 0, &service{}, 1105},
	} {
		p := &Process{m: m, uid: c.uid}
		s, err, known := m.instanceService(p, c.routine, c.name, instanceRequest(c.kind, 0, c.id), c.s, c.kind != 1, nil)
		if s != nil || err != c.err || !known {
			t.Errorf("%s, routine %d, type %d, instance %d, uid %d: %v, %d, %v, want error %d", c.name, c.routine, c.kind, c.id, c.uid, s, err, known, c.err)
		}
	}
	for flags, names := range map[uint64][2]bool{0: {}, 4: {true, false}, 8: {}, 32: {true, true}, 256: {false, true}, 512: {}} {
		if got := [2]bool{namesInstance(routineLookUpLegacy, flags), namesInstance(routineLookUp, flags)}; got != names {
			t.Errorf("flags %d name an instance: %v, want %v", flags, got, names)
		}
	}
}
