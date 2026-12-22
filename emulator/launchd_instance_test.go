package emulator

import "testing"

// A lookup that names an instance of a daemon whose plist has MultipleInstances finds a
// service of that instance's own: the same for the same instance, another for another, a new
// one once its process has ended, and none of a job that takes no instances or of a lookup
// that names none.
func TestInstanceService(t *testing.T) {
	several := true
	m := &Machine{services: map[string]*service{}, clock: &clock{}}
	m.cfg.Launch = func(name string, system bool) (*Guest, error) {
		raw := map[string]any{}
		if several {
			raw["MultipleInstances"] = true
		}
		return &Guest{Executable: "/x", Services: []string{name}, Job: &Job{Label: name, plist: &launchdJob{raw: raw}}}, nil
	}
	p := &Process{m: m}
	ask := func(id byte) *service {
		request := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0))
		if id != 0 {
			request.set("instance", xpcUUIDValue{15: id})
		}
		return m.instanceService(p, "com.example.host", request, false, nil)
	}
	a, b := ask(1), ask(2)
	if a == nil || b == nil || a == b || ask(1) != a {
		t.Fatalf("instances 1, 2 and 1 again: %p, %p, %p", a, b, ask(1))
	}
	if ask(0) != nil {
		t.Error("a lookup that names no instance was given one")
	}
	a.provider = &Process{exited: true}
	if again := ask(1); again == nil || again == a {
		t.Error("an instance whose process has ended was not made anew")
	}
	if len(m.deferred) != 3 {
		t.Errorf("%d processes to be started, want 3", len(m.deferred))
	}
	several = false
	if ask(3) != nil {
		t.Error("a job that takes no instances was given one")
	}
}

// Of an agent whose plist has MultipleInstances, a lookup in its user's domain that names an
// instance finds a service of that instance's own among the user's names, whose process is
// told the instance as LaunchInstanceID, as launchd does (measured of an agent of a probe's,
// macOS 27.3); a lookup that names the system's domain finds none.
func TestAgentInstanceService(t *testing.T) {
	m := &Machine{services: map[string]*service{}, userServices: map[string]*service{}, clock: &clock{}}
	var started []*Guest
	m.cfg.Launch = func(name string, system bool) (*Guest, error) {
		if system {
			return nil, nil
		}
		g := &Guest{Executable: "/x", Services: []string{name}, Job: &Job{Label: name, Agent: true, plist: &launchdJob{raw: map[string]any{"MultipleInstances": true}}}}
		started = append(started, g)
		return g, nil
	}
	p := &Process{m: m}
	ask := func(id byte, user bool) *service {
		request := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0)).set("instance", xpcUUIDValue{0: id})
		return m.instanceService(p, "com.example.worker", request, user, nil)
	}
	a, b := ask(13, true), ask(1, true)
	if a == nil || b == nil || a == b || ask(13, true) != a {
		t.Fatalf("instances 13, 1 and 13 again: %p, %p, %p", a, b, ask(13, true))
	}
	if m.userServices["com.example.worker 0d000000000000000000000000000000"] != a || len(m.services) != 0 {
		t.Errorf("the instance's name is not the user's alone: user %v, system %v", m.userServices, m.services)
	}
	if g := started[0]; g.instance != " 0d000000000000000000000000000000" || !g.userDomain || len(g.Env) != 1 || g.Env[0] != "LaunchInstanceID=0D000000-0000-0000-0000-000000000000" {
		t.Errorf("the instance's job: instance %q, user's %v, environment %q", g.instance, g.userDomain, g.Env)
	}
	if ask(2, false) != nil {
		t.Error("a lookup of the system's domain was given an agent's instance")
	}
	if len(m.deferred) != 2 {
		t.Errorf("%d processes to be started, want 2", len(m.deferred))
	}
}
