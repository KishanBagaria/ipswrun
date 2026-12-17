package emulator

import (
	"maps"
	"strings"
	"testing"
)

func TestLaunchdFirstMessage(t *testing.T) {
	const selected, peer = "test.selected", "test.peer"
	for _, mode := range []string{"direct", "snapshot", "other trigger", "RunAtLoad"} {
		t.Run(mode, func(t *testing.T) {
			m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
			onMain(func() {
				const label = "test.agent"
				job := &Job{Label: label, Agent: true, plist: &launchdJob{Label: label, agent: true, MachServices: map[string]any{selected: true, peer: true}}}
				loads := 0
				load := func(name string, system bool) (*Guest, error) {
					if name != selected || system {
						t.Errorf("unexpected loader request %q system=%v", name, system)
					}
					loads++
					return &Guest{Job: job, Services: []string{selected, peer}, Executable: "/test"}, nil
				}
				m.cfg.Launch = load
				if mode == "RunAtLoad" {
					job.plist.MachServices[selected] = map[string]any{"_ExperimentalNonLaunching": true}
					m.cfg.ServiceOwner = func(string) (ServiceOwner, error) { return QuietAgents, nil }
					m.cfg.AtLoad = func() ([]LoadedJob, error) {
						return selectedAtLoad([]LoadedJob{{Label: label, Agent: true, Services: []string{peer, selected}}}, []string{"test.sel*"}), nil
					}
					m.startLoaded()
					if loads != 1 || len(m.deferred) != 1 {
						t.Error("RunAtLoad was delayed until first send")
					}
					return
				}
				m.onDemand(selected, true, false)
				q := m.serviceIn(peer, true).port
				right := p.sendRight(q)
				if p.sendRight(q) != right || len(m.deferred) != 0 || len(m.activationDue) != 0 || loads != 1 {
					t.Error("lookup scheduled a launch or replaced the port")
					return
				}
				if mode == "snapshot" {
					snap, err := m.Snapshot()
					if err != nil {
						t.Error(err)
						return
					}
					defer snap.Close()
					r, err := snap.Instantiate(SnapshotRunConfig{Config: Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, Launch: load}})
					if err != nil {
						t.Error(err)
						return
					}
					defer r.Close()
					m, p = r, r.Main()
					q = m.serviceIn(peer, true).port
					if p.sendRight(q) != right || len(m.deferred) != 0 || loads != 1 {
						t.Error("restore started idle job or replaced port")
					}
				}
				if mode == "other trigger" {
					g, _ := load(selected, false)
					m.demand(nil, label, g, true)
				}
				// Invalid complex body: the kernel rejects it before posting.
				p.write(dataAddr, le32(bitsComplex|copySend, 24, right, 0, 0, 99))
				if p.send(message{msg: dataAddr, sendSize: 24}) != sendTooSmall || len(q.queue) != 0 || mode != "other trigger" && len(m.deferred) != 0 {
					t.Error("failed send started a job or left a message")
				}
				for _, r := range []uint32{right, p.sendRight(m.serviceIn(selected, true).port), right} {
					p.write(dataAddr, le32(copySend, 24, r, 0, 0, 1001))
					if got := p.send(message{msg: dataAddr, sendSize: 24}); got != 0 {
						t.Errorf("send: %d", got)
					}
				}
				if len(m.deferred) != 1 || len(q.queue) != 2 || len(m.serviceIn(selected, true).port.queue) != 1 {
					t.Errorf("got %d launches and %d messages on peer", len(m.deferred), len(q.queue))
				}
				for _, name := range []string{selected, peer} {
					s := m.serviceIn(name, true)
					if s.first != "" || s.port.onPost != nil {
						t.Errorf("service %s still armed", name)
					}
				}
			})
		})
	}
}

func TestLaunchdMachAndRegistryMatch(t *testing.T) {
	for _, first := range []string{"message", "match", "already running"} {
		t.Run(first, func(t *testing.T) {
			p := newProcess(t)
			onMain(func() {
				m := p.m
				const name = "test.daemon"
				job := &Job{Label: name, plist: &launchdJob{Label: name, MachServices: map[string]any{name: true}}}
				start := func() (*Guest, error) { return &Guest{Job: job, Services: []string{name}, Executable: "/test"}, nil }
				m.cfg.Launch = func(string, bool) (*Guest, error) { return start() }
				m.matchJobs = []MatchJob{{Label: name, Start: start, Matching: []map[string]any{{}}}}
				match := func() { m.startMatching(p, func(map[string]any) bool { return true }) }
				if first == "already running" {
					child := siblingProcess(t, p, 0)
					child.plist = job
					match()
					if len(m.deferred) != 0 {
						t.Error("registry match duplicated running daemon")
					}
					return
				}
				m.onDemand(name, false, false)
				if _, err := m.Spawn(Guest{Executable: "/test", Services: []string{name}}); err == nil || !strings.Contains(err.Error(), "reserved") {
					t.Errorf("idle daemon lost reservation: %v", err)
				}
				if first == "match" {
					match()
				}
				enqueue(m.services[name].port, 0, 1001, nil, 0)
				match()
				if len(m.deferred) != 1 || len(m.services[name].port.queue) != 1 {
					t.Errorf("got %d launches", len(m.deferred))
				}
			})
		})
	}
}

func TestRunAtLoadByLabel(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		const label = "test.start"
		loads := map[string]int{}
		makeJob := func(agent bool, services ...string) LoadedJob {
			return LoadedJob{Label: label, Agent: agent, Services: services, Start: func() (*Guest, error) {
				loads[jobKey(label, agent)]++
				return &Guest{Job: &Job{Label: label, Agent: agent}, Services: services, Executable: "/test"}, nil
			}}
		}
		daemon, agent := makeJob(false), makeJob(true, "test.one", "test.two")
		m.cfg.AtLoad = func() ([]LoadedJob, error) {
			return selectedAtLoad([]LoadedJob{daemon, agent, {Label: "unrelated"}}, []string{"test.st*", "test.one", "test.two"}), nil
		}
		m.startLoaded()
		m.startLoaded()
		// Registry and path triggers can fire before a job with no Mach
		// services runs. They must see its pending start.
		m.matchJobs = []MatchJob{{Label: label, Start: daemon.Start, Matching: []map[string]any{{}}}}
		m.startMatching(p, func(map[string]any) bool { return true })
		if !m.pathJobRuns(&pathJob{PathJob: PathJob{Label: label}}, nil) || loads[label] != 1 || loads[jobKey(label, true)] != 1 || len(m.deferred) != 2 {
			t.Errorf("loads %v, deferred %d, reservations %v", loads, len(m.deferred), m.activationDue)
		}
		if m.userServices["test.one"] == nil || m.userServices["test.two"] == nil || m.services["test.one"] != nil {
			t.Error("RunAtLoad did not reserve both services in the user domain")
		}
	})
}

func TestRunAtLoadAlreadyStarting(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		const label = "test.match"
		loads := 0
		start := func() (*Guest, error) {
			loads++
			return &Guest{Executable: "/test", Job: &Job{Label: label}}, nil
		}
		m.matchJobs = []MatchJob{{Label: label, Start: start, Matching: []map[string]any{{}}}}
		m.startMatching(p, func(map[string]any) bool { return true })
		m.cfg.AtLoad = func() ([]LoadedJob, error) {
			return []LoadedJob{{Label: label, Start: start}, {Label: "missing", Start: func() (*Guest, error) { return nil, nil }}}, nil
		}
		m.startLoaded()
		if loads != 1 || len(m.deferred) != 1 || len(m.activationDue) != 1 {
			t.Errorf("loads %d, deferred %d, reservations %v", loads, len(m.deferred), m.activationDue)
		}
	})
}

func TestStartedAtLoadLeavesProvided(t *testing.T) {
	loaded := func() ([]LoadedJob, error) {
		return []LoadedJob{{Label: "test.bag", Services: []string{"test.bag.xpc", "test.bag.other"}}, {Label: "test.kept", Services: []string{"test.kept.xpc"}}}, nil
	}
	got, _ := startedAtLoad(loaded, []string{"test.bag", "test.kept"}, []string{"test.bag.other"})()
	if len(got) != 1 || got[0].Label != "test.kept" {
		t.Errorf("got %v, want test.kept alone: a guest provides a service of test.bag", got)
	}
	if got, _ := startedAtLoad(loaded, nil, nil)(); got != nil {
		t.Errorf("nothing named: got %v", got)
	}
}

// launchservicesd is started as launchd loads it on a Mac with an identity, as keybagd is, and
// the run's programs wait for keybagd alone.
func TestMacIdentityAtLoad(t *testing.T) {
	loaded := func() ([]LoadedJob, error) {
		return []LoadedJob{
			{Label: "com.apple.mobile.keybagd", Services: []string{"com.apple.mobile.keybagd.xpc"}},
			{Label: "com.apple.coreservices.launchservicesd", Services: []string{"com.apple.coreservices.launchservicesd"}},
			{Label: "test.other", Services: []string{"test.other.xpc"}},
		}, nil
	}
	got, _ := atBoot(startedAtLoad(loaded, macIdentityAtLoad, nil), macIdentityBootWaited)()
	boot := map[string]bool{}
	for _, job := range got {
		boot[job.Label] = job.Boot
	}
	if want := map[string]bool{"com.apple.mobile.keybagd": true, "com.apple.coreservices.launchservicesd": false}; !maps.Equal(boot, want) {
		t.Errorf("started at load (and waited for): got %v, want %v", boot, want)
	}
}

func TestStartLoadedToo(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		loads := map[string]int{}
		job := func(label string) LoadedJob {
			return LoadedJob{Label: label, Start: func() (*Guest, error) {
				loads[label]++
				return &Guest{Job: &Job{Label: label}, Executable: "/test"}, nil
			}}
		}
		list := func(jobs ...LoadedJob) func() ([]LoadedJob, error) {
			return func() ([]LoadedJob, error) { return jobs, nil }
		}
		m.cfg.AtLoad = list(job("test.first"))
		// Before launchd has loaded its jobs, those it will load are left to it.
		if err := m.startLoadedToo(list(job("test.later"))); err != nil || len(loads) != 0 {
			t.Fatalf("before the load: %v, loads %v", err, loads)
		}
		m.startLoaded()
		// After, those started because the machine was given an identity are loaded, and one
		// already starting is not started again.
		if err := m.startLoadedToo(list(job("test.later"), job("test.first"))); err != nil {
			t.Fatal(err)
		}
		if loads["test.first"] != 1 || loads["test.later"] != 1 || len(m.deferred) != 2 {
			t.Errorf("loads %v, deferred %d", loads, len(m.deferred))
		}
		// A job one of whose services a live guest of the snapshot provides in the job's own
		// domain is left to it; the same name in the other domain, or of a guest that has
		// exited, does not stop it.
		guest := &Process{}
		m.services["test.taken.xpc"] = &service{provider: guest}
		m.userServices = map[string]*service{"test.agent.xpc": {provider: guest}, "test.gone.xpc": {provider: &Process{exited: true}}}
		taken, agent, other, gone := job("test.taken"), job("test.agent"), job("test.other"), job("test.gone")
		taken.Services = []string{"test.taken.other", "test.taken.xpc"}
		agent.Services, agent.Agent = []string{"test.agent.xpc"}, true
		other.Services, other.Agent = []string{"test.taken.xpc"}, true
		gone.Services, gone.Agent = []string{"test.gone.xpc"}, true
		if err := m.startLoadedToo(list(taken, agent, other, gone)); err != nil {
			t.Fatal(err)
		}
		if loads["test.taken"] != 0 || loads["test.agent"] != 0 || loads["test.other"] != 1 || loads["test.gone"] != 1 {
			t.Errorf("provided by a guest: loads %v", loads)
		}
		if s := m.services["test.taken.xpc"]; s.provider != guest {
			t.Errorf("the guest's service was taken")
		}
	})
}

// A program of the run waits while a job a Mac starts at boot can run, and goes on once the job
// waits for messages.
func TestRunWaitsForBootJobs(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		const label = "test.boot"
		p.plist = &Job{Label: label}
		key := jobKey(label, false)
		held := &Process{threads: []*thread{{}}}
		m.booting = []string{key}
		m.holdForBoot(held)
		if held.threads[0].suspendCount != 1 {
			t.Fatal("the run's program did not wait for the job started at boot")
		}
		for _, th := range p.threads {
			th.state = runnable
		}
		m.booted()
		if held.threads[0].suspendCount != 1 || len(m.booting) != 1 {
			t.Fatal("the run's program went on while the job started at boot could run")
		}
		for _, th := range p.threads {
			th.state, th.kind = waiting, waitSend // its message waits for room in a full queue
		}
		m.booted()
		if held.threads[0].suspendCount != 1 || len(m.booting) != 1 {
			t.Fatal("the run's program went on while the job started at boot waited to send")
		}
		for _, th := range p.threads {
			th.state, th.kind, th.receiving = waiting, waitPort, nil
		}
		m.booted()
		if held.threads[0].suspendCount != 0 || len(m.booting) != 0 || len(m.bootHeld) != 0 {
			t.Fatal("the run's program still waits once the job started at boot waits for messages")
		}
		later := &Process{threads: []*thread{{}}}
		m.holdForBoot(later)
		if later.threads[0].suspendCount != 0 {
			t.Fatal("a program waits for jobs that have already started")
		}
	})
}
