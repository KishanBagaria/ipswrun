package emulator

import (
	"fmt"
	"testing"
	"time"
)

func TestLaunchdMachRestart(t *testing.T) {
	for _, queued := range []bool{false, true} {
		name := "send after restore"
		if queued {
			name = "queued before exit"
		}
		t.Run(name, func(t *testing.T) {
			m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
			onMain(func() {
				const label, serviceName = "test.mach", "test.mach.listener"
				key := jobKey(label, true)
				j := &Job{Label: label, Agent: true, plist: &launchdJob{Label: label, agent: true, MachServices: map[string]any{serviceName: true, "other": true}, raw: map[string]any{"ThrottleInterval": int64(2)}}}
				child := siblingProcess(t, p, m.user.uid)
				child.plist, child.demanded, child.began = j, true, p.began
				m.jobStarts = map[string]int{key: 1}
				q := &port{m: m}
				child.giveOut(carried{port: q, disposition: moveReceive}, nil)
				right := p.sendRight(q)
				m.userServices[serviceName] = &service{provider: child, demanded: true, port: q, active: true, given: true}
				m.userServices["other"] = &service{provider: child, demanded: true}
				if queued {
					enqueue(q, 0, 1001, nil, 0)
				}
				m.exit(child, "clean")
				s := m.userServices[serviceName]
				if q.dead || q.owner != nil || s.active || s.given || p.sendRight(q) != right {
					t.Error("lost service or active after exit")
					return
				}
				if (len(m.activationDue) != 0) != queued {
					t.Error("wrong activation at exit")
				}
				snap, err := m.Snapshot()
				if err != nil {
					t.Error(err)
					return
				}
				defer snap.Close()
				starts := 0
				launch := func(name string, system bool) (*Guest, error) {
					if system || name != serviceName {
						t.Errorf("wrong lookup %q system=%v", name, system)
					}
					starts++
					return &Guest{Job: j, Executable: "/test", Services: []string{serviceName, "other"}}, nil
				}
				r, err := snap.Instantiate(SnapshotRunConfig{Config: Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, Launch: launch}})
				if err != nil {
					t.Error(err)
					return
				}
				defer r.Close()
				at := r.serviceIn(serviceName, true).port
				if r.Main().sendRight(at) != right || (len(r.activationDue) != 0) != queued {
					t.Error("lookup changed the port or woke the service")
				}
				if !queued {
					enqueue(at, 0, 1001, nil, 0)
				}
				enqueue(at, 0, 1002, nil, 0)
				due := r.Main().began.Add(2 * time.Second)
				if next := r.startActivationJobs(due.Add(-time.Nanosecond)); !next.Equal(due) || starts != 0 {
					t.Errorf("wrong deadline %v want %v, starts %d", next, due, starts)
				}
				r.startActivationJobs(due)
				enqueue(r.userServices["other"].port, 0, 1003, nil, 0)
				r.startActivationJobs(due.Add(time.Second))
				if starts != 1 || len(r.deferred) != 1 || len(at.queue) != 2 || le.Uint32(at.queue[0].data[20:]) != 1001 || le.Uint32(at.queue[1].data[20:]) != 1002 {
					t.Errorf("starts %d deferred %d queued %d", starts, len(r.deferred), len(at.queue))
				}
			})
		})
	}
}

func TestLaunchdMachPortReturn(t *testing.T) {
	for _, mode := range []string{"reset at exit", "reset on release", "exec", "in transit", "login window"} {
		t.Run(mode, func(t *testing.T) {
			p := newProcess(t)
			onMain(func() {
				m := p.m
				m.hasMain = true
				const name = "test.port"
				pl := &launchdJob{Label: name, MachServices: map[string]any{name: true}}
				if mode == "reset at exit" || mode == "reset on release" {
					pl.MachServices[name] = map[string]any{"ResetAtClose": true}
				}
				pl.agent = mode == "login window"
				if pl.agent {
					pl.LimitLoadToSessionType = "LoginWindow"
				}
				child := siblingProcess(t, p, 0)
				child.plist = &Job{Label: name, Agent: pl.agent, plist: pl}
				child.demanded = true
				q := &port{m: m}
				receive := child.giveOut(carried{port: q, disposition: moveReceive}, nil)
				right := p.sendRight(q)
				s := &service{provider: child, demanded: true, port: q, active: true}
				m.services[name] = s
				enqueue(q, 0, 1001, nil, 0)
				switch mode {
				case "in transit":
					child.takeIn(receive, moveReceive)
					var err error
					func() { defer guard(&err); m.returnJobPorts(child, true) }()
					if err == nil || q.onPost != nil {
						t.Error("reissued a receive right still in transit")
					}
				case "exec":
					m.returnJobPorts(child, false)
					child.reap()
					if s.active || q.dead || q.owner != nil || q.onPost != nil || len(q.queue) != 1 || len(m.activationDue) != 0 {
						t.Error("exec lost queued message or started another process")
					}
				case "login window":
					g := &Guest{Job: child.plist, Services: []string{name}}
					m.cfg.Launch = func(_ string, system bool) (*Guest, error) {
						if system {
							t.Error("attempted to resolve the agent as a daemon")
						}
						return g, nil
					}
					m.exit(child, "clean")
					m.startActivationJobs(child.nextJobStart())
					if !g.Root || g.userDomain || len(m.deferred) != 1 {
						t.Error("login agent lost its original domain or user")
					}
				default:
					if mode == "reset on release" {
						// Routine 100 transfers the receive right using given.
						s.active, s.given = false, true
						child.giveUp(q)
						if !q.dead {
							t.Error("explicit release kept send right alive")
						}
						enqueue(s.port, 0, 1002, nil, 0)
					}
					m.exit(child, "clean")
					if !q.dead || len(q.queue) != 0 || s.port == q || s.port.dead || p.sendRight(s.port) == right {
						t.Error("reset retained old port or messages")
					}
					if mode == "reset at exit" {
						if len(m.activationDue) != 0 {
							t.Error("discarded message woke service")
						}
						enqueue(s.port, 0, 1002, nil, 0)
					}
					if len(s.port.queue) != 1 || !m.activationDue[name].Equal(child.nextJobStart()) {
						t.Error("replacement port did not arm restart")
					}
				}
			})
		})
	}
}

func TestKeepAliveRestart(t *testing.T) {
	for _, status := range []int{0, 7} {
		t.Run(fmt.Sprintf("exit%d", status), func(t *testing.T) {
			m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
			onMain(func() {
				const label = "test.keep"
				key := jobKey(label, true)
				child := siblingProcess(t, p, m.user.uid)
				job := &Job{Label: label, Agent: true, KeepAlive: true,
					plist: &launchdJob{Label: label, agent: true, KeepAlive: true, raw: map[string]any{"ThrottleInterval": int64(2)}}}
				child.plist, child.began, child.exitCode = job, p.began, status
				starts := 0
				agent := LoadedJob{Label: label, Agent: true, KeepAlive: true, Start: func() (*Guest, error) {
					starts++
					return &Guest{Executable: "/test", Job: job}, nil
				}}
				m.cfg.AtLoad = func() ([]LoadedJob, error) { return []LoadedJob{agent}, nil }
				m.startLoaded()
				if starts != 0 {
					t.Error("started an already running agent")
				}
				daemon := siblingProcess(t, p, 0)
				daemon.plist = &Job{Label: label, KeepAlive: true}
				m.exit(daemon, "unselected")
				if len(m.activationDue) != 0 {
					t.Error("unselected daemon scheduled a restart")
				}
				m.exit(child, "exit")
				if !m.activationDue[key].Equal(p.began.Add(2 * time.Second)) {
					t.Errorf("wrong deadline %v", m.activationDue)
					return
				}
				snap, err := m.Snapshot()
				if err != nil {
					t.Error(err)
					return
				}
				defer snap.Close()
				cfg := Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache}
				cfg.allAtLoad = func() ([]LoadedJob, error) {
					other := agent
					other.Agent = false
					return []LoadedJob{other, agent}, nil
				}
				r, err := snap.Instantiate(SnapshotRunConfig{Config: cfg})
				if err != nil {
					t.Error(err)
					return
				}
				defer r.Close()
				due := r.Main().began.Add(2 * time.Second)
				if next := r.startActivationJobs(due.Add(-time.Nanosecond)); !next.Equal(due) || starts != 0 || len(r.keepAlive) != 1 {
					t.Errorf("restored deadline %v, starts %d, jobs %d", next, starts, len(r.keepAlive))
				}
				r.startActivationJobs(due)
				r.startActivationJobs(due.Add(time.Second))
				if reserved, ok := r.activationDue[key]; !ok || !reserved.IsZero() || starts != 1 || len(r.deferred) != 1 {
					t.Errorf("starts %d, deferred %d, reservations %v", starts, len(r.deferred), r.activationDue)
				}
			})
		})
	}
}

func TestKeepAliveConditions(t *testing.T) {
	// Native Aqua launches and restarts on macOS 27.2.1.
	type conditions = map[string]any
	for _, tc := range []struct {
		when         conditions
		run, initial bool
		// Match exits 0 and 7, then SIGTERM, SIGKILL and SIGABRT.
		restart [5]bool
	}{
		{conditions{"SuccessfulExit": true}, false, true, [5]bool{true, false, false, false, false}},
		{conditions{"SuccessfulExit": false}, false, true, [5]bool{false, true, true, true, true}},
		{conditions{"Crashed": true}, false, false, [5]bool{false, false, false, false, true}},
		{conditions{"Crashed": false}, false, true, [5]bool{true, true, true, true, false}},
		{conditions{"Crashed": true, "PathState": conditions{"/test": true}}, false, false, [5]bool{false, false, false, false, true}},
		{conditions{"Crashed": false, "SuccessfulExit": false}, false, true, [5]bool{true, true, true, true, true}},
		{conditions{"Crashed": true, "SuccessfulExit": false, "AfterInitialDemand": true}, false, false, [5]bool{false, true, true, true, true}},
		{conditions{"SuccessfulExit": false, "AfterInitialDemand": false}, false, false, [5]bool{false, true, true, true, true}},
		{conditions{"SuccessfulExit": false, "AfterInitialDemand": true}, true, true, [5]bool{false, true, true, true, true}},
	} {
		pl := &launchdJob{agent: true, KeepAlive: tc.when, RunAtLoad: tc.run}
		keep, wait := pl.restartPolicy(false)
		if !keep || !wait != tc.initial {
			t.Errorf("%v run=%v: keep=%v wait=%v", tc.when, tc.run, keep, wait)
		}
		for i, code := range []int{0, 7, -sigTERM, -sigKill, -sigAbort} {
			p := Process{plist: &Job{plist: pl}, exitCode: max(0, code), endSignal: max(0, -code)}
			if p.matchesExitCondition() != tc.restart[i] {
				t.Errorf("%v exit %d: want restart=%v", tc.when, code, tc.restart[i])
			}
		}
	}
}

func TestKeepAliveAfterDemand(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		m.hasMain = true
		const label = "test.conditional"
		pl := &launchdJob{Label: label, KeepAlive: map[string]any{"SuccessfulExit": false, "AfterInitialDemand": true}}
		job := &Job{Label: label, plist: pl}
		keep, wait := pl.restartPolicy(false)
		starts := 0
		m.cfg.AtLoad = func() ([]LoadedJob, error) {
			return []LoadedJob{{Label: label, KeepAlive: keep, waitForDemand: wait, Start: func() (*Guest, error) {
				starts++
				return &Guest{Executable: "/test", Job: job}, nil
			}}}, nil
		}
		m.startLoaded()
		if starts != 0 || len(m.keepAlive) != 1 {
			t.Error("expected an idle job with exit triggers")
		}
		for _, status := range []int{0, 7} {
			child := siblingProcess(t, p, m.user.uid)
			child.plist, child.began, child.exitCode = job, p.began, status
			m.exit(child, "exit")
			m.startActivationJobs(child.nextJobStart())
			if starts != int(truth(status != 0)) {
				t.Errorf("exit %d: starts=%d", status, starts)
			}
		}
	})
}
