package emulator

import (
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
