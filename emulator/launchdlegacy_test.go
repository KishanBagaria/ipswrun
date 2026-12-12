package emulator

import (
	"slices"
	"testing"
	"time"
)

func TestLaunchdLegacySubmit(t *testing.T) {
	p := newProcess(t)
	m := p.m
	p.uid, m.user.uid = 501, 501
	req := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0))
	job := (&xpcDictionary{}).set("Label", "test.legacy").set("OnDemand", false).set("ProgramArguments", []any{"/bin/sleep", "5"})
	m.cfg.jobEnv = []string{"XPC_FLAGS=99", "XPC_SERVICE_NAME=another", "OTHER=1"}
	m.cfg.JobByLabel = func(string) (*Job, bool, error) { return nil, false, nil }
	m.cfg.Program = func(path string) ([]byte, bool, error) {
		if path != "/bin/sleep" {
			return nil, false, nil
		}
		return p.exe, false, nil
	}
	submit := func(want bool) *Guest {
		t.Helper()
		reply := &xpcDictionary{}
		g, known := m.legacySubmit(p, req, job, reply)
		if known != want || known && reply.values["response"] != uint64(0) || !known && len(reply.keys) != 0 {
			t.Fatalf("submit %v: known %t, reply %v", job, known, reply)
		}
		return g
	}
	g := submit(true)
	if g == nil || g.Root || !g.Job.Agent || !g.Job.legacy || len(g.Image) == 0 || !slices.Equal(g.Args, []string{"5"}) {
		t.Fatalf("user submission: %+v", g)
	}
	if !slices.Equal(g.Env, []string{"OTHER=1", "XPC_SERVICE_NAME=test.legacy", "XPC_FLAGS=1"}) {
		t.Fatalf("env %q", g.Env)
	}
	saved, err := toSnapJob(g.Job)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := fromSnapJob(saved)
	if err != nil {
		t.Fatal(err)
	}
	child := siblingProcess(t, p, 501)
	child.plist = restored
	if submit(true) != nil {
		t.Fatal("duplicate started a second process")
	}
	asked := (&xpcDictionary{}).set("GetJob", "test.legacy")
	reply := &xpcDictionary{}
	if !m.launchdGetJob(p, req, asked, reply) {
		t.Fatal("no reply for live job")
	}
	result := reply.values["response"].(*xpcDictionary)
	if result.values["PID"] != int64(child.pid) || result.string("LimitLoadToSessionType") != "Aqua" {
		t.Fatalf("GetJob: %v", reply)
	}
	job.set("ProgramArguments", []any{"/bin/sleep", "10"})
	submit(false)
	p.uid = 0
	root := submit(true)
	if root == nil || !root.Root || root.Job.Agent {
		t.Fatal("system and user jobs shared a label")
	}
	job.set("ProgramArguments", []any{"/missing"})
	submit(false)
	job.set("ProgramArguments", []any{"/bin/sleep"}).set("Unknown", true)
	submit(false)
	job.set("HopefullyExitsLast", true)
	submit(false)
	job = (&xpcDictionary{}).set("Label", "test.late").set("OnDemand", false).set("HopefullyExitsLast", true).set("ProgramArguments", []any{"/bin/sleep"})
	late := submit(true)
	saved, err = toSnapJob(late.Job)
	if err != nil {
		t.Fatal(err)
	}
	child.plist, err = fromSnapJob(saved)
	if err != nil {
		t.Fatal(err)
	}
	if child.plist.Session != "System" || submit(true) != nil {
		t.Fatal("late-exit job not preserved by snapshot")
	}
}

// Snapshot while launchd is holding a failed job back. The pending
// deadline must move with the guest clock and fire just once.
func TestLaunchdLegacyRestartSnapshot(t *testing.T) {
	backends := []Backend{BackendUnicorn}
	if native := NativeBackend(); native != "" && vmSetup() == nil {
		backends = append(backends, native)
	}
	for _, backend := range backends {
		t.Run(string(backend), func(t *testing.T) {
			m, p := setupTestProcessBacked(t, backend, t.TempDir(), t.TempDir(), "")
			unicorn := testUnicornForBackend(t, backend)
			home, data := t.TempDir(), t.TempDir()
			onMain(func() {
				child := siblingProcess(t, p, 0)
				child.plist = &Job{Label: "test.retry", Session: "System", Program: "/bin/test", Arguments: []string{"/bin/test"}, legacy: true, KeepAlive: true, plist: &launchdJob{Label: "test.retry"}}
				child.began = p.began.Add(-2 * time.Second)
				child.exitCode = 3
				m.exit(child, "with status 3")
				snap, err := m.Snapshot()
				if err != nil {
					t.Error(err)
					return
				}
				defer snap.Close()
				r, err := snap.Instantiate(SnapshotRunConfig{Backend: backend, Unicorn: unicorn, Cache: m.cfg.Cache, Home: home, Data: data, Mounts: []Mount{{Guest: "/var/mobile/test", Host: data, Data: true}}})
				if err != nil {
					t.Error(err)
					return
				}
				defer r.Close()
				old := r.legacyProcess("test.retry", false)
				if old == nil || !old.exited || len(r.legacyRestarts) != 1 || r.legacyRestarts[0] != old {
					t.Error("lost pending job")
					return
				}
				reply := &xpcDictionary{}
				legacyGetJob(old, reply)
				result := reply.values["response"].(*xpcDictionary)
				if result.values["PID"] != nil || result.values["LastExitStatus"] != int64(768) {
					t.Errorf("between runs: %v", result)
				}
				due := r.Main().began.Add(8 * time.Second)
				if next := r.restartLegacy(due.Add(-time.Nanosecond)); !next.Equal(due) || len(r.deferred) != 0 {
					t.Errorf("deadline %v, want %v", next, due)
				}
				r.cfg.Program = func(path string) ([]byte, bool, error) {
					if path != "/bin/test" {
						t.Errorf("unexpected program %s", path)
					}
					return p.exe, false, nil
				}
				r.restartLegacy(due)
				r.restartLegacy(due.Add(time.Second))
				if len(r.legacyRestarts) != 0 || len(r.deferred) != 1 {
					t.Errorf("pending %d, starts %d", len(r.legacyRestarts), len(r.deferred))
				}
				r.deferred = nil
				next := siblingProcess(t, r.Main(), 0)
				next.plist = old.plist
				if r.legacyProcess("test.retry", false) != next || next.legacyStatus() != 768 {
					t.Error("new PID did not inherit wait status")
				}
			})
		})
	}
}

func TestLaunchdLegacyRemovalSnapshot(t *testing.T) {
	backends := []Backend{BackendUnicorn}
	if native := NativeBackend(); native != "" && vmSetup() == nil {
		backends = append(backends, native)
	}
	for _, backend := range backends {
		t.Run(string(backend), func(t *testing.T) {
			m, p := setupTestProcessBacked(t, backend, t.TempDir(), t.TempDir(), "")
			unicorn := testUnicornForBackend(t, backend)
			home, data := t.TempDir(), t.TempDir()
			onMain(func() {
				m.user.uid, p.uid = 501, 501
				req := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0))
				const label = "test.remove"
				q := siblingProcess(t, p, 501)
				q.plist = &Job{Label: label, legacy: true, Agent: true, KeepAlive: true, plist: &launchdJob{Label: label}}
				q.current.sigmask |= 1 << (sigTERM - 1)
				remove := func() {
					reply := &xpcDictionary{}
					if !m.legacyRemove(p, req, label, reply) || reply.values["response"] != uint64(eINPROGRESS) {
						t.Errorf("remove: %v", reply)
					}
				}
				before := m.clock.now()
				remove()
				due := q.legacyKillAt
				if due.Before(before.Add(5*time.Second)) || due.After(m.clock.now().Add(5*time.Second)) {
					t.Errorf("unexpected removal deadline %v", due)
				}
				remove()
				if !due.Equal(q.legacyKillAt) || len(q.pending) != 1 || q.pending[0].sig != sigTERM || q.pending[0].pid != launchdPID {
					t.Errorf("repeated removal changed signal or deadline: %+v", q.pending)
				}
				snap, err := m.Snapshot()
				if err != nil {
					t.Error(err)
					return
				}
				defer snap.Close()
				r, err := snap.Instantiate(SnapshotRunConfig{Backend: backend, Unicorn: unicorn, Cache: m.cfg.Cache, Home: home, Data: data, Mounts: []Mount{{Guest: "/var/mobile/test", Host: data, Data: true}}})
				if err != nil {
					t.Error(err)
					return
				}
				defer r.Close()
				live := r.legacyProcess(label, true)
				if live == nil || live.legacyKillAt.Sub(live.began) != due.Sub(q.began) {
					t.Error("lost kill deadline")
					return
				}
				r.Main().quiet = true
				live.quiet = true
				until, _, _ := r.sweep(live.legacyKillAt.Add(-1))
				if !until.Equal(live.legacyKillAt) || live.endSignal != 0 {
					t.Errorf("next wake %v, want %v", until, live.legacyKillAt)
				}
				r.sweep(live.legacyKillAt)
				r.runDeferred()
				if !live.exited || live.endSignal != sigKill || len(r.legacyRestarts) != 0 || r.legacyProcess(label, true) != nil {
					t.Errorf("removed job: exited %t signal %d restarts %d", live.exited, live.endSignal, len(r.legacyRestarts))
				}
			})
		})
	}
}

func TestLaunchdLegacyRemoveTracked(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		m.user.uid, p.uid = 501, 501
		req := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0))
		const label = "test.tracked"
		system := siblingProcess(t, p, 0)
		system.plist = &Job{Label: label, legacy: true}
		q := siblingProcess(t, p, 501)
		q.plist = &Job{Label: label, legacy: true, Agent: true}
		q.dirtying = dirtyTracked
		if !m.legacyRemove(p, req, label, &xpcDictionary{}) || q.endSignal != sigKill || !system.legacyKillAt.IsZero() {
			t.Error("clean tracked job was not killed in the caller's domain")
		}
		m.runDeferred()
		if !q.exited || m.legacyProcess(label, true) != nil || m.legacyProcess(label, false) != system {
			t.Error("wrong domain after removal")
		}
		fresh := siblingProcess(t, p, 501)
		fresh.plist = &Job{Label: label, legacy: true, Agent: true}
		if fresh.legacyStatus() != 0 {
			t.Error("new registration inherited old exit status")
		}
	})
}
