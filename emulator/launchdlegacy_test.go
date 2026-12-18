package emulator

import (
	"maps"
	"slices"
	"testing"
	"time"
)

func TestLaunchdLegacySubmit(t *testing.T) {
	p := newProcess(t)
	m := p.m
	p.uid, m.user.uid, p.initialDomain = 501, 501, bootstrapUser
	req := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0))
	job := (&xpcDictionary{}).set("Label", "test.legacy").set("OnDemand", false).set("ProgramArguments", []any{"/bin/sleep", "5"})
	m.cfg.jobEnv = []string{"XPC_FLAGS=99", "XPC_SERVICE_NAME=another", "OSLogRateLimit=8", "OTHER=1"}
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
	if !slices.Equal(g.Env, []string{"OTHER=1", "XPC_SERVICE_NAME=test.legacy", "OSLogRateLimit=64", "XPC_FLAGS=0x0"}) {
		t.Fatalf("env %q", g.Env)
	}
	for _, ignored := range []any{uint64(2), true, "2", 2.0} {
		job.set("ThrottleInterval", ignored).set("ExitTimeOut", ignored)
		submitted := submit(true)
		if submitted == nil {
			t.Fatal("missing submitted job")
		}
		child := &Process{plist: submitted.Job, began: time.Unix(100, 0)}
		timeout, ok := child.plist.exitTimeout()
		if !ok || timeout != 5*time.Second || child.nextJobStart().Sub(child.began) != 10*time.Second {
			t.Errorf("unexpected timer override from %T", ignored)
		}
	}
	job.set("ThrottleInterval", int64(2)).set("ExitTimeOut", int64(1))
	vars := (&xpcDictionary{}).set("OTHER", "override").set("EMPTY", "").set("OSLogRateLimit", "17").set("BOOL", true)
	job.set("EnvironmentVariables", vars)
	g = submit(true)
	if g == nil || !slices.Equal(g.Env, []string{"XPC_SERVICE_NAME=test.legacy", "OSLogRateLimit=64", "EMPTY=", "OTHER=override", "XPC_FLAGS=0x0"}) {
		t.Fatalf("submitted environment: %+v", g)
	}
	vars.set("OTHER", "changed")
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
	if timeout, ok := restored.exitTimeout(); !ok || timeout != time.Second || child.nextJobStart().Sub(child.began) != 2*time.Second {
		t.Error("lost custom timers on restore")
	}
	if submit(true) != nil {
		t.Fatal("duplicate started a second process")
	}
	restarted := m.legacyGuest(child, restored)
	if restarted == nil || !slices.Equal(restarted.Env, g.Env) {
		t.Fatal("restart lost the original environment")
	}
	values := &xpcDictionary{}
	if !restored.plistValue(11, values) || values.values["out"].(*xpcDictionary).string("OSLogRateLimit") != "17" {
		t.Errorf("restored job environment: %v", values)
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
	p.uid, p.initialDomain = 0, bootstrapSystem
	submit(false) // system-domain environment overrides have not been measured
	job = (&xpcDictionary{}).set("Label", "test.legacy").set("OnDemand", false).set("ProgramArguments", []any{"/bin/sleep", "10"})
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
				m.user.uid, p.uid, p.initialDomain = 501, 501, bootstrapUser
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
		m.user.uid, p.uid, p.initialDomain = 501, 501, bootstrapUser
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

func TestLaunchdLegacyUserValues(t *testing.T) {
	parent := newProcess(t)
	parent.uid = 501
	job := &Job{Label: "test.values", Program: "/bin/test", Agent: true, legacy: true, KeepAlive: true, plist: &launchdJob{}}
	for _, status := range []int64{0, 768} {
		child := siblingProcess(t, parent, 501)
		child.plist, child.initialDomain = job, bootstrapUser
		query := (&xpcDictionary{}).set("pid", int64(child.pid))
		if reply := askLaunchdDictionary(t, parent, routineServiceAttrs, query); reply.values["error"] != int64(144) || reply.values["attrs"] != nil {
			t.Fatalf("submitter received %v", reply)
		}
		reply := askLaunchdDictionary(t, child, routineServiceAttrs, query)
		attrs, _ := reply.values["attrs"].(*xpcDictionary)
		want := map[string]any{"label": job.Label, "program": job.Program, "run-at-load": false, "keep-alive": true,
			"enable-transactions": false, "process-type": uint64(768), "service-type": uint64(4), "jp-priority": int64(40),
			"extension": false, "XPCExtensionXPCBundle": false, "XPCExtensionPID": int64(child.pid)}
		if attrs == nil || !maps.Equal(attrs.values, want) {
			t.Fatalf("self attributes %v", reply)
		}
		for _, bare := range []*xpcDictionary{
			(&xpcDictionary{}).set("get", true).set("outgsk", uint64(jobLastExit)),
			(&xpcDictionary{}).set("get", true).set("outgsk", uint64(jobLastExit)).set("type", uint64(7)).set("handle", uint64(0)),
		} {
			if got := askLaunchdDictionary(t, child, routineJobValue, bare); got.values["error"] != int64(eINVAL) || got.values["out"] != nil {
				t.Errorf("untargeted query %v: %v", bare, got)
			}
		}
		for key, value := range []any{nil, status, nil, int64(501), int64(1), nil, "Aqua", int64(1), int64(0), int64(0), int64(5), nil, nil} {
			if key == 0 {
				continue
			}
			req := (&xpcDictionary{}).set("get", true).set("self", true).set("outgsk", uint64(key))
			got := askLaunchdDictionary(t, child, routineJobValue, req)
			if got.values["out"] != nil && got.values["error"] != nil {
				t.Errorf("key %d returned both value and error: %v", key, got)
			}
			switch key {
			case 2, 5, 12:
				if got.values["error"] != map[int]int64{2: 45, 5: 45, 12: 126}[key] || got.values["out"] != nil {
					t.Errorf("key %d: %v", key, got)
				}
			case 11:
				env, _ := got.values["out"].(*xpcDictionary)
				if env == nil || len(env.keys) != 2 || env.string("OSLogRateLimit") != "64" || env.string("XPC_SERVICE_NAME") != job.Label {
					t.Errorf("environment: %v", got)
				}
			default:
				if got.values["out"] != value {
					t.Errorf("key %d: %v, want %v", key, got, value)
				}
			}
		}
		child.exitCode = 3
		parent.m.exit(child, "with status 3")
	}
}

func TestLaunchdLegacyProgram(t *testing.T) {
	p := newProcess(t)
	m := p.m
	p.uid, m.user.uid, p.initialDomain = 501, 501, bootstrapUser
	m.cfg.JobByLabel = func(string) (*Job, bool, error) { return nil, false, nil }
	m.cfg.Program = func(path string) ([]byte, bool, error) {
		if path != "/bin/test" {
			t.Fatalf("looked up argv[0] as executable: %q", path)
		}
		return p.exe, false, nil
	}
	req := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0))
	for _, args := range [][]any{nil, {}, {"", "arg"}, {"alias", "arg"}} {
		job := (&xpcDictionary{}).set("Label", "test.program").set("OnDemand", false).set("Program", "/bin/test")
		if args != nil {
			job.set("ProgramArguments", args)
		}
		reply := &xpcDictionary{}
		g, known := m.legacySubmit(p, req, job, reply)
		if !known || g == nil || reply.values["response"] != uint64(0) || g.Executable != "/bin/test" {
			t.Fatalf("submit %v: %+v, %v", args, g, reply)
		}
		if len(args) == 0 && len(g.Args) != 0 || len(args) > 0 && !slices.Equal(g.Args, []string{"arg"}) {
			t.Fatalf("arguments after argv[0]: %q", g.Args)
		}
		child := &Process{m: m, plist: g.Job}
		legacyGetJob(child, reply)
		for _, info := range []*xpcDictionary{reply.values["response"].(*xpcDictionary), child.checkInResponse("Aqua", 0)} {
			got, present := info.values["ProgramArguments"].([]any)
			if info.string("Program") != "/bin/test" || present != (len(args) > 0) || !slices.Equal(got, args) {
				t.Errorf("args %v: %v", args, info)
			}
		}
	}
}

func TestLegacyIdleAndStoppingSnapshot(t *testing.T) {
	m, parent := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		m.user.uid, parent.uid, parent.initialDomain = 501, 501, bootstrapUser
		m.cfg.JobByLabel = func(string) (*Job, bool, error) { return nil, false, nil }
		const idle, stopping = "idle", "stopping"
		ask := func(p *Process, action string, value any, want uint64) *Guest {
			req := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0)).
				set("request", (&xpcDictionary{}).set(action, value))
			reply := &xpcDictionary{}
			g, ok := p.m.legacyRequest(p, req, reply)
			if !ok || reply.values["response"] != want {
				t.Errorf("%s %v: %v, want %d", action, value, reply, want)
			}
			return g
		}
		job := (&xpcDictionary{}).set("Label", idle).set("Program", "/bin/test")
		if ask(parent, "SubmitJob", job, 0) != nil || ask(parent, "SubmitJob", job, 0) != nil {
			t.Error("idle job started at submission")
		}
		q := siblingProcess(t, parent, 501)
		q.plist = &Job{Label: stopping, Agent: true, legacy: true, plist: &launchdJob{Label: stopping,
			raw: map[string]any{"ExitTimeOut": int64(0), "ThrottleInterval": int64(3)}}}
		q.current.sigmask |= 1 << (sigTERM - 1)
		before := m.clock.now()
		ask(parent, "StopJob", stopping, 0)
		if q.legacyKillAt.Before(before) || q.legacyKillAt.After(m.clock.now()) {
			t.Error("zero timeout scheduled a delayed kill")
		}
		q.began = q.legacyKillAt // exercise a zero relative deadline in the snapshot
		ask(parent, "StopJob", stopping, eALREADY)
		snap, err := m.Snapshot()
		if err != nil {
			t.Error(err)
			return
		}
		defer snap.Close()
		r, err := snap.Instantiate(SnapshotRunConfig{Config: Config{
			Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, JobByLabel: m.cfg.JobByLabel,
			Program: func(path string) ([]byte, bool, error) { return parent.exe, false, nil },
		}})
		if err != nil {
			t.Error(err)
			return
		}
		defer r.Close()
		if !r.jobLoadedIn(8, idle) || r.jobLoadedIn(1, idle) || r.legacyProcess(idle, true) != nil {
			t.Error("idle job needs an Aqua registration without a PID")
		}
		p := r.Main()
		live := r.legacyProcess(stopping, true)
		if live == nil || !live.legacyStopping || live.legacyKillAt.IsZero() {
			t.Error("lost stopping state")
			return
		}
		if !live.legacyKillAt.Equal(live.began) {
			t.Error("zero exit timeout changed on restore")
		}
		r.sweep(live.legacyKillAt)
		r.runDeferred()
		if live.endSignal != sigKill || r.legacyProcess(stopping, true) != live || len(r.legacyRestarts) != 0 {
			t.Error("stop must preserve the registration without restarting")
		}
		ask(p, "StartJob", stopping, 0)
		ask(p, "StartJob", stopping, 0)
		if len(r.legacyRestarts) != 1 {
			t.Error("expected one throttled start")
		}
		if due := r.restartLegacy(live.began.Add(time.Second)); !due.Equal(live.began.Add(3 * time.Second)) {
			t.Errorf("manual restart delay %v", due.Sub(live.began))
		}
		ask(p, "StopJob", stopping, 89)
		if len(r.legacyRestarts) != 0 {
			t.Error("stop left a pending start")
		}
		if g := ask(p, "StartJob", idle, 0); g == nil || g.Executable != "/bin/test" || g.Job.KeepAlive || len(r.legacyIdle) != 0 {
			t.Error("could not start restored registration")
		}
		ask(parent, "RemoveJob", idle, 0)
		ask(parent, "StartJob", idle, eSRCH)
		ask(parent, "StopJob", idle, eSRCH)
	})
}

func TestLegacyTimerBounds(t *testing.T) {
	for _, tc := range []struct{ value, throttle, timeout int64 }{
		{-1, 10, 5}, {0, 1, 0}, {2, 2, 2}, {120, 120, 60},
		{1 << 31, 1 << 31, 5}, {1<<32 - 1, 1<<32 - 1, 5}, {1<<32 + 2, 10, 5},
	} {
		raw := map[string]any{"ThrottleInterval": tc.value, "ExitTimeOut": tc.value}
		p := &Process{began: time.Unix(100, 0), plist: &Job{plist: &launchdJob{raw: raw}}}
		if delay := p.nextJobStart().Sub(p.began); delay != time.Duration(tc.throttle)*time.Second {
			t.Errorf("ThrottleInterval %d: delay %s", tc.value, delay)
		}
		if d, ok := p.plist.exitTimeout(); !ok || d != time.Duration(tc.timeout)*time.Second {
			t.Errorf("ExitTimeOut %d: delay %s", tc.value, d)
		}
	}
}

// A daemon, and a child it forks, starting or stopping by label what is no job in the system's
// domain are answered no such process; a daemon of the build's is not answered.
func TestLegacyControlSystemNoJob(t *testing.T) {
	p := newProcess(t)
	m := p.m
	p.uid, m.user.uid, p.initialDomain = 0, 501, bootstrapSystem
	m.cfg.JobByLabel = func(label string) (*Job, bool, error) {
		if label == "com.apple.lockd" {
			return &Job{plist: &launchdJob{raw: map[string]any{"Label": label}}}, false, nil
		}
		return nil, false, nil
	}
	req := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0))
	for _, action := range []string{"StartJob", "StopJob"} {
		reply := &xpcDictionary{}
		if g, known := m.legacyControl(p, req, action, "com.apple.statd", reply); !known || g != nil || reply.values["response"] != uint64(eSRCH) {
			t.Errorf("%s of no job: %v, %t, %v", action, g, known, reply)
		}
		reply = &xpcDictionary{}
		if _, known := m.legacyControl(p, req, action, "com.apple.lockd", reply); known {
			t.Errorf("%s of a daemon of the build was answered %v", action, reply)
		}
	}
}
