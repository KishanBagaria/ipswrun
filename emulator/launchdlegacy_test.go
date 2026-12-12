package emulator

import (
	"slices"
	"testing"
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
