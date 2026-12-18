package emulator

import "testing"

func TestLaunchdPlistValues(t *testing.T) {
	p := newProcess(t)
	p.uid, p.initialDomain = 501, bootstrapUser
	raw := map[string]any{
		"Label": "test.agent", "LimitLoadToSessionType": "Background",
		"StartInterval": uint64(45), "ExitTimeOut": int64(13), "Umask": "027",
		"AbandonProcessGroup": true, "EnablePressuredExit": true, "EnableTransactions": false,
		"KeepAlive": map[string]any{"SuccessfulExit": false},
	}
	pl, err := parseLaunchdJob(raw, true, plistEnv{})
	if err != nil || pl == nil {
		t.Fatalf("parse job: %v, %v", pl, err)
	}
	p.plist = &Job{Label: pl.Label, Agent: true, plist: pl, Transactions: pl.EnableTransactions}
	check := func(key uint64, want any) {
		t.Helper()
		req := (&xpcDictionary{}).set("get", true).set("self", true).set("outgsk", key)
		got := askLaunchdDictionary(t, p, routineJobValue, req)
		if got.values["out"] != want || got.values["error"] != nil {
			t.Errorf("key %d: %v, want %v", key, got, want)
		}
	}
	check(1, int64(0))
	check(3, int64(501))
	check(6, "Background")
	check(7, int64(0))
	check(8, int64(45))
	check(9, int64(0))
	check(10, int64(13))
	check(13, int64(32))
	check(14, int64(0o27))
	check(15, int64(1))
	check(16, int64(1))
	check(18, int64(0))
	pl.raw["WaitForDebugger"] = true
	check(18, int64(1))

	pl.raw["ExitTimeOut"] = uint64(120)
	check(10, int64(60))
	pl.raw["ExitTimeOut"] = int64(-1)
	check(10, int64(5))
	pl.raw["ExitTimeOut"] = uint64(0)
	check(10, int64(0))
	pl.raw["Umask"] = uint64(0)
	check(14, int64(0))
	delete(pl.raw, "Umask")
	req := (&xpcDictionary{}).set("get", true).set("self", true).set("outgsk", uint64(14))
	if got := askLaunchdDictionary(t, p, routineJobValue, req); got.values["error"] != int64(eSRCH) || got.values["out"] != nil {
		t.Errorf("absent umask: %v", got)
	}

	// A daemon can run under a service account in the system domain.
	p.plist, p.initialDomain = &Job{Label: "test.daemon", plist: &launchdJob{}}, bootstrapSystem
	check(3, int64(0))
	check(6, "System")
	// So can a program a daemon runs as a user (sudo -u, createhomedir's userInit): the domain
	// is the system's, and launchd says so (macOS 27.2, measured from a job of the system's).
	p.plist = nil
	check(3, int64(0))
	check(6, "System")
	// And root in the user's domain (sudo in a user's session, launchctl asuser) is told the
	// user's, Aqua and the user's uid (macOS 27.2, measured).
	if p.m.user.uid == 0 {
		t.Fatal("the test machine's user is root")
	}
	p.uid, p.initialDomain = 0, bootstrapUser
	check(3, int64(p.m.user.uid))
	check(6, "Aqua")
}

func TestJobValueUnsupportedRequests(t *testing.T) {
	p := &Process{plist: &Job{plist: &launchdJob{xpcService: true}}}
	for _, req := range []*xpcDictionary{
		(&xpcDictionary{}).set("get", true).set("self", true).set("outgsk", uint64(8)),
		(&xpcDictionary{}).set("get", true).set("self", true).set("outgsk", uint64(13)).set("ingsk", uint64(7)),
		(&xpcDictionary{}).set("get", true).set("outgsk", uint64(14)).set("name", "other"),
	} {
		if p.jobValue(req, &xpcDictionary{}) {
			t.Errorf("answered unsupported query %v", req)
		}
	}
}
