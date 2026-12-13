package emulator

import (
	"maps"
	"slices"
	"testing"
)

func TestJobEnvironment(t *testing.T) {
	pl := &launchdJob{Label: "test.agent", agent: true, EnvironmentVariables: map[string]string{
		"CHECK": "alpha=beta", "EMPTY": "", "OSLogRateLimit": "97", "XPC_SERVICE_NAME": "other", "XPC_FLAGS": "7",
	}}
	props := map[string]any{"Version4": map[string]any{"Daemon": map[string]any{"Override": map[string]any{
		"Global": map[string]any{"OSLogRateLimit": uint64(64)},
		pl.Label: map[string]any{"MallocNanoZone": true, "MallocMaxMagazines": uint64(65535)},
	}}}}
	entries, err := pl.launchEnvironment(props)
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"HOME=/home", "MallocNanoZone=0", "XPC_FLAGS=99", "XPC_SERVICE_NAME=stale"}
	got := jobExecEnv(base, entries, "1")
	want := []string{"HOME=/home", "CHECK=alpha=beta", "EMPTY=", "MallocMaxMagazines=65535", "MallocNanoZone=1",
		"OSLogRateLimit=97", "XPC_SERVICE_NAME=test.agent", "XPC_FLAGS=1"}
	if !slices.Equal(got, want) {
		t.Fatalf("exec environment %q, want %q", got, want)
	}

	p := newProcess(t)
	p.plist = &Job{Label: pl.Label, Agent: true, plist: pl, environment: entries}
	check := func() {
		t.Helper()
		req := (&xpcDictionary{}).set("get", true).set("self", true).set("outgsk", uint64(11))
		reply := askLaunchdDictionary(t, p, routineJobValue, req)
		out, _ := reply.values["out"].(*xpcDictionary)
		expected := map[string]any{"CHECK=alpha": "beta", "EMPTY": "", "OSLogRateLimit": "97",
			"XPC_SERVICE_NAME": "test.agent", "MallocNanoZone": "1", "MallocMaxMagazines": "65535"}
		if out == nil || !maps.Equal(out.values, expected) {
			t.Fatalf("job environment reply %v", reply)
		}
	}
	check()
	snap, err := toSnapJob(p.plist)
	if err != nil {
		t.Fatal(err)
	}
	entries[0] = "changed="
	p.plist, err = fromSnapJob(snap)
	if err != nil {
		t.Fatal(err)
	}
	snap.Environment[0] = "changed="
	check()
}

func TestJobEnvironmentGroups(t *testing.T) {
	parts := map[string]any{}
	for i, group := range []string{"Daemon", "App", "Angel", "XPCService", "SystemXPCService", "DriverKit", "SystemApp", "iOSAppOnMac"} {
		parts[group] = map[string]any{"Override": map[string]any{"Global": map[string]any{"OSLogRateLimit": i + 1}}}
	}
	parts["App"].(map[string]any)["Override"].(map[string]any)["app.id"] = map[string]any{"OSLogRateLimit": 9}
	for _, tc := range []struct {
		job  launchdJob
		rate string
	}{
		{launchdJob{}, "1"},
		{launchdJob{raw: map[string]any{"ProcessType": "App"}}, "2"},
		{launchdJob{path: "/System/Library/LaunchAngels/test.plist"}, "3"},
		{launchdJob{xpcService: true, agent: true}, "4"},
		{launchdJob{xpcService: true}, "5"},
		{launchdJob{raw: map[string]any{"ProcessType": "Driver"}}, "6"},
		{launchdJob{raw: map[string]any{"ProcessType": "SystemApp"}}, "7"},
		{launchdJob{raw: map[string]any{"ProcessType": "App", "Platform": 2}}, "8"},
		{launchdJob{raw: map[string]any{"ProcessType": "App", "CFBundleIdentifier": "app.id"}}, "9"},
	} {
		tc.job.Label = "example"
		got, err := tc.job.launchEnvironment(map[string]any{"Version4": parts})
		if err != nil || !slices.Equal(got, []string{"OSLogRateLimit=" + tc.rate, "XPC_SERVICE_NAME=example"}) {
			t.Errorf("group %s: %v, %v", tc.rate, got, err)
		}
	}
	job := launchdJob{Label: "example"}
	if got, err := job.launchEnvironment(nil); err != nil || !slices.Equal(got, []string{"XPC_SERVICE_NAME=example"}) {
		t.Errorf("without jetsam properties: %v, %v", got, err)
	}
}

func TestJetsamFilename(t *testing.T) {
	const prefix = "com.apple.jetsamproperties."
	board := prefix + "D73.plist"
	mac := prefix + "Mac.plist"
	files := []string{board, mac}
	if got, err := jetsamFilename(files, "D73AP", true); got != board || err != nil {
		t.Fatalf("board selection %q, %v", got, err)
	}
	if got, err := jetsamFilename(files, "", false); got != mac || err != nil {
		t.Fatalf("Mac selection %q, %v", got, err)
	}
	if _, err := jetsamFilename(files, "other", true); err == nil {
		t.Fatal("selected an unrelated board")
	}
	if _, err := jetsamFilename(append(files, prefix+"NonUI.plist"), "D73AP", true); err == nil {
		t.Fatal("accepted both NonUI and target properties")
	}
}
