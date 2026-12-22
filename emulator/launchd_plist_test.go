package emulator

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestFeatureFlagsFrom(t *testing.T) {
	files := map[string]map[string]any{
		"/System/Library/FeatureFlags/GlobalDisclosures.plist": {
			"uuid-disclosed":   map[string]any{"Disclosed": true},
			"uuid-undisclosed": map[string]any{"Disclosed": false},
		},
		"/System/Library/FeatureFlags/Unified/Domain/App.plist": {
			"UnifiedOnly":  map[string]any{"Enabled": true},
			"Overridden":   map[string]any{"DevelopmentPhase": "UnderDevelopment"},
			"GlobalWinner": map[string]any{"Enabled": false},
		},
		"/System/Library/FeatureFlags/Domain/App.plist": {
			"FeatureCompleteFlag": map[string]any{"DevelopmentPhase": "FeatureComplete"},
			"UnderDevFlag":        map[string]any{"DevelopmentPhase": "UnderDevelopment"},
			"EnabledTrue":         map[string]any{"Enabled": true},
			"EnabledFalse":        map[string]any{"Enabled": false},
			"EnabledOverridesDev": map[string]any{"Enabled": false, "DevelopmentPhase": "FeatureComplete"},
			"Overridden":          map[string]any{"DevelopmentPhase": "FeatureComplete"},
			"DisclosedOn":         map[string]any{"DevelopmentPhase": "FeatureComplete", "DisclosureRequired": "uuid-disclosed"},
			"DisclosedOff":        map[string]any{"DevelopmentPhase": "FeatureComplete", "DisclosureRequired": "uuid-undisclosed"},
			"DisclosureMissing":   map[string]any{"DevelopmentPhase": "FeatureComplete", "DisclosureRequired": "uuid-absent"},
			"GlobalWinner":        map[string]any{"Enabled": false},
			"BadPhase":            map[string]any{"DevelopmentPhase": "FuturePhase"},
			"BadShape":            map[string]any{"OtherKey": 1},
		},
		"/System/Library/FeatureFlags/Global.plist": {
			"App": map[string]any{
				"GlobalWinner": map[string]any{"Enabled": true},
				"GlobalOnly":   map[string]any{"Enabled": true},
			},
		},
	}
	eval := featureFlagsFrom(func(path string) (map[string]any, error) {
		return files[path], nil
	})

	for _, tc := range []struct {
		spec string
		want bool
	}{
		{"App/FeatureCompleteFlag", true},
		{"App/UnderDevFlag", false},
		{"App/EnabledTrue", true},
		{"App/EnabledFalse", false},
		{"App/EnabledOverridesDev", false},
		{"App/UnifiedOnly", true},
		{"App/Overridden", true},
		{"App/GlobalWinner", true},
		{"App/GlobalOnly", true},
		{"App/DisclosedOn", true},
		{"App/DisclosedOff", false},
		{"App/DisclosureMissing", false},
		{"App/AbsentFlag", false},
		{"MissingDomain/AnyFlag", false},
	} {
		got, err := eval(tc.spec)
		if err != nil {
			t.Errorf("featureFlags(%q) unexpected error: %v", tc.spec, err)
			continue
		}
		if got != tc.want {
			t.Errorf("featureFlags(%q) = %v, want %v", tc.spec, got, tc.want)
		}
	}

	for _, bad := range []string{"App/BadPhase", "App/BadShape", "../Secret/Flag", "NoSlash", "/NoDom", "NoFeat/"} {
		if _, err := eval(bad); err == nil {
			t.Errorf("featureFlags(%q) succeeded, want error", bad)
		}
	}
}

func TestResolvePlistAndParseLaunchdJob(t *testing.T) {
	flags := map[string]bool{
		"Security/SeparateUserKeychain":                  false,
		"UserManagement/SystemSessionD2":                 false,
		"Demo/EnableService":                             true,
		"GenerativeLearningPlatform/PlatformDaemons":     false,
		"GenerativeLearningPlatform/ObservationIndexing": true,
		"GenerativeLearningPlatform/MailIndexing":        true,
	}
	penv := plistEnv{
		flag:    func(spec string) (bool, error) { return flags[spec], nil },
		variant: customerVariant,
	}

	// Modeled after iOS 27.2.1 com.apple.securityd.plist, macOS com.apple.remotecompositorclientd.plist
	// (#IfVariant), and macOS com.apple.hybridsearchd.plist (3-level nested conditionals).
	raw := map[string]any{
		"Label":              "com.apple.securityd",
		"ProgramArguments":   []any{"/usr/libexec/securityd"},
		"EnableTransactions": true,
		"UserName": map[string]any{
			"#IfFeatureFlagDisabled": "Security/SeparateUserKeychain",
			"#Then":                  "_securityd",
			"#Else":                  "mobile",
		},
		"LimitLoadToSessionType": map[string]any{
			"#IfFeatureFlagEnabled": "UserManagement/SystemSessionD2",
			"#Then":                 "System",
		},
		"Disabled": map[string]any{
			"#IfFeatureFlagDisabled": "GenerativeLearningPlatform/PlatformDaemons",
			"#Then": map[string]any{
				"#IfFeatureFlagDisabled": "GenerativeLearningPlatform/ObservationIndexing",
				"#Then": map[string]any{
					"#IfFeatureFlagDisabled": "GenerativeLearningPlatform/MailIndexing",
					"#Then":                  true,
					"#Else":                  false,
				},
				"#Else": false,
			},
			"#Else": false,
		},
		"MachServices": map[string]any{
			"com.apple.securityd": true,
			"com.apple.securityd.cond": map[string]any{
				"#IfFeatureFlagEnabled": "Demo/EnableService",
				"#Then":                 true,
			},
			"com.apple.securityd.off": map[string]any{
				"#IfFeatureFlagEnabled": "UserManagement/SystemSessionD2",
				"#Then":                 true,
			},
		},
		"EnvironmentVariables": map[string]any{
			"#IfVariant": "HasInternalContent",
			"#Then":      map[string]any{"OBJC_DEBUG_DUPLICATE_CLASSES": "FATAL"},
		},
	}

	job, err := parseLaunchdJob(raw, false, penv)
	if err != nil {
		t.Fatalf("parseLaunchdJob unexpected error: %v", err)
	}
	if job == nil {
		t.Fatal("parseLaunchdJob returned nil")
	}
	if job.Label != "com.apple.securityd" || job.UserName != "_securityd" || job.LimitLoadToSessionType != nil {
		t.Errorf("unexpected job fields: %+v", job)
	}
	if !slices.Equal(job.ProgramArguments, []string{"/usr/libexec/securityd"}) {
		t.Errorf("ProgramArguments = %v", job.ProgramArguments)
	}
	// #IfVariant=HasInternalContent must resolve to nil and NOT leak into EnvironmentVariables.
	if len(job.EnvironmentVariables) != 0 {
		t.Errorf("EnvironmentVariables = %v, want empty", job.EnvironmentVariables)
	}
	if _, ok := job.MachServices["com.apple.securityd"]; !ok {
		t.Errorf("missing com.apple.securityd in MachServices")
	}
	if _, ok := job.MachServices["com.apple.securityd.cond"]; !ok {
		t.Errorf("missing com.apple.securityd.cond in MachServices")
	}
	if _, ok := job.MachServices["com.apple.securityd.off"]; ok {
		t.Errorf("com.apple.securityd.off should be omitted when feature flag is off")
	}

	// Flip 3-level nested flags all false -> Disabled becomes true -> nil.
	flags["GenerativeLearningPlatform/ObservationIndexing"] = false
	flags["GenerativeLearningPlatform/MailIndexing"] = false
	if job3, err := parseLaunchdJob(raw, false, penv); err != nil || job3 != nil {
		t.Errorf("3-level nested disabled: job=%+v err=%v, want nil, nil", job3, err)
	}

	// Error cases: unknown #IfVariant, unknown # key, mixed ordinary + # keys, non-string condition.
	for _, bad := range []struct {
		name string
		raw  map[string]any
		sub  string
	}{
		{"unknown variant", map[string]any{"Env": map[string]any{"#IfVariant": "InternalOnly", "#Then": "x"}}, "InternalOnly"},
		{"unknown hash key", map[string]any{"Env": map[string]any{"#IfPlatform": "macOS", "#Then": "x"}}, "#IfPlatform"},
		{"mixed keys", map[string]any{"Env": map[string]any{"#IfVariant": "HasInternalContent", "#Then": "x", "ORDINARY": "y"}}, "ORDINARY"},
		{"non-string cond", map[string]any{"Env": map[string]any{"#IfFeatureFlagEnabled": 42, "#Then": "x"}}, "non-string"},
	} {
		if _, err := parseLaunchdJob(bad.raw, false, penv); err == nil || !strings.Contains(err.Error(), bad.sub) {
			t.Errorf("%s: err = %v, want error containing %q", bad.name, err, bad.sub)
		}
	}
}

func TestParseLaunchdBundle(t *testing.T) {
	penv := plistEnv{
		flag:    func(string) (bool, error) { return false, nil },
		variant: customerVariant,
	}
	ld := map[string]any{
		"/System/Library/LaunchDaemons/com.apple.d.plist": map[string]any{
			"Label":        "com.apple.d",
			"Program":      "/usr/libexec/d",
			"MachServices": map[string]any{"com.apple.d": true, "com.apple.disabled": false, "com.apple.shared": true},
		},
		"/System/Library/LaunchDaemons/com.apple.z.plist": map[string]any{
			"Label":        "com.apple.z",
			"Program":      "/usr/libexec/z",
			"MachServices": map[string]any{"com.apple.shared": true},
		},
		"/System/Cryptexes/App/System/Library/LaunchDaemons/com.apple.cd.plist": map[string]any{
			"Label":        "com.apple.cd",
			"Program":      "/usr/libexec/cd",
			"MachServices": map[string]any{"com.apple.cd": true},
		},
		"/Library/LaunchDaemons/com.apple.libd.plist": map[string]any{
			"Label":        "com.apple.libd",
			"Program":      "/usr/libexec/libd",
			"MachServices": map[string]any{"com.apple.libd": true},
		},
		"/System/Library/LaunchAgents/com.apple.a.plist": map[string]any{
			"Label":        "com.apple.a",
			"Program":      "/usr/libexec/a",
			"MachServices": map[string]any{"com.apple.a": true},
		},
		"/System/Cryptexes/App/System/Library/LaunchAgents/com.apple.ca.plist": map[string]any{
			"Label":        "com.apple.ca",
			"Program":      "/usr/libexec/ca",
			"MachServices": map[string]any{"com.apple.ca": true},
		},
		"/System/Library/LaunchAngels/com.apple.angel.plist": map[string]any{
			"Label":        "com.apple.angel",
			"Program":      "/usr/libexec/angel",
			"MachServices": map[string]any{"com.apple.angel": true},
		},
		"/System/Library/NanoLaunchDaemons/com.apple.nano.plist": map[string]any{
			"Label":        "com.apple.nano",
			"Program":      "/usr/libexec/nano",
			"MachServices": map[string]any{"com.apple.nano": true},
		},
	}
	daemons, agents, err := parseLaunchdBundle(ld, penv)
	if err != nil {
		t.Fatalf("parseLaunchdBundle unexpected error: %v", err)
	}
	for _, svc := range []string{"com.apple.d", "com.apple.cd", "com.apple.libd"} {
		if daemons[svc] == nil || daemons[svc].agent {
			t.Errorf("expected daemon %s (agent=false), got %+v", svc, daemons[svc])
		}
	}
	// First sorted key wins for duplicate service providers.
	if daemons["com.apple.shared"] == nil || daemons["com.apple.shared"].Label != "com.apple.d" {
		t.Errorf("com.apple.shared provider = %+v, want com.apple.d", daemons["com.apple.shared"])
	}
	if daemons["com.apple.disabled"] != nil {
		t.Errorf("explicitly false MachService should not be registered")
	}
	if got := daemons["com.apple.d"].serviceNames(daemons, agents); !slices.Equal(got, []string{"com.apple.d", "com.apple.shared"}) {
		t.Errorf("disabled alias in guest: %v", got)
	}
	other := &launchdJob{MachServices: map[string]any{"com.apple.shared": true}}
	if got := other.serviceNames(daemons, agents); len(got) != 0 {
		t.Errorf("duplicate owner acquired %v", got)
	}
	for _, svc := range []string{"com.apple.a", "com.apple.ca"} {
		if agents[svc] == nil || !agents[svc].agent {
			t.Errorf("expected agent %s (agent=true), got %+v", svc, agents[svc])
		}
	}
	if daemons["com.apple.a"] != nil || daemons["com.apple.angel"] != nil || agents["com.apple.angel"] != nil || daemons["com.apple.nano"] != nil {
		t.Errorf("agents/angels/nano misclassified")
	}

	// A Mac's angels are the user's.
	penv.angels = true
	if _, macAgents, err := parseLaunchdBundle(ld, penv); err != nil || macAgents["com.apple.angel"] == nil || !macAgents["com.apple.angel"].agent {
		t.Errorf("a Mac's angel is not among the agents: %v", err)
	}
	penv.angels = false

	// Unrecognized key path must fail rather than silently dropping.
	if _, _, err := parseLaunchdBundle(map[string]any{"com.apple.flat": map[string]any{"Label": "x"}}, penv); err == nil {
		t.Errorf("expected error for unrecognized LaunchDaemons key shape")
	}
	// Non-empty bundle that produces zero jobs (e.g. only angels) must fail rather than silently returning empty.
	if _, _, err := parseLaunchdBundle(map[string]any{
		"/System/Library/LaunchAngels/com.apple.only.plist": map[string]any{"Label": "only"},
	}, penv); err == nil {
		t.Errorf("expected error when non-empty LaunchDaemons yields zero jobs")
	}
}

func askLaunchdDictionary(t *testing.T, p *Process, routine uint32, req *xpcDictionary) *xpcDictionary {
	t.Helper()
	replyPort := p.newReceive()
	body, _ := xpcEncode(req)
	raw := append(header(0x1513, uint32(24+len(body)), replyPort.name, 0x40000000|routine), body...)
	msg := message{bits: 0x1513, local: replyPort.name, id: 0x40000000 | routine}
	if !p.m.launchd(p, msg, raw) {
		t.Fatalf("launchd routine %d returned false for %v", routine, req)
	}
	if len(replyPort.queue) != 1 {
		t.Fatalf("expected 1 reply message, got %d", len(replyPort.queue))
	}
	ports, payload, ok := xpcBody(le.Uint32(replyPort.queue[0].data), replyPort.queue[0].data)
	if !ok {
		t.Fatalf("invalid reply xpc body")
	}
	rep, err := xpcDecode(payload, ports)
	if err != nil {
		t.Fatalf("xpcDecode reply: %v", err)
	}
	return rep
}

func TestLaunchdRoutineServiceAttrs(t *testing.T) {
	p := newProcess(t)
	ask := func(req *xpcDictionary) *xpcDictionary {
		return askLaunchdDictionary(t, p, routineServiceAttrs, req)
	}

	// Missing pid, uint64 pid, or pid 0 -> EINVAL (22).
	for name, req := range map[string]*xpcDictionary{
		"missing": (&xpcDictionary{}),
		"zero":    (&xpcDictionary{}).set("pid", int64(0)),
		"uint64":  (&xpcDictionary{}).set("pid", uint64(p.pid)),
	} {
		rep := ask(req)
		if got, _ := rep.values["error"].(int64); got != eINVAL {
			t.Errorf("%s: error = %v, want %d", name, rep.values["error"], eINVAL)
		}
	}

	// Non-job self pid, launchd pid 1, bogus pid, negative pid, and truncated >32-bit pid -> 113.
	for name, pid := range map[string]int64{
		"self":      int64(p.pid),
		"launchd":   1,
		"bogus":     999999,
		"negative":  -1,
		"high-bits": (int64(1) << 32) | int64(p.pid),
	} {
		rep := ask((&xpcDictionary{}).set("pid", pid))
		if got, _ := rep.values["error"].(int64); got != 113 {
			t.Errorf("%s (pid %d): error = %v, want 113", name, pid, rep.values["error"])
		}
	}
}

func TestHostSpecialPortsExtraction(t *testing.T) {
	daemons := map[string]*launchdJob{
		"com.apple.unfreed": {
			Label: "com.apple.fairplayd",
			MachServices: map[string]any{
				"com.apple.unfreed":     map[string]any{"HostSpecialPort": uint64(17)},
				"com.apple.arcade.fpsd": map[string]any{"HostSpecialPort": int64(31)},
				"com.apple.badlow":      map[string]any{"HostSpecialPort": uint64(4)},
				"com.apple.badhigh":     map[string]any{"HostSpecialPort": uint64(99)},
				"com.apple.fairplayd":   true,
			},
		},
		"com.apple.arcade.fpsd": {
			Label: "com.apple.fairplayd",
			MachServices: map[string]any{
				"com.apple.unfreed":     map[string]any{"HostSpecialPort": uint64(17)},
				"com.apple.arcade.fpsd": map[string]any{"HostSpecialPort": int64(31)},
			},
		},
		"com.apple.badlow": {
			Label:        "com.apple.badlow",
			MachServices: map[string]any{"com.apple.badlow": map[string]any{"HostSpecialPort": uint64(4)}},
		},
		"com.apple.badhigh": {
			Label:        "com.apple.badhigh",
			MachServices: map[string]any{"com.apple.badhigh": map[string]any{"HostSpecialPort": uint64(99)}},
		},
	}
	got := hostSpecialPorts(daemons)
	if got[17] != "com.apple.unfreed" {
		t.Errorf("port 17 = %q, want com.apple.unfreed", got[17])
	}
	if got[31] != "com.apple.arcade.fpsd" {
		t.Errorf("port 31 = %q, want com.apple.arcade.fpsd", got[31])
	}
	if len(got) != 2 {
		t.Errorf("len(hostSpecialPorts) = %d, want 2", len(got))
	}
}

// A job's monitor that asks to be told again (routine 1002) is answered by nothing: launchd
// keeps the right to send once, and has no more rights to send to the port, which it has one
// to since it made it (routine 1001), than it had.
func TestLaunchdJobMonitorAgain(t *testing.T) {
	p := newProcess(t)
	p.entitlements = "<plist><dict><key>com.apple.private.xpc.launchd.job-manager</key><true/></dict></plist>"
	handle := p.m.jobHandle(p)
	monitor := p.newReceive()
	monitor.onces++
	monitor.sends++ // launchd's own, of routine 1001
	once := p.newPort()
	p.names[once] = &right{port: monitor, once: true}
	send := func(id uint32, req *xpcDictionary) bool {
		body, rights := xpcEncode(req)
		descriptors := le32(uint32(len(rights)))
		for _, r := range rights {
			disposition := byte(makeSend)
			if r.kind == xpcSendOnce {
				disposition = moveSendOnce
			}
			descriptors = append(descriptors, portDescriptor(r.name, disposition)...)
		}
		bits := uint32(0x80000013)
		raw := append(header(bits, uint32(24+len(descriptors)+len(body)), 0, id), append(descriptors, body...)...)
		return p.m.launchd(p, message{bits: bits, id: id}, raw)
	}
	request := (&xpcDictionary{}).set("client-reply-port", xpcPort{xpcSendOnce, once}).
		set("job-handle", handle).set("client-port", xpcPort{xpcSend, monitor.name})
	if !send(0x10000000|routineJobMonitorAgain, request) {
		t.Fatal("launchd had no answer to routine 1002")
	}
	if len(monitor.queue) != 0 || p.names[once] != nil || monitor.sends != 1 {
		t.Fatalf("after routine 1002: %d messages, the right to send once %v, %d rights to send", len(monitor.queue), p.names[once], monitor.sends)
	}
	if list := p.m.jobMonitors[p]; len(list) != 1 || list[0] != monitor {
		t.Fatalf("the job's monitors are %v", list)
	}
	// Of a job that is gone it is told so, by the right it gave.
	monitor.onces++
	again := p.newPort()
	p.names[again] = &right{port: monitor, once: true}
	delete(p.m.jobHandles, p)
	if !send(0x10000000|routineJobMonitorAgain, (&xpcDictionary{}).set("client-reply-port", xpcPort{xpcSendOnce, again}).
		set("job-handle", handle).set("client-port", xpcPort{xpcSend, monitor.name})) || len(monitor.queue) != 1 || len(p.m.jobMonitors[p]) != 1 {
		t.Fatalf("of a job that is gone: %d messages", len(monitor.queue))
	}
}

// An app extension a manager of processes submits is a job of its host's domain: the same job
// when it is submitted again, an instance of it by a UUID, and nothing to one that does not
// hold the entitlement.
func TestLaunchdExtensionJobs(t *testing.T) {
	p := newProcess(t)
	path := "/Applications/Some.app/Contents/PlugIns/Widget.appex/Contents/MacOS/Widget"
	asked := 0
	p.m.cfg.Extension = func(at string, service *xpcDictionary) (*Guest, string, error) {
		asked++
		if at != path || service.string("ServiceType") != "Application" {
			return nil, "another extension", nil
		}
		job := &launchdJob{Label: "com.example.widget", Program: at, agent: true, xpcService: true, ext: &extensionBundle{kind: 512, priority: 30}}
		return &Guest{Executable: at, Services: []string{"com.example.widget"}, instances: true, Job: &Job{Label: job.Label, Agent: true, plist: job}}, "", nil
	}
	send := func(routine uint32, req *xpcDictionary) bool {
		body, _ := xpcEncode(req)
		bits := uint32(0x13)
		id := 0x40000000 | routine
		return p.m.launchd(p, message{bits: bits, id: id}, append(header(bits, uint32(24+len(body)), 0, id), body...))
	}
	submit := func() *xpcDictionary {
		return (&xpcDictionary{}).set("handle", uint64(p.pid)).set("type", uint64(5)).set("path", path).
			set("overlay", (&xpcDictionary{}).set("XPCService", (&xpcDictionary{}).set("ServiceType", "Application")).set("CFBundlePackageType", "XPC!"))
	}
	if !send(routineJobSubmitExt, submit()) || asked != 0 || len(p.m.extensions) != 0 {
		t.Fatalf("without the entitlement: asked %d times, %d jobs", asked, len(p.m.extensions))
	}
	p.entitlements = "<plist><dict><key>com.apple.private.xpc.launchd.job-manager</key><true/></dict></plist>"
	for range 2 {
		if !send(routineJobSubmitExt, submit()) {
			t.Fatal("launchd had no answer to routine 1007")
		}
	}
	if len(p.m.extensions) != 1 {
		t.Fatalf("an extension submitted twice is %d jobs", len(p.m.extensions))
	}
	// A PlugInKit extension's submission has RunningBoard {Managed: true} beside its service.
	plugin := submit()
	plugin.values["overlay"].(*xpcDictionary).set("RunningBoard", (&xpcDictionary{}).set("Managed", true))
	if !send(routineJobSubmitExt, plugin) || len(p.m.extensions) != 1 {
		t.Fatalf("a PlugInKit extension's submission is not the job: %d jobs", len(p.m.extensions))
	}
	var job *extensionJob
	for _, e := range p.m.extensions {
		job = e
	}
	if job.host != p || job.of != nil || job.guest.Job.Label != "com.example.widget" {
		t.Fatalf("the job is %+v", job)
	}
	id := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	instance := (&xpcDictionary{}).set("job-handle", job.handle).set("instance-uuid", xpcUUIDValue(id)).set("sandbox-profile", "application")
	if !send(routineJobInstance, instance) || len(p.m.extensions) != 2 {
		t.Fatalf("after routine 1010 there are %d jobs", len(p.m.extensions))
	}
	for _, e := range p.m.extensions {
		if e != job && (e.of != job || string(e.instance) != string(id) || e.host != p) {
			t.Fatalf("the instance is %+v", e)
		}
	}
}

// An app a manager of processes gives launchd whole is a job of the user's at the screen, made
// from what the manager says of it and started; what launchd says of it is for the manager
// alone.
func TestLaunchdSubmittedApp(t *testing.T) {
	p := newProcess(t)
	p.m.user.uid = 501
	program := "/System/Applications/Some.app/Contents/MacOS/Some"
	more := (&xpcDictionary{}).set("RunningBoard", (&xpcDictionary{}).set("RunningBoardLaunched", true))
	plist := (&xpcDictionary{}).set("Label", "application.com.example.some.1.2").set("Program", program).set("_AdditionalProperties", more)
	asked := 0
	job := &launchdJob{Label: "application.com.example.some.1.2", Program: program, agent: true, submitted: plist}
	p.m.cfg.Submitted = func(said *xpcDictionary) (*Guest, string, error) {
		asked++
		if said.string("Label") != job.Label {
			return nil, "another app", nil
		}
		return &Guest{Executable: program, Job: &Job{Label: job.Label, Agent: true, plist: job}}, "", nil
	}
	send := func(req *xpcDictionary) bool {
		body, _ := xpcEncode(req)
		bits := uint32(0x13)
		id := uint32(0x40000000 | routineJobSubmit)
		return p.m.launchd(p, message{bits: bits, id: id}, append(header(bits, uint32(24+len(body)), 0, id), body...))
	}
	submit := (&xpcDictionary{}).set("handle", uint64(501)).set("type", uint64(8)).set("monitor", false).set("plist", plist)
	if !send(submit) || asked != 0 || len(p.m.deferred) != 0 {
		t.Fatalf("without the entitlement: asked %d times, %d starts", asked, len(p.m.deferred))
	}
	p.entitlements = "<plist><dict><key>com.apple.private.xpc.launchd.job-manager</key><string>com.apple.runningboard</string></dict></plist>"
	if !send(submit) || asked != 1 || len(p.m.deferred) != 1 {
		t.Fatalf("with the entitlement: asked %d times, %d starts", asked, len(p.m.deferred))
	}

	app := siblingProcess(t, p, 501)
	app.plist = &Job{Label: job.Label, Agent: true, plist: job}
	if attrs, _ := p.m.jobAttrs(app, app); attrs != nil {
		t.Fatalf("one that is not the manager is told %v", attrs)
	}
	attrs, why := p.m.jobAttrs(app, p)
	if attrs == nil {
		t.Fatalf("the manager is told nothing: %s", why)
	}
	if attrs.string("label") != job.Label || attrs.string("program") != program || attrs.uint("process-type") != 256 ||
		attrs.values["jp-priority"] != int64(100) || attrs.values["additional-properties"] != more || attrs.uint("service-type") != 4 || attrs.values["path"] != nil {
		t.Fatalf("the manager is told %v", attrs)
	}
}

// A job's coalitions once its process has ended, as measured of a virtual Mac's launchd (macOS
// 27.3): an agent's are there with no process, and are the ones it is in when it runs again; an
// app's of what it uses is there, and the other is not; an extension's own is there while its
// host is; and an app's job is one its manager can still ask of, and take away.
func TestLaunchdEndedJobs(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		start := func(job *launchdJob, client *Process, instance string) *Process {
			q := siblingProcess(t, p, 501)
			q.plist, q.appClient, q.appInstance = &Job{Label: job.Label, Agent: true, plist: job}, client, instance
			q.coalitions = m.jobCoalitions(q, &Guest{Job: q.plist, client: client, instance: instance})
			return q
		}
		said := func(cid uint64) string {
			r := askLaunchdDictionary(t, p, routineCoalitionInfo, (&xpcDictionary{}).set("type", uint64(1)).set("handle", uint64(0)).set("cid", cid))
			return fmt.Sprint(r.values["error"], r.values["leader-pid"], r.values["name"])
		}
		check := func(what string, q *Process, first, second string) {
			t.Helper()
			if got := said(q.coalitions[0]); got != first {
				t.Errorf("%s: the first is %s, want %s", what, got, first)
			}
			if got := said(q.coalitions[1]); got != second {
				t.Errorf("%s: the second is %s, want %s", what, got, second)
			}
		}
		runs := func(q *Process, label string) string { return fmt.Sprint(nil, int64(q.pid), label) }
		ended := func(label string) string { return fmt.Sprint(nil, int64(-1), label) }
		none := fmt.Sprint(int64(eSRCH), nil, nil)

		agent := &launchdJob{Label: "test.agent", agent: true}
		a := start(agent, nil, "")
		check("an agent", a, runs(a, "test.agent"), runs(a, "test.agent"))
		a.exited = true
		check("an ended agent", a, ended("test.agent"), ended("test.agent"))
		again := start(agent, nil, "")
		if again.coalitions != a.coalitions || m.coalitions != 2 { // and none was made that nothing is in
			t.Errorf("an agent started again is in %v, was in %v", again.coalitions, a.coalitions)
		}
		check("an agent started again", a, runs(again, "test.agent"), runs(again, "test.agent"))

		app := &launchdJob{Label: "application.test", agent: true, submitted: &xpcDictionary{}}
		b := start(app, nil, "")
		bundle := start(&launchdJob{Label: "test.bundle", agent: true, xpcService: true, application: true}, b, "")
		if bundle.coalitions != b.coalitions {
			t.Errorf("an app's service bundle is in %v, the app in %v", bundle.coalitions, b.coalitions)
		}
		ext := start(&launchdJob{Label: "test.ext", agent: true, xpcService: true, ext: &extensionBundle{}}, b, " 0102030405060708090a0b0c0d0e0f10")
		check("an extension", ext, runs(ext, "test.ext.01020304-0506-0708-090A-0B0C0D0E0F10"), runs(b, "application.test"))
		ext.exited = true
		check("an ended extension", ext, ended("test.ext.01020304-0506-0708-090A-0B0C0D0E0F10"), runs(b, "application.test"))
		b.exited = true
		check("an ended app, a service of whose runs", b, ended("application.test"), ended("application.test"))
		bundle.exited = true
		check("an ended app", b, ended("application.test"), none)
		check("an ended host's extension", ext, none, none)
		made := m.coalitions
		if c := start(app, nil, ""); c.coalitions != [2]uint64{b.coalitions[0], 4 + made + 1} || m.coalitions != made+1 {
			t.Errorf("an app opened again is in %v, was in %v", c.coalitions, b.coalitions)
		} else {
			c.exited = true
		}

		handle := (&xpcDictionary{}).set("job-handle", m.jobHandle(b))
		restarted := (&xpcDictionary{}).set("coalition-id", again.coalitions[1])
		coalition := (&xpcDictionary{}).set("coalition-id", b.coalitions[1])
		for _, routine := range []uint32{routineJobRemove, routineJobsOfCoalition} {
			if got := askLaunchdDictionary(t, p, routine, handle).values["error"]; got != int64(144) {
				t.Errorf("routine %d without the entitlement: %v", routine, got)
			}
		}
		p.entitlements = "<plist><dict><key>com.apple.private.xpc.launchd.job-manager</key><string>com.apple.runningboard</string></dict></plist>"
		if got, _ := askLaunchdDictionary(t, p, routineJobsOfCoalition, coalition).values["handles"].([]any); got == nil || len(got) != 0 {
			t.Errorf("the jobs an ended app left are %v", got)
		}
		if got, _ := askLaunchdDictionary(t, p, routineJobsOfCoalition, restarted).values["handles"].([]any); got == nil || len(got) != 0 {
			t.Errorf("the jobs of an agent started again are %v", got)
		}
		if got, _ := askLaunchdDictionary(t, p, routineJobsOfCoalition, &xpcDictionary{}).values["handles"].([]any); got == nil || len(got) != 0 {
			t.Errorf("the jobs of no coalition are %v", got)
		}
		stops := func(what string, routine uint32, request *xpcDictionary) {
			t.Helper()
			survey, missing := p.survey, len(p.missing)
			p.survey = true
			body, _ := xpcEncode(request)
			reply := p.newReceive()
			raw := append(header(0x1513, uint32(24+len(body)), reply.name, 0x40000000|routine), body...)
			if p.m.launchd(p, message{bits: 0x1513, local: reply.name, id: 0x40000000 | routine}, raw) || len(p.missing) == missing {
				t.Errorf("%s did not stop", what)
			}
			p.survey, p.missing = survey, p.missing[:missing]
		}
		bundle.exited = false
		stops("the jobs of an ended app, one of which runs yet", routineJobsOfCoalition, coalition)
		bundle.exited = true

		// Of an agent that ran twice and has ended, what is said is of the last time.
		m.labelHandles = map[string]xpcUUIDValue{"test.agent": newJobHandle()}
		idle := (&xpcDictionary{}).set("job-handle", m.jobHandle(a))
		if m.jobHandle(again) != m.jobHandle(a) {
			t.Error("an agent started again has another handle")
		}
		again.exited, a.endSignal = true, sigKill
		for range 20 {
			if r := askLaunchdDictionary(t, p, routineJobOfHandle, idle); r.values["wait4-status"] != int64(0) || r.uint("os-reason-ns") != 0 {
				t.Fatalf("an agent that ran twice is said to have ended as %v", r)
			}
		}
		stops("the attributes of an agent that does not run, asked with more", routineJobAttrs, (&xpcDictionary{}).set("job-handle", m.jobHandle(a)).set("more", uint64(1)))
		b.plist.Program = "/Applications/Test.app/Contents/MacOS/Test"
		if r := askLaunchdDictionary(t, p, routineJobOfHandle, handle); r.uint("job-state") != 3 || r.values["wait4-status"] != int64(0) || r.values["pid"] != nil || r.values["monitor"] == nil || len(m.jobMonitors[b]) != 1 {
			t.Errorf("an ended app's job is %v, with %d monitors", r, len(m.jobMonitors[b]))
		}
		if attrs, _ := askLaunchdDictionary(t, p, routineJobAttrs, handle).values["attrs"].(*xpcDictionary); attrs == nil || attrs.string("label") != "application.test" {
			t.Errorf("an ended app's job is %v", attrs)
		}
		if r := askLaunchdDictionary(t, p, routineJobRemove, handle); r.values["error"] != nil {
			t.Errorf("an ended app's job removed: %v", r)
		}
		for _, routine := range []uint32{routineJobRemove, routineJobAttrs} {
			if got := askLaunchdDictionary(t, p, routine, handle).values["error"]; got != int64(eSRCH) {
				t.Errorf("routine %d of a job removed: %v", routine, got)
			}
			if got := askLaunchdDictionary(t, p, routine, &xpcDictionary{}).values["error"]; got != int64(eINVAL) {
				t.Errorf("routine %d of no handle: %v", routine, got)
			}
		}
	})
}

// An extension's telling launchd it is up (routine 716), asked by a process that is none: a
// daemon or an agent of a plist's is told 137, as an app's own service is, and a program launchd
// did not start 135, each time, as measured of a daemon and an agent of ours (macOS 27.2).
func TestLaunchdExtensionLiveOfNoExtension(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		ask := func() any {
			return askLaunchdDictionary(t, p, routineExtensionLive, (&xpcDictionary{}).set("type", uint64(5)).set("handle", uint64(p.pid)).set("self", true)).values["error"]
		}
		if got := ask(); got != int64(135) {
			t.Errorf("a program: %v", got)
		}
		for _, agent := range []bool{true, false} {
			p.plist = &Job{Label: "test.job", Agent: agent, plist: &launchdJob{Label: "test.job"}}
			for range 2 {
				if got := ask(); got != int64(137) {
					t.Errorf("a plist's job (agent %v): %v", agent, got)
				}
			}
		}
	})
}

// iOS 15's launchd.plist has cryptexd under #IfVariant AllowsSecurityResearch and
// AllowsInternalSecurityPolicies, both false on a customer machine (macOS 27.3).
func TestCustomerVariantSecurityResearch(t *testing.T) {
	penv := plistEnv{variant: customerVariant}
	for _, name := range []string{"AllowsSecurityResearch", "AllowsInternalSecurityPolicies"} {
		got, err := resolvePlist(map[string]any{"#IfVariant": name, "#Then": "research", "#Else": "customer"}, penv)
		if err != nil || got != "customer" {
			t.Errorf("%s: got %v, %v; want customer", name, got, err)
		}
	}
	if _, err := resolvePlist(map[string]any{"#IfVariant": "IsSomethingElse", "#Then": true}, penv); err == nil {
		t.Error("a variant that was not measured was evaluated")
	}
}
