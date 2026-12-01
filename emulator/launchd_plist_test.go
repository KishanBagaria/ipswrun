package emulator

import (
	"slices"
	"testing"
)

func TestResolvePlistAndParseLaunchdJob(t *testing.T) {
	flags := map[string]bool{
		"Security/SeparateUserKeychain":  false,
		"UserManagement/SystemSessionD2": false,
		"Demo/EnableService":             true,
	}
	enabled := func(spec string) bool { return flags[spec] }

	// Modeled after iOS 27.2.1 com.apple.securityd.plist and com.apple.mobilegestalt.xpc.plist.
	raw := map[string]any{
		"Label":            "com.apple.securityd",
		"ProgramArguments": []any{"/usr/libexec/securityd"},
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
			"#IfFeatureFlagDisabled": "Demo/EnableService",
			"#Then":                  true,
			"#Else":                  false,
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
			"FOO": "bar",
			"COND": map[string]any{
				"#IfFeatureFlagEnabled": "Demo/EnableService",
				"#Then":                 "yes",
			},
		},
	}

	job := parseLaunchdJob(raw, false, enabled)
	if job == nil {
		t.Fatal("parseLaunchdJob returned nil")
	}
	if job.Label != "com.apple.securityd" {
		t.Errorf("Label = %q", job.Label)
	}
	if job.UserName != "_securityd" {
		t.Errorf("UserName = %q, want _securityd", job.UserName)
	}
	if job.LimitLoadToSessionType != nil {
		t.Errorf("LimitLoadToSessionType = %v, want nil", job.LimitLoadToSessionType)
	}
	if !slices.Equal(job.ProgramArguments, []string{"/usr/libexec/securityd"}) {
		t.Errorf("ProgramArguments = %v", job.ProgramArguments)
	}
	if job.EnvironmentVariables["FOO"] != "bar" || job.EnvironmentVariables["COND"] != "yes" {
		t.Errorf("EnvironmentVariables = %v", job.EnvironmentVariables)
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

	// Flip flags: UserName takes #Else ("mobile"), LimitLoadToSessionType takes "System", Disabled becomes true -> nil.
	flags["Security/SeparateUserKeychain"] = true
	flags["UserManagement/SystemSessionD2"] = true
	job2 := parseLaunchdJob(raw, false, enabled)
	if job2 == nil {
		t.Fatal("parseLaunchdJob returned nil with flipped user/session flags")
	}
	if job2.UserName != "mobile" {
		t.Errorf("UserName = %q, want mobile", job2.UserName)
	}
	if !isSystemSession(job2.LimitLoadToSessionType) {
		t.Errorf("LimitLoadToSessionType = %v, want System", job2.LimitLoadToSessionType)
	}

	flags["Demo/EnableService"] = false
	if job3 := parseLaunchdJob(raw, false, enabled); job3 != nil {
		t.Errorf("expected nil for conditionally disabled job, got %+v", job3)
	}
}

func TestParseLaunchdBundle(t *testing.T) {
	ld := map[string]any{
		"/System/Library/LaunchDaemons/com.apple.d.plist": map[string]any{
			"Label":        "com.apple.d",
			"Program":      "/usr/libexec/d",
			"MachServices": map[string]any{"com.apple.d": true, "com.apple.disabled": false},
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
	}
	daemons, agents := parseLaunchdBundle(ld, func(string) bool { return false })
	if daemons["com.apple.d"] == nil || daemons["com.apple.d"].agent {
		t.Errorf("expected daemon com.apple.d (agent=false), got %+v", daemons["com.apple.d"])
	}
	if daemons["com.apple.disabled"] != nil {
		t.Errorf("explicitly false MachService should not be registered")
	}
	if agents["com.apple.a"] == nil || !agents["com.apple.a"].agent {
		t.Errorf("expected agent com.apple.a (agent=true), got %+v", agents["com.apple.a"])
	}
	if agents["com.apple.ca"] == nil || !agents["com.apple.ca"].agent {
		t.Errorf("expected cryptex agent com.apple.ca (agent=true), got %+v", agents["com.apple.ca"])
	}
	if daemons["com.apple.a"] != nil || daemons["com.apple.angel"] != nil || agents["com.apple.angel"] != nil {
		t.Errorf("agents/angels misclassified: daemons=%v agents=%v", daemons, agents)
	}
}
