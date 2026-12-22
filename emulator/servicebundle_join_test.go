package emulator

import "testing"

// A service bundle of the type Application that joins its client's session
// (JoinExistingSession) is marked so. False requests a private session.
func TestServiceBundleJoinsSession(t *testing.T) {
	bundle := func(name, kind string, join any) map[string]any {
		return map[string]any{"_executablePath": "/F.framework/XPCServices/" + name + ".xpc/Contents/MacOS/" + name,
			"_infoPlist": map[string]any{"CFBundleIdentifier": name, "XPCService": map[string]any{"ServiceType": kind, "JoinExistingSession": join}}}
	}
	tree := map[string]any{"/F.framework/F": map[string]any{"_serviceBundles": []any{
		bundle("test.joins", "Application", true), bundle("test.says-no", "Application", false), bundle("test.invalid", "Application", "false"), bundle("test.everyones", "User", true), bundle("test.systems", "System", false)}}}
	daemons, agents, apps := map[string]*launchdJob{}, map[string]*launchdJob{}, map[string]map[string]*launchdJob{}
	serviceBundles(tree, plistEnv{}, daemons, agents, apps)
	of := apps["/F.framework/F"]
	if job := of["test.joins"]; job == nil || !job.joins {
		t.Errorf("the bundle that joins its client's session: %+v", job)
	}
	if job := of["test.says-no"]; job == nil || job.joins {
		t.Errorf("explicit private session: %+v", job)
	}
	if job := agents["test.everyones"]; job == nil || job.joins || job.application {
		t.Errorf("a user's bundle that joins: %+v", job)
	}
	if of["test.invalid"] != nil || len(daemons) != 0 {
		t.Errorf("bundles not measured are offered: %v %v %v", of, agents, daemons)
	}
}

func TestServiceBundleDefaultType(t *testing.T) {
	const image = "/F.framework/F"
	bundle := func(name string, service any) any {
		info := map[string]any{"CFBundleIdentifier": name}
		if service != nil {
			info["XPCService"] = service
		}
		return map[string]any{"_executablePath": "/F.framework/XPCServices/" + name + ".xpc/" + name, "_infoPlist": info}
	}
	tree := map[string]any{image: map[string]any{"_serviceBundles": []any{
		bundle("empty", map[string]any{}),
		bundle("joining", map[string]any{"JoinExistingSession": true}),
		bundle("absent", nil),
		bundle("malformed", "Application"),
		bundle("empty-kind", map[string]any{"ServiceType": ""}),
		bundle("bad-kind", map[string]any{"ServiceType": true}),
		bundle("unknown", map[string]any{"Unrecognized": true}),
	}}}
	daemons, agents, apps := map[string]*launchdJob{}, map[string]*launchdJob{}, map[string]map[string]*launchdJob{}
	serviceBundles(tree, plistEnv{}, daemons, agents, apps)
	if len(daemons) != 0 || len(agents) != 0 || len(apps) != 1 || len(apps[image]) != 2 {
		t.Fatalf("unexpected service visibility: %v %v %v", daemons, agents, apps)
	}
	for _, name := range []string{"empty", "joining"} {
		job := apps[image][name]
		if job == nil || !job.application || !job.agent || job.joins != (name == "joining") {
			t.Fatalf("default application service %s: %+v", name, job)
		}
		if _, present := job.service["ServiceType"]; present {
			t.Errorf("added ServiceType to %s's original XPCService dictionary", name)
		}
	}
}

// WebKit's bundles, which RunningBoard manages and is told of, of an app's kind, laid out with
// high-bit ASLR, are offered; another kind of process, or such keys of a user's bundle, are not.
func TestServiceBundleWebKitKeys(t *testing.T) {
	const image = "/F.framework/F"
	bundle := func(name, kind string, service map[string]any) any {
		service["ServiceType"] = kind
		return map[string]any{"_executablePath": "/F.framework/XPCServices/" + name + ".xpc/Contents/MacOS/" + name,
			"_infoPlist": map[string]any{"CFBundleIdentifier": name, "XPCService": service}}
	}
	managed := map[string]any{"RunningBoard": map[string]any{"Managed": true, "Reported": true}}
	tree := map[string]any{image: map[string]any{"_serviceBundles": []any{
		bundle("web", "Application", map[string]any{"_ProcessType": "App", "_HighBitsASLR": true, "_AdditionalProperties": managed, "_MultipleInstances": true}),
		bundle("other-kind", "Application", map[string]any{"_ProcessType": "AppNonUI"}),
		bundle("users", "User", map[string]any{"_ProcessType": "App"}),
		bundle("low-bits", "Application", map[string]any{"_HighBitsASLR": false}),
	}}}
	daemons, agents, apps := map[string]*launchdJob{}, map[string]*launchdJob{}, map[string]map[string]*launchdJob{}
	serviceBundles(tree, plistEnv{}, daemons, agents, apps)
	if job := apps[image]["web"]; job == nil || !job.instances {
		t.Errorf("WebKit's kind of bundle: %+v", job)
	}
	if len(apps[image]) != 1 || len(agents) != 0 || len(daemons) != 0 {
		t.Errorf("bundles not measured are offered: %v %v %v", apps, agents, daemons)
	}
}

// A user's bundle that joins the login's session, and one whose account hangs on a feature flag
// that is off, are the user's as any other; one that has an account, or that is of another kind
// and joins the login's session, is not measured and is left out.
func TestServiceBundleSessionAndAccount(t *testing.T) {
	bundle := func(name, kind, key string, value any) any {
		return map[string]any{"_executablePath": "/F.framework/XPCServices/" + name + ".xpc/Contents/MacOS/" + name,
			"_infoPlist": map[string]any{"CFBundleIdentifier": name, "XPCService": map[string]any{"ServiceType": kind, key: value}}}
	}
	when := func(flag string) any { return map[string]any{"#IfFeatureFlagEnabled": flag, "#Then": "mobile"} }
	tree := map[string]any{"/F.framework/F": map[string]any{"_serviceBundles": []any{
		bundle("gui", "User", "_JoinGUISession", true), bundle("gui.false", "User", "_JoinGUISession", false),
		bundle("gui.system", "System", "_JoinGUISession", true), bundle("gui.app", "Application", "_JoinGUISession", true),
		bundle("role.off", "User", "_RoleAccount", when("Test/Off")), bundle("role.on", "User", "_RoleAccount", when("Test/On")),
		bundle("role.always", "User", "_RoleAccount", "root")}}}
	env := plistEnv{flag: func(name string) (bool, error) { return name == "Test/On", nil }}
	daemons, agents, apps := map[string]*launchdJob{}, map[string]*launchdJob{}, map[string]map[string]*launchdJob{}
	serviceBundles(tree, env, daemons, agents, apps)
	if len(agents) != 2 || agents["gui"] == nil || agents["role.off"] == nil || len(daemons) != 0 || len(apps) != 0 {
		t.Errorf("offered: %v %v %v", agents, daemons, apps)
	}
}
