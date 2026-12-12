package emulator

import "testing"

// A service bundle of the type Application that joins its client's session
// (JoinExistingSession) is one a process finds, marked so; one that says the key is false, or
// that is everyone's, is left out as before.
func TestServiceBundleJoinsSession(t *testing.T) {
	bundle := func(name, kind string, join any) map[string]any {
		return map[string]any{"_executablePath": "/F.framework/XPCServices/" + name + ".xpc/Contents/MacOS/" + name,
			"_infoPlist": map[string]any{"CFBundleIdentifier": name, "XPCService": map[string]any{"ServiceType": kind, "JoinExistingSession": join}}}
	}
	tree := map[string]any{"/F.framework/F": map[string]any{"_serviceBundles": []any{
		bundle("test.joins", "Application", true), bundle("test.says-no", "Application", false), bundle("test.everyones", "User", true)}}}
	daemons, agents, apps := map[string]*launchdJob{}, map[string]*launchdJob{}, map[string]map[string]*launchdJob{}
	serviceBundles(tree, daemons, agents, apps)
	of := apps["/F.framework/F"]
	if job := of["test.joins"]; job == nil || !job.joins {
		t.Errorf("the bundle that joins its client's session: %+v", job)
	}
	if of["test.says-no"] != nil || agents["test.everyones"] != nil || len(daemons) != 0 {
		t.Errorf("bundles not measured are offered: %v %v %v", of, agents, daemons)
	}
}
