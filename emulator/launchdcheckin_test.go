package emulator

import (
	"slices"
	"testing"
)

func TestLaunchdLoadRestrictions(t *testing.T) {
	env := plistEnv{model: "Example1,1", variant: customerVariant}
	model := func(names ...any) any { return map[string]any{"model": names} }
	for _, tc := range []struct {
		key   string
		value any
		load  bool
	}{
		{"LimitLoadToHardware", model("Other", env.model), true},
		{"LimitLoadToHardware", model("Other"), false},
		{"LimitLoadFromHardware", model(env.model), false},
		{"LimitLoadFromHardware", model("Other"), true},
		{"_LimitLoadToVariant", "IsDarwinOS", false},
		{"_LimitLoadFromVariant", "IsDarwinOS", true},
		{"_LimitLoadToVariant", []any{"IsDarwinOS", "HasFactoryContent"}, false},
		{"_LimitLoadToVariant", []any{"IsDarwinOS", "HasFullLogging"}, true},
		{"_LimitLoadToVariant", []any{"HasFullLogging", "IsDarwinOS"}, true},
	} {
		job, err := parseLaunchdJob(map[string]any{tc.key: tc.value}, true, env)
		if err != nil || (job != nil) != tc.load {
			t.Errorf("%s=%v: loaded %t, err %v", tc.key, tc.value, job != nil, err)
		}
	}
	if _, err := parseLaunchdJob(map[string]any{"_LimitLoadToVariant": "Unmeasured"}, true, env); err == nil {
		t.Error("accepted unknown variant")
	}
}

func TestLaunchdCheckInNames(t *testing.T) {
	plists := map[string]any{
		"/LaunchAgents/a.plist": map[string]any{
			"Label": "prelogin", "LimitLoadToSessionType": []any{"LoginWindow"},
			"MachServices": map[string]any{"prelogin": true, "shared": true},
		},
		"/LaunchAgents/b.plist": map[string]any{
			"Label": "login", "MachServices": map[string]any{
				"shared": true, "dictionary": map[string]any{}, "disabled": false, "string": "YES", "number": uint64(1),
			},
		},
	}
	_, agents, err := parseLaunchdBundle(plists, plistEnv{})
	if err != nil {
		t.Fatal(err)
	}
	if agents["prelogin"].reservesService(false) || !agents["shared"].reservesService(false) {
		t.Fatal("wrong session for login agent")
	}
	if names := agents["shared"].serviceNames(nil, agents); !slices.Equal(names, []string{"dictionary", "shared"}) || len(agents) != 3 {
		t.Errorf("unexpected names %v, index %v", names, agents)
	}
}

func TestOneShotStartupCheckIn(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		const name = "test.startup"
		job := &launchdJob{Label: name, agent: true, RunAtLoad: true, raw: map[string]any{"LaunchOnlyOnce": true}, MachServices: map[string]any{name: true}}
		m.cfg.ServiceOwner = func(string) (ServiceOwner, error) {
			if job.reservesService(false) {
				return Agents, nil
			}
			return NoJobs, nil
		}
		child := siblingProcess(t, p, m.user.uid)
		child.plist = &Job{Label: name, Agent: true, plist: job}
		child.demanded = true
		port := m.newServicePort()
		m.userServices[name] = &service{provider: child, demanded: true, port: port}
		check := func(want int64) {
			reply := &xpcDictionary{}
			m.checkInUnstarted(p, name, m.serviceIn(name, true), reply)
			got, _ := reply.values["error"].(int64)
			if got != want {
				t.Errorf("check-in error %d, want %d", got, want)
			}
		}
		check(1100)
		m.exit(child, "clean")
		if !port.dead || m.userServices[name] != nil || len(m.activationDue) != 0 {
			t.Fatal("one-shot port survived exit")
		}
		check(0)
		check(1103)
	})
}
