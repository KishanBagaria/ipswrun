package emulator

import (
	"testing"
	"time"
)

func TestJobLoadedDomains(t *testing.T) {
	m := &Machine{services: map[string]*service{"alias": {demanded: true}}}
	background := &Job{Agent: true, plist: &launchdJob{LimitLoadToSessionType: []any{"Background", "CryptexContainer"}}}
	m.cfg.jobsByLabel = func(label string, bundles bool) (*Job, *Job, error) {
		switch label {
		case "shared":
			return &Job{}, background, nil
		case "gui":
			return nil, &Job{Agent: true}, nil
		case "bundle":
			return nil, &Job{Agent: true, plist: &launchdJob{xpcService: bundles}}, nil
		case "login":
			return nil, &Job{Agent: true, Session: "LoginWindow"}, nil
		}
		return nil, nil, nil
	}
	p := &Process{initialDomain: bootstrapUser}
	for _, tc := range []struct {
		label             string
		system, user, gui bool
	}{
		{"shared", true, true, false},
		{"gui", false, false, true},
		{"login", false, false, false},
		{"bundle", false, true, false},
		{"alias", false, false, false},
	} {
		for domain, want := range map[uint64]bool{1: tc.system, 2: tc.user, 6: tc.gui, 7: tc.gui, 8: tc.gui} {
			if got := m.jobLoaded(p, domain, tc.label); got != want {
				t.Errorf("%s in domain %d loaded = %v, want %v", tc.label, domain, got, want)
			}
		}
	}
	p.plist = background
	if !m.jobLoaded(p, 7, "shared") || m.jobLoaded(p, 7, "gui") {
		t.Fatal("Background caller queried the GUI domain")
	}
}

func TestJobLoadedBetweenLegacyStarts(t *testing.T) {
	p := &Process{initialDomain: bootstrapUser}
	job := &Process{exited: true, plist: &Job{Label: "submitted", Agent: true, legacy: true}}
	m := &Machine{procs: []*Process{job}}
	if !m.jobLoaded(p, 7, "submitted") || m.jobLoaded(p, 1, "submitted") {
		t.Fatal("idle user registration lost or visible in System")
	}
	job.legacyKillAt = time.Unix(1, 0)
	if m.jobLoaded(p, 7, "submitted") {
		t.Fatal("removed registration still loaded")
	}
}
