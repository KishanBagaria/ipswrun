package emulator

import (
	"fmt"
	"strings"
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

func TestOtherJobEnabled(t *testing.T) {
	m := &Machine{services: map[string]*service{"alias": {demanded: true}}}
	m.cfg.jobsByLabel = func(label string, bundles bool) (*Job, *Job, error) {
		switch label {
		case "daemon":
			return &Job{}, nil, nil
		case "gui":
			return nil, &Job{Agent: true}, nil
		case "background":
			return nil, &Job{Agent: true, Session: "Background"}, nil
		}
		return nil, nil, nil
	}
	for _, tc := range []struct {
		user  bool
		want  map[string]bool
		match bool
	}{
		{false, map[string]bool{"daemon": true}, true},
		{false, map[string]bool{"daemon": false}, false},
		{false, map[string]bool{"gui": true, "alias": true}, false},
		{false, map[string]bool{"missing": false}, true},
		{true, map[string]bool{"daemon": true}, false},
		{true, map[string]bool{"daemon": true, "gui": true}, true},
		{true, map[string]bool{"background": true}, true},
	} {
		j := &pathJob{PathJob: PathJob{User: tc.user, OtherJobEnabled: tc.want}}
		if m.otherJobsHold(j) != tc.match {
			t.Errorf("user=%t labels=%v: want match %t", tc.user, tc.want, tc.match)
		}
	}
}

func TestOtherJobRegistration(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		const label = "test.watcher"
		starts := 0
		watch := PathJob{Label: label, User: true, OtherJobEnabled: map[string]bool{"other": true}, Start: func() (*Guest, error) {
			starts++
			return &Guest{Job: &Job{Label: label, Agent: true}, Executable: "/test"}, nil
		}}
		m.cfg.PathJobs = func() ([]PathJob, error) { return []PathJob{watch}, nil }
		m.loadPathJobs()
		if starts != 0 {
			t.Error("started without the target")
		}
		target := siblingProcess(t, p, m.user.uid)
		target.plist = &Job{Label: "other", Agent: true, legacy: true}
		j := m.pathJobs[0]
		j.afterDemand = true
		if m.conditionsHold(j) {
			t.Error("AfterInitialDemand did not delay the label condition")
		}
		j.Paths = map[string]bool{"/": true}
		if !m.conditionsHold(j) {
			t.Error("AfterInitialDemand blocked a matching path")
		}
		m.jobStarts = map[string]int{j.key(): 1}
		m.checkKeepAlive(m.otherJobsHold)
		m.checkKeepAlive(m.pathsHold)
		if starts != 1 || len(m.deferred) != 1 {
			t.Errorf("overlapping triggers: %d starts, %d deferred", starts, len(m.deferred))
		}
	})
}

func TestUserSession(t *testing.T) {
	p := newProcess(t)
	m := p.m
	if p.cache == nil || p.cache.Platform.Embedded() {
		t.Skip("needs a Mac's cache")
	}
	p.uid, m.user.uid = 0, 501
	ask := func(uid uint64, session string) *xpcDictionary {
		t.Helper()
		props := (&xpcDictionary{}).set("handle", uid).set("type", uint64(2)).set("session", session)
		req := (&xpcDictionary{}).set("handle", uint64(0)).set("flags", uint64(0)).set("type", uint64(1)).set("properties", props)
		reply := &xpcDictionary{}
		if !m.userSession(p, req, reply) {
			t.Fatalf("user %d in %s not answered", uid, session)
		}
		return reply
	}
	if r := ask(262, "Background"); len(r.keys) != 0 {
		t.Errorf("first: %v", r)
	}
	for _, again := range []struct {
		uid     uint64
		session string
	}{{262, "Background"}, {262, "Aqua"}, {501, "Background"}} {
		if r := ask(again.uid, again.session); r.values["error"] != int64(eALREADY) {
			t.Errorf("%v: %v", again, r)
		}
	}
	// A lookup in the domain made stops the run, whether or not its port was asked for.
	m.userBootstrap(262)
	var caught any
	func() {
		defer func() { caught = recover() }()
		m.userDomainError(p, (&xpcDictionary{}).set("handle", uint64(262)))
	}()
	if caught == nil || !strings.Contains(fmt.Sprint(caught), "routine 839") {
		t.Errorf("a lookup in the domain made: %v", caught)
	}
	p.uid = 501
	if r := ask(263, "Background"); r.values["error"] != int64(ePERM) {
		t.Errorf("not root: %v", r)
	}
}

func TestUserSessionShapes(t *testing.T) {
	p := newProcess(t)
	if p.cache == nil || p.cache.Platform.Embedded() {
		t.Skip("needs a Mac's cache")
	}
	p.uid = 0
	props := func() *xpcDictionary {
		return (&xpcDictionary{}).set("handle", uint64(262)).set("type", uint64(2)).set("session", "Background")
	}
	for name, req := range map[string]*xpcDictionary{
		"no properties":       (&xpcDictionary{}).set("handle", uint64(0)).set("flags", uint64(0)).set("type", uint64(1)).set("other", uint64(0)),
		"no flags":            (&xpcDictionary{}).set("handle", uint64(0)).set("other", uint64(0)).set("type", uint64(1)).set("properties", props()),
		"a user past 32 bits": (&xpcDictionary{}).set("handle", uint64(0)).set("flags", uint64(0)).set("type", uint64(1)).set("properties", props().set("handle", uint64(1<<32+262))),
	} {
		if p.m.userSession(p, req, &xpcDictionary{}) {
			t.Errorf("%s: answered", name)
		}
	}
}
