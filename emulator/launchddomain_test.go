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

// What launchd answers a signal for a job of the caller's session, and what was not measured.
func TestJobKill(t *testing.T) {
	const instance = "9E790677-AE35-462C-8A32-6BC25182A075"
	id := fmt.Sprintf(" %x", parseUUID(instance))
	agents := map[string]*Job{}
	for _, label := range []string{"runs", "idle", "ended", "many", "background"} {
		agents[label] = &Job{Label: label, Agent: true}
	}
	agents["background"].Session = "Background"
	client := &Process{}
	m := &Machine{procs: []*Process{
		{plist: agents["runs"]},
		{plist: agents["ended"], exited: true},
		{plist: agents["many"], appInstance: id},
		{plist: agents["background"]},
		{plist: &Job{Label: "client's", Agent: true, plist: &launchdJob{xpcService: true, application: true}}, appClient: client},
		{plist: &Job{Label: "app", Agent: true, plist: &launchdJob{submitted: &xpcDictionary{}}}},
	}}
	m.cfg.jobsByLabel = func(label string, bundles bool) (*Job, *Job, error) {
		if label == "daemon" {
			return &Job{}, nil, nil
		}
		return nil, agents[label], nil
	}
	const stops = -1
	aqua := &Process{uid: 501, initialDomain: bootstrapUser}
	for _, c := range []struct {
		who   string
		p     *Process
		label string
		want  int64
	}{
		{"a user", aqua, "runs", ePERM},
		{"a user", aqua, "idle", eSRCH},
		{"a user", aqua, "ended", eSRCH},
		{"a user", aqua, "many", eSRCH},
		{"a user", aqua, "many." + instance, ePERM},
		{"a user", aqua, "many." + strings.ToLower(instance), 113},
		{"a user", aqua, "idle." + instance, 113},
		{"a user", aqua, "background", 113},
		{"a user", aqua, "daemon", 113},
		{"a user", aqua, "client's", 113},
		{"a user", aqua, "none", 113},
		{"a user", aqua, "app", stops},
		{"an agent in Background", &Process{uid: 501, initialDomain: bootstrapUser, plist: agents["background"]}, "background", ePERM},
		{"an agent in Background", &Process{uid: 501, initialDomain: bootstrapUser, plist: agents["background"]}, "runs", 113},
		{"root in the session", &Process{initialDomain: bootstrapUser}, "none", 113},
		{"root in the session", &Process{initialDomain: bootstrapUser}, "runs", stops},
		{"a daemon", &Process{initialDomain: bootstrapSystem}, "none", stops},
		{"another user", &Process{uid: 55, initialDomain: bootstrapUser, domain: &userDomain{}}, "none", stops},
	} {
		got, known := m.jobKill(c.p, c.label)
		if !known {
			got = stops
		}
		if got != c.want {
			t.Errorf("%s, of %s: %d, want %d", c.who, c.label, got, c.want)
		}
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
	// One made in Background is the domain root's lookup makes, with its agents.
	if d := m.userDomains[262]; d == nil || d.uid != 262 || d.audit == 0 {
		t.Errorf("the Background domain made: %+v", d)
	}
	// One made in another session is not built: a lookup in it stops the run, whether or not
	// its port was asked for.
	if r := ask(264, "LoginWindow"); len(r.keys) != 0 {
		t.Errorf("another session: %v", r)
	}
	m.userBootstrap(264)
	var caught any
	func() {
		defer func() { caught = recover() }()
		m.userDomainError(p, (&xpcDictionary{}).set("handle", uint64(264)))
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

// TestOtherUserDomain holds launchd's domains of users other than the run's to what a macOS
// 27.3 virtual machine answers (tests/kernel/system/otheruser.c): root's lookup makes the domain,
// with the user's Background agents, and an agent there is started as that user.
func TestOtherUserDomain(t *testing.T) {
	p := newProcess(t)
	m := p.m
	if p.cache == nil || p.cache.Platform.Embedded() {
		t.Skip("needs a Mac's cache")
	}
	onMain(func() {
		p.uid, m.user.uid = 0, 501
		agent := func(label string, session any) *Guest {
			job := &launchdJob{Label: label, agent: true, LimitLoadToSessionType: session, MachServices: map[string]any{label: true}}
			return &Guest{Executable: "/test", Services: []string{label}, Job: &Job{Label: label, Agent: true, plist: job}}
		}
		m.cfg.Launch = func(name string, system bool) (*Guest, error) {
			switch {
			case name == "test.background" && !system:
				return agent(name, []any{"Aqua", "Background"}), nil
			case name == "test.aqua" && !system:
				return agent(name, nil), nil
			case name == "test.daemon":
				return &Guest{Executable: "/test", Root: true, Services: []string{name}, Job: &Job{Label: name, plist: &launchdJob{Label: name}}}, nil
			}
			return nil, nil
		}
		m.cfg.Passwd = func(bool) ([]byte, error) {
			return []byte("nobody:*:-2:-2::0:0:Unprivileged User:/var/empty:/usr/bin/false\n_test:*:4321:4322::0:0:Test:/var/empty:/usr/bin/false\n"), nil
		}
		if o, ok, err := m.userOwner(1<<32 - 2); err != nil || !ok || o != (Owner{1<<32 - 2, 1<<32 - 2}) {
			t.Errorf("nobody, written -2: %v %v %v", o, ok, err)
		}
		lookup := func(routine uint32, uid uint64, name string) *xpcDictionary {
			t.Helper()
			req := (&xpcDictionary{}).set("type", uint64(2)).set("handle", uid).set("name", name).set("flags", uint64(0))
			if routine == routineLookUpLegacy {
				req.set("lookup-handle", uint64(0))
			}
			return askLaunchdDictionary(t, p, routine, req)
		}
		// Root: an unknown name is not found, and the domain is made all the same.
		if r := lookup(routineLookUp, 4321, "test.none"); r.values["error"] != int64(unknownService) {
			t.Errorf("unknown name: %v", r)
		}
		d := m.userDomains[4321]
		if d == nil || d.audit == 0 || m.userBootstraps[4321] == nil {
			t.Fatalf("no domain made: %+v", d)
		}
		if r := lookup(routineLookUpLegacy, 4321, "test.none"); r.values["error"] != int64(eSRCH) {
			t.Errorf("unknown name, bootstrap_look_up's routine: %v", r)
		}
		// An Aqua agent is not loaded there; a daemon's name is the system's.
		if r := lookup(routineLookUp, 4321, "test.aqua"); r.values["error"] != int64(unknownService) {
			t.Errorf("Aqua agent: %v", r)
		}
		if r := lookup(routineLookUp, 4321, "test.daemon"); r.port("port") == 0 || m.services["test.daemon"] == nil {
			t.Errorf("daemon: %v", r)
		}
		r := lookup(routineLookUp, 4321, "test.background")
		s := d.services["test.background"]
		if r.port("port") == 0 || s == nil || m.userServices["test.background"] != nil {
			t.Fatalf("Background agent: %v", r)
		}
		// A message has launchd start it, as the user.
		s.port.onPost()
		if len(m.deferred) != 1 {
			t.Errorf("not started: %d", len(m.deferred))
		}
		g := agent("test.background", "Background")
		m.ofDomain(g, d)
		if g.Owner == nil || *g.Owner != (Owner{4321, 4322}) || g.Root || g.Job.key() == jobKey("test.background", true) || g.unstartable {
			t.Errorf("as the user: %+v", g)
		}
		// A user with no account has the domain and the name, and the agent is never started.
		m.deferred = nil
		if r := lookup(routineLookUp, 4400, "test.background"); r.port("port") == 0 {
			t.Errorf("no account: %v", r)
		}
		m.userDomains[4400].services["test.background"].port.onPost()
		if len(m.deferred) != 0 {
			t.Errorf("started with no account")
		}
		if r := lookup(routineLookUp, 1<<32-1, "test.background"); r.values["error"] != int64(ePERM) || len(r.keys) != 1 {
			t.Errorf("uid -1: %v", r)
		}
		// Another user asking: 144 of a domain there is, 1 alone of one there is not.
		p.uid = 501
		if r := lookup(routineLookUp, 4321, "test.background"); r.values["error"] != int64(144) {
			t.Errorf("another user, a domain: %v", r)
		}
		if r := lookup(routineLookUp, 4999, "test.background"); r.values["error"] != int64(ePERM) || len(r.keys) != 1 || m.userDomains[4999] != nil {
			t.Errorf("another user, no domain: %v", r)
		}
		// The run's user's domain is refused to another user too (user 4325 of 501's in the machine).
		p.uid = 4325
		if r := lookup(routineLookUp, 501, "test.background"); r.values["error"] != int64(144) || r.port("port") != 0 {
			t.Errorf("another user, the run's user's domain: %v", r)
		}
		p.uid = 0

		// An agent running in the domain checks in in the Background session, with the domain's
		// names, and is not the run's user's agent of its label.
		job := &Job{Label: "test.background", Agent: true, domain: d, plist: &launchdJob{Label: "test.background", agent: true,
			LimitLoadToSessionType: []any{"Aqua", "Background"}, MachServices: map[string]any{"test.background": true}}}
		q := &Process{m: m, pid: 4242, plist: job, domain: d, cache: p.cache}
		s.provider, s.given, s.active = q, false, false
		reply := &xpcDictionary{}
		if !m.launchdCheckIn(q, (&xpcDictionary{}).set("type", uint64(7)).set("request", "CheckIn"), reply) {
			t.Fatalf("check-in in the domain refused")
		}
		response := reply.values["response"].(*xpcDictionary)
		if response.values["LimitLoadToSessionType"] != "Background" {
			t.Errorf("session of the check-in: %v", response)
		}
		if services := response.values["MachServices"].(*xpcDictionary); services.values["test.background"] == nil {
			t.Errorf("the domain's names: %v", services)
		}
		m.procs = append(m.procs, q)
		if q.runsUserAgent("test.background") || m.labelHandle("test.background") == m.jobHandle(q) {
			t.Errorf("an agent of another user's domain taken for the run's user's")
		}
	})
}
