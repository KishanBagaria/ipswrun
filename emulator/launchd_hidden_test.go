package emulator

import (
	"strings"
	"testing"
)

// A service its plist hides until check-in is told apart from the job's others, whatever the
// case of the key.
func TestJobHides(t *testing.T) {
	job := &Job{plist: &launchdJob{MachServices: map[string]any{
		"com.example.hidden": map[string]any{"HideUntilCheckIn": true},
		"com.example.cased":  map[string]any{"hideuntilcheckin": true},
		"com.example.off":    map[string]any{"HideUntilCheckIn": false},
		"com.example.plain":  true,
	}}}
	for name, want := range map[string]bool{"com.example.hidden": true, "com.example.cased": true, "com.example.off": false, "com.example.plain": false, "com.example.other": false} {
		if got := job.hides(name); got != want {
			t.Errorf("hides(%q) = %v, want %v", name, got, want)
		}
	}
	if (*Job)(nil).hides("x") || (&Job{}).hides("x") {
		t.Error("a job with no plist hides a service")
	}
}

func TestLaunchdServiceOptions(t *testing.T) {
	for _, tc := range []struct {
		name          string
		options       map[string]any
		hidden, reset bool
	}{
		{"empty", map[string]any{}, false, false},
		{"disabled flags", map[string]any{"HideUntilCheckIn": false, "ResetAtClose": false}, false, false},
		{"hidden", map[string]any{"HideUntilCheckIn": true}, true, false},
		{"lowercase reset", map[string]any{"resetatclose": true}, false, true},
		{"drain all", map[string]any{"DrainMessagesOnCrash": "All"}, false, false},
		{"drain and reset", map[string]any{"DrainMessagesOnCrash": "All", "ResetAtClose": true}, false, true},
		{"hidden and reset", map[string]any{"HideUntilCheckin": true, "ResetAtClose": true}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProcess(t)
			onMain(func() {
				m := p.m
				const name = "test.options"
				j := &Job{Label: name, plist: &launchdJob{Label: name, MachServices: map[string]any{name: tc.options}}}
				g := &Guest{Job: j, Services: []string{name}}
				m.reserveServices(g, false, "")
				s := m.services[name]
				child := siblingProcess(t, p, 0)
				s.provider = child
				child.plist, child.demanded = j, true
				lookup := func() uint32 {
					r := askLaunchdDictionary(t, p, routineLookUpLegacy, (&xpcDictionary{}).set("name", name).set("type", uint64(1)))
					if r.uint("error") == unknownService {
						return 0
					}
					if r.port("port") == 0 {
						t.Errorf("unexpected reply %v", r)
					}
					return r.port("port")
				}
				if (lookup() == 0) != tc.hidden {
					t.Error("wrong pre-check-in visibility")
				}
				reply := askLaunchdDictionary(t, child, routineOldCheckIn, (&xpcDictionary{}).set("type", uint64(7)).set("request", "CheckIn"))
				response, ok := reply.values["response"].(*xpcDictionary)
				if !ok || !s.active || !s.given {
					t.Errorf("legacy check-in: %v", reply)
					return
				}
				services := response.values["MachServices"].(*xpcDictionary)
				if services.port(name) == 0 {
					t.Error("legacy check-in missing service")
				}
				right := lookup()
				if right == 0 {
					t.Error("lookup after check-in")
					return
				}
				q := p.names[right].port
				enqueue(q, 0, 1002, nil, 0)
				m.exit(child, "clean")
				if s.active || s.given || q.dead != tc.reset || (s.port == q) == tc.reset {
					t.Error("wrong port state after exit")
				}
				if (lookup() == 0) != tc.hidden {
					t.Error("wrong visibility after exit")
				}
				if tc.reset {
					if len(m.activationDue) != 0 || len(q.queue) != 0 {
						t.Error("discarded message triggered a launch")
					}
				} else if len(q.queue) != 1 || !m.activationDue[name].Equal(child.nextJobStart()) {
					t.Error("queued message did not trigger restart")
				}
			})
		})
	}
}

func TestUnmeasuredServiceRestarts(t *testing.T) {
	for _, options := range []map[string]any{
		{"DrainMessagesOnCrash": "unknown"},
		{"DrainMessagesOnCrash": "All", "ExceptionServer": map[string]any{}},
	} {
		if serviceOptions(options).restart {
			t.Errorf("unexpected restart for %v", options)
		}
	}
}

func TestLaunchdNonLaunching(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		const name = "test.quiet"
		j := &Job{Label: name, plist: &launchdJob{Label: name, MachServices: map[string]any{name: map[string]any{"_ExperimentalNonLaunching": true}, "normal": true, "taken": true}}}
		g := &Guest{Job: j, Services: []string{name, "normal", "taken"}}
		m.cfg.Launch = func(string, bool) (*Guest, error) { return g, nil }
		request := func() *xpcDictionary {
			return (&xpcDictionary{}).set("type", uint64(7)).set("name", name).set("handle", uint64(0)).set("flags", uint64(0))
		}
		unknown := func() {
			reply := askLaunchdDictionary(t, p, routineLookUpLegacy, request())
			if reply.uint("error") != unknownService || len(m.deferred) != 0 {
				t.Errorf("quiet name was available: %v", reply)
			}
		}
		unknown()
		m.onDemand("normal", false, false)
		unknown()
		m.reserveServices(g, false, "")
		child := siblingProcess(t, p, 501)
		child.plist = j
		for _, s := range m.services {
			s.provider = child
		}
		seen := map[*port]bool{}
		outside := askLaunchdDictionary(t, p, routineCheckInMach, request())
		r := p.names[outside.port("port")]
		if r == nil || !r.receive || r.port == m.services[name].port || m.services[name].active {
			t.Errorf("external check-in: %v", outside)
			return
		}
		seen[r.port] = true
		unknown()
		for i, routine := range []uint32{routineCheckInMach, routineCheckInMach, routineCheckIn, routineCheckIn} {
			reply := askLaunchdDictionary(t, child, routine, request().set("type", uint64(6+i%2)))
			r := child.names[reply.port("port")]
			if r == nil || !r.receive || r.port.limit != 2 || r.port.sends != 1 || seen[r.port] || m.services[name].active {
				t.Errorf("check-in %d: %v", routine, reply)
				return
			}
			seen[r.port] = true
			unknown()
		}
		claim := func() *xpcDictionary {
			return askLaunchdDictionary(t, child, routineCheckIn, request().set("type", uint64(6)).set("flags", uint64(512)))
		}
		claimed := claim()
		q := m.services[name].port
		if !claimed.bool("non-launching") || len(claimed.values) != 2 || q.owner != child || q.name != claimed.port("port") || q.queueLimit() != 6 || q.sends != 1 {
			t.Fatalf("non-launching listener: %v", claimed)
		}
		unknown()
		// A lookup that says it knows the name is not launching finds it once it is checked in.
		known := askLaunchdDictionary(t, p, routineLookUpLegacy, request().set("flags", uint64(512)))
		if r := p.names[known.port("port")]; r == nil || r.port != q || !known.bool("non-launching") {
			t.Errorf("lookup of a non-launching name with flags 512: %v", known)
		}
		if reply := claim(); reply.uint("error") != eALREADY {
			t.Errorf("duplicate check-in: %v", reply)
		}
		if other := askLaunchdDictionary(t, child, routineCheckIn, request()); other.port("port") == q.name || other.port("port") == 0 {
			t.Errorf("unflagged check-in: %v", other)
		}
		if !m.serviceGivenBack(child, q) || claim().port("port") == 0 || q.owner != child {
			t.Fatal("listener did not recover its receive right")
		}
		unknown()
		taken := askLaunchdDictionary(t, child, routineCheckInMach, request().set("name", "taken"))
		if taken.port("port") == 0 {
			t.Errorf("ordinary check-in: %v", taken)
		}
		reply := askLaunchdDictionary(t, child, routineOldCheckIn, request().set("request", "CheckIn"))
		services := reply.values["response"].(*xpcDictionary).values["MachServices"].(*xpcDictionary)
		if services.port(name) != 0 || services.port("normal") == 0 || services.port("taken") != 0 {
			t.Errorf("legacy services: %v", services)
		}
	})
}

func TestLaunchdStreamAndServiceShareName(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const name = "example.stream"
		req := func(flags uint64) *xpcDictionary {
			return askLaunchdDictionary(t, p, routineCheckIn, (&xpcDictionary{}).
				set("name", name).set("type", uint64(6)).set("handle", uint64(0)).set("flags", flags))
		}
		if got := req(16).uint("error"); got != eNOTSUP {
			t.Fatalf("standalone stream check-in: %d", got)
		}
		p.plist = &Job{Label: name, plist: &launchdJob{Label: name, MachServices: map[string]any{name: map[string]any{"ResetAtClose": true}}}}
		s := &service{provider: p, port: p.m.newServicePort()}
		p.m.services[name] = s
		stream := p.owned(req(16).port("port"))
		if stream == nil || stream == s.port || s.active || !p.streamActive(name) {
			t.Fatal("event check-in collided with registered Mach service")
		}
		if got := p.owned(req(0).port("port")); got != s.port || !s.active {
			t.Fatal("Mach check-in failed after stream check-in")
		}
		p.giveUp(stream)
		if stream.dead || p.streamActive(name) || !s.active || stream.owner != nil {
			t.Fatal("returning stream applied Mach service reset or deactivated the service")
		}
		if got := p.owned(req(16).port("port")); got != stream {
			t.Fatal("re-check-in lost the stream port")
		}
		p.giveUp(stream)
		p.exited = true
		p.reap()
		if !stream.dead {
			t.Fatal("returned port survived the end of its job")
		}
	})
}

// A lookup with flags 512 finds a non-launching name of a job that runs before the job checks it
// in, and the job's check-in then takes that port; routine 207 never finds it (macOS 27.2,
// measured).
func TestLaunchdNonLaunchingLookups(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		const name = "test.quiet"
		j := &Job{Label: name, plist: &launchdJob{Label: name, MachServices: map[string]any{name: map[string]any{"_ExperimentalNonLaunching": true}}}}
		g := &Guest{Job: j, Services: []string{name}}
		m.cfg.Launch = func(string, bool) (*Guest, error) { return g, nil }
		lookUp := func(routine uint32, flags uint64) *xpcDictionary {
			return askLaunchdDictionary(t, p, routine, (&xpcDictionary{}).set("type", uint64(7)).set("name", name).set("handle", uint64(0)).set("flags", flags))
		}
		m.reserveServices(g, false, "")
		child := siblingProcess(t, p, 501)
		child.plist = j
		m.services[name].provider = child
		if reply := lookUp(routineLookUp, 512); reply.uint("error") != unknownService {
			t.Errorf("routine 207 with flags 512: %v", reply)
		}
		known := lookUp(routineLookUpLegacy, 512)
		r := p.names[known.port("port")]
		if r == nil || r.port != m.services[name].port || !known.bool("non-launching") || m.services[name].active {
			t.Fatalf("lookup with flags 512 before check-in: %v", known)
		}
		claimed := askLaunchdDictionary(t, child, routineCheckIn, (&xpcDictionary{}).set("type", uint64(6)).set("name", name).set("handle", uint64(0)).set("flags", uint64(512)))
		if q := child.names[claimed.port("port")]; q == nil || q.port != r.port {
			t.Errorf("check-in after a lookup with flags 512: %v", claimed)
		}

		// A process's own service of the same name is not said to be non-launching.
		p.appServices = map[string]*service{name: {port: m.newServicePort()}}
		own := askLaunchdDictionary(t, p, routineLookUpLegacy, (&xpcDictionary{}).set("type", uint64(5)).set("name", name).set("handle", uint64(p.pid)).set("flags", uint64(512)))
		if r := p.names[own.port("port")]; r == nil || r.port != p.appServices[name].port || own.values["non-launching"] != nil {
			t.Errorf("lookup with flags 512 of the process's own service: %v", own)
		}
		p.appServices = nil

		// What was not measured, or is not done, stops.
		p.survey = true
		stops := func(want string, request *xpcDictionary) {
			t.Helper()
			before := len(p.missing)
			body, _ := xpcEncode(request)
			if p.m.launchd(p, message{bits: 0x1513, id: 0x40000000 | routineLookUpLegacy}, append(header(0x1513, uint32(24+len(body)), 0, 0x40000000|routineLookUpLegacy), body...)) || len(p.missing) != before+1 || !strings.Contains(p.missing[before].name, want) {
				t.Errorf("%v did not stop with %q: %v", request, want, p.missing)
			}
		}
		stops("flags 512 and others", (&xpcDictionary{}).set("type", uint64(7)).set("name", name).set("handle", uint64(0)).set("flags", uint64(520)))
	})
}

// An agent's non-launching name is launchd's from the job's load: a lookup with flags 512 is given
// its port without the job being started, and an ordinary lookup is not; what is sent to it waits
// and starts nothing, and the job, started for its other name, takes the port and what waits by a
// check-in with flags 512, or gets a port of its own by one without, the queue staying launchd's
// past the job's end (macOS 27.2, measured of an agent of a probe's).
func TestLaunchdNonLaunchingBeforeItsJob(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		const name, other = "test.idle", "test.idle.go"
		j := &Job{Label: name, Agent: true, plist: &launchdJob{Label: name, MachServices: map[string]any{name: map[string]any{"_ExperimentalNonLaunching": true}, other: true}}}
		g := &Guest{Job: j, Services: []string{name, other}}
		m.cfg.Launch = func(string, bool) (*Guest, error) { return g, nil }
		p.initialDomain = bootstrapUser
		lookUp := func(of string, flags uint64) *xpcDictionary {
			return askLaunchdDictionary(t, p, routineLookUpLegacy, (&xpcDictionary{}).set("type", uint64(7)).set("name", of).set("handle", uint64(0)).set("flags", flags))
		}
		if reply := lookUp(name, 0); reply.uint("error") != unknownService {
			t.Errorf("ordinary lookup before the job runs: %v", reply)
		}
		known := lookUp(name, 512)
		s := m.userServices[name]
		r := p.names[known.port("port")]
		if s == nil || r == nil || r.port != s.port || !known.bool("non-launching") {
			t.Fatalf("lookup with flags 512 before the job runs: %v", known)
		}
		q := s.port
		enqueue(q, 0x13, 4242, nil, 0)
		if len(m.deferred) != 0 || len(m.activationDue) != 0 {
			t.Fatal("a message to a non-launching name started its job")
		}
		if reply := lookUp(name, 0); reply.uint("error") != unknownService {
			t.Errorf("ordinary lookup after a lookup with flags 512: %v", reply)
		}
		enqueue(p.names[lookUp(other, 0).port("port")].port, 0x13, 7, nil, 0)
		if len(m.deferred) != 1 {
			t.Fatal("a message to the job's other name did not start it")
		}
		child := siblingProcess(t, p, 501)
		child.plist, child.demanded = j, true
		s.provider, m.userServices[other].provider = child, child
		checkIn := func(flags uint64) *xpcDictionary {
			return askLaunchdDictionary(t, child, routineCheckIn, (&xpcDictionary{}).set("type", uint64(6)).set("name", name).set("handle", uint64(0)).set("flags", flags))
		}
		if own := child.names[checkIn(0).port("port")]; own == nil || own.port == q || len(q.queue) != 1 {
			t.Errorf("check-in without flags 512 took the held port")
		}
		m.returnJobPorts(child, true)
		if q.dead || len(q.queue) != 1 {
			t.Fatal("the held port went with a job that did not take it")
		}
		claimed := checkIn(512)
		if c := child.names[claimed.port("port")]; c == nil || c.port != q || len(q.queue) != 1 || !claimed.bool("non-launching") {
			t.Errorf("check-in with flags 512: %v", claimed)
		}
	})
}

// A job a lookup of its non-launching name has held is still started when it is loaded to run
// at once.
func TestLaunchdNonLaunchingHeldThenLoaded(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		const name = "test.loaded"
		j := &Job{Label: name, Agent: true, plist: &launchdJob{Label: name, MachServices: map[string]any{name: map[string]any{"_ExperimentalNonLaunching": true}}}}
		g := &Guest{Job: j, Services: []string{name}}
		m.cfg.Launch = func(string, bool) (*Guest, error) { return g, nil }
		p.initialDomain = bootstrapUser
		askLaunchdDictionary(t, p, routineLookUpLegacy, (&xpcDictionary{}).set("type", uint64(7)).set("name", name).set("handle", uint64(0)).set("flags", uint64(512)))
		if m.userServices[name] == nil || len(m.deferred) != 0 {
			t.Fatal("the lookup did not hold the name, or started the job")
		}
		m.onDemand(name, true, true)
		if len(m.deferred) != 1 {
			t.Error("a held job loaded to run at once was not started")
		}
	})
}

// A check-in with flags 256 claims a non-launching name's port as one with 512 does, and is refused
// once it is claimed; of a name that launches it is given a port of its own each time, before the
// name is claimed and after (macOS 27.3, measured of an agent's names).
func TestLaunchdListenerCheckInFlags(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		const quiet, plain = "test.quiet", "test.plain"
		j := &Job{Label: quiet, plist: &launchdJob{Label: quiet, MachServices: map[string]any{quiet: map[string]any{"_ExperimentalNonLaunching": true}, plain: true}}}
		g := &Guest{Job: j, Services: []string{quiet, plain}}
		m.cfg.Launch = func(string, bool) (*Guest, error) { return g, nil }
		m.reserveServices(g, false, "")
		child := siblingProcess(t, p, 501)
		child.plist = j
		m.services[quiet].provider = child
		m.services[plain].provider = child
		checkIn := func(name string, flags uint64) *xpcDictionary {
			return askLaunchdDictionary(t, child, routineCheckIn, (&xpcDictionary{}).set("type", uint64(6)).set("name", name).set("handle", uint64(0)).set("flags", flags))
		}
		port := func(reply *xpcDictionary) *port {
			if r := child.names[reply.port("port")]; r != nil {
				return r.port
			}
			return nil
		}

		if reply := checkIn(quiet, 256); port(reply) != m.services[quiet].port || !reply.bool("non-launching") {
			t.Errorf("flags 256 of a non-launching name: %v", reply)
		}
		for _, flags := range []uint64{256, 512, 768} {
			if reply := checkIn(quiet, flags); reply.uint("error") != eALREADY {
				t.Errorf("flags %d of a claimed non-launching name: %v", flags, reply)
			}
		}

		first := checkIn(plain, 256)
		if q := port(first); q == nil || q == m.services[plain].port || q.limit != 2 || m.services[plain].active {
			t.Errorf("flags 256 of a name that launches: %v", first)
		}
		if reply := checkIn(plain, 0); port(reply) != m.services[plain].port {
			t.Errorf("flags 0 after flags 256: %v", reply)
		}
		if q := port(checkIn(plain, 256)); q == nil || q == m.services[plain].port || q.limit != 2 {
			t.Error("flags 256 of a claimed name that launches is not given a port of its own")
		}
		if reply := checkIn(plain, 768); reply.uint("error") != eALREADY {
			t.Errorf("flags 768 of a claimed name that launches: %v", reply)
		}
	})
}
