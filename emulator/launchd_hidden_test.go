package emulator

import "testing"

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
