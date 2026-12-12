package emulator

import "testing"

// A lookup that names an instance of a daemon whose plist has MultipleInstances finds a
// service of that instance's own: the same for the same instance, another for another, a new
// one once its process has ended, and none of a job that takes no instances or of a lookup
// that names none.
func TestInstanceService(t *testing.T) {
	several := true
	m := &Machine{services: map[string]*service{}, clock: &clock{}}
	m.cfg.Launch = func(name string, system bool) (*Guest, error) {
		raw := map[string]any{}
		if several {
			raw["MultipleInstances"] = true
		}
		return &Guest{Executable: "/x", Services: []string{name}, Job: &Job{Label: name, plist: &launchdJob{raw: raw}}}, nil
	}
	p := &Process{m: m}
	ask := func(id byte) *service {
		request := (&xpcDictionary{}).set("type", uint64(7)).set("handle", uint64(0))
		if id != 0 {
			request.set("instance", append(make([]byte, 15), id))
		}
		return m.instanceService(p, "com.example.host", request)
	}
	a, b := ask(1), ask(2)
	if a == nil || b == nil || a == b || ask(1) != a {
		t.Fatalf("instances 1, 2 and 1 again: %p, %p, %p", a, b, ask(1))
	}
	if ask(0) != nil {
		t.Error("a lookup that names no instance was given one")
	}
	a.provider = &Process{exited: true}
	if again := ask(1); again == nil || again == a {
		t.Error("an instance whose process has ended was not made anew")
	}
	if len(m.deferred) != 3 {
		t.Errorf("%d processes to be started, want 3", len(m.deferred))
	}
	several = false
	if ask(3) != nil {
		t.Error("a job that takes no instances was given one")
	}
}
