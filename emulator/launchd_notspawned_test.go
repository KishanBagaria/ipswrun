package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// TestServiceNotSpawned: the first message to a service whose job launchd cannot start is thrown
// away, once for all the services of the job, also of a machine that was saved before it came.
func TestServiceNotSpawned(t *testing.T) {
	names := []string{"com.example.one", "com.example.two"}
	check := func(m *Machine, p *Process) {
		one, two := p.appServices[names[0]].port, p.appServices[names[1]].port
		for _, q := range []*port{one, two} {
			if q.limit != 6 || q.sends != 1 || q.onPost == nil {
				t.Errorf("a service's port has limit %d, %d rights to send, armed %v", q.limit, q.sends, q.onPost != nil)
			}
		}
		post(two, machMessage{})
		m.flushDeferred()
		if len(two.queue) != 0 {
			t.Error("the first message was kept")
		}
		post(one, machMessage{})
		post(two, machMessage{})
		m.flushDeferred()
		if len(one.queue) != 1 || len(two.queue) != 1 {
			t.Errorf("later messages: %d and %d wait, not 1 and 1", len(one.queue), len(two.queue))
		}
	}
	arm := func(m *Machine, p *Process) {
		p.appServices = map[string]*service{}
		for _, name := range names {
			p.appServices[name] = &service{demanded: true}
		}
		m.serviceNotSpawned(p, &Guest{Executable: "/Intel", Services: names})
	}
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	var snap *Snapshot
	var err error
	onMain(func() {
		arm(m, p)
		snap, err = m.Snapshot()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = snap.Close() })
	onMain(func() { check(m, p) })
	unicorn := testUnicornForBackend(t, BackendUnicorn)
	var restored *Machine
	onMain(func() {
		restored, err = snap.Instantiate(SnapshotRunConfig{
			Backend: BackendUnicorn, Unicorn: unicorn, Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir(),
			Mounts: []Mount{{Guest: "/var/mobile/test", Host: t.TempDir(), Data: true}},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { onMain(restored.Close) })
	onMain(func() { check(restored, restored.procs[0]) })
}
