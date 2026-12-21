package emulator

import (
	"reflect"
	"testing"
	"time"
)

func TestLaunchdResourceMatch(t *testing.T) {
	m := &Machine{clock: newClock()}
	started := map[string]int{}
	makeJob := func(property string) MatchJob {
		return MatchJob{Label: property, Matching: []map[string]any{{
			"IOProviderClass": resourcesClass, "IOPropertyExistsMatch": property,
			"IOMatchLaunchStream": true, "IOMatchAll": true,
		}}, Start: func() (*Guest, error) {
			started[property]++
			return &Guest{Executable: "/test"}, nil
		}}
	}
	m.cfg.MatchJobs = func() ([]MatchJob, error) {
		return []MatchJob{makeJob("IOKit"), makeJob("later"), makeJob("absent")}, nil
	}
	m.loadMatchJobs()
	if started["IOKit"] != 1 || len(started) != 1 {
		t.Fatalf("startup matches %v", started)
	}
	p := &Process{m: m}
	m.publishResource(p, "later", false)
	m.publishResource(p, "later", true)
	if started["IOKit"] != 1 || started["later"] != 1 || len(started) != 2 {
		t.Errorf("after publication %v", started)
	}
}

func TestLaunchdResourceRestart(t *testing.T) {
	backends := []Backend{BackendUnicorn}
	if native := NativeBackend(); native != "" && vmSetup() == nil {
		backends = append(backends, native)
	}
	for _, backend := range backends {
		t.Run(string(backend), func(t *testing.T) {
			for _, when := range []string{"before snapshot", "after restore"} {
				t.Run(when, func(t *testing.T) {
					m, p := setupTestProcessBacked(t, backend, t.TempDir(), t.TempDir(), "")
					onMain(func() { testResourceRestart(t, m, p, when == "before snapshot") })
				})
			}
		})
	}
}

func testResourceRestart(t *testing.T, m *Machine, p *Process, pending bool) {
	const label = "test.resource"
	job := &Job{Label: label, plist: &launchdJob{Label: label, raw: map[string]any{"ThrottleInterval": int64(7)}}}
	starts := 0
	load := func() ([]MatchJob, error) {
		return []MatchJob{{Label: label, Matching: []map[string]any{{
			"IOProviderClass": resourcesClass, "IOPropertyExistsMatch": "later", "IOMatchAll": true,
		}}, Start: func() (*Guest, error) {
			starts++
			return &Guest{Executable: "/test", Job: job}, nil
		}}}, nil
	}
	m.cfg.MatchJobs = load
	m.loadMatchJobs()
	child := siblingProcess(t, p, 0)
	child.plist = job
	child.began = p.began.Add(-time.Second)
	m.jobStarts = map[string]int{label: 1}
	m.publishResource(p, "later", true)
	m.exit(child, "clean")
	if starts != 0 || len(m.activationDue) != 0 {
		t.Error("a match while running must not cause a restart on exit")
		return
	}
	if pending {
		m.publishResource(p, "later", false)
		m.publishResource(p, "later", true)
		if starts != 0 || !m.activationDue[label].Equal(child.nextJobStart()) {
			t.Errorf("starts %d, deadlines %v", starts, m.activationDue)
			return
		}
	}
	snap, err := m.Snapshot()
	if err != nil {
		t.Error(err)
		return
	}
	defer snap.Close()
	r, err := snap.Instantiate(SnapshotRunConfig{Config: Config{Backend: m.backend, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, MatchJobs: load}})
	if err != nil {
		t.Error(err)
		return
	}
	defer r.Close()
	if !pending {
		// The existing property is not a new event on restore.
		r.loadMatchJobs()
		if len(r.activationDue) != 0 || starts != 0 {
			t.Error("restoring subscriptions replayed the original match")
			return
		}
		r.publishResource(r.Main(), "later", false)
	}
	due := r.Main().began.Add(6 * time.Second)
	if next := r.startActivationJobs(due.Add(-time.Nanosecond)); !next.Equal(due) || starts != 0 {
		t.Errorf("starts %d, restored deadline %v want %v", starts, next, due)
		return
	}
	r.startActivationJobs(due)
	r.publishResource(r.Main(), "later", true)
	r.startActivationJobs(due.Add(time.Second))
	if reserved, ok := r.activationDue[label]; !ok || !reserved.IsZero() || starts != 1 || len(r.deferred) != 1 {
		t.Errorf("starts %d, deferred %d, deadlines %v", starts, len(r.deferred), r.activationDue)
	}
}

func TestLaunchdServiceEvents(t *testing.T) {
	for _, tc := range []struct {
		d                          map[string]any
		initial, repeat, terminate bool
	}{
		{map[string]any{}, true, false, false},
		{map[string]any{"IOMatchLaunchStream": false}, true, false, false},
		{map[string]any{"IOMatchAll": true}, true, true, false},
		{map[string]any{"IOMatchAll": true, "IONotificationType": "IOServiceFirstMatch"}, true, false, false},
		{map[string]any{"IONotificationType": "IOServiceMatched"}, true, true, false},
		{map[string]any{"IONotificationType": "IOServicePublish"}, true, true, false},
		{map[string]any{"IONotificationType": "IOServiceFirstPublish"}, true, false, false},
		{map[string]any{"IOMatchAll": true, "IONotificationType": "IOServiceTerminate"}, false, false, true},
	} {
		if wantsServiceEvent(tc.d, true, false) != tc.initial || wantsServiceEvent(tc.d, false, false) != tc.repeat || wantsServiceEvent(tc.d, false, true) != tc.terminate {
			t.Errorf("wrong event selection for %v", tc.d)
		}
	}
}

func TestLaunchdClasslessProperty(t *testing.T) {
	m := &Machine{clock: newClock()}
	var starts int
	m.cfg.MatchJobs = func() ([]MatchJob, error) {
		return []MatchJob{{Label: "example", Matching: []map[string]any{{
			"IOMatchAll":            true,
			"IOPropertyExistsMatch": []any{"absent", "IOKit"},
			"IOPropertyMatch":       map[string]any{"published": false},
		}}, Start: func() (*Guest, error) { starts++; return &Guest{}, nil }}}, nil
	}
	m.loadMatchJobs()
	p := &Process{m: m}
	m.publishResource(p, "published", true)
	if starts != 0 {
		t.Fatalf("started on absent or true value")
	}
	m.publishResource(p, "published", false)
	if starts != 1 {
		t.Fatalf("starts %d after false publication", starts)
	}
}

func TestLaunchdFamilyPredicates(t *testing.T) {
	pairs := []any{map[string]any{"DeviceUsagePage": uint64(1), "DeviceUsage": uint64(4)}}
	d := map[string]any{"IOProviderClass": "IOHIDDevice", "DeviceUsagePairs": pairs, "IOMatchLaunchStream": false, "IOMatchAll": true, "IONotificationType": "IOServiceMatched"}
	if _, ok := matchJobClass(d); !ok {
		t.Fatal("rejected HID subscription")
	}
	table := servicePredicates(d)
	if len(table) != 2 || table["IOProviderClass"] != "IOHIDDevice" || len(d) != 5 || !reflect.DeepEqual(table["DeviceUsagePairs"], pairs) {
		t.Fatalf("service dictionary %v, original %v", table, d)
	}
	for _, invalid := range []map[string]any{
		{"IOProviderClass": resourcesClass, "DeviceUsagePairs": pairs},
		{"IOPropertyExistsMatch": []any{false}},
		{"IOPropertyMatch": []any{"invalid"}},
		{"IOProviderClass": "IOHIDDevice", "IONotificationType": "unknown"},
		{"IOProviderClass": "IOHIDDevice", "Unknown": true},
	} {
		if _, ok := matchJobClass(invalid); ok {
			t.Errorf("accepted %v", invalid)
		}
	}
}

func TestKextTerminationNotification(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		k := newTestKextHost(t, p)
		obj, kind, slot := k.malloc(8), k.malloc(8), k.malloc(8)
		k.symByName["_gIOTerminatedNotification"] = slot
		k.write(slot, le64(kind))
		k.registered[obj] = true
		k.setX(0, obj)
		k.setX(1, obj)
		kpiCopyNotifiers(k)
		if !k.registered[obj] || !k.passThrough {
			t.Error("unrelated notification changed registration")
		}
		k.passThrough = false
		k.setX(1, kind)
		kpiCopyNotifiers(k)
		if k.registered[obj] || !k.passThrough {
			t.Error("termination did not remove service and preserve kernel delivery")
		}
	})
}
