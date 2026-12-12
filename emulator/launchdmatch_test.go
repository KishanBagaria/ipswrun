package emulator

import (
	"reflect"
	"testing"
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
