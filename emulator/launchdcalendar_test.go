package emulator

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCalendarRules(t *testing.T) {
	// Native Aqua probes on Sunday, 13 Dec 2026 at 15:34.
	now := time.Date(2026, 12, 13, 15, 33, 25, 0, time.UTC)
	minute := now.Truncate(time.Minute).Add(time.Minute)
	for _, tc := range []struct {
		raw  any
		want time.Time
	}{
		{map[string]any{}, minute},
		{map[string]any{"Hour": 15}, time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)},
		{map[string]any{"Minute": 34, "Second": 45}, minute},
		{map[string]any{"Minute": 34, "Weekday": 7, "Day": 14}, minute},
		{map[string]any{"Minute": 34, "Weekday": 0}, minute},
		{map[string]any{"Hour": 15, "Minute": 34, "Weekday": 1, "Day": 13}, minute.AddDate(0, 0, 1)},
		{map[string]any{"Month": 12, "Day": 13, "Hour": 15, "Minute": 34}, minute},
		{[]any{map[string]any{"Minute": 39}, map[string]any{"Minute": 34}}, minute},
		{map[string]any{"Month": 2, "Day": 29, "Hour": 12}, time.Date(2028, 2, 29, 12, 0, 0, 0, time.UTC)},
	} {
		rules, err := calendarRules(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		// The host was away 10 s: the machine's time is that much behind the time of day, and
		// the job is due at the machine's time at which the time of day is the rule's.
		const lost = 10 * time.Second
		j := calendarJob{rules: rules}
		j.arm(&clock{lost: lost}, now.Add(-lost), time.UTC)
		if want := tc.want.Add(-lost); !j.due.Equal(want) {
			t.Errorf("%v: got %v, want %v", tc.raw, j.due, want)
		}
	}
	for _, bad := range []any{true, []any{}, map[string]any{"Hour": 24}, map[string]any{"Minute": "5"}, map[string]any{"Year": 2026}} {
		if _, err := calendarRules(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestCalendarSnapshot(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		starts := 0
		job := LoadedJob{Label: "calendar", Agent: true, calendar: map[string]any{"Hour": 12}, waitForDemand: true}
		job.Start = func() (*Guest, error) {
			starts++
			return &Guest{Job: &Job{Label: job.Label, Agent: true}, Executable: "/test"}, nil
		}
		m.cfg.AtLoad = func() ([]LoadedJob, error) { return []LoadedJob{job}, nil }
		m.startLoaded()
		if len(m.calendarJobs) != 1 || starts != 0 {
			t.Error("expected one idle calendar job")
			return
		}
		due := m.calendarJobs[0].due
		m.clock.advanceTo(due.Add(-time.Second))
		child := siblingProcess(t, p, m.user.uid)
		child.plist = &Job{Label: job.Label, Agent: true}
		child.began = m.clock.now()
		child.exited = true
		m.clock.advanceTo(due)
		if next := m.startCalendarJobs(due); !next.Equal(child.nextJobStart()) || starts != 0 {
			t.Errorf("throttle deadline %v, want %v", next, child.nextJobStart())
		}
		snap, err := m.Snapshot()
		if err != nil {
			t.Error(err)
			return
		}
		defer snap.Close()
		cfg := Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, allAtLoad: m.cfg.AtLoad}
		r, err := snap.Instantiate(SnapshotRunConfig{Config: cfg})
		if err != nil {
			t.Error(err)
			return
		}
		defer r.Close()
		if len(r.calendarJobs) != 1 {
			t.Error("missing restored calendar job")
			return
		}
		deadline := r.Main().began.Add(child.nextJobStart().Sub(p.began))
		if next := r.startCalendarJobs(deadline.Add(-time.Nanosecond)); !next.Equal(deadline) || starts != 0 {
			t.Errorf("restored deadline %v, want %v", next, deadline)
		}
		next := r.startCalendarJobs(deadline)
		if starts != 1 || !next.After(deadline) || next.Hour() != 12 || next.Minute() != 0 || next.Second() != 0 {
			t.Errorf("starts %d, next noon %v", starts, next)
		}
	})
}

func TestCalendarSkippedMidnight(t *testing.T) {
	zone, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		t.Fatal(err)
	}
	// Midnight on 4 November 2018 did not exist. A rule that selects
	// that date must not spill over into the following Monday.
	now := time.Date(2018, 11, 4, 1, 5, 0, 0, zone)
	r := calendarRule{month: -1, day: -1, weekday: 0, hour: 23, minute: 30}
	if got, want := r.next(now), time.Date(2018, 11, 4, 23, 30, 0, 0, zone); !got.Equal(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	r.hour, r.minute = 0, 0
	if got, want := r.next(now.Add(-2*time.Hour)), time.Date(2018, 11, 11, 0, 0, 0, 0, zone); !got.Equal(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestCalendarZoneReadFailure(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.system = func(string) (SystemFile, error) { return SystemFile{}, errors.New("zone range unavailable") }
		if _, err := p.calendarZone(); err == nil || !strings.Contains(err.Error(), "zone range unavailable") {
			t.Errorf("zone lookup returned %v", err)
		}
	})
}
