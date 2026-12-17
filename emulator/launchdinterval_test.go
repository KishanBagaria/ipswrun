package emulator

import (
	"testing"
	"time"
)

func TestStartIntervalSnapshot(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		starts := 0
		job := LoadedJob{Label: "test.timer", Agent: true, StartInterval: time.Minute, waitForDemand: true}
		job.Start = func() (*Guest, error) {
			starts++
			return &Guest{Job: &Job{Label: job.Label, Agent: true}, Executable: "/test"}, nil
		}
		m.cfg.AtLoad = func() ([]LoadedJob, error) { return []LoadedJob{job}, nil }
		m.startLoaded()
		if starts != 0 || len(m.intervalJobs) != 1 {
			t.Errorf("timer registration: %d starts, %d timers", starts, len(m.intervalJobs))
			return
		}
		due := m.intervalJobs[0].due
		m.clock.advanceTo(due.Add(-20 * time.Second))
		snap, err := m.Snapshot()
		if err != nil {
			t.Error(err)
			return
		}
		defer snap.Close()
		config := Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache}
		config.allAtLoad = func() ([]LoadedJob, error) {
			daemon := job
			daemon.Agent = false
			return []LoadedJob{daemon, job}, nil
		}
		r, err := snap.Instantiate(SnapshotRunConfig{Config: config})
		if err != nil {
			t.Error(err)
			return
		}
		defer r.Close()
		deadline := r.Main().began.Add(due.Sub(p.began))
		if next := r.startIntervalJobs(deadline.Add(-time.Nanosecond)); !next.Equal(deadline) || starts != 0 {
			t.Errorf("restored deadline %v want %v, starts %d", next, deadline, starts)
		}
		r.startIntervalJobs(deadline)
		r.startIntervalJobs(deadline.Add(2 * time.Minute))
		if starts != 1 || len(r.deferred) != 1 || len(r.intervalJobs) != 1 || !r.intervalJobs[0].Agent {
			t.Errorf("restored timer: %d starts, %d deferred, %d timers", starts, len(r.deferred), len(r.intervalJobs))
		}
	})
}

func TestStartIntervalRearm(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		m.hasMain = true
		const label = "test.interval"
		child := siblingProcess(t, p, 0)
		child.plist = &Job{Label: label, plist: &launchdJob{Label: label}}
		child.began = m.clock.now()
		job := LoadedJob{Label: label, StartInterval: 2 * time.Second, Start: func() (*Guest, error) {
			t.Error("duplicate launch")
			return nil, nil
		}}
		m.intervalJobs = []intervalJob{{job, child.began.Add(job.StartInterval)}}
		m.startIntervalJobs(m.intervalJobs[0].due)
		if !m.intervalJobs[0].due.IsZero() {
			t.Error("timer still armed while job runs")
		}
		child.exited = true
		m.intervalJobEnded(child)
		if !m.intervalJobs[0].due.Equal(child.nextJobStart()) {
			t.Error("short interval bypassed the launch throttle")
		}
		m.clock.advanceTo(child.began.Add(time.Minute))
		before := m.clock.now()
		m.intervalJobEnded(child)
		due := m.intervalJobs[0].due
		if due.Before(before.Add(job.StartInterval)) || due.After(m.clock.now().Add(job.StartInterval)) {
			t.Error("long-running job did not rearm from exit")
		}
		m.scheduleActivation(label, time.Time{})
		m.startIntervalJobs(due)
		if !m.intervalJobs[0].due.IsZero() {
			t.Error("simultaneous launch failed to consume timer")
		}
	})
}

// The jobs held for a login at the login window are kept in a snapshot, and are loaded once, at
// the login.
func TestAtLoginSnapshot(t *testing.T) {
	m, _ := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		job := LoadedJob{Label: "test.aqua", Agent: true, Aqua: true, StartInterval: time.Minute, waitForDemand: true}
		job.Start = func() (*Guest, error) {
			t.Error("a job held for the login started")
			return nil, nil
		}
		m.cfg.LoginWindow = true
		m.cfg.AtLoad = func() ([]LoadedJob, error) { return []LoadedJob{job}, nil }
		m.startLoaded()
		if len(m.atLogin) != 1 || len(m.intervalJobs) != 0 {
			t.Errorf("before the login: %d held, %d timers", len(m.atLogin), len(m.intervalJobs))
			return
		}
		snap, err := m.Snapshot()
		if err != nil {
			t.Error(err)
			return
		}
		defer snap.Close()
		config := Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, LoginWindow: true}
		config.allAtLoad = func() ([]LoadedJob, error) { return nil, nil }
		if r, err := snap.Instantiate(SnapshotRunConfig{Config: config}); err == nil {
			r.Close()
			t.Error("restored without the job held for the login")
		}
		config.allAtLoad = func() ([]LoadedJob, error) { return []LoadedJob{job}, nil }
		r, err := snap.Instantiate(SnapshotRunConfig{Config: config})
		if err != nil {
			t.Error(err)
			return
		}
		defer r.Close()
		for range 2 {
			r.loggedInAt(r.Main())
			if len(r.atLogin) != 0 || len(r.intervalJobs) != 1 {
				t.Errorf("after the login: %d held, %d timers", len(r.atLogin), len(r.intervalJobs))
			}
		}
	})
}
