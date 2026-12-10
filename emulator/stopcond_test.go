package emulator

import (
	"strings"
	"testing"
	"time"
)

func TestFastClockAdvance(t *testing.T) {
	c := &clock{boot: time.Now().Add(-10 * time.Second)}
	t0 := c.now()
	target := t0.Add(60 * time.Second)
	startWall := time.Now()
	if !c.advanceTo(target) {
		t.Fatalf("expected advanceTo to advance")
	}
	if time.Since(startWall) > 100*time.Millisecond {
		t.Fatalf("advanceTo took %v", time.Since(startWall))
	}
	if got := c.now(); got.Before(target) {
		t.Fatalf("clock after advanceTo = %v, want >= %v", got, target)
	}
	// Advancing to a past timestamp is a no-op.
	if c.advanceTo(t0) {
		t.Fatalf("expected advanceTo(past) = false")
	}
}

func TestStopConditions(t *testing.T) {
	if err := CheckStopConditions(StopConditions{OnExit: []string{"Login*"}, OnFrame: 1, OnLog: "LoginComplete"}); err != nil {
		t.Fatalf("valid StopConditions failed: %v", err)
	}
	if err := CheckStopConditions(StopConditions{OnExit: []string{"[bad"}}); err == nil {
		t.Fatalf("expected error on invalid OnExit glob")
	}
	if err := CheckStopConditions(StopConditions{OnLog: "("}); err == nil {
		t.Fatalf("expected error on invalid OnLog regex")
	}

	// OnExit trigger.
	sw, err := newStopWatch(StopConditions{OnExit: []string{"Login*"}})
	if err != nil {
		t.Fatal(err)
	}
	m := &Machine{stopWatch: sw}
	m.checkExitStop(&Process{label: "cfprefsd", path: "/usr/sbin/cfprefsd"}, "with status 0")
	if m.StopTrigger() != "" {
		t.Fatalf("unexpected trigger for non-matching process: %q", m.StopTrigger())
	}
	m.checkExitStop(&Process{label: "LoginUserService", path: "/System/Library/CoreServices/LoginUserService"}, "by signal 5")
	if got := m.StopTrigger(); !strings.Contains(got, "exit:LoginUserService") {
		t.Fatalf("StopTrigger = %q, want exit:LoginUserService", got)
	}

	// OnLog trigger across split chunks.
	sw2, err := newStopWatch(StopConditions{OnLog: `KeyMilestone.*LoginComplete`})
	if err != nil {
		t.Fatal(err)
	}
	m2 := &Machine{stopWatch: sw2}
	p := &Process{label: "loginwindow"}
	m2.checkLogStop(p, "[KeyMilestone] state=")
	if m2.StopTrigger() != "" {
		t.Fatalf("triggered too early: %q", m2.StopTrigger())
	}
	m2.checkLogStop(p, "LoginComplete\n")
	if got := m2.StopTrigger(); !strings.Contains(got, "log:") || !strings.Contains(got, "LoginComplete") {
		t.Fatalf("StopTrigger = %q, want log:...LoginComplete", got)
	}

	// OnFrame trigger via machine event queue.
	sw3, err := newStopWatch(StopConditions{OnFrame: 2})
	if err != nil {
		t.Fatal(err)
	}
	m3 := &Machine{stopWatch: sw3}
	m3.ensureEvents()
	m3.onDisplayFrame(1)
	if m3.StopTrigger() != "" {
		t.Fatalf("frame 1 should not trigger OnFrame=2")
	}
	m3.onDisplayFrame(2)
	m3.onDisplayFrame(3)
	m3.onDisplayFrame(4)
	select {
	case fn := <-m3.events:
		fn()
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for frame stop event")
	}
	if got := m3.StopTrigger(); got != "frame:2" {
		t.Fatalf("StopTrigger = %q, want frame:2", got)
	}
	// Subsequent frames after threshold must not enqueue additional events.
	select {
	case <-m3.events:
		t.Fatalf("unexpected extra frame stop event enqueued")
	default:
	}
}
