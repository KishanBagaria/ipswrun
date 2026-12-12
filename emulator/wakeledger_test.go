package emulator

import (
	"testing"
	"time"
)

func TestWakeLedgerRefill(t *testing.T) {
	now := time.Now()
	c := &clock{boot: now, stopped: now}
	p := &Process{m: &Machine{clock: c, wasIdle: true}}
	w := &p.usage.wakes
	w.Interrupt = wakeLimit
	c.warped = wakePeriod + time.Second
	p.timerWake(2 * time.Millisecond)
	if w.Interrupt != wakeLimit+1 || w.Debit != wakeLimit || w.Last != durationTicks(wakePeriod) || w.Short != 1 || w.Idle != 1 {
		t.Fatalf("partial refill: %+v", w)
	}
	p.m.wasIdle = false
	c.warped += wakePeriod
	p.timerWake(5 * time.Millisecond)
	if w.Interrupt != wakeLimit+2 || w.Debit != w.Interrupt || w.Last != c.ticks() || w.Medium != 1 || w.Idle != 1 {
		t.Fatalf("full refill: %+v", w)
	}
}
