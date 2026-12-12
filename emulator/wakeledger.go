package emulator

import "time"

// task.c enables the interrupt monitor at task creation. The ledger
// reports lifetime credits, with a refill debit against its current
// balance. Both TASK_POWER_INFO and proc_pid_rusage use the credits.
const (
	wakePeriod = 300 * time.Second
	wakeLimit  = 150 * 300
)

type wakeLedger struct {
	Interrupt, Idle, Short, Medium uint64
	Debit, Last                    uint64
	Forced                         [18]uint64
}

// sched_prim.c counts threads made runnable by an interrupt. On arm64
// ml_get_power_state also tests whether all CPUs were idle.
// limit(diverge): Wakeup attribution covers guest wait deadlines and timer events. Host interrupts and driver callout chains are not observable in the scheduler.
func (p *Process) timerWake(delay time.Duration) {
	m := p.m
	w := &p.usage.wakes
	w.Interrupt++
	if m.wasIdle {
		w.Idle++
	}
	switch {
	case delay <= 0:
	case delay <= 2*time.Millisecond:
		w.Short++
	case delay <= 5*time.Millisecond:
		w.Medium++
	}
	now := m.clock.ticks()
	period := durationTicks(wakePeriod)
	if now > w.Last && now-w.Last > period {
		periods := (now - w.Last) / period
		w.Debit += min(w.Interrupt-w.Debit, periods*wakeLimit)
		w.Last += periods * period
		if w.Debit == w.Interrupt {
			w.Last = now
		}
	}
}

// Focal and nonfocal threads share the same class ledger in sfi.c.
var sfiLedgerNames = [18]string{
	"", "DARWIN_BG", "APP_NAP", "MANAGED", "MANAGED",
	"DEFAULT", "DEFAULT", "OPTED_OUT", "OPTED_OUT", "UTILITY",
	"LEGACY", "LEGACY", "USER_INITIATED", "USER_INITIATED",
	"USER_INTERACTIVE", "USER_INTERACTIVE", "MAINTENANCE", "RUNAWAY_MITIGATION",
}

func (w *wakeLedger) forcedTime(name string) (uint64, bool) {
	var ticks uint64
	var found bool
	for class, group := range sfiLedgerNames {
		if class != 0 && group == name {
			ticks += w.Forced[class]
			found = true
		}
	}
	return ticks, found
}

type forcedWait struct {
	Class      int
	Start, End time.Duration
}

func (p *Process) accountForced(t *thread, elapsed time.Duration) {
	w := &t.forced
	if w.End != 0 && elapsed >= w.End {
		p.usage.wakes.Forced[w.Class] += durationTicks(w.End - w.Start)
		*w = forcedWait{}
	}
	if w.End == 0 && t.canRun() && !p.stopped && !p.inKextRPC {
		class := p.sfiClass(t)
		if end := p.m.sfi.Resume[class]; end > elapsed {
			*w = forcedWait{class, elapsed, end}
		}
	}
}
