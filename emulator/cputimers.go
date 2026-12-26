package emulator

import (
	"slices"
	"time"
)

// The timers of the time a process runs (setitimer's ITIMER_VIRTUAL and ITIMER_PROF) and the
// limit on that time (RLIMIT_CPU). Each counts down by what the process has used since it was
// last looked at: the first by its time as itself, the other two by that and its time in the
// kernel. At nothing a timer sends its signal and starts again from its interval, if it has
// one, and the limit sends SIGXCPU once and counts no more. As the kernel's source has it
// (bsd_ast in bsd/kern/kern_sig.c, kern_time.c, kern_resource.c) and as measured on a Mac
// (tests/kernel/signals/cputimers.c).
//
// A process that has one of them, or a timer of the clock's time, is run so many instructions
// at a time, and looked at in between: nothing else reaches a thread that computes and asks
// the kernel nothing (see step). Shared file mappings also require a
// preemption point to make a host write visible to a spinning thread.

const (
	sigXCPU   = 24
	sigVTAlrm = 26
	sigProf   = 27
	// quantum is how many instructions a process that is counted runs at a time.
	quantum = 200000
	// look is how long such a process goes on at most before it is looked at, when it stops
	// often of itself and so never runs its instructions out.
	look = time.Millisecond
)

// cpuTimer is one of the two timers: what is left of it, none if it is not set.
type cpuTimer struct {
	left, interval time.Duration
}

// cpuTimes is what a process has of them.
type cpuTimes struct {
	timers  [2]cpuTimer   // ITIMER_VIRTUAL and ITIMER_PROF
	limit   time.Duration // what is left before SIGXCPU, while limited
	limited bool          // the limit still counts
	looked  time.Time     // when its turn was last ended for it to be looked at
	spun    int           // how many times on end it has run its instructions out
	// The stretch it is running was started to run so many instructions; and until when it
	// goes on being run so after the last thing that asked for it is gone, since to change
	// from one way to the other has the engine translate all its code again.
	counting bool
	until    time.Time
}

// linger is how long a process goes on being counted after it has no more need to be: one
// that sets a timer and takes it off around each thing it does would otherwise pay for the
// change every time, some thousandths of a second, as measured.
const linger = 100 * time.Millisecond

// counted says whether the process is run so many instructions at a time.
func (p *Process) counted() bool {
	c, now := &p.cpu, p.m.clock.now()
	if p.timed() || len(p.m.mappedFiles) != 0 {
		c.until = now.Add(linger)
		return true
	}
	// Still in its linger, it is counted whether wanted or not: wanted, which looks at every
	// process's timers and queues, is asked only once that is over.
	if !c.until.IsZero() && now.Before(c.until) {
		return true
	}
	if p.m.wanted(p) {
		c.until = now.Add(linger)
		return true
	}
	return false
}

// timed says whether the process has a timer or a limit of its own to be told of.
func (p *Process) timed() bool {
	c := &p.cpu
	return c.active() || !p.itimer.due.IsZero()
}

func (c *cpuTimes) active() bool {
	return c.timers[0].left > 0 || c.timers[1].left > 0 || c.limited
}

// spins is how many times running its instructions out, with nothing asked of the kernel in
// between, a thread is taken to compute and no more: its turn is then ended for another that
// could use it. A thread that calls into the kernel more often can still use up
// its timesharing quantum (turn).
const spins = 25

// A thread in a tight system call loop still uses up a timesharing quantum.
// See threadrr.c for the measured standard quantum.
const turn = standardQuantumMS * time.Millisecond

// turnUp says whether the thread that runs in p has had its turn, another wanting one.
func (p *Process) turnUp() bool {
	m := p.m
	return m.turnOf == p.current && m.clock.now().Sub(m.turnSince) >= turn && m.wanted(p)
}

// wanted says whether anyone else could use the turn of the thread that runs in p: another
// thread, of any process, that can run, or that waits for a time to come; a kqueue with work,
// events or a timer to bring a thread for; or another process with a timer of the clock's
// time. One that waits for good has nothing to gain by it.
func (m *Machine) wanted(p *Process) bool {
	for _, q := range m.procs {
		if q.exited || q.stopped {
			continue
		}
		if q != p && !q.itimer.due.IsZero() {
			return true
		}
		// What a kqueue is to bring a thread for: work asked of the work queue, events that
		// are ready, a timer, a watched user kqueue with an armed timer or ready event; and
		// a port a timer will send to (mk_timer).
		for _, k := range q.kqueues {
			if k.request != nil || len(k.ready) > 0 || len(k.timers) > 0 {
				return true
			}
			// A Mach message can be the only thing that would start a
			// worker. Don't consume a port set's preposts in this check.
			for key, w := range k.ports {
				if w.flags&evDisable == 0 && q.owned(uint32(key.ident)).hasMessage() {
					return true
				}
			}
			for key, w := range k.kqs {
				if w.flags&evDisable != 0 {
					continue
				}
				if uq, ok := q.fds[key.ident].(*userKqueue); ok {
					if count, next := q.userKqueueReadyCount(uq, m.clock.now()); count > 0 || !next.IsZero() {
						return true
					}
				}
			}
		}
		for _, r := range q.names {
			if r.receive && !r.port.due.IsZero() {
				return true
			}
		}
		for _, t := range q.threads {
			if t == p.current && q == p {
				continue
			}
			if t.canRun() || t.state == waiting && !t.deadline.IsZero() {
				return true
			}
			if w := t.kevent; t.state == waiting && t.kind == waitKevent && w != nil && // in kevent, with a timer among what it waits for
				slices.ContainsFunc(w.q.notes, func(n *knote) bool { return n.event.filter == filterTimer && !n.disabled && !n.once }) {
				return true
			}
		}
	}
	return false
}

// Each thread keeps a separate starting point for each process timer.
// XNU task_vtimer_set resets all threads together, even on a periodic
// reload. task_vtimer_update debits just the thread returning to user mode.
func (t *thread) timerTicks() [3]uint64 {
	total := durationTicks(t.user + t.system)
	return [3]uint64{durationTicks(t.user), total, total}
}

func (p *Process) resetTimer(which int) {
	p.charge()
	for _, t := range p.threads {
		t.timerSeen[which] = t.timerTicks()[which]
	}
}

// Only ITIMER_PROF keeps a sub-microsecond interval for the next update.
// XNU samples often enough for itimerdecr's input to fit in tv_usec.
// A single emulated trap can last longer than a second. Keep the full
// debit even when several of those updates have to be combined.
func (t *thread) timerDelta(which int, now uint64) time.Duration {
	us := (now - t.timerSeen[which]) / ticksPerUS
	if us != 0 || which != 1 {
		t.timerSeen[which] = now
	}
	return time.Duration(us) * time.Microsecond
}

// cpuLook runs on the way back from a trap or a preemption (XNU bsd_ast).
// getitimer itself reads the amount left at the previous update.
func (p *Process) cpuLook() {
	c := &p.cpu
	// ast_taken_user has no pending wait. A call that blocks keeps its
	// debit until the thread resumes, or its own timer can abort it.
	if !c.active() || !p.current.canRun() {
		return
	}
	thread := p.current
	if p.m.multiCore() {
		p.account(thread, thread.inKernel)
	} else {
		p.charge()
	}
	used := thread.timerTicks()
	for i, sig := range []uint64{sigVTAlrm, sigProf} {
		t := &c.timers[i]
		if t.left == 0 {
			continue
		}
		d := thread.timerDelta(i, used[i])
		if t.left > d {
			t.left -= d
			continue
		}
		over := d - t.left
		t.left = t.interval
		if t.interval >= time.Second { // itimerdecr only carries over in this case
			t.left -= over % t.interval
		}
		if t.left != 0 {
			p.resetTimer(i)
		}
		p.cpuSignal(sig)
	}
	if c.limited {
		c.limit -= thread.timerDelta(2, used[2])
		if c.limit <= 0 {
			c.limit, c.limited = 0, false
			p.cpuSignal(sigXCPU)
		}
	}
}

// bsd_ast uses psignal_try_thread: try the thread whose time ran out
// first, then any willing thread. It remains a process signal for kqueue.
func (p *Process) cpuSignal(sig uint64) {
	s := pendingSignal{sig: sig, status: int32(sig)}
	if s.takes(p.current) {
		s.to = p.current
	}
	p.sendSignal(s)
}

// setCPUTimer is setitimer of one of the two: it counts from now, and is not counted down
// for being set.
func (p *Process) setCPUTimer(which int, value, interval time.Duration) {
	if value > 0 {
		p.resetTimer(which)
	}
	p.cpu.timers[which] = cpuTimer{value, interval}
}

// limitCPU is setrlimit of RLIMIT_CPU: what is left is the limit less what the process has
// used, and a process already past it is told at once.
func (p *Process) limitCPU(soft uint64) {
	c := &p.cpu
	c.limit, c.limited = 0, false
	if soft == rlimInfinity {
		return
	}
	p.resetTimer(2)
	used := p.charged[0] + p.charged[1]
	left := time.Duration(min(soft, 1<<31-1))*time.Second - used
	if left > 0 {
		c.limit, c.limited = left, true
		return
	}
	p.sendSignal(pendingSignal{sig: sigXCPU, status: sigXCPU})
}

// cpuCopied is what a process made of this one has, be it a copy or a program started beside
// it: no timer, and all of the limit to use, as measured.
func (p *Process) cpuCopied(child *Process) {
	if soft := p.rlimit(0)[0]; soft != rlimInfinity {
		child.cpu.limit, child.cpu.limited = time.Duration(min(soft, 1<<31-1))*time.Second, soft > 0
	}
}

// cpuBecomes is what a program the process becomes has: its timers, as measured, and all of
// the limit again, from the source.
func (p *Process) cpuBecomes(next *Process) {
	next.cpu.timers = p.cpu.timers
	p.cpuCopied(next)
}
