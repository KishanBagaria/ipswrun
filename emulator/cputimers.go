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
// the kernel nothing (see step). Counting instructions makes computing about 2.2 times as
// slow, so it is done for no other process.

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
	timers  [2]cpuTimer      // ITIMER_VIRTUAL and ITIMER_PROF
	limit   time.Duration    // what is left before SIGXCPU, while limited
	limited bool             // the limit still counts
	seen    [3]time.Duration // what it had used when each of the three was last counted down: as itself for the first, in all for the others
	looked  time.Time        // when its turn was last ended for it to be looked at
	spun    int              // how many times on end it has run its instructions out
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
	if p.timed() {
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
	return c.timers[0].left > 0 || c.timers[1].left > 0 || c.limited || !p.itimer.due.IsZero()
}

// spins is how many times running its instructions out, with nothing asked of the kernel in
// between, a thread is taken to compute and no more: its turn is then ended for another that
// could use it. A program that starts, or does its work, asks the kernel things far oftener,
// and keeps its turn until it waits, as it always has here: a turn ended sooner would have
// what is slow here and quick on a Mac, a program's start above all, lose to a short sleep
// of another's that it wins on a Mac.
const spins = 25

// turn is how long a thread that never waits keeps the engine while another could use it,
// whatever it asks the kernel meanwhile: a shell's loop asks something every time round. It
// is long, for the same reason: a second is more than a program takes to start here.
const turn = time.Second

// turnUp says whether the thread that runs in p has had its turn, another wanting one.
func (p *Process) turnUp() bool {
	m := p.m
	return m.turnOf == p.current && m.clock.now().Sub(m.turnSince) >= turn && m.wanted(p)
}

// wanted says whether anyone else could use the turn of the thread that runs in p: another
// thread, of any process, that can run, or that waits for a time to come; a kqueue with work,
// events or a timer to bring a thread for; or another process with a timer of the clock's
// time. One that waits for good has nothing to gain by it. Not seen: a message sent to a
// port a kqueue watches, by a thread that then computes.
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

// cpuUsed is what the process has used up to now, as itself and in all.
func (p *Process) cpuUsed() [2]time.Duration {
	u := p.usage
	if p.m.multiCore() {
		p.inFlight(&u)
	} else {
		u.enter(p.m.clock, u.kernel) // up to now, if it is the one running
	}
	return [2]time.Duration{u.user, u.user + u.system}
}

// cpuLook counts down by what the process has used since it was last looked at, in whole
// millionths of a second, and sends the signals that are due. It is done when the process's
// turn ends, as the kernel does it when a thread comes back from an interruption: what
// getitimer says is what was left then.
func (p *Process) cpuLook() {
	c := &p.cpu
	used := p.cpuUsed()
	spent := func(i int) time.Duration {
		d := (used[min(i, 1)] - c.seen[i]).Truncate(time.Microsecond)
		c.seen[i] += d
		return d
	}
	for i, sig := range []uint64{sigVTAlrm, sigProf} {
		t, d := &c.timers[i], spent(i)
		switch {
		case t.left == 0:
		case t.left > d:
			t.left -= d
		default:
			over := d - t.left
			t.left = t.interval
			if t.interval >= time.Second { // only then is what it ran past taken from the next, as the source has it
				t.left -= min(over, t.interval-time.Microsecond)
			}
			p.sendSignal(pendingSignal{sig: sig, status: int32(sig)})
		}
	}
	if d := spent(2); c.limited {
		if c.limit -= d; c.limit <= 0 {
			c.limit, c.limited = 0, false
			p.sendSignal(pendingSignal{sig: sigXCPU, status: sigXCPU})
		}
	}
}

// setCPUTimer is setitimer of one of the two: it counts from now, and is not counted down
// for being set.
func (p *Process) setCPUTimer(which int, value, interval time.Duration) {
	p.cpu.seen[which] = p.cpuUsed()[which]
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
	used := p.cpuUsed()[1]
	c.seen[2] = used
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
	used := next.cpuUsed()
	next.cpu.timers, next.cpu.seen = p.cpu.timers, [3]time.Duration{used[0], used[1], used[1]}
	p.cpuCopied(next)
}
