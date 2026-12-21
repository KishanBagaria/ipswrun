//go:build (darwin && arm64) || (linux && arm64)

package emulator

import (
	"fmt"
	"runtime/debug"
	"sync"
	"time"
)

// multiCore reports whether m is configured to run threads in parallel across multiple hardware vCPUs.
func (m *Machine) multiCore() bool {
	return m != nil && m.cpus > 1 && m.backend != BackendUnicorn
}

// bindCurrent binds p.current and p.uc's active register context to t (caller holds m.mu).
func (p *Process) bindCurrent(t *thread) {
	p.current = t
	if e, ok := p.uc.(*vmEngine); ok && t != nil {
		e.bindContext(t.ctx)
	}
}

// quiesce kicks all vCPUs other than the current one executing EL0 in p's address space and waits
// until they have exited EL0 (syncing their registers to RAM if syncRegs is true).
func (p *Process) quiesce(syncRegs bool) {
	if !p.m.multiCore() {
		return
	}
	if e, ok := p.uc.(*vmEngine); ok {
		vmQuiesceSpace(e, vmCurrentVCPU(), syncRegs)
	}
}

// kickOtherVCPUs kicks all vCPUs other than the current one executing threads of p (non-blocking).
func (p *Process) kickOtherVCPUs() {
	p.kickWhere(func(*thread) bool { return true })
}

// kickForSignal kicks any other vCPU running a thread of p that can take signal s so the signal
// is delivered promptly rather than waiting for the thread's quantum to end.
func (p *Process) kickForSignal(s pendingSignal) {
	p.kickWhere(s.takes)
}

// kickWhere kicks every vCPU other than the current one that runs a thread of p for which want
// holds (non-blocking).
func (p *Process) kickWhere(want func(*thread) bool) {
	if !p.m.multiCore() {
		return
	}
	self := vmCurrentVCPU()
	for _, t := range p.threads {
		if c := t.runningOn; c != nil && c != self && want(t) {
			c.kick()
		}
	}
}

// syncThread ensures t's architectural registers (including SIMD) are synced into its vmContext
// in RAM if t is currently executing on another vCPU.
func (p *Process) syncThread(t *thread) {
	if !p.m.multiCore() || t == nil {
		return
	}
	self := vmCurrentVCPU()
	if c := t.runningOn; c != nil && c != self {
		if e, ok := p.uc.(*vmEngine); ok {
			c.waitOutOfGuest(e, true)
		}
	}
}

// mcEnterKext serializes access to the machine's single EL0 kext host across vCPUs.
func (m *Machine) mcEnterKext() func() {
	if !m.multiCore() || m.kextCond == nil { // serial initialization before the workers start
		return func() {}
	}
	if m.kextBusy {
		if c := vmCurrentVCPU(); c != nil {
			c.detachLoaded()
		}
		for m.kextBusy {
			m.kextCond.Wait()
		}
	}
	m.kextBusy = true
	return func() {
		m.kextBusy = false
		m.kextCond.Broadcast()
	}
}

// mcWaitKextReply parks the calling vCPU while other vCPUs run daemons (e.g. fairplayd) to reply
// on replyPort during a synchronous kext->userland Mach RPC. Caller holds m.mu.
//
// A call into the kexts that another vCPU makes meanwhile runs on top of the one that waits, on
// the kexts' one set of registers and stack, as on one CPU it runs from the scheduler the wait
// runs. One that waits for a reply in turn is gone back to first: a wait whose reply came goes
// on only once every call made on top of it has returned, as on one CPU, where it cannot go on
// before.
func (m *Machine) mcWaitKextReply(caller *Process, replyPort *port) (machMessage, bool) {
	depth := -1
	if m.kext != nil {
		depth = m.kext.callDepth
	}
	above := func() bool { return depth >= 0 && m.kext.callDepth != depth }
	m.kextRPCWaits++
	defer func() { m.kextRPCWaits-- }()
	if c := vmCurrentVCPU(); c != nil {
		c.detachLoaded()
	}
	savedRunning := m.running
	var savedThread *thread
	if caller != nil {
		savedThread = caller.current
		caller.inKextRPC = true
	}
	wasStepping := m.stepping
	m.stepping = false
	m.activeCores--
	replyPort.onPost = func() {
		m.schedCond.Broadcast()
	}
	m.schedCond.Broadcast()
	defer func() {
		replyPort.onPost = nil
		m.activeCores++
		if caller != nil {
			caller.inKextRPC = false
			caller.bindCurrent(savedThread)
		}
		m.running = savedRunning
		m.stepping = wasStepping
	}()

	// At the machine's end too the calls on top unwind first: theirs are the registers and stack.
	for len(replyPort.queue) == 0 && !replyPort.dead && !m.mcDone || above() {
		m.schedCond.Wait()
	}
	if len(replyPort.queue) == 0 {
		return machMessage{}, false
	}
	msg := replyPort.queue[0]
	replyPort.queue = replyPort.queue[1:]
	replyPort.taken(msg)
	return msg, true
}

// runMultiCore runs the guests in parallel across m.cpus hardware vCPUs until the main guest exits
// (and any settle period finishes) or a fatal stop/timeout occurs.
func (m *Machine) runMultiCore(timeout time.Duration) (err error) {
	// One more than the machine has, where the host allows it: the workers run guests and
	// nothing else, and what the coordinator has to run on a virtual CPU (the kexts, for an
	// interrupt the host raised) is run on the spare (see vmDo).
	vcpus, err := vmEnsureVCPUs(m.cpus + 1)
	if err != nil {
		if vcpus, err = vmEnsureVCPUs(m.cpus); err != nil {
			return err
		}
	}
	vcpus = vcpus[:m.cpus]
	m.ensureEvents()
	if m.hostTTY != nil {
		if err := m.hostTTY.start(); err != nil {
			return fmt.Errorf("terminal: %w", err)
		}
		defer m.hostTTY.close()
	}

	m.deadline = m.clock.now().Add(timeout)
	if err := m.startLive(); err != nil {
		return fmt.Errorf("the live display: %w", err)
	}
	defer m.stopLive()
	m.startInput()
	m.running = m.procs[0]
	m.schedCond = sync.NewCond(&m.mu)
	m.kextCond = sync.NewCond(&m.mu)
	m.mcVCPUs = vcpus
	m.mcWake = make(chan struct{}, 1)
	m.mcDone = false
	m.mcErr = nil
	m.mcTimedOut.Store(false)
	m.mcNextWake = time.Time{}
	m.mcMaintNeeded = false
	m.activeCores = 0
	m.mcRRProc = 0

	// Detach any contexts left loaded from pre-run initialization and mark all vCPUs as active workers
	// before starting any worker loop so cross-vCPU register inspection never calls c.do() on a worker.
	for _, c := range vcpus {
		c.do(c.detachLoaded)
		c.inWorker.Store(true)
	}
	defer func() {
		for _, c := range vcpus {
			c.inWorker.Store(false)
		}
	}()

	// Launch one worker loop on each vCPU's dedicated OS thread.
	dones := make([]chan any, len(vcpus))
	for i, c := range vcpus {
		cpuID, vcpu := i, c
		dones[i] = vcpu.startAsync(func() {
			m.vcpuWorker(cpuID, vcpu)
		})
	}

	// Coordinator loop: pumps host events (network/TTY/stdin) and timers (sleep/kevent/itimer/deadline/settling).
	m.mcCoordinator()

	// Wait for all vCPU workers to finish and collect any unexpected panic.
	var workerPanic any
	for _, ch := range dones {
		if r := <-ch; r != nil && workerPanic == nil {
			workerPanic = r
		}
	}
	m.mcVCPUs = nil
	if workerPanic != nil {
		panic(workerPanic)
	}
	return m.mcErr
}

func (m *Machine) mcSignalCoordinator() {
	select {
	case m.mcWake <- struct{}{}:
	default:
	}
}

func (m *Machine) mcSetWakeLocked(t time.Time) {
	if !t.Equal(m.mcNextWake) {
		m.mcNextWake = t
		m.mcSignalCoordinator()
	}
}

func (m *Machine) mcUpdateWakeLocked(t time.Time) {
	if t.IsZero() {
		return
	}
	if m.mcNextWake.IsZero() || t.Before(m.mcNextWake) {
		m.mcNextWake = t
		m.mcSignalCoordinator()
	}
}

func (m *Machine) mcKickAllLocked(skip *vmVCPU) {
	for _, c := range m.mcVCPUs {
		if c != nil && c != skip {
			c.kick()
		}
	}
}

func (m *Machine) mcFinishLocked(self *vmVCPU) {
	m.mcDone = true
	m.mcKickAllLocked(self)
	m.schedCond.Broadcast()
	m.mcSignalCoordinator()
}

func (m *Machine) mcFailLocked(self *vmVCPU, proc *Process, err error) {
	if m.mcErr == nil {
		m.enrichStopError(err, proc)
		m.mcErr = err
	}
	m.mcFinishLocked(self)
}

// mcCoordinator pumps host events and wake timers until all vCPUs are signaled to stop.
// It never executes guest or kext EL0 code (which must run on vCPU threads); instead it sets
// mcMaintNeeded and wakes or kicks vCPU workers to run mcMaintenanceLocked on their own threads.
func (m *Machine) mcCoordinator() {
	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerC = nil
		}
	}
	defer stopTimer()

	for {
		m.mu.Lock()
		if m.mcDone {
			m.mu.Unlock()
			return
		}
		now := m.clock.now()
		limit := m.mcRunLimitLocked()
		wake := earlier(m.mcNextWake, limit)
		m.mu.Unlock()

		stopTimer()
		if !wake.IsZero() {
			wait := wake.Sub(now)
			if wait <= 0 {
				wait = 100 * time.Microsecond
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case f := <-m.events:
			// A kext's wait in place (runUntilWoken) holds the lock while it waits for just
			// this: what the host brought is handed to it, and not held here for a lock that
			// is not let go until it comes.
			handed := false
			for !m.mu.TryLock() {
				if m.waitsForHost.Load() {
					select {
					case m.handed <- f:
						handed = true
					default: // what was handed before is not taken yet
					}
					if handed {
						break
					}
				}
				time.Sleep(50 * time.Microsecond)
			}
			if handed {
				continue
			}
			if !m.mcDone {
				m.mcRunGuardedLocked(func() {
					f()
					m.hostEvents()
				})
				m.mcMaintNeeded = true
				if m.activeCores >= len(m.mcVCPUs) {
					m.mcKickAllLocked(nil)
				}
				m.schedCond.Broadcast()
			}
			m.mu.Unlock()

		case <-timerC:
			m.mu.Lock()
			if !m.mcDone {
				m.mcNextWake = time.Time{}
				now := m.clock.now()
				limit := m.mcRunLimitLocked()
				if !now.Before(limit) {
					m.mcTimedOut.Store(true)
					m.mcKickAllLocked(nil)
				} else if m.activeCores >= len(m.mcVCPUs) {
					m.mcKickAllLocked(nil)
				}
				m.mcMaintNeeded = true
				m.schedCond.Broadcast()
			}
			m.mu.Unlock()

		case <-m.mcWake:
			// Recompute timer / check mcDone.
		}
	}
}

// mcRunGuardedLocked executes fn while m.mu is held, converting any stop/fault panic into m.mcErr.
func (m *Machine) mcRunGuardedLocked(fn func()) {
	defer func() {
		if r := recover(); r != nil {
			err, proc := stopErrProc(r)
			if err == nil {
				err = fmt.Errorf("emulator bug: %v\n%s", r, debug.Stack())
			}
			m.mcFailLocked(nil, proc, err)
		}
	}()
	fn()
}

// mcRunLimitLocked is when the run ends: its deadline, or the end of settling once the main
// guest has exited, if that comes first.
func (m *Machine) mcRunLimitLocked() time.Time {
	if m.procs[0].exited && !m.skipSettle && !m.settling.IsZero() && m.settling.Before(m.deadline) {
		return m.settling
	}
	return m.deadline
}

// mcMaintenanceLocked processes host events, deferred callbacks, kext timers, process timers/kqueues,
// expired thread deadlines, and last-thread process exits. Caller holds m.mu.
func (m *Machine) mcMaintenanceLocked() (until time.Time, live, stuck bool) {
	m.mcMaintNeeded = false
	m.giveBackEnded()
	for {
		m.hostEvents()
		m.runDeferred()
		until, live, stuck = m.sweep(m.clock.now())
		if len(m.deferred) == 0 {
			m.mcSetWakeLocked(until)
			return until, live, stuck
		}
	}
}

// mcHasRunnableLocked reports whether any runnable thread is waiting for a vCPU.
func (m *Machine) mcHasRunnableLocked() bool {
	for _, p := range m.procs {
		if p.exited || p.stopped || p.inKextRPC {
			continue
		}
		for _, t := range p.threads {
			if p.dispatchable(t) && t.runningOn == nil {
				return true
			}
		}
	}
	return false
}

// mcNextRunnableLocked picks the next runnable thread not currently assigned to a vCPU using
// round-robin across processes and threads. Caller holds m.mu.
func (m *Machine) mcNextRunnableLocked() (*Process, *thread) {
	n := len(m.procs)
	if n == 0 {
		return nil, nil
	}
	start := m.mcRRProc % n
	for k := range n {
		idx := (start + k) % n
		p := m.procs[idx]
		if p.exited || p.stopped || p.inKextRPC || len(p.threads) == 0 {
			continue
		}
		tn := len(p.threads)
		tStart := p.mcRRThread % tn
		for i := range tn {
			ti := (tStart + i) % tn
			if t := p.threads[ti]; p.dispatchable(t) && t.runningOn == nil {
				p.mcRRThread = (ti + 1) % tn
				m.mcRRProc = (idx + 1) % n
				return p, t
			}
		}
	}
	return nil, nil
}

func (m *Machine) mcHandleProcessExitLocked(p *Process) {
	m.exitWith(p)
	m.schedCond.Broadcast()
}

// vcpuWorker is the main loop executed on each hardware vCPU's dedicated OS thread.
func (m *Machine) vcpuWorker(cpuID int, c *vmVCPU) {
	m.mu.Lock()
	locked := true
	var curProc *Process
	var curThread *thread
	// release gives up the thread this vCPU runs: its registers go to RAM before runningOn is
	// cleared, so any other vCPU can safely pick up or inspect it.
	release := func() {
		c.detachLoaded()
		if curThread != nil {
			curProc.stir() // what it did on this CPU is looked at afresh (see sweep)
			curProc.account(curThread, false)
			curThread.since = time.Time{}
			curThread.runningOn = nil
			curProc, curThread = nil, nil
			m.activeCores--
		}
		m.schedCond.Broadcast()
	}
	defer func() {
		if !locked {
			m.mu.Lock()
			locked = true
		}
		if r := recover(); r != nil {
			err, proc := stopErrProc(r)
			if err == nil {
				err = fmt.Errorf("emulator bug on cpu %d: %v\n%s", cpuID, r, debug.Stack())
			} else if proc == nil {
				proc = curProc
			}
			m.mcFailLocked(c, proc, err)
		}
		release()
		c.markLeaveGuest()
		m.mu.Unlock()
	}()

	for {
		if m.mcDone {
			return
		}
		if m.stopTriggered() {
			m.mcFinishLocked(c)
			return
		}
		until, live, stuck := m.mcMaintenanceLocked()
		if m.mcDone {
			return
		}
		if m.stopTriggered() {
			m.mcFinishLocked(c)
			return
		}
		main := m.procs[0]
		now := m.clock.now()
		owed := main.exited && (m.skipSettle || now.Before(m.settling)) && m.hostOwes() // as in run
		if main.exited && (!live || m.skipSettle || !now.Before(m.settling)) && !owed {
			m.mcFinishLocked(c)
			return
		}

		p, t := m.mcNextRunnableLocked()
		if t == nil {
			// Nothing to run here: a context this vCPU has loaded (the kext host's, after its
			// timers ran in the maintenance above) goes back to RAM before the vCPU waits, as
			// another vCPU that needs it cannot have this one give it up while it waits.
			c.detachLoaded()
			if m.activeCores > 0 {
				m.mcUpdateWakeLocked(until)
				m.schedCond.Wait()
				continue
			}
			// All cores are idle and no thread can run.
			m.wasIdle = true
			if !main.exited && m.checkHostStdin() {
				continue
			}
			if owed || !main.exited && m.hostLive() {
				limit := earlier(until, m.deadline)
				if main.exited {
					limit = earlier(limit, m.settling)
				}
				if !main.exited && !m.clock.now().Before(m.deadline) {
					stopKind(StopTimeout, "timed out with every thread waiting, and nothing come from beyond the machine")
				}
				m.mcUpdateWakeLocked(limit)
				m.schedCond.Wait()
				continue
			}
			if m.idle(until, stuck) {
				m.mcFinishLocked(c)
				return
			}
			if m.cfg.FastClock && !until.IsZero() {
				if m.clock.advanceTo(earlier(until, m.deadline)) {
					continue
				}
			}
			m.mcUpdateWakeLocked(until)
			m.schedCond.Wait()
			continue
		}

		if t.leaving != nil && t.canRun() {
			p.exitCode, p.exited = *t.leaving, true
			m.mcHandleProcessExitLocked(p)
			continue
		}

		// Claim (p, t) on this vCPU.
		m.wasIdle = false
		t.runningOn = c
		curProc, curThread = p, t
		m.activeCores++
		if m.mcHasRunnableLocked() {
			m.schedCond.Broadcast()
		}
		m.mcUpdateWakeLocked(until)

		m.mcRunThreadLocked(cpuID, c, p, t, &locked)
		release()
	}
}

func (m *Machine) mcRunThreadLocked(cpuID int, c *vmVCPU, p *Process, t *thread, locked *bool) {
	e := p.uc.(*vmEngine)
	ctx := e.bindContext(t.ctx)
	p.current = t
	m.running = p

	t.relaunched = false
	p.deliver()
	if fb := t.excFallback; fb != nil {
		t.excFallback = nil
		p.faultToSignal(*fb, t.pc)
	}
	p.takeSignals()
	if p.exited {
		m.mcHandleProcessExitLocked(p)
		return
	}
	if !t.canRun() || p.stopped || p.inKextRPC {
		return
	}

	ctx.st.pc = t.pc
	t.since = m.clock.now()
	t.inKernel = false
	turnStart := t.since
	// takeSignals delivers what signals t can take now; false is p ended by one.
	takeSignals := func() bool {
		p.takeSignals()
		if p.exited {
			m.mcHandleProcessExitLocked(p)
			return false
		}
		ctx.st.pc = t.pc
		return true
	}
	defer func() {
		if c.deadlineMicros != 0 {
			c.be.setDeadline(0)
			c.deadlineMicros = 0
		}
	}()
	needArm := true
	// runnable is whether a thread waits for a vCPU, while fresh: looked at with the lock held
	// since and no signal taken. unserved is that an exit of the thread's was left for the sweep
	// to serve, which keeps its turn as short as if one waited.
	var runnable, fresh, unserved bool

	for {
		if m.mcDone || p.exited || p.stopped || p.inKextRPC || !t.canRun() {
			return
		}
		// A remote signal can kick us between markEnterGuest and run,
		// skipping dispatchExit. Serving timers can also queue a signal
		// after the syscall check. Deliver before resetting the kick.
		if len(p.pending) != 0 {
			fresh = false
			if !takeSignals() || p.stopped || !t.canRun() {
				return
			}
		}
		now := m.clock.now()
		limit, settling := m.mcRunLimitLocked(), m.procs[0].exited
		if !now.Before(limit) || m.mcTimedOut.Load() {
			if settling {
				m.mcFinishLocked(c)
				return
			}
			stopKind(StopTimeout, "timed out at %s lr %s", p.where(ctx.st.pc), p.where(ctx.st.reg(regLR, ctx.get)))
		}

		rem := limit.Sub(now)
		remMicros := uint64(max(rem.Microseconds(), 100))
		if !fresh {
			runnable = unserved || m.mcHasRunnableLocked()
		}
		var quantumMicros uint64
		switch {
		case p.timed():
			quantumMicros = min(uint64(vmQuantumMicros), remMicros)
		case runnable:
			quantumMicros = min(uint64(5000), remMicros)
		default:
			quantumMicros = min(uint64(100_000), remMicros)
		}

		c.load(e, ctx)
		needFlush, needICache := c.enter(ctx, uint32(cpuID))
		if needArm || quantumMicros != c.deadlineMicros || c.be.deadlineExpired() {
			c.be.setDeadline(quantumMicros)
			c.deadlineMicros = quantumMicros
			needArm = false
		}

		// Mark in-guest BEFORE releasing m.mu so any concurrent quiesce/shootdown sees this vCPU.
		c.markEnterGuest(e)
		*locked = false
		m.mu.Unlock()

		// Execute EL0 natively in parallel with zero locks held.
		var exit vmExit
		var runErr error
		ran := false
		var cap vmCapturedExit
		unlockedAt := m.clock.now()
		for {
			ran = false
			if !c.kicked.Load() && !m.mcTimedOut.Load() {
				exit, runErr = c.be.run(true)
				vm.exits.Add(1)
				ran = true
			}
			if !ran {
				c.needFlush = c.needFlush || needFlush
				c.needICache = c.needICache || needICache
				break
			}
			cap = c.captureExit(ctx, exit, needFlush, needICache, quantumMicros != 0)
			if runErr != nil || !m.mcAnswerClock(c, e, ctx, cap, unlockedAt) {
				break
			}
			needFlush, needICache = c.enter(ctx, uint32(cpuID))
		}

		// Deadlock-free BKL re-acquisition: if contended or sync requested, sync registers to RAM
		// BEFORE clearing inGuest and blocking on m.mu.Lock().
		if c.wantSync.Load() || !m.mu.TryLock() {
			c.detachLoaded()
			c.markLeaveGuest()
			m.mu.Lock()
			*locked = true
		} else {
			*locked = true
			c.markLeaveGuest()
		}

		fresh = false // the other vCPUs had the lock meanwhile

		// Re-bind Process/Engine/Machine to THIS thread under m.mu.
		e.curCtx = ctx
		p.current = t
		m.running = p
		m.stepping = true
		p.resume = false
		p.yield = false
		t.pc = ctx.st.pc
		p.account(t, true)

		if runErr != nil {
			m.stepping = false
			stopf("virtualization run: %v", runErr)
		}
		if m.mcDone || p.exited || p.stopped || !t.canRun() {
			m.stepping = false
			return
		}
		if !ran {
			m.stepping = false
			if m.mcMaintNeeded || m.mcHasRunnableLocked() {
				return
			}
			p.account(t, false)
			continue
		}

		_, dispErr := e.dispatchExit(c, ctx, cap, 0)
		m.stepping = false
		t.pc = ctx.st.pc

		if s := p.guestFault; s != nil {
			p.guestFault, p.fault = nil, ""
			p.faulted(*s, t.pc)
			if p.exited {
				m.mcHandleProcessExitLocked(p)
				return
			}
			ctx.st.pc = t.pc
			if !t.canRun() || p.stopped {
				return
			}
			p.account(t, false)
			continue
		}
		if dispErr != nil {
			reason := p.fault
			if reason == "" {
				reason = "no hook reported a cause"
			}
			stopf("%v: %s at %s lr %s", dispErr, reason, p.where(t.pc), p.where(p.uc.reg(regLR)))
		}
		if p.fault != "" {
			panic(stop{message: p.fault, kind: p.faultKind, call: p.faultCall, where: p.faultWhere, proc: p})
		}

		if len(m.deferred) > 0 {
			m.runDeferred()
			// Re-bind in case deferred touched another process, and deliver any answer (e.g. fork).
			if !p.exited {
				e.curCtx = ctx
				p.current = t
				m.running = p
				if t.canRun() {
					p.deliver()
				}
			}
		}

		if p.exited {
			if !p.becoming {
				m.mcHandleProcessExitLocked(p)
			}
			return
		}

		if t.canRun() && !p.stopped && !takeSignals() {
			return
		}
		if p.timed() && m.clock.now().Sub(p.cpu.looked) >= look {
			p.cpuLook()
			p.cpu.looked = m.clock.now()
			if !p.exited && t.canRun() && !takeSignals() {
				return
			}
		}

		if !t.canRun() || p.stopped || p.inKextRPC || p.yield || m.mcMaintNeeded {
			return // the vCPU's next look (maintenance, release) serves the process and wakes the others
		}
		if m.activeCores < len(m.mcVCPUs) {
			// Serve the exit, then look over the machine's threads once: a CPU is free for
			// a thread the exit made runnable, a work queue's above all.
			p.stir()
			// Keep coordinator timer updated if this syscall armed a new timer or kqueue work.
			if until := p.serve(m.clock.now()); !until.IsZero() {
				m.mcUpdateWakeLocked(until)
			}
			runnable, fresh, unserved = m.mcHasRunnableLocked(), true, false
			if runnable {
				m.schedCond.Broadcast()
			}
		} else {
			// Every CPU has a thread: one the exit made runnable could not run before a CPU
			// let go of its own. The thread goes on, its turn as long as it is where threads
			// wait for a CPU, and the CPU's look when it lets go (the sweep) serves the process,
			// as the end of a turn does on one CPU.
			runnable, fresh, unserved = true, true, true
		}
		if cap.deadlineExpired {
			needArm = true
		}
		if runnable && (cap.deadlineExpired || m.clock.now().Sub(turnStart) >= 5*time.Millisecond) {
			return
		}

		p.account(t, false)
	}
}

// mcAnswerClock answers a thread's read of the clock, the fast traps -3 and -4
// (mach_absolute_time and mach_continuous_time, one clock as no time is spent asleep), without
// the machine's lock: the clock is read under its own, and nothing else is looked at, as xnu's
// sleh.c returns from these two straight to the thread. Whatever is to reach the thread (a
// signal, a stop, a timer, another vCPU waiting for this one) kicks its vCPU, and a vCPU that
// was kicked, or whose quantum is over, takes the way through the lock as any other exit does.
// False if the exit is not one to answer so.
func (m *Machine) mcAnswerClock(c *vmVCPU, e *vmEngine, ctx *vmContext, cap vmCapturedExit, unlockedAt time.Time) bool {
	if !cap.vectorTrap || cap.esr>>26 != 0x15 || cap.deadlineExpired || ctx.st.pstate&0xF != 0 || c.kicked.Load() || c.wantSync.Load() {
		return false
	}
	// A space whose mappings changed is entered through the kernel's flush, as the way
	// through the lock enters it.
	if c.needFlush || c.needICache || e.tlbGen.Load() != c.seenTLBGen[e.id] || e.icacheGen.Load() != c.seenICacheGen[e.id] {
		return false
	}
	if n := uint32(ctx.st.reg(regX0+16, ctx.get)); n != 0xFFFFFFFD && n != 0xFFFFFFFC {
		return false
	}
	// A thread that reads the clock while it waits for another (a spin) still comes to the
	// lock once a quantum, where a thread waiting for a processor takes its turn.
	now := m.clock.now()
	if now.Sub(unlockedAt) >= vmQuantumMicros*time.Microsecond {
		return false
	}
	vm.traps.Add(1)
	ctx.st.setReg(regX0, durationTicks(now.Sub(m.clock.boot)), ctx.set)
	return true
}
