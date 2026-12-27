package emulator

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// The threads of a process share its address space. On a single virtual CPU they take turns via
// cooperative blocking and quantum preemption (see Machine.schedule); with multiple virtual CPUs
// (--cpus > 1 on Hypervisor.framework or KVM) runnable threads across processes execute in
// parallel on separate hardware vCPUs (see Machine.runMultiCore).

type threadState uint8

const (
	runnable threadState = iota
	waiting              // for what the wait fields say
	parked               // a work queue thread with nothing to do
	dead
)

type waitKind uint8

const (
	waitNone waitKind = iota
	waitUlock
	waitMutex
	waitCond
	waitSemaphore
	waitSleep
	waitMachSleep
	waitWorkloop
	waitSignal
	waitRWLock
	waitPort
	waitPipe
	waitSelect
	waitChild
	waitSpawn
	waitKevent
	waitResolver
	waitRange
	waitNamed     // for a semaphore that has a name (see semaphores.go)
	waitSysV      // in semop, for a System V semaphore (see sysvsem.go)
	waitFsevents  // in read, for a change to a file (see fsevents.go)
	waitException // suspended waiting for a Mach exception handler reply (see signals.go)
	waitEventlink
	waitSend
	waitFreeze // a call held while the volumes are frozen (see freeze.go)
)

var waitNames = [...]string{"nothing", "a lock word", "a mutex", "a condition", "a semaphore", "a deadline", "a Mach deadline", "its turn on a workloop", "a signal", "a read-write lock", "a Mach message", "a pipe", "a descriptor to be ready", "a child to end", "a process it is starting", "an event of a kqueue", "the kernel to ask who a user is", "a lock on part of a file", "a semaphore with a name", "a System V semaphore or message", "a change to a file", "an exception handler", "a Mach eventlink", "space in a Mach port queue", "the volumes to be thawed"}

// excAction is one Mach exception port handler registered on a thread.
type excAction struct {
	port     *port
	behavior uint32
	flavor   uint32
}

// thread is one guest thread. Its registers are in ctx whenever it is not the one running.
type thread struct {
	id int
	of *Process // whose it is, once a sweep has seen it or newThread made it: for wake, which ends the process's quiet
	// What it has had of the CPU, as the user and in the kernel: its part of the process's usage.
	user, system time.Duration
	load         threadLoad
	timerSeen    [3]uint64         // saved Mach ticks for ITIMER_VIRTUAL, ITIMER_PROF and RLIMIT_CPU
	since        time.Time         // multi-core: when this thread entered user/kernel execution; zero when not running
	inKernel     bool              // multi-core: whether this thread is currently in kernel (syscall/trap/fault)
	dit          uint64            // PSTATE.DIT (ARMv8.4 data-independent timing), per-thread architectural state
	runningOn    *vmVCPU           // multi-core: non-nil while this thread is currently assigned to a vCPU
	port         uint32            // what mach_thread_self names it
	name         string            // what it named itself (see procctl.go)
	taken        *takenPlace       // the user and group whose takenPlace it has taken, if any (see threadidentity.go)
	importance   int32             // how much it said it matters beside the task's other threads (see threadpolicy.go)
	sigwait      uint32            // the signals it waits to be handed, in sigwait
	sigwaitOut   uint64            // and where the one it is handed is to be written
	fixed        bool              // it said it does not share time
	constraint   threadConstraint  // THREAD_TIME_CONSTRAINT_POLICY
	link         *port             // eventlink being waited on
	voucher      *port             // thread voucher, independent of its send rights
	work         *workInterval     // the work interval it is in, if any (see workintervals.go)
	darwinBG     bool              // setpriority(PRIO_DARWIN_THREAD, 0, PRIO_DARWIN_BG)
	excPorts     map[int]excAction // per-exception-type handlers set by thread_set_exception_ports
	exc          *pendingException // in-flight Mach exception awaiting reply
	excFallback  *pendingSignal    // POSIX fault signal to deliver when switched back in after unhandled Mach exception
	self         *port             // what that names: the thread, as the kernel answers for it
	read         *port             // the port another process reads it by, while one has it (see kernelPort.read)
	ctx          uintptr
	pc           uint64
	tsd          uint64
	amxUsed      bool      // a disabled coprocessor faults differently after its first SET
	amx          *amxState // non-nil while AMX is enabled on this thread (AMX_SET .. AMX_CLR)
	state        threadState
	suspendCount uint32 // Mach user_stop_count (thread_suspend / thread_resume)

	kind        waitKind
	key         uint64 // the address or port waited on
	mutexSeq    uint32 // the waiter's place in a psynch mutex
	condSeq     uint32 // waiter's L sequence number in psynch_cvwait
	ulockOwner  uint32 // current owner port for a contended unfair lock
	ulockOp     uint32
	ulockObject *sharedMemory
	ulockOffset uint64
	ulockAddr   uint64 // non-zero while counted in ulock_wait's remaining-waiter count on this address
	order       uint64 // waiters on one key are woken in the order they came
	ready       uint64 // when it came to be able to run, by runnableSeq
	forced      forcedWait
	timerDelay  time.Duration
	deadline    time.Time // zero: none
	late        result    // what the wait returns once the deadline passes
	// expired, of a wait whose answer at the deadline depends on how far it had got (a timed
	// send or receive of a socket), makes that answer then.
	expired func() result

	// answer, when set, is what the call the thread is in returns instead of its handler's value.
	// It is put in the registers when the thread next has the engine.
	answer *result
	// relaunched says the registers in ctx are a new start, not where the thread left off.
	relaunched bool

	reply     uint32 // the port it waits on for the answer to a synchronous message, once it asked for one
	sending   *pendingSend
	receiving *message    // of a thread waiting for a Mach message: where it wants it
	waited    *longWait   // what it waits for and since when, where long waits are told of (see waits.go)
	pipeOp    *pipeOp     // of a thread waiting on a pipe: what it is in the middle of
	leaving   *int        // of a thread whose exit waits for a terminal (see terminals.go): the status to end with
	rangeWait *rangeWait  // of one waiting for a lock on part of a file: which
	selecting *selecting  // of a thread waiting in select: what it asked about
	polling   *polling    // or in poll
	kevent    *keventWait // of a thread waiting in kevent: on which kqueue, and where its events go
	cwd       string      // its working directory, if it has one of its own (see sysPthreadChdir)
	waiting4  *waiting4   // of a thread waiting for a child to end: which, and where to say how
	// aioSuspend, of a thread waiting in aio_suspend, is the control blocks one of which done wakes it.
	aioSuspend []uint64

	sigmask   uint32 // the signals it blocks
	cancel    cancellation
	deaf      bool      // it takes no more signals at all (__disable_threadsignal)
	altstack  [2]uint64 // its alternate signal stack, if it has one: where, and its size
	onstack   bool      // a handler of its is running on that stack
	suspended *uint32   // mask before sigsuspend or pselect, restored by return or sigreturn
	sleeping  bool      // that call is the one libc sleeps with, which a signal interrupts
	arg0      uint64    // the first argument of the system call it is in, which the answer is put in place of

	control threadControl
	pthread uint64  // of a work queue thread: its pthread, which sits on top of its stack
	serving *kqueue // of a work queue thread: whose events it was started for, if any
}

// result is what a call returns: x0, and the carry flag by which a BSD call says x0 is an errno.
type result struct {
	x0    uint64
	carry bool
}

var timedOut = result{eTIMEDOUT, true}

const (
	kernTimedOut       = 49 // KERN_OPERATION_TIMED_OUT
	mainThreadPort     = 0x103
	workerStackSize    = 512 << 10
	workerEvents       = 16 // WQ_KEVENT_LIST_LEN
	maxThreads         = 256
	ulockCancelPoint   = 0x00020000
	ulockNoErrno       = 0x01000000
	ulockWakeAll       = 0x100
	ulockWakeThread    = 0x200
	pthreadStartCustom = 0x01000000
	pthreadStartTSDSet = 0x10000000 // told to the thread: its thread data register is already set
	condIncrement      = 0x100      // one waiter in a condition variable's sequence words

	// What a work queue thread is told about itself when it starts.
	wqPrioQOS      = 0x00004000
	wqOvercommit   = 0x00010000
	wqReuse        = 0x00020000
	wqNewSPI       = 0x00040000
	wqKevent       = 0x00080000 // started for events
	wqEventManager = 0x00100000
	wqTSDBaseSet   = 0x00200000
	wqWorkloop     = 0x00400000 // started for a workloop's events
	wqCooperative  = 0x01000000 // of the pool Swift concurrency runs on

	// Flags of a pthread_priority_t, beside its class.
	priorityOvercommit   = 0x80000000
	priorityCooperative  = 0x08000000
	priorityEventManager = 0x02000000 // for the thread that manages libdispatch's events
)

func (p *Process) newThread() *thread {
	if len(p.threads) >= maxThreads {
		return nil
	}
	p.nextThread++
	t := &thread{id: p.nextThread, ctx: p.uc.newContext()}
	t.port = p.threadSelf(t)
	t.ready = runnableSeq.Add(1)
	p.threads = append(p.threads, t)
	t.of, p.quiet = p, false
	return t
}

// launch points a thread that is not running at an entry point, with the arguments in x0…
func (p *Process) launch(t *thread, pc, sp uint64, args ...uint64) {
	p.uc.save(t.ctx) // the system registers every thread shares; the rest is set here
	for i := 0; i < 31; i++ {
		p.uc.setContextReg(t.ctx, xrID(uint32(i)), 0)
	}
	for i, a := range args {
		p.uc.setContextReg(t.ctx, regX0+i, a)
	}
	p.uc.setContextReg(t.ctx, regSP, sp)
	p.uc.setContextReg(t.ctx, regPC, pc) // for a signal it takes before it has run: where it was is where it starts
	p.uc.setContextReg(t.ctx, regTPIDRRO, t.tsd)
	t.pc, t.state, t.answer, t.relaunched = pc, runnable, nil, true
}

// wait takes the calling thread off the engine until wake, or until the deadline if there is one.
func (p *Process) wait(kind waitKind, key uint64, deadline time.Time, late result) {
	p.waitOn(p.current, kind, key, deadline, late)
}

func (p *Process) waitOn(t *thread, kind waitKind, key uint64, deadline time.Time, late result) {
	// Only _sleep (XNU kern_synch.c) charges ru_nvcsw. In particular
	// select uses tsleep1, poll uses a kqueue, and libc sleeps on a
	// Mach semaphore. Measured on macOS 27.3.1, along with pipes and wait4.
	// limit(unmeasured): BSD sleep accounting for record locks, System V IPC, signals, AIO and FSEvents follows XNU's msleep/tsleep calls.
	switch kind {
	case waitPipe, waitChild, waitRange, waitSignal, waitSysV, waitFsevents:
		p.waits++
	case waitSelect:
		if t.polling == nil {
			p.waits++
		}
	case waitSleep:
		if key == aioSuspending {
			p.waits++
		}
	}
	p.m.waitSeq++
	t.timerDelay = 0
	if !deadline.IsZero() {
		t.timerDelay = deadline.Sub(p.m.clock.now())
	}
	t.state, t.kind, t.key, t.order, t.deadline, t.late, t.expired = waiting, kind, key, p.m.waitSeq, deadline, late, nil
	if waitsOver > 0 {
		t.waited = &longWait{p: p, began: p.m.clock.now(), kind: kind, key: key, chain: p.backtrace()}
	}
}

// waiters are the threads waiting on key, first come first.
func (p *Process) waiters(kind waitKind, key uint64) []*thread {
	var out []*thread
	for _, t := range p.threads {
		if t.state == waiting && t.kind == kind && t.key == key {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b *thread) int { return cmp.Compare(a.order, b.order) })
	return out
}

// A waiter remains counted until it resumes, even after a wake. Shared
// operations match the backing memory and byte offset across mappings.
// limit(diverge): ulock wake selection uses machine-wide wait order, without XNU priority inheritance or adaptive spinning.
func (p *Process) ulockQueue(addr uint64, op uint32, object *sharedMemory, offset uint64, skip *thread) []*thread {
	var queue []*thread
	collect := func(q *Process) {
		for _, t := range q.threads {
			if t == skip || t.state == dead || t.ulockAddr == 0 || t.ulockObject != object {
				continue
			}
			if object != nil {
				if offset != t.ulockOffset {
					continue
				}
			} else if t.ulockAddr != addr || sharedUlock(t.ulockOp) != sharedUlock(op) {
				continue
			}
			queue = append(queue, t)
		}
	}
	if object == nil {
		collect(p)
	} else {
		for _, q := range p.m.procs {
			if !q.exited {
				collect(q)
			}
		}
	}
	return queue
}

func sharedUlock(op uint32) bool { return op&255 == 3 || op&255 == 6 }

func (p *Process) ulockLocation(addr uint64, op uint32) (*sharedMemory, uint64) {
	if sharedUlock(op) {
		if r := p.findRegion(addr); r != nil && r.shared != nil {
			return r.shared, r.off + (addr - r.start)
		}
	}
	return nil, 0
}

func (p *Process) ulockWaiters(addr uint64, skip *thread) uint64 {
	var op uint32
	var object *sharedMemory
	var offset uint64
	if skip != nil {
		op, object, offset = skip.ulockOp, skip.ulockObject, skip.ulockOffset
	}
	return uint64(len(p.ulockQueue(addr, op, object, offset, skip)))
}

// firstWaiter is the thread that has waited longest on key, nil if none waits.
func (p *Process) firstWaiter(kind waitKind, key uint64) *thread {
	var first *thread
	for _, t := range p.threads {
		if t.state == waiting && t.kind == kind && t.key == key && (first == nil || t.order < first.order) {
			first = t
		}
	}
	return first
}

func (t *thread) wake() {
	if t.kind == waitSignal {
		t.sigwait, t.sigwaitOut = 0, 0
	}
	t.sending = nil
	t.link = nil
	t.cancel.AtPoint = false
	if t.state != runnable {
		t.ready = runnableSeq.Add(1)
	}
	if t.of != nil {
		t.of.quiet = false
	}
	if w := t.waited; w != nil {
		t.waited = nil
		w.ended(t)
	}
	t.state = runnable
}

// runnableSeq numbers the times a thread came to be able to run, or gave its turn up while it
// still could: the order threads take their turns in (see Machine.next).
var runnableSeq atomic.Uint64

func (t *thread) canRun() bool { return t.state == runnable && t.suspendCount == 0 }

// wakeOne wakes the thread that has waited longest on key, if any has.
func (p *Process) wakeOne(kind waitKind, key uint64) bool {
	t := p.firstWaiter(kind, key)
	if t != nil {
		t.wake()
	}
	return t != nil
}

// deliver puts the running thread's answer, if it has one, where its call's result goes.
func (p *Process) deliver() {
	t := p.current
	if !t.canRun() {
		return
	}
	if addr := t.ulockAddr; addr != 0 {
		t.ulockAddr = 0
		if t.answer == nil {
			t.answer = &result{x0: p.ulockWaiters(addr, t)}
		}
		t.ulockObject = nil
	}
	if t.answer != nil {
		p.setX(0, t.answer.x0)
		p.carry(t.answer.carry)
		t.answer = nil
	}
}

// reschedule reports whether the running thread has to give up the engine: it waits, is suspended,
// is parked or has ended, or it offered its turn. Final unmaps must
// finish before the next guest instruction, even on the same thread.
func (p *Process) reschedule() bool { return !p.current.canRun() || p.yield || p.m.settleAsked }

// account attributes elapsed CPU time since t.since to user or system time on both t and p.usage.
func (p *Process) account(t *thread, kernel bool) {
	if t == nil || t.since.IsZero() {
		return
	}
	now := p.m.clock.now()
	if d := now.Sub(t.since); d > 0 {
		if t.inKernel {
			t.system += d
			p.usage.system += d
		} else {
			t.user += d
			p.usage.user += d
		}
	}
	t.since, t.inKernel = now, kernel
}

// inFlight adds to u what the threads running on a vCPU have used since they were last counted.
func (p *Process) inFlight(u *usage) {
	now := p.m.clock.now()
	for _, t := range p.threads {
		if d := now.Sub(t.since); !t.since.IsZero() && d > 0 {
			if t.inKernel {
				u.system += d
			} else {
				u.user += d
			}
		}
	}
}

// charge counts what the process has used since it was last counted as the running thread's:
// one thread has the CPU at a time in single-core mode, or each running thread independently in
// multi-core mode.
func (p *Process) charge() {
	if p.m.multiCore() {
		for _, t := range p.threads {
			if !t.since.IsZero() {
				p.account(t, t.inKernel)
			}
		}
		p.charged = [2]time.Duration{p.usage.user, p.usage.system}
		return
	}
	u := p.usage
	u.enter(p.m.clock, true)
	p.current.user, p.current.system = p.current.user+u.user-p.charged[0], p.current.system+u.system-p.charged[1]
	p.charged = [2]time.Duration{u.user, u.system}
}

// switchTo gives a thread of the process the engine: the registers of the one that had it are
// put away, unless they are still its own, and the answer the thread was waiting for is delivered.
func (p *Process) switchTo(t *thread) {
	p.stir()
	run := func() {
		p.charge()
		if cur := p.current; t != cur || t.relaunched {
			if t != cur && cur.state != dead && !cur.relaunched {
				p.uc.save(cur.ctx)
			}
			p.uc.restore(t.ctx)
			p.current, t.relaunched = t, false
		}
		p.deliver()
		p.cpuLook() // the thread can now return from a blocking call
		if fb := t.excFallback; fb != nil {
			t.excFallback = nil
			p.faultToSignal(*fb, t.pc)
		}
		p.takeSignals()
	}
	if p.uc.nativeMMU() {
		vmDo(run)
	} else {
		run()
	}
}

// threadList describes every thread that has not ended, one per line.
func (p *Process) threadList() string {
	var out []string
	for _, t := range p.threads {
		if t.state == dead {
			continue
		}
		what := p.threadState(t)
		pc, lr := t.pc, uint64(0)
		if t == p.current {
			pc, lr = p.uc.reg(regPC), p.uc.reg(regLR)
		} else if t.ctx != 0 {
			lr = p.uc.contextReg(t.ctx, regLR)
		}
		out = append(out, fmt.Sprintf("    thread %d: %s, at %s lr %s", t.id, what, p.where(pc), p.where(lr)))
		if t.state == waiting && (t == p.current || t.ctx != 0) {
			// Who called what it waits in: the frames above.
			fp := p.uc.reg(regX29)
			if t != p.current {
				fp = p.uc.contextReg(t.ctx, regX29)
			}
			var callers []string
			for _, ret := range p.frames(fp, 48) {
				callers = append(callers, p.where(ret))
			}
			if len(callers) != 0 {
				out = append(out, "      called from "+strings.Join(callers, " < "))
			}
		}
	}
	return strings.Join(out, "\n")
}

// threadState says whether a thread can run or waits, and for what.
func (p *Process) threadState(t *thread) string {
	var what string
	switch t.state {
	case runnable:
		what = "can run"
	case parked:
		what = "work queue thread with nothing to do"
	case waiting:
		what = fmt.Sprintf("waiting for %s (%#x)", waitNames[t.kind], t.key)
		switch t.kind {
		case waitUlock:
			what += p.ulockWord(t)
		case waitWorkloop:
			what += p.workloopState(t.key)
		}
		if !t.deadline.IsZero() {
			what += fmt.Sprintf(", for at most %.1fs more", t.deadline.Sub(p.m.clock.now()).Seconds())
		}
	}
	if t.suspendCount > 0 {
		what += fmt.Sprintf(" (suspended x%d)", t.suspendCount)
	}
	return what
}

// ulockWord says what a lock word a thread waits on holds now and, for an unfair lock, which of
// the process's threads that names and which the kernel was last told owns it.
func (p *Process) ulockWord(t *thread) string {
	// Only memory that is mapped already, as the frames of a backtrace are read: a dump brings
	// no page in, which the process's own read of the word would.
	addr, size := t.ulockAddr&tbiMask, uint64(4)
	if t.ulockOp&255 >= 5 {
		size = 8
	}
	if addr == 0 || !p.isMapped(addr) || !p.isMapped(addr+size-1) {
		return ", which cannot be read"
	}
	raw, err := p.uc.memRead(addr, int(size))
	if err != nil {
		return ", which cannot be read"
	}
	value := uint64(le.Uint32(raw))
	if size == 8 {
		value = le.Uint64(raw)
	}
	out := fmt.Sprintf(", which holds %#x", value)
	if t.ulockOp&255 != 2 {
		return out
	}
	named := func(port uint32) string {
		for _, o := range p.threads {
			if o.port == port && o.state != dead {
				return fmt.Sprintf("thread %d", o.id)
			}
		}
		return fmt.Sprintf("no thread (%#x)", port)
	}
	if value != 0 {
		out += ", naming " + named(uint32(value)|3)
	}
	return out + ", owned as last told by " + named(t.ulockOwner)
}

// workloopState says who has a workloop a thread waits for its turn on: the thread that serves
// it, the one that owns it, whether a thread is asked for, how many events wait for one, how many
// threads wait for a turn, and how many turns were given that have not been taken away.
func (p *Process) workloopState(id uint64) string {
	q := p.kqueues[id]
	if q == nil {
		return ", which is gone"
	}
	who := func(t *thread) string {
		if t == nil {
			return "none"
		}
		return fmt.Sprintf("thread %d", t.id)
	}
	given := 0
	for _, woken := range q.woken {
		if woken {
			given++
		}
	}
	return fmt.Sprintf(", served by %s, owned by %s, a thread asked for %t, %d events ready, %d waiting for a turn, %d turns given",
		who(q.servicer), who(q.owner), q.request != nil, len(q.ready), len(q.woken)-given, given)
}

// relative is a timeout given as seconds and nanoseconds.
func relative(sec, nsec uint64) time.Duration {
	return time.Duration(int64(sec))*time.Second + time.Duration(int32(nsec))
}

// after is the time a relative timeout ends; zero for none.
func (p *Process) after(d time.Duration) time.Time {
	if d <= 0 {
		return time.Time{}
	}
	return p.m.clock.now().Add(d)
}

// ---- creating and ending threads ----

// sysBsdthreadRegister learns where libpthread wants new threads to start.
func sysBsdthreadRegister(p *Process, a []uint64) int64 {
	p.threadStart, p.wqThread, p.pthreadSize = a[0], a[1], a[2]
	// struct _pthread_registration_data says where in a pthread its thread data is, and where in
	// that the slot for mach_thread_self.
	field := func(at, fallback uint64) uint64 {
		if a[3] != 0 && a[4] >= at+4 {
			if offset := uint64(p.u32(a[3] + at)); offset != 0 && offset < p.pthreadSize {
				return offset
			}
		}
		return fallback
	}
	p.tsdOffset, p.portOffset = field(24, 0xE0), field(32, 3*8)
	if a[3] != 0 && a[4] >= 16 {
		if offset := p.u64(a[3] + 8); offset != 0 && offset < p.pthreadSize {
			p.dispatchQOffset = offset
		}
	}
	// libpthread reads main_qos from the registration record before
	// setting up libdispatch (kern_support.c, threadctl.c).
	if a[3] != 0 && a[4] >= 24 {
		if p.current.control.Class == 0 {
			p.current.control.Class = 4
		}
		p.write(a[3]+16, le64(1<<(7+p.current.control.Class)|0xff))
	}
	if p.dispatchQOffset == 0 && a[5] != 0 && a[5] < p.pthreadSize {
		p.dispatchQOffset = a[5]
	}
	p.note("  bsdthread_register: pthread size %#x, thread data at %#x, dispatchq at +%#x", p.pthreadSize, p.tsdOffset, p.dispatchQOffset)
	return 0x400000FF
}

// sysBsdthreadCreate starts a thread on the stack and pthread libpthread allocated for it.
func sysBsdthreadCreate(p *Process, a []uint64) int64 {
	function, arg, stack, pthread, flags := a[0], a[1], a[2], a[3], a[4]
	if flags&pthreadStartCustom == 0 || p.threadStart == 0 {
		return -eNOTSUP // the kernel allocating the stack: no libpthread since macOS 10.14 asks
	}
	var control threadControl
	if flags&0x08000000 != 0 { // PTHREAD_START_QOSCLASS
		class, relative, valid := pthreadPolicy(flags & 0xffffff)
		if !valid {
			return -eINVAL
		}
		control.Class, control.Relative = class, relative
	}
	t := p.newThread()
	if t == nil {
		return -eAGAIN
	}
	t.control = control
	t.sigmask = p.current.sigmask               // a new thread blocks what the one that made it does
	if taken := p.current.taken; taken != nil { // and has taken the place that one has (see threadidentity.go)
		t.taken = &takenPlace{taken.uid, taken.gid, taken.groups}
	}
	p.adopt(t, pthread)
	p.launch(t, p.threadStart, stack&^15, pthread, uint64(t.port), function, arg, 0, flags|pthreadStartTSDSet)
	p.note("  thread %d created: function %s", t.id, p.where(function))
	return int64(pthread)
}

// sysBsdthreadTerminate ends the calling thread, freeing its stack and telling who waits for it.
func sysBsdthreadTerminate(p *Process, a []uint64) int64 {
	if a[1] != 0 {
		sysMunmap(p, a)
	}
	if sem := uint32(a[3]); sem != 0 {
		p.signal(sem)
	}
	p.end(p.current)
	return 0
}

// adopt gives a thread its pthread: where its thread data is, and in it, as the kernel leaves it
// for anyone who looks before the thread has run, its port.
func (p *Process) adopt(t *thread, pthread uint64) {
	t.tsd = pthread + p.tsdOffset
	p.write(t.tsd+p.portOffset, le32(t.port))
}

func (t *thread) releaseExcPorts() {
	for _, k := range slices.Sorted(maps.Keys(t.excPorts)) { // in the same order every time: a release may send a notification
		if a := t.excPorts[k]; a.port != nil {
			release(a.port)
		}
		delete(t.excPorts, k)
	}
}

func (p *Process) end(t *thread) {
	p.note("  thread %d ended", t.id)
	t.state = dead
	p.retireSignals(t)
	t.abandonSend()
	if t.of != nil {
		t.of.quiet = false
	}
	t.suspendCount = 0
	t.ulockAddr = 0
	t.ulockObject = nil
	t.voucher = nil
	t.exc, t.excFallback = nil, nil
	t.releaseExcPorts()
	destroy(t.self) // the names there are for it are dead names now
	destroy(t.read)
	p.uc.freeContext(t.ctx)
	t.ctx = 0
	if q := t.serving; q != nil {
		q.released(t)
	}
	for _, q := range p.kqueues {
		if q.owner == t {
			q.owner = nil
		}
	}
	if t != p.threads[0] { // the first is kept: it is where a run with every thread gone ends
		p.threads = slices.DeleteFunc(p.threads, func(o *thread) bool { return o == t })
	}
}

// sysYield offers the caller's turn, which is taken if anything else could use it: another thread
// that can run, or a deadline, timer or event that may have come due.
func sysYield(p *Process, a []uint64) int64 {
	p.yield = p.yield || p.contended()
	return 0
}

// contended reports whether anything but the running thread could use a turn.
func (p *Process) contended() bool {
	for _, t := range p.threads {
		if t != p.current && (t.canRun() || t.state == waiting && !t.deadline.IsZero()) {
			return true
		}
	}
	for _, q := range p.kqueues {
		if q.request != nil || len(q.ready) > 0 || len(q.timers) > 0 || len(q.ports) > 0 || len(q.kqs) > 0 {
			return true
		}
	}
	for _, r := range p.names {
		if r.receive && !r.port.due.IsZero() {
			return true
		}
	}
	// Another process may be able to run, and this one may be waiting for what it does.
	for _, other := range p.m.procs {
		if other != p && !other.exited && slices.ContainsFunc(other.threads, func(t *thread) bool { return t.canRun() }) {
			return true
		}
	}
	return false
}

// sysSigsuspend is sigsuspend(mask): the thread blocks those signals and no others, and waits
// for one it does not block to have its handler run, or to end the process. sysSigwait waits
// for one of a set of signals to be sent, with no handler run, which nothing here ends.
func sysSigsuspend(p *Process, a []uint64) int64 {
	p.wait(waitSignal, 0, time.Time{}, result{})
	p.waitWithMask(uint32(a[0]))
	return 0
}

// Both pselect and sigsuspend use UT_SAS_OLDMASK. A handler runs
// with the temporary mask but returns to the one before the call.
func (p *Process) waitWithMask(mask uint32) {
	t := p.current
	before := t.sigmask
	t.suspended, t.sigmask = &before, mask&^(1<<(sigKill-1)|1<<(sigStop-1))
	for _, s := range p.pending {
		handler := p.sigactions[s.sig].handler
		if s.takes(t) && handler != sigIgnore && (handler != 0 || !signalsIgnored[s.sig]) {
			p.interrupt4(t, s.sig)
			break
		}
	}
}

func (t *thread) restoreWaitMask() {
	if t.suspended != nil {
		t.sigmask, t.suspended = *t.suspended, nil
	}
}

// __sigwait_nocancel in kern_sig.c searches the process in thread order,
// then takes the lowest numbered matching signal on the first such thread.
// Even pthread_kill can be collected by another thread this way (sigtarget.c).
func sysSigwait(p *Process, a []uint64) int64 {
	if a[0] == 0 {
		return -eINVAL
	}
	set := p.u32(a[0]) &^ (1<<(sigKill-1) | 1<<(sigStop-1))
	if set == 0 {
		return -eINVAL
	}
	for _, t := range p.threads {
		at := -1
		for i, s := range p.pending {
			if s.forThread(t) && set>>(s.sig-1)&1 != 0 && (at < 0 || s.sig < p.pending[at].sig) {
				at = i
			}
		}
		if at >= 0 {
			sig := p.pending[at].sig
			p.pending = slices.Delete(p.pending, at, at+1)
			if a[1] != 0 {
				p.write(a[1], le32(uint32(sig)))
			}
			return 0
		}
	}
	t := p.current
	t.sigwait, t.sigwaitOut = set, a[1]
	p.wait(waitSignal, 0, time.Time{}, result{})
	return 0
}

// Once asleep, only a signal posted to this waiter can complete the call.
// A bad output address fails the wait after consuming the signal.
func (p *Process) handed(s pendingSignal) bool {
	t := s.to
	if t.state != waiting || t.kind != waitSignal || t.sigwait>>(s.sig-1)&1 == 0 {
		return false
	}
	t.answer = &result{}
	if t.sigwaitOut != 0 {
		was := p.checkProt
		p.checkProt = true
		if !p.writes(t.sigwaitOut, le32(uint32(s.sig))) {
			t.answer = &result{x0: eFAULT, carry: true}
		}
		p.checkProt = was
	}
	t.wake()
	return true
}

// sysSemwaitSignal is how libc sleeps: a wait on no semaphore, with a timeout relative or, with
// relative (a[3]) 0, a time of day, which is made relative to the time of day now and nothing if
// it has passed (kern_sig.c, __semwait_signal_nocancel).
func sysSemwaitSignal(p *Process, a []uint64) int64 {
	cond, mutex, timed := uint32(a[0]), uint32(a[1]), a[2] != 0
	if mutex != 0 {
		p.signal(mutex)
	}
	var deadline time.Time
	if timed {
		wall, now := p.m.clock.wallAndNow()
		d := relative(a[4], a[5])
		if a[3] == 0 {
			d = max(time.Unix(int64(a[4]), int64(int32(a[5]))).Sub(wall), 0)
		}
		deadline = now.Add(d)
	}
	switch {
	case cond != 0:
		p.semWait(cond, deadline, timedOut)
	case timed:
		p.wait(waitSleep, 0, deadline, timedOut)
	default:
		return -eINVAL
	}
	return 0
}

// ---- ulock: the wait and wake behind os_unfair_lock, dispatch and pthread_join ----

const (
	ulockDeadline      = 0x02000000
	ulockAllowNonOwner = 0x400
	ulockWaitFlags     = ulockNoErrno | ulockDeadline | ulockCancelPoint | 0x50000 // contention, cancellation, adaptive spin
	ulockWakeFlags     = ulockNoErrno | ulockWakeAll | ulockWakeThread | ulockAllowNonOwner
)

func validUlock(op, allowed uint32) bool {
	switch op & 255 {
	case 1, 2, 3, 5, 6:
		return op&^(allowed|255) == 0
	}
	return false
}

func (p *Process) ulockFailure(op uint32, errno int64) int64 {
	failed := ulockError(uint64(op), errno)
	p.current.answer = &failed
	return 0
}

// XNU compares the zero-extended 32-bit word with the full 64-bit
// argument. Only UL_COMPARE_AND_WAIT64 and its shared variant read eight.
func ulockWait(p *Process, a []uint64, timeout uint64) int64 {
	op, addr, want := uint32(a[0]), a[1], a[2]
	kind := op & 255
	if !validUlock(op, ulockWaitFlags) || addr == 0 || addr&3 != 0 || kind >= 5 && addr&7 != 0 {
		return p.ulockFailure(op, eINVAL)
	}
	object, offset := p.ulockLocation(addr, op)
	queue := p.ulockQueue(addr, op, object, offset, nil)
	if len(queue) != 0 && queue[0].ulockOp&255 != kind {
		return p.ulockFailure(op, eDOM)
	}
	var value uint64
	if faultedIn(func() {
		if kind >= 5 {
			value = p.u64(addr)
		} else {
			value = uint64(p.u32(addr))
		}
	}) {
		return p.ulockFailure(op, eFAULT)
	}
	if value != want {
		return int64(len(queue))
	}
	var owner uint32
	if kind == 2 {
		owner = uint32(value) | 3
		if owner != portDead {
			target := p.controlThread(owner)
			if target == nil || target == p.current {
				const eOWNERDEAD = 105
				return p.ulockFailure(op, eOWNERDEAD)
			}
		}
		// Every successful enqueue refreshes the owner on the whole queue.
		for _, other := range queue {
			other.ulockOwner = owner
		}
	}
	var deadline time.Time
	if timeout != 0 {
		if op&ulockDeadline != 0 {
			deadline = p.m.clock.boot.Add(ticksToDuration(int64(min(timeout, 1<<63-1))))
		} else {
			deadline = p.after(time.Duration(min(timeout, 1<<63-1)))
		}
	}
	t := p.current
	t.ulockOwner = owner
	t.ulockOp, t.ulockAddr, t.ulockObject, t.ulockOffset = op, addr, object, offset
	p.wait(waitUlock, addr, deadline, ulockError(uint64(op), eTIMEDOUT))
	return 0
}

// ulockError is a ulock call's failure: an errno, or with ULF_NO_ERRNO its negative as the result.
func ulockError(op uint64, errno int64) result {
	if op&ulockNoErrno != 0 {
		return result{x0: uint64(-errno)}
	}
	return result{uint64(errno), true}
}

func sysUlockWait(p *Process, a []uint64) int64 {
	return ulockWait(p, a, uint64(uint32(a[3]))*1000)
}

func sysUlockWait2(p *Process, a []uint64) int64 { return ulockWait(p, a, a[3]) }

func sysUlockWake(p *Process, a []uint64) int64 {
	op, addr := uint32(a[0]), a[1]
	kind := op & 255
	targeted := op&ulockWakeThread != 0
	if !validUlock(op, ulockWakeFlags) || addr == 0 ||
		targeted && (op&ulockWakeAll != 0 || kind == 2) || op&ulockAllowNonOwner != 0 && kind != 2 {
		return p.ulockFailure(op, eINVAL)
	}
	var target *thread
	if targeted {
		target = p.controlThread(uint32(a[2]))
		if target == nil || target == p.current {
			return p.ulockFailure(op, eSRCH)
		}
	}
	object, offset := p.ulockLocation(addr, op)
	queue := p.ulockQueue(addr, op, object, offset, nil)
	if len(queue) == 0 {
		return p.ulockFailure(op, eNOENT)
	}
	if queue[0].ulockOp&255 != kind {
		return p.ulockFailure(op, eDOM)
	}
	// XNU ignores a stale wake by an earlier owner. A single wake
	// transfers ownership to the waiter it selects.
	if kind == 2 && op&ulockAllowNonOwner == 0 && queue[0].ulockOwner != p.current.port {
		return 0
	}
	var first *thread
	for _, t := range queue {
		if t.state != waiting || t.kind != waitUlock || target != nil && t != target {
			continue
		}
		if op&ulockWakeAll != 0 {
			t.wake()
		} else if first == nil || t.order < first.order {
			first = t
		}
	}
	if kind == 2 {
		var owner uint32
		if first != nil {
			owner = first.port
		}
		for _, t := range queue {
			t.ulockOwner = owner
		}
	}
	if first != nil {
		first.wake()
	} else if targeted {
		return p.ulockFailure(op, eALREADY)
	}
	return 0
}

// ---- psynch: what pthread mutexes and condition variables do once they have to wait ----

// XNU's _psynch_mutexdrop_internal reserves the next sequence (U+1)
// for a fair-share waiter even while its handler is running. A first-fit
// unlock can instead go to the first thread to reach the kernel.
type mutexHandoff struct {
	Count       int
	Sequence    uint32
	Unsequenced bool // snapshots that stored only a count
}

func firstFit(flags uint64) bool { return flags&0x1c0 == 0x080 }

// Old snapshots may already have granted a later waiter out of order.
// A skipped waiter can then be behind U when the next owner unlocks.
// limit(diverge): Only processes restored from count-only mutex snapshots can take a later grant to recover a skipped waiter.
func (p *Process) mutexEligible(seq, next uint32) bool {
	return seq == next || p.oldMutexes && seqLower(seq, next)
}

// The queue is in arrival order. XNU also tracks the low and high
// sequence for duplicate checks and the value returned to a waiter.
func (p *Process) mutexQueue(addr uint64) (queue []*thread, low, high uint32) {
	queue = p.waiters(waitMutex, addr)
	for i, t := range queue {
		if i == 0 || seqLower(t.mutexSeq, low) {
			low = t.mutexSeq
		}
		if i == 0 || seqHigher(t.mutexSeq, high) {
			high = t.mutexSeq
		}
	}
	return
}

func sysPsynchMutexwait(p *Process, a []uint64) int64 {
	addr, seq, first := a[0], uint32(a[1])&rwCount, firstFit(a[4])
	queue, low, high := p.mutexQueue(addr)
	if h := p.handoffs[addr]; h.Count > 0 && (first || h.Unsequenced || p.mutexEligible(seq, h.Sequence)) {
		h.Count--
		if h.Count == 0 {
			delete(p.handoffs, addr)
		} else {
			p.handoffs[addr] = h
		}
		// A prepost reports the high sequence of the kernel queue,
		// or the arriving waiter's own sequence if it was empty.
		if len(queue) != 0 {
			seq = high
		}
		return int64(seq | rwKernel | rwExclude)
	}
	// ksyn_queue_insert checks only the two ends before walking
	// the queue to insert an interior sequence.
	if !first && len(queue) != 0 && (seq == low || seq == high) {
		return -eBUSY
	}
	p.current.mutexSeq = seq
	p.wait(waitMutex, addr, time.Time{}, result{})
	return 0
}

func (p *Process) mutexDrop(addr uint64, lgen, ugen uint32, flags uint64) {
	first := firstFit(flags)
	next := (ugen + rwInc) & rwCount
	queue, _, high := p.mutexQueue(addr)
	var grant *thread
	for _, t := range queue {
		if first {
			grant = t
			break
		}
		if p.mutexEligible(t.mutexSeq, next) && (grant == nil || seqLower(t.mutexSeq, grant.mutexSeq)) {
			grant = t
		}
	}
	if grant != nil {
		grant.answer = &result{x0: uint64(high | rwKernel | rwExclude)}
		grant.wake()
		return
	}
	h := p.handoffs[addr]
	if first {
		h.Count++
		h.Sequence, h.Unsequenced = lgen&rwCount, false
		p.handoffs[addr] = h
	} else if h.Count == 0 {
		p.handoffs[addr] = mutexHandoff{Count: 1, Sequence: next}
	}
}

func sysPsynchMutexdrop(p *Process, a []uint64) int64 {
	p.mutexDrop(a[0], uint32(a[1]), uint32(a[2]), a[4])
	return 0
}

const (
	condPrepostClear   = 0x01 // last prepost consumed; preposts now empty (measured on macOS 27.2)
	condPrepostPending = 0x02 // preposts remain pending in the kernel (measured on macOS 27.2)
)

type condPrepost struct {
	hi   uint32 // highest waiter L sequence covered by this prepost
	rem  int    // remaining in-flight waiters not yet entered psynch_cvwait
	port uint32 // 0 = any waiter, else targeted thread port
}

type condvar struct {
	lseq, sseq uint32 // sequence words L (registered) and S (completed)
	preposts   []condPrepost
}

// UPDATE_CVKWQ in libpthread's kern_synch.c. A cleared (C) bit lets
// user space bring S forward after the kernel queue was emptied.
func (p *Process) condvar(addr, ls uint64) *condvar {
	l, s := uint32(ls)&rwCount, uint32(ls>>32)
	cv := p.conds[addr]
	if cv == nil {
		cv = &condvar{lseq: l, sseq: s & rwCount}
		p.conds[addr] = cv
	} else {
		if seqHigher(l, cv.lseq) {
			cv.lseq = l
		}
		if s&condPrepostClear != 0 && seqHigher(s, cv.sseq) {
			cv.sseq = s & rwCount
		}
	}
	return cv
}

// ksyn_cvupdate_fixup and psynch_cvcontinue report a cleared queue
// when S catches L, or a prepost when only future waiters remain.
// Count registered waiters even if they haven't entered the kernel yet.
func (p *Process) condComplete(addr uint64, n uint32, leaving *thread) uint32 {
	cv := p.conds[addr]
	cv.sseq += n * condIncrement
	if cv.sseq == cv.lseq {
		delete(p.conds, addr)
		return condPrepostClear
	}
	if len(cv.preposts) != 0 {
		for _, t := range p.threads {
			if t != leaving && t.state == waiting && t.kind == waitCond && t.key == addr {
				return 0
			}
		}
		return condPrepostPending
	}
	return 0
}

// ECVCLEARED and ECVPREPOST are returned above the low byte of errno
// on signals and timeouts, as measured in signallocks.c.
func (p *Process) condError(t *thread, errno uint64) result {
	if p.conds[t.key] == nil { // old snapshots saved only preposts
		p.condvar(t.key, uint64(t.condSeq))
	}
	flags := p.condComplete(t.key, 1, t)
	return result{carry: true, x0: errno | uint64(flags)<<8}
}

func sysPsynchCvwait(p *Process, a []uint64) int64 {
	cond, lseq, mutex := a[0], uint32(a[1])&rwCount, a[3]
	if seqHigherEq(uint32(a[1]>>32), lseq) {
		return -eINVAL
	}
	if mutex != 0 {
		p.mutexDrop(mutex, uint32(a[4]), uint32(a[4]>>32), a[5])
	}
	cv := p.condvar(cond, a[1])
	for i := range cv.preposts {
		pp := &cv.preposts[i]
		if pp.rem > 0 && seqLowerEq(lseq, pp.hi) && (pp.port == 0 || pp.port == p.current.port) {
			pp.rem--
			if pp.rem == 0 {
				cv.preposts = slices.Delete(cv.preposts, i, i+1)
			}
			return condIncrement | int64(p.condComplete(cond, 1, nil))
		}
	}
	p.current.condSeq = lseq
	p.wait(waitCond, cond, p.after(relative(a[6], a[7]&0x3fffffff)), timedOut)
	return 0
}

// A signal can arrive before a waiter has entered psynch_cvwait.
func sysPsynchCvsignal(p *Process, a []uint64) int64 {
	cond, lseq, useq, port := a[0], uint32(a[1])&rwCount, uint32(a[2])&rwCount, uint32(a[3])
	cv := p.condvar(cond, a[1])
	if cv.lseq != cv.sseq {
		for _, t := range p.waiters(waitCond, cond) {
			if (port == 0 || port == t.port) && seqLowerEq(t.condSeq, lseq) {
				t.wake()
				return condIncrement | int64(p.condComplete(cond, 1, nil))
			}
		}
		if seqHigher(lseq, useq) {
			cv.preposts = append(cv.preposts, condPrepost{hi: lseq, rem: 1, port: port})
		}
	}
	return int64(p.condComplete(cond, 0, nil))
}

func sysPsynchCvbroad(p *Process, a []uint64) int64 {
	cond, lseq, diff := a[0], uint32(a[1])&rwCount, uint32(a[2])&rwCount
	cv := p.condvar(cond, a[1])
	woken := 0
	for _, t := range p.waiters(waitCond, cond) {
		if seqLowerEq(t.condSeq, lseq) {
			t.wake()
			woken++
		}
	}
	if rem := int(diff/condIncrement) - woken; rem > 0 {
		cv.preposts = append(cv.preposts, condPrepost{hi: lseq, rem: rem})
	}
	return int64(woken)*condIncrement | int64(p.condComplete(cond, uint32(woken), nil))
}

func sysPsynchCvclrprepost(p *Process, a []uint64) int64 {
	cond, preposeq := a[0], uint32(a[5])&rwCount
	h := p.handoffs[cond]
	if a[6]&0x2000 != 0 { // _PTHREAD_MTX_OPT_MUTEX
		if firstFit(a[6]) && h.Count > 0 && (h.Unsequenced || seqLowerEq(h.Sequence, uint32(a[1]))) {
			delete(p.handoffs, cond)
		}
		return 0
	}
	if h.Count > 0 || p.firstWaiter(waitMutex, cond) != nil {
		return -eINVAL
	}
	cv := p.conds[cond]
	if cv == nil {
		return 0
	}
	kept := cv.preposts[:0]
	for _, pp := range cv.preposts {
		if preposeq != 0 && seqHigher(pp.hi, preposeq) {
			kept = append(kept, pp)
		}
	}
	if len(kept) == 0 && p.firstWaiter(waitCond, cond) == nil {
		delete(p.conds, cond)
	} else {
		cv.preposts = kept
	}
	return 0
}

// ---- psynch: read-write locks ----

// libpthread takes and releases a read-write lock by itself for as long as nobody has to wait,
// counting locks (L), unlocks (U) and what the kernel last granted up to (S) in the lock's words.
// It comes here to wait, and to unlock once everything granted has been released. This is the
// kernel's side as libpthread's kern_synch.c has it (__psynch_rw_lock, _psynch_rw_unlock,
// kwq_handle_unlock and what they call), each waiter queued by its place in the lock's sequence:
// an unlock lets in the oldest waiters, one writer or the readers before the next writer, and
// tells each, and itself, how many were let in with bits for libpthread to merge into its words.
// An unlock that comes before all the waiters it is for is kept (preposted) for the last of them
// to arrive; readers that come while only readers were let in last may join them (overlap).
//
// The kernel forgets a lock it has not been asked about for ten seconds or more; here what it
// knows of one is kept, which only an unlock older than the last one it took (which it ignores)
// could tell apart. A waiter here is never interrupted, signals ending the run, so the kernel's
// handling of a waiter that was woken and was gone is not here.

const (
	rwCount     = 0xFFFFFF00 // PTHRW_COUNT_MASK
	rwInc       = 0x100      // PTHRW_INC
	rwKernel    = 0x01       // PTH_RWL_KBIT: cannot be taken without asking
	rwExclude   = 0x02       // PTH_RWL_EBIT: a writer has it
	rwWriters   = 0x04       // PTH_RWL_WBIT: writers are waiting; in S, PTH_RWS_WSVBIT
	rwOverlap   = 0x40       // PTH_RWL_MBIT: a reader let in alongside the readers already granted
	rwReset     = 0x80       // PTH_RWL_IBIT, PTHRW_RWL_INIT: the lock's words were reset
	rwSeqUnset  = 0x01       // PTH_RWS_SBIT, PTHRW_RWS_INIT: no sequence set yet
	rwHalfRange = rwCount / 2
)

// seqLower and the rest compare places in a lock's sequence, which wraps (is_seqlower and the
// rest of synch_internal.h).
func seqLower(x, y uint32) bool {
	x, y = x&rwCount, y&rwCount
	if x < y {
		return y-x < rwHalfRange
	}
	return x-y > rwHalfRange
}

func seqHigher(x, y uint32) bool {
	x, y = x&rwCount, y&rwCount
	if x > y {
		return x-y < rwHalfRange
	}
	return y-x > rwHalfRange
}

func seqLowerEq(x, y uint32) bool  { return x&rwCount == y&rwCount || seqLower(x, y) }
func seqHigherEq(x, y uint32) bool { return x&rwCount == y&rwCount || seqHigher(x, y) }

// seqDiff is how many places in the sequence lie between two words, either way (find_diff).
func seqDiff(upto, lowest uint32) uint32 {
	if upto == lowest {
		return 0
	}
	if seqLower(upto, lowest) {
		upto, lowest = lowest, upto
	}
	x, y := upto&rwCount, lowest&rwCount
	var diff uint32
	switch {
	case x == y:
	case x > y:
		diff = x - y
	default:
		diff = rwCount - y + x + rwInc
	}
	return diff >> 8
}

type rwWaiter struct {
	seq  uint32 // its place in the lock's sequence
	t    *thread
	bits uint32 // what it is told when it is let in
}

const (
	rwRead  = 0
	rwWrite = 1
)

type rwlock struct {
	queues       [2][]rwWaiter // readers and writers waiting, each in sequence order
	lastUnlock   uint32        // the last unlock taken (kw_lastunlockseq)
	lastSeqWord  uint32        // the S that unlock came with (kw_lastseqword)
	nextSeqWord  uint32        // S after the last grant (kw_nextseqword)
	overlapGuard bool          // only readers were let in last: more may join (KSYN_KWF_OVERLAP_GUARD)
	resetSeen    bool          // a call has seen the lock's words reset (KSYN_KWF_INITCLEARED)
	preposts     uint32        // waiters an unlock that came first is still kept for
	prepostL     uint32        // ... its place in the sequence
	prepostS     uint32        // ... and the S it came with
}

// A signal removes the waiter's place in the kernel queue. Its sequence
// number stays in the user lock until libpthread retries the call.
func (l *rwlock) remove(t *thread) {
	for i, q := range l.queues {
		l.queues[i] = slices.DeleteFunc(q, func(w rwWaiter) bool { return w.t == t })
	}
}

func newRWLock() *rwlock {
	l := &rwlock{}
	l.clear()
	return l
}

// clear is what the kernel knows of a lock forgotten (CLEAR_REINIT_BITS), but its waiters.
func (l *rwlock) clear() {
	l.nextSeqWord, l.overlapGuard = rwSeqUnset, false
	l.clearPrepost()
	l.lastUnlock, l.lastSeqWord = rwReset, rwSeqUnset
}

func (l *rwlock) clearPrepost() { l.preposts, l.prepostL, l.prepostS = 0, 0, rwSeqUnset }

// checkReset is whether the lock's words say it was reset; the first call to see it forgets
// what was known (_ksyn_check_init).
func (l *rwlock) checkReset(lgen uint32) bool {
	if lgen&rwReset == 0 {
		return false
	}
	if !l.resetSeen {
		l.clear()
		l.resetSeen = true
	}
	return true
}

// countTo is how many of a queue wait at or before a place in the sequence
// (ksyn_queue_count_tolowest).
func countTo(q []rwWaiter, upto uint32) uint32 {
	if len(q) == 0 || seqHigher(q[0].seq, upto) {
		return 0
	}
	if upto == q[0].seq {
		return 1
	}
	var n uint32
	for _, w := range q {
		if seqHigher(w.seq, upto) {
			break
		}
		n++
		if w.seq == upto {
			break
		}
	}
	return n
}

// insert queues a waiter at its place in the sequence (ksyn_queue_insert, SEQFIT): one whose
// place is already some waiter's is refused with EBUSY, and one with no place found with ESRCH.
func (l *rwlock) insert(kind int, w rwWaiter) int64 {
	q := l.queues[kind]
	switch {
	case len(q) == 0:
		q = append(q, w)
	case w.seq == q[0].seq || w.seq == q[len(q)-1].seq:
		return -eBUSY
	case seqLower(q[len(q)-1].seq, w.seq):
		q = append(q, w)
	case seqLower(w.seq, q[0].seq):
		q = append([]rwWaiter{w}, q...)
	default:
		i := slices.IndexFunc(q, func(o rwWaiter) bool { return seqHigher(o.seq, w.seq) })
		if i < 0 {
			return -eSRCH
		}
		q = slices.Insert(q, i, w)
	}
	l.queues[kind] = q
	return 0
}

// signal lets in the first waiter of a queue, telling it bits (ksyn_signal).
func (l *rwlock) signal(kind int, bits uint32) {
	w := l.queues[kind][0]
	l.queues[kind] = l.queues[kind][1:]
	w.t.wake()
	w.t.answer = &result{x0: uint64(bits)}
}

// grant lets in the next waiters once the lock is all released, or once all that an unlock was
// kept for are there, returning what each of them is told, and whether the caller, which may be
// one of those an unlock was kept for, has to wait (kwq_handle_unlock).
func (l *rwlock) grant(s uint32, prepost int, premgen uint32) (bits uint32, block bool) {
	l.lastSeqWord, l.lastUnlock, l.overlapGuard = s, s&rwCount, false
	readers, writers := l.queues[rwRead], l.queues[rwWrite]
	prepostRead, prepostWrite := prepost == 1+rwRead, prepost == 1+rwWrite

	// Which come next: the oldest of readers and writers (kwq_find_rw_lowest).
	var lowReader, lowWriter uint32
	hasRead, hasWrite := len(readers) > 0 || prepostRead, len(writers) > 0 || prepostWrite
	lowType := -1
	var low uint32
	if hasRead {
		lowReader = premgen
		if len(readers) > 0 {
			lowReader = readers[0].seq
			if prepostRead && seqLower(premgen, lowReader) {
				lowReader = premgen
			}
		}
		low, lowType = lowReader, rwRead
	}
	if hasWrite {
		lowWriter = premgen
		if len(writers) > 0 {
			lowWriter = writers[0].seq
			if prepostWrite && seqLower(premgen, lowWriter) {
				lowWriter = premgen
			}
		}
		if lowType < 0 || seqLower(lowWriter, low) {
			lowType = rwWrite
		}
	}

	block = true
	switch lowType {
	case rwRead:
		var needed uint32
		current := false
		if hasWrite {
			bits |= rwWriters | rwKernel
			needed = countTo(readers, lowWriter)
			if prepostRead && seqLower(premgen, lowWriter) {
				current = true
				needed++
			}
		} else {
			l.overlapGuard = true
			needed = uint32(len(readers))
			if prepostRead {
				current = true
				needed++
			}
		}
		bits += needed << 8
		l.nextSeqWord = s&rwCount + bits
		if current {
			block = false
		}
		for len(l.queues[rwRead]) > 0 && (!hasWrite || seqLower(l.queues[rwRead][0].seq, lowWriter)) {
			l.signal(rwRead, bits)
		}
	case rwWrite:
		bits = rwInc | rwKernel | rwExclude
		if prepostWrite && lowWriter == premgen {
			block = false
			if len(writers) > 0 {
				bits |= rwWriters
			}
		} else {
			if len(writers) > 1 || prepostWrite {
				bits |= rwWriters
			}
			l.signal(rwWrite, bits)
		}
		l.nextSeqWord = s&rwCount + bits
	}
	return bits, block
}

// rwlock is what is known of the lock at addr.
func (p *Process) rwlock(addr uint64) *rwlock {
	l := p.rwlocks[addr]
	if l == nil {
		l = newRWLock()
		p.rwlocks[addr] = l
	}
	return l
}

// psynchRWLock is psynch_rw_rdlock and psynch_rw_wrlock(lock, L, U, S, flags): a reader or a
// writer that has to wait (__psynch_rw_lock).
func psynchRWLock(p *Process, a []uint64, kind int) int64 {
	lgen, s := uint32(a[1]), uint32(a[3])
	seq := lgen & rwCount
	l := p.rwlock(a[0])
	l.checkReset(lgen)
	// A reader may join the readers let in last if no writer waits (_kwq_handle_overlap).
	if kind == rwRead && l.overlapGuard && s&rwWriters == 0 && lgen&rwWriters == 0 &&
		(seqLowerEq(s, l.nextSeqWord) || seqHigherEq(l.lastSeqWord, s)) {
		l.nextSeqWord += rwInc
		return int64(rwInc | l.nextSeqWord&^rwCount | rwOverlap)
	}
	// The last of the waiters an unlock was kept for takes it now (_kwq_handle_preposted_wakeup).
	if l.preposts != 0 && seqLowerEq(seq, l.prepostL) {
		l.preposts--
		if l.preposts == 0 {
			ppS := l.prepostS
			l.clearPrepost()
			l.resetSeen = false
			if bits, block := l.grant(ppS, 1+kind, seq); !block {
				return int64(bits)
			}
		}
	}
	if r := l.insert(kind, rwWaiter{seq: seq, t: p.current}); r != 0 {
		return r
	}
	p.wait(waitRWLock, a[0], time.Time{}, result{})
	return 0
}

func sysPsynchRWRdlock(p *Process, a []uint64) int64 { return psynchRWLock(p, a, rwRead) }
func sysPsynchRWWrlock(p *Process, a []uint64) int64 { return psynchRWLock(p, a, rwWrite) }

// sysPsynchRWUnlock is psynch_rw_unlock(lock, L, U, S, flags): the unlock of the last of those
// let in, with waiters (_psynch_rw_unlock).
func sysPsynchRWUnlock(p *Process, a []uint64) int64 {
	lgen, ugen, s := uint32(a[1]), uint32(a[2]), uint32(a[3])
	l := p.rwlock(a[0])
	reset := l.checkReset(lgen)
	if l.lastUnlock != rwReset && seqLower(ugen, l.lastUnlock) {
		return 0 // older than one taken already
	}
	// Each lock still out is to be a waiter here: if not all are yet, the unlock is kept for them.
	out := seqDiff(lgen, ugen)
	upto := lgen & rwCount
	if count := countTo(l.queues[rwRead], upto) + countTo(l.queues[rwWrite], upto); count == 0 || count < out {
		if l.prepostS&rwSeqUnset != 0 || seqHigherEq(s, l.prepostS) {
			l.preposts, l.prepostL, l.prepostS = out-count, upto, s
			return int64(lgen) // nothing to merge
		}
		return 0
	}
	if reset && l.resetSeen {
		l.resetSeen = false
	}
	l.clearPrepost()
	bits, _ := l.grant(s, 0, 0)
	return int64(bits)
}

// ---- Mach semaphores ----

// take takes one count of a semaphore if it has any.
func (p *Process) take(sem uint32) bool {
	if p.semaphores[sem] > 0 {
		p.semaphores[sem]--
		return true
	}
	return false
}

func (p *Process) signal(sem uint32) {
	if !p.wakeOne(waitSemaphore, uint64(sem)) {
		p.semaphores[sem]++
	}
}

// semWait takes one count of a semaphore, waiting for one if it has none.
func (p *Process) semWait(sem uint32, deadline time.Time, late result) {
	if !p.take(sem) {
		p.wait(waitSemaphore, uint64(sem), deadline, late)
	}
}

// migSemaphoreCreate is semaphore_create(task, policy, count): a semaphore that as many waits
// as its count pass before one has to wait for a signal. A count below none is refused.
func migSemaphoreCreate(p *Process, body []byte) migReply {
	count := int32(le.Uint32(body[36:]))
	if count < 0 {
		return migCode(kernInvalidArg)
	}
	name := p.newPort()
	p.semaphores[name] = int(count)
	return migPort(name)
}

// isSemaphore is whether a name is a semaphore's, which is a name and a count and no port here.
func (p *Process) isSemaphore(name uint32) bool {
	count, ok := p.semaphores[name]
	return ok && count != semaphoreGone
}

// held is the right a name is, for a call that asks of a name what it is. A semaphore's, which
// is a right on a Mac and none here, stops the run.
func (p *Process) held(name uint32, call string) *right {
	r := p.names[name]
	if r == nil && p.isSemaphore(name) {
		p.unimplemented(call+" of a semaphore", nil)
	}
	return r
}

// semaphoreGone is the count of a semaphore that was destroyed: its name is no semaphore's.
const semaphoreGone = -1

// migSemaphoreDestroy is semaphore_destroy(task, semaphore). What a thread that waits on it is
// then told was not measured.
func migSemaphoreDestroy(p *Process, body []byte) migReply {
	name := le.Uint32(body[28:])
	if p.firstWaiter(waitSemaphore, uint64(name)) != nil {
		p.unimplemented("semaphore_destroy of a semaphore that is waited on", nil)
		return migCode(kernFailure)
	}
	p.semaphores[name] = semaphoreGone
	return migCode(0)
}

func machSemaphoreSignal(p *Process, a []uint64) int64 {
	p.signal(uint32(a[0]))
	return 0
}

func machSemaphoreSignalAll(p *Process, a []uint64) int64 {
	for _, t := range p.waiters(waitSemaphore, a[0]&0xFFFFFFFF) {
		t.wake()
	}
	return 0
}

func machSemaphoreWait(p *Process, a []uint64) int64 {
	if p.semaphores[uint32(a[0])] == semaphoreGone {
		return kernInvalidName
	}
	p.semWait(uint32(a[0]), time.Time{}, result{})
	return 0
}

func machSemaphoreTimedwait(p *Process, a []uint64) int64 {
	timeout := relative(a[1]&0xFFFFFFFF, a[2])
	if p.semaphores[uint32(a[0])] == semaphoreGone {
		return kernInvalidName
	}
	if timeout <= 0 && p.semaphores[uint32(a[0])] == 0 {
		return kernTimedOut
	}
	p.semWait(uint32(a[0]), p.m.clock.now().Add(timeout), result{x0: kernTimedOut})
	return 0
}

func machSemaphoreWaitSignal(p *Process, a []uint64) int64 {
	p.signal(uint32(a[1]))
	return machSemaphoreWait(p, a)
}

// ---- the work queue: the threads libdispatch asks the kernel for ----

func sysWorkqKernreturn(p *Process, a []uint64) int64 {
	p.noteInts("  workq_kernreturn options %#x", a[0])
	switch a[0] {
	case 0x20, 0x30: // WQOPS_QUEUE_REQTHREADS, and the one for the cooperative pool: this many threads at this priority
		if p.wqThread == 0 {
			return -eINVAL
		}
		// A request no thread can be had for now is kept, as XNU's workq_reqthreads keeps it
		// (workq_threadreq_enqueue), and served as threads come free: libdispatch counts what it
		// asked for as asked, and does not ask again.
		for i, n := uint64(0), a[2]&0xFFFF; i < n; i++ {
			if len(p.wqPending) > 0 || p.startWorker(a[3], nil, nil) == nil {
				p.wqPending = append(p.wqPending, a[3])
			}
		}
	case 0x04, 0x40, 0x100: // WQOPS_THREAD_RETURN, and for kevents and workloops: nothing left to do
		if p.current.pthread == 0 { // not a work queue thread
			return -eINVAL
		}
		// workq_thread_return restores blocked signals except those for
		// which this process opted into preserving the worker's mask.
		p.current.sigmask |= workqBlocked &^ p.wqAllowSigmask
		p.current.control.Dispatch = 0
		p.finish(p.current, a[1], a[2]&0xFFFF)
	}
	return 0
}

// servePending sends work queue threads to the requests that found none (wqPending), for as long
// as threads can be had, in the order XNU's workq_threadreq_select takes them: the event
// manager's first, then by quality of service, the cooperative pool's before an overcommit one's
// before a constrained one's of the same class, and the older first.
// limit(diverge): Kept work queue requests are served by the next turn's threads, not by the returning thread itself, and without the constrained and cooperative pools' admission checks.
func (p *Process) servePending() {
	if len(p.wqPending) == 0 {
		return
	}
	rank := func(priority uint64) int {
		flags := workerFlags(priority)
		switch {
		case flags&wqEventManager != 0:
			return 1 << 8
		case flags&wqCooperative != 0:
			return int(flags&0xf)<<2 | 2
		case flags&wqOvercommit != 0:
			return int(flags&0xf)<<2 | 1
		}
		return int(flags&0xf) << 2
	}
	slices.SortStableFunc(p.wqPending, func(a, b uint64) int { return rank(b) - rank(a) })
	for len(p.wqPending) > 0 && p.startWorker(p.wqPending[0], nil, nil) != nil {
		p.wqPending = p.wqPending[1:]
	}
	if len(p.wqPending) == 0 {
		p.wqPending = nil
	}
}

// startWorker sends a work queue thread, a parked one if there is one, to libpthread's entry
// point for them with the quality of service it was asked for: to drain libdispatch's queues of
// that class, or with events, to handle those for the kqueue they are from.
func (p *Process) startWorker(priority uint64, q *kqueue, events []kevent) *thread {
	if p.wqThread == 0 {
		return nil // libpthread has not said where they start
	}
	flags := workerFlags(priority)
	var t *thread
	for _, candidate := range p.threads {
		if candidate.state == parked && candidate.suspendCount == 0 {
			t, flags = candidate, flags|wqReuse
			break
		}
	}
	if t == nil {
		if t = p.newThread(); t == nil {
			return nil
		}
		// libpthread's workq_create_threadstack maps the stack and pthread
		// read/write, with one inaccessible page below (workguard.c).
		size := pageSize + workerStackSize + align(p.pthreadSize, pageSize)
		base, ok := p.alloc(size, allocation{name: fmt.Sprintf("thread %d", t.id), deny: denied(protRead | protWrite)})
		if !ok {
			p.end(t)
			return nil
		}
		// No pages of the new allocation have been materialized yet.
		p.split(base + pageSize)
		p.findRegion(base).deny = denied(0)
		t.pthread = base + pageSize + workerStackSize
		t.sigmask = workqBlocked
		p.wqOpen = true
	}
	p.adopt(t, t.pthread)
	// The events go on the stack under the pthread, a workloop's id in the word before them. There
	// is room for workerEvents whatever their number: libdispatch keeps its own changes there.
	top := t.pthread - workerEvents*keventSize
	var list uint64
	if q != nil {
		list = top
		flags |= wqKevent
		if q.id != 0 {
			flags |= wqWorkloop
		}
		p.write(list-8, le64(q.id))
		p.writeKevents(list, events)
	}
	t.control.Class, t.control.Relative = uint8(flags&0xf), 0
	t.control.Cooperative, t.control.Manager = flags&wqCooperative != 0, flags&wqEventManager != 0
	t.serving = q
	p.launch(t, p.wqThread, (top-64)&^15, t.pthread, uint64(t.port), t.pthread-workerStackSize, list, flags, uint64(len(events)))
	return t
}

// workerFlags are the flags libpthread's entry point for work queue threads is given for a
// thread of the pthread_priority_t priority.
func workerFlags(priority uint64) uint64 {
	flags := uint64(wqNewSPI | wqPrioQOS | wqTSDBaseSet)
	// A pthread_priority_t has one bit set for its class: bit 8 is the lowest (maintenance, 1).
	for class := uint64(1); class <= 6; class++ {
		if priority>>(7+class)&1 != 0 {
			flags |= class
		}
	}
	if flags&0xF == 0 {
		flags |= 4 // none asked for: the default class
	}
	if priority&priorityOvercommit != 0 {
		flags |= wqOvercommit
	}
	if priority&priorityEventManager != 0 {
		flags |= wqEventManager
	}
	if priority&priorityCooperative != 0 {
		flags |= wqCooperative
	}
	return flags
}

// relaunchWorker re-enters libpthread's workqueue entry point on an active workqueue thread t
// to deliver refused/pending kevents (such as ESTALE on a concurrent workloop update) instead of
// parking it.
func (p *Process) relaunchWorker(t *thread, priority uint64, q *kqueue, events []kevent) {
	flags := workerFlags(priority) | wqReuse
	if len(events) > workerEvents {
		events = events[:workerEvents]
	}
	top := t.pthread - workerEvents*keventSize
	list := top
	flags |= wqKevent
	if q != nil && q.id != 0 {
		flags |= wqWorkloop
		p.write(list-8, le64(q.id))
	} else {
		p.write(list-8, le64(0))
	}
	p.writeKevents(list, events)
	t.control.Class, t.control.Relative = uint8(flags&0xf), 0
	t.control.Cooperative, t.control.Manager = flags&wqCooperative != 0, flags&wqEventManager != 0
	t.serving = q
	if q != nil && q.id != 0 {
		q.servicer = t
	}
	p.launch(t, p.wqThread, (top-64)&^15, t.pthread, uint64(t.port), t.pthread-workerStackSize, list, flags, uint64(len(events)))
	if t == p.current {
		t.answer = &result{x0: t.pthread}
		p.yield = true
	}
}

// unreceived describes the messages that wait in a process's ports for it to receive them, one
// port per line: what a program that has stopped answering has been asked.
func (p *Process) unreceived() string {
	var names []uint32
	for name, r := range p.names {
		if r.receive && !r.port.set && len(r.port.queue) > 0 {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var out []string
	for _, name := range names {
		q := p.names[name].port
		var ids []string
		for _, msg := range q.queue[:min(len(q.queue), 4)] {
			if len(msg.data) >= 24 {
				ids = append(ids, fmt.Sprint(le.Uint32(msg.data[20:])))
			}
		}
		in := ""
		if len(q.sets) > 0 {
			in = fmt.Sprintf(", in the set %#x", q.sets[0].name)
		}
		// Who may send to it: where a port has many messages, who sends them.
		var senders []string
		for _, other := range p.m.procs {
			if other == p || other.exited {
				continue
			}
			for _, r := range other.names {
				if r.port == q && r.sends > 0 {
					senders = append(senders, other.name)
					break
				}
			}
		}
		slices.Sort(senders)
		from := ""
		if len(q.queue) > 8 && len(senders) > 0 {
			from = ", which " + strings.Join(senders[:min(len(senders), 4)], ", ") + " may send to"
		}
		out = append(out, fmt.Sprintf("    %d not received from port %#x%s%s: the first with ids %s", len(q.queue), name, in, from, strings.Join(ids, ", ")))
	}
	return strings.Join(out, "\n")
}

// workq_open initializes a queue once libpthread has registered. A second
// open leaves its workers in place (pthread_workqueue.c, workqinfo.c).
func sysWorkqOpen(p *Process, _ []uint64) int64 {
	if p.wqThread == 0 {
		return -eINVAL
	}
	p.wqOpen = true
	return 0
}

// XNU fill_procworkqueue counts parked workers in the total but only
// scheduled workers as active or blocked.
// limit(diverge): Workqueue state omits constrained and cooperative pool exhaustion. Guest workers share one pool.
func (p *Process) workqueueInfo() []byte {
	var total, running, blocked uint32
	for _, t := range p.threads {
		if t.pthread == 0 || t.state == dead {
			continue
		}
		total++
		if t.state == parked {
			continue
		}
		if t.state == runnable && t.suspendCount == 0 {
			running++
		} else {
			blocked++
		}
	}
	return le32(total, running, blocked, 0)
}
