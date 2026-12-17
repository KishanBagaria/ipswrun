package emulator

import (
	"slices"
	"time"
)

// Kernel threads a kext starts once the kernel is up (kernel_thread_start), run one at a time
// on the host's one CPU: a thread runs when the outermost call into the kexts is done, as a
// thread call does, until it returns or sleeps. A thread that sleeps (IOLockSleep, which is
// lck_mtx_sleep: the lock let go, the thread waiting on an event, the lock taken again when it
// is woken) keeps its registers and stack and runs on from there once a wakeup names its
// event (IOLockWakeup, thread_wakeup_prim). The threads share the host's current_thread().

// kextThreadStackSize is a kernel thread's stack: the kernel's own is 16 KiB on arm64
// (kernel_stack_size); the host's calls from it run on the same stack, so it is given more.
const kextThreadStackSize = 256 << 10

type kextKernelThread struct {
	fn, param  uint64
	obj        uint64 // the thread_t kernel_thread_start gave out
	stack      uint64 // its lowest address
	started    bool
	regs       kextSavedRegs // where it stopped, while it sleeps
	event      uint64        // what it sleeps on
	sleeping   bool
	depth      int // k.callDepth while it runs
	wakeResult uint64
	asserted   uint64 // the event it said it will wait on (assert_wait), not yet blocked
	woken      bool   // woken between assert_wait and thread_block, which then does not wait
	cont       uint64 // where it starts again when woken, if it blocked with a continuation
	contParam  uint64
	args       []uint64         // what it is started with, where it is not a continuation (startKernelCall)
	done       func(ret uint64) // the host's part, once fn has returned what it returns
	terminated bool             // it has ended itself (thread_terminate)
	again      uint64           // the recursive lock it waits to take, calling IORecursiveLockLock again when woken
	reacquire  uint64           // the recursive lock's mutex a sleep let go of, to be taken again once free
	slept      *uint64          // the sleep's own wakeup result, while it waits to take the mutex again
	deadline   time.Time        // when its wait ends unwoken (assert_wait_deadline); zero for never
}

// startKernelThread is kernel_thread_start(continuation, parameter, &thread) once the kernel
// is up: the thread is made and is to run.
func (k *kextHost) startKernelThread(fn, param, out uint64) {
	t := k.newKernelThread(fn, param)
	if out != 0 {
		k.write(out, le64(t.obj))
	}
	k.setX(0, 0)
}

// startKernelCall runs fn(args) on a kernel thread of its own, as the kernel does what it does
// on its boot thread, where it may wait for what other threads do.
func (k *kextHost) startKernelCall(fn uint64, args ...uint64) {
	k.newKernelThread(fn, 0).args = args
}

func (k *kextHost) newKernelThread(fn, param uint64) *kextKernelThread {
	// The thread is the host's own thread_t made over: what the kernel reads of the thread it
	// runs on (its CPU's data) is the same for each.
	t := &kextKernelThread{fn: fn, param: param, obj: k.mallocZero(pageSize), stack: k.malloc(kextThreadStackSize)}
	if tmpl, err := k.uc.memRead(kextThreadAddr, pageSize); err == nil {
		k.write(t.obj, tmpl)
	}
	// Two references, as a new thread has: its own, and the one the caller is given and drops
	// with thread_deallocate, which the kernel inlines where it reads the count itself.
	if off := k.threadRefOffset(); off != 0 {
		k.write(t.obj+off, le32(2))
	}
	k.giveThreadRecount(t.obj)
	if err := k.giveThreadRO(t.obj); err != nil {
		stopKind(StopUnimplemented, "kext kernel_thread_start: %v\n%s", err, k.backtrace())
	}
	k.kernelThreads = append(k.kernelThreads, t)
	k.runnableThreads = append(k.runnableThreads, t)
	return t
}

// runKernelThreads runs, one after another, the threads that are to run, and says whether any did.
func (k *kextHost) runKernelThreads() bool {
	// A thread waits (lck_mtx_sleep, assert_wait), which the host answers where it has found the
	// kernel's: on a kernelcache without symbols where it has not, the threads are not run.
	if !k.answersSleep {
		return false
	}
	ran := false
	for len(k.runnableThreads) > 0 {
		t := k.runnableThreads[0]
		k.runnableThreads = k.runnableThreads[1:]
		k.callDepth++
		k.resumeKernelThread(t)
		k.callDepth--
		ran = true
	}
	return ran
}

func (k *kextHost) resumeKernelThread(t *kextKernelThread) {
	saved := k.saveRegs()
	defer k.restoreRegs(saved)
	prev := k.thread
	k.thread = t
	k.setCurrentThread(t.obj)
	defer func() {
		k.thread = prev
		k.setCurrentThread(k.currentThread())
	}()
	t.depth = k.callDepth
	pc := t.fn
	if t.cont != 0 {
		// Blocked with a continuation: it starts again there, on an empty stack, as
		// thread_block_parameter's caller is never returned to (continuation(parameter, result)).
		pc = t.cont
		k.uc.setReg(regSP, (t.stack+kextThreadStackSize-0x20)&^0xF)
		k.uc.setReg(regX29, 0)
		k.uc.setReg(regLR, kextReturnPC)
		k.uc.setReg(regX0, t.contParam)
		k.uc.setReg(regX0+1, t.wakeResult)
		t.cont, t.contParam = 0, 0
	} else if !t.started {
		// The continuation is called as the kernel's thread_continue does: (parameter, wait result).
		t.started = true
		k.uc.setReg(regSP, (t.stack+kextThreadStackSize-0x20)&^0xF)
		k.uc.setReg(regX29, 0)
		k.uc.setReg(regLR, kextReturnPC)
		k.uc.setReg(regX0, t.param)
		k.uc.setReg(regX0+1, 0) // THREAD_AWAKENED
		for i, a := range t.args {
			k.uc.setReg(regX0+i, a)
		}
	} else {
		if t.reacquire != 0 && k.recLockHeldByAnother(t.reacquire) {
			// Woken from lck_mtx_sleep, it takes the mutex again, which another thread holds:
			// it waits on until that thread lets it go.
			if t.slept == nil {
				r := t.wakeResult
				t.slept = &r
			}
			t.event, t.sleeping = t.reacquire, true
			return
		}
		if t.slept != nil {
			t.wakeResult, t.slept = *t.slept, nil
		}
		if t.reacquire != 0 {
			if k.recLocks[t.reacquire] == 0 {
				k.recLocks[t.reacquire] = 1
			}
		}
		t.reacquire = 0
		k.restoreRegs(t.regs)
		k.uc.setReg(regX0, t.wakeResult)
		if t.again != 0 {
			k.uc.setReg(regX0, t.again)
			t.again = 0
		}
		pc = t.regs.pc
	}
	k.parking = false
	k.runFrom(pc)
	if k.parking {
		k.parking = false
		if !t.terminated {
			return
		}
	} else if t.done != nil {
		// The continuation returned: the thread is done (thread_terminate).
		t.done(k.uc.reg(regX0))
	}
	k.kernelThreads = slices.DeleteFunc(k.kernelThreads, func(o *kextKernelThread) bool { return o == t })
	k.free(t.stack)
}

// kpiThreadTerminate is thread_terminate(thread) of the running kernel thread's own: it ends,
// never to run again, as when its continuation returns. Another thread's is not answered.
func kpiThreadTerminate(k *kextHost) {
	t := k.thread
	if t == nil || !k.parks() || k.x(0) != t.obj {
		stopKind(StopUnimplemented, "kext thread_terminate(%#x), not of the running kernel thread by its own code\n%s", k.x(0), k.backtrace())
	}
	t.terminated = true
	k.parking = true
}

// kpiIOLockSleep is IOLockSleep(lock, event, interruptible): the running kernel thread lets
// the lock go and sleeps until a wakeup names the event, and then has the lock again. The
// host's locks are not held by anyone, as one thing runs at a time, so there is nothing to let
// go of; a sleep from anything but a kernel thread could only be woken by what runs after it,
// and stops.
func kpiIOLockSleep(k *kextHost) {
	k.sleepKernelThread(k.x(1), "IOLockSleep")
}

// kpiLckMtxSleep is lck_mtx_sleep(lock, action, event, interruptible), which IOLockSleep is
// where it is inlined: the same sleep, the lock taken again after it unless the action says
// LCK_SLEEP_UNLOCK.
func kpiLckMtxSleep(k *kextHost) {
	k.sleepOnMutex(k.x(0), k.x(2), "lck_mtx_sleep")
}

// sleepOnMutex is lck_mtx_sleep's sleep where the mutex is a recursive lock's (IORecursiveLockSleep,
// which has let go of the lock it holds): those waiting for the lock may take it while the
// sleeper sleeps, and the sleeper, woken, takes it again once it is free.
func (k *kextHost) sleepOnMutex(mutex, event uint64, what string) {
	if _, rec := k.recLocks[mutex]; !rec {
		k.sleepKernelThread(event, what)
		return
	}
	k.wakeKernelThreads(mutex, false, 0)
	if k.parks() {
		k.sleepKernelThread(event, what)
		k.thread.reacquire = mutex
		return
	}
	result := k.waitInPlace(event, what)
	for k.recLockHeldByAnother(mutex) {
		k.waitInPlace(mutex, what)
	}
	if k.recLocks[mutex] == 0 {
		k.recLocks[mutex] = 1
	}
	k.setX(0, result)
}

// sleepKernelThread parks the running kernel thread on event; code that cannot be parked waits
// in place (see waitInPlace).
func (k *kextHost) sleepKernelThread(event uint64, what string) {
	t := k.thread
	if !k.parks() {
		k.setX(0, k.waitInPlace(event, what))
		return
	}
	t.regs = k.saveRegs()
	t.regs.pc = k.uc.reg(regLR)
	t.event, t.sleeping = event, true
	k.parking = true
}

// wakeKernelThreads is thread_wakeup_prim(event, one_thread, result), which IOLockWakeup
// calls with THREAD_AWAKENED: the threads asleep on the event, or the first of them, are to run.
func (k *kextHost) wakeKernelThreads(event uint64, one bool, result uint64) uint64 {
	var woke uint64
	for _, f := range k.inPlace {
		w := f.w
		switch {
		case !w.woken && w.event == event && event != 0:
		case !w.woken && w.asserted == event && event != 0:
			w.asserted = 0
		default:
			continue
		}
		w.woken, w.result = true, result
		woke++
		if one {
			return woke
		}
	}
	for _, t := range k.kernelThreads {
		if !k.wakeKernelThread(t, event, result) {
			continue
		}
		woke++
		if one {
			break
		}
	}
	return woke
}

// wakeKernelThread wakes t if it waits on event: asleep, it is to run; between assert_wait and
// thread_block, its block does not wait.
func (k *kextHost) wakeKernelThread(t *kextKernelThread, event, result uint64) bool {
	switch {
	case t.sleeping && t.event == event:
		t.sleeping, t.wakeResult, t.deadline = false, result, time.Time{}
		k.runnableThreads = append(k.runnableThreads, t)
	case !t.sleeping && t.asserted == event && event != 0:
		t.asserted, t.woken, t.wakeResult, t.deadline = 0, true, result, time.Time{}
	default:
		return false
	}
	return true
}

const kernNotWaiting = 48 // mach/kern_return.h

// kpiThreadWakeupThread is thread_wakeup_thread(event, thread): the thread is woken if it waits
// on the event; KERN_SUCCESS when it did, KERN_NOT_WAITING when it did not.
func kpiThreadWakeupThread(k *kextHost) {
	for _, t := range k.kernelThreads {
		if t.obj == k.x(1) && k.wakeKernelThread(t, k.x(0), 0) {
			k.setX(0, 0)
			return
		}
	}
	k.setX(0, kernNotWaiting)
}

// kpiAssertWait is assert_wait(event, interruptible): the running kernel thread is to wait on
// the event when it next blocks (THREAD_WAITING).
func kpiAssertWait(k *kextHost) {
	if !k.parks() {
		w := k.inPlaceWaiter()
		w.asserted, w.woken = k.x(0), false
		k.setX(0, ^uint64(0))
		return
	}
	t := k.thread
	t.asserted, t.woken = k.x(0), false
	k.setX(0, ^uint64(0)) // THREAD_WAITING
}

// kpiThreadBlock is thread_block(continuation), and kpiThreadBlockParameter
// thread_block_parameter(continuation, parameter): the running kernel thread waits on what it
// asserted, or, having asserted nothing or been woken since, runs again after the threads that
// are to run. Given a continuation, it is never returned to and starts again there.
func kpiThreadBlock(k *kextHost) { k.blockKernelThread(k.x(0), 0) }

func kpiThreadBlockParameter(k *kextHost) { k.blockKernelThread(k.x(0), k.x(1)) }

// kpiIOSleep is IOSleep(milliseconds): the thread calls entered and the kernel threads that are
// to run do while the caller sleeps, one of which may do what it sleeps for. What a work loop has
// to do waits, as the sleeper may be inside its gate, which a sleep does not let go of.
func kpiIOSleep(k *kextHost) {
	// limit(diverge): IOSleep lets thread calls and other kernel threads run but takes no time of its own, and runs no work loop's sources.
	caller := k.caller
	k.caller = nil
	defer func() { k.caller = caller }()
	k.runThreadCalls()
	if !k.parks() {
		k.runKernelThreads()
	} else if len(k.runnableThreads) > 0 {
		k.blockKernelThread(0, 0)
	}
}

func (k *kextHost) blockKernelThread(cont, param uint64) {
	if !k.parks() {
		k.blockInPlace(cont, param)
		return
	}
	t := k.thread
	t.regs = k.saveRegs()
	t.regs.pc = k.uc.reg(regLR)
	t.cont, t.contParam = cont, param
	if t.asserted != 0 {
		t.event, t.sleeping, t.asserted = t.asserted, true, 0
	} else {
		if !t.woken {
			t.wakeResult = 0 // THREAD_AWAKENED
		}
		k.runnableThreads = append(k.runnableThreads, t)
	}
	t.woken = false
	k.parking = true
}

// parks says whether the code running now is a kernel thread's own, which a wait parks to run
// on later; anything else (a program's call into the kexts, or the host's call made from a
// kernel thread) has the host's frames above it, and waits in place.
func (k *kextHost) parks() bool {
	return k.thread != nil && k.callDepth == k.thread.depth
}

// kextInPlaceWait is a wait of code that cannot be parked: the event it waits on, or has said
// it will (assert_wait), and whether a wakeup has named it.
type kextInPlaceWait struct {
	event, asserted uint64
	woken           bool
	result          uint64
	deadline        time.Time // when the wait ends unwoken (assert_wait_deadline); zero for never
}

// inPlaceWaiter is the in-place wait of the code running now, made when it first asserts.
func (k *kextHost) inPlaceWaiter() *kextInPlaceWait {
	if n := len(k.inPlace); n > 0 && k.inPlace[n-1].depth == k.callDepth {
		return k.inPlace[n-1].w
	}
	w := &kextInPlaceWait{}
	k.inPlace = append(k.inPlace, kextInPlaceFrame{depth: k.callDepth, w: w})
	return w
}

// kextInPlaceFrame is an in-place wait and the depth of the call that waits.
type kextInPlaceFrame struct {
	depth int
	w     *kextInPlaceWait
}

// waitInPlace is a sleep on event of code that cannot be parked: as the processor would run
// other things while it sleeps, what is to run runs here (thread calls, work loops' sources,
// kernel threads) until a wakeup names the event; its result is the wakeup's. If nothing is left
// to run and none has, nothing will wake it, and the run stops.
func (k *kextHost) waitInPlace(event uint64, what string) uint64 {
	w := k.inPlaceWaiter()
	w.asserted, w.woken = 0, false
	w.event = event
	return k.runUntilWoken(w, what)
}

// blockInPlace is thread_block of code that cannot be parked: it waits on what it asserted, or,
// having asserted nothing or been woken since, lets what is to run run once. A continuation,
// which a parked thread would start again at, is called once the wait is done, as the thread's
// own would be (continuation(parameter, result)), and never returns to the caller.
func (k *kextHost) blockInPlace(cont, param uint64) {
	w := k.inPlaceWaiter()
	result := w.result
	switch {
	case w.asserted != 0:
		w.event, w.asserted = w.asserted, 0
		result = k.runUntilWoken(w, "thread_block")
	case !w.woken:
		result = 0 // THREAD_AWAKENED
		k.runPending()
	}
	w.woken = false
	if cont != 0 {
		stopKind(StopUnimplemented, "kext thread_block with a continuation (%s), not from a kernel thread's own code\n%s", k.describeAddr(cont), k.backtrace())
	}
	k.dropInPlace(w)
	k.setX(0, result)
}

func (k *kextHost) runUntilWoken(w *kextInPlaceWait, what string) uint64 {
	const timedOut = 1 // THREAD_TIMED_OUT
	for !w.woken {
		if k.runPending() {
			continue
		}
		// Nothing of the kexts' is left to run. What may yet wake the wait is the host's: a
		// device of its own (the graphics devices, see avp_gfx.go), whose interrupt the machine
		// is brought; or time, where the wait has an end.
		limit := w.deadline
		if k.gfx != nil && (limit.IsZero() || limit.Sub(k.m.clock.now()) > gfxPatience) {
			limit = k.m.clock.now().Add(gfxPatience)
		}
		switch {
		case limit.IsZero():
			stopKind(StopUnimplemented, "kext %s on %#x not from a kernel thread's own code, and nothing that runs wakes it\n%s", what, w.event, k.backtrace())
		case k.m.hostWait(limit):
		case limit.Equal(w.deadline):
			w.woken, w.result = true, timedOut
		default:
			stopKind(StopUnimplemented, "kext %s on %#x not from a kernel thread's own code: nothing that runs wakes it, and the host's graphics devices have not in %v\n%s", what, w.event, gfxPatience, k.backtrace())
		}
	}
	w.deadline = time.Time{}
	k.dropInPlace(w)
	return w.result
}

// gfxPatience is how long a wait in place is held for the host's graphics devices to wake.
const gfxPatience = 30 * time.Second

// kpiAssertWaitDeadline is assert_wait_deadline(event, interruptible, deadline): assert_wait
// with an end, the Mach time at which the wait is over with THREAD_TIMED_OUT (none if zero).
func kpiAssertWaitDeadline(k *kextHost) {
	deadline, parks := k.x(2), k.parks()
	kpiAssertWait(k)
	switch {
	case deadline == 0:
	case parks:
		k.thread.deadline = k.m.clock.tickTime(deadline)
		if k.m.multiCore() {
			k.m.mcUpdateWakeLocked(k.thread.deadline)
		}
	default:
		k.inPlaceWaiter().deadline = k.m.clock.tickTime(deadline)
	}
}

// endTimedWaits wakes the kernel threads whose wait's end has come, with THREAD_TIMED_OUT. A
// thread that did not block on what it asserted has no end to come.
func (k *kextHost) endTimedWaits(now time.Time) {
	const timedOut = 1
	for _, t := range k.kernelThreads {
		switch {
		case t.deadline.IsZero():
		case !t.sleeping && t.asserted == 0:
			t.deadline = time.Time{}
		case t.sleeping && !t.deadline.After(now):
			k.wakeKernelThread(t, t.event, timedOut)
		}
	}
}

func (k *kextHost) dropInPlace(w *kextInPlaceWait) {
	k.inPlace = slices.DeleteFunc(k.inPlace, func(f kextInPlaceFrame) bool { return f.w == w })
}

// currentThread is current_thread(): the running kernel thread, or the host's own.
func (k *kextHost) currentThread() uint64 {
	if k.thread != nil {
		return k.thread.obj
	}
	return kextThreadAddr
}

// setCurrentThread puts the thread in TPIDR_EL1, where the kernel's code reads current_thread():
// Unicorn's own register; on a hypervisor the kexts run at EL0, where reading it traps to the
// host, which answers with currentThread.
func (k *kextHost) setCurrentThread(obj uint64) {
	if _, emulated := k.uc.(*unicornEngine); emulated {
		k.uc.setCPReg(13, 0, 3, 0, 4, obj)
	}
}

// kpiIOLockWakeup is IOLockWakeup(lock, event, oneThread).
func kpiIOLockWakeup(k *kextHost) {
	k.wakeKernelThreads(k.x(1), k.x(2)&0xff != 0, 0)
	k.setX(0, 0)
}

// kpiThreadWakeupPrim is thread_wakeup_prim(event, one_thread, result): KERN_SUCCESS when a
// thread was woken, KERN_NOT_WAITING when none slept on the event.
func kpiThreadWakeupPrim(k *kextHost) {
	if k.wakeKernelThreads(k.x(0), k.x(1)&0xff != 0, k.x(2)&0xffffffff) != 0 {
		k.setX(0, 0)
		return
	}
	k.setX(0, kernNotWaiting)
}

// threadRefOffset is where a thread keeps its reference count: what thread_deallocate adds to
// the thread to reach the count it releases (add x8, x0, #off).
func (k *kextHost) threadRefOffset() uint64 {
	fn := k.symByName["_thread_deallocate"]
	if fn == 0 {
		return 0
	}
	for i := range 8 {
		w := k.origWord(fn + uint64(i*4))
		if w&0xFFC003E0 == 0x91000000 { // add xd, x0, #imm
			return uint64(w >> 10 & 0xFFF)
		}
	}
	return 0
}

// giveThreadRecount gives a kernel thread the record of the time it has run (its recount
// track, th_recount.rth_lifetime), zeroed, as thread_create's recount_thread_init does: the
// kernel's thread_get_runtime_self reads it, which IOInterruptEventSource::checkForWork calls
// to time an interrupt's handler (macOS 15's reads the track of every kind of processor it was
// built for; macOS 26's as many as the topology it counted at startup has).
//
// limit(unmeasured): the track is given a page, more than the kinds of processor times the size of a track the kernel reads; its real size, the kernel's zone's, was not found.
func (k *kextHost) giveThreadRecount(thread uint64) {
	if off := k.recountOffset(); off != 0 {
		k.write(thread+off, le64(k.mallocZero(pageSize)))
	}
}

// recountOffset is where a thread keeps its recount track: what thread_get_runtime_self, or
// the function it goes on to (recount_current_thread_time_mach), loads first of the current
// thread (mrs xn, tpidr_el1, then ldr xt, [xn, #off]). thread_get_runtime_self has no name the
// kernel exports: it is the first call of IOInterruptEventSource::checkForWork.
func (k *kextHost) recountOffset() uint64 {
	if !k.recountFound {
		k.recountAt, k.recountFound = k.findRecountOffset(), true
	}
	return k.recountAt
}

func (k *kextHost) findRecountOffset() uint64 {
	fn := k.firstBL(k.symByName["__ZN22IOInterruptEventSource12checkForWorkEv"], 64)
	for range 2 {
		if fn == 0 {
			return 0
		}
		// What it goes on to is its first call, or the function it ends in (a tail call), and
		// nothing past its end.
		thread, next := uint32(32), uint64(0)
	scan:
		for i := range 64 {
			pc := fn + uint64(i*4)
			w := k.origWord(pc)
			target := uint64(int64(pc) + int64(int32(w&0x03FFFFFF)<<6>>6)*4)
			switch {
			case w&0xFFFFFFE0 == 0xD538D080: // mrs xn, tpidr_el1
				thread = w & 0x1F
			case w&0xFFC003E0 == 0xF9400000|thread<<5: // ldr xt, [xn, #off]
				return uint64(w>>10&0xFFF) * 8
			case w>>26 == 0x25 && next == 0: // bl
				next = target
			case w>>26 == 0x05 && (target < fn || target >= fn+64*4): // b, out of it
				if next == 0 {
					next = target
				}
				break scan
			case isReturnInsn(w):
				break scan
			}
		}
		fn = next
	}
	return 0
}

// origWord is the instruction at pc as the kernelcache has it, under any trap the host put there.
func (k *kextHost) origWord(pc uint64) uint32 {
	if t := k.traps[pc]; t != nil && t.orig != 0 {
		return t.orig
	}
	return k.u32(pc)
}
