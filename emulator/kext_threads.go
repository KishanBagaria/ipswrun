package emulator

import (
	"slices"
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
	args       []uint64 // what it is started with, where it is not a continuation (startKernelCall)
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
		k.restoreRegs(t.regs)
		k.uc.setReg(regX0, t.wakeResult)
		pc = t.regs.pc
	}
	k.parking = false
	k.runFrom(pc)
	if k.parking {
		k.parking = false
		return
	}
	// The continuation returned: the thread is done (thread_terminate).
	k.kernelThreads = slices.DeleteFunc(k.kernelThreads, func(o *kextKernelThread) bool { return o == t })
	k.free(t.stack)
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
	k.sleepKernelThread(k.x(2), "lck_mtx_sleep")
}

// sleepKernelThread parks the running kernel thread on event, or stops: a sleep from anything
// but a kernel thread's own code could only be woken by what runs after it.
func (k *kextHost) sleepKernelThread(event uint64, what string) {
	t := k.ownKernelThread(what, event)
	t.regs = k.saveRegs()
	t.regs.pc = k.uc.reg(regLR)
	t.event, t.sleeping = event, true
	k.parking = true
}

// wakeKernelThreads is thread_wakeup_prim(event, one_thread, result), which IOLockWakeup
// calls with THREAD_AWAKENED: the threads asleep on the event, or the first of them, are to run.
func (k *kextHost) wakeKernelThreads(event uint64, one bool, result uint64) bool {
	woke := false
	for _, t := range k.kernelThreads {
		if !k.wakeKernelThread(t, event, result) {
			continue
		}
		woke = true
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
		t.sleeping, t.wakeResult = false, result
		k.runnableThreads = append(k.runnableThreads, t)
	case !t.sleeping && t.asserted == event && event != 0:
		t.asserted, t.woken, t.wakeResult = 0, true, result
	default:
		return false
	}
	return true
}

// kpiThreadWakeupThread is thread_wakeup_thread(event, thread): the thread is woken if it waits
// on the event; KERN_SUCCESS when it did, KERN_NOT_WAITING when it did not.
func kpiThreadWakeupThread(k *kextHost) {
	const kernNotWaiting = 4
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
	t := k.ownKernelThread("assert_wait", k.x(0))
	t.asserted, t.woken = k.x(0), false
	k.setX(0, ^uint64(0)) // THREAD_WAITING
}

// kpiThreadBlock is thread_block(continuation), and kpiThreadBlockParameter
// thread_block_parameter(continuation, parameter): the running kernel thread waits on what it
// asserted, or, having asserted nothing or been woken since, runs again after the threads that
// are to run. Given a continuation, it is never returned to and starts again there.
func kpiThreadBlock(k *kextHost) { k.blockKernelThread(k.x(0), 0) }

func kpiThreadBlockParameter(k *kextHost) { k.blockKernelThread(k.x(0), k.x(1)) }

func (k *kextHost) blockKernelThread(cont, param uint64) {
	t := k.ownKernelThread("thread_block", 0)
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

// ownKernelThread is the kernel thread running its own code, or stops: anything else that
// waits could only be woken by what runs after it.
func (k *kextHost) ownKernelThread(what string, event uint64) *kextKernelThread {
	t := k.thread
	if t == nil || k.callDepth != t.depth {
		stopKind(StopUnimplemented, "kext %s on %#x not from a kernel thread's own code: what would wake it runs after it\n%s", what, event, k.backtrace())
	}
	return t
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
	const kernNotWaiting = 4
	if k.wakeKernelThreads(k.x(0), k.x(1)&0xff != 0, k.x(2)&0xffffffff) {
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

// origWord is the instruction at pc as the kernelcache has it, under any trap the host put there.
func (k *kextHost) origWord(pc uint64) uint32 {
	if t := k.traps[pc]; t != nil && t.orig != 0 {
		return t.orig
	}
	return k.u32(pc)
}
