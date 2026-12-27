package emulator

import (
	"fmt"
	"slices"
	"time"
)

// Signals. One ends the process it is sent to, does nothing, or has a handler of the process's
// run, by what the process has said of it or by what it does unasked. A process is sent one by
// itself or by another (kill), a thread by its process (pthread_kill, which is how abort and
// raise send theirs), a writer by a pipe nobody reads, and a parent by a child that ends.
//
// A handler is run as the kernel runs it: what the thread was doing is put on its stack, or on
// the one it set aside for signals, with what the handler is told, and the thread goes on in
// libc's trampoline, which calls the handler and gives the kernel the frame back (sigreturn) for
// the thread to go on where it was. A signal is taken by a thread when it comes back from the
// kernel, and a thread that waits in a call a signal interrupts is brought back for it. A running
// thread can also take a signal at preemption or on a multicore guest exit.
// See tests/kernel/signals/{signals,handlers,cputimers}.c for native measurements.

const (
	sigAbort = 6
	sigCont  = 19
)

// What a signal does to a process that has said nothing of it, where that is not to end it.
var (
	signalsIgnored = map[uint64]bool{16: true, sigCont: true, 20: true, 23: true, 28: true, 29: true} // URG, CONT, CHLD, IO, WINCH, INFO
	signalsStop    = map[uint64]bool{sigStop: true, 18: true, 21: true, 22: true}                     // STOP, TSTP, TTIN, TTOU
)

// status is how a process ended, as wait4 tells its parent: the signal that ended it, or the
// status it exited with.
func (p *Process) status() uint32 {
	if p.endSignal != 0 {
		return uint32(p.endSignal)
	}
	return uint32(p.exitCode&0xFF) << 8
}

// Signal is the signal that ended the guest, or 0 if it exited, or has not ended.
func (p *Process) Signal() int { return p.endSignal }

// A signal on its way: which, what its handler is told of it, and the thread it is for, if it is
// for one.
type pendingSignal struct {
	sig          uint64
	code, status int32
	pid, uid     uint32
	to           *thread
	threadOnly   bool   // sent by pthread_kill: does not trigger process EVFILT_SIGNAL knotes, as measured
	addr         uint64 // of a fault: the address that was touched, or the instruction that trapped
	excCode      uint64 // Mach exception code[0] when fault is true (e.g. KERN_INVALID_ADDRESS / KERN_PROTECTION_FAILURE)
	esr          uint64 // ARM64 exception syndrome
	fault        bool
}

// The signals a fault makes, and what their handlers are told of them, as a Mac's kernel says it.
const (
	sigIll   = 4
	sigTrap  = 5
	sigEmt   = 7
	sigFpe   = 8
	sigBus   = 10
	sigSegv  = 11
	sigAlarm = 14

	codeIllTrap    = 2 // XNU sends ILL_ILLTRP on arm64
	codeNotMapped  = 2 // of SIGSEGV: memory that is not there
	codeNoAccess   = 1 // of SIGBUS: memory that may not be touched this way
	codeBreakpoint = 2 // of SIGTRAP: a trap instruction
)

// breakpoint says whether an instruction is a trap a program puts in itself (brk), other than
// the ones a failed pointer check makes, which are another matter to the kernel.
func breakpoint(instruction uint32) bool {
	immediate := instruction >> 5 & 0xFFFF
	return instruction&0xFFE0001F == 0xD4200000 && (immediate < 0xC470 || immediate > 0xC473)
}

// faulted is the thread that has the CPU having made a fault: if a Mach exception port is
// registered for this fault (thread port first, then task port), suspend the thread and send
// the Mach exception MIG message; if unhandled or KERN_FAILURE, fall back to the POSIX signal.
func (p *Process) faulted(s pendingSignal, pc uint64) {
	if !p.uc.nativeMMU() && s.esr>>26&63 == 0x24 {
		s.addr = p.unicornFAR(pc, s.addr)
	}
	if p.deliverException(s, pc) {
		return
	}
	p.faultToSignal(s, pc)
}

// faultToSignal delivers a fault as a POSIX signal on the currently running thread (p.current).
func (p *Process) faultToSignal(s pendingSignal, pc uint64) {
	t := p.current
	s.to, s.status = t, int32(s.sig)
	handler := p.sigactions[s.sig].handler
	if handler <= sigIgnore || t.sigmask>>(s.sig-1)&1 != 0 {
		p.crash = fmt.Sprintf("%s at %s lr %s\n%s", p.faultText(s), p.where(pc), p.where(p.uc.reg(regLR)), p.Diagnostics())
		p.keepCrashInfo(t)
		p.nice = min(p.nice, 0)
		p.endSignal, p.exited = int(s.sig), true
		p.note("%s", p.crash)
		return
	}
	p.current.pc = pc
	p.runHandler(s)
}

// Mach exception constants and ARM64 thread state flavors (osfmk/mach/exception_types.h, arm/thread_status.h).
const (
	excBadAccess      = 1
	excBadInstruction = 2
	excArithmetic     = 3
	excSoftware       = 5
	excBreakpoint     = 6
	excResource       = 11
	excGuard          = 12
	excCorpseNotify   = 13

	excMaskValid    = 0x3ffe
	excMaskFault    = 1<<excBadAccess | 1<<excBadInstruction | 1<<excArithmetic | 1<<excSoftware | 1<<excBreakpoint
	excMaskNonFault = 1<<excResource | 1<<excGuard | 1<<excCorpseNotify

	excDefault                = 1
	excState                  = 2
	excStateIdentity          = 3
	excIdentityProtected      = 4
	excStateIdentityProtected = 5
	excCodes                  = 0x80000000
	excBacktracePreferred     = 0x40000000

	excArmUndefined  = 1
	excArmBreakpoint = 1

	threadStateNone       = 5
	armThreadState64      = 6
	armExceptionState64   = 7
	armExceptionState64V2 = 10
	armNeonState64        = 17

	armThreadState64Words    = 68  // 272 bytes
	armExceptionState64Words = 4   // 16 bytes
	armNeonState64Words      = 132 // 528 bytes
)

// pendingException tracks a faulting thread suspended while awaiting a Mach exception reply.
type pendingException struct {
	sig     pendingSignal
	pc      uint64
	excType int
	code    [2]uint64
	levels  []excAction // remaining exception handlers to try (thread then task)
	current excAction
	reqID   uint32
}

// excReplyPort is a kernel send-once port that receives the MIG reply to a Mach exception message.
type excReplyPort struct {
	proc *Process
	th   *thread
	exc  *pendingException
	done bool
}

func (e *excReplyPort) request(_ *Process, id uint32, body []byte) (migReply, bool) {
	if e.done || e.th.exc != e.exc || e.proc.exited {
		return migReply{}, true
	}
	e.done = true
	if id != e.exc.reqID+100 || len(body) < 36 {
		e.proc.advanceException(e.th, e.exc)
		return migReply{}, true
	}
	retCode := int32(le.Uint32(body[32:]))
	e.proc.note("  mach exception reply id %d ret %d for thread %d", id, retCode, e.th.id)
	if retCode != 0 {
		e.proc.advanceException(e.th, e.exc)
		return migReply{}, true
	}
	baseBeh := e.exc.current.behavior &^ (excCodes | excBacktracePreferred)
	if baseBeh == excState || baseBeh == excStateIdentity || baseBeh == excStateIdentityProtected {
		if len(body) < 44 {
			e.proc.advanceException(e.th, e.exc)
			return migReply{}, true
		}
		flavor, count := le.Uint32(body[36:]), le.Uint32(body[40:])
		if uint64(len(body)) < 44+uint64(count)*4 ||
			(count == 0 && flavor != 0 && flavor != threadStateNone) ||
			!e.proc.setThreadState(e.th, flavor, body[44:44+uint64(count)*4]) {
			e.proc.advanceException(e.th, e.exc)
			return migReply{}, true
		}
	}
	e.th.exc = nil
	e.th.wake()
	return migReply{}, true
}

func (e *excReplyPort) released() {
	if e.done || e.th.exc != e.exc || e.proc.exited {
		return
	}
	e.done = true
	e.proc.note("  mach exception reply port dropped for thread %d", e.th.id)
	e.proc.advanceException(e.th, e.exc)
}

// faultToException maps a hardware fault pendingSignal to its Mach exception type and (code[0], code[1]).
func (p *Process) faultToException(s pendingSignal, pc uint64) (excType int, code [2]uint64, ok bool) {
	switch s.sig {
	case sigSegv, sigBus:
		c0 := s.excCode
		if c0 == 0 {
			if s.sig == sigSegv {
				c0 = kernInvalidAddress
			} else {
				c0 = kernProtFailure
			}
		}
		return excBadAccess, [2]uint64{c0, s.addr}, true
	case sigIll:
		var insn uint64
		func() {
			defer func() { recover() }()
			insn = uint64(p.u32(pc))
		}()
		return excBadInstruction, [2]uint64{excArmUndefined, insn}, true
	case sigTrap:
		if s.esr == esrUndefined { // handle_uncategorized reports the debugger trap word
			return excBreakpoint, [2]uint64{excArmBreakpoint, uint64(p.u32(pc))}, true
		}
		return excBreakpoint, [2]uint64{excArmBreakpoint, pc}, true
	}
	return 0, [2]uint64{}, false
}

// deliverException checks thread and task exception ports for the fault and, if any valid handler
// is registered, suspends p.current and posts the first Mach exception message.
func (p *Process) deliverException(s pendingSignal, pc uint64) bool {
	excType, code, ok := p.faultToException(s, pc)
	if !ok {
		return false
	}
	t := p.current
	var levels []excAction
	if a, found := t.excPorts[excType]; found && a.port != nil && !a.port.dead {
		levels = append(levels, a)
	}
	if a, found := p.excPorts[excType]; found && a.port != nil && !a.port.dead {
		levels = append(levels, a)
	}
	if len(levels) == 0 {
		return false
	}
	// Save the faulting thread's live registers into t.ctx with the exact faulting PC so both
	// state serialization and thread_get_state/thread_set_state see the faulting context.
	t.pc = pc
	p.uc.setReg(regPC, pc)
	p.uc.save(t.ctx)
	p.uc.setContextReg(t.ctx, regPC, pc)

	exc := &pendingException{sig: s, pc: pc, excType: excType, code: code, levels: levels}
	t.exc = exc
	p.wait(waitException, uint64(excType), time.Time{}, result{})
	p.advanceException(t, exc)
	return true
}

// advanceException tries the next registered exception port for exc, or falls back to POSIX signal.
func (p *Process) advanceException(t *thread, exc *pendingException) {
	for len(exc.levels) > 0 {
		act := exc.levels[0]
		exc.levels = exc.levels[1:]
		if act.port == nil || act.port.dead {
			continue
		}
		exc.current = act
		p.sendExceptionMsg(t, exc, act)
		return
	}
	// No handler succeeded: fall back to POSIX signal delivery.
	t.exc = nil
	s := exc.sig
	s.to, s.status = t, int32(s.sig)
	handler := p.sigactions[s.sig].handler
	if handler <= sigIgnore || t.sigmask>>(s.sig-1)&1 != 0 {
		lr := p.uc.contextReg(t.ctx, regLR)
		if t == p.current {
			lr = p.uc.reg(regLR)
		}
		p.crash = fmt.Sprintf("%s at %s lr %s\n%s", p.faultText(s), p.where(t.pc), p.where(lr), p.Diagnostics())
		p.keepCrashInfo(t)
		p.note("%s", p.crash)
		p.endBySignal(int(s.sig))
		return
	}
	t.excFallback = &s
	t.wake()
}

// sendExceptionMsg builds and queues a Mach exception MIG request on act.port as measured on macOS 27.2.1.
func (p *Process) sendExceptionMsg(t *thread, exc *pendingException, act excAction) {
	baseBeh := act.behavior &^ (excCodes | excBacktracePreferred)
	wide := act.behavior&excCodes != 0
	var reqID uint32
	switch baseBeh {
	case excDefault, excState, excStateIdentity:
		if wide {
			reqID = 2404 + baseBeh // 2405 mach_exception_raise, 2406 _state, 2407 _state_identity
		} else {
			reqID = 2400 + baseBeh // 2401 exception_raise, 2402 _state, 2403 _state_identity
		}
	case excIdentityProtected:
		reqID = 2408 // mach_exception_raise_identity_protected
	case excStateIdentityProtected:
		reqID = 2410 // mach_exception_raise_state_identity_protected
	}
	exc.reqID = reqID

	replyObj := &excReplyPort{proc: p, th: t, exc: exc}
	replyPort := &port{m: p.m, object: replyObj, onces: 1}

	withIdentity := baseBeh == excDefault || baseBeh == excStateIdentity
	withProtected := baseBeh == excIdentityProtected || baseBeh == excStateIdentityProtected
	withState := baseBeh == excState || baseBeh == excStateIdentity || baseBeh == excStateIdentityProtected

	bits := uint32(moveSend<<8 | moveSendOnce)
	var body []byte
	var rights []carried
	switch {
	case withIdentity:
		bits |= bitsComplex
		if t.self == nil {
			t.self = &port{m: p.m, object: kernelPort{kind: kindThread, of: p, at: &t.self, thread: t}}
		}
		if p.task == nil {
			p.task = &port{m: p.m, object: kernelPort{kind: kindTask, of: p, at: &p.task}}
		}
		t.self.sends++
		p.task.sends++
		body = append(body, le32(2)...)
		body = append(body, portDescriptor(0, moveSend)...)
		body = append(body, portDescriptor(0, moveSend)...)
		rights = []carried{
			{port: t.self, disposition: moveSend, at: 28, in: -1},
			{port: p.task, disposition: moveSend, at: 40, in: -1},
		}
	case withProtected:
		bits |= bitsComplex
		tok := &port{m: p.m, object: taskToken{p}, sends: 1}
		body = append(body, le32(1)...)
		body = append(body, portDescriptor(0, moveSend)...)
		rights = []carried{
			{port: tok, disposition: moveSend, at: 28, in: -1},
		}
	}
	body = append(body, ndr...)
	if withProtected {
		body = append(body, le64(t.selfID())...)
	}
	body = append(body, le32(uint32(exc.excType), 2)...)
	if wide || withProtected {
		body = append(body, le64(exc.code[0], exc.code[1])...)
	} else {
		body = append(body, le32(uint32(exc.code[0]), uint32(exc.code[1]))...)
	}
	if withState {
		stateBytes, ok := p.getThreadState(t, act.flavor)
		if !ok {
			stateBytes = nil
		}
		body = append(body, le32(act.flavor, uint32(len(stateBytes)/4))...)
		body = append(body, stateBytes...)
	}
	raw := append(header(bits, uint32(24+len(body)), 0, reqID), body...)
	p.note("  mach exception %d (id %d, code %#x/%#x) for thread %d -> port %#x", exc.excType, reqID, exc.code[0], exc.code[1], t.id, act.port.name)
	post(act.port, machMessage{
		data:   raw,
		reply:  carried{port: replyPort, disposition: moveSendOnce},
		rights: rights,
		sender: 0,
	})
}

// getThreadState serializes thread t's architectural state for flavor (ARM_THREAD_STATE64,
// ARM_EXCEPTION_STATE64, ARM_EXCEPTION_STATE64_V2, ARM_NEON_STATE64, or THREAD_STATE_NONE).
func (p *Process) getThreadState(t *thread, flavor uint32) ([]byte, bool) {
	p.syncThread(t)
	live := t == p.current && t.exc == nil
	reg := func(id int) uint64 {
		if live {
			return p.uc.reg(id)
		}
		return p.uc.contextReg(t.ctx, id)
	}
	switch flavor {
	case 0, threadStateNone:
		return nil, true
	case armThreadState64:
		out := make([]byte, 0, armThreadState64Words*4)
		for i := uint32(0); i < 31; i++ {
			out = append(out, le64(reg(xrID(i)))...)
		}
		pc := t.pc
		if live {
			pc = p.uc.reg(regPC)
		}
		out = append(out, le64(reg(regSP), pc)...)
		out = append(out, le32(uint32(reg(regNZCV)), sigNoPtrauth)...)
		return out, true
	case armExceptionState64, armExceptionState64V2:
		if t.exc != nil {
			return t.exc.sig.exceptionState(flavor == armExceptionState64V2), true
		}
		return le64(0, 0), true
	case armNeonState64:
		out := make([]byte, 0, armNeonState64Words*4)
		vec := make([]byte, 16)
		for i := range 32 {
			if live {
				p.uc.regBytes(regV0+i, vec)
			} else {
				p.uc.contextRegBytes(t.ctx, regV0+i, vec)
			}
			out = append(out, vec...)
		}
		out = append(out, le32(uint32(reg(regFPSR)), uint32(reg(regFPCR)), 0, 0)...)
		return out, true
	}
	return nil, false
}

// setThreadState applies serialized state bytes for flavor to thread t.
func (p *Process) setThreadState(t *thread, flavor uint32, state []byte) bool {
	p.syncThread(t)
	setReg := func(id int, v uint64) {
		if t.ctx != 0 {
			p.uc.setContextReg(t.ctx, id, v)
		}
		if t == p.current {
			p.uc.setReg(id, v)
		}
	}
	switch flavor {
	case 0, threadStateNone:
		return len(state) == 0
	case armThreadState64:
		if len(state) != armThreadState64Words*4 {
			return false
		}
		for i := uint32(0); i < 31; i++ {
			setReg(xrID(i), le.Uint64(state[8*i:]))
		}
		sp, pc := le.Uint64(state[248:]), le.Uint64(state[256:])
		cpsr := uint64(le.Uint32(state[264:]))
		setReg(regSP, sp)
		setReg(regPC, pc)
		setReg(regNZCV, cpsr)
		t.pc = pc
		t.answer = nil
		t.ulockAddr = 0
		t.ulockObject = nil
		return true
	case armExceptionState64, armExceptionState64V2:
		return len(state) == armExceptionState64Words*4
	case armNeonState64:
		if len(state) != armNeonState64Words*4 {
			return false
		}
		for i := range 32 {
			vec := state[16*i : 16*i+16]
			if t.ctx != 0 {
				p.uc.setContextRegBytes(t.ctx, regV0+i, vec)
			}
			if t == p.current {
				p.uc.setRegBytes(regV0+i, vec)
			}
		}
		setReg(regFPSR, uint64(le.Uint32(state[512:])))
		setReg(regFPCR, uint64(le.Uint32(state[516:])))
		return true
	}
	return false
}

func (p *Process) faultText(s pendingSignal) string {
	switch s.sig {
	case sigIll:
		return fmt.Sprintf("an illegal instruction at %#x", s.addr)
	case sigSegv:
		return fmt.Sprintf("a touch of memory that is not there, at %#x", s.addr)
	case sigBus:
		return fmt.Sprintf("a touch of memory that may not be touched that way, at %#x", s.addr)
	}
	return "a trap"
}

// Crash describes the fault that ended the guest, if one did.
func (p *Process) Crash() string { return p.crash }

// intervalTimer is a process's real-time interval timer (setitimer's ITIMER_REAL, and alarm's).
type intervalTimer struct {
	due      time.Time // zero: it is not running
	interval time.Duration
}

// sysSetitimer is setitimer(which, &new, &old): the timer that sends SIGALRM when the time it
// was given has passed, and again after every interval, if it has one; and the two that count
// the time the process runs (see cputimers.go).
func sysSetitimer(p *Process, a []uint64) int64 {
	which, set, old := a[0], a[1], a[2]
	if which > 2 {
		return -eINVAL
	}
	var interval, value time.Duration
	var b []byte
	if set != 0 {
		b = p.read(set, 32)
		interval, value = timevalOf(b), timevalOf(b[16:])
	}
	if old != 0 { // said before what is set is looked at, as measured
		p.write(old, p.timerLeft(which))
	}
	for at := 0; at < len(b); at += 16 { // a time of more than a hundred million seconds is none, as measured
		if seconds := int64(le.Uint64(b[at:])); seconds < 0 || seconds > 100000000 || le.Uint32(b[at+8:]) >= 1000000 {
			return -eINVAL
		}
	}
	switch {
	case set == 0:
	case which != 0:
		p.setCPUTimer(int(which-1), value, interval)
	case value != 0:
		p.itimer = intervalTimer{due: p.m.clock.now().Add(value), interval: interval}
	default:
		p.itimer = intervalTimer{interval: interval} // not running, and its interval kept to be said
	}
	return 0
}

func sysGetitimer(p *Process, a []uint64) int64 {
	if a[0] > 2 {
		return -eINVAL
	}
	p.write(a[1], p.timerLeft(a[0]))
	return 0
}

func timevalOf(b []byte) time.Duration {
	return time.Duration(le.Uint64(b))*time.Second + time.Duration(le.Uint32(b[8:]))*time.Microsecond
}

// timerLeft is a timer as getitimer reads it: its interval, and how long until it is next due.
func (p *Process) timerLeft(which uint64) []byte {
	out := make([]byte, 32)
	timeval := func(at int, d time.Duration) {
		le.PutUint64(out[at:], uint64(d/time.Second))
		le.PutUint32(out[at+8:], uint32(d%time.Second/time.Microsecond))
	}
	if which != 0 { // as it stood when the process was last looked at
		timeval(0, p.cpu.timers[which-1].interval)
		timeval(16, p.cpu.timers[which-1].left)
		return out
	}
	timeval(0, p.itimer.interval)
	if p.itimer.due.IsZero() {
		return out
	}
	timeval(16, max(p.itimer.due.Sub(p.m.clock.now()), time.Microsecond))
	return out
}

// ringTimer sends the process SIGALRM if its timer is due, and reports when it is next.
func (p *Process) ringTimer(now time.Time) time.Time {
	t := &p.itimer
	if t.due.IsZero() || t.due.After(now) {
		return t.due
	}
	if t.interval > 0 {
		t.due = t.due.Add((now.Sub(t.due)/t.interval + 1) * t.interval)
	} else {
		t.due = time.Time{}
	}
	p.sendSignal(pendingSignal{sig: sigAlarm, status: sigAlarm})
	return t.due
}

const (
	// Flags of a handler (SA_…).
	saOnStack   = 0x1
	saRestart   = 0x2
	saResetHand = 0x4
	saNoDefer   = 0x10
	saSigInfo   = 0x40

	ssOnStack = 0x1 // SS_ONSTACK

	// The frame a handler is run with: what it is told, the context it interrupted, and the
	// machine's state in that context, one after another.
	sigInfoSize     = 104
	sigContextSize  = 56
	sigMachineSize  = 816
	sigRedZone      = 128        // below the stack pointer, which a function may use without moving it
	sigStyleHandler = 1          // UC_TRAD: the handler takes the signal's number
	sigStyleInfo    = 30         // UC_FLAVOR: and what it is told, and the context
	sigSyscallESR   = 0x56000080 // the exception the thread last took: the system call it comes back from
	sigNoPtrauth    = 0x1        // of the thread state: its pointers are not signed (dyld is told so, too)
	sigSetAltStack  = 0x40000000 // UC_SET_ALT_STACK
	sigResetStack   = 0x80000000 // UC_RESET_ALT_STACK
	sigToken        = 0x5169_7265_7475_726E

	codeChildExited = 1 // CLD_EXITED
	codeChildKilled = 2 // CLD_KILLED
	sigChild        = 20
)

// sysKill is kill(pid, signal): to a process, by its pid.
func sysKill(p *Process, a []uint64) int64 {
	pid, sig := int32(a[0]), a[1]
	if sig >= numSignals {
		return -eINVAL
	}
	switch {
	case pid == -1:
		p.unimplemented("kill of every process", a)
		return -eSRCH
	case pid == 0:
		return p.killGroup(p.group(), sig)
	case pid < 0:
		return p.killGroup(uint32(-pid), sig)
	}
	target := p.m.process(uint32(pid))
	switch {
	case target != nil:
	case uint32(pid) == launchdPID && p.uid != 0:
		return -ePERM
	case uint32(pid) == launchdPID:
		p.unimplemented("a signal to launchd from root", a)
		return -ePERM
	default:
		// One that has ended and that its parent has not waited for is still there to be sent
		// a signal, which does nothing to it.
		if ended := p.m.ended(uint32(pid)); ended != nil && ended.unwaited() {
			return 0
		}
		return -eSRCH
	}
	if !p.signals(target, sig) {
		return -ePERM
	}
	return 0
}

// there is whether a process is there to be listed and signalled: it runs, or has ended and is
// still to be waited for.
func (p *Process) there() bool { return !p.exited || p.unwaited() }

// unwaited is whether a process has ended and its parent is still to wait for it. Once the parent
// has ended too there is no one to: launchd waits for it then, and it is gone.
func (p *Process) unwaited() bool {
	return p.exited && p.parent != nil && !p.parent.exited && !p.reaped
}

// signals sends a process a signal, or with signal 0 none, and says whether it may: its own
// user's process, or any if it is root's.
func (p *Process) signals(q *Process, sig uint64) bool {
	if p.uid != 0 && q.uid != p.uid {
		return false
	}
	if sig != 0 {
		q.sendSignal(pendingSignal{sig: sig, status: int32(sig), pid: p.pid, uid: p.uid})
	}
	return true
}

// killGroup sends a signal to each process of a group, the sender too if it is in it, or with
// signal 0 only asks whether it could. A group no process is in is ESRCH. One whose processes
// are all another user's, or have ended and are only still to be waited for, is EPERM: they are
// there, and none can be sent a signal.
func (p *Process) killGroup(group uint32, sig uint64) int64 {
	found, sent := false, false
	for _, q := range p.m.inGroup(group) {
		found = true
		if !q.exited && p.signals(q, sig) {
			sent = true
		}
	}
	switch {
	case sent:
		return 0
	case found:
		return -ePERM
	}
	return -eSRCH
}

// inGroup are the processes of a group: those that run, and those that have ended and are still
// to be waited for, which keep the group there.
func (m *Machine) inGroup(group uint32) []*Process {
	var in []*Process
	for _, q := range m.procs {
		if q.group() == group && q.there() {
			in = append(in, q)
		}
	}
	return in
}

// sysDisableThreadsignal is __disable_threadsignal, which a thread asks as it ends: no signal
// is given to it after, one for it alone being refused (ESRCH) and one for the process going
// to another thread, as measured (tests/kernel/signals/deafthread.c).
func sysDisableThreadsignal(p *Process, a []uint64) int64 {
	p.current.deaf = true
	p.current.cancel.Disabled = true
	return 0
}

// sysCsrctl is csrctl(what, where, size): what the kernel says of the protection of the
// system's own files, as a Mac with it wholly on says, as measured: asked how it is set (1), it
// is 0, nothing let through; asked whether something it forbids is allowed (0), it is not
// (EPERM), and nothing at all is. The answer and the question are 4 bytes (EINVAL), and there
// are no other questions (ENOSYS).
func sysCsrctl(p *Process, a []uint64) int64 {
	switch uint32(a[0]) {
	case 0, 1:
	default:
		return -eNOSYS
	}
	switch {
	case a[1] == 0 || a[2] != 4:
		return -eINVAL
	case uint32(a[0]) == 1:
		p.write(a[1], le32(0))
	case p.u32(a[1]) != 0:
		return -ePERM
	}
	return 0
}

// sysKdebugTypefilter is kdebug_typefilter(&address, &size), which maps the kernel's list of
// what is being traced: with nowhere to say where it is EINVAL, as measured. The list itself
// is not there: nothing is traced here, and the library does not ask for it then.
func sysKdebugTypefilter(p *Process, a []uint64) int64 {
	if a[0] == 0 || a[1] == 0 {
		return -eINVAL
	}
	p.unimplemented("kdebug_typefilter, the kernel's list of what is traced", a)
	return -eNOSYS
}

// sysPthreadKill also checks workqueue permission for signal zero.
func sysPthreadKill(p *Process, a []uint64) int64 {
	sig := a[1]
	var to *thread
	for _, t := range p.threads {
		if uint64(t.port) == a[0] && t.state != dead {
			to = t
		}
	}
	switch {
	case sig >= numSignals:
		return -eINVAL
	case to == nil, to.deaf: // one that takes no more signals is as one that is not there, as measured
		return -eSRCH
	case to.pthread != 0 && !to.control.AllowKill && p.wqAllowSigmask == 0:
		return -eNOTSUP
	case sig != 0:
		p.sendSignal(pendingSignal{sig: sig, status: int32(sig), pid: p.pid, uid: p.uid, to: to, threadOnly: true})
	}
	return 0
}

func sysSigpending(p *Process, a []uint64) int64 {
	var set uint32
	for _, s := range p.pending {
		if s.forThread(p.current) {
			set |= 1 << (s.sig - 1)
		}
	}
	p.write(a[0], le32(set))
	return 0
}

// Older snapshots can contain a process signal without a chosen thread.
func (s pendingSignal) forThread(t *thread) bool { return s.to == nil || s.to == t }

func (s pendingSignal) takes(t *thread) bool {
	if t.state == dead || t.deaf || !s.forThread(t) {
		return false
	}
	if s.sig == sigKill || s.sig == sigStop {
		return true
	}
	if t.sigwait != 0 { // __sigwait temporarily blocks everything else
		return t.sigwait>>(s.sig-1)&1 != 0
	}
	return t.sigmask>>(s.sig-1)&1 == 0
}

// get_signalthread in kern_sig.c picks a recipient at posting time. If
// everybody blocks it, get_signalact still picks the first live thread.
// Unblocking it later on a different thread does not move the signal.
func (p *Process) signalThread(s pendingSignal) *thread {
	var first, worker *thread
	for _, t := range p.threads {
		if t.state != dead && first == nil {
			first = t
		}
		if s.takes(t) {
			// Prefer ordinary threads to workqueue threads (sigtarget.c).
			if t.pthread == 0 {
				return t
			}
			if worker == nil {
				worker = t
			}
		}
	}
	if worker != nil {
		return worker
	}
	return first
}

// uthread_cleanup in kern_fork.c saves only execmask (sys/signal.h)
// from a departing thread. Only execsigs makes these bits visible again.
func (s pendingSignal) execBit() uint32 {
	switch s.sig {
	case sigHangup, sigInterrupt, sigQuit, sigKill, 15, sigStop, sigTerminalStop,
		sigCont, sigTerminalIn, sigTerminalOut, 30, 31: // TERM, USR1 and USR2
		return 1 << (s.sig - 1)
	}
	return 0
}

func (p *Process) retireSignals(t *thread) {
	p.pending = slices.DeleteFunc(p.pending, func(s pendingSignal) bool {
		if s.to != t {
			return false
		}
		p.execSignals |= s.execBit()
		return true
	})
}

// exec also retires any other live threads. Keep the caller's own set
// intact, including caught SIGWINCH, as measured in sigtarget.c.
func (p *Process) execPending(next *Process) {
	saved := p.execSignals
	for _, s := range p.pending {
		if s.forThread(p.current) {
			s.to = next.current
			next.pend(s)
		} else {
			saved |= s.execBit()
		}
	}
	for sig := uint64(1); sig < numSignals && saved != 0; sig++ {
		if saved>>(sig-1)&1 != 0 {
			next.pend(pendingSignal{sig: sig, to: next.current})
			saved &^= 1 << (sig - 1)
		}
	}
}

const sigIO = 23

// sendSignal posts a signal to one thread. The signal's disposition
// determines whether it waits for a handler or takes effect immediately.
func (p *Process) sendSignal(s pendingSignal) {
	p.quiet = false
	if p.exited {
		return
	}
	if !s.threadOnly {
		p.signalled(s.sig) // whoever watches for it with a kqueue is told, whatever it then does
	}
	handler := p.sigactions[s.sig].handler
	// psignal_internal reports ignored signals to kqueue, but discards
	// them even for sigwait. SIGCONT always retains its resume action.
	if s.sig != sigCont && (handler == sigIgnore || handler == 0 && signalsIgnored[s.sig]) {
		return
	}
	if s.to == nil {
		s.to = p.signalThread(s)
		if s.to == nil {
			return
		}
	}
	takes := s.takes(s.to)
	stops := signalsStop[s.sig] && (handler == 0 || s.sig == sigStop)
	if s.sig == sigCont {
		p.pending = slices.DeleteFunc(p.pending, func(w pendingSignal) bool {
			return w.forThread(s.to) && signalsStop[w.sig]
		})
		if p.stopped || takes {
			p.goOn()
		}
	} else if signalsStop[s.sig] {
		if stops && s.sig != sigStop && takes && s.to.sigwait == 0 && p.m.orphaned(p.group()) {
			return
		}
		p.pending = slices.DeleteFunc(p.pending, func(w pendingSignal) bool {
			return w.forThread(s.to) && w.sig == sigCont
		})
	}
	if s.sig != sigKill && s.sig != sigStop && p.handed(s) {
		return
	}
	// XNU psignal_internal returns for KERN_SIG_HOLD before recording
	// sender details. A caught SIGIO unblocked later has zero siginfo fields.
	if !takes && handler != 0 && s.sig == sigIO {
		s.pid, s.uid, s.status, s.code = 0, 0, 0, 0
	}
	switch {
	case s.sig == sigKill:
		p.endBySignal(sigKill)
		return
	case !takes && s.sig != sigStop:
		p.pend(s)
		return
	case stops:
		p.stop(s.sig)
		return
	case handler == sigIgnore || handler == 0 && signalsIgnored[s.sig]:
		return
	case handler == 0:
		p.endBySignal(int(s.sig))
		return
	}
	p.pend(s)
	if p.stopped {
		return // it is brought back from what it waits in when it is set going, if it still waits
	}
	p.nudge(s)
}

// pend has a signal wait to be taken. One of a kind waits at a time, as measured: what is sent
// again while one waits is the one that waits.
func (p *Process) pend(s pendingSignal) {
	if !slices.ContainsFunc(p.pending, func(w pendingSignal) bool { return w.sig == s.sig && w.to == s.to }) {
		p.pending = append(p.pending, s)
	}
}

// nudge brings a thread that could take a signal that waits back from the call it waits in,
// unless one that could is running anyway.
func (p *Process) nudge(s pendingSignal) {
	if slices.ContainsFunc(p.threads, func(t *thread) bool { return t.canRun() && s.takes(t) }) {
		p.kickForSignal(s)
	} else {
		woke := false
		for _, t := range p.threads {
			if t.suspendCount == 0 && s.takes(t) && p.interrupt4(t, s.sig) {
				woke = true
				break
			}
		}
		if !woke {
			return
		}
	}
	// A sender that goes on computing could otherwise delay a handler
	// on the only CPU. A signal the sender can take itself is delivered
	// on the way back from this very call.
	if m := p.m; !m.multiCore() && m.stepping && m.running != nil &&
		(m.running != p || !s.takes(p.current)) {
		m.running.yield = true
	}
}

// interrupt4 brings a thread back from a call that a signal interrupts, to take the signal: the
// call fails as interrupted, or is made again once the handler has run, if the handler says so
// and the call is one that can be.
func (p *Process) interrupt4(t *thread, sig uint64) bool {
	if t.state != waiting {
		return false
	}
	// A cancellation aborts the wait without a signal handler or restart.
	cancel := sig == 0
	again := !cancel && p.sigactions[sig].flags&saRestart != 0
	switch t.kind {
	case waitUlock:
		// ULF_NO_ERRNO applies in ulock_wait_cleanup, after blocking.
		// The earlier __pthread_testcancel(1) always returns with carry.
		again = false
		interrupted := ulockError(uint64(t.ulockOp), eINTR)
		t.answer = &interrupted
	case waitCond:
		again = false
		interrupted := p.condError(t, eINTR)
		t.answer = &interrupted
	case waitMutex, waitRWLock:
		// XNU's psynch_wait_prepare waits abort-safely. libpthread
		// retries after the handler, even without SA_RESTART.
		if cancel {
			return false
		}
		again = false
		if t.kind == waitRWLock {
			p.rwlocks[t.key].remove(t)
		}
	case waitPipe:
		// A connect beyond the machine is not made again, as measured.
		again = again && t.pipeOp != nil && t.pipeOp.done == 0 && !t.pipeOp.connecting
		if t.pipeOp != nil && t.pipeOp.sendfileLen != 0 {
			p.finishSendfile(t.pipeOp, -eINTR)
			again = false
			t.answer = &result{x0: eINTR, carry: true}
		} else if t.pipeOp != nil && t.pipeOp.done > 0 { // what went in before the signal is the call's answer
			t.answer = &result{x0: uint64(t.pipeOp.done)}
			again = false
		}
	case waitChild, waitResolver, waitRange, waitFsevents: // a read of the files' changes is made again, by the source; // a lock on part of a file as measured (EINTR); // the last from the source (the worker sleeps so that a signal ends it), not measured
	case waitSelect:
		if cancel {
			t.restoreWaitMask()
		}
		again = false
	case waitKevent, waitSleep, waitNamed, waitSysV: // the last as measured of a handler that says calls are to be made again
		again = false
	case waitEventlink:
		again = false
		t.answer = &result{x0: eventlinkResult(kernAborted, t.late.x0)}
	case waitMachSleep: // mach_wait_until returns KERN_ABORTED (14) on signal, as measured on macOS 27.2.1
		again = false
		t.answer = &result{x0: kernAborted}
	case waitPort, waitSend:
		if cancel {
			return false
		}
		// XNU's ipc_mqueue waits are abort-safe. The Mach library alone
		// decides whether to retry, and retries just the receive after a
		// successful send. SA_RESTART does not apply (machinterrupt.c).
		again = false
		if t.kind == waitSend {
			p.returnSend(t.sending)
			p.m.sendWaiters--
			t.answer = &result{x0: sendInterrupted}
		} else {
			t.receiving = nil
			t.answer = &result{x0: rcvInterrupted}
		}
	case waitSemaphore:
		again = false
		if !t.sleeping {
			if cancel {
				return false
			}
			t.answer = &result{x0: kernAborted} // sync_sema.c, measured on macOS 27.3.1
		}
	case waitSignal:
		if cancel {
			t.restoreWaitMask()
		} else if t.suspended == nil { // sigwait, which no handler ends
			return false
		}
		again = false
	default:
		return false
	}
	if t.pipeOp != nil && t.pipeOp.opening { // an open that was waiting is no open
		p.closeFD(t.pipeOp.number)
	}
	if t.rangeWait != nil && t.rangeWait.opening { // nor is one that was waiting for the lock it asked for
		p.closeFD(t.rangeWait.number)
	}
	if t.pipeOp != nil { // descriptors that were to go with a message go nowhere now
		for _, file := range t.pipeOp.files {
			p.dropFD(file)
		}
	}
	t.aioSuspend = nil
	waited := t.rangeWait != nil
	t.pipeOp, t.selecting, t.polling, t.kevent, t.waiting4, t.rangeWait = nil, nil, nil, nil, nil, nil
	if waited { // those put behind it to wait for a lock look for themselves now
		p.m.retryRanges()
	}
	switch {
	case again:
		// As it was before the call: its first argument back where the answer went, and the
		// instruction that makes the call next.
		t.pc -= 4
		if t == p.current {
			p.setX(0, t.arg0)
			p.uc.setReg(regPC, t.pc)
		} else {
			p.uc.setContextReg(t.ctx, regX0, t.arg0)
			p.uc.setContextReg(t.ctx, regPC, t.pc)
		}
		t.answer = nil
	case t.answer == nil:
		t.answer = &result{x0: eINTR, carry: true}
	}
	t.wake()
	return true
}

// takeSignals has the thread that is coming back from the kernel take the signals that wait
// for it: each ends or stops the process, or has its handler run. They are taken by their
// numbers, the lowest first, and the last one taken runs first: so of handlers that do not
// block each other the highest number's runs first, as measured.
func (p *Process) takeSignals() {
	t := p.current
	for !p.exited && !p.stopped && t.canRun() {
		at := -1
		for i, s := range p.pending {
			if s.takes(t) && (at < 0 || s.sig < p.pending[at].sig) {
				at = i
			}
		}
		if at < 0 {
			return
		}
		s := p.pending[at]
		p.pending = append(p.pending[:at:at], p.pending[at+1:]...)
		switch handler := p.sigactions[s.sig].handler; {
		case handler == sigIgnore, handler == 0 && signalsIgnored[s.sig]:
		case handler == 0 && signalsStop[s.sig]: // one that waited blocked, let through
			if s.sig == sigStop || !p.m.orphaned(p.group()) {
				p.stop(s.sig)
			}
		case handler == 0:
			p.endBySignal(int(s.sig))
		default:
			p.runHandler(s)
		}
	}
}

// runHandler puts what the thread was doing on its stack, with what the handler is told, and
// sends the thread to the trampoline that calls the handler.
func (p *Process) runHandler(s pendingSignal) {
	if p.uc.nativeMMU() {
		vmDo(func() { p.runHandlerLocked(s) })
		return
	}
	p.runHandlerLocked(s)
}

func (p *Process) runHandlerLocked(s pendingSignal) {
	p.usage.events.Signals++ // postsig counts delivery to a catcher, before sendsig
	t, act := p.current, p.sigactions[s.sig]
	sp, pc, wasOnStack := p.uc.reg(regSP), p.uc.reg(regPC), t.onstack
	interrupted := t.sigmask
	if t.suspended != nil { // the handler returns to the mask before sigsuspend or pselect
		interrupted, t.suspended = *t.suspended, nil
	}
	var stackSize uint64
	if act.flags&saOnStack != 0 && t.altstack[1] != 0 && !t.onstack {
		sp, stackSize, t.onstack = t.altstack[0]+t.altstack[1], t.altstack[1], true
	}
	base := (sp - sigRedZone - sigInfoSize - sigContextSize - sigMachineSize) &^ 15
	info, context, machine := base, base+sigInfoSize, base+sigInfoSize+sigContextSize

	told := make([]byte, sigInfoSize)
	copy(told, le32(uint32(s.sig), 0, uint32(s.code), s.pid, s.uid, uint32(s.status)))
	le.PutUint64(told[24:], pc)
	if s.fault {
		le.PutUint64(told[24:], s.addr)
	} else {
		s.esr = sigSyscallESR
	}
	stackFlags := uint32(0)
	if wasOnStack {
		stackFlags = ssOnStack
	}
	uc := append(le32(uint32(truth(wasOnStack)), interrupted), le64(sp, stackSize, uint64(stackFlags), 0, sigMachineSize, machine)...)
	state := s.exceptionState(false)
	for i := uint32(0); i < 31; i++ {
		state = append(state, le64(p.xr(i))...)
	}
	state = append(state, le64(p.uc.reg(regSP), pc)...)
	state = append(state, le32(uint32(p.uc.reg(regNZCV)), sigNoPtrauth)...)
	vector := make([]byte, 16)
	for i := 0; i < 32; i++ {
		p.uc.regBytes(regV0+i, vector)
		state = append(state, vector...)
	}
	state = append(state, le32(uint32(p.uc.reg(regFPSR)), uint32(p.uc.reg(regFPCR)), 0, 0)...)
	p.write(info, append(append(told, uc...), state...))

	t.sigmask |= act.mask
	if act.flags&saNoDefer == 0 {
		t.sigmask |= 1 << (s.sig - 1)
	}
	if act.flags&saResetHand != 0 {
		p.sigactions[s.sig] = sigAction{}
	}
	style := uint64(sigStyleHandler)
	if act.flags&saSigInfo != 0 {
		style = sigStyleInfo
	}
	for i, v := range []uint64{act.handler, style, s.sig, info, context, context ^ sigToken} {
		p.setX(i, v)
	}
	p.uc.setReg(regSP, base)
	p.uc.setReg(regLR, 0)
	p.jump(act.tramp)
	p.note("  signal %d: its handler at %#x is run, with its frame at %#x", s.sig, act.handler, base)
}

// jump sends the thread that has the CPU somewhere else than where it was going.
func (p *Process) jump(pc uint64) {
	p.uc.setReg(regPC, pc)
	p.current.pc = pc
	p.resume = true
	p.uc.stop()
}

// sysSigreturn is sigreturn(context, style, token): a handler has returned, and the thread goes
// on with what it was doing, as the context has it, which the handler may have changed. With no
// context it only says whether the thread is on its stack for signals (longjmp says so).
func sysSigreturn(p *Process, a []uint64) int64 {
	t := p.current
	switch style := uint32(a[1]); {
	case a[0] == 0 && style == sigResetStack:
		t.onstack = false
		return 0
	case a[0] == 0 && style == sigSetAltStack:
		t.onstack = true
		return 0
	case a[0] == 0 || a[2] != a[0]^sigToken:
		p.unimplemented("sigreturn with a context the kernel did not make", a)
		return -eINVAL
	}
	uc := p.read(a[0], sigContextSize)
	if le.Uint64(uc[40:]) != sigMachineSize {
		p.unimplemented("sigreturn with a machine state of another size", a)
		return -eINVAL
	}
	state := p.read(le.Uint64(uc[48:]), sigMachineSize)
	t.onstack, t.sigmask = le.Uint32(uc) != 0, le.Uint32(uc[4:])&^(1<<(sigKill-1)|1<<(sigStop-1))
	regs := state[16:]
	for i := uint32(0); i < 31; i++ {
		p.setXR(i, le.Uint64(regs[8*i:]))
	}
	flags := uint64(le.Uint32(regs[264:]))
	p.uc.setReg(regSP, le.Uint64(regs[248:]))
	p.uc.setReg(regNZCV, flags)
	vectors := regs[272:]
	for i := 0; i < 32; i++ {
		p.uc.setRegBytes(regV0+i, vectors[16*i:16*i+16])
	}
	p.uc.setReg(regFPSR, uint64(le.Uint32(vectors[512:])))
	p.uc.setReg(regFPCR, uint64(le.Uint32(vectors[516:])))
	// Where the answer of a call goes is the context's too: it is put back after this one's.
	t.answer = &result{x0: le.Uint64(regs), carry: flags>>29&1 != 0}
	p.jump(le.Uint64(regs[256:]))
	return 0
}

// endBySignal ends a process as a signal does: at once if it is the one that has the CPU, and
// otherwise before anything else runs.
func (p *Process) endBySignal(sig int) {
	if p.exited {
		return
	}
	// XNU kern_sig.c drops a positive nice value on a fatal signal. The
	// group still includes this process until it is reaped (nice.c).
	p.nice = min(p.nice, 0)
	p.endSignal = sig
	if p.crash == "" && p.endReason != "" && sig == p.endSignalWith {
		p.crash = p.endReason // what it said as it ended itself (abort_with_payload, terminate_with_payload)
	}
	if crashSignal(sig) {
		p.keepCrashInfo(p.current)
	}
	p.kickOtherVCPUs()
	if p == p.m.running && p.m.stepping {
		p.exited = true // as exit does: the machine sees to the rest when the call returns
		return
	}
	p.m.deferred = append(p.m.deferred, func() {
		if !p.exited {
			p.m.exit(p, fmt.Sprintf("by signal %d", sig))
		}
	})
}

// XNU keeps UT_CANCEL, UT_CANCELED and UT_CANCELDISABLE on the
// uthread. A consumed request cannot be posted again, even after enabling.
type cancellation struct {
	Pending, Consumed, Disabled bool
	AtPoint                     bool // blocked inside a cancellable syscall
}

func (c cancellation) enabledRequest() bool { return c.Pending && !c.Disabled }

// controlThread resolves a live thread control right belonging to this task.
func (p *Process) controlThread(name uint32) *thread {
	r := p.names[name]
	if r == nil || r.sends == 0 || r.port == nil {
		return nil
	}
	k, ok := r.port.object.(kernelPort)
	if !ok || k.kind != kindThread || k.of != p || k.thread == nil || k.thread.self != r.port || k.thread.state == dead {
		return nil
	}
	return k.thread
}

// __pthread_markcancel accepts only a thread control port in this task.
// Apple's pthread library performs the cleanup after the interrupted call.
func sysPthreadMarkcancel(p *Process, a []uint64) int64 {
	t := p.controlThread(uint32(a[0]))
	if t == nil {
		return -eSRCH
	}
	if !t.cancel.Pending && !t.cancel.Consumed {
		t.cancel.Pending, t.deaf = true, true
		if !t.cancel.Disabled && t.cancel.AtPoint {
			p.interrupt4(t, 0)
		}
	}
	return 0
}

// __pthread_canceled consumes one enabled request. XNU treats unknown
// actions as queries too (tests/kernel/signals/cancelstate.c).
func sysPthreadCanceled(p *Process, a []uint64) int64 {
	c := &p.current.cancel
	switch int32(a[0]) {
	case 1, 2:
		c.Disabled = int32(a[0]) == 2
	default:
		if !c.enabledRequest() {
			return -eINVAL
		}
		c.Pending, c.Consumed = false, true
	}
	return 0
}
