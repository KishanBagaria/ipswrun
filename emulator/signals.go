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
// kernel, and a thread that waits in a call a signal interrupts is brought back for it. No thread
// is ever taken off the CPU, so one that makes no system call takes no signal either. What a
// Mac's kernel does was measured with tests/kernel/signals/signals.c and tests/kernel/signals/handlers.c.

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
	addr         uint64 // of a fault: the address that was touched, or the instruction that trapped
	fault        bool
}

// The signals a fault makes, and what their handlers are told of them, as a Mac's kernel says it.
const (
	sigIll   = 4
	sigTrap  = 5
	sigBus   = 10
	sigSegv  = 11
	sigAlarm = 14

	codeIllOpc     = 1 // of SIGILL: illegal opcode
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

// faulted is the thread that has the CPU having made a fault: its handler for the signal is
// run, with where the fault was, and may mend it or go elsewhere. With no handler, or with the
// signal blocked or ignored, which a fault is not held back by, the process ends by the signal.
func (p *Process) faulted(s pendingSignal, pc uint64) {
	t := p.current
	s.to, s.status = t, int32(s.sig)
	handler := p.sigactions[s.sig].handler
	if handler <= sigIgnore || t.sigmask>>(s.sig-1)&1 != 0 {
		p.crash = fmt.Sprintf("%s at %s lr %s\n%s", p.faultText(s), p.where(pc), p.where(p.uc.reg(regLR)), p.Diagnostics())
		p.endSignal, p.exited = int(s.sig), true
		p.note("%s", p.crash)
		return
	}
	p.current.pc = pc
	p.runHandler(s)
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

// sysPthreadKill is __pthread_kill(thread, signal): to a thread of the process itself.
// sysDisableThreadsignal is __disable_threadsignal, which a thread asks as it ends: no signal
// is given to it after, one for it alone being refused (ESRCH) and one for the process going
// to another thread, as measured (tests/kernel/signals/deafthread.c).
func sysDisableThreadsignal(p *Process, a []uint64) int64 {
	p.current.deaf = true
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

// sysBsdthreadCtl is bsdthread_ctl(what, ...), by which the thread library tells the kernel how
// a thread is to be scheduled and asks how many may usefully run at once. Asked that
// (BSDTHREAD_CTL_QOS_MAX_PARALLELISM, with a class of service and whether it is logical
// processors that are counted, or those a real-time thread may have), the answer is the
// machine's processors that the class may use: on a Mac every one for the classes from utility
// up, those of its least level for the two below, and those of its first level for real time,
// as measured on one of 16 (tests/kernel/mach/maxparallel.c); here the machine has the one.
// The class and the kind of count have to go together (EINVAL), as measured. What sets a
// thread's class or lends it another's is taken and changes nothing: threads take turns here
// as they ask the kernel something, whatever their class. A thing to do that there is not is
// EINVAL.
func sysBsdthreadCtl(p *Process, a []uint64) int64 {
	const setQoS, getQoS, overrideStart, overrideEnd, setSelf, overrideReset, overrideDispatch, overrideAdd, overrideResetAsync = 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x401, 0x402
	const maxParallelism, allowKill, applyAttr, allowSigmask = 0x800, 0x1000, 0x2000, 0x4000
	switch uint32(a[0]) {
	case maxParallelism:
		class, how := uint32(a[1]), uint32(a[2])
		realtime := how&2 != 0
		switch {
		case class > 6, how <= 4 && class == 0 && !realtime, how < 4 && class != 0 && realtime:
			return -eINVAL
		case how >= 4: // how many clusters of processors, and kinds of count that were not measured
			p.unimplemented("bsdthread_ctl asked how many clusters of processors a class may use", a)
			return -eNOSYS
		}
		return 1
	case setQoS, overrideStart, overrideEnd, setSelf, overrideReset, overrideDispatch, overrideAdd, overrideResetAsync, allowKill, applyAttr, allowSigmask:
		return 0
	case getQoS:
		p.unimplemented("bsdthread_ctl asked for a thread's class of service", a)
		return -eNOSYS
	}
	return -eINVAL
}

// sysFsctl is fsctl(path, what, data, options): something asked of the file system a file is
// on. Of nothing it is ENOENT, as measured; what is asked of a file that is there is not
// answered here.
func sysFsctl(p *Process, a []uint64) int64 {
	if _, _, errno := p.describePath("fsctl", p.cstr(a[0]), a[3]&1 == 0); errno != 0 {
		return errno
	}
	p.unimplemented("fsctl of a file that is there", a)
	return -eNOSYS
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
	case sig != 0:
		p.sendSignal(pendingSignal{sig: sig, status: int32(sig), pid: p.pid, uid: p.uid, to: to})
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

// forThread says whether a signal that waits is one a thread could be given: the process's, or
// the thread's own.
func (s pendingSignal) forThread(t *thread) bool { return s.to == nil || s.to == t }

// takes says whether a thread can take a signal now: it is for it, and it does not block it.
func (s pendingSignal) takes(t *thread) bool {
	return t.state != dead && !t.deaf && s.forThread(t) && (s.sig == sigKill || t.sigmask>>(s.sig-1)&1 == 0)
}

// sendSignal sends the process a signal. It ends the process or does nothing at once, if that is
// what it does. One with a handler, or that every thread it could go to blocks, waits for a
// thread to take it, and a thread that waits in a call a signal interrupts is brought back.
func (p *Process) sendSignal(s pendingSignal) {
	if p.exited {
		return
	}
	p.signalled(s.sig) // whoever watches for it with a kqueue is told, whatever it then does
	if s.sig != sigKill && s.sig != sigCont && !signalsStop[s.sig] && p.handed(s) {
		return // a thread that waited for it in sigwait has it, and nothing else is done with it
	}
	handler := p.sigactions[s.sig].handler
	if s.sig == sigCont {
		// A stop that waited is let go. One that is stopped goes on, whatever it then does
		// with the signal; one that is going is marked as sent it unless every thread
		// blocks it. As measured.
		p.pending = slices.DeleteFunc(p.pending, func(w pendingSignal) bool { return signalsStop[w.sig] })
		if p.stopped || slices.ContainsFunc(p.threads, s.takes) {
			p.goOn()
		}
	}
	// A signal that stops, unless it is ignored or is one of a terminal's sent to a group
	// with nobody to see to it, lets go a SIGCONT that waited, as measured.
	stops := signalsStop[s.sig] && (handler == 0 || s.sig == sigStop)
	left := stops && s.sig != sigStop && p.m.orphaned(p.group())
	if signalsStop[s.sig] && handler != sigIgnore && !left {
		p.pending = slices.DeleteFunc(p.pending, func(w pendingSignal) bool { return w.sig == sigCont })
	}
	switch {
	case s.sig == sigKill:
		p.endBySignal(sigKill)
		return
	case left: // nobody would set it going again
		return
	case stops && (s.sig == sigStop || slices.ContainsFunc(p.threads, s.takes)):
		p.stop(s.sig)
		return
	case stops: // every thread blocks it: it waits, and stops the process when one lets it through
		p.pend(s)
		return
	case handler == sigIgnore, handler == 0 && signalsIgnored[s.sig]:
		return
	}
	var takers []*thread
	for _, t := range p.threads {
		if s.takes(t) {
			takers = append(takers, t)
		}
	}
	if handler == 0 && len(takers) > 0 {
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
	var takers []*thread
	for _, t := range p.threads {
		if s.takes(t) {
			takers = append(takers, t)
		}
	}
	if containsThread(takers, func(t *thread) bool { return t.state == runnable }) {
		return // taken when that thread next comes back from the kernel
	}
	for _, t := range takers {
		if p.interrupt4(t, s.sig) {
			return
		}
	}
}

// interrupt4 brings a thread back from a call that a signal interrupts, to take the signal: the
// call fails as interrupted, or is made again once the handler has run, if the handler says so
// and the call is one that can be. False for a thread that waits in no such call: for a lock, a
// Mach message or work, which it comes back from in its own time.
func (p *Process) interrupt4(t *thread, sig uint64) bool {
	if t.state != waiting {
		return false
	}
	again := p.sigactions[sig].flags&saRestart != 0
	switch t.kind {
	case waitPipe:
		again = again && t.pipeOp != nil && t.pipeOp.done == 0
		if t.pipeOp != nil && t.pipeOp.done > 0 { // what went in before the signal is the call's answer
			t.answer = &result{x0: uint64(t.pipeOp.done)}
			again = false
		}
	case waitChild, waitResolver, waitRange, waitFsevents: // a read of the files' changes is made again, by the source; // a lock on part of a file as measured (EINTR); // the last from the source (the worker sleeps so that a signal ends it), not measured
	case waitSelect, waitKevent, waitSleep, waitNamed, waitSysV: // the last as measured of a handler that says calls are to be made again
		again = false
	case waitSemaphore:
		if !t.sleeping { // a semaphore of Mach's, which is not a call a signal's handler is run from here
			return false
		}
		again = false
	case waitSignal:
		if t.suspended == nil { // sigwait, which no handler ends
			return false
		}
		again = false
	default:
		return false
	}
	if t.pipeOp != nil && t.pipeOp.opening { // an open that was waiting is no open
		p.closeFD(t.pipeOp.number)
	}
	if t.pipeOp != nil { // descriptors that were to go with a message go nowhere now
		for _, file := range t.pipeOp.files {
			p.dropFD(file)
		}
	}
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

func containsThread(threads []*thread, f func(*thread) bool) bool {
	for _, t := range threads {
		if f(t) {
			return true
		}
	}
	return false
}

// takeSignals has the thread that is coming back from the kernel take the signals that wait
// for it: each ends or stops the process, or has its handler run. They are taken by their
// numbers, the lowest first, and the last one taken runs first: so of handlers that do not
// block each other the highest number's runs first, as measured.
func (p *Process) takeSignals() {
	t := p.current
	for !p.exited && !p.stopped && t.state == runnable {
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
	t, act := p.current, p.sigactions[s.sig]
	sp, pc, wasOnStack := p.uc.reg(regSP), p.uc.reg(regPC), t.onstack
	interrupted := t.sigmask
	if t.suspended != nil { // sigsuspend's mask is for the wait: the handler returns to the one before it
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
	far, esr := uint64(0), uint64(sigSyscallESR)
	if s.fault { // where it was; what the exception was, as the chip words it, is left out
		le.PutUint64(told[24:], s.addr)
		far, esr = s.addr, 0
		if s.sig == sigTrap {
			far = 0
		}
	}
	stackFlags := uint32(0)
	if wasOnStack {
		stackFlags = ssOnStack
	}
	uc := append(le32(uint32(truth(wasOnStack)), interrupted), le64(sp, stackSize, uint64(stackFlags), 0, sigMachineSize, machine)...)
	state := le64(far, esr) // the address of a fault, and the exception the thread last took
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
	p.endSignal = sig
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

// sysPthreadCanceled is __pthread_canceled(what): a thread asking whether it was cancelled (0),
// which libc does when a call of its is interrupted, or saying that it may be (1) or may not (2).
// No thread is ever cancelled here, as nothing marks one (__pthread_markcancel is not there).
func sysPthreadCanceled(p *Process, a []uint64) int64 {
	if a[0] == 1 || a[0] == 2 {
		return 0
	}
	return -eINVAL
}
