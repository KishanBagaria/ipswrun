package emulator

import (
	"fmt"
	"maps"
	pathpkg "path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A pseudo-terminal: two ends with the kernel's handling of a line between them. The first is
// the one a terminal window, script or ssh holds (the name /dev/ptmx gives a new one each time
// it is opened); the second, named /dev/ttysNNN, is the terminal of what is run in it. What is
// written to the first is typed: it is echoed back to the first, edited as a line, and read at
// the second a line at a time, or as it comes once the second is told to leave bytes alone.
// What the second writes is read at the first, a newline made a return and a newline. As the
// kernel's source has it (bsd/kern/tty.c, tty_pty.c, tty_ptmx.c) and as measured on macOS
// 27.2.1 (tests/kernel/tty/pty.c).
const (
	// Input.
	termIgnoreBreak, termIgnoreParity                                                                 = 0x1, 0x4
	termMarkParity, termStrip, termNewlineReturn, termNoReturn, termReturnNewline, termFlow, termUTF8 = 0x8, 0x20, 0x40, 0x80, 0x100, 0x200, 0x4000
	// Output.
	termProcess, termNewlineBoth, termTabs = 0x1, 0x2, 0x4
	// Local.
	termEchoKillLine, termEchoErase, termEchoKill, termEcho, termEchoNewline = 0x1, 0x2, 0x4, 0x8, 0x10
	termEchoPrint, termEchoControl, termAltWordErase                         = 0x20, 0x40, 0x200
	termSignals, termLines, termExtended                                     = 0x80, 0x100, 0x400

	// The characters that do something, by where they are kept.
	ccEnd, ccEndLine, ccEndLine2, ccErase, ccWordErase, ccKill, ccReprint = 0, 1, 2, 3, 4, 5, 6
	ccInterrupt, ccQuit, ccSuspend, ccDelayedSuspend, ccStart, ccStop     = 8, 9, 10, 11, 12, 13
	ccLiteral, ccDiscard, ccLeast, ccTime, ccStatus                       = 14, 15, 16, 17, 18
	ccNone                                                                = 0xFF // _POSIX_VDISABLE

	termiosSize = 72   // four flags of eight bytes, twenty characters and four spare, two speeds
	inputMost   = 1024 // MAX_INPUT and TTYHOG in XNU
	closeWait   = 600 * time.Millisecond
	// What the second end has written and the first not read: 1024 bytes at most, and the
	// second can be written, to poll, select and a kqueue, while no more than 256 wait at 9600 baud. Both
	// as measured.
	outputMost      = 1024
	ioctlDeviceType = 0x4004667a // FIODTYPE
	ioctlFlush      = 0x80047410 // TIOCFLUSH
	ioctlGetDisc    = 0x4004741a // TIOCGETD
	ioctlGetTerm    = 0x40487413 // TIOCGETA
	ioctlSetTerm    = 0x80487414 // TIOCSETA; the next two are TIOCSETAW and TIOCSETAF
	ioctlGetSize    = 0x40087468 // TIOCGWINSZ
	ioctlSetSize    = 0x80087467 // TIOCSWINSZ
	ioctlGrant      = 0x20007454 // TIOCPTYGRANT
	ioctlName       = 0x40807453 // TIOCPTYGNAME
	ioctlUnlock     = 0x20007452 // TIOCPTYUNLK
	ioctlTake       = 0x20007461 // TIOCSCTTY
	ioctlGetFront   = 0x40047477 // TIOCGPGRP
	ioctlSetFront   = 0x80047476 // TIOCSPGRP
	ioctlGetSession = 0x40047463 // TIOCGSID

	termNoFlush                                                                = 0x80000000 // NOFLSH
	termStopWrite                                                              = 0x400000   // TOSTOP
	termLocalLine                                                              = 0x8000     // CLOCAL, of the control flags
	sigHangup, sigInterrupt, sigQuit, sigTerminalIn, sigTerminalOut, sigWindow = 1, 2, 3, 21, 22, 28
	ownTerminal                                                                = "/dev/tty"
	ptmxDevice                                                                 = "/dev/ptmx"
)

// terminalDefaults are what a terminal is set to when its second end is first opened, from the
// source (TTYDEF_IFLAG and the rest, and ttydefchars) and as measured of the flags, the speeds
// and eight of the characters.
var terminalDefaults = struct {
	input, output, control, local, speed uint64
	characters                           [20]byte
}{0x2b02, 0x3, 0x4b00, 0x5cb, 9600,
	[20]byte{4, ccNone, ccNone, 0x7f, 0x17, 0x15, 0x12, ccNone, 3, 0x1c, 0x1a, 0x19, 0x11, 0x13, 0x16, 0x0f, 1, 0, 0x14, ccNone}}

// typedLine is a line that waits to be read: how many bytes of it are to be read, and whether
// the byte that ended it is the end of input, which waits with them and is not read.
type typedLine struct {
	size int
	end  bool
}

type terminal struct {
	id     uint64 // among the pipes': what a thread that waits on either end waits on
	number int    // of its name
	clock  *clock
	// Its settings, and its size in rows, columns and dots each way.
	input, output, control, local uint64
	characters                    [20]byte
	inSpeed, outSpeed             uint64
	size                          [4]uint16
	// What was typed: the line not yet ended, with how many of its last letters were echoed
	// since the second end last wrote (the source's t_rocount: rubbing out goes back over
	// those, and past them shows the line again), and whether the next byte is to be taken
	// as it is; and what the second end can read, which with lines on is the lines that
	// have ended.
	column, lineColumn int
	erasing            bool
	quoted             map[int]bool // literal bytes in the current canonical line
	line               []byte
	echoed             int
	literal            bool
	typed              []byte
	lines              []typedLine
	shown              []byte // what the first end can read: the echo, and what the second wrote
	// The session whose own it is, with the group of it that is in front: the one the keys
	// signal, and that may read it. And that the session's leader has ended with others
	// still having it open.
	session, front uint32
	async          bool // TS_ASYNC is shared by both ends, unlike the file's O_ASYNC.
	revoked        bool
	// One of the session has opened /dev/tty: that keeps the second end open, as one
	// opening of it, until the session's leader ends (as measured).
	pinned bool
	firsts int // descriptors open of the first end: one, or none once it has closed
	// The second end's: how many are open, that it has been opened at some time, whose it
	// was made by grantpt and that it may be opened; and until when what it wrote waits to
	// be read after its last close.
	seconds  int
	was      bool
	granted  bool
	owner    uint32
	unlocked bool
	until    time.Time
	changes  uint64
}

// name is the path of a terminal's second end.
func (t *terminal) name() string { return fmt.Sprintf("/dev/ttys%03d", t.number) }

func (t *terminal) is(bit uint64) bool { return t.local&bit != 0 }

// reset sets a terminal as one is when its second end is opened with no other open: the
// settings from the source and as measured, the size none, as measured.
func (t *terminal) reset() {
	d := terminalDefaults
	t.input, t.output, t.control, t.local, t.characters, t.inSpeed, t.outSpeed = d.input, d.output, d.control, d.local, d.characters, d.speed, d.speed
	t.size = [4]uint16{}
}

// settle lets go of what the second end wrote and closed on, once the first has read it or the
// wait for that is over.
func (t *terminal) settle() {
	if !t.until.IsZero() && (len(t.shown) == 0 || !t.clock.now().Before(t.until)) {
		t.shown, t.until = nil, time.Time{}
		// The controller can still type while ptsclose drains the
		// output. Its echo was visible, but no input survives the close.
		t.line, t.typed, t.lines, t.echoed, t.literal = nil, nil, nil, 0, false
		t.quoted = nil
		t.erasing = false
	}
}

// terminalNamed is the terminal whose second end a path names, if it names one.
func (p *Process) terminalNamed(path string) *terminal {
	digits, ok := strings.CutPrefix(p.absolute(path), "/dev/ttys")
	n, err := strconv.Atoi(digits)
	if !ok || err != nil || n >= len(p.m.terminals) || len(digits) != 3 || digits[0] < '0' {
		return nil
	}
	return p.m.terminals[n]
}

// deviceNames is shared by /dev enumeration and devfs accounting.
func (p *Process) deviceNames() []string {
	names := []string{"fd", "null", "ptmx", "random", "stderr", "stdin", "stdout", "tty", "urandom", "zero"}
	if !p.cache.Platform.Embedded() {
		names = append(names, pathpkg.Base(fseventsDevice))
	}
	for _, t := range p.m.terminals {
		if t != nil {
			names = append(names, pathpkg.Base(t.name()))
		}
	}
	if p.m.kext != nil {
		names = append(names, p.m.kext.diskNodeNames()...)
	}
	names = append(names, p.bpfNames()...)
	return names
}

// ptmx_clone selects the first unused minor even for a lookup. Only
// opening the device reserves it and publishes the replica.
func (p *Process) nextTerminal() int {
	if n := slices.Index(p.m.terminals, nil); n >= 0 {
		return n
	}
	return len(p.m.terminals)
}

// openTerminal opens /dev/ptmx or the second end of a terminal by its name; false if the path
// names neither. The second end is root's until grantpt, and nobody else's to open (EACCES);
// until unlockpt it is EAGAIN; it may be opened to read only or to write only. As measured.
func (p *Process) openTerminal(path string, flags uint64) (int64, bool) {
	const nonblock = 0x4
	// open preserves O_ASYNC on the file without setting TS_ASYNC.
	status := uint32(flags) & (3 | flagNonblock | flagAsync)
	if p.absolute(path) == ownTerminal {
		// The session's own terminal, to whoever has one (ENXIO to who has none, as
		// measured). It is no further opening of the terminal's second end.
		t := p.ownTerminal()
		switch {
		case t == nil:
			return -eNXIO, true
		case !t.pinned:
			t.pinned = true
			t.seconds++
			if t.firsts > 0 {
				p.terminalWakeup(t)
			}
		}
		n := p.newFD(&ttyFD{refFD: refFD{fdBase: fdBase{flags: status}, refs: 1}, tty: t, own: true})
		if flags&0x1000000 != 0 { // O_CLOEXEC
			p.cloexec[n] = true
		}
		return int64(n), true
	}
	first := p.absolute(path) == ptmxDevice
	t := p.terminalNamed(path)
	if !first && t == nil {
		return 0, false
	}
	if t != nil {
		t.settle()
	}
	switch {
	case asDirectory(path):
		return -eNOTDIR, true
	case flags&3 == 3:
		return -eINVAL, true
	case first:
		p.m.pipes++
		// The lowest number no terminal has (the source's ptmx_get_ioctl).
		number := p.nextTerminal()
		if number == len(p.m.terminals) {
			p.m.terminals = append(p.m.terminals, nil)
		}
		t = &terminal{id: p.m.pipes, number: number, clock: p.m.clock, firsts: 1}
		t.reset()
		p.m.terminals[number] = t
	case !t.granted && p.uid != 0:
		return -eACCES, true
	case !t.unlocked:
		return -eAGAIN, true
	case !t.until.IsZero() || t.firsts == 0 && flags&nonblock == 0:
		// ptsopen serializes with the previous ptsclose even for O_NONBLOCK.
		// With no controller left a blocking open waits for carrier, until
		// interrupted. Reserve the descriptor as for a FIFO, but do not
		// count this opening until it has actually completed.
		if flags&(oSharedLock|oExclusiveLock) != 0 {
			p.unimplemented("opening a waiting terminal with a file lock", []uint64{flags})
			return -eNOSYS, true
		}
		f := &ttyFD{refFD: refFD{fdBase: fdBase{flags: status}, refs: 1}, tty: t, dead: true}
		n := p.newFD(f)
		p.cloexec[n] = true
		p.noFork(n, true)
		p.current.pipeOp = &pipeOp{f: f, opening: true, number: n, flags: flags, timed: p.current}
		p.wait(waitPipe, t.id, t.until, result{})
		if !t.until.IsZero() {
			p.armTerminalExpiry(p.current)
		}
		return 0, true
	default:
		p.openReplica(t, flags)
	}
	n := p.newFD(&ttyFD{refFD: refFD{fdBase: fdBase{flags: status}, refs: 1}, tty: t, first: first})
	if flags&0x1000000 != 0 { // O_CLOEXEC
		p.cloexec[n] = true
	}
	return int64(n), true
}

// Only opening the replica can give the session a controlling terminal.
// A controller can be opened with any access mode (ptyopen.c).
func (p *Process) openReplica(t *terminal, flags uint64) {
	if t.seconds == 0 {
		t.reset()
	}
	if t.firsts > 0 {
		p.terminalWakeup(t) // ptsopen calls ttymodem with carrier on.
	}
	t.seconds++
	t.was, t.revoked = true, false
	if flags&0x20000 == 0 && p.sessionOf() == p.pid && !p.controlt && t.session == 0 { // O_NOCTTY
		p.takeTerminal(t)
	}
	p.terminalChanged(t)
}

func (p *Process) tryOpenReplica(op *pipeOp) (int64, bool) {
	f := op.f.(*ttyFD)
	t := f.tty
	t.settle()
	if !t.until.IsZero() {
		return 0, false
	}
	if t.firsts == 0 && op.flags&flagNonblock == 0 {
		op.timed.deadline, op.timed.expired = time.Time{}, nil
		return 0, false
	}
	if p.fds[op.number] != f {
		return -eBADF, true
	}
	if t.number >= len(p.m.terminals) || p.m.terminals[t.number] != t {
		p.unimplemented("terminal controller closed during a pending nonblocking reopen", nil)
		return -eNOSYS, true
	}
	f.dead = false
	if op.flags&oCloexec == 0 {
		delete(p.cloexec, op.number)
	}
	p.noFork(op.number, op.flags&oClofork != 0)
	p.openReplica(t, op.flags)
	return int64(op.number), true
}

func (p *Process) terminalChanged(t *terminal) {
	p.m.flushHostTTY(t)
	t.changes++
	p.m.streamChanged(t.id)
}

// terminalClosed is the last descriptor of an end closing. Either takes with it what was typed
// and not read. What the second end wrote and the first has not read waits for it a while, 0.6
// seconds as measured, and then goes too; a close waits that long (see closeFD), and a process
// that ends does not, though under the kernel its ending does. All as measured, but that what
// the second wrote goes at once with the first end, which is from the source.
// ttyFD is an open descriptor to a pseudo-terminal master, slave, or /dev/tty.
type ttyFD struct {
	refFD
	tty   *terminal
	first bool
	own   bool
	dead  bool
}

func (f *ttyFD) watchable() bool                   { return !f.own }
func (ttyFD) fsync(*Process) int64                 { return 0 }
func (ttyFD) ftruncate(*Process, uint64) int64     { return -eBADF }
func (f *ttyFD) drop(p *Process)                   { p.terminalClosed(f) }
func (f *ttyFD) read(p *Process, a []uint64) int64 { return p.terminalRead(f, []stretch{{a[1], a[2]}}) }
func (f *ttyFD) readv(p *Process, into []stretch) (int64, bool) {
	return p.terminalRead(f, into), true
}
func (f *ttyFD) write(p *Process, a []uint64) int64 {
	return p.terminalWrite(f, p.read(a[1], a[2]))
}
func (f *ttyFD) ioctl(p *Process, a []uint64) int64 { return p.terminalIoctl(f, a) }
func (f *ttyFD) fcntlSpecial(p *Process, cmd, arg uint64) (int64, bool) {
	switch cmd {
	case 4: // F_SETFL always forwards FIOASYNC, even when the bit did not change.
		p.pipeFcntl(&f.fdBase, false, cmd, arg&^flagAsync)
		return f.setAsync(p, arg&flagAsync != 0), true
	case 5: // F_GETOWN negates TIOCGPGRP.
		if err := p.terminalGetFront(f); err != 0 {
			return err, true
		}
		return int64(-f.tty.front), true
	case 6:
		return p.terminalSetOwner(f, int32(arg)), true
	}
	return p.pipeFcntl(&f.fdBase, false, cmd, arg)
}

func (f *ttyFD) setAsync(p *Process, on bool) int64 {
	f.flags &^= flagAsync
	if on {
		f.flags |= flagAsync
	}
	if !p.ownDescriptor(f) {
		return -eIO
	}
	if f.dead {
		return -eNOTTY
	}
	f.tty.async = on
	return 0
}

func (p *Process) terminalGetFront(f *ttyFD) int64 {
	if !p.ownDescriptor(f) {
		return -eIO
	}
	if f.dead || !f.first && p.ownTerminal() != f.tty {
		return -eNOTTY
	}
	if !f.first && f.tty.front == 0 {
		p.unimplemented("the group in front asked of a terminal that has none", nil)
		return -eNOSYS
	}
	return 0
}

// kern_descrip.c and sys_generic.c map a positive PID to its group
// before asking the terminal to put that group in front.
func (p *Process) terminalSetOwner(f *ttyFD, owner int32) int64 {
	group := uint32(-owner)
	if owner > 0 {
		id := sysGetpgid(p, []uint64{uint64(owner)})
		if id < 0 {
			return id
		}
		group = uint32(id)
	}
	return p.terminalSetFront(f, group)
}

func (p *Process) terminalSetFront(f *ttyFD, group uint32) int64 {
	if !p.ownDescriptor(f) {
		return -eIO
	}
	if f.dead || p.ownTerminal() != f.tty {
		return -eNOTTY
	}
	if r := p.terminalBehind(f.tty, sigTerminalOut, false); r != 0 {
		return r
	}
	if group == 0 || group == launchdPID {
		return -ePERM
	}
	in := p.m.inGroup(group)
	if len(in) == 0 {
		return -eINVAL
	}
	if in[0].sessionOf() != p.sessionOf() {
		return -ePERM
	}
	f.tty.front = group
	return 0
}

func (f *ttyFD) deviceInfo() fileInfo {
	if f.own {
		return ownTerminalInfo()
	}
	if f.first {
		return ptmxInfo(f.tty.number)
	}
	return terminalInfo(f.tty)
}

func (f *ttyFD) statBytes(p *Process) []byte {
	return statBuf(f.deviceInfo(), p.m.user)
}

func (f *ttyFD) fstat(p *Process) ([]byte, int64) {
	if f.dead {
		return nil, -eBADF
	}
	return f.statBytes(p), 0
}
func (f *ttyFD) filtered(filter int16, _ kevent) (int64, bool, int64, bool) {
	if f.own {
		return 0, false, 0, false
	}
	data, ended, ready := f.terminalFiltered(filter)
	if !ended && !ready {
		return data, false, data + 1, true
	}
	return data, ended, data, true
}
func (f *ttyFD) told(*Process, int16) uint64 { return f.tty.changes }
func (f *ttyFD) polled(_ *Process, events uint16) (uint16, bool) {
	if f.own || f.dead {
		return pollInvalid, true
	}
	return f.terminalPolled(events), true
}
func (f *ttyFD) selectCheck(writing bool) (bool, bool) {
	if f.own {
		return false, false
	}
	return true, f.tty != nil && f.terminalReady(writing)
}
func (f *ttyFD) tryOp(p *Process, op *pipeOp) (int64, bool) {
	return p.tryTerminal(op)
}

func (p *Process) terminalClosed(f *ttyFD) {
	if f.refs--; f.refs > 0 {
		return
	}
	t := f.tty
	switch {
	case f.own, f.dead:
		return
	case f.first:
		// The terminal has hung up: the leader of the session whose it is, is told, while
		// the second end is open and the terminal not set to be a local line (the source's
		// ttymodem; measured as set at first).
		if t.session != 0 && t.seconds > 0 && t.control&0x100000 != 0 {
			p.unimplemented("a terminal set to stop and start on its carrier (MDMBUF) hanging up", nil)
		}
		if leader := p.m.process(t.session); leader != nil && t.session != 0 && t.seconds > 0 && t.control&termLocalLine == 0 {
			leader.sendSignal(pendingSignal{sig: sigHangup, status: sigHangup})
		}
		// ttymodem flushes on carrier loss unless CLOCAL. ptcclose
		// flushes again. Each counts for EVFILT_SIGNAL.
		if t.control&termLocalLine == 0 {
			p.terminalWakeup(t)
		}
		p.terminalWakeup(t)
		t.firsts = 0
		t.line, t.typed, t.lines, t.shown, t.until, t.echoed, t.literal = nil, nil, nil, nil, time.Time{}, 0, false
		t.quoted = nil
		t.erasing = false
	case t.seconds > 1:
		t.seconds--
	default:
		p.terminalLastClose(t)
	}
	if t.firsts+t.seconds == 0 { // its number and its name are free for another (the source's ptmx_free_ioctl)
		p.m.terminals[t.number] = nil
	}
	p.terminalChanged(t)
}

// terminalLastClose is the second end open nowhere any more: what was typed and not read goes,
// what was written waits a while to be read, and the terminal is no session's (as measured:
// the first end is then told no group in front, /dev/tty is nothing, and the keys signal
// nobody).
func (p *Process) terminalLastClose(t *terminal) {
	p.terminalWakeup(t) // ttylclose
	p.terminalWakeup(t) // ttyclose
	t.async = false
	t.seconds = 0
	t.line, t.typed, t.lines, t.echoed, t.literal = nil, nil, nil, 0, false
	t.quoted = nil
	t.erasing = false
	if len(t.shown) > 0 && t.firsts > 0 {
		t.until = t.clock.now().Add(closeWait)
	}
	if t.session != 0 {
		delete(p.m.sessionTerminals, t.session)
		t.session, t.front = 0, 0
	}
}

// leaderDrains is a session's leader ending while one of the session has had /dev/tty open,
// which keeps the terminal open: its end waits, for as long as it takes, for the first end to
// read what was written to the terminal, or to close (the source's proc_exit waits so with the
// time last set for it, which is none; measured of a leader that ended with its echo unread and
// its parent waiting for it, neither going on). It gives a descriptor of the terminal to wait
// on, or none.
func (p *Process) leaderDrains() *ttyFD {
	t := p.m.sessionTerminals[p.pid]
	if t == nil || p.sessionOf() != p.pid || !t.pinned || len(t.shown) == 0 || t.firsts == 0 {
		return nil
	}
	return &ttyFD{tty: t}
}

// leavesTerminal closes, for a process that is ending, the descriptors of a terminal's second
// end that are the last of it, where what was written there has not been read, and gives one
// of them: the process's end waits for that as a close does. One that ends another way (a
// signal, its last thread) does not wait here, though under the kernel it does.
func (p *Process) leavesTerminal() *ttyFD {
	held := map[*ttyFD]int{}
	for _, f := range p.fds {
		if tf, ok := f.(*ttyFD); ok && !tf.first && !tf.own && !tf.dead {
			held[tf]++
		}
	}
	for f, n := range held {
		if t := f.tty; n != f.refs || t.seconds != 1 || len(t.shown) == 0 || t.firsts == 0 {
			delete(held, f)
		}
	}
	var left *ttyFD
	for _, n := range slices.Sorted(maps.Keys(p.fds)) {
		f, _ := p.fds[n].(*ttyFD)
		if held[f] == 0 {
			continue
		}
		p.closeFD(n)
		if !f.tty.until.IsZero() {
			left = f
		}
	}
	return left
}

// XNU ttwakeup posts SIGIO to the foreground group for input wakeups,
// including flushes, independently of VMIN and output readiness.
// limit(ios-unmeasured): Terminal SIGIO and ownership follow macOS measurements on iOS.
// limit(unmeasured): Terminal SIGIO group selection for recipients other than the writer, and a sender whose effective UID differs from its real UID, follow XNU.
func (p *Process) terminalWakeup(t *terminal) {
	if !t.async || t.front == 0 || p.m.closing {
		return
	}
	for _, q := range p.m.inGroup(t.front) {
		if q.ownTerminal() == t {
			q.sendSignal(pendingSignal{sig: sigIO, status: sigIO, pid: p.pid, uid: p.ids().ruid})
		}
	}
}

// terminalType is the first end written to: each byte typed, in the order the source's
// ttyinput has it.
func (p *Process) terminalType(t *terminal, data []byte) {
	cc := t.characters
	stop := func(what string, c byte) { p.unimplemented(what, []uint64{uint64(c)}) }
	for _, c := range data {
		if t.input&termStrip != 0 {
			c &= 0x7f
		}
		// A byte after the key that says to take the next as it is, is no key at all.
		literal := t.literal
		t.literal = false
		key := func(which int) bool { return !literal && cc[which] != ccNone && c == cc[which] }
		extended, lines := t.is(termExtended), t.is(termLines)
		if extended && key(ccDiscard) {
			if t.is(termFlushOutput) {
				t.local &^= termFlushOutput
			} else {
				t.shown = nil
				p.terminalEcho(t, c)
				if len(t.line)+len(t.typed) > 0 {
					p.terminalRetype(t)
				}
				t.local |= termFlushOutput
			}
			continue
		}
		t.local &^= termFlushOutput
		switch {
		case extended && key(ccLiteral):
			switch {
			case !t.is(termEcho):
			case t.is(termEchoErase):
				p.terminalShow(t, '^', '\b')
			default:
				p.terminalEcho(t, c)
			}
			t.literal = true
			continue
		case t.is(termSignals) && (key(ccInterrupt) || key(ccQuit)):
			// What was typed and what waits to be seen are let go, the key is shown, and
			// the group in front is signalled, if there is one.
			if !t.is(termNoFlush) {
				t.line, t.typed, t.lines, t.shown, t.echoed = nil, nil, nil, nil, 0
				t.quoted = nil
				t.erasing = false
				p.terminalWakeup(t)
			}
			p.terminalEcho(t, c)
			sig := uint64(sigInterrupt)
			if key(ccQuit) {
				sig = sigQuit
			}
			p.m.signalFront(t, sig)
			continue
		case t.is(termSignals) && key(ccSuspend):
			// What was typed is let go, and not what waits to be seen; the key is shown,
			// and the group in front is sent the stop a terminal asks for. As measured.
			if !t.is(termNoFlush) {
				t.line, t.typed, t.lines, t.echoed = nil, nil, nil, 0
				t.quoted = nil
				t.erasing = false
				p.terminalWakeup(t)
			}
			p.terminalEcho(t, c)
			p.m.signalFront(t, sigTerminalStop)
			continue
		case t.is(termSignals) && extended && key(ccDelayedSuspend):
			stop("the key that suspends when it is read typed at a terminal", c)
			return
		case t.input&termFlow != 0 && (key(ccStart) || key(ccStop)):
			stop("a key that stops or starts output typed at a terminal", c)
			return
		case literal:
		case c == '\r' && t.input&termNoReturn != 0:
			continue
		case c == '\r' && t.input&termReturnNewline != 0:
			c = '\n'
		case c == '\n' && t.input&termNewlineReturn != 0:
			c = '\r'
		}
		switch {
		case !lines:
		case key(ccErase):
			for len(t.line) > 0 {
				last := t.line[len(t.line)-1]
				p.terminalRub(t)
				if t.input&termUTF8 == 0 || last&0xc0 != 0x80 {
					break
				}
			}
			continue
		case key(ccKill):
			if t.is(termEchoKillLine) && len(t.line) == t.echoed && !t.is(termEchoPrint) {
				for len(t.line) > 0 {
					p.terminalRub(t)
				}
			} else { // the key and a newline, where the line cannot be gone back over
				p.terminalEcho(t, c)
				if t.is(termEchoKill) || t.is(termEchoKillLine) {
					p.terminalEcho(t, '\n')
				}
				t.line, t.echoed = nil, 0
				t.quoted = nil
			}
			t.erasing = false
			continue
		case key(ccWordErase) && extended:
			p.terminalEraseWord(t)
			continue
		case key(ccReprint) && extended:
			p.terminalRetype(t)
			continue
		case key(ccStatus) && extended:
			stop("the key that asks for the status typed at a terminal", c)
			return
		}
		if len(t.line)+len(t.typed) >= inputMost {
			if t.input&termInputBell != 0 && len(t.shown) < t.outputHigh() {
				p.terminalShow(t, 7)
			}
			continue
		}
		// PARMRK escapes an unstripped 0xff unless both IGNBRK and IGNPAR are set.
		mark := c == 0xff && t.input&termMarkParity != 0 && t.input&(termIgnoreBreak|termIgnoreParity) != termIgnoreBreak|termIgnoreParity
		if !lines {
			if mark {
				t.typed = append(t.typed, c)
			}
			t.typed = append(t.typed, c)
			p.terminalWakeup(t)
			p.echoByte(t, c, literal)
			continue
		}
		if mark {
			t.line = append(t.line, c)
		}
		if literal {
			if t.quoted == nil {
				t.quoted = make(map[int]bool)
			}
			t.quoted[len(t.line)] = true
		}
		t.line = append(t.line, c)
		end := key(ccEnd)
		if end || !literal && c == '\n' || key(ccEndLine) || key(ccEndLine2) && extended {
			t.typed = append(t.typed, t.line...)
			t.lines = append(t.lines, typedLine{len(t.line) - int(truth(end)), end})
			t.line, t.echoed = nil, 0
			t.quoted = nil
			p.terminalWakeup(t)
		} else {
			if t.echoed == 0 {
				t.lineColumn = t.column
			}
			t.echoed++
		}
		if t.erasing {
			t.erasing = false
			p.terminalShow(t, '/')
		}
		start := t.column
		p.echoByte(t, c, literal)
		if end && t.is(termEcho) {
			for n := min(2, t.column-start); n > 0; n-- {
				p.terminalShow(t, '\b')
			}
		}
	}
}

// terminalGone says that nobody is at the other end, where somebody has been: the first end's
// descriptor closed, or the second's all closed after one was opened and what it wrote read
// or let go. Before the second is first opened the first end waits for it.
func (f *ttyFD) terminalGone() bool {
	t := f.tty
	t.settle()
	return f.dead || f.first && t.seconds == 0 && t.was && t.until.IsZero() || !f.first && t.firsts == 0
}

// terminalWrite is write to either end. With nobody at the other end it is EIO. What is typed
// at the first before the second is opened waits for it; what the second writes waits for room,
// the first end reading. A descriptor that does not wait takes what there is room for, or is
// EAGAIN. All as measured.
func (p *Process) terminalWrite(f *ttyFD, data []byte) int64 {
	if f.flags&3 == 0 {
		return -eBADF
	}
	if f.dead || !p.ownDescriptor(f) {
		return -eIO
	}
	if !f.first && f.tty.is(termStopWrite) {
		if r := p.terminalBehind(f.tty, sigTerminalOut, false); r != 0 {
			return r
		}
	}
	op := &pipeOp{f: f, data: data, sending: true}
	if r, ok := p.tryTerminal(op); ok {
		return r
	}
	if f.flags&flagNonblock != 0 {
		if op.done > 0 {
			return op.done
		}
		return -eAGAIN
	}
	p.current.pipeOp = op
	p.wait(waitPipe, f.tty.id, time.Time{}, result{})
	return 0
}

func (p *Process) tryTerminalWrite(op *pipeOp) (int64, bool) {
	f := op.f.(*ttyFD)
	t := f.tty
	switch {
	case f.terminalGone() && op.done > 0:
		return op.done, true
	case f.terminalGone():
		return -eIO, true
	case f.first && !t.was:
		return 0, false
	case f.first:
		for len(op.data) > 0 && t.canType() {
			p.terminalType(t, op.data[:1])
			op.data = op.data[1:]
			op.done++
		}
		return op.done, len(op.data) == 0
	}
	if t.is(termFlushOutput) {
		op.done += int64(len(op.data))
		op.data = nil
		return op.done, true
	}
	// ttwrite checks the high mark between OBUFSIZ chunks, after
	// each run of ordinary bytes and after each special character.
	const chunk = 100
	high := t.outputHigh()
	for len(op.data) > 0 && len(t.shown) <= high {
		t.echoed = 0
		for n := chunk - op.done%chunk; n > 0 && len(op.data) > 0; n-- {
			c := op.data[0]
			if !p.terminalPut(t, c) {
				return op.done, false
			}
			op.data = op.data[1:]
			op.done++
			if t.output&termProcess == 0 {
				t.column++
			} else if c < ' ' || c == 127 || len(op.data) > 0 && (op.data[0] < ' ' || op.data[0] == 127) {
				break
			}
		}
	}
	return op.done, len(op.data) == 0
}

// waiting is how much of what was typed the second end can read now: the lines that have
// ended, each with the end of input that ended it, or the ready raw queue. FIONREAD
// answers it at either end, and a kqueue.
func (t *terminal) waiting() int {
	if !t.is(termLines) {
		// ttnread hides a partial queue only without a timer.
		if t.characters[ccTime] == 0 && len(t.typed) < int(t.characters[ccLeast]) {
			return 0
		}
		return len(t.typed)
	}
	n := 0
	for _, line := range t.lines {
		n += line.size + int(truth(line.end))
	}
	return n
}

// ptcwrite reserves two bytes for input processing, except that a
// canonical line must still accept editing keys until a line is ready.
func (t *terminal) canType() bool {
	return len(t.line)+len(t.typed) < inputMost-2 || t.is(termLines) && len(t.typed) == 0
}

// terminalReady says whether an end can be read, or written, without waiting, as select has
// it: either once nobody is at the other end, and neither at the first end before the second
// is first opened. The second can be written while little waits for the first to read.
func (f *ttyFD) terminalReady(writing bool) bool {
	t := f.tty
	switch {
	case f.terminalGone():
		return true
	case f.first && !t.was:
		return false
	case f.first:
		if writing {
			return t.canType()
		}
		return len(t.shown) > 0
	case writing:
		return len(t.shown) <= t.outputLow()
	}
	return t.waiting() > 0
}

// terminalRead is read of either end: at the first what is there to see; at the second a line,
// or with lines off what was typed. readv uses a single threshold and
// timer over the entire vector, like ttread in bsd/kern/tty.c.
func (p *Process) terminalRead(f *ttyFD, into []stretch) int64 {
	if f.flags&3 == 1 {
		return -eBADF
	}
	if !p.ownDescriptor(f) {
		return -eIO
	}
	if f.dead {
		return 0
	}
	if !f.first {
		if r := p.terminalBehind(f.tty, sigTerminalIn, true); r != 0 {
			return r
		}
	}
	op := &pipeOp{f: f, into: into, flags: uint64(f.flags & flagNonblock)}
	for _, s := range into {
		op.room += s.size
	}
	if op.room == 0 {
		return 0
	}
	if r, ok := p.tryTerminal(op); ok {
		return r
	}
	if f.flags&flagNonblock != 0 {
		return -eAGAIN
	}
	p.current.pipeOp = op
	p.wait(waitPipe, f.tty.id, time.Time{}, result{})
	if !f.first {
		op.timed = p.current
		p.terminalReadTimer(op)
	}
	return 0
}

// VTIME runs from read when VMIN is zero. With a positive VMIN, start
// on the first byte and restart only when the queue grows. Flushes,
// other readers, and changes to the settings can disarm a pending timer.
func (p *Process) terminalReadTimer(op *pipeOp) {
	w := op.timed
	t := op.f.(*ttyFD).tty
	n := len(t.typed)
	more := n > op.had
	op.had = n
	delay := time.Duration(t.characters[ccTime]) * 100 * time.Millisecond
	if t.is(termLines) || delay == 0 || t.characters[ccLeast] != 0 && n == 0 {
		if w.deadline.IsZero() {
			return
		}
		w.deadline, w.timerDelay, w.expired = time.Time{}, 0, nil
	} else {
		if !w.deadline.IsZero() && !more {
			return
		}
		w.deadline, w.timerDelay = p.after(delay), delay
		p.armTerminalExpiry(w)
	}
	p.quiet = false
}

func (p *Process) armTerminalExpiry(w *thread) {
	w.expired = func() result {
		op := w.pipeOp
		w.pipeOp = nil // copying out may wake other readers on this terminal
		// Like a nonblocking read, take all available bytes even below
		// VMIN. An empty timeout returns zero. Use the normal deferred
		// copyout path in case the buffer was unmapped during the wait.
		if !op.opening {
			op.flags |= flagNonblock
		}
		r, _ := p.tryPipeOp(op.f.(*ttyFD), op)
		return result{x0: uint64(max(r, -r)), carry: r < 0}
	}
}

// tryTerminal gives a read, a write or a setting that waits what it can have now, and says
// whether that is the end of it. What it changes wakes whoever waits on the terminal.
func (p *Process) tryTerminal(op *pipeOp) (int64, bool) {
	if op.opening {
		return p.tryOpenReplica(op)
	}
	t := op.f.(*ttyFD).tty
	defer func(was uint64, shown, typed, lines int) {
		if len(t.shown) != shown || len(t.typed) != typed || len(t.lines) != lines || t.changes != was {
			p.terminalChanged(t)
		}
	}(t.changes, len(t.shown), len(t.typed), len(t.lines))
	switch {
	case op.closing && op.flags != 0: // a session's leader ending: until it is read, or nobody is there to
		return 0, len(t.shown) == 0 || t.firsts == 0
	case op.closing: // a close that waits for what was written to be read, or for long enough
		t.settle()
		return 0, t.until.IsZero()
	case op.setting != nil:
		return p.trySetTerminal(op)
	case op.sending:
		return p.tryTerminalWrite(op)
	}
	return p.tryTerminalRead(op)
}

// tryTerminalRead: a line is read to its end, or as much of it as there is room for; the end
// of input that ended a line goes with a read that had room for more than the line, and is
// otherwise the next read's, of nothing. As measured.
func (p *Process) tryTerminalRead(op *pipeOp) (int64, bool) {
	f := op.f.(*ttyFD)
	t := f.tty
	take := func(from *[]byte, n uint64) uint64 {
		n = min(n, op.room)
		p.put(op, (*from)[:n])
		*from = (*from)[n:]
		return n
	}
	gone := f.terminalGone()
	switch {
	case f.first && len(t.shown) > 0:
		return int64(take(&t.shown, uint64(len(t.shown)))), true
	case f.first:
		return 0, gone
	case t.is(termLines) && len(t.lines) > 0:
		line := &t.lines[0]
		n := take(&t.typed, uint64(line.size))
		line.size -= int(n)
		switch {
		case line.size > 0:
		case line.end && op.room > n:
			t.typed, t.lines = t.typed[1:], t.lines[1:]
		case !line.end:
			t.lines = t.lines[1:]
		}
		return int64(n), true
	case !t.is(termLines):
		// VMIN counts queued bytes even when the caller supplied a
		// smaller buffer. O_NONBLOCK ignores it for nonempty input.
		n, least := len(t.typed), int(t.characters[ccLeast])
		if op.flags&flagNonblock != 0 {
			if n == 0 && least != 0 && !gone {
				return -eAGAIN, true
			}
			return int64(take(&t.typed, uint64(n))), true
		}
		if n >= least && (n != 0 || t.characters[ccTime] == 0) {
			return int64(take(&t.typed, uint64(n))), true
		}
	}
	if !gone && op.timed != nil {
		p.terminalReadTimer(op)
	}
	return 0, gone
}

// terminalPolled is what poll answers of an end: readable with something to read, writable
// (the first end even before the second is opened), and once nobody is at the other end hung
// up, with a read that will not wait, and not writable. As measured.
func (f *ttyFD) terminalPolled(events uint16) uint16 {
	var answer uint16
	if events&pollReading != 0 && f.terminalReady(false) {
		answer |= events & pollReading
	}
	switch {
	case f.terminalGone():
		answer |= pollHangup
	case f.terminalReady(true), f.first && !f.tty.was:
		answer |= events & pollWriting
	}
	return answer
}

// terminalFiltered is what a kqueue says of an end, to read or to write: whether there is an
// event, its count, and whether it says the end has come. The second's counts are what waits
// to be read and the room there is to write; the first's what waits to be read, and to write
// none, with an event all the same, even before the second end is opened. As measured.
func (f *ttyFD) terminalFiltered(filter int16) (data int64, ended, ready bool) {
	t, reading := f.tty, filter == filterRead
	switch {
	case f.terminalGone():
		return 0, true, true
	case f.first && reading:
		return int64(len(t.shown)), false, len(t.shown) > 0
	case f.first:
		return 0, false, !t.was || t.canType()
	case reading:
		return int64(t.waiting()), false, t.waiting() > 0
	}
	return int64(outputMost - len(t.shown)), false, len(t.shown) <= t.outputLow()
}

// terminalIoctl is what is asked of a terminal by ioctl, at either end: its settings read and
// set, its size, how much waits to be read, and at the first end the three of grantpt,
// unlockpt and ptsname. Before the second end is first opened the first is no terminal to the
// requests of one (ENOTTY, as measured of four of them). Any other stops.
func (p *Process) terminalIoctl(f *ttyFD, a []uint64) int64 {
	request := uint32(a[1])
	if p.badAsyncInput(request, a[2]) {
		return -eFAULT
	}
	switch request {
	case ioctlAsync:
		return f.setAsync(p, p.u32(a[2]) != 0)
	case ioctlSetOwner:
		return p.terminalSetOwner(f, int32(p.u32(a[2])))
	case ioctlSetFront:
		return p.terminalSetFront(f, p.u32(a[2]))
	case ioctlGetOwner, ioctlGetFront:
		if err := p.terminalGetFront(f); err != 0 {
			return err
		}
		// FIOGETOWN skips the normal IOC_OUT copyout in sys_generic.c.
		if request == ioctlGetFront && !p.writes(a[2], le32(f.tty.front)) {
			return -eFAULT
		}
		return 0
	}
	if !p.ownDescriptor(f) {
		return -eIO
	}
	t := f.tty
	if f.dead {
		return -eNOTTY
	}
	t.settle()
	switch request {
	case ioctlFlush, ioctlGetDisc, ioctlGetTerm, ioctlSetTerm, ioctlSetTerm + 1, ioctlSetTerm + 2, ioctlGetSize, ioctlSetSize, ioctlAvailable:
		if f.first && !t.was {
			return -eNOTTY
		}
	}
	switch request {
	case ioctlFlush, ioctlSetTerm, ioctlSetTerm + 1, ioctlSetTerm + 2, ioctlSetSize:
		if r := p.terminalBehind(t, sigTerminalOut, false); r != 0 {
			return r
		}
	}
	switch request {
	case ioctlTake:
		// The terminal becomes the session's own, for its leader, where neither has one
		// already (EPERM; asked again of its own it is no error). As measured, but EPERM
		// of a terminal or a session that has one, which is from the source.
		session := p.sessionOf()
		switch {
		case f.first && !t.was:
			return -eNOTTY
		case f.first || f.own:
			p.unimplemented("a terminal asked for as a session's own at its first end or through /dev/tty", a)
			return -eNOSYS
		case session != p.pid:
			return -ePERM
		case t.session == session:
		case t.session != 0 || p.m.sessionTerminals[session] != nil:
			return -ePERM
		default:
			p.takeTerminal(t)
		}
	case ioctlGetSession: // tcgetsid: the leader of the session whose it is (none: ENOTTY, from the source)
		if t.session == 0 || p.m.process(t.session) == nil {
			return -eNOTTY
		}
		p.write(a[2], le32(t.session))
	case ioctlFlush:
		// TIOCFLUSH (tcflush): flags == 0 flushes both input and output; FREAD (1) flushes input,
		// FWRITE (2) flushes output, other bits are ignored. As measured on macOS 27.2.1.
		flags := p.u32(a[2])
		if flags == 0 {
			flags = 3
		}
		if flags&1 != 0 {
			t.line, t.typed, t.lines, t.echoed, t.literal = nil, nil, nil, 0, false
			t.quoted = nil
			t.erasing = false
			p.terminalWakeup(t)
		}
		if flags&2 != 0 {
			t.shown = nil
		}
		p.terminalChanged(t)
	case ioctlGetDisc: // TIOCGETD: line discipline (TTYDISC = 0), as measured on macOS 27.2.1
		p.write(a[2], le32(0))
	case ioctlGetTerm:
		b := le64(t.input, t.output, t.control, t.local)
		b = append(append(b, t.characters[:]...), 0, 0, 0, 0)
		p.write(a[2], append(b, le64(t.inSpeed, t.outSpeed)...))
	case ioctlSetTerm, ioctlSetTerm + 1, ioctlSetTerm + 2:
		op := &pipeOp{f: f, setting: p.read(a[2], termiosSize), flags: uint64(request)}
		if f.first { // set at the first end, what waits there to be read is let go, as measured
			t.shown = nil
		}
		if r, ok := p.tryTerminal(op); ok {
			return r
		}
		p.current.pipeOp = op
		p.wait(waitPipe, t.id, time.Time{}, result{})
	case ioctlGetSize:
		p.write(a[2], le16(t.size[:]...))
	case ioctlSetSize:
		b := p.read(a[2], 8)
		if size := [4]uint16{le.Uint16(b), le.Uint16(b[2:]), le.Uint16(b[4:]), le.Uint16(b[6:])}; size != t.size {
			t.size = size
			p.m.signalFront(t, sigWindow)
		}
	case ioctlAvailable:
		p.write(a[2], le32(uint32(t.waiting())))
	case ioctlDeviceType: // what isatty asks: both ends are of the kind D_TTY (the source's two device switches)
		p.write(a[2], le32(3))
	case ioctlNonblock:
		f.setNonblock(p, a[2])
	case ioctlGrant, ioctlUnlock, ioctlName:
		if !f.first {
			return -eNOTTY
		}
		switch request {
		case ioctlGrant:
			t.granted, t.owner = true, p.uid
		case ioctlUnlock:
			t.unlocked = true
		case ioctlName:
			p.write(a[2], fixed(t.name(), 128))
		}
	default:
		p.unimplemented("ioctl of a terminal that was not measured", a)
		return -eNOSYS
	}
	return 0
}

// trySetTerminal sets a terminal's settings (tcsetattr). The two kinds that wait (TCSADRAIN,
// TCSAFLUSH) wait for the first end to have read what the second wrote, by the source; the
// second of them then lets go what was typed and not read. Lines turned off, what was typed of
// a line can be read with the lines that had ended, as measured.
func (p *Process) trySetTerminal(op *pipeOp) (int64, bool) {
	t, b, request := op.f.(*ttyFD).tty, op.setting, uint32(op.flags)
	if request != ioctlSetTerm && len(t.shown) > 0 && t.firsts > 0 {
		return 0, false
	}
	lines := t.is(termLines)
	local := le.Uint64(b[24:]) &^ 0x800 // EXTPROC is not set this way, by the source
	var recanon []byte
	if t.control&termLocalLine == 0 && le.Uint64(b[16:])&termLocalLine != 0 {
		p.terminalWakeup(t)
	}
	if t.characters[ccLeast] != b[32+ccLeast] || t.characters[ccTime] != b[32+ccTime] {
		p.terminalWakeup(t)
	}
	if request == ioctlSetTerm+2 || lines != (local&termLines != 0) {
		p.terminalWakeup(t)
		t.quoted, t.erasing = nil, false
	}
	switch {
	case request == ioctlSetTerm+2:
		t.line, t.typed, t.lines, t.echoed, t.literal = nil, nil, nil, 0, false
	case !lines && local&termLines != 0 && len(t.typed) > 0:
		// Switching from ~ICANON to ICANON with unread bytes re-processes them through
		// ttyinput under the new settings, as measured on macOS 27.2.1.
		recanon = t.typed
		t.typed, t.line, t.lines, t.echoed = nil, nil, nil, 0
	case lines && local&termLines == 0:
		t.typed, t.line, t.lines, t.echoed = append(t.typed, t.line...), nil, nil, 0
	}
	t.input, t.output, t.control, t.local = le.Uint64(b), le.Uint64(b[8:]), le.Uint64(b[16:]), local
	copy(t.characters[:], b[32:52])
	t.inSpeed, t.outSpeed = le.Uint64(b[56:]), le.Uint64(b[64:])
	if t.inSpeed == 0 { // by the source
		t.inSpeed = t.outSpeed
	}
	if len(recanon) > 0 {
		p.terminalType(t, recanon)
		p.m.flushHostTTY(t)
		p.m.streamChanged(t.id)
	}
	t.changes++
	return 0, true
}

// takeTerminal makes a terminal the own one of the session p leads, with p's group in front.
func (p *Process) takeTerminal(t *terminal) {
	if p.m.sessionTerminals == nil {
		p.m.sessionTerminals = map[uint32]*terminal{}
	}
	p.m.sessionTerminals[p.pid], t.session, t.front, p.controlt = t, p.pid, p.group(), true
}

// ownTerminal is the terminal p's session has for its own, if p may use it as that.
func (p *Process) ownTerminal() *terminal {
	if !p.controlt {
		return nil
	}
	return p.m.sessionTerminals[p.sessionOf()]
}

// signalFront sends a signal to the group in front at a terminal, as the kernel does of a key,
// a change of size or a hanging up: from nobody.
func (m *Machine) signalFront(t *terminal, sig uint64) {
	if t.front == 0 {
		return
	}
	for _, q := range m.inGroup(t.front) {
		if !q.exited && q.ownTerminal() == t { // only those whose own terminal it is, as measured
			q.sendSignal(pendingSignal{sig: sig, status: int32(sig)})
		}
	}
}

// orphaned says that no process of a group came of one in another group of its session: there
// is nobody to see to it if it were stopped (the source's pg_jobc of none).
func (m *Machine) orphaned(group uint32) bool {
	for _, q := range m.inGroup(group) {
		if parent := q.parent; !q.exited && parent != nil && !parent.exited && parent.group() != group && parent.sessionOf() == q.sessionOf() {
			return false
		}
	}
	return true
}

// terminalBehind is the check of a process that reads its own terminal, sets something of it,
// or, where the terminal is set so, writes to it, while its group is not the one in front: its
// group is sent SIGTTIN or SIGTTOU, which stops it until it is put in front and set going.
// Where the signal is ignored or blocked a read is EIO and the rest goes on, and a group with
// nobody to see to it is EIO.
func (p *Process) terminalBehind(t *terminal, sig uint64, reading bool) int64 {
	if p.ownTerminal() != t || p.group() == t.front {
		return 0
	}
	unheard := p.sigactions[sig].handler == sigIgnore || p.current.sigmask>>(sig-1)&1 != 0
	switch {
	case unheard && reading, !unheard && p.m.orphaned(p.group()):
		return -eIO
	case unheard:
		return 0
	}
	// Its whole group is sent the signal, which stops whoever does not catch it, and the call
	// is broken off: it is EINTR to one that catches the signal, and to one that was stopped
	// once it is set going. As measured.
	for _, q := range p.m.inGroup(p.group()) {
		if !q.exited {
			q.sendSignal(pendingSignal{sig: sig, status: int32(sig)})
		}
	}
	return -eINTR
}

// leaveSession is a process ending: if it leads a session that has a terminal, those of the
// group in front are told the terminal has hung up, and the terminal is nobody's. If nobody
// else has its second end open, that is its last close. If somebody has, the terminal is taken
// from them: their descriptors read nothing, write EIO and are no terminal to a request
// (ctty.c and ptyopen.c). The controller survives and can be paired with
// another opening of the same replica. Old descriptors remain revoked.
func (p *Process) leaveSession() {
	t := p.m.sessionTerminals[p.pid]
	if t == nil || p.sessionOf() != p.pid {
		return
	}
	p.m.signalFront(t, sigHangup)
	if t.pinned {
		t.pinned = false
		t.seconds--
	}
	if t.seconds == 0 {
		p.terminalLastClose(t)
		if t.firsts == 0 {
			p.m.terminals[t.number] = nil
		}
		p.terminalChanged(t)
		return
	}
	delete(p.m.sessionTerminals, p.pid)
	t.session, t.front = 0, 0
	for _, q := range p.m.procs {
		for _, f := range q.fds {
			if tf, ok := f.(*ttyFD); ok && tf.tty == t && !tf.first && !tf.own {
				tf.dead = true
			}
		}
	}
	t.seconds, t.revoked = 0, true
	t.async = false
	t.line, t.typed, t.lines, t.shown, t.until, t.echoed, t.literal = nil, nil, nil, nil, time.Time{}, 0, false
	t.quoted = nil
	t.erasing = false
	p.terminalChanged(t)
}

// ownDescriptor makes a descriptor of /dev/tty one of the terminal its user's session has now,
// which it is looked up as at each use; false where there is none (EIO to a read, a write and
// a request, as measured).
func (p *Process) ownDescriptor(f *ttyFD) bool {
	if f.own {
		if f.tty = p.ownTerminal(); f.tty == nil {
			return false
		}
	}
	return true
}

// /dev/tty is root's and anybody's to read and write, of kind 2
// and number 0, as measured on macOS 27.2.1.
func ownTerminalInfo() fileInfo {
	return devfsChar(ownTerminal, 0o666, Owner{}, 2<<24)
}

// PTY controllers share the clone node. Their device numbers distinguish
// the open instances. Replica ownership changes on grantpt. Majors 15 and
// 16 were measured on macOS 27.2.1 and were not measured on iOS.
func ptmxInfo(number int) fileInfo {
	return devfsChar(ptmxDevice, 0o666, Owner{GID: 4}, 15<<24|uint32(number))
}

func terminalInfo(t *terminal) fileInfo {
	return devfsChar(t.name(), 0o620, Owner{UID: t.owner, GID: 4}, 16<<24|uint32(t.number))
}

// waitTerminal has the running thread wait on a terminal with no end to the wait.
func (p *Process) waitTerminal(f *ttyFD) { p.wait(waitPipe, f.tty.id, time.Time{}, result{}) }
