package emulator

import (
	"cmp"
	"maps"
	"slices"
	"syscall"
	"time"
)

// A pipe is bytes in the kernel between two descriptors of one process: what is written to one
// end waits to be read from the other. A reader with nothing to read waits for a writer, and a
// writer with no room waits for a reader, each a thread off the engine until the other end has
// done its part or has gone. What a Mac's kernel does was measured with tests/kernel/io/pipes.c.

const (
	pipeSize    = 16384 // what a pipe holds to begin with (PIPE_SIZE), and
	pipeSizeBig = 65536 // largest allocation (see grow)
	pipeBuf     = 512   // PIPE_BUF: a write no larger goes in whole, or not at all

	modePipe = syscall.S_IFIFO | 0o660

	sigPipe   = 13
	sigIgnore = 1 // SIG_IGN, as a handler

	// File status flags, as fcntl reads and sets them.
	flagWriteOnly = 0x1
	flagNonblock  = 0x4
	flagAppend    = 0x8
	flagAsync     = 0x40
	flagWritten   = 0x10000 // it has been written through

	ioctlAvailable = 0x4004667F // FIONREAD
	ioctlNonblock  = 0x8004667E // FIONBIO
)

type pipe struct {
	id               uint64
	data             []byte
	size             int       // capacity reported by stat and kevent
	alloc            int       // current XNU buffer allocation, which may be smaller
	readers, writers int       // descriptors open at each end, a duplicate counting once
	made, written    time.Time // when, by the time of day; the first until it is written to
	read             time.Time // when it was last read; zero until then
	changes          uint64    // how often something has happened to it: written, read, or an end closed
	owner            [2]int32  // SIGIO recipients by end (read then write)
	async            [2]bool   // notification state per end, shared by FIFO opens
	// Of a named pipe (see fifos.go): the file that names it, and the file's mode.
	fifo          bool
	named         hostFile
	mode          uint16
	path          string // as it was opened by
	detached      []byte // stat of a FIFO after its last name was removed
	detachedAttrs map[string][]byte
	detachedACL   *acl // its access list, if it has one
	openEvt       bool // it is marked by F_CHECK_OPENEVT, until nobody has it open (see openevt.go)
	// ended is that its last writer has gone and nobody has been told so yet by a read or seen
	// another come: select then says it can be read (from the source, not measured).
	ended bool
}

// pipeOp is what a thread that waits on a pipe is in the middle of.
type pipeOp struct {
	f    fd
	into []stretch // of a read: where it goes, and
	room uint64    // how much there is room for in all
	data []byte    // of a write: what is still to go in, and
	done int64     // how much has
	// Of a socket send or receive, or a noncanonical terminal read:
	// who waits, and the progress or write wakeup at the last wait.
	timed *thread
	had   int
	// Of a socket's (see sockets.go): that it sends, and how it was asked to.
	sending     bool
	flags       uint64
	trailerAt   int64  // sendfile bytes before the pending trailer writev, zero when absent
	sendfileLen uint64 // non-zero for sendfile(2): user address of off_t *len out-parameter
	// Of an accept: that it is one, and where the address of who connected is wanted.
	accepting       bool
	address, length uint64
	connecting      bool // of a connect beyond the machine, which waits for the host (see outbound.go)
	// The fd being opened for a FIFO or used by a waiting socket
	// operation. Closing a duplicate is distinct from closing this fd.
	opening bool
	number  uint64
	trying  bool   // it waited and is being served now (see streamChanged)
	closing bool   // that it is the close of the second end, waiting for what was written to be read
	setting []byte // and of settings that wait to be set: what they are (with which request, in flags)
	// Of a message (sendmsg, recvmsg; see messages.go): the descriptors to go with what is
	// sent; where the receiver's message is described, and what came beside the bytes.
	// Of a datagram (see datagrams.go): the address sent to or received from and its flags.
	from       []byte
	named      bool
	marks      uint32
	list       *messageList // of a recvmsg_x that waits for its first message: the rest of them (see manymessages.go)
	files      []fd
	besideSize int // how much room what is beside the bytes takes in the socket
	message    uint64
	beside     []byte
	truncated  bool
}

type pipeWaiter interface {
	tryOp(p *Process, op *pipeOp) (int64, bool)
}

// The thread keeps its kernel stack during these waits. thread_info
// reports TH_STATE_WAITING without TH_FLAGS_SWAPPED (sockclose.c, udpspace.c).
func (op *pipeOp) keepsStack(id uint64) bool {
	if op == nil {
		return false
	}
	switch f := op.f.(type) {
	case *pipeFD:
		return f.pipe != nil && id == f.pipe.id
	case *socketFD:
		return op.socketIO() && id == f.sock.pair.id
	}
	return false
}

// pipeFD is an open end (or both ends, for a FIFO) of a pipe.
type pipeFD struct {
	refFD
	pipe *pipe
	both bool
}

func (pipeFD) watchable() bool                                { return true }
func (pipeFD) pread(*Process, uint64, uint64) ([]byte, int64) { return nil, -eSPIPE }
func (f *pipeFD) accessMode() uint64                          { return uint64(f.flags & 3) }
func (f *pipeFD) writing() bool                               { return f.flags&flagWriteOnly != 0 }
func (f *pipeFD) reads() bool                                 { return f.both || !f.writing() }
func (f *pipeFD) writes() bool                                { return f.both || f.writing() }
func (f *pipeFD) selectCheck(writing bool) (bool, bool)       { return true, f.pipeReady(writing) }
func (f *pipeFD) drop(p *Process)                             { p.pipeClosed(f) }
func (f *pipeFD) read(p *Process, a []uint64) int64 {
	return p.pipeRead(f, []stretch{{a[1], a[2]}})
}
func (f *pipeFD) readv(p *Process, into []stretch) (int64, bool) {
	return p.pipeRead(f, into), true
}
func (f *pipeFD) write(p *Process, a []uint64) int64 {
	if r, checked := streamWriteCheck(p, a, func() int64 {
		// A failed copyin must not look like a zero-byte FIFO write,
		// which would notify readers even on an empty socket.
		if f.pipe.fifo && f.writes() && f.pipe.readers != 0 {
			return -eFAULT
		}
		return p.pipeWrite(f, nil)
	}); checked {
		return r
	}
	return p.pipeWrite(f, p.read(a[1], a[2]))
}
func (f *pipeFD) writev(p *Process, iovAddr, iovcnt uint64) (int64, bool) {
	return p.pipeWrite(f, p.readIovecs(iovAddr, iovcnt)), true
}
func (pipeFD) pwrite(*Process, []uint64) int64 { return -eSPIPE }
func (f *pipeFD) fstat(p *Process) ([]byte, int64) {
	if f.pipe.fifo {
		return p.fifoStat(f)
	}
	return p.pipeStat(f), 0
}

const (
	pipeReadEnd = iota
	pipeWriteEnd
)

func (f *pipeFD) end() int {
	if f.writing() {
		return pipeWriteEnd
	}
	return pipeReadEnd
}

func (f *pipeFD) setAsync(on bool) {
	// fifo_ioctl forwards FIOASYNC to each socket this open uses. Its
	// file status flags, unlike the socket state, belong to this open.
	if f.reads() {
		f.pipe.async[pipeReadEnd] = on
	}
	if f.writes() {
		f.pipe.async[pipeWriteEnd] = on
	}
	f.flags &^= flagAsync
	if on {
		f.flags |= flagAsync
	}
}

func (f *pipeFD) fcntlSpecial(p *Process, cmd, arg uint64) (int64, bool) {
	switch cmd {
	case 4: // F_SETFL
		f.setAsync(arg&flagAsync != 0)
		arg &^= flagAsync
	case 5: // F_GETOWN negates TIOCGPGRP. Return the signed low word via bsd.
		if f.pipe.fifo {
			return -eOPNOTSUPP, true
		}
		return int64(uint32(-f.pipe.owner[f.end()])), true
	case 6: // F_SETOWN
		return f.setPipeOwner(p, int32(arg)), true
	}
	return p.pipeFcntl(&f.fdBase, f.both, cmd, arg)
}

// F_SETOWN and FIOSETOWN pass the signed owner directly for DTYPE_PIPE.
// For a FIFO (DTYPE_VNODE) XNU first translates a positive PID to a group,
// then the underlying local socket rejects TIOCSPGRP (fifoasync.c).
func (f *pipeFD) setPipeOwner(p *Process, owner int32) int64 {
	if f.pipe.fifo {
		if owner > 0 && p.m.process(uint32(owner)) == nil {
			return -eSRCH
		}
		return -eOPNOTSUPP
	}
	f.pipe.owner[f.end()] = owner
	return 0
}

const (
	ioctlSetOwner       = 0x8004667c // FIOSETOWN
	ioctlGetOwner       = 0x4004667b // FIOGETOWN
	ioctlSetSocketGroup = 0x80047308 // SIOCSPGRP
	ioctlGetSocketGroup = 0x40047309 // SIOCGPGRP
)

// sys_generic.c copies input words before dispatch, even when the
// descriptor will reject the operation. Output-only requests differ.
func (p *Process) badAsyncInput(cmd uint32, addr uint64) bool {
	switch cmd {
	case ioctlAsync, ioctlSetOwner, ioctlSetSocketGroup, ioctlSetFront:
		return !p.readableAll(addr, 4)
	}
	return false
}

func (f *pipeFD) ioctl(p *Process, a []uint64) int64 {
	if p.badAsyncInput(uint32(a[1]), a[2]) {
		return -eFAULT
	}
	switch uint32(a[1]) {
	case ioctlAsync:
		f.setAsync(p.u32(a[2]) != 0)
		return 0
	case ioctlSetOwner: // FIOSETOWN
		return f.setPipeOwner(p, int32(p.u32(a[2])))
	case ioctlSetFront: // TIOCSPGRP
		owner := int32(p.u32(a[2]))
		if f.pipe.fifo {
			return -eOPNOTSUPP
		}
		f.pipe.owner[f.end()] = owner
		return 0
	case ioctlGetFront: // TIOCGPGRP
		if f.pipe.fifo {
			return -eOPNOTSUPP
		}
		if !p.writes(a[2], le32(uint32(f.pipe.owner[f.end()]))) {
			return -eFAULT
		}
		return 0
	case ioctlGetOwner: // FIOGETOWN
		if f.pipe.fifo {
			return -eOPNOTSUPP
		}
		// sys_generic.c negates the owner in kernel storage but
		// skips the default branch's copyout (pipeasync.c).
		return 0
	case ioctlSetSocketGroup: // SIOCSPGRP
		if f.pipe.fifo {
			owner := int32(p.u32(a[2]))
			if f.reads() {
				f.pipe.owner[pipeReadEnd] = owner
			}
			if f.writes() {
				f.pipe.owner[pipeWriteEnd] = owner
			}
			return 0
		}
	case ioctlGetSocketGroup: // SIOCGPGRP
		if f.pipe.fifo {
			// fifo_ioctl visits the writer last for a read/write open.
			end := pipeReadEnd
			if f.writes() {
				end = pipeWriteEnd
			}
			if !p.writes(a[2], le32(uint32(f.pipe.owner[end]))) {
				return -eFAULT
			}
			return 0
		}
	case ioctlAvailable: // of its own end: nothing waits to be read from the end that is written
		var n uint32
		if f.reads() && !(f.pipe.fifo && f.both) { // of a named pipe opened both ways: none, as measured
			n = uint32(len(f.pipe.data))
		}
		p.write(a[2], le32(n))
		return 0
	case ioctlNonblock:
		f.setNonblock(p, a[2])
		return 0
	}
	return -eNOTTY
}
func (f *pipeFD) filtered(filter int16, asked kevent) (int64, bool, int64, bool) {
	q := f.pipe
	switch {
	case q.fifo && filter == filterRead: // of a named pipe: never ended, by the source
		return int64(len(q.data)), false, readLeast(filter, asked), true
	case q.fifo && filter == filterWrite:
		return int64(q.size - len(q.data)), false, 1, true
	case filter != filterRead && filter != filterWrite:
		return 0, false, 0, false
	case filter == filterRead && !f.reads(), filter == filterWrite && !f.writes():
		// XNU's filt_pipenotsup reports only EOF, even with bytes
		// buffered or NOTE_LOWAT set (tests/kernel/io/pipeends.c).
		return 0, q.readers == 0 || q.writers == 0, 1, true
	}
	least := int64(1)
	if filter == filterWrite {
		least = pipeBuf
	}
	if asked.fflags&noteLowWater != 0 {
		least = min(max(least, asked.data), int64(q.size))
	}
	if filter == filterRead {
		return int64(len(q.data)), q.writers == 0, least, true
	}
	if q.readers == 0 {
		return 0, true, least, true
	}
	return int64(q.size - len(q.data)), false, least, true
}

func (f *pipeFD) told(*Process, int16) uint64 { return f.pipe.changes }
func (f *pipeFD) polled(_ *Process, events uint16) (uint16, bool) {
	if events&pollVnode != 0 { // EVFILT_VNODE cannot attach to a pipe
		return pollInvalid, true
	}
	// Each end of a pipe answers for what it is for, and says that the other has gone only to
	// one who asked about that.
	q := f.pipe
	switch {
	case q.fifo:
		// A named pipe is said to be readable when something is in it and writable when there
		// is room, whichever way it was opened, and never ended, as measured of one with no
		// writer and of one that is full.
		var answer uint16
		if len(q.data) > 0 {
			answer |= events & pollReading
		}
		if q.size > len(q.data) {
			answer |= events & pollWriting
		}
		return answer, true
	case f.reads() && events&pollReading != 0:
		var answer uint16
		if len(q.data) > 0 || q.writers == 0 {
			answer = events & pollReading
		}
		if q.writers == 0 {
			answer |= pollHangup
		}
		return answer, true
	case f.writes() && events&pollWriting != 0:
		switch {
		case q.readers == 0:
			return pollHangup, true
		case q.size-len(q.data) >= pipeBuf:
			return events & pollWriting, true
		}
	}
	return 0, true
}
func (f *pipeFD) tryOp(p *Process, op *pipeOp) (int64, bool) {
	switch {
	case op.opening:
		return p.tryOpenFifo(op)
	case op.sending:
		return p.tryWrite(op)
	default:
		return p.tryRead(op)
	}
}

func (p *Process) readIovecs(iovAddr, iovcnt uint64) []byte {
	var all []byte
	for i := uint64(0); i < iovcnt; i++ {
		all = append(all, p.read(p.u64(iovAddr+16*i), p.u64(iovAddr+16*i+8))...)
	}
	return all
}

func streamWriteCheck(p *Process, a []uint64, check func() int64) (int64, bool) {
	if a[2] != 0 && !p.readableAll(a[1], a[2]) {
		// What cannot be written there at all is said before what was to be written is looked
		// for, as measured: the end of a pipe that is read from, a socket that is not
		// connected, one that takes no writes. Otherwise it is EFAULT.
		if r := check(); r < 0 && r != -eAGAIN {
			return r, true
		}
		return -eFAULT, true
	}
	return 0, false
}

// stretch is a piece of the guest's memory.
type stretch struct{ addr, size uint64 }

// put writes what was read to where a read wants it, after what it has been given already.
func (p *Process) put(op *pipeOp, data []byte) {
	if op.list != nil { // recvmsg_x copies out only after taking the batch.
		op.list.data, op.list.present = data, true
		return
	}
	skip := uint64(op.done)
	for _, s := range op.into {
		if skip >= s.size {
			skip -= s.size
			continue
		}
		n := min(s.size-skip, uint64(len(data)))
		p.write(s.addr+skip, data[:n])
		data, skip = data[n:], 0
		if len(data) == 0 {
			return
		}
	}
}

// streamChanged wakes waiters on the pipe or socket pair with the given id.

// fileChangedHost records a write or truncation to a host regular file so EV_CLEAR knotes re-arm
// and threads blocked in kevent on an empty file wake up, as measured on macOS 27.2.1.
func (m *Machine) fileChangedHost(host int) {
	if !m.fileWatched {
		return
	}
	var st syscall.Stat_t
	if syscall.Fstat(host, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return
	}
	if m.fileChanges == nil {
		m.fileChanges = map[hostFile]uint64{}
	}
	m.fileChanges[hostFileOf(&st)]++
	for _, owner := range m.procs {
		if !owner.exited {
			owner.serveKevents()
		}
	}
}

// selecting is a select that waits: the descriptors it asked about, and where to say which are
// ready.
type selecting struct {
	sets    [3]uint64 // to read, to write, and with something out of the ordinary; zero for none
	asked   [3][]byte
	stdinFD int // host fd >= 0 if waiting on readable host stdin, else -1
}

// An indefinite select with no descriptors is waiting only for a
// signal, like sigsuspend, even with non-null empty sets.
func (s *selecting) empty() bool {
	for _, mask := range s.asked {
		for _, b := range mask {
			if b != 0 {
				return false
			}
		}
	}
	return true
}

// sysPipe makes a pipe, and answers with its two descriptors in the two result registers.
func sysPipe(p *Process, a []uint64) int64 {
	return p.makePipe(0)
}

// sysPipe2 is pipe2(fds, flags) (syscall 148): as measured on macOS 27.2.1, takes flags in a[1]
// (valid bits: O_NONBLOCK, O_CLOEXEC, O_CLOFORK; any other bit is EINVAL) and returns the two
// descriptors in x0 and x1 just like pipe(2).
func sysPipe2(p *Process, a []uint64) int64 {
	flags := uint32(a[1])
	if flags&^(flagNonblock|oCloexec|oClofork) != 0 {
		return -eINVAL
	}
	return p.makePipe(flags)
}

func (p *Process) makePipe(flags uint32) int64 {
	if p.allocFD(p.allocFD(0)+1) >= p.fdLimit() {
		return -eMFILE
	}
	p.m.pipes++
	now := p.m.clock.wall()
	q := &pipe{id: p.m.pipes, size: pipeSize, alloc: pipeBuf, readers: 1, writers: 1, made: now, written: now}
	nb := flags & flagNonblock
	r := p.newFD(&pipeFD{refFD: refFD{fdBase: fdBase{flags: nb}, refs: 1}, pipe: q})
	w := p.newFD(&pipeFD{refFD: refFD{fdBase: fdBase{flags: flagWriteOnly | nb}, refs: 1}, pipe: q})
	if flags&oCloexec != 0 {
		p.cloexec[r], p.cloexec[w] = true, true
	}
	if flags&oClofork != 0 {
		p.noFork(r, true)
		p.noFork(w, true)
	}
	p.setX(1, w)
	return int64(r)
}

// pipeselwakeup signals the owner of the affected pipe end.
func (p *Process) pipeSignal(q *pipe, end int) {
	if q.async[end] {
		p.signalIO(q.owner[end])
	}
}

// SIGIO recipients are looked up at wakeup, so a process changing its
// group also changes which notifications it receives (pipeowners.c).
// limit(ios-unmeasured): Guest pipe, FIFO and socket SIGIO delivery uses macOS measurements on iOS.
func (p *Process) signalIO(owner int32) {
	// limit(unmeasured): XNU kern_sig.c reports the sender's real UID for SIGIO. Native tests used matching real and effective UIDs.
	p.m.signalIO(owner, p.pid, p.ids().ruid)
}

// Socket operations run on the caller's behalf. Loopback packet
// processing runs in the kernel and supplies PID and UID zero.
func (m *Machine) signalIO(owner int32, pid, uid uint32) {
	if owner == 0 || m.closing {
		return
	}
	s := pendingSignal{sig: sigIO, status: sigIO, pid: pid, uid: uid}
	if owner > 0 {
		if recipient := m.process(uint32(owner)); recipient != nil {
			recipient.sendSignal(s)
		}
	} else {
		for _, recipient := range m.inGroup(uint32(-owner)) {
			recipient.sendSignal(s)
		}
	}
}

// pipeClosed is the last descriptor of one end of a pipe closing, which those who wait on the
// other are told.
func (p *Process) pipeClosed(f *pipeFD) {
	if f.refs--; f.refs > 0 {
		return // a duplicate is still open, or another process's
	}
	if f.writes() {
		if f.pipe.writers--; f.pipe.writers == 0 {
			f.pipe.ended = true
		}
	}
	if f.reads() {
		f.pipe.readers--
	}
	if q := f.pipe; q.fifo {
		last := q.readers == 0 && q.writers == 0
		if last {
			// A new open should find a fresh socket pair and no buffered data.
			q.data, q.openEvt = nil, false
			if p.m.fifoPipes[q.named] == q {
				delete(p.m.fifoPipes, q.named)
			}
		}
		// fifo_close marks the opposite socket unable to send or receive
		// at the last reader or writer. Final teardown wakes both.
		if last || f.reads() && q.readers == 0 {
			p.pipeSignal(q, pipeWriteEnd)
		}
		if last || f.writes() && q.writers == 0 {
			p.pipeSignal(q, pipeReadEnd)
		}
	} else {
		// pipeclose wakes the closing end first, then any surviving peer.
		end := f.end()
		p.pipeSignal(f.pipe, end)
		f.pipe.async[end] = false
		p.pipeSignal(f.pipe, 1-end)
	}
	p.pipeChanged(f.pipe)
}

// pipeRead reads from a pipe: what is there, up to what was asked for. With nothing there it is
// the end if no writer is left, and otherwise a wait, or for a descriptor that does not wait an
// error.
func (p *Process) pipeRead(f *pipeFD, into []stretch) int64 {
	if !f.reads() {
		return -eBADF
	}
	op := &pipeOp{f: f, into: into}
	for _, s := range into {
		op.room += s.size
	}
	if op.room == 0 {
		if !f.pipe.fifo && len(f.pipe.data) < f.pipe.alloc {
			p.pipeSignal(f.pipe, pipeWriteEnd)
		}
		return 0
	}
	if r, ok := p.tryRead(op); ok {
		return r
	}
	if f.flags&flagNonblock != 0 {
		if !f.pipe.fifo {
			p.pipeSignal(f.pipe, pipeWriteEnd)
		}
		return -eAGAIN
	}
	p.current.pipeOp = op
	p.wait(waitPipe, f.pipe.id, time.Time{}, result{})
	return 0
}

func (p *Process) tryRead(op *pipeOp) (int64, bool) {
	q := op.f.(*pipeFD).pipe
	n := min(uint64(len(q.data)), op.room)
	switch {
	case n > 0:
		p.put(op, q.data[:n])
		q.data = q.data[n:]
		q.read = p.m.clock.wall()
		p.pipeSignal(q, pipeWriteEnd)
		p.pipeChanged(q)
		return int64(n), true
	case q.writers == 0:
		q.ended = false // the end has been told
		return 0, true
	}
	return 0, false
}

// pipeWrite writes to a pipe: all of it, waiting for room as often as it takes, or for a
// descriptor that does not wait as much as there is room for. With no reader left it is an
// error, and a signal.
func (p *Process) pipeWrite(f *pipeFD, data []byte) int64 {
	if !f.writes() {
		return -eBADF
	}
	op := &pipeOp{f: f, data: data, sending: true}
	if r, ok := p.tryWrite(op); ok {
		return r
	}
	if f.flags&flagNonblock != 0 {
		if op.done > 0 {
			return op.done
		}
		return -eAGAIN
	}
	p.current.pipeOp = op
	p.wait(waitPipe, f.pipe.id, time.Time{}, result{})
	return 0
}

// XNU's choose_pipespace takes the next strictly larger block, but
// only when the write exceeds the allocation. Thus a single 16 KiB write
// grows the pipe to 64 KiB, while two 8 KiB writes fit in 16 KiB (pipeends.c).
func (q *pipe) grow(need int) {
	if need <= q.alloc || q.size == pipeSizeBig {
		return
	}
	q.alloc = pipeBuf
	for q.alloc <= need && q.alloc < pipeSize {
		q.alloc *= 2
	}
	if q.alloc <= need {
		q.alloc = pipeSizeBig
	}
	q.size = max(pipeSize, q.alloc)
}

// tryWrite puts in what there is room for, and says whether that is the end of the write.
func (p *Process) tryWrite(op *pipeOp) (int64, bool) {
	f := op.f.(*pipeFD)
	q := f.pipe
	if q.readers == 0 {
		return p.brokenPipe(f, false), true
	}
	if len(op.data) == 0 {
		if q.fifo || len(q.data) != 0 {
			p.pipeSignal(q, pipeReadEnd)
		}
		return op.done, true
	}
	if q.fifo {
		// A named pipe holds what it holds and no more, and takes part of what is written
		// only where there is room for 512 bytes, as measured.
		if space := q.size - len(q.data); space == 0 || space < len(op.data) && space < pipeBuf {
			return 0, false
		}
	} else {
		q.grow(len(q.data) + len(op.data))
	}
	n := min(q.size-len(q.data), len(op.data))
	if n == 0 || len(op.data) <= pipeBuf && n < len(op.data) {
		if !op.trying && len(q.data) != 0 {
			p.pipeSignal(q, pipeReadEnd)
		}
		return 0, false
	}
	q.data = append(q.data, op.data[:n]...)
	op.data, op.done = op.data[n:], op.done+int64(n)
	f.flags |= flagWritten
	q.written = p.m.clock.wall()
	p.pipeSignal(q, pipeReadEnd)
	p.pipeChanged(q)
	return op.done, len(op.data) == 0
}

// brokenPipe is a write to a pipe nobody reads: an error, and before it SIGPIPE, unless the
// descriptor asked for none or the process ignores it. The signal ends a process that has not
// said what to do with it. One that has a handler for it, which nothing here would run, is not
// implemented.
func (p *Process) brokenPipe(f fd, quiet bool) int64 {
	if !f.base().noSigpipe && !quiet {
		p.sendSignal(pendingSignal{sig: sigPipe, status: sigPipe, pid: p.pid, uid: p.uid, to: p.current})
	}
	return -ePIPE
}

// Process exit and exec unwind other threads before closing descriptors
// (kern_exit.c, sockclose.c). In particular, a blocked read no longer
// holds a fileproc and cannot drain a socket shared with the parent.
func (p *Process) abandonIO() {
	var files []fd
	for _, t := range p.threads {
		if op := t.pipeOp; op != nil {
			files = append(files, op.files...)
			op.files = nil
		}
		t.pipeOp, t.polling, t.selecting = nil, nil, nil
	}
	for _, file := range files {
		p.dropFD(file)
	}
}

// pipeChanged gives the threads that wait on a pipe what they waited for, if it is there now,
// and the threads in select their answer: of every process, as a pipe's ends may be in two.
func (p *Process) pipeChanged(q *pipe) {
	q.changes++
	p.m.streamChanged(q.id)
}

// streamChanged does that for the pipe or the pair of sockets with a number.
func (m *Machine) streamChanged(id uint64) {
	if m.closing {
		return
	}
	if m.held != nil { // a list of datagrams is being sent: who waits is told once all are there
		if !containsU64(*m.held, id) {
			*m.held = append(*m.held, id)
		}
		return
	}
	for _, owner := range m.procs {
		if owner.exited {
			continue
		}
		for _, t := range owner.waiters(waitPipe, id) {
			op := t.pipeOp
			if t.state != waiting || op == nil || op.trying {
				// Served meanwhile, by what an earlier one's turn set off; or being served
				// now, what it took having brought the rest here again: it is given what
				// it asked for once.
				continue
			}
			waiter, ok := op.f.(pipeWaiter)
			if !ok {
				continue
			}
			op.trying = true
			var notify func()
			if op.list != nil {
				notify = m.holdSocketChanges()
			}
			r, done := owner.tryPipeOp(waiter, op)
			if done {
				t.pipeOp = nil
				if op.list != nil {
					r = owner.receivedList(op, r)
				}
				if op.sendfileLen != 0 {
					r = owner.finishSendfile(op, r)
				}
				t.answer = &result{x0: uint64(max(r, -r)), carry: r < 0}
				t.wake()
			}
			if notify != nil {
				notify()
			}
			op.trying = false
		}
		for _, t := range owner.waiters(waitSelect, 0) {
			if t.state == waiting && t.polling != nil {
				owner.wakePoll(t)
				continue
			}
			if t.state != waiting || t.selecting == nil {
				continue
			}
			if n := owner.selected(t.selecting, false); n != 0 {
				t.endSelect()
				t.answer = &result{x0: uint64(max(n, -n)), carry: n < 0}
				t.wake()
			}
		}
	}
}

// tryPipeOp runs a deferred pipe/socket operation with memory-protection checking enabled,
// converting a fault on the waiter's buffer into EFAULT.
func (p *Process) tryPipeOp(w pipeWaiter, op *pipeOp) (r int64, ok bool) {
	prev := p.checkProt
	p.checkProt = true
	defer func() {
		p.checkProt = prev
		if rec := recover(); rec != nil {
			if _, isFault := rec.(fault); !isFault {
				panic(rec)
			}
			r, ok = -eFAULT, true
		}
	}()
	return w.tryOp(p, op)
}

// pipeReady says whether a pipe can be read, or written, without waiting, as select has it.
func (f *pipeFD) pipeReady(writing bool) bool {
	q := f.pipe
	if q.fifo { // a named pipe answers for itself, whichever way the descriptor was opened: from the source
		if writing {
			return q.size-len(q.data) >= pipeBuf
		}
		return len(q.data) > 0 || q.ended
	}
	switch {
	case !writing && f.reads():
		return len(q.data) > 0 || q.writers == 0
	case !writing:
		return q.readers == 0
	case !f.writes():
		return true
	}
	return q.readers == 0 || q.size-len(q.data) >= pipeBuf
}

// pipeStat is the struct stat64 of either end of a pipe.
func (p *Process) pipeStat(f *pipeFD) []byte {
	q := f.pipe
	b := make([]byte, 144)
	le.PutUint16(b[4:], modePipe)
	if q.fifo { // the file's own mode, and nothing said to be in it, as measured
		le.PutUint16(b[4:], syscall.S_IFIFO|q.mode)
		le.PutUint32(b[112:], uint32(q.size))
		return b
	}
	// Its number is one the kernel makes up for each end, differently every time.
	le.PutUint64(b[8:], 0x9E3779B97F4A7C15*(2*q.id+uint64(f.flags&flagWriteOnly)))
	le.PutUint32(b[16:], p.uid)
	le.PutUint32(b[20:], p.gid)
	accessed := q.made
	if !f.writing() && !q.read.IsZero() {
		accessed = q.read
	}
	for at, when := range map[int]time.Time{32: accessed, 48: q.written, 64: q.written} {
		le.PutUint64(b[at:], uint64(when.Unix()))
		le.PutUint64(b[at+8:], uint64(when.Nanosecond()))
	}
	le.PutUint64(b[96:], uint64(len(q.data)))
	le.PutUint64(b[104:], uint64((len(q.data)+q.size-1)/q.size))
	le.PutUint32(b[112:], uint32(q.size))
	return b
}

// pipeFcntl handles F_GETFL, F_SETFL, F_SETNOSIGPIPE, and F_GETNOSIGPIPE on streams and terminals.
func (p *Process) pipeFcntl(b *fdBase, both bool, cmd, arg uint64) (int64, bool) {
	const getFlags, setFlags, setNoSigpipe, getNoSigpipe = 3, 4, 73, 74
	switch cmd {
	case getFlags:
		if both { // opened to read and to write
			return int64(b.flags | 2), true
		}
		return int64(b.flags), true
	case setFlags:
		if arg&flagAsync != 0 {
			p.unimplemented("O_ASYNC on an unsupported descriptor", nil)
			return -eINVAL, true
		}
		const settable = flagNonblock | flagAppend
		b.flags = b.flags&^settable | uint32(arg)&settable
		return 0, true
	case setNoSigpipe:
		b.noSigpipe = int32(arg) != 0
		return 0, true
	case getNoSigpipe:
		return int64(truth(b.noSigpipe)), true
	}
	return 0, false
}

// sysIoctl dispatches ioctl requests to the descriptor.
func sysIoctl(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	return f.ioctl(p, a)
}

// select and pselect use the same descriptor sets, but validate different
// time structures before reading the masks (sys_generic.c, selectclose.c).
func sysSelect(p *Process, a []uint64) int64 {
	var timeout time.Duration
	if at := a[4]; at != 0 {
		tv := p.read(at, 16)
		sec, usec := le.Uint64(tv), le.Uint32(tv[8:])
		if sec > 100000000 || usec >= 1000000 {
			return -eINVAL
		}
		timeout = relative(sec, uint64(usec)*1000)
	}
	return p.selectPipes(a, timeout)
}

func sysPselect(p *Process, a []uint64) int64 {
	var timeout time.Duration
	if at := a[4]; at != 0 {
		sec, nsec := p.u64(at), p.u64(at+8)
		if sec > 1<<31-1 || nsec > uint64(time.Second) {
			return -eINVAL
		}
		timeout = relative(sec, nsec)
	}
	if a[5] == 0 {
		return p.selectPipes(a, timeout)
	}
	// Copy the mask before the descriptor sets. Only a call that
	// sleeps can be interrupted by a newly unblocked pending signal.
	mask := p.u32(a[5])
	r := p.selectPipes(a, timeout)
	if p.current.state == waiting {
		p.waitWithMask(mask)
	}
	return r
}

func (p *Process) selectPipes(a []uint64, timeout time.Duration) int64 {
	if int32(a[0]) < 0 {
		return -eINVAL
	}
	s := &selecting{sets: [3]uint64{a[1], a[2], a[3]}, stdinFD: -1}
	// select_internal caps nd at the allocated table, and copies
	// whole 32-bit words. Bits above nd do not participate in selcount.
	if p.fdRoom == fdRoomUnknown && a[0] > fdRoomAtFirst && s.sets != [3]uint64{} {
		p.unimplemented("select needs the descriptor table size missing from an older snapshot", a)
		return -eNOSYS
	}
	nd := min(uint64(uint32(a[0])), uint64(p.fdRoom))
	size := align(nd, 32) / 8
	for i, set := range s.sets {
		if set == 0 || size == 0 {
			continue
		}
		mask := p.read(set, size)
		if rem := nd % 32; rem != 0 {
			last := mask[size-4:]
			le.PutUint32(last, le.Uint32(last)&(1<<rem-1))
		}
		s.asked[i] = mask
	}
	for i, mask := range s.asked {
		for n := range uint64(len(mask) * 8) {
			if mask[n/8]>>(n%8)&1 == 0 {
				continue
			}
			switch f := p.fds[n].(type) {
			case nil:
				return -eBADF
			case *fseWatcher, *fseDeviceFD:
				if i != 0 {
					p.unimplemented("select of /dev/fsevents or a watcher of the files' changes for anything but reading", a)
					return -eNOSYS
				}
			case *stdioFile:
				if i == 0 && f.isWaitableHostStdin() {
					s.stdinFD = f.host
					p.m.stdinWatched = true
				}
			}
		}
	}
	now := a[4] != 0 && timeout == 0
	if n := p.selected(s, now); n != 0 || now {
		return n
	}
	p.current.selecting = s
	p.wait(waitSelect, 0, p.after(timeout), result{})
	return 0
}

// selscan works on a private copy. Only success (including a timeout)
// copies out, and all three copyouts run even if one faults.
func (p *Process) selected(s *selecting, now bool) int64 {
	var out [3][]byte
	var count int64
	for i, asked := range s.asked {
		out[i] = make([]byte, len(asked))
		for n := range uint64(len(asked) * 8) {
			if asked[n/8]>>(n%8)&1 == 0 {
				continue
			}
			f := p.fds[n]
			if f == nil {
				return -eBADF
			}
			if i == 2 {
				sf, ok := f.(*socketFD)
				if !ok {
					continue
				}
				sf.sock.selecting[0] = !sf.sock.tcpProto().marked()
				if sf.sock.selecting[0] {
					continue
				}
			} else if _, ready := f.selectCheck(i == 1); !ready {
				continue
			}
			out[i][n/8] |= 1 << (n % 8)
			count++
		}
	}
	if (count > 0 || now) && !p.copySelect(s, out) {
		return -eFAULT
	}
	return count
}

func (p *Process) copySelect(s *selecting, out [3][]byte) bool {
	prev := p.checkProt
	p.checkProt = true
	defer func() { p.checkProt = prev }()
	ok := true
	for i, set := range s.sets {
		if set != 0 && !p.writes(set, out[i]) {
			ok = false
		}
	}
	return ok
}

// On EINTR postsig saves the original mask in the signal context.
// For every other continuation selprocess restores it itself.
func (t *thread) endSelect() {
	t.selecting = nil
	t.restoreWaitMask()
}

func (p *Process) selectTimeout(t *thread) result {
	s := t.selecting
	t.endSelect()
	for _, mask := range s.asked {
		clear(mask)
	}
	if !p.copySelect(s, s.asked) {
		return result{x0: eFAULT, carry: true}
	}
	return result{}
}

// selcount retains a fileproc until the wait ends. fp_drain wakes
// select with EBADF, even on dup2 of a different descriptor referring
// to the same open file. poll has only temporary knotes, dropped by
// knote_fdclose. It must not notice reuse of the descriptor number.
func (p *Process) closeSelect(n uint64) (held bool) {
	for _, t := range p.waiters(waitSelect, 0) {
		if t.state != waiting || t.kind != waitSelect {
			continue
		}
		if w := t.polling; w != nil {
			for b := w.entries; len(b) >= 8; b = b[8:] {
				if uint64(le.Uint32(b)) == n && w.events(b) != 0 {
					if w.closed == nil {
						w.closed = make(map[uint64]bool)
					}
					w.closed[n] = true
					delete(w.vnodes, n)
					p.wakePoll(t)
					break
				}
			}
		} else if s := t.selecting; s != nil {
			for _, mask := range s.asked {
				if n/8 < uint64(len(mask)) && mask[n/8]>>(n%8)&1 != 0 {
					held = true
					t.endSelect()
					t.answer = &result{x0: eBADF, carry: true}
					t.wake()
					break
				}
			}
		}
	}
	return held
}

// pipeWatch names a kqueue's interest in reading or in writing an end of a pipe, which is kept
// as the event that asked for it.
type pipeWatch struct {
	filter       int16
	ident, udata uint64
}

const (
	filterSock = -13 // EVFILT_SOCK

	noteConnReset    = 0x0001
	noteReadClosed   = 0x0002
	noteWriteClosed  = 0x0004
	noteConnected    = 0x0800
	noteDisconnected = 0x1000
)

// changePipe takes a change to a kqueue's interest in a descriptor; false if it is no pipe's.
func (p *Process) changePipe(q *kqueue, c kevent) bool {
	key := pipeWatch{c.filter, c.ident, c.udata}
	w, ok := q.pipes[key]
	f := p.fds[c.ident]
	// A note taken away or disabled takes its event that was not yet delivered with it, as
	// xnu's knote_drop and knote_disable dequeue it (from the source).
	dropReady := func() {
		q.ready = slices.DeleteFunc(q.ready, func(e kevent) bool {
			return e.filter == c.filter && e.ident == c.ident && e.udata == c.udata
		})
	}
	switch {
	case c.flags&evDelete != 0 && ok:
		delete(q.pipes, key)
		dropReady()
	case ok && c.flags&evAdd == 0 && c.flags&evEnable != 0:
		if pf, pipe := f.(*pipeFD); pipe && !pf.pipe.fifo {
			w.pipeGeneration = 0
			w.fflags, w.data = c.fflags, c.data
		}
		w.flags &^= evDisable
		q.pipes[key] = w
	case ok && c.flags&evAdd == 0 && c.flags&evDisable != 0:
		w.flags |= evDisable
		q.pipes[key] = w
		dropReady()
	case f == nil || !f.watchable():
		return ok
	case c.filter == filterSock && !hasSockEvents(f):
		return ok
	case c.flags&evAdd != 0:
		if pf, pipe := f.(*pipeFD); !pipe || pf.pipe.fifo {
			c.ext[0] = 0
		}
		q.pipes[key] = c
		if _, ok := f.(*stdioFile); ok {
			p.m.stdinWatched = true
		}
		if f.isRegularFile() {
			p.m.fileWatched = true
		}
	}
	return true
}

func hasSockEvents(f fd) bool {
	sf, ok := f.(*socketFD)
	if !ok {
		return false
	}
	_, _, _, ok = sf.sock.proto.sockEvents(sf.sock)
	return ok
}

// watchedPipes makes an event of every end of a pipe a kqueue watches that can be read, or
// written: with how much there is to read, or room to write, and whether the other end has gone.
func (p *Process) watchedPipes(q *kqueue) {
	if len(q.pipes) == 0 {
		return
	}
	keys := slices.SortedFunc(maps.Keys(q.pipes), func(a, b pipeWatch) int {
		return cmp.Or(cmp.Compare(a.ident, b.ident), cmp.Compare(b.filter, a.filter), cmp.Compare(a.udata, b.udata))
	})
	for _, key := range keys {
		w := q.pipes[key]
		f := p.fds[key.ident]
		if f == nil || !f.watchable() { // closed since: what watched it went with it
			delete(q.pipes, key)
			continue
		}
		if w.flags&evDisable != 0 || slices.ContainsFunc(q.ready, func(e kevent) bool { return e.filter == key.filter && e.ident == key.ident && e.udata == key.udata }) {
			continue
		}
		event := w
		event.flags &^= evAdd | evEnable | evVanished // what was asked for, not what happened
		event.fflags = 0
		if key.filter == filterSock {
			sf, ok := f.(*socketFD)
			if !ok {
				delete(q.pipes, key)
				continue
			}
			bits, eof, data, ok := sf.sock.proto.sockEvents(sf.sock)
			if !ok {
				delete(q.pipes, key)
				continue
			}
			mask := w.fflags
			if mask == 0 {
				mask = ^uint32(0)
			}
			matched := bits & mask
			prev := uint32(w.ext[0])
			newly := matched &^ prev
			if newly == 0 {
				continue
			}
			w.ext[0] = uint64(prev | newly)
			q.pipes[key] = w
			event.fflags = newly
			event.data = data
			if eof {
				event.flags |= evEOF
			}
			q.ready = append(q.ready, event)
			switch {
			case w.flags&evOneshot != 0:
				delete(q.pipes, key)
			case w.flags&evDispatch != 0:
				w.flags |= evDisable
				q.pipes[key] = w
			}
			continue
		}
		data, ended, least, applies := f.filtered(key.filter, w)
		if !applies {
			p.unimplemented("a workqueue descriptor with no readiness filter", []uint64{key.ident, uint64(key.filter)})
			delete(q.pipes, key)
			continue
		}
		if event.data = data; ended {
			event.flags |= evEOF
			if sf, ok := f.(*socketFD); ok {
				event.fflags |= sf.sock.proto.wrong()
			}
		} else if data < least {
			continue
		}
		if pf, pipe := f.(*pipeFD); pipe && !pf.pipe.fifo && w.flags&evClear != 0 {
			// As for a user kqueue, only a new change can rearm an
			// edge, including EOF. Keep the generation private.
			generation := pf.pipe.changes + 1
			if w.pipeGeneration == generation {
				continue
			}
			w.pipeGeneration = generation
			event.pipeGeneration = 0
			q.pipes[key] = w
		}
		q.ready = append(q.ready, event)
		switch {
		case w.flags&evOneshot != 0:
			delete(q.pipes, key)
		case w.flags&evDispatch != 0:
			w.flags |= evDisable
			q.pipes[key] = w
		}
	}
}

// What poll asks of a descriptor, and answers.
const (
	pollIn      = 0x1
	pollPri     = 0x2
	pollOut     = 0x4 // POLLWRNORM is the same
	pollHangup  = 0x10
	pollInvalid = 0x20
	pollRdNorm  = 0x40
	pollRdBand  = 0x80
	pollWrBand  = 0x100
	pollExtend  = 0x200
	pollAttrib  = 0x400
	pollNlink   = 0x800
	pollWrite   = 0x1000
	pollVnode   = pollExtend | pollAttrib | pollNlink | pollWrite

	pollReading = pollIn | pollPri | pollRdNorm | pollRdBand
	pollWriting = pollOut | pollWrBand
)

// polled is what poll answers of one descriptor, for the events it was asked about; false if
// nothing here says when the descriptor can be read or written (e.g. a non-waitable host fd).
func (p *Process) polled(n int32, events uint16) (uint16, bool) {
	f := p.fds[uint64(n)]
	if f == nil || f.isDirectory() && events&(pollReading|pollWriting|pollHangup) != 0 {
		return pollInvalid, true
	}
	if events&pollVnode != 0 && noVnode(f) {
		return pollInvalid, true
	}
	if events&(pollReading|pollWriting|pollHangup) == 0 {
		return 0, true
	}
	if events&pollHangup != 0 && events&pollReading == 0 {
		// POLLHUP registers a read filter even without POLLIN.
		answer, known := f.polled(p, events&^pollHangup|pollIn)
		return answer &^ pollIn, known
	}
	return f.polled(p, events&^pollHangup)
}

// polling is a poll that waits: for which descriptors, and where to answer.
type polling struct {
	closed           map[uint64]bool // one-shot watches detached while asleep
	stdinHangupSpent bool
	fds              uint64
	vnodes           map[uint64]*vnodeWatch
	entries          []byte        // private pollfd array, copied out only on success
	stdinFD          int           // host fd >= 0 if waiting on readable host stdin, else -1
	hasKQ            bool          // at least one polled descriptor is a user kqueue
	kqs              []*userKqueue // user kqueues being polled (for waking on inner timer deadlines)
}

// poll_nocancel translates the four file events to a one-shot vnode
// filter. poll_callback translates only the requested flags back.
func (p *Process) pollFileEvents(w *polling, n uint64, events uint16) uint16 {
	masks := [...]struct {
		poll uint16
		note uint32
	}{
		{pollExtend, noteExtend}, {pollAttrib, noteAttrib},
		{pollNlink, noteLink}, {pollWrite, noteWrite},
	}
	watch := w.vnodes[n]
	if watch == nil {
		c := kevent{ident: n, filter: filterVnode}
		for _, m := range masks {
			if events&m.poll != 0 {
				c.fflags |= m.note
			}
		}
		var errno int64
		watch, errno = p.watchVnode(c)
		if errno != 0 {
			return pollInvalid
		}
		if w.vnodes == nil {
			w.vnodes = make(map[uint64]*vnodeWatch)
		}
		w.vnodes[n] = watch
	}
	var answer uint16
	for _, m := range masks {
		if watch.got&m.note != 0 {
			answer |= events & m.poll
		}
	}
	// A growing ftruncate wakes the one-shot filter on extension
	// before the attribute notification (pollcopy.c).
	if answer&pollExtend != 0 {
		answer &^= pollAttrib
	}
	return answer
}

func (w *polling) events(entry []byte) uint16 {
	if w.closed[uint64(le.Uint32(entry))] {
		return 0
	}
	return le.Uint16(entry[4:])
}

// pollAll answers a poll's descriptors, and returns how many have something to say; false if
// one of them is of a kind nothing here answers for.
func (p *Process) pollAll(w *polling) (count int64, known bool) {
	known = true
	w.stdinFD = -1
	w.hasKQ = false
	w.kqs = w.kqs[:0]
	out := w.entries
	// kevent_register updates the existing knote's udata (array index)
	// on a duplicate fd/filter. Failed registrations still report POLLNVAL
	// individually. Walk backwards to find each filter's final owner.
	seen := make(map[int32]uint16)
	for i := len(out)/8 - 1; i >= 0; i-- {
		fdNum := int32(le.Uint32(out[8*i:]))
		events := w.events(out[8*i:])
		if fdNum >= 0 && len(out) > 8 {
			events &^= seen[fdNum]
		}
		if fdNum < 0 || events&(pollReading|pollWriting|pollHangup|pollVnode) == 0 {
			le.PutUint16(out[8*i+6:], 0)
			continue
		}
		switch f := p.fds[uint64(fdNum)].(type) {
		case *fseDeviceFD:
			p.unimplemented("poll of /dev/fsevents, or of a watcher of the files' changes for anything but reading", nil)
		case *fseWatcher:
			if events&^pollReading != 0 {
				p.unimplemented("poll of /dev/fsevents, or of a watcher of the files' changes for anything but reading", nil)
			}
		case *userKqueue:
			w.hasKQ = true
			if !slices.Contains(w.kqs, f) {
				w.kqs = append(w.kqs, f)
			}
		}
		answer, ok := p.pollEntry(w, fdNum, events)
		if answer&pollInvalid == 0 && events&pollVnode != 0 {
			answer |= p.pollFileEvents(w, uint64(fdNum), events)
			seen[fdNum] |= pollVnode
		}
		known = known && ok
		if answer&pollInvalid == 0 && len(out) > 8 {
			if events&(pollReading|pollHangup) != 0 {
				seen[fdNum] |= pollReading | pollHangup
			}
			if events&pollWriting != 0 {
				seen[fdNum] |= pollWriting
			}
		}
		le.PutUint16(out[8*i+6:], answer)
		if answer != 0 {
			count++
		}
	}
	return count, known
}

// poll_nocancel in sys_generic.c copies out the entire array, even on
// timeout. An interrupted wait instead leaves the caller's memory alone.
func (p *Process) finishPoll(t *thread, count int64) result {
	w := t.polling
	t.polling = nil
	// A deadline or another process may complete the wait outside p.call.
	prev := p.checkProt
	p.checkProt = true
	defer func() { p.checkProt = prev }()
	if !p.writes(w.fds, w.entries) {
		return result{x0: eFAULT, carry: true}
	}
	return result{x0: uint64(count)}
}

func (p *Process) wakePoll(t *thread) bool {
	n, _ := p.pollAll(t.polling)
	if n == 0 {
		return false
	}
	answer := p.finishPoll(t, n)
	t.answer = &answer
	t.wake()
	return true
}

func sysPoll(p *Process, a []uint64) int64 {
	n := uint64(uint32(a[1]))
	// XNU allows root up to FD_SETSIZE even with a smaller soft limit.
	if n > maxFD || n > p.fdLimit() && (p.uid != 0 || n > 1024) {
		return -eINVAL
	}
	w := &polling{fds: a[0], entries: p.read(a[0], n*8)}
	count, known := p.pollAll(w)
	timeout := int32(a[2])
	if count == 0 && timeout == 0 {
		// Nothing is ready and it will not wait: a program that asks again and again until
		// something is (rsync, of what its other half sends) has to let the others run, as no
		// thread is taken off the CPU here and a Mac's would have been by then.
		p.yield = p.yield || p.contended()
	}
	if count > 0 || timeout == 0 {
		p.write(w.fds, w.entries)
		return count
	}
	if !known {
		p.unimplemented("poll that waits for a descriptor that is no pipe's and no file's", a)
		return -eNOSYS
	}
	var deadline time.Time
	if timeout > 0 {
		deadline = p.m.clock.now().Add(time.Duration(timeout) * time.Millisecond)
	}
	p.current.polling = w
	p.wait(waitSelect, 0, deadline, result{})
	return 0
}
