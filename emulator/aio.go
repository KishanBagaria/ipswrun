package emulator

import (
	"math"
	"slices"
	"time"
)

// What a process asks to be read, written or synced behind its back (aio_read[v], aio_write[v],
// aio_fsync, lio_listio) and then asks after (aio_error, aio_return, aio_suspend, aio_cancel),
// from the kernel's bsd/kern/kern_aio.c and measured on macOS 27.2.1 (tests/kernel/files/aio.c).
//
// A kernel hands each to a thread of its own and the process goes on; here each is done as it is
// asked, before the call returns, which a kernel's thread may also have done by then: only files
// may be asked of (a pipe or a socket is ESPIPE), and a file does not keep its reader waiting.
// So one asked is at once one done, there is none to cancel, and nobody waits for one that is
// still going.
//
// A completion stays until aio_return or the kevent takes it. Closing the queue or deleting
// its note leaves the request outstanding (filt_aiodetach, unlike filt_aioprocess, does not
// remove it). Its control block cannot be reused (EAGAIN, aioreap.c) before exec or exit.
// A process has 256 at most. A copy of the process (fork) has none of them.
// limit(diverge): asynchronous I/O (aio_read[v], aio_write[v], aio_fsync, lio_listio) is done before the call returns, so aio_error never says EINPROGRESS and its signal comes before the call returns.
type aioEntry struct {
	cb       uint64 // where the process has its control block, which is its name
	fd       int32
	byEvent  bool  // only a kevent can collect this request
	err, ret int64 // what aio_error and aio_return say of it
}

const (
	aiocbSize  = 80 // struct aiocb
	aioProcMax = 256
	aioMax     = 1024 // kern.aiomax on macOS 27.2.1
	aioListMax = 32   // the most lio_listio takes, as measured (AIO_LISTIO_MAX is 16)

	aioRead = iota
	aioWrite
	aioReadv
	aioWritev
	aioFsync
	aioList // as its aio_lio_opcode says

	lioNop, lioRead, lioWrite, lioReadv, lioWritev = 0, 1, 2, 3, 4
	lioNowait, lioWait                             = 1, 2
	sigevNone, sigevSignal                         = 0, 1
	sigevKevent                                    = 4
	aioAllDone                                     = 1 // AIO_ALLDONE
	aioSuspending                                  = 1 // the key of a wait in aio_suspend (the other sleeps wait on 0)
)

// aioCount includes completed requests until aio_return takes them back, as
// in XNU's aio_proc_remove_done_locked. Exited processes hold none.
func (m *Machine) aioCount() int {
	var n int
	for _, q := range m.procs {
		if !q.exited {
			n += len(q.aio)
		}
	}
	return n
}

func (p *Process) aioOf(cb uint64) *aioEntry {
	for _, e := range p.aio {
		if e.cb == cb {
			return e
		}
	}
	return nil
}

// aioAsked is one a control block asks for, as far as the kernel looks before it takes it on:
// what to do, which a list's block says itself; that a read or a write has somewhere to go, no
// more than INT_MAX bytes and a place in the file that is not before its start (EINVAL); how
// the process is to be told (EINVAL for anything but nothing or a signal it may catch); and the
// descriptor, which is to be open for it (EBADF) and a file's (ESPIPE). signo is the signal to
// send when it is done, 0 for none.
type aioAsked struct {
	cb, buf, n, off uint64
	fd              uint64
	kind            int
	vectored        bool
	signo           uint64
	queueFD, udata  uint64
	filter          int16
}

func (p *Process) aioAsk(cb uint64, kind int) (aioAsked, int64) {
	b := p.read(cb, aiocbSize)
	q := aioAsked{cb: cb, fd: uint64(le.Uint32(b[0:])), off: le.Uint64(b[8:]), buf: le.Uint64(b[16:]), n: le.Uint64(b[24:]), kind: kind}
	if kind == aioList {
		switch op := le.Uint32(b[72:]); op {
		case lioNop: // nothing to do, of a descriptor that is still to be a file's, open for whatever
		case lioRead:
			q.kind = aioRead
		case lioWrite:
			q.kind = aioWrite
		case lioReadv:
			q.kind = aioReadv
		case lioWritev:
			q.kind = aioWritev
		default:
			return q, -eINVAL
		}
	}
	// The count is a size_t. The vector itself is copied at completion,
	// so an inaccessible one is reported by aio_error (aiovec.c).
	if q.kind == aioReadv || q.kind == aioWritev {
		if q.n == 0 || q.n > 1024 {
			return q, -eINVAL
		}
		q.vectored = true
		if q.kind == aioReadv {
			q.kind = aioRead
		} else {
			q.kind = aioWrite
		}
	}
	// LIO_NOP still checks the descriptor and notification, but does no transfer.
	if (q.kind == aioRead || q.kind == aioWrite) && (q.n > 0x7fffffff || q.buf == 0 || int64(q.off) < 0) {
		return q, -eINVAL
	}
	switch notify, signo := le.Uint32(b[40:]), int32(le.Uint32(b[44:])); notify {
	case sigevNone:
	case sigevSignal:
		if signo <= 0 || signo >= 32 || signo == sigKill || signo == sigStop {
			return q, -eINVAL
		}
		q.signo = uint64(signo)
	case sigevKevent:
		if signo <= 0 || signo > maxFD {
			return q, -eINVAL
		}
		q.queueFD, q.udata, q.filter = uint64(signo), le.Uint64(b[48:]), filterAIO
	default:
		return q, -eINVAL
	}
	if kind != aioList && q.queueFD != 0 {
		if _, ok := p.fds[q.queueFD].(*userKqueue); !ok {
			return q, -eBADF
		}
	}
	f := p.fds[q.fd]
	switch {
	case f == nil:
		return q, -eBADF
	case p.aioUnknownFD(f): // before the access, which most of these do not know of themselves
		return q, -eNOSYS
	case q.kind == aioRead && f.accessMode() == 1, (q.kind == aioWrite || q.kind == aioFsync) && f.accessMode() == 0: // write-only, read-only
		return q, -eBADF
	case noVnode(f):
		return q, -eSPIPE
	}
	return q, 0
}

// aioUnknownFD stops at a descriptor that is neither a known non-vnode nor a
// file of the home, a mount or the system volume, which asynchronous I/O was not measured of. A
// disk's node is read and written as pread and pwrite do (kern_aio.c's dofileread), as measured
// of a raw disk on macOS 27.3: the bytes pread reads, and EINVAL of a transfer that is not of
// whole blocks, as aio_error's, with aio_return 0.
func (p *Process) aioUnknownFD(f fd) bool {
	if _, disk := f.(*diskFD); disk {
		return false
	}
	if k := fdKindOf(f); noVnode(f) || k != specialFD && k != stdioFD {
		return false
	}
	return p.unimplemented("asynchronous I/O of what is no file of the home, a mount or the system volume: "+f.base().path, nil)
}

// aioTaken says whether the process may take another on: not one whose control block it
// already has one for, nor past the process or machine limit (EAGAIN).
func (p *Process) aioTaken(cb uint64) bool {
	return len(p.aio) >= aioProcMax || p.aioOf(cb) != nil || p.m.aioCount() >= aioMax
}

// aioTransfer handles one buffer. An append moves the descriptor's position,
// while an ordinary transfer uses the supplied offset.
// limit(unmeasured): a write is told to the watches of files (kqueue, /dev/fsevents) as pwrite or write is, once per buffer for vectored writes.
func (p *Process) aioTransfer(q aioAsked) int64 {
	var r int64
	switch q.kind {
	case aioRead:
		r = p.call(handler{4, sysPread}, []uint64{q.fd, q.buf, q.n, q.off}, -eFAULT)
	case aioWrite:
		name, h, a := "pwrite", handler{4, sysPwrite}, []uint64{q.fd, q.buf, q.n, q.off}
		if p.fds[q.fd].base().status().flags&flagAppend != 0 {
			name, h, a = "write", handler{3, sysWrite}, a[:3]
		}
		changed, watched := p.changing(name, a), p.vnodeChanging(name, a)
		r = p.call(h, a, -eFAULT)
		if changed != nil {
			changed(r)
		}
		if watched != nil {
			watched(r)
		}
	case aioFsync:
		r = sysFsync(p, []uint64{q.fd})
	}
	return r
}

// aioVector copies the vector before transferring any bytes, since the read
// buffers may overlap it. The byte count and the error are independent: on
// macOS 27.2.1 a fault in the second buffer leaves the first buffer's count.
func (p *Process) aioVector(q aioAsked, e *aioEntry) {
	if !p.readableAll(q.buf, q.n*16) {
		e.err = eFAULT
		return
	}
	iov := p.read(q.buf, q.n*16)
	var total uint64
	for i := 0; i < len(iov); i += 16 {
		n := le.Uint64(iov[i+8:])
		if n > math.MaxInt32-total {
			e.err = eINVAL
			return
		}
		total += n
	}
	for i := 0; i < len(iov); i += 16 {
		q.buf, q.n = le.Uint64(iov[i:]), le.Uint64(iov[i+8:])
		if q.n == 0 {
			continue
		}
		n := p.aioTransfer(q)
		if n < 0 {
			e.err = -n
			return
		}
		e.ret += n
		if uint64(n) < q.n {
			break
		}
		q.off += uint64(n)
	}
}

// aioDo keeps the completion for aio_error and aio_return and wakes any
// thread waiting in aio_suspend for this control block.
func (p *Process) aioDo(q aioAsked) {
	if q.kind == aioWrite || q.kind == aioFsync {
		if f := p.fds[q.fd]; !noVnode(f) && p.freezeHolds("asynchronous write or sync", f.base().path, nil) {
			// A kernel's worker would wait for the thaw while the call returns and aio_error says
			// EINPROGRESS, which one done as it is asked cannot.
			p.unimplemented("asynchronous write or sync of a frozen volume (F_FREEZE_FS)", nil)
		}
	}
	e := &aioEntry{cb: q.cb, fd: int32(q.fd), byEvent: q.filter != 0}
	p.aio = append(p.aio, e)
	if q.vectored {
		p.aioVector(q, e)
	} else if r := p.aioTransfer(q); r < 0 {
		e.err = -r
	} else {
		e.ret = r
	}
	// The kernel registers a one-shot note per request. Its extended
	// fields carry both completion values (macOS 27.2.1, aiokqueue.c).
	if q.queueFD != 0 {
		kq := p.fds[q.queueFD].(*userKqueue)
		event := kevent{ident: q.cb, filter: q.filter, flags: evAdd | evEnable | evClear | evOneshot | evSpecific | 0x1000, // EV_FLAG0
			udata: q.udata, fflags: 1, ext: [4]uint64{uint64(e.err), uint64(e.ret)}}
		kq.notes = append(kq.notes, &knote{event: event, active: true})
		kq.changes++
	}
	for _, t := range p.threads {
		if t.state == waiting && t.kind == waitSleep && t.key == aioSuspending && slices.Contains(t.aioSuspend, q.cb) {
			t.aioSuspend = nil
			t.wake()
		}
	}
}

// aioTell sends the signal one done was to tell of, which a handler is told is the process's own
// (the kernel's thread that did it is one of the process's).
func (p *Process) aioTell(signo uint64) {
	if signo != 0 {
		p.sendSignal(pendingSignal{sig: signo, pid: p.pid, uid: p.uid})
	}
}

func (p *Process) aioOne(cb uint64, kind int) int64 {
	q, errno := p.aioAsk(cb, kind)
	if errno != 0 {
		return errno
	}
	if p.aioTaken(cb) {
		return -eAGAIN
	}
	p.aioDo(q)
	if q.queueFD != 0 {
		p.serveKevents()
	}
	p.aioTell(q.signo)
	return 0
}

func sysAioRead(p *Process, a []uint64) int64  { return p.aioOne(a[0], aioRead) }
func sysAioWrite(p *Process, a []uint64) int64 { return p.aioOne(a[0], aioWrite) }

func sysAioReadv(p *Process, a []uint64) int64  { return p.aioOne(a[0], aioReadv) }
func sysAioWritev(p *Process, a []uint64) int64 { return p.aioOne(a[0], aioWritev) }

// sysAioFsync is aio_fsync(op, aiocbp): O_SYNC, O_DSYNC or nothing, which is O_SYNC, and of
// anything else EINVAL before the control block is looked at.
func sysAioFsync(p *Process, a []uint64) int64 {
	const oSync, oDsync = 0x80, 0x400000
	if a[0] != 0 && a[0] != oSync && a[0] != oDsync {
		return -eINVAL
	}
	return p.aioOne(a[1], aioFsync)
}

// sysAioError is aio_error(aiocbp): the error of one done, which is the call's answer and no
// error of its own; of one the process has not, EINVAL.
func sysAioError(p *Process, a []uint64) int64 {
	if e := p.aioOf(a[0]); e != nil {
		return e.err
	}
	return -eINVAL
}

// sysAioReturn is aio_return(aiocbp): what one done came to, which is then the process's no
// longer; of one it has not, EINVAL.
func sysAioReturn(p *Process, a []uint64) int64 {
	e := p.aioOf(a[0])
	if e == nil || e.byEvent {
		return -eINVAL
	}
	p.removeAio(a[0])
	return e.ret
}

func (p *Process) removeAio(cb uint64) {
	p.aio = slices.DeleteFunc(p.aio, func(e *aioEntry) bool { return e.cb == cb })
}

// sysAioCancel is aio_cancel(fd, aiocbp). The descriptor, unless it is 0, is to be a file's
// (EBADF). With nothing asked by any process, all is done (AIO_ALLDONE). Otherwise a control
// block that cannot be read is EAGAIN and one for another descriptor EBADF; and since each is
// done as it is asked, all is done if the process has one for that descriptor (and that block,
// if one is given), and EBADF if it has not.
func sysAioCancel(p *Process, a []uint64) int64 {
	if a[0] != 0 {
		switch f := p.fds[a[0]]; {
		case f == nil || noVnode(f):
			return -eBADF
		case p.aioUnknownFD(f):
			return -eNOSYS
		}
	}
	if p.m.aioCount() == 0 {
		return aioAllDone
	}
	if a[1] != 0 {
		if !p.readableAll(a[1], aiocbSize) {
			return -eAGAIN
		}
		if p.u32(a[1]) != uint32(a[0]) {
			return -eBADF
		}
	}
	for _, e := range p.aio {
		if e.fd == int32(a[0]) && (a[1] == 0 || e.cb == a[1]) {
			return aioAllDone
		}
	}
	return -eBADF
}

// sysAioSuspend is aio_suspend(list, nent, timeout): 0 as soon as one of the list is done.
// With nothing asked by any process it is EINVAL, as it is of fewer than one or more than 256
// and of a time that is none; a time or a list that cannot be read is EAGAIN. With none of the
// list done it waits until another thread asks for one of them (each is done as it is asked),
// for its time (EAGAIN), or without one until a signal comes.
// limit(unmeasured): a time of more than 2⁶³ nanoseconds is waited for as long as that, and one past 2⁶⁴ (584 years) as what the source's sum of nanoseconds wraps to.
func sysAioSuspend(p *Process, a []uint64) int64 {
	n := int32(a[1])
	if p.m.aioCount() == 0 || n < 1 || n > aioProcMax {
		return -eINVAL
	}
	var deadline time.Time
	if a[2] != 0 {
		if !p.readableAll(a[2], 16) {
			return -eAGAIN
		}
		sec, nsec := int64(p.u64(a[2])), int64(p.u64(a[2]+8))
		if sec < 0 || nsec < 0 || nsec >= 1e9 {
			return -eINVAL
		}
		ns := uint64(sec)*1e9 + uint64(nsec) // as the source reckons it (1e10 seconds is waited for, as measured)
		deadline = p.m.clock.now().Add(time.Duration(min(ns, math.MaxInt64)))
	}
	if !p.readableAll(a[0], uint64(n)*8) {
		return -eAGAIN
	}
	list := make([]uint64, 0, n)
	for i := range uint64(n) {
		if cb := p.u64(a[0] + i*8); cb != 0 {
			if p.aioOf(cb) != nil {
				return 0
			}
			list = append(list, cb)
		}
	}
	if a[2] != 0 && !deadline.After(p.m.clock.now()) {
		return -eAGAIN
	}
	p.current.aioSuspend = list
	p.wait(waitSleep, aioSuspending, deadline, result{eAGAIN, true})
	return 0
}

// sysLioListio is lio_listio(mode, list, nent, sigevent): each control block of the list that
// is not NULL, to read, to write or to do nothing, as it says. A mode that is none, fewer than
// one and more than 32 are EINVAL; a way to be told that cannot be read, or a list that cannot, EAGAIN.
// Validate the whole list before submitting any entry. Once submission starts, a
// duplicate or a full queue fails only that entry. LIO_NOWAIT replaces each block's
// signal with the list's. LIO_WAIT keeps the last completion's own signal, which
// can interrupt the wait (measured on macOS 27.2.1, tests/kernel/files/aiolist.c).
// limit(diverge): lio_listio completes in list order, so the last accepted block supplies the LIO_WAIT signal even when kernel workers could finish in a different order.
func sysLioListio(p *Process, a []uint64) int64 {
	mode, n := int32(a[0]), int32(a[2])
	if mode != lioNowait && mode != lioWait || n < 1 || n > aioListMax {
		return -eINVAL
	}
	var signo, queueFD, udata uint64
	if a[3] != 0 {
		if !p.readableAll(a[3], 32) {
			return -eAGAIN
		}
		switch notify, s := p.u32(a[3]), int32(p.u32(a[3]+4)); {
		case notify == sigevSignal && s > 0 && s < 32 && s != sigKill && s != sigStop:
			signo = uint64(s)
		case notify == sigevKevent && s > 0 && s <= maxFD:
			queueFD, udata = uint64(s), p.u64(a[3]+8)
		case notify != sigevNone:
			return -eINVAL
		}
	}
	if !p.readableAll(a[1], uint64(n)*8) {
		return -eAGAIN
	}
	var asked []aioAsked
	for i := range uint64(n) {
		cb := p.u64(a[1] + i*8)
		if cb == 0 {
			continue
		}
		if !p.readableAll(cb, aiocbSize) {
			return -eFAULT
		}
		q, errno := p.aioAsk(cb, aioList)
		if errno != 0 {
			return errno
		}
		switch {
		case mode == lioWait:
			// Only registration checks the descriptor beyond its range.
			// WAIT registers nothing, even for an ordinary or closed fd.
			// A block marked SIGEV_KEVENT still rejects aio_return and
			// reuse (aioreap.c), so retain its filter.
			q.queueFD = 0
		case queueFD != 0 && q.queueFD != 0:
			return -eINVAL
		case queueFD != 0:
			q.queueFD, q.udata, q.filter = queueFD, udata, filterLIO
		}
		if q.queueFD != 0 {
			if _, ok := p.fds[q.queueFD].(*userKqueue); !ok {
				return -eBADF
			}
		}
		asked = append(asked, q)
	}

	var result int64
	var last *aioAsked
	var queued bool
	for i := range asked {
		q := &asked[i]
		if p.aioTaken(q.cb) {
			result = -eAGAIN
			continue
		}
		p.aioDo(*q)
		queued = queued || q.queueFD != 0
		last = q
	}
	if queued {
		p.serveKevents()
	}
	if last == nil {
		return result
	}
	if mode == lioWait {
		signo = last.signo
	}
	p.aioTell(signo)
	if mode == lioWait && result == 0 && signo != 0 && p.sigactions[signo].handler > sigIgnore {
		for _, s := range p.pending {
			if s.sig == signo && s.takes(p.current) {
				return -eINTR
			}
		}
	}
	return result
}

func init() {
	descriptorArgs["aio_cancel"] = 1
	int32Args["aio_fsync"], int32Args["aio_suspend"], int32Args["lio_listio"] = 1, 2, 1|4
}
