package emulator

import (
	"math"
	"slices"
	"time"
)

// What a process asks to be read, written or synced behind its back (aio_read, aio_write,
// aio_fsync, lio_listio) and then asks after (aio_error, aio_return, aio_suspend, aio_cancel),
// from the kernel's bsd/kern/kern_aio.c and measured on macOS 27.2.1 (tests/kernel/files/aio.c).
//
// A kernel hands each to a thread of its own and the process goes on; here each is done as it is
// asked, before the call returns, which a kernel's thread may also have done by then: only files
// may be asked of (a pipe or a socket is ESPIPE), and a file does not keep its reader waiting.
// So one asked is at once one done, there is none to cancel, and nobody waits for one that is
// still going.
//
// One done stays the process's until aio_return takes it: until then its control block may not
// be asked again (EAGAIN), and a process has 256 at most. A copy of the process (fork) has none
// of them, nor has a program it starts.
// limit(diverge): asynchronous I/O (aio_read, aio_write, aio_fsync, lio_listio) is done before the call returns, so aio_error never says EINPROGRESS and its signal comes before the call returns.
// limit(diverge): kern.aiomax, the 1024 asynchronous requests all processes may have between them, is not held to.
type aioEntry struct {
	cb       uint64 // where the process has its control block, which is its name
	fd       int32
	err, ret int64 // what aio_error and aio_return say of it
}

const (
	aiocbSize  = 80 // struct aiocb
	aioProcMax = 256
	aioListMax = 32 // the most lio_listio takes, as measured (AIO_LISTIO_MAX is 16)

	aioRead = iota
	aioWrite
	aioFsync
	aioList // as its aio_lio_opcode says

	lioNop, lioRead, lioWrite = 0, 1, 2
	lioNowait, lioWait        = 1, 2
	sigevNone, sigevSignal    = 0, 1
	sigevKevent               = 4
	aioAllDone                = 1 // AIO_ALLDONE
	aioSuspending             = 1 // the key of a wait in aio_suspend (the other sleeps wait on 0)
)

// aioAny says whether any process has asked for one that it has not taken back, which the
// kernel looks at before anything else in the calls that ask after one.
func (p *Process) aioAny() bool {
	for _, q := range p.m.procs {
		if !q.exited && len(q.aio) != 0 {
			return true
		}
	}
	return false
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
	signo           uint64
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
		case 3, 4: // LIO_READV, LIO_WRITEV
			p.unimplemented("lio_listio of a read or a write of several buffers (LIO_READV, LIO_WRITEV)", nil)
			return q, -eNOSYS
		default:
			return q, -eINVAL
		}
	}
	if q.kind != aioFsync && (q.n > 0x7fffffff || q.buf == 0 || int64(q.off) < 0) {
		if q.kind == aioList {
			p.unimplemented("lio_listio of a control block to do nothing (LIO_NOP) whose buffer, size or place is none, which was not measured", nil)
			return q, -eNOSYS
		}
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
		if signo <= 0 {
			return q, -eINVAL
		}
		p.unimplemented("asynchronous I/O that tells a kqueue when it is done (SIGEV_KEVENT)", nil)
		return q, -eNOSYS
	default:
		return q, -eINVAL
	}
	f := p.fds[q.fd]
	switch {
	case f == nil:
		return q, -eBADF
	case p.aioUnknownFD(f): // before the access, which most of these do not know of themselves
		return q, -eNOSYS
	case q.kind == aioRead && f.accessMode() == 1, (q.kind == aioWrite || q.kind == aioFsync) && f.accessMode() == 0: // write-only, read-only
		return q, -eBADF
	case isNoFileFD(f):
		return q, -eSPIPE
	}
	return q, 0
}

// aioUnknownFD stops at a descriptor that is neither a pipe, a socket or a kqueue (no file) nor a
// file of the home, a mount or the system volume, which asynchronous I/O was not measured of.
func (p *Process) aioUnknownFD(f fd) bool {
	if k := fdKindOf(f); isNoFileFD(f) || k != specialFD && k != stdioFD {
		return false
	}
	return p.unimplemented("asynchronous I/O of what is no file of the home, a mount or the system volume: "+f.base().path, nil)
}

// aioTaken says whether the process may take another on: not one whose control block it
// already has one for, and not past its 256 (EAGAIN for either).
func (p *Process) aioTaken(cb uint64) bool {
	return len(p.aio) >= aioProcMax || p.aioOf(cb) != nil
}

// aioDo does what was asked and keeps what came of it for aio_error and aio_return: the bytes
// read or written, or the error and no bytes. A write to a file opened to append goes to its
// end and moves the descriptor's place, as write does; any other leaves the place alone. A
// thread of the process waiting in aio_suspend for that control block is woken (as measured).
// limit(unmeasured): a write is told to the watches of files (kqueue, /dev/fsevents) as pwrite or write is: from the source, whose worker writes as they do.
func (p *Process) aioDo(q aioAsked) {
	e := &aioEntry{cb: q.cb, fd: int32(q.fd)}
	p.aio = append(p.aio, e)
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
	if r < 0 {
		e.err = -r
	} else {
		e.ret = r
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
	p.aioTell(q.signo)
	return 0
}

func sysAioRead(p *Process, a []uint64) int64  { return p.aioOne(a[0], aioRead) }
func sysAioWrite(p *Process, a []uint64) int64 { return p.aioOne(a[0], aioWrite) }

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
	if e == nil {
		return -eINVAL
	}
	p.aio = slices.DeleteFunc(p.aio, func(o *aioEntry) bool { return o == e })
	return e.ret
}

// sysAioCancel is aio_cancel(fd, aiocbp). The descriptor, unless it is 0, is to be a file's
// (EBADF). With nothing asked by any process, all is done (AIO_ALLDONE). Otherwise a control
// block that cannot be read is EAGAIN and one for another descriptor EBADF; and since each is
// done as it is asked, all is done if the process has one for that descriptor (and that block,
// if one is given), and EBADF if it has not.
func sysAioCancel(p *Process, a []uint64) int64 {
	if a[0] != 0 {
		switch f := p.fds[a[0]]; {
		case f == nil || isNoFileFD(f):
			return -eBADF
		case p.aioUnknownFD(f):
			return -eNOSYS
		}
	}
	if !p.aioAny() {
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
	if !p.aioAny() || n < 1 || n > aioProcMax {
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
// One block that may not be asked (see aioAsk) fails the call with its error and none is
// taken on. To wait (LIO_WAIT) tells nobody; not to (LIO_NOWAIT) sends the call's signal, if it
// has one, once, when all are done (the source's lio_listio replaces each block's signal with
// the list's). A block with a signal of its own was not measured and stops.
func sysLioListio(p *Process, a []uint64) int64 {
	mode, n := int32(a[0]), int32(a[2])
	if mode != lioNowait && mode != lioWait || n < 1 || n > aioListMax {
		return -eINVAL
	}
	var signo uint64
	if a[3] != 0 {
		if !p.readableAll(a[3], 32) {
			return -eAGAIN
		}
		switch notify, s := p.u32(a[3]), int32(p.u32(a[3]+4)); {
		case notify == sigevSignal && s > 0 && s < 32 && s != sigKill && s != sigStop:
			signo = uint64(s)
		case notify == sigevKevent && s > 0:
			p.unimplemented("lio_listio that tells a kqueue when it is done (SIGEV_KEVENT)", a)
			return -eNOSYS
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
			p.unimplemented("lio_listio of a control block that cannot be read, which was not measured", a)
			return -eNOSYS
		}
		q, errno := p.aioAsk(cb, aioList)
		if errno != 0 {
			return errno
		}
		if q.signo != 0 {
			p.unimplemented("lio_listio of a control block with a signal of its own, which was not measured", a)
			return -eNOSYS
		}
		asked = append(asked, q)
	}
	for i, q := range asked {
		if len(p.aio)+len(asked) > aioProcMax || p.aioOf(q.cb) != nil || slices.ContainsFunc(asked[:i], func(o aioAsked) bool { return o.cb == q.cb }) {
			p.unimplemented("lio_listio with a control block the process may not take on (one it has already, or past its 256), which was not measured", a)
			return -eNOSYS
		}
	}
	for _, q := range asked {
		p.aioDo(q)
	}
	if mode == lioNowait && len(asked) != 0 {
		p.aioTell(signo)
	}
	return 0
}

func init() {
	descriptorArgs["aio_cancel"] = 1
	int32Args["aio_fsync"], int32Args["aio_suspend"], int32Args["lio_listio"] = 1, 2, 1|4
}
