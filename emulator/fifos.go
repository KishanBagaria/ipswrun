package emulator

import "time"

// A named pipe (mkfifo) opened: a pipe between whoever opens the name, as the kernel's source
// has it (bsd/miscfs/fifofs/fifo_vnops.c) and as measured on macOS 27.2.1 (tests/kernel/io/fifo.c). An
// open to read waits for one to write and an open to write for one to read, unless it is told
// not to wait: then reading opens at once, and writing with nobody reading is ENXIO. An open
// to do both waits for nobody. What is written is read by any reader; with no writer left a
// read is the end, and with no reader a write is EPIPE; with nobody at either end what was in
// it is gone. The name is a file of the host's that the machine knows to be a pipe (see
// sysMkfifo), and can be removed while the pipe is open.

const (
	fifoSize = 8192 // what one holds: from the source (PIPSIZ), not measured
	eNXIO    = 6
)

// openFifo opens the named pipe a file names, for reading, writing or both.
func (p *Process) openFifo(id hostFile, mode uint16, flags uint64, path string) int64 {
	const writeOnly, readWrite, nonblock = 1, 2, 0x4
	if p.full() {
		return -eMFILE
	}
	switch {
	case flags&0xA00 == 0xA00: // to be made, and only if it is not there, as measured
		return -eEXIST
	case flags&0x100000 != 0: // O_DIRECTORY: from the source
		return -eNOTDIR
	}
	q := p.m.fifoPipes[id]
	if q == nil {
		// The final symlink can itself disappear while the FIFO stays open.
		path = p.physical(path)
		p.m.saw(fileID{volumeOf(path).dev, p.listedInode(path, id.ino)}, path)
		p.m.pipes++
		now := p.m.clock.wall()
		q = &pipe{id: p.m.pipes, size: fifoSize, made: now, written: now, fifo: true, named: id, mode: mode, path: path}
		p.m.fifoPipes[id] = q
	}
	f := &pipeFD{refFD: refFD{fdBase: fdBase{flags: uint32(flags) & (flagNonblock | flagAsync)}, refs: 1}, pipe: q}
	switch flags & 3 {
	case writeOnly:
		if q.readers == 0 && flags&nonblock != 0 {
			if q.writers == 0 {
				delete(p.m.fifoPipes, id)
			}
			return -eNXIO
		}
		f.flags |= flagWriteOnly
		q.writers++
	case readWrite:
		f.both = true
		q.readers++
		q.writers++
	default:
		q.readers++
	}
	if f.writes() {
		q.ended = false
	}
	n := p.newFD(f)
	if flags&0x1000000 != 0 { // O_CLOEXEC
		p.cloexec[n] = true
	}
	// A waiter may close its end immediately if its lock fails. Both
	// endpoints have already met when we wake it (XNU fifo_open).
	ready := f.hasFifoPeer() || flags&nonblock != 0
	p.pipeChanged(q)
	op := &pipeOp{f: f, opening: true, number: n, flags: flags}
	if ready {
		return p.finishOpenFifo(op)
	}
	p.current.pipeOp = op
	p.wait(waitPipe, q.id, time.Time{}, result{})
	return 0
}

func (f *pipeFD) hasFifoPeer() bool {
	q := f.pipe
	return f.both || f.writing() && q.readers > 0 || !f.writing() && q.writers > 0
}

func (p *Process) tryOpenFifo(op *pipeOp) (int64, bool) {
	if !op.f.(*pipeFD).hasFifoPeer() {
		return 0, false
	}
	return p.finishOpenFifo(op), true
}

// open1 calls fifo_advlock only after fifo_open has succeeded. The FIFO
// refuses both lock kinds, even with O_TRUNC (fifolock.c).
func (p *Process) finishOpenFifo(op *pipeOp) int64 {
	if op.flags&(oSharedLock|oExclusiveLock) != 0 {
		p.closeFD(op.number)
		return -eNOTSUP
	}
	return int64(op.number)
}
