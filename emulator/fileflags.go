package emulator

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// What the kernel keeps of an open file besides what it was opened to do, as fcntl reads it
// (F_GETFL) and sets it (F_SETFL): whether writes go to the end, whether it waits, and the like,
// and whether it has been written. It is the open file's and not a descriptor's, so a duplicate
// and a copy of the process have the same one, as a Mac's kernel was measured to keep it
// (tests/kernel/files/fileflags.c). A pipe's and a socket's are their own (see pipes.go).
type status struct {
	regular     *openRegular
	flags       uint32
	descriptors int    // references to an open file without its own refFD
	confinedPID uint32 // FG_CONFINED is immutable, independent of descriptor flags
	shmAddr     uint64 // last successful POSIX shared memory mapping through this open file
	at          int64  // of a device of characters: where it is, which is every descriptor's of the open file (see device in files.go)
	seeks       uint64 // how often lseek succeeded on this open file, for regular-file EV_CLEAR (as measured)
	written     bool   // it was written through, which is told when its last descriptor is closed (see fsevents.go)
	openEvt     bool   // its file is marked to be opened for events only, by F_CHECK_OPENEVT (see openevt.go)
	locked      bool   // it has had a lock on the whole of its file, or its own on a part: given up or not, a watch of the file is told of an unlock when its last descriptor is closed (see kqvnode.go)
}

const (
	flagFsync      = 0x80     // O_FSYNC
	flagEvtOnly    = 0x8000   // O_EVTONLY
	flagNoCacheExt = 0x20000  // O_NOCTTY reused on regular files by F_NOCACHE_EXT
	flagNoDirect   = 0x800000 // F_NODIRECT
	flagNoCache    = 0x40000  // what it reads and writes is not to be kept in memory (F_NOCACHE)
	flagNoAhead    = 0x80000  // nor read ahead of where it is read (F_RDAHEAD)
	flagDsync      = 0x400000 // O_DSYNC
	oTruncate      = 0x400

	flagWasLocked = 0x4000 // FWASLOCKED: it has had a lock on the whole of its file

	// Those of an open's flags that the file keeps, and those that may be set afterwards: the
	// rest of what F_SETFL is given is left alone and is no error.
	keptAtOpen   = flagNonblock | flagAppend | flagAsync | flagFsync | flagEvtOnly | flagDsync
	fileSettable = flagNonblock | flagAppend | flagAsync | flagFsync | flagDsync
)

// status is the open file's, made when it is first asked for.
func (b *fdBase) status() *status {
	if b.state == nil {
		b.state = &status{}
	}
	return b.state
}

// opened notes what an open asked that the file keeps. One that was emptied has been written.
func (b *fdBase) opened(flags uint64) {
	if b.status().flags = uint32(flags) & keptAtOpen; flags&oTruncate != 0 {
		b.wrote()
	}
}

// fdFileFlags is F_GETFL of what is no pipe and no socket.
func fdFileFlags(f fd) int64 {
	return int64(f.accessMode() | uint64(f.base().status().flags))
}

// setFileFlags is F_SETFL of what is no pipe and no socket. Appending is the host's to do, for a
// file of the host's; the rest is only kept, a file being always ready and never signalling.
// What the run itself was given to read and write may wait, and not waiting on it stops the run.
func (p *Process) setFileFlags(f fd, arg uint64) int64 {
	if sf, ok := f.(*stdioFile); ok && arg&flagNonblock != 0 && sf.stdin && sf.input() == inputOther {
		p.unimplemented("not waiting (O_NONBLOCK) on what the run was given to read and write", nil)
		return -eINVAL
	}
	s := f.base().status()
	s.flags = s.flags&^fileSettable | uint32(arg)&fileSettable
	if hf, ok := f.(*hostFileFD); ok {
		host, err := unix.FcntlInt(uintptr(hf.host), unix.F_GETFL, 0)
		if err != nil {
			return hostErrno(err)
		}
		if host &^= unix.O_APPEND; s.flags&flagAppend != 0 {
			host |= unix.O_APPEND
		}
		if _, err := unix.FcntlInt(uintptr(hf.host), unix.F_SETFL, host); err != nil {
			return hostErrno(err)
		}
	}
	return 0
}

// wrote notes that a file has been written, or cut to a length.
func (b *fdBase) wrote() { b.status().flags |= flagWritten }

// hostDup is another descriptor of the host's for the same open file of the host's, for a
// duplicate or a copy of the process: its own number, and the open file's one status.
func (f *hostFileFD) hostDup() (*hostFileFD, error) {
	h, err := syscall.Dup(f.host)
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(h)
	f.status().descriptors++
	d := &hostFileFD{fdBase: fdBase{path: f.path, state: f.state}, host: h, fseGone: f.fseGone}
	if o := f.state.regular; o != nil {
		o.track(d)
	}
	return d, nil
}

// hostClose closes a descriptor of the host's that hostDup or an open made. The locks the open
// file holds on parts of files go with its last descriptor.
func (p *Process) hostClose(f *hostFileFD) {
	if f.cutWriter != nil { // interrupted or failed open waiting for its lock
		f.cutWriter.Close()
		f.cutWriter = nil
	}
	s := f.status()
	if s.descriptors == 1 && s.written {
		if info, errno := p.describeFD(f); errno == 0 {
			p.fseventsWritten(f, info)
		}
	}
	if id, _, ok := p.vnodeOf(f); ok && s.descriptors == 1 && s.locked {
		// As vn_closefile unlocks for an open file that ever had a lock, and as measured.
		p.m.vnodeTold(id, noteFunlock)
	}
	closeHost(f.host)
	if s.descriptors--; s.descriptors == 0 {
		p.m.unlockRanges(s)
	}
	if s.regular != nil {
		delete(s.regular.handles, f)
		p.m.releaseRegular(s.regular)
	}
}
