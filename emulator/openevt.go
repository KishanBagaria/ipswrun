package emulator

// checkOpenEvt is fcntl F_CHECK_OPENEVT (58): whether the file is marked to be opened for events
// only (O_EVTONLY) by a process that asks for that (kern.check_openevt), 1 or 0, and with an
// argument that is not 0 the file is marked, with 0 it is not (kern_descrip.c). The mark is the
// file's, not the descriptor's: every descriptor of it sees it, and it goes when the last of them
// is closed. A file, a directory, a device and a named pipe take it, a pipe and a socket are
// EBADF, as measured on macOS 27.3 (on iOS from the source, not measured). kern.check_openevt, by
// which a process asks for it, is not built, so the mark gives no one O_EVTONLY.
// limit(diverge): a file kept in use otherwise, mapped, a working directory or a running program, or a descriptor of it in a message, loses the mark when its last descriptor in a process is closed; a Mac's keeps it until those go too.
func (p *Process) checkOpenEvt(f fd, arg uint64, a []uint64) int64 {
	if _, errno := vnodeForControl(f); errno != 0 {
		return errno
	}
	// A named pipe's file is the pipe while anyone has it open (see fifos.go), as measured.
	if pf, ok := f.(*pipeFD); ok {
		was := pf.pipe.openEvt
		pf.pipe.openEvt = arg != 0
		return int64(truth(was))
	}
	me, errno := p.describeFD(f)
	if errno != 0 {
		p.unimplemented("fcntl request 58 of a descriptor whose file cannot be told", a)
		return -eNOSYS
	}
	marked := p.m.openFilesOf(me, true)
	if arg != 0 {
		f.base().status().openEvt = true
	} else {
		for _, s := range marked {
			s.openEvt = false
		}
	}
	return int64(truth(len(marked) != 0))
}

// openFilesOf is the open files of the file a stat says, of every process's descriptors and
// those of also: only those marked by F_CHECK_OPENEVT, or all.
func (m *Machine) openFilesOf(file fileInfo, onlyMarked bool, also ...*Process) []*status {
	var out []*status
	for _, q := range append(m.live(), also...) {
		for _, g := range q.fds {
			if s := g.base().state; noVnode(g) || onlyMarked && (s == nil || !s.openEvt) {
				continue
			}
			if info, errno := q.describeFD(g); errno == 0 && info.dev == file.dev && info.ino == file.ino {
				out = append(out, g.base().status())
			}
		}
	}
	return out
}

// keepOpenEvt keeps a file's F_CHECK_OPENEVT mark when the last descriptor of an open file that
// held it is let go, if a descriptor of another open file of it is left.
func (p *Process) keepOpenEvt(f fd) {
	s := f.base().state
	if s == nil || !s.openEvt || p.m.hasDescriptor(s) {
		return
	}
	s.openEvt = false
	file, errno := p.describeFD(f)
	if errno != 0 {
		return
	}
	for _, other := range p.m.openFilesOf(file, false) {
		other.openEvt = true
	}
}

// openEvtFiles is the files a process's descriptors hold the F_CHECK_OPENEVT mark of.
func (p *Process) openEvtFiles() []fileInfo {
	var out []fileInfo
	for _, f := range p.fds {
		if s := f.base().state; s != nil && s.openEvt && !noVnode(f) {
			if info, errno := p.describeFD(f); errno == 0 {
				out = append(out, info)
			}
		}
	}
	return out
}

// keepOpenEvtOf keeps the marks of files whose descriptors a program let go of as next, not yet
// among the machine's processes, took its place (POSIX_SPAWN_SETEXEC with its own descriptors):
// on the open files of each that are left, next's among them.
func (m *Machine) keepOpenEvtOf(files []fileInfo, next *Process) {
	for _, file := range files {
		if len(m.openFilesOf(file, true, next)) != 0 {
			continue
		}
		for _, s := range m.openFilesOf(file, false, next) {
			s.openEvt = true
		}
	}
}
