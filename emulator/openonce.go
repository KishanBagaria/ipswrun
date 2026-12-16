package emulator

// fsctlOnlyOpenOnce is FSIOC_FD_ONLY_OPEN_ONCE (_IOWR('A', 21, uint32_t), bsd/sys/fsctl.h):
// whether the file an open descriptor is of is open only that once, which installd's helper asks
// of what it stages.
const fsctlOnlyOpenOnce = 0xc0044115

// onlyOpenOnce answers FSIOC_FD_ONLY_OPEN_ONCE of a descriptor, by ffsctl. XNU
// (vfs_syscalls.c:13369) says EBUSY if the file's vnode is in use more than once: each open of it
// by any process counts (a duplicate and a child's copy being the same open, one only to be told
// of events too), and its being mapped, shared or privately, by anyone counts once more, kept
// after the descriptor it was mapped by is closed. Before that, of a device it is ENOTTY and of
// no argument EFAULT; the argument is read and written back as it is, and options change nothing.
// As measured of a user's file on macOS 27.3 (tests/kernel/files/openonce.c).
//
// Here the opens counted are the guests' (the open files their descriptors share) and the
// mappings theirs. A directory, which a Mac counts as held by what has it as its working
// directory and the like, and a file that is no host file of the home or a mount, stop.
func (p *Process) onlyOpenOnce(f fd, kind ctlKind, data uint64, a []uint64) int64 {
	switch hf, ok := f.(*hostFileFD); {
	case kind == ctlDevice:
		return -eNOTTY
	case data == 0:
		return -eFAULT
	case !ok || !f.isRegularFile():
		p.unimplemented("fsctl FSIOC_FD_ONLY_OPEN_ONCE of what is no regular file of the home or a mount", a)
		return -eNOSYS
	default:
		id, errno := hf.fileID()
		if errno != 0 {
			return errno
		}
		argument := p.read(data, 4)
		if p.inUseMoreThanOnce(hf.status(), id) {
			return -eBUSY
		}
		p.write(data, argument)
		return 0
	}
}

// inUseMoreThanOnce is whether a file is open by another open file than this one, or mapped.
// limit(diverge): Only the guests' opens and mappings are counted, not those of the host's processes, a process's own executable, a working directory, nor an open file held only by a fileport or a message.
func (p *Process) inUseMoreThanOnce(this *status, id hostFile) bool {
	shared := p.m.mappedFiles[id]
	private := p.m.privatelyMapped[id]
	for _, q := range p.m.procs {
		if q.exited {
			continue
		}
		for _, g := range q.fds {
			hg, ok := g.(*hostFileFD)
			if !ok || hg.status() == this {
				continue
			}
			if of, errno := hg.fileID(); errno == 0 && of == id {
				return true
			}
		}
		if shared == nil && !private {
			continue // no region of any process can map it
		}
		for _, r := range q.regions {
			if shared != nil && r.shared == shared.shared || private && r.mapsFile == id {
				return true
			}
		}
	}
	return false
}

// fileID is the host file an open file is of, which it is for as long as it is open: asked of
// the host once and kept with the open file.
func (f *hostFileFD) fileID() (hostFile, int64) {
	s := f.status()
	if s.fileKnown {
		return s.file, 0
	}
	id, errno := hostFileOfFD(f)
	if errno == 0 {
		s.file, s.fileKnown = id, true
	}
	return id, errno
}

// mappedPrivately notes that a host file was mapped privately.
func (m *Machine) mappedPrivately(id hostFile) {
	if m.privatelyMapped == nil {
		m.privatelyMapped = map[hostFile]bool{}
	}
	m.privatelyMapped[id] = true
}
