package emulator

import (
	"path"
	"syscall"
)

// What may say which folders are apps' containers.
const containerAuthority = "com.apple.private.security.appcontainer-authority"

// sandboxContainer is three of the sandbox's calls, each given a descriptor first: 75 makes the
// folder it is of an app's container (sandbox_register_app_container), 76 makes it one no more
// (sandbox_unregister_app_container), and 77, {the descriptor, where the answer goes, ...},
// says whether what it is of is in a container, 1, and is one itself, 2
// (sandbox_check_protected_app_container).
//
// As measured on macOS 27.2 with the system's protection off, since nothing else may hold the
// entitlement there: without com.apple.private.security.appcontainer-authority each is EPERM,
// as a user and as root, and with it they answer the same as either. A container is the folder
// and not its name, so it is one under another name, after its descriptor is closed and in
// another process, until it is removed. One inside another may be made. To make one of a folder
// that is one is EEXIST, of what is no folder ENOTSUP; to unmake what is none ENOENT. Of no
// descriptor each is EBADF, with no arguments EFAULT, and of a pipe making and asking are
// ENOTSUP. The answer is 8 bytes, left alone where there is nowhere to put it.
//
// Whether a program without the entitlement is kept from a container's files was not
// measured where the protection is on, and here it is not.
func (p *Process) sandboxContainer(call int, a []uint64) int64 {
	if !p.hasEntitlementAny(containerAuthority) {
		return -ePERM
	}
	if a[2] == 0 {
		return -eFAULT
	}
	f := p.fds[p.u64(a[2])]
	_, isDir := f.(*dirFile)
	switch {
	case f == nil:
		return -eBADF
	case isNoFileFD(f):
		if call == 76 {
			p.unimplemented("unmaking a container of what is no file", a)
			return -eNOSYS
		}
		return -eNOTSUP
	case !isPlainFD(f) && !isDir:
		p.unimplemented("an app's container of a descriptor that is of no file or folder", a)
		return -eNOSYS
	}
	var id hostFile
	_, isHost := f.(*hostFileFD)
	if isHost {
		if call == 75 || call == 76 {
			p.ensureFDUpper(f)
		}
		var errno int64
		if id, errno = hostFileOfFD(f); errno != 0 {
			return errno
		}
	}
	is := isHost && p.m.containers[id]
	switch call {
	case 75:
		switch {
		case !f.isDirectory():
			return -eNOTSUP
		case !isHost: // the system volume's, which nothing writes
			p.unimplemented("making an app's container of a folder of the system volume", a)
			return -eNOSYS
		case is:
			return -eEXIST
		}
		if p.m.containers == nil {
			p.m.containers = map[hostFile]bool{}
		}
		p.m.containers[id] = true
	case 76:
		if !is {
			return -eNOENT
		}
		delete(p.m.containers, id)
	case 77:
		var answer uint64
		if is {
			answer = 3
		} else if hf, ok := f.(*hostFileFD); ok && p.inContainer(path.Dir(hf.path)) {
			answer = 1
		}
		if out := p.u64(a[2] + 8); out != 0 {
			if !p.isMapped(out) {
				return -eFAULT
			}
			p.write(out, le64(answer))
		}
	}
	return 0
}

// inContainer is whether a folder of the home's or a mount's, or one above it, is a container.
func (p *Process) inContainer(dir string) bool {
	for len(p.m.containers) != 0 {
		if t, ok := p.resolve(dir); ok && t.kind == hostFD && t.root != nil {
			var st syscall.Stat_t
			if err := t.statRaw(true, &st); err == nil {
				if p.m.containers[hostFileOf(&st)] {
					return true
				}
			}
		}
		if dir == "/" || dir == "." {
			break
		}
		dir = path.Dir(dir)
	}
	return false
}
