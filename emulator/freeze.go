package emulator

import (
	"strings"
	"syscall"
	"time"
)

// F_FREEZE_FS (53) and F_THAW_FS (54): xnu's fcntl hands both, for a descriptor of a vnode, to
// the file system's VNOP_IOCTL (kern_descrip.c); what APFS does with them is not in the source
// and was measured on macOS 27.3 (a VirtualMac2,1; of APFS disk images' volumes, and of the
// system volume by root):
//
//   - of what is no vnode (a pipe), EBADF; of devfs's /dev, ENOTSUP, and of /dev/null, ENODEV as
//     the device's own ioctl answers (specialControl), whoever asks;
//   - of an APFS volume, by one who neither is root nor owns the mount, EACCES, to both; the
//     guests' volumes are root's;
//   - a freeze of a file or a directory of the volume is 0, and a thaw by the same process 0; a
//     thaw of what is not frozen, or by another process while it is frozen, EINVAL;
//   - while it is frozen, another process that makes, removes, renames, writes, truncates, syncs,
//     or changes the modes, times or extended attributes of a file of it, or reads an extended
//     attribute, waits, and cannot be interrupted, until the thaw; one that opens a file without
//     making or emptying it, looks it up, stats it or reads it does not;
//   - a freeze of the system volume holds what other processes write to the data volume too, and
//     not what the one that froze it does: fsck_apfs -l writes its log (/var/log/fsck_apfs.log)
//     while it has the system volume frozen;
//   - a file the process that froze a volume makes there (open with O_CREAT), and a second
//     freeze by it, never return.

// freezeFS answers F_FREEZE_FS and F_THAW_FS of f.
func (p *Process) freezeFS(f fd, cmd uint64, a []uint64) int64 {
	switch f.(type) {
	case *diskFD:
		// limit(unmeasured): a freeze or thaw of a disk's node, which its driver's ioctl answers
		p.unimplemented("freezing or thawing by a disk's node", a)
		return -eNOTSUP
	case *stdioFile: // a host's descriptor the run was given: it is on no volume of the machine
		p.unimplemented("freezing or thawing the volume of a descriptor the run was given", a)
		return -eNOTSUP
	}
	if noVnode(f) {
		return -eBADF
	}
	v, errno := vnodeForControl(f)
	if errno != 0 {
		return errno
	}
	switch v.kind {
	case syscall.S_IFCHR:
		return p.specialControl(f, v, a)
	case syscall.S_IFIFO:
		// limit(unmeasured): a freeze or thaw of a named pipe, which fifo_ioctl answers
		p.unimplemented("freezing or thawing by a named pipe", a)
		return -eNOTSUP
	}
	path := f.base().path
	if under(path, "/dev") {
		return -eNOTSUP
	}
	if p.uid != 0 {
		return -eACCES
	}
	m := p.m
	mount := p.volumeAt(path).mount
	if cmd == 54 { // F_THAW_FS
		if m.frozenBy != p {
			return -eINVAL
		}
		if mount != m.frozenMount {
			// limit(unmeasured): a thaw, by the process that froze a volume, of another volume
			p.unimplemented("thawing "+mount+" while "+m.frozenMount+" is the volume the process froze (F_THAW_FS)", a)
			return -eINVAL
		}
		m.thaw()
		return 0
	}
	if m.frozenBy != nil {
		if mount != m.frozenMount {
			// limit(unmeasured): a freeze of a volume while another is frozen
			p.unimplemented("freezing "+mount+" while "+m.frozenMount+" is frozen (F_FREEZE_FS)", a)
			return -eNOTSUP
		}
		// The same process's second freeze never returns, as measured.
		// limit(unmeasured): another process's freeze while a volume is frozen waits for the thaw, and then freezes
		p.holdForThaw()
		return 0
	}
	m.frozenBy, m.frozenMount = p, mount
	return 0
}

// holdForThaw makes the running thread wait, as one that cannot be interrupted, until the
// volumes are thawed, and then make its call again from the start.
func (p *Process) holdForThaw() {
	p.uc.setReg(regPC, p.uc.reg(regPC)-4)
	p.wait(waitFreeze, 0, time.Time{}, result{})
}

// thaw ends the freeze: the calls that wait for it are made again.
func (m *Machine) thaw() {
	m.frozenBy, m.frozenMount = nil, ""
	for _, q := range m.procs {
		for _, t := range q.threads {
			if t.state == waiting && t.kind == waitFreeze {
				t.answer = nil // its registers are as they were before the call, which is made again
				t.wake()
			}
		}
	}
}

// heldByFreeze is whether the call is one a freeze holds, and if it is it has been made to wait.
func (p *Process) heldByFreeze(name string, a []uint64) (held bool) {
	if p.m.frozenBy == nil {
		return false
	}
	// limit(unmeasured): a name that cannot be read is EFAULT while a volume is frozen, as namei copies it in before the file system is asked (vfs_lookup.c)
	defer func() { // an argument that is nowhere, or a name that cannot be read, is the call's to refuse
		if r := recover(); r != nil {
			if !callsOwn(r) {
				panic(r)
			}
			held = false
		}
	}()
	path, ok := frozenCall(p, name, a)
	if !ok || !p.freezeHolds(name, path, a) {
		return false
	}
	p.holdForThaw()
	return true
}

// freezeHolds is whether a freeze holds a change, by the call named name, to the file at a
// canonical path.
func (p *Process) freezeHolds(name, path string, a []uint64) bool {
	m := p.m
	if m.frozenBy == nil || under(path, "/dev") {
		return false
	}
	mount := p.volumeAt(path).mount
	switch {
	case m.frozenBy == p && mount == m.frozenMount && name != "open" && name != "openat":
		// limit(unmeasured): what the process that froze a volume does to it but make a file
		p.unimplemented(name+" of the volume the process froze (F_FREEZE_FS)", a)
		return false
	case mount == m.frozenMount: // a file the one that froze it makes there it never makes
	case m.frozenBy == p:
		return false
	case m.frozenMount == "/" && mount == "/System/Volumes/Data":
	case m.frozenMount == "/":
		// limit(unmeasured): what a freeze of the system volume holds of the volumes but it and the data volume
		p.unimplemented(name+" of "+mount+" while the system volume is frozen (F_FREEZE_FS)", a)
		return false
	default:
		return false
	}
	return true
}

// frozenCall is, of a call that changes a file or reads an extended attribute of one (what a
// freeze holds), the canonical path of the file; ok is false for any other. Calls by a
// descriptor and by name that were not measured are taken as the ones that were, and so are
// the guarded, extended and protection-class forms of the calls, which change a file through
// the same vnode operations (vfs_syscalls.c, kern_guarded.c).
//
// limit(unmeasured): fdatasync, fchmod, fchown, futimes, chflags, links, clones, copyfile, special files, exchangedata, delete, removing and listing extended attributes and attribute lists, and the guarded, extended and protection-class forms of the calls, held while a volume is frozen as the measured calls are
func frozenCall(p *Process, name string, a []uint64) (path string, ok bool) {
	byFD := func(n uint64) (string, bool) {
		f := p.fds[n]
		if f == nil || noVnode(f) {
			return "", false
		}
		switch f.(type) {
		case *ttyFD, *fseDeviceFD, *diskFD, *stdioFile:
			return "", false
		}
		return f.base().path, f.base().path != ""
	}
	const cwd = uint64(uint32(0xFFFFFFFE)) // AT_FDCWD as a register has it
	byName := func(dirfd, at uint64) (string, bool) {
		s := p.cstr(at)
		if s == "" {
			return "", false
		}
		if !strings.HasPrefix(s, "/") {
			dir := p.workingDirectory()
			if int32(dirfd) != atFDCWD {
				var errno int64
				if dir, errno = p.descriptorDirectory(dirfd & 0xFFFFFFFF); errno != 0 {
					return "", false // the call refuses it
				}
			}
			s = strings.TrimSuffix(dir, "/") + "/" + s
		}
		return canonical(s), true
	}
	const makesOrEmpties = 0x200 | 0x400 // O_CREAT, O_TRUNC
	switch name {
	case "write", "writev", "pwrite", "pwritev", "fsync", "fdatasync", "ftruncate", "fchmod", "fchown",
		"futimes", "fchflags", "fsetxattr", "fgetxattr", "fremovexattr", "flistxattr", "fsetattrlist",
		"guarded_write_np", "guarded_pwrite_np", "guarded_writev_np", "guarded_ftruncate_np", "fchmod_extended":
		return byFD(a[0])
	case "open", "open_extended", "open_dprotected_np":
		if a[1]&makesOrEmpties != 0 {
			return byName(cwd, a[0])
		}
	case "openat", "openat_dprotected_np":
		if a[2]&makesOrEmpties != 0 {
			return byName(a[0], a[1])
		}
	case "guarded_open_np", "guarded_open_dprotected_np":
		if a[3]&makesOrEmpties != 0 {
			return byName(cwd, a[0])
		}
	case "mkdir", "unlink", "rmdir", "chmod", "chown", "lchown", "utimes", "lutimes", "setxattr", "getxattr",
		"removexattr", "listxattr", "setattrlist", "truncate", "chflags", "lchflags", "mkfifo", "mknod", "rename",
		"link", "exchangedata", "delete", "mkdir_extended", "chmod_extended", "mkfifo_extended":
		return byName(cwd, a[0])
	case "symlink", "copyfile":
		return byName(cwd, a[1])
	case "mkdirat", "unlinkat", "fchmodat", "fchownat", "utimensat", "setattrlistat", "renameat", "renameatx_np",
		"linkat", "mkfifoat", "mknodat", "clonefileat", "fchflagsat":
		return byName(a[0], a[1])
	case "symlinkat", "fclonefileat":
		return byName(a[1], a[2])
	}
	return "", false
}
