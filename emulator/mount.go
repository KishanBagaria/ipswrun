package emulator

import (
	"strings"
	"syscall"
)

// XNU bsd/vfs/vfs_syscalls.c checks flags before the type for fmount,
// but resolves the target before reading a MAC label for __mac_mount.
func sysMount(p *Process, a []uint64) int64    { return p.mountRequest(a, false, 0) }
func sysMacMount(p *Process, a []uint64) int64 { return p.mountRequest(a, false, a[4]) }
func sysFmount(p *Process, a []uint64) int64   { return p.mountRequest(a, true, 0) }

func (p *Process) mountRequest(a []uint64, byFD bool, label uint64) int64 {
	const (
		readOnly    = 0x1
		union       = 0x20
		cprotect    = 0x80
		rootFS      = 0x4000
		update      = 0x10000
		reload      = 0x40000
		noFollow    = 0x08000000
		imageSource = 0x20000000
	)
	flags := uint32(a[2])
	if byFD {
		if flags&(rootFS|imageSource) != 0 {
			return -eNOTSUP
		}
		if flags&union != 0 {
			return -ePERM
		}
	}

	var name [15]byte // MFSNAMELEN includes the terminator for copyinstr
	n := 0
	for ; n < len(name); n++ {
		name[n] = p.read(a[0]+uint64(n), 1)[0]
		if name[n] == 0 {
			break
		}
	}
	if n == len(name) {
		return -eNAMETOOLONG
	}
	kind := string(name[:n])
	var path string
	var info fileInfo
	var errno int64
	if byFD {
		f := p.fds[uint64(uint32(a[1]))]
		if f == nil {
			return -eBADF
		}
		if !hasVnode(f) {
			return -eINVAL
		}
		path = f.base().path
		if path == "/" {
			return -eBUSY
		}
		info, errno = p.describeFD(f)
	} else {
		path = p.cstr(a[1])
		if flags&noFollow != 0 {
			if p.linkOnTheWay(^uint64(1), a[1]) {
				return -eLOOP
			}
			if _, i, err := p.describeNamed("mount", strings.TrimRight(path, "/"), false); err == 0 && i.mode&syscall.S_IFMT == syscall.S_IFLNK {
				return -eLOOP
			}
		}
		var t target
		t, info, errno = p.describePath("mount", path, true)
		path = t.path
	}
	if errno != 0 {
		return errno
	}
	if flags == imageSource {
		p.unimplemented("mount image source relocation", a)
		return -eNOSYS
	}
	if label != 0 {
		if p.u64(label) < 2 {
			return -eINVAL
		}
		if _, _, errno := p.macAsked(label); errno != 0 {
			return errno
		}
	}
	// __mac_mount on release iOS disallows union mounts and writable
	// root updates. On macOS a union mount on / is a fresh mount.
	if flags&union != 0 && p.cache.Platform.Embedded() {
		return -ePERM
	}
	if path == "/" {
		flags |= update
		if p.cache.Platform.Embedded() {
			if flags&readOnly == 0 {
				return -ePERM
			}
		} else if flags&union != 0 {
			flags &^= update
		}
	}
	if flags&update != 0 {
		if !p.mountedOn(path) {
			return -eINVAL
		}
		// mount_common uses the existing mount's driver, flags and
		// f_owner. The type was copied in but isn't looked up again.
		stat := p.statfsAt(path)
		current := le.Uint32(stat[64:])
		if current == 0 && (flags&reload != 0 || flags&cprotect == 0) {
			// volumeAt omits flags when they aren't known.
			p.unimplemented("mount update with unknown current mount flags", a)
			return -eNOSYS
		}
		if flags&reload != 0 && current&readOnly == 0 {
			return -eNOTSUP
		}
		if current&cprotect != 0 && flags&cprotect == 0 {
			return -eINVAL
		}
		if p.uid != 0 && p.uid != le.Uint32(stat[56:]) {
			return -ePERM
		}
		p.unimplemented("update of an existing mount", a)
		return -eNOSYS
	}
	// limit(diverge): the guest VFS registry contains only APFS and devfs. Other drivers present on a device can be missing here.
	if kind != "apfs" && kind != "devfs" {
		return -eNODEV
	}
	// prepare_coveredvp checks ownership before the vnode type.
	if p.uid != 0 && p.m.ownerOf(info).UID != p.uid {
		return -ePERM
	}
	if info.mode&syscall.S_IFMT != syscall.S_IFDIR {
		return -eNOTDIR
	}
	p.unimplemented("mount of "+kind+" on a directory", a)
	return -eNOSYS
}
