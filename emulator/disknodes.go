package emulator

import (
	"strings"
	"syscall"
)

// A disk's device nodes, as a program sees them in /dev: the nodes the disk's driver made in
// the kernel's devfs (kext_devfs.go), with the owner, permissions and device number it gave
// them, opened, read and asked through the driver's own entries in the kernel's device switch,
// as the kernel's vnode layer hands a descriptor's calls on a device node to them (spec_open,
// spec_read, spec_ioctl, spec_close).

// diskNodeNamed is the disk's node a path names, or nil.
func (p *Process) diskNodeNamed(path string) *devfsNode {
	k := p.m.kext
	if k == nil {
		return nil
	}
	name, ok := strings.CutPrefix(p.absolute(path), "/dev/")
	if !ok || name == "" || strings.Contains(name, "/") {
		return nil
	}
	return k.diskNode(name)
}

// diskNodeInfo is what stat says of a disk's node: devfs's (devfs_getattr), with the device's
// number, the size of an I/O of a block device (BLKDEV_IOSIZE) or a character device
// (MAXPHYSIO), the time it was made as when it was last written and changed, and as when it was
// last read until it is, and no time it was born, as measured on macOS 27.2.
//
// limit(unmeasured): a read moves the node's time of access on at once; devfs, by the source, does so at most once in a few seconds (devfs_update_needed) and marks it for later otherwise
func diskNodeInfo(n *devfsNode) fileInfo {
	kind := uint16(syscall.S_IFCHR)
	if n.Block {
		kind = syscall.S_IFBLK
	}
	return fileInfo{dev: devfsID, rdev: n.Dev, ino: crcInode("/dev/"+n.Name) | 1, mode: kind | n.Perms, owner: &Owner{UID: n.UID, GID: n.GID},
		mtime: n.Made / 1e9, times: [4]int64{max(n.Read, n.Made), n.Made, n.Made, 0}, timed: true}
}

// fmask is what of an open's flags its descriptor keeps (FMASK: FREAD, FWRITE, FAPPEND,
// FASYNC, FFSYNC, FFDSYNC, FNONBLOCK and FEXEC), which its ioctls are given.
const fmask = 0x1 | 0x2 | 0x8 | 0x40 | 0x80 | 0x400000 | 0x4 | 0x40000000

// diskFD is a descriptor of a disk's node.
type diskFD struct {
	refFD
	node  *devfsNode
	vnode *kextVnode
	fmode uint64 // what the open was, as the kernel has it (FFLAGS)
}

func (f *diskFD) accessMode() uint64 { return uint64(f.flags & 3) }

// fflag is the open file's flags as the kernel has them now (fg_flag): what it was opened for,
// and what fcntl has set since of what it may (F_SETFL), which the device's ioctls and reads are
// given.
func (f *diskFD) fflag() uint64 {
	return f.fmode&^fileSettable | uint64(f.status().flags&fileSettable)
}

// openDisk opens a disk's node: an open with an access mode that is none of the three
// (O_ACCMODE, 3), or to make a directory, is refused (EINVAL), one of it as a directory is
// refused (ENOTDIR), and one to make it is refused, as it is there (EEXIST), as measured on
// macOS 27.2 and 27.3; what its
// permissions do not let who asks do is refused (EACCES), and then the device's own open is
// asked (spec_open), with the open's flags as the kernel has them (FFLAGS: FREAD and FWRITE for
// O_RDONLY, O_WRONLY and O_RDWR).
func (p *Process) openDisk(path string, flags uint64) (int64, bool) {
	n := p.diskNodeNamed(path)
	if n == nil {
		return 0, false
	}
	switch {
	case flags&3 == 3, flags&(oCreate|oDirectory) == oCreate|oDirectory:
		return -eINVAL, true
	case asDirectory(path):
		return -eNOTDIR, true
	case flags&(oCreate|oExcl) == oCreate|oExcl:
		return -eEXIST, true
	case flags&oDirectory != 0:
		return -eNOTDIR, true
	}
	want := map[uint64]uint16{0: 4, 1: 2, 2: 6}[flags&3]
	if !p.permits(diskNodeInfo(n), want) {
		return -eACCES, true
	}
	k := p.m.kext
	_, v := k.deviceNode("/dev/" + n.Name)
	fmode := (flags + 1) & 0xFFFFFFFF
	restore := k.callingAs(p)
	err := k.openDevice(v, fmode, k.bsdProcFor(p))
	restore()
	if err != 0 {
		return -int64(err), true
	}
	v.usecount++
	f := &diskFD{refFD: refFD{fdBase: fdBase{path: "/dev/" + n.Name, flags: uint32(flags) & 3}, refs: 1}, node: n, vnode: v, fmode: fmode}
	f.opened(flags)
	return int64(p.newFD(f)), true
}

// drop is close: the device is closed at its last close (spec_close).
func (f *diskFD) drop(p *Process) {
	f.refs--
	if f.refs > 0 {
		return
	}
	k := p.m.kext
	restore := k.callingAs(p)
	k.closeDevice(f.vnode, f.fflag(), k.bsdProcFor(p))
	restore()
}

func (f *diskFD) fstat(*Process) ([]byte, int64) { return statBuf(diskNodeInfo(f.node), user{}), 0 }

// ioctl is the kernel's ioctl of a device's node: its argument copied in where the command
// says it is read (IOC_IN), or zeroed where it is only written (IOC_OUT), or the argument itself
// where it is neither (IOC_VOID); the commands the vnode layer answers itself (vn_ioctl); and
// the device's own ioctl (spec_ioctl), whose result is copied out where the command says it is
// written.
func (f *diskFD) ioctl(p *Process, a []uint64) int64 {
	const (
		iocVoid                     = 0x20000000
		iocOut                      = 0x40000000
		iocIn                       = 0x80000000
		iocparmMask                 = 0x1FFF
		fiodtype                    = 0x4004667a
		tiocRevoke, tiocRevokeClear = 0x20007451, 0x2000745a
		dkiocSetBlockSize           = 0x80046418
		fsiocAuthFS                 = 0x80044a01
	)
	cmd, arg := uint32(a[1]), a[2]
	size := uint64(cmd >> 16 & iocparmMask)
	switch cmd {
	case ioctlCloseOnExec, ioctlKeepOnExec: // the kernel's ioctl itself
		return p.fileIoctl(f, a)
	case tiocRevoke, tiocRevokeClear, fsiocAuthFS:
		return -eNOTTY
	case dkiocSetBlockSize:
		return -ePERM
	}
	if cmd&iocIn != 0 && size > 0 && !p.readableAll(arg, size) {
		return -eFAULT
	}
	k := p.m.kext
	if cmd == fiodtype {
		p.write(arg, le32(k.deviceType(f.vnode.dev, f.vnode.kind == vnodeBlock)))
		return 0
	}
	data := k.mallocZero(max(size, 8))
	defer k.free(data)
	switch {
	case cmd&iocIn != 0 && size > 0:
		k.write(data, p.read(arg, size))
	case cmd&iocVoid != 0 && size == 0:
		k.write(data, le64(arg))
	}
	restore := k.callingAs(p)
	err := k.call(k.deviceSwitch(f.vnode, 24, 32), uint64(f.vnode.dev), uint64(cmd), data, f.fflag()&fmask, k.bsdProcFor(p)) & 0xFFFFFFFF
	restore()
	if err != 0 {
		return -int64(err)
	}
	if cmd&iocOut != 0 && size > 0 {
		p.write(arg, k.read(data, size))
	}
	return 0
}

// readAt is a read of a disk's node at an offset: of a raw node, the device's own read (spec_read
// of a character device), given the kernel's description of where the bytes go (a uio of the
// kernel's own making, of the kernel's memory) and how the open was (IO_NDELAY for FNONBLOCK).
//
// limit(divergence): a read of a disk's block node, which the kernel reads through its buffer cache in the device's blocks, stops the run; its raw node is read as a Mac's is
func (f *diskFD) readAt(p *Process, off, n uint64) ([]byte, int64) {
	if f.fmode&1 == 0 { // FREAD
		return nil, -eBADF
	}
	if f.node.Block {
		p.unimplemented("a read of a disk's block node "+f.path+", which the kernel reads through its buffer cache", []uint64{off, n})
		return nil, -eNOSYS
	}
	if n == 0 {
		return nil, 0
	}
	n = min(n, 1<<30)
	k := p.m.kext
	const uioSysspace, uioRead, ioNdelay, fnonblock = 2, 0, 0x10, 0x4
	uioCreate, uioAddiov, uioResid, uioFree := k.symByName["_uio_create"], k.symByName["_uio_addiov"], k.symByName["_uio_resid"], k.symByName["_uio_free"]
	if uioCreate == 0 || uioAddiov == 0 || uioResid == 0 || uioFree == 0 {
		stopKind(StopUnimplemented, "kext host: the kernel's uio_create, uio_addiov, uio_resid or uio_free is not among its symbols")
	}
	ioflag := uint64(0)
	if f.fflag()&fnonblock != 0 {
		ioflag |= ioNdelay
	}
	defer k.callingAs(p)()
	buf := k.malloc(n)
	defer k.free(buf)
	uio := k.call(uioCreate, 1, off, uioSysspace, uioRead)
	if uio == 0 {
		return nil, -eNOMEM
	}
	defer k.call(uioFree, uio)
	if err := k.call(uioAddiov, uio, buf, n) & 0xFFFFFFFF; err != 0 {
		return nil, -int64(err)
	}
	err := k.call(k.deviceSwitch(f.vnode, 0, 16), uint64(f.vnode.dev), uio, ioflag) & 0xFFFFFFFF
	f.node.Read = p.m.clock.now().UnixNano()
	done := n - k.call(uioResid, uio)
	if err != 0 && done == 0 {
		return nil, -int64(err)
	}
	return k.read(buf, done), 0
}

func (f *diskFD) pread(p *Process, off, n uint64) ([]byte, int64) { return f.readAt(p, off, n) }

func (f *diskFD) read(p *Process, a []uint64) int64 {
	data, errno := f.readAt(p, uint64(f.pos), a[2])
	if errno != 0 {
		return errno
	}
	p.write(a[1], data)
	f.pos += int64(len(data))
	return int64(len(data))
}

// lseek of a device's node moves its position as of a file of no size (VNOP_GETATTR of a
// device has none).
func (f *diskFD) lseek(p *Process, off int64, whence int32, a []uint64) int64 {
	pos := seekOffset(f.pos, 0, off, whence, false)
	if pos < 0 {
		return pos
	}
	f.pos = pos
	return pos
}

// write of a disk's node stops the run: no write of a disk's node has been measured.
func (f *diskFD) write(p *Process, a []uint64) int64 {
	if f.fmode&2 == 0 { // FWRITE
		return -eBADF
	}
	p.unimplemented("a write to a disk's node "+f.path, a)
	return -eNOSYS
}

func (f *diskFD) pwrite(p *Process, a []uint64) int64 { return f.write(p, a) }
