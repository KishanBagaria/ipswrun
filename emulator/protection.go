package emulator

import (
	"fmt"
	pathpkg "path"
	"slices"
	"strings"
	"syscall"
	"time"
)

// What is asked of a file besides its bytes and its mode, by the calls daemons make of the files
// they keep: its class of protection (F_GETPROTECTIONCLASS, F_SETPROTECTIONCLASS and the opens
// that make a file of a class), that one writer writes it (F_SINGLE_WRITER), a lock on part of
// it waited for only so long (F_OFD_SETLKWTIMEOUT), and what fsctl and ffsctl ask of the file
// system it is on. All of it as a Mac's kernel of macOS 27.2.1 was measured to answer a user's
// process (tests/kernel/files/filectl.c); nothing here was measured as root or on an iPhone.
//
// A class says when a file's bytes can be read on a device that is locked. Nothing is locked
// here and no class is enforced: it is kept and said back, and handed down as a Mac hands it
// down. A file has class 3 unless it was given another. A directory's class is what a file or
// a directory made in it is given, and 0 is none, which the directories of a Mac's data volume
// have (the home, /private/var, /Users, /Library, the temporary folders) unless given one.

const (
	classOfFiles     = 3         // PROTECTION_CLASS_C, which a file has that was given none
	flagSingleWriter = 0x4000000 // as F_GETFL says it of a file told it has one writer

	fsctlMarkPurgeable = 0xc0084a44 // APFS_MARK_PURGEABLE (_IOWR('J', 68, uint64_t))
	fsctlGraftInfo     = 0xc0104a66 // FSIOC_GET_GRAFT_INFO (_IOWR('J', 102, 16 bytes)): the images grafted into a file's volume
	fsctlVolumeUUID    = 0x40104a60 // _IOR('J', 96, 16 bytes), of APFS's own: the UUID of the volume a file is on
	fsctlCASFlags      = 0xc00c4114 // FSIOC_CAS_BSDFLAGS

	// systemVolumeUUID is what the system volume says its UUID is to fsctl, which on a Mac is
	// not what getattrlist says of / (that is the mounted snapshot's), as measured.
	systemVolumeUUID = "ipswrun system \x00"
)

// ctlKind is what a descriptor or a path is of, as far as these calls tell things apart.
type ctlKind int

const (
	ctlOther  ctlKind = iota // something none of this was measured of
	ctlNoFile                // a pipe or a socket
	ctlDevice                // a device of /dev
	ctlDevDir                // a directory of /dev
	ctlSystem                // a file or a directory of the system volume
	ctlOwn                   // a file, a directory or a link under the home or a mount
)

// ctlOfPath is the kind of what a resolved path names.
func (p *Process) ctlOfPath(t target, mode uint16) ctlKind {
	switch {
	case t.root != nil:
		return ctlOwn
	case under(t.path, "/dev") && t.kind == hostFD && mode&syscall.S_IFMT == syscall.S_IFCHR:
		return ctlDevice
	case under(t.path, "/dev") && mode&syscall.S_IFMT == syscall.S_IFDIR:
		return ctlDevDir
	case p.onSystem(t):
		return ctlSystem
	}
	return ctlOther
}

// ctlOf is the kind of what a descriptor is of, and what a stat says of it.
func (p *Process) ctlOf(f fd) (ctlKind, fileInfo) {
	if isStreamFD(f) {
		return ctlNoFile, fileInfo{}
	}
	k, path := fdKindOf(f), f.base().path
	if path == "" || (k != hostFD && k != dirFD && k != cacheFD && k != dataFD) {
		return ctlOther, fileInfo{}
	}
	info, errno := p.describeFD(f)
	if errno != 0 {
		return ctlOther, fileInfo{}
	}
	t, ok := p.resolve(path)
	if !ok && k != hostFD {
		return ctlOther, info
	}
	if k == hostFD {
		t.kind = hostFD // whatever is at its name now, it is the file it was opened as
	}
	return p.ctlOfPath(t, info.mode), info
}

// hostFileOfFD is the host's file behind a descriptor of the home's or a mount's.
func hostFileOfFD(f fd) (hostFile, int64) {
	hf, ok := f.(*hostFileFD)
	if !ok {
		return hostFile{}, -eBADF
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(hf.host, &st); err != nil {
		return hostFile{}, hostErrno(err)
	}
	return hostFileOf(&st), 0
}

// classOfDir is the class of a directory under the home or a mount: what it was given, or none.
func (m *Machine) classOfDir(id hostFile) int8 { return m.classes[id] }

// classOfFile is the class of a file under the home or a mount.
func (m *Machine) classOfFile(id hostFile) int8 {
	if c, ok := m.classes[id]; ok {
		return c
	}
	return classOfFiles
}

// inheritClass gives a file or a directory that was just made in a directory that directory's
// class, if it has one. A link has none, as measured.
func (p *Process) inheritClass(made, dir *syscall.Stat_t) {
	class := p.m.classOfDir(hostFileOf(dir))
	if kind := made.Mode & syscall.S_IFMT; class != 0 && (kind == syscall.S_IFDIR || kind == syscall.S_IFREG) {
		p.m.classes[hostFileOf(made)] = class
	}
}

// getClass is F_GETPROTECTIONCLASS. A pipe and a socket are EBADF and a device has none
// (ENOTSUP); everything of the system volume is 3.
func (p *Process) getClass(f fd, a []uint64) int64 {
	switch kind, info := p.ctlOf(f); kind {
	case ctlNoFile:
		return -eBADF
	case ctlDevice, ctlDevDir:
		return -eNOTSUP
	case ctlSystem:
		return classOfFiles
	case ctlOwn:
		id, errno := hostFileOfFD(f)
		switch {
		case errno != 0:
			return errno
		case info.mode&syscall.S_IFMT == syscall.S_IFDIR:
			return int64(p.m.classOfDir(id))
		case info.mode&syscall.S_IFMT == syscall.S_IFREG:
			return int64(p.m.classOfFile(id))
		}
	}
	k, path := fdKindOf(f), f.base().path
	if k == dirFD && path == dataMount { // the data volume's own directory
		return 0
	}
	// The release's own files that are no file of the system volume's here: the shared cache's
	// (in the cryptex, /System/Cryptexes/OS) and dyld's. Of the system's, as that is: as
	// measured of them on a Mac.
	if (k == cacheFD || k == dataFD) && path != "" {
		return 3
	}
	if path != "" && k != specialFD && (under(path, "/System/Cryptexes") || under(path, "/System/Volumes/Preboot/Cryptexes") || path == "/usr/lib/dyld") { // files and folders of the cryptex, as measured
		return 3
	}
	p.unimplemented(fmt.Sprintf("fcntl request 63 of this kind of descriptor (%s)", path), a)
	return -eINVAL
}

// setClass is F_SETPROTECTIONCLASS, which is for who may write the file, whatever the
// descriptor was opened for; anyone else is told EBADF, as a user is of the system volume. A
// file may be given 1, 2 and 3, and 4 gives it 3; 6 and 7 are refused (EPERM), and a file that
// has 6, which only an open can give it, is given no other. A directory may be given 0 to 3,
// and 4 and 7 give it 3. Any other class is EINVAL. A device takes anything and has no class
// after. A Mac says EBUSY now and then of a file whose bytes it has not written out yet, which
// nothing here does.
func (p *Process) setClass(f fd, arg uint64, a []uint64) int64 {
	class := int32(arg)
	kind, info := p.ctlOf(f)
	switch kind {
	case ctlNoFile:
		return -eBADF
	case ctlDevice:
		return 0
	case ctlSystem:
		if p.uid != 0 {
			return -eBADF
		}
	case ctlOwn:
		id, errno := hostFileOfFD(f)
		if errno != 0 {
			return errno
		}
		if !p.permits(info, 2) {
			return -eBADF
		}
		switch info.mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			switch class {
			case 0:
				delete(p.m.classes, id)
			case 1, 2, 3:
				p.m.classes[id] = int8(class)
			case 4, 7:
				p.m.classes[id] = classOfFiles
			default:
				return -eINVAL
			}
			return 0
		case syscall.S_IFREG:
			switch was := p.m.classOfFile(id); {
			case class != 1 && class != 2 && class != 3 && class != 4 && class != 6 && class != 7:
				return -eINVAL
			case class == 6 || class == 7 || was == 6:
				return -ePERM
			case class == 4:
				class = classOfFiles
			}
			p.m.classes[id] = int8(class)
			return 0
		}
	}
	p.unimplemented("fcntl request 64 of this kind of descriptor, or by root of the system volume", a)
	return -eINVAL
}

// singleWriter is F_SINGLE_WRITER: a file told that one writer writes it, or with 0 that it is
// not so, which F_GETFL says back. It is for how writes are throttled, and nothing is here. A
// file, a directory and a device take it; a pipe and a socket are EBADF.
func (p *Process) singleWriter(f fd, arg uint64, a []uint64) int64 {
	switch kind, _ := p.ctlOf(f); kind {
	case ctlNoFile:
		return -eBADF
	case ctlDevice, ctlSystem, ctlOwn:
		if s := f.base().status(); arg != 0 {
			s.flags |= flagSingleWriter
		} else {
			s.flags &^= flagSingleWriter
		}
		return 0
	}
	p.unimplemented("fcntl request 76 of this kind of descriptor", a)
	return -eINVAL
}

// lockTimeout is how long F_OFD_SETLKWTIMEOUT waits, from the timespec after its flock: no
// time at all, or a time below zero, is to wait with no end, as measured of {0, 0}, {-1, 0}
// and {0, -1}. ok is false for the times that were not measured.
func (p *Process) lockTimeout(arg uint64) (wait time.Duration, ok bool) {
	raw := p.read(arg+flockSize, 16)
	sec, nsec := int64(le.Uint64(raw)), int64(le.Uint64(raw[8:]))
	switch {
	case sec < 0 && nsec == 0, sec == 0 && nsec < 0:
		return 0, true
	case sec < 0 || nsec < 0 || sec > 1<<32:
		return 0, false
	}
	return time.Duration(sec)*time.Second + time.Duration(nsec), true
}

// openProtected is the opens that say a file's class (open_dprotected_np, openat_dprotected_np
// and guarded_open_dprotected_np). The class is for a file the open makes, and is not looked
// at otherwise, not even to see that it is one: -1 is the class the directory hands down, 1, 2,
// 3 and 6 are themselves, 4 makes a file of 3, 7 is refused (EPERM) and any other is EINVAL,
// with no file made. Of the flags that go with it, the one that asks for a file to be
// authenticated is EINVAL, and those for a file's bytes as the disk has them are EINVAL of an
// open to write; without their being decrypted is refused a user (EPERM). The other bits are
// not looked at, as measured of each.
func (p *Process) openProtected(path string, flags, class, dpflags, mode uint64, a []uint64) int64 {
	const rawEncrypted, rawUnencrypted, authenticate, create = 1, 2, 4, 0x200
	_, _, there := p.describePath("open", path, true)
	switch {
	case dpflags&authenticate != 0:
		return -eINVAL
	case dpflags&(rawEncrypted|rawUnencrypted) != 0 && flags&3 != 0:
		return -eINVAL
	case dpflags&rawUnencrypted != 0:
		switch {
		case there == 0 && p.uid != 0:
			return -ePERM
		case there == -eNOENT && flags&create == 0:
			return -eNOENT
		}
		// As measured, a file that is not there is made and the open then refused.
		p.unimplemented("an open for a file's bytes as the disk has them, not decrypted (O_DP_GETRAWUNENCRYPTED), by root or of a file to be made", a)
		return -eNOSYS
	case dpflags&rawEncrypted != 0:
		if there == -eNOENT && flags&create == 0 {
			return -eNOENT
		}
		p.unimplemented("an open for a file's bytes as the disk has them, encrypted (O_DP_GETRAWENCRYPTED)", a)
		return -eNOSYS
	}
	making := flags&create != 0 && there == -eNOENT
	if c := int32(class); making && c != -1 && c != 1 && c != 2 && c != 3 && c != 4 && c != 6 {
		_, writable := p.writableTarget(path)
		_, _, dir := p.describePath("open", pathpkg.Dir(p.absolute(path)), true)
		switch {
		case dir != 0: // the directory it would be in is looked for first
			return dir
		case !writable:
			p.unimplemented(fmt.Sprintf("an open that makes a file of class %d where no file is made", c), a)
			return -eNOSYS
		case c == 7:
			return -ePERM
		}
		return -eINVAL
	}
	n := p.doOpen(path, flags, mode)
	if n < 0 || !making {
		return n
	}
	f := p.fds[uint64(n)]
	if _, isHost := f.(*hostFileFD); !isHost {
		return n
	}
	if id, errno := hostFileOfFD(f); errno == 0 {
		switch c := int32(class); c {
		case 1, 2, 3, 6:
			p.m.classes[id] = int8(c)
		case 4:
			p.m.classes[id] = classOfFiles
		}
	}
	return n
}

// fsctlOf answers what fsctl and ffsctl ask of the file system a file is on, of the requests
// that were measured:
//
// The UUID of the file's volume, which is APFS's own request (its 96th): for a file of the
// home or the data volume what getattrlist says the volume's is, and for one of the system
// volume another. A device is ENOTTY, as it is of every request by the source, and a directory
// of /dev ENOTSUP.
//
// A file's flags set only if they are what the caller thinks they are (FSIOC_CAS_BSDFLAGS,
// which copyfile asks): {expected, new, actual}, and what they were is said back whether they
// were changed or not. The new ones are judged first, whatever the file's are: compressed is
// refused (EPERM), which chflags takes, and the system's are refused a user.
func (p *Process) fsctlOf(kind ctlKind, path string, byPath bool, id func() (hostFile, int64), cmd, data, options uint64, a []uint64) int64 {
	if kind == ctlDevice {
		return -eNOTTY
	}
	switch cmd {
	case fsctlVolumeUUID:
		uuid := ""
		switch kind {
		case ctlDevDir:
			return -eNOTSUP
		case ctlSystem:
			uuid = systemVolumeUUID
		case ctlOwn:
			uuid = p.volumeAt(path).uuid
		}
		switch {
		case uuid == "" || options&^5 != 0:
			p.unimplemented("fsctl for the UUID of the volume of what is neither the system volume's nor the home's or a mount's, or with options not measured", a)
			return -eNOSYS
		case data == 0:
			return -eFAULT
		}
		p.write(data, []byte(uuid))
		return 0
	case fsctlCASFlags:
		const user, system, compressed = 0xffff, 0x3fff0000, 0x20 // UF_SETTABLE, SF_SETTABLE, UF_COMPRESSED
		if kind == ctlDevDir {
			return -eNOTSUP
		}
		if kind != ctlSystem && kind != ctlOwn || options&^1 != 0 || options != 0 && !byPath {
			break
		}
		if data == 0 {
			return -eFAULT
		}
		asked := p.read(data, 12)
		expected, flags := le.Uint32(asked), le.Uint32(asked[4:])
		file, errno := id()
		switch {
		case errno != 0: // the system volume's, which a user does not own
			return errno
		case flags&compressed != 0:
			return -ePERM
		case flags&system != 0 && p.uid != 0:
			return -ePERM
		case p.uid != 0 && p.m.owned(file).UID != p.uid:
			return -eACCES // as measured of a file of root's on the data volume
		case flags&^(user|system) != 0 && expected == p.m.flags[file]:
			p.unimplemented(fmt.Sprintf("fsctl setting a file's flags to %#x, which has bits that are no flag", flags), a)
			return -eNOSYS
		}
		actual := p.m.flags[file]
		if actual == expected {
			if errno := p.chflags(file, flags, a); errno != 0 {
				return errno
			}
		}
		p.write(data+8, le32(actual))
		return 0
	case fsctlMarkPurgeable: // as measured on macOS 27.2.1
		if kind == ctlDevDir {
			return -eNOTSUP
		}
		if data == 0 {
			return -eFAULT
		}
		req := p.u64(data)
		file, errno := id()
		if errno != 0 {
			return errno
		}
		if p.uid != 0 && p.m.owned(file).UID != p.uid {
			return -ePERM
		}
		if req&(1<<8) != 0 && p.uid != 0 {
			return -ePERM
		}
		if req&(1<<19|1<<20|1<<23|1<<31) != 0 {
			return -eINVAL
		}
		p.write(data, le64(req))
		if p.m.purgeable == nil {
			p.m.purgeable = map[hostFile]uint64{}
		}
		p.m.purgeable[file] = req
		return 0
	case 0xc004682f: // HFSIOC_SET_HOTFILE_STATE (_IOWR('h', 47, 4 bytes), in Apple's hfs source)
		// Whether a file is one to keep on the fast part of a disk that has a fast part and a
		// slow one, which Foundation says never (4) of a directory it makes to replace an item
		// by. As measured of a user and of root (macOS 27.2.1 and 27.2): a directory of /dev is
		// ENOTSUP and no data EFAULT; what is said is one of to keep (1), not to (2) and never
		// to (4), anything else being EINVAL, of the system volume too; a file of the system
		// volume is EROFS; one the caller may not read is EACCES, a user's own of no mode
		// among them, and another's it may read is taken; and it is 0, with nothing of the file
		// changed that stat or its attributes' names show. The disk here has one part, as the
		// Macs measured have, so there is nothing for it to move. Not measured: asked by an open
		// file, and of a link itself, which is EINVAL where the link was to a file or to nothing.
		if !byPath || options != 0 {
			break
		}
		if kind == ctlDevDir {
			return -eNOTSUP
		}
		if data == 0 {
			return -eFAULT
		}
		if state := p.u32(data); state != 1 && state != 2 && state != 4 {
			return -eINVAL
		}
		if kind == ctlSystem {
			return -eROFS
		}
		if p.uid != 0 {
			if errno := p.accessFor(path, 4, true); errno != 0 {
				return errno
			}
		}
		return 0
	case 0xc1104a71: // APFSIOC_DIR_STATS_OP (_IOWR('J', 113, 272 bytes))
		// Turning a directory's statistics on ({1, 1, 28}, which containermanagerd asks of each
		// container it makes) is ENOTSUP on a Mac, of a directory, a file and the system
		// volume alike, for a user and for root (macOS 27.2 and 27.2.1). Of an iPhone, which
		// keeps such statistics of its apps' containers, not measured: it is answered as on a
		// Mac. Measured and not built: the other requests
		// (0, 2 and 3 answer 0 and fill in what they say, 4 and 5 are EINVAL).
		if kind == ctlDevDir || data == 0 || options != 0 {
			break
		}
		req := p.read(data, 16)
		if le.Uint32(req) != 1 || le.Uint32(req[4:]) != 1 || le.Uint64(req[8:]) != 28 {
			break
		}
		return -eNOTSUP
	case 0x80104102: // FSIOC_SET_PACKAGE_EXTS (_IOW('A', 2, a table's address, how many and how wide))
		// The endings of the names of the directories that are packages, which lsd tells the
		// kernel as it starts: a table of so many names of one width, kept for the one call
		// that asks whether a path is in a package (fcntl F_PATHPKG_CHECK, which is not built
		// and stops). A program without the entitlement is EPERM, and a table of none, of more
		// than 1024 or wider than 255 is EINVAL.
		//
		// limit(unmeasured): fsctl FSIOC_SET_PACKAGE_EXTS (the endings of packages' names, which lsd sets) is from the kernel's source (bsd/vfs/vfs_syscalls.c, set_package_extensions_table) and was not measured: it needs an entitlement no probe can have
		if !p.hasEntitlementAny("com.apple.private.kernel.set-package-extensions") {
			return -ePERM
		}
		if data == 0 {
			break
		}
		req := p.read(data, 16)
		count, width := int32(le.Uint32(req[8:])), int32(le.Uint32(req[12:]))
		if count <= 0 || count > 1024 || width <= 0 || width > 255 {
			return -eINVAL
		}
		p.m.packageExts = packageExtensions{Width: int(width), Names: slices.Clone(p.read(le.Uint64(req), uint64(count)*uint64(width)))}
		return 0
	case 0xc1204a43: // an APFS request (_IOWR('J', 67, 288 bytes)) that Time Machine's framework makes
		// The snapshot a file's volume is mounted from. As measured (macOS 27.2, a user's
		// program): a directory of /dev is ENOTSUP; with a record of zeros, a file of the data
		// volume or of Preboot, which are not mounted from one, is answered 0 and nothing is
		// written, and a file of the system volume is told its snapshot's identifier and name
		// (com.apple.os.update- and the system's own digest), which are not known here, so that
		// stops; a record that is not zeros is EINVAL of the system volume, and which part of
		// it is looked at was not found. Not measured on iOS.
		if kind == ctlDevDir {
			return -eNOTSUP
		}
		if data == 0 || p.cache.Platform.Embedded() || slices.ContainsFunc(p.read(data, 288), func(c byte) bool { return c != 0 }) {
			break
		}
		if mount := p.volumeAt(path).mount; mount != dataMount && mount != preboot {
			break
		}
		return 0
	case fsctlGraftInfo:
		// Which images are grafted into a file's volume and whether the file is in one, which
		// lsd asks. As measured (macOS 27.2.1, and 27.2 in a virtual machine with a probe signed
		// with the entitlement): a directory of /dev is ENOTSUP; a program without the
		// entitlement com.apple.private.apfs.get-graft-info is refused (EPERM), a user's and
		// root's alike; one with it is told of a file of the system volume or the data volume
		// that there are none and it is in none, with room for records or without, a buffer or
		// none. The grafts are the cryptexes', on the Preboot volume: a Mac says four there, by
		// numbers of its own disk, and of a file there it stops here. Not measured on iOS.
		const entitlement = "com.apple.private.apfs.get-graft-info"
		if kind == ctlDevDir {
			return -eNOTSUP
		}
		cryptexes := under(path, preboot) || under(path, "/System/Cryptexes") && path != "/System/Cryptexes"
		apfs := kind == ctlSystem || kind == ctlOwn || under(path, dataMount)
		if !strings.Contains(p.entitlements, entitlement) && (apfs || cryptexes) && !p.cache.Platform.Embedded() {
			return -ePERM
		}
		if !apfs || options&^1 != 0 || data == 0 || p.cache.Platform.Embedded() || cryptexes {
			break
		}
		p.write(data, make([]byte, 8)) // none, the first, in none, and the padding
		return 0
	}
	// Measured and not built, for what they change was not found: APFS's own requests 2
	// (0x80084a02, of a directory) and 44 (0x80044a2c), each of which a Mac answers 0 for a
	// user's own file.
	p.unimplemented(fmt.Sprintf("fsctl request %#x of a file that is there", cmd), a)
	return -eNOSYS
}

// sysFsctl is fsctl(path, what, data, options): something asked of the file system a file is
// on. Of nothing it is ENOENT, as measured.
func (p *Process) doFsctl(path string, cmd, data, options uint64, a []uint64) int64 {
	follow := options&1 == 0 // FSOPT_NOFOLLOW
	t, info, errno := p.describePath("fsctl", path, follow)
	if errno != 0 {
		return errno
	}
	return p.fsctlOf(p.ctlOfPath(t, info.mode), t.path, true, func() (hostFile, int64) {
		ct, id, errno := p.changeable(path, follow)
		if errno != 0 {
			return id, errno
		}
		if ct.mt.hasOverlay() {
			if err := ct.ensureUpper(p); err != nil {
				return hostFile{}, hostErrno(err)
			}
			_, id, errno = p.changeable(path, follow)
		}
		return id, errno
	}, cmd, data, options, a)
}

func sysFsctl(p *Process, a []uint64) int64 {
	return p.doFsctl(p.cstr(a[0]), a[1], a[2], a[3], a)
}

// sysFsctlat is fsctlat(dirfd, path, what, data, options) (syscall 249): fsctl resolved relative
// to dirfd, as in XNU bsd/vfs/vfs_syscalls.c.
func sysFsctlat(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 {
		return p.doFsctl(path, a[2], a[3], a[4], a)
	})
}

// sysFfsctl is ffsctl(fd, what, data, options), the same of an open file. A pipe and a socket
// are EINVAL, as measured.
func sysFfsctl(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	kind, _ := p.ctlOf(f)
	if kind == ctlNoFile {
		return -eINVAL
	}
	return p.fsctlOf(kind, f.base().path, false, func() (hostFile, int64) {
		p.ensureFDUpper(f)
		_, id, errno := p.changeableFD(a[0])
		return id, errno
	}, a[1], a[2], a[3], a)
}

// packageExtensions is the kernel's table of the endings of packages' names: so many names of
// one width, each ended with a zero byte if it is shorter.
type packageExtensions struct {
	Width int
	Names []byte
}
