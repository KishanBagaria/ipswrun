package emulator

import (
	pathpkg "path"
	"reflect"
	"strings"
	"syscall"
	"time"
)

// fileInfo is what the emulator knows about a file, however the guest asks: stat or getattrlist.
type fileInfo struct {
	dev     uint32
	rdev    uint32 // device number of a special file
	mode    uint16
	size    int64
	ino     uint64
	mtime   int64
	times   [4]int64 // when it was last read, written, changed and made, in nanoseconds: of a host file, and of a file of the system volume as the image has them
	timed   bool     // times says them; mtime, in seconds, is all four otherwise
	blocks  int64    // of a host file, the 512-byte blocks the host has set aside for it
	counted bool     // the host supplied blocks and links, including a possible zero
	links   uint32   // the names it has
	owner   *Owner   // if it is not the guests' user's (see Machine.owners)
	flags   uint32   // those it carries beside its mode (see chflags)
	acl     *acl     // its access control list, if it has one (see acls.go)
}

// An open file can lose its last name (linkcount.c). Only default to
// one when there is no measured count.
func (i fileInfo) linkCount() uint32 {
	if !i.counted && i.links == 0 {
		return 1
	}
	return i.links
}

// Directory entries and stat must agree, including for hard links. Guest
// inode overrides take precedence over the host's low 32 bits.
func (p *Process) listedInode(path string, host uint64) uint64 {
	if ino := p.inodes[path]; ino != 0 {
		return ino
	}
	return p.sharedInode(path, host)
}

// sharedInode is listedInode without the numbers the calling process alone has (its executable's).
func (p *Process) sharedInode(path string, host uint64) uint64 {
	if path == volumeOf(path).mount {
		return rootInode
	}
	if path == dataMount && !p.cache.Platform.Embedded() {
		return dataRootInode
	}
	if ino := host & 0xffffffff; ino != 0 {
		return ino
	}
	return crcInode(path)
}

// Image directory records, stat and getattrlist use the full APFS
// number. The mounted root and the executable and cache IDs supplied
// to dyld keep their overrides. Cryptex graft IDs require translation.
func (p *Process) imageInode(path string, inode *Inode) uint64 {
	if path == volumeOf(path).mount {
		return rootInode
	}
	if path == dataMount && !p.cache.Platform.Embedded() {
		return dataRootInode
	}
	if pinned := p.inodes[path]; pinned != 0 {
		return pinned
	}
	if inode != nil && !inode.Cryptex && inode.ObjectID != 0 {
		return inode.ObjectID
	}
	return crcInode(path)
}

// describe looks at a resolved path or an open descriptor. Paths with a pinned inode number
// report it; hostStat is consulted for a hostFD only. The inode number is remembered, so that
// fsgetpath can turn it back into the path.
func (p *Process) describe(kind fdKind, path string, size int64, inode *Inode, hostStat func(*syscall.Stat_t) error) (fileInfo, int64) {
	return p.describeFile(kind, path, size, inode, hostStat, true)
}

func (p *Process) describeFile(kind fdKind, path string, size int64, inode *Inode, hostStat func(*syscall.Stat_t) error, named bool) (fileInfo, int64) {
	v := volumeOf(path)
	info := fileInfo{dev: v.dev, mode: modeFile, size: size, ino: p.inodes[path], mtime: fixedMtime}
	if path == v.mount {
		info.ino = rootInode
	}
	switch kind {
	case hostFD, stdioFD:
		var st syscall.Stat_t
		if err := hostStat(&st); err != nil {
			return fileInfo{}, hostErrno(err)
		}
		info.mode, info.size, info.mtime, info.times, info.timed = uint16(st.Mode), st.Size, mtimeSeconds(&st), fileTimes(&st), true
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFLNK:
			info.mode = modeLink // as a Mac's file system has every link, whatever the host's says
			fallthrough
		case syscall.S_IFREG:
			info.links = uint32(st.Nlink)
			info.blocks, info.counted = int64(st.Blocks), true
		}
		id := hostFileOf(&st)
		if o := p.m.openRegular[id]; o != nil && o.unlinked {
			// A whiteout can leave the base inode linked on the host.
			info.links = 0
		}
		if len(p.m.mappedTimes) != 0 {
			info.times = p.m.visibleTimes(id, info.times)
			info.mtime = time.Unix(0, info.times[1]).Unix()
		}
		if p.m.fifos[id] { // a named pipe, which the host keeps as a file (see sysMkfifo)
			info.mode = syscall.S_IFIFO | info.mode&0o7777
		}
		if p.m.sockets[id] != nil { // a socket's name, likewise (see sysBind)
			info.mode = syscall.S_IFSOCK | info.mode&0o7777
		}
		if owner, ok := p.m.owners[id]; ok {
			info.owner = &owner
		}
		if kind == hostFD && st.Mode&syscall.S_IFMT == syscall.S_IFCHR && under(path, "/dev") && p.madeUp(0) != nil {
			info.owner = &Owner{} // a device is root's, as measured of a Mac's /dev/null, zero, random and urandom
		}
		if kind == hostFD && st.Mode&syscall.S_IFMT == syscall.S_IFCHR && hostDevice(path) {
			// The machine's devfs's node, of the device's number and times (see devtimes.go).
			info.dev, info.rdev = devfsID, darwinCharRdev(path)
			info.times = p.m.deviceTimes(path, p.m.clock.wall())
			info.mtime = info.times[1] / 1e9
		}
		info.flags = p.m.flags[id]
		if info.flags&flagVault != 0 && p.uid != 0 && !p.vaultPassed && !p.keepsVault(path) {
			// A user is told nothing of a data vault, its own folder's among them: lstat,
			// stat and getattrlist are EPERM, as measured of the vaults in a user's own
			// folders (macOS 27.2, the Mac as it is sold). That it is there (access with
			// nothing asked), its file system and going into it are not refused, and opening
			// it is (see doOpen).
			return fileInfo{}, -ePERM
		}
		info.acl = p.m.acls[id]
		if mode, ok := p.m.said[id]; ok {
			info.mode = info.mode&syscall.S_IFMT | mode
		}
		if info.ino == 0 {
			info.ino = p.listedInode(path, st.Ino)
		}
	case dirFD:
		info.mode, info.size = modeDir, 0
	}
	if inode != nil && kind != hostFD && kind != stdioFD { // as the release's volume has it
		info.mode = info.mode&syscall.S_IFMT | inode.Mode&0o7777
		info.owner = &Owner{inode.UID, inode.GID}
		info.flags = inode.Flags
		info.links = inode.Links
		// A Mac shows every file, directory and link of its system volume with one time for
		// all four, which is when the image's files were last written, whatever the image has
		// for a directory or a link: as measured of 1190 names on macOS 27.2.1 against that
		// release's image. A file is given its own, and the rest the time of a file every
		// release has.
		when := inode.Times[1]
		if info.mode&syscall.S_IFMT != syscall.S_IFREG && when != 0 {
			when = p.systemTime()
		}
		if when != 0 {
			info.times, info.timed, info.mtime = [4]int64{when, when, when, when}, true, when/1e9
		}
	}
	if info.ino == 0 {
		info.ino = p.imageInode(path, inode)
	}
	if named && path != "" {
		p.m.saw(fileID{info.dev, info.ino}, path)
	}
	return info, 0
}

// describePath describes what a guest path names, following a final symbolic link or not. op is
// the system call, for the note when the path names nothing.
func (p *Process) describePath(op, path string, follow bool) (target, fileInfo, int64) {
	if asDirectory(path) && !follow {
		follow = true
	}
	if asDirectory(path) {
		if _, isDescriptor := p.descriptorAt(path); !isDescriptor {
			t, info, errno := p.describeNamed(op, path, true)
			if errno == 0 && info.mode&syscall.S_IFMT != syscall.S_IFDIR {
				return t, fileInfo{}, -eNOTDIR
			}
			return t, info, errno
		}
	}
	return p.describeNamed(op, path, follow)
}

// describeNamed is describePath of a path as it is written, with no thought of how it ends.
func (p *Process) describeNamed(op, path string, follow bool) (target, fileInfo, int64) {
	if abs := p.absolute(path); strings.HasPrefix(abs, "/dev/") {
		if info, ok := p.devfsDevice(abs); ok {
			return target{kind: dirFD, path: abs}, info, 0
		}
	}
	if n, ok := standardLink(p.absoluteLink(path)); ok && !follow {
		// /dev/stdin, stdout and stderr are links to fd/0, 1 and 2, as the source has them
		// and as measured: the link itself is asked about.
		t := target{kind: dirFD, path: p.absoluteLink(path), link: n, inode: p.madeUp(0o555)}
		info, errno := p.describe(t.kind, t.path, 0, t.inode, nil)
		info.mode, info.size = syscall.S_IFLNK|info.mode&0o7777, int64(len(n))
		return t, info, errno
	}
	if n, ok := p.descriptorAt(path); ok { // what the descriptor is, followed or not
		f := p.fds[n]
		if f == nil {
			return target{}, fileInfo{}, -eBADF
		}
		info, errno := p.describeFD(f)
		return target{kind: fdKindOf(f), path: f.base().path}, info, errno
	}
	if link := p.rootLink(path); link != "" && !follow {
		t := target{kind: dirFD, path: pathpkg.Clean(path), link: link}
		t.inode = p.systemFile(p.absoluteLink(path)).LinkInode
		info, errno := p.describe(t.kind, t.path, 0, t.inode, nil)
		info.mode, info.size = linkMode(t.inode), int64(len(link))
		return t, info, errno
	}
	t, ok := p.resolveMeta(path)
	if follow {
		t, ok = p.followedMeta(t, ok)
	}
	if !ok {
		p.note("  ENOENT %s %s", op, path)
		return t, fileInfo{}, -eNOENT
	}
	if t.link != "" && !follow { // the link itself, not the directory it leads to
		t = target{kind: t.kind, path: p.absolute(path), link: t.link, inode: t.linkInode}
		if t.kind == hostFD { // it leads off the volume to a host file, and is none itself
			t.kind = dirFD
		}
		info, errno := p.describe(t.kind, t.path, 0, t.inode, nil)
		info.mode, info.size = linkMode(t.inode), int64(len(t.link))
		return t, info, errno
	}
	info, errno := p.describe(t.kind, t.path, t.size(), t.inode, func(st *syscall.Stat_t) error {
		if t.root != nil {
			return t.statRaw(follow, st)
		}
		if follow {
			return syscall.Stat(t.host, st)
		}
		return syscall.Lstat(t.host, st)
	})
	return t, info, errno
}

// linkMode is the mode of a symbolic link: the volume's own for it, if it is one of a volume's.
func linkMode(inode *Inode) uint16 {
	if inode == nil {
		return modeLink
	}
	return syscall.S_IFLNK | inode.Mode&0o7777
}

// Only a directory read from the immutable image can retain its count.
func (p *Process) dirEntryCount(t target) int {
	image := t.kind == dirFD && t.readDir != nil && t.inode != nil
	if image {
		if count, ok := p.m.imageDirCounts[t.path]; ok {
			return count
		}
	}
	names, _, _, _ := p.dirNames(t)
	if image {
		if p.m.imageDirCounts == nil {
			p.m.imageDirCounts = make(map[string]int)
		}
		p.m.imageDirCounts[t.path] = len(names)
	}
	return len(names)
}

// On APFS the link count includes the two dot entries and each name
// accounts for 32 bytes, measured on /bin, /usr/share and CoreServices.
// limit(diverge): image directory sizes count only entries visible to the guest.
func (p *Process) imageDirStat(t target, info *fileInfo) {
	if t.kind != dirFD || t.inode == nil || t.readDir == nil || info.mode&syscall.S_IFMT != syscall.S_IFDIR {
		return
	}
	entries := p.dirEntryCount(t) + 2
	info.size = int64(entries) * 32
	info.links = uint32(entries)
}

func (p *Process) describeFD(f fd) (fileInfo, int64) {
	var inode *Inode
	var hostStat func(*syscall.Stat_t) error
	switch ff := f.(type) {
	case *ttyFD:
		if ff.dead {
			return fileInfo{}, -eBADF
		}
		return ff.deviceInfo(), 0
	case *fseDeviceFD:
		return fseventsInfo(), 0
	case *hostFileFD:
		// The descriptor can outlive its name. Only a path lookup or
		// creation proves that this name still identifies this file.
		return p.describeFile(hostFD, ff.path, f.size(), nil, func(st *syscall.Stat_t) error { return syscall.Fstat(ff.host, st) }, false)
	case *stdioFile:
		hostStat = func(st *syscall.Stat_t) error { return syscall.Fstat(ff.host, st) }
	case *dirFile:
		info, errno := p.describe(dirFD, ff.path, f.size(), ff.inode, nil)
		p.imageDirStat(target{kind: dirFD, path: ff.path, inode: ff.inode, readDir: ff.readDir}, &info)
		return info, errno
	case *dataFile:
		inode = ff.inode
	case *cacheFile:
		inode = ff.inode
	case *symlinkFD:
		if ff.root != nil {
			return p.describe(hostFD, ff.path, int64(len(ff.target)), nil, func(st *syscall.Stat_t) error {
				return statInRoot(ff.root, ff.rel, false, st)
			})
		}
		info, errno := p.describe(dirFD, ff.path, int64(len(ff.target)), ff.inode, nil)
		info.mode, info.size = linkMode(ff.inode), int64(len(ff.target))
		return info, errno
	}
	return p.describe(fdKindOf(f), f.base().path, f.size(), inode, hostStat)
}

// fileID identifies a file the way fsgetpath is asked for it.
type fileID struct {
	dev uint32
	ino uint64
}

const rootInode = 2 // of every volume's root directory

// dataRootInode is what a Mac's data volume says of its root where it is mounted: the root's
// own number, marked as the system volume's numbers are (SYSTEM_OBJ_ID_MARK), as stat, fstat,
// getattrlist's ATTR_CMN_FILEID and the root's own "." say of /System/Volumes/Data, whose
// ATTR_CMN_OBJID is 2 (measured on macOS 27.2).
const dataRootInode = 0x0fffffff00000000 | rootInode

// attr is one attribute of getattrlist: its bit, its size (0: variable, returned through a
// reference) and its value. An attribute without a value is zeros, or an empty string.
//
// A negative size is that of an attribute APFS has no value for. A caller that asks which
// attributes were returned does not get it; any other gets that many zeros.
type attr struct {
	bit   uint32
	size  int
	value func(c *attrContext) []byte
}

// attrContext is the file a getattrlist call describes.
type attrContext struct {
	fileInfo
	p     *Process
	path  string // canonical guest path
	real  bool   // the device it is really on is asked for (FSOPT_RETURN_REALDEV)
	under bool   // it is the system volume's directory beneath what is at the path (see covered)
}

// attrsOf is the context of a call with these options. Asked for the real device, a Mac says of a
// file of its system or data volume that it is on that volume's own device, of the data volume's
// root that its number is 2, and of a folder a firmlink leads to that its parent is the folder it
// is in on the data volume (tests/kernel/files/realids.c, macOS 27.3).
func (p *Process) attrsOf(info fileInfo, path string, options uint64) *attrContext {
	c := &attrContext{fileInfo: info, p: p, path: path}
	if options&optRealDev != 0 && !p.cache.Platform.Embedded() && info.dev == deviceID {
		c.real, c.dev, c.ino = true, p.volumeAt(path).fsid, realInode(info.ino)
	}
	return c
}

// coveredAttrs is the context of a directory of the system volume that something covers, as the
// listing of the directory it is in gives it (tests/kernel/files/realids.c, macOS 27.3).
func (p *Process) coveredAttrs(inode *Inode, path string, options uint64) *attrContext {
	info, _ := p.describeFile(dirFD, path, 0, inode, nil, false)
	info.dev, info.ino, info.size = deviceID, inode.ObjectID, 64
	c := &attrContext{fileInfo: info, p: p, path: path, under: true}
	if options&optRealDev != 0 {
		c.real, c.dev = true, c.volume().fsid
	}
	return c
}

// realInode is a file's number as its own volume has it, where the data volume's root is not
// marked as the system volume's files are.
func realInode(ino uint64) uint64 {
	if ino == dataRootInode {
		return rootInode
	}
	return ino
}

// volume is the volume the file is on, as statfs names it.
// attrReferenceIfAny is the size of an attribute that is a reference to what it has, and that
// is left out, or all zeros, when it has nothing.
const attrReferenceIfAny = -1 << 16

func (c *attrContext) volume() volume {
	if c.under {
		return c.p.volumeAt("/")
	}
	return c.p.volumeAt(c.path)
}

func (c *attrContext) isDir() bool { return c.mode&syscall.S_IFMT == syscall.S_IFDIR }

// attrFinderInfo is a file's Finder info, which is its attribute com.apple.FinderInfo: nil if
// it has none, which is all zeros to those who ask.
func attrFinderInfo(c *attrContext) []byte {
	if c.p.m == nil || c.under {
		return nil
	}
	// A link asked of without being followed has its own.
	_, id, errno := c.p.changeableMeta(c.path, c.mode&syscall.S_IFMT != syscall.S_IFLNK)
	if errno != 0 {
		return nil
	}
	return c.p.m.xattrs[id][finderInfo]
}

// always is the value of an attribute that is the same for every file.
func always(b []byte) func(*attrContext) []byte {
	b = b[:len(b):len(b)] // shared, so never appended to in place
	return func(*attrContext) []byte { return b }
}

var (
	attrTime = func(c *attrContext) []byte { return le64(uint64(c.mtime), 0) } // a timespec
	// attrTimeOf is one of a file's four times, where the image has them.
	attrTimeOf = func(which int) func(c *attrContext) []byte {
		return func(c *attrContext) []byte {
			if !c.timed {
				return attrTime(c)
			}
			return le64(timespec(c.times[which]))
		}
	}
	attrFSID  = func(c *attrContext) []byte { return le32(c.dev, fsTypeAPFS) }
	attrDevID = func(c *attrContext) []byte { return le32(c.dev) }
	attrSize  = func(c *attrContext) []byte { return le64(uint64(c.size)) }
	attrAlloc = func(c *attrContext) []byte {
		if c.counted { // what the host has set aside for it, as stat says it
			return le64(uint64(c.blocks) * 512)
		}
		return le64(align(uint64(c.size), volumeBlockSize))
	}
	attrBlock = always(le32(volumeBlockSize))
	attrIno   = func(c *attrContext) []byte { return le64(c.ino) }
	attrPath  = func(c *attrContext) []byte { return str(c.path) }
	attrObjID = func(c *attrContext) []byte { return le32(uint32(c.ino), 0) }
	attrPar32 = func(c *attrContext) []byte { return le32(uint32(c.parent()), 0) }
)

const (
	fsTypeAPFS = 0x1a

	attrReturned   = 0x80000000 // ATTR_CMN_RETURNED_ATTRS
	attrCmnName    = 0x1
	attrCmnObjType = 0x8
	attrCmnFileID  = 0x02000000
	bulkRequired   = attrReturned | attrCmnName                                 // ATTR_BULK_REQUIRED: what getattrlistbulk must be asked
	bulkByName     = bulkRequired | attrCmnObjType | attrCmnFileID | 0x20000000 // and what an entry tells with no look at the file: those, its kind, number and error
	attrVolInfo    = 0x80000000                                                 // ATTR_VOL_INFO
	optNoFollow    = 0x1                                                        // FSOPT_NOFOLLOW
	optFullSize    = 0x4                                                        // FSOPT_REPORT_FULLSIZE
	optPackInvalid = 0x8                                                        // FSOPT_PACK_INVAL_ATTRS
	optRealDev     = 0x200                                                      // FSOPT_RETURN_REALDEV
	optCmnExt      = 0x20                                                       // FSOPT_ATTR_CMN_EXTENDED: the fork attributes are the extended common ones

	volumeBlockSize = 4096
	volumeBlocks    = 1 << 28
	volumeFree      = 1 << 27
	volumeObjects   = 1 << 20
)

// The five attribute groups, in the order their values are packed.
var (
	commonAttrs = []attr{
		// Its name, which of a Mac's volume's root is the volume's (measured on macOS 27.2).
		//
		// limit(unmeasured): the name and the mount status getattrlist gives of the root of an iPhone's volume were not measured: the name is the directory's and the status says nothing is mounted there
		{0x1, 0, func(c *attrContext) []byte {
			if c.mounted() && !c.under {
				return str(c.volume().name)
			}
			return str(pathpkg.Base(c.path))
		}},
		{0x2, 4, attrDevID}, {0x4, 8, attrFSID},
		{0x8, 4, func(c *attrContext) []byte { // object type, as the kernel numbers them: VREG, VDIR, VBLK, VCHR, VLNK, VSOCK or VFIFO
			switch c.mode & syscall.S_IFMT {
			case syscall.S_IFDIR:
				return le32(2)
			case syscall.S_IFBLK:
				return le32(3)
			case syscall.S_IFCHR:
				return le32(4)
			case syscall.S_IFSOCK:
				return le32(6)
			case syscall.S_IFLNK:
				return le32(5)
			case syscall.S_IFIFO:
				return le32(7)
			}
			return le32(1)
		}},
		{0x10, 4, always(le32(fsTypeAPFS))}, // object tag
		{0x20, 8, attrObjID}, {0x40, 8, attrObjID}, {0x80, 8, attrPar32},
		{0x100, 4, nil},                                                                                                 // script
		{0x200, 16, attrTimeOf(3)}, {0x400, 16, attrTimeOf(1)}, {0x800, 16, attrTimeOf(2)}, {0x1000, 16, attrTimeOf(0)}, // made, written, changed, read
		{0x2000, 16, nil}, {0x4000, -32, attrFinderInfo}, // backup time, and Finder info if it is set
		{0x8000, 4, func(c *attrContext) []byte { return le32(c.p.m.ownerOf(c.fileInfo).UID) }},
		{0x10000, 4, func(c *attrContext) []byte { return le32(c.p.m.ownerOf(c.fileInfo).GID) }},
		{0x20000, 4, func(c *attrContext) []byte { return le32(uint32(c.mode)) }},
		{0x40000, 4, func(c *attrContext) []byte { return le32(c.flags) }}, // flags
		{0x80000, 4, nil}, {0x100000, 4, nil}, // generation, document id
		{0x200000, 4, attrUserAccess},
		// Its security record, by reference, if it has an access list: the list, and no owner's
		// or group's identifiers (tests/kernel/files/listsec.c).
		{0x400000, attrReferenceIfAny, func(c *attrContext) []byte {
			if c.acl == nil {
				return nil
			}
			return append(append(le32(filesecMagic), make([]byte, 32)...), c.acl.bytes()...)
		}},
		{0x800000, 16, nil}, {0x1000000, 16, nil}, // owner and group UUIDs
		{0x2000000, 8, attrIno},
		{0x4000000, 8, func(c *attrContext) []byte { return le64(c.parent()) }},
		{0x8000000, 0, attrPath}, {0x10000000, 16, attrTime},
		{0x20000000, -4, nil}, {0x40000000, 4, nil}, // error (bulk only), data protection
	}
	// volumeAttrs are a volume's attributes in the order the kernel packs them, which is not
	// that of their bits: the space used comes with the other sizes, and the type's name, the
	// subtype and the owner last (getvolattrlist in the kernel's source, and as lsd reads them).
	volumeAttrs = []attr{
		{0x1, 4, always(le32(fsTypeAPFS))},
		{0x2, 4, always(le32(0x4244))}, // the signature of a file system that states none
		{0x4, 8, always(le64(volumeBlocks * volumeBlockSize))},
		{0x8, 8, always(le64(volumeFree * volumeBlockSize))},
		{0x10, 8, always(le64(volumeFree * volumeBlockSize))},
		{0x800000, 8, always(le64((volumeBlocks - volumeFree) * volumeBlockSize))},
		{0x20, 8, always(le64(volumeBlockSize))}, {0x40, 8, always(le64(volumeBlockSize))},
		{0x80, 4, attrBlock},
		{0x100, 4, always(le32(volumeObjects / 2))}, {0x200, 4, nil}, {0x400, 4, nil},
		{0x800, 4, always(le32(volumeObjects))},
		// Where it is mounted, its name, how it is mounted and from what: statfs's own answers.
		{0x1000, 0, func(c *attrContext) []byte { return str(c.volume().mount) }},
		{0x2000, 0, func(c *attrContext) []byte { return str(c.volume().name) }},
		{0x4000, 4, func(c *attrContext) []byte { return le32(c.volume().flags) }},
		{0x8000, 0, func(c *attrContext) []byte { return str(c.volume().device) }}, {0x10000, -8, nil},
		// Capabilities, then which of them are valid: a Mac's volume's as measured.
		//
		// limit(unmeasured): the capabilities an iPhone's volume states (ATTR_VOL_CAPABILITIES) were not measured: it is said to keep a file's letters and persistent 64-bit ids, links, sparse files and attribute lists, and nothing else
		{0x20000, 32, func(c *attrContext) []byte {
			if v := c.volume(); v.caps != [2]uint32{} {
				return le32(v.caps[0], v.caps[1], 0, 0, 0x07FFFFFF, 0x01FFFFFF, 0, 0)
			}
			return le32(0x26E47, 0x2, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0)
		}},
		{0x40000, 16, func(c *attrContext) []byte { return []byte(c.volume().uuid) }}, // its own, as each volume of a Mac's has
		{0x80000, 4, func(c *attrContext) []byte { return le32(c.volume().ext) }},     // extended mount flags
		{0x10000000, 8, nil}, {0x20000000, 8, nil}, // quota and reserved sizes
		{0x40000000, 40, attrSupported},
		{0x100000, 0, always(str("apfs"))}, // the type's name
		// Its subtype, which is statfs's f_fssubtype: 1 on a Mac, and not measured on an iPhone.
		{0x200000, 4, func(c *attrContext) []byte {
			if c.p.cache.Platform.Embedded() {
				return le32(0)
			}
			return le32(1)
		}},
		{0x400000, 4, nil}, // owner
	}
	dirAttrs = []attr{
		{0x1, 4, always(le32(1))},
		{0x2, 4, func(c *attrContext) []byte {
			if t, ok := c.p.resolveMeta(c.path); ok && !c.under {
				return le32(uint32(c.p.dirEntryCount(t)))
			}
			return le32(0)
		}},
		// Whether a volume is mounted there (DIR_MNTSTATUS_MNTPOINT), which of a volume's root it is.
		{0x4, 4, func(c *attrContext) []byte {
			if c.mounted() {
				return le32(1)
			}
			return le32(0)
		}},
		{0x8, 8, nil}, {0x10, 4, attrBlock},
		// APFS supplies st_size as ATTR_DIR_DATALENGTH but reports one
		// for ATTR_DIR_LINKCOUNT regardless of st_nlink (dirrecords.c).
		{0x20, 8, func(c *attrContext) []byte {
			if c.size == 0 {
				if t, ok := c.p.resolveMeta(c.path); ok {
					c.p.imageDirStat(t, &c.fileInfo)
				}
			}
			return attrSize(c)
		}},
	}
	fileAttrs = []attr{
		{0x1, 4, func(c *attrContext) []byte { return le32(c.linkCount()) }},
		{0x2, 8, attrSize}, {0x4, 8, attrAlloc}, {0x8, 4, attrBlock},
		{0x10, -4, nil}, {0x20, 4, nil}, {0x200, 8, attrSize}, {0x400, 8, attrAlloc}, {0x1000, 8, nil}, {0x2000, 8, nil},
	}
	extendedAttrs = []attr{
		{0x4, 0, attrRelativePath}, {0x8, 8, attrAlloc}, {0x10, 8, attrIno},
		{0x20, 0, func(c *attrContext) []byte { return str(c.unmerged()) }},
		// The volume the file is really on, which statfs names: a file of a Mac's system volume
		// has the data volume's device everywhere else (measured on macOS 27.2).
		{0x40, 4, func(c *attrContext) []byte { return le32(c.volume().fsid) }},
		{0x80, 8, func(c *attrContext) []byte { return le32(c.volume().fsid, fsTypeAPFS) }},
		// The clone id: of a file that is no clone, of a folder and of a link it is its own number
		// (tests/kernel/files/volattrs.c, macOS 27.3).
		// limit(diverge): a file made by clonefile says ATTR_CMNEXT_CLONEID is its own number, where a Mac says the number of the file it was cloned from
		{0x100, 8, func(c *attrContext) []byte { return le64(realInode(c.ino)) }},
		// limit(diverge): ATTR_CMNEXT_EXT_FLAGS is 0 for every file, which says that it may have extended attributes, is not sparse and shares no blocks; a Mac says of each whether that is so, and ATTR_CMNEXT_CLONE_REFCNT is 0 where a Mac counts 1 for a file with blocks and more for a cloned one
		{0x200, 8, nil}, {0x400, 8, nil},
		{0x800, 8, nil}, {0x1000, 4, nil},
	}
)

// ATTR_CMNEXT_RELPATH keeps a leading slash. XNU builds it through
// firmlinks, stopping at the first mount root it actually encounters.
func attrRelativePath(c *attrContext) []byte {
	if c.under {
		return str(c.path)
	}
	for _, root := range []string{"/dev", dataMount, preboot} {
		if c.path == root {
			return str("/")
		}
		if strings.HasPrefix(c.path, root+"/") {
			return str(c.path[len(root):])
		}
	}
	return str(c.path)
}

// getvolattrlist has its own common attribute table. The error comes first.
// Some fields reserve fixed space even when absent from the returned set.
const (
	volumeInvalid = attrCmnSecurity | 0x800000 | 0x1000000 | attrCmnFileID | 0x4000000 // security, UUIDs and 64-bit IDs
	volumeAbsent  = volumeInvalid | attrCmnObjType | 0x20 | 0x40 | 0x80 | 0x800 | attrCmnFndrInfo
)

// limit(diverge): APFS volume timestamps use file timestamps. The restore image's volume times are not yet exposed.
var volumeCommonAttrs = []attr{{0x20000000, 4, nil}} // ATTR_CMN_ERROR

// XNU checks each requested access independently for file and volume
// attributes (vfs_attrlist.c). Directory writes require adding files,
// adding subdirectories and deleting children.
func attrUserAccess(c *attrContext) []byte {
	writes := uint32(rightWriteData)
	if c.isDir() {
		writes |= rightAppendData | rightDeleteChild
	}
	var access uint32
	for _, bit := range []uint16{1, 2, 4} {
		if bit == 2 && (c.volume().flags&1 != 0 || c.p.prebootWriteDenied(c.path)) {
			continue
		}
		if c.p.permitsRights(c.fileInfo, bit, writes) {
			access |= uint32(bit)
		}
	}
	return le32(access)
}

func volumeName(c *attrContext) []byte {
	// Measured on macOS 27.2.1. The boot volume keeps the vnode's
	// name. Other volumes supply the last component of the mount path.
	if v := c.volume(); v.mount != "/" {
		return str(pathpkg.Base(v.mount))
	} else if c.mounted() {
		return str(v.name)
	}
	return str(pathpkg.Base(c.path))
}

// attrSupported is a volume saying which attributes are valid, then which are native: of a Mac's
// APFS volumes (the system's, Data and Preboot say the same) and of /dev as measured on macOS 27.3
// (tests/kernel/files/volattrs.c). CoreServices asks this of / as it starts and asks files only for
// the extended common attributes (the last of each five) that are valid: without
// ATTR_CMNEXT_REALDEVID, it takes a file of the data volume to be on the system's.
// limit(unmeasured): a Mac's volumes say the same attributes are valid and native on every macOS release, measured on 27.3 only
func attrSupported(c *attrContext) []byte {
	switch {
	case c.p.cache.Platform.Embedded():
		// limit(unmeasured): which attributes an iPhone's volume says are valid and native (ATTR_VOL_ATTRIBUTES) was not measured: those the emulator knows, and none of the extended common ones
		return knownAttrs
	case under(c.path, "/dev"):
		return le32(0xc63fddbf, 0x701bd9ff, 0x5, 0x362f, 0, 0x02279cbf, 0x4002d93d, 0x4, 0x22b, 0)
	}
	return le32(0xffffffff, 0x709fffff, 0x7, 0x362f, 0x1ffc, 0x3efffeff, 0x7086fffd, 0x7, 0x62f, 0x1ffc)
}

// knownAttrs is every attribute the emulator knows but the extended common ones, twice.
var knownAttrs []byte

func init() {
	for _, a := range commonAttrs {
		switch a.bit {
		case attrCmnName:
			a.value = volumeName
		case 0x2:
			a.value = func(c *attrContext) []byte { return le32(c.volume().fsid) }
		case 0x4:
			a.value = func(c *attrContext) []byte { return le32(c.volume().fsid, fsTypeAPFS) }
		case 0x10:
			a.value = always(le32(25)) // VT_APFS, distinct from the file system type
		case 0x100:
			a.value = always(le32(0x7e)) // kTextEncodingMacUnicode
		case 0x800:
			a.value = attrTimeOf(1) // change time falls back to modification time
		case attrCmnFndrInfo:
			a.size, a.value = 32, nil
		case attrCmnSecurity:
			a.size, a.value = 0, nil // empty reference when packing invalid attributes
		case attrCmnObjType, 0x20, 0x40, 0x80, attrCmnFileID, 0x4000000:
			a.value = nil
		case attrCmnCrTime, attrCmnModTime, attrCmnAccTime, 0x2000, attrCmnOwnerID, attrCmnGroupID,
			attrCmnAccMask, attrCmnFlags, 0x200000, 0x800000, 0x1000000:
			// Shared layout and values.
		default:
			continue
		}
		volumeCommonAttrs = append(volumeCommonAttrs, a)
	}
	set := [5]uint32{attrReturned, attrVolInfo}
	for i, group := range [][]attr{commonAttrs, volumeAttrs, dirAttrs, fileAttrs} {
		for _, a := range group {
			set[i] |= a.bit
		}
	}
	knownAttrs = append(le32(set[:]...), le32(set[:]...)...)
}

// parent is the number of the directory the file is in, which is the number that directory
// says of itself, and a volume's root's is its own (measured on macOS 27.2). Asking makes the
// directory one the machine has seen, so it is found by that number (fsgetpath).
// mounted says whether the file is the root of one of a Mac's volumes.
func (c *attrContext) mounted() bool {
	return c.p.cache != nil && !c.p.cache.Platform.Embedded() && (c.path == volumeOf(c.path).mount || c.path == dataMount)
}

// unmerged is the path with no firmlink in it.
func (c *attrContext) unmerged() string {
	if c.under {
		return c.path
	}
	return c.p.unmergedPath(c.path)
}

func (c *attrContext) parent() uint64 {
	if !c.under && (c.path == volumeOf(c.path).mount || c.path == dataMount) {
		return c.ino
	}
	// Only what a firmlink leads to is in another folder on its own volume than by its path; what
	// is below it has the same parent by either, and by its path where Data is not mounted.
	path := c.path
	if c.real && !c.under && c.p.firmlinked(path) {
		path = c.unmerged()
	}
	dir := pathpkg.Dir(path)
	if _, info, errno := c.p.describePath("getattrlist", dir, true); errno == 0 {
		if c.real {
			return realInode(info.ino)
		}
		return info.ino
	}
	return crcInode(dir)
}

// packAttrs is the attribute buffer for one file: its length, the attributes that were returned
// (if asked for), the fixed-size values, then what the references point at. ok is false when the
// list names an attribute the emulator does not know.
func packAttrs(c *attrContext, want [5]uint32, options uint64) (out []byte, ok bool) {
	groups := [5][]attr{commonAttrs}
	ignore := [5]uint32{attrReturned, attrVolInfo} // bits that are not attributes
	if want[1] != 0 {
		if want[0]&attrReturned == 0 && (want[0]&volumeInvalid != 0 || options&optPackInvalid != 0) {
			return nil, false
		}
		groups[0], groups[1] = volumeCommonAttrs, volumeAttrs
	}
	if c.isDir() { // a file has no directory attributes and a directory no file attributes
		groups[2], ignore[3] = dirAttrs, ^uint32(0)
	} else {
		groups[3], ignore[2] = fileAttrs, ^uint32(0)
	}
	if options&optCmnExt != 0 {
		groups[4] = extendedAttrs
	}
	type reference struct {
		at   int
		data []byte
	}
	var fixed, variable []byte
	var reserved int
	var references []reference
	var returned [5]uint32
	for g, group := range groups {
		known := ignore[g]
		for _, a := range group {
			known |= a.bit
			if want[g]&a.bit == 0 {
				continue
			}
			if g == 0 && want[1] != 0 && a.bit&volumeAbsent != 0 && want[0]&attrReturned != 0 && options&optPackInvalid == 0 {
				// XNU advances the variable cursor by the full requested
				// size, but compacts the fixed fields actually returned.
				if a.size == 0 {
					reserved += 8
				} else {
					reserved += a.size
				}
				continue
			}
			if a.size < 0 {
				var value []byte
				if a.value != nil {
					value = a.value(c)
				}
				if a.size == attrReferenceIfAny {
					if value != nil {
						references = append(references, reference{len(fixed), value})
						fixed = append(fixed, make([]byte, 8)...)
						returned[g] |= a.bit
						continue
					}
					a.size = -8
				}
				if want[0]&attrReturned == 0 || options&optPackInvalid != 0 || value != nil {
					fixed = append(append(fixed, value...), make([]byte, -a.size-len(value))...)
					returned[g] |= a.bit
				}
				continue
			}
			returned[g] |= a.bit
			var value []byte
			if a.value != nil {
				value = a.value(c)
			}
			if a.size == 0 {
				references = append(references, reference{len(fixed), value})
				fixed = append(fixed, make([]byte, 8)...)
				continue
			}
			fixed = append(fixed, append(value, make([]byte, a.size)...)[:a.size]...)
		}
		if unknown := want[g] &^ known; unknown != 0 {
			c.p.note("  getattrlist: unknown attribute %#x in group %d", unknown, g)
			return nil, false
		}
	}
	if want[1] != 0 {
		returned[0] &^= volumeAbsent
		fixed = append(fixed, make([]byte, reserved)...)
	}
	for _, r := range references { // the offset from the reference itself, and the length
		le.PutUint32(fixed[r.at:], uint32(len(fixed)-r.at+len(variable)))
		le.PutUint32(fixed[r.at+4:], uint32(len(r.data)))
		variable = append(variable, append(r.data, 0, 0, 0)[:align(uint64(len(r.data)), 4)]...)
	}
	out = make([]byte, 4)
	if want[0]&attrReturned != 0 {
		returned[0] |= attrReturned
		out = append(out, le32(returned[:]...)...)
	}
	out = append(append(out, fixed...), variable...)
	le.PutUint32(out, uint32(len(out)))
	return out, true
}

// attrList reads the guest's struct attrlist.
func (p *Process) attrList(addr uint64) (want [5]uint32, ok bool) {
	raw := p.read(addr, 24)
	for i := range want {
		want[i] = le.Uint32(raw[4+4*i:])
	}
	return want, le.Uint16(raw) == 5
}

// getattr answers getattrlist for one file. A buffer that is too small gets what fits.
func (p *Process) getattr(c *attrContext, a []uint64) int64 {
	list, buf, size, options := a[0], a[1], a[2], a[3]
	want, ok := p.attrList(list)
	p.note("  getattrlist %s %#x options %#x", c.path, want, options)
	// A volume's attributes are asked for with ATTR_VOL_INFO or without, and never with a file's
	// or a directory's (measured on macOS 27.2).
	if !ok || want[1] != 0 && (want[2] != 0 || want[3] != 0) || want[4] != 0 && options&optCmnExt == 0 {
		return -eINVAL
	}
	out, ok := packAttrs(c, want, options)
	if !ok {
		return -eINVAL
	}
	n := min(uint64(len(out)), size)
	if options&optFullSize == 0 {
		le.PutUint32(out, uint32(n))
	}
	p.write(buf, out[:n])
	return 0
}

func (p *Process) getattrPath(path string, a []uint64) int64 {
	t, info, errno := p.describePath("getattrlist", path, a[3]&optNoFollow == 0)
	if errno != 0 {
		return errno
	}
	return p.getattr(p.attrsOf(info, t.path, a[3]), a)
}

func sysGetattrlist(p *Process, a []uint64) int64 { return p.getattrPath(p.cstr(a[0]), a[1:]) }
func sysGetattrlistat(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 { return p.getattrPath(path, a[2:]) })
}

func sysFgetattrlist(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	info, errno := p.describeFD(f)
	if errno != 0 {
		return errno
	}
	return p.getattr(p.attrsOf(info, f.base().path, a[4]), a[1:])
}

// Directory enumeration calls check fp_getfvp and FREAD. They
// disagree on the error for a readable file that isn't a directory.
func readableDirectory(f fd, notDir int64) int64 {
	switch v := f.(type) {
	case nil:
		return -eBADF
	case *hostFileFD, *dataFile, *cacheFile, *dirFile, *symlinkFD, *ttyFD:
		// Vnodes.
	case *stdioFile:
		var st syscall.Stat_t
		if err := syscall.Fstat(v.host, &st); err != nil {
			return hostErrno(err)
		}
		if kind := st.Mode & syscall.S_IFMT; kind == syscall.S_IFSOCK || kind == syscall.S_IFIFO {
			return -eNOTSUP
		}
	default:
		return -eNOTSUP
	}
	if f.accessMode() == 1 {
		return -eBADF
	}
	if !f.isDirectory() {
		return notDir
	}
	return 0
}

// getdirentriesattr in XNU's vfs_syscalls.c copies the list and count
// before fp_getfvp. APFS and devfs reject VNOP_READDIRATTR (direntriesattr.c),
// so even invalid bitmaps reach the permission checks and no outputs change.
func sysGetdirentriesattr(p *Process, a []uint64) int64 {
	want, _ := p.attrList(a[1])
	p.u32(a[4])
	f := p.fds[a[0]]
	if errno := readableDirectory(f, -eINVAL); errno != 0 {
		return errno
	}
	info, errno := p.describeFD(f)
	if errno != 0 {
		return errno
	}
	rights := uint16(4)
	if want[0]&^attrCmnName != 0 || want[2]|want[3] != 0 {
		rights |= 1
	}
	if !p.permits(info, rights) {
		return -eACCES
	}
	return -eNOTSUP
}

// sysGetattrlistbulk returns the attributes of as many of a directory's entries as fit, and how
// many those were; zero ends the listing.
func sysGetattrlistbulk(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if errno := readableDirectory(f, -eNOTDIR); errno != 0 {
		return errno
	}
	// XNU checks the required common bits and volume mask here, without
	// the bitmapcount check of a single getattrlist.
	want, _ := p.attrList(a[1])
	if want[0]&bulkRequired != bulkRequired || want[1] != 0 {
		return -eINVAL
	}
	// Asked each time, whatever the directory was when it was opened: who may not read it now
	// is refused; who may read and not search it is refused what an entry's name does not tell
	// (EACCES), and is given the entries only when their kinds are asked for, and none
	// otherwise. As measured on macOS 27.2.1 of names alone and with kinds, numbers, errors
	// and times; the source has the first two rules and not the last.
	searched := true
	path := f.base().path
	pos := &f.base().pos
	if info, errno := p.describeFD(f); errno == 0 && path != devFDs && info.mode&syscall.S_IFMT == syscall.S_IFDIR {
		searched = p.permits(info, 1)
		switch {
		case !p.permits(info, 4), !searched && (want[0]&^bulkByName != 0 || want[2]|want[3] != 0):
			return -eACCES
		case !searched && want[0]&attrCmnObjType == 0:
			return 0
		}
		if dl, ok := f.(dirLister); ok && !searched && dl.dir().entries == nil && dl.dir().names != nil { // read while it could be searched: the kinds are read now
			dl.dir().names = nil
		}
	}
	if a[3] == 0 && want[0]&attrCmnObjType != 0 && !under(path, "/dev") {
		return -eINVAL
	}
	dir, errno := p.list(f)
	if errno != 0 {
		return errno
	}
	// Commit the new position only after a successful copyout.
	next := *pos
	if path != devFDs {
		next = max(next, 2)
	} // skip "." and ".."
	// The file system's own listing gives what a mounted volume or a firmlink covers. Where the
	// kernel looks each name up instead, as it does when the kind is not asked for or a UUID or the
	// security is (getattrlistbulk in vfs_attrlist.c), a firmlink is followed and a mount is not
	// (measured on macOS 27.3).
	follows := want[0]&attrCmnObjType == 0 || want[0]&(0x800000|0x1000000|attrCmnSecurity) != 0
	var out []byte
	count := int64(0)
	for ; next < int64(len(dir.names)); next++ {
		name := dir.names[next]
		child := pathpkg.Join(path, name)
		var t target
		var info fileInfo
		var c *attrContext
		if inode := p.covered(child); inode != nil && !(follows && p.firmlinked(child)) {
			c, errno = p.coveredAttrs(inode, child, a[4]), 0
		} else if entry := dir.entries[name]; !searched && entry.Kind != 0 {
			t.path = child
			info.mode = uint16(entry.Kind) << 12
			info.ino = p.listedInode(child, entry.Ino)
			errno = 0
		} else if in, ok := p.inListed(dir, child, name); ok && in.mt.template == nil && !in.mt.hasOverlay() {
			// Found from the directory as it was found when listed, as resolveMeta finds it,
			// and looked at in one host call: what describePath says of it.
			t = in
			info, errno = p.describe(t.kind, t.path, 0, nil, func(st *syscall.Stat_t) error { return t.statRaw(false, st) })
			if dirCheck {
				if _, slow, slowErrno := p.describePath("getattrlistbulk", child, false); slowErrno != errno || !reflect.DeepEqual(slow, info) {
					stopf("IPSWRUN_DIRCHECK: getattrlistbulk found %s in its directory as %+v (%d), and by its path as %+v (%d)", child, info, errno, slow, slowErrno)
				}
			}
		} else {
			t, info, errno = p.describePath("getattrlistbulk", child, false)
		}
		if errno == -eACCES {
			// The host does not let it be looked at, and the guest's own mode would: root,
			// whom no mode keeps out, or a directory the host knows otherwise.
			p.unimplemented("getattrlistbulk of a directory the host does not let be searched", a)
			return -eNOSYS
		}
		if errno != 0 {
			continue // gone since the directory was read
		}
		if path == devFDs {
			t.path = child
		}
		if c == nil {
			c = p.attrsOf(info, t.path, a[4])
		}
		entry, ok := packAttrs(c, want, a[4]|optCmnExt)
		if !ok {
			return -eINVAL
		}
		room := a[3] - uint64(len(out))
		if uint64(len(entry)) > room {
			if count == 0 {
				return -eRANGE
			}
			break
		}
		// XNU aligns bulk records to eight bytes only if the padding fits.
		if padded := align(uint64(len(entry)), 8); padded <= room && padded > uint64(len(entry)) {
			entry = append(entry, make([]byte, int(padded)-len(entry))...)
			le.PutUint32(entry, uint32(padded))
		}
		out = append(out, entry...)
		count++
	}
	p.write(a[2], out)
	if count != 0 {
		*pos = next
	}
	return count
}
