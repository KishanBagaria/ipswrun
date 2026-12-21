package emulator

import (
	"fmt"
	"path"
	"syscall"
)

// APFS's VNOP_IOCTL handlers identify these requests. The argument sizes
// and directions are part of the ioctl numbers, as in XNU fsctl_internal.
const (
	fsctlMaintainSize   = 0x80084a02
	fsctlGetDirSize     = 0x40184a03
	fsctlGetDirSizeExt  = 0xc0284a20
	fsctlInternalFlags  = 0x40084a25
	fsctlFastPromote    = 0x80044a2c
	fsctlDevByRole      = 0xc1044a50
	fsctlDirStats       = 0xc1104a71
	fsctlSetVeryLowDisk = 0x80046814
	fsctlSetLowDisk     = 0x80046815
	fsctlSetNearLowDisk = 0x80044a11
	fsctlGetVeryLowDisk = 0x4004681b
	fsctlGetLowDisk     = 0x4004681c
	fsctlGetNearLowDisk = 0x40044a12
	fsctlSetDesiredDisk = 0x80046816 // HFSIOC_SET_DESIRED_DISK
	fsctlVolumeStatus   = 0x40046818 // HFSIOC_VOLUME_STATUS
	fsctlGetDesiredDisk = 0x4004681d // HFSIOC_GET_DESIRED_DISK
	fsctlPrevLink       = 0xc0084a0a // _IOWR('J', 10, uint64_t), of APFS's own: the link before a file's of the same file
	fsctlBulkAccess     = 0x80284a0d // _IOW('J', 13, 40 bytes), of APFS's own: may the caller have each of some files so

	inodeMaintainStats = 0x2
	inodeStatsOrigin   = 0x4
	inodeFastPromote   = 0x20000
)

// limit(diverge): APFS internal flags report resource forks, Finder info, fast promotion and directory statistics. Other on-disk flags and the history of hard links across statistics roots are not reproduced.
func (p *Process) apfsInodeFlags(name string, file hostFile) uint64 {
	flags := p.m.apfsFlags[file]
	if _, ok := p.m.xattrs[file][resourceFork]; ok {
		flags |= 0x4000
	} else {
		flags |= 0x8000
	}
	if _, ok := p.m.xattrs[file][finderInfo]; ok {
		flags |= 0x100
	}
	// A stats origin includes both existing and newly created descendants.
	for dir := path.Dir(name); path.IsAbs(dir) && dir != "/"; dir = path.Dir(dir) {
		_, parent, errno := p.changeableMeta(dir, true)
		if errno != 0 {
			break
		}
		if p.m.apfsFlags[parent]&inodeStatsOrigin != 0 {
			flags |= inodeMaintainStats
			break
		}
	}
	return flags
}

func (p *Process) apfsControl(kind ctlKind, name string, mode uint16, byPath bool, id func() (hostFile, int64), cmd, data, options uint64, a []uint64) int64 {
	var req []byte
	if cmd&0x80000000 != 0 {
		req = p.read(data, (cmd>>16)&0x1fff)
	}
	if kind == ctlDevDir {
		return -eNOTSUP
	}
	unsupported := func() int64 {
		p.unimplemented(fmt.Sprintf("fsctl %#x for unmeasured APFS arguments or volume", cmd), a)
		return -eNOSYS
	}
	if options != 0 && !(cmd == fsctlFastPromote && options == 4) {
		return unsupported()
	}
	if kind != ctlOwn && kind != ctlSystem && name != dataMount {
		return unsupported()
	}
	switch cmd {
	case fsctlGetDirSize, fsctlGetDirSizeExt:
		return p.apfsReadStats(kind, name, mode, byPath, cmd, data, req, a)
	case fsctlDevByRole:
		// limit(unmeasured): APFS's get-dev-by-role entitlement and the device path for a volume group are from the release kernelcache. Only the refusal was measured natively.
		if !p.hasEntitlementAny("com.apple.apfs.get-dev-by-role") {
			return -ePERM
		}
		if p.cache.Platform.Embedded() || req[0] != 1 || le.Uint16(req[2:]) != 0x40 || p.volumeAt(name).mount != "/" {
			return unsupported()
		}
		device := p.mountedVolume(dataFiles).device
		if device == "" {
			return unsupported()
		}
		copy(req[4:], str(device))
		p.write(data, req)
		return 0
	case fsctlVolumeStatus, fsctlGetDesiredDisk, fsctlSetDesiredDisk, fsctlSetVeryLowDisk, fsctlGetVeryLowDisk,
		fsctlGetLowDisk, fsctlSetLowDisk, fsctlGetNearLowDisk, fsctlSetNearLowDisk:
		if p.cache.Platform.Embedded() && cmd != fsctlVolumeStatus {
			return unsupported()
		}
		mount := p.volumeAt(name).mount
		levels, ok := p.m.diskLevels[mount]
		if !ok {
			// limit(unmeasured): APFS thresholds use the levels read on a Mac's system and data volumes. iOS volume status assumes the same thresholds. Setter ordering follows APFS and was not changed on the host.
			const gib = 1 << 30 / volumeBlockSize
			levels = [4]uint32{3 * gib, 10 * gib, 11 * gib, 23 * gib / 2}
		}
		if cmd == fsctlVolumeStatus {
			// Only the normal state, with more space than the recovery
			// threshold, has been measured. Do not invent low-space events.
			if volumeFree <= levels[3] {
				return unsupported()
			}
			p.write(data, le32(0))
			return 0
		}
		index := 0
		switch cmd {
		case fsctlGetLowDisk, fsctlSetLowDisk:
			index = 1
		case fsctlGetNearLowDisk, fsctlSetNearLowDisk:
			index = 2
		case fsctlGetDesiredDisk, fsctlSetDesiredDisk:
			index = 3
		}
		if req == nil {
			p.write(data, le32(levels[index]))
			return 0
		}
		n := le.Uint32(req)
		if index > 0 && n <= levels[index-1] || index+1 < len(levels) && n >= levels[index+1] {
			return -eINVAL
		}
		levels[index] = n
		if p.m.diskLevels == nil {
			p.m.diskLevels = make(map[string][4]uint32)
		}
		p.m.diskLevels[mount] = levels
		return 0
	case fsctlInternalFlags:
		if kind != ctlOwn {
			return unsupported()
		}
		var file hostFile
		var errno int64
		if byPath {
			_, file, errno = p.changeableMeta(name, true)
		} else {
			file, errno = hostFileOfFD(p.fds[a[0]])
		}
		if errno != 0 {
			return errno
		}
		p.write(data, le64(p.apfsInodeFlags(name, file)))
		return 0
	}

	// maintain_dir_size and DIR_STATS_OP share APFS's directory stats
	// operation. The second word of DIR_STATS_OP selects the operation.
	var mask uint64
	enable := true
	switch cmd {
	case fsctlFastPromote:
		if mode&syscall.S_IFMT != syscall.S_IFREG && mode&syscall.S_IFMT != syscall.S_IFDIR {
			return -eINVAL
		}
		mask, enable = inodeFastPromote, le.Uint32(req) != 0
	case fsctlMaintainSize, fsctlDirStats:
		if cmd == fsctlDirStats {
			version, op, flags := le.Uint32(req), le.Uint32(req[4:]), le.Uint64(req[8:])
			switch {
			case version > 3 || op > 3 || flags > 0x1ff:
				return -eINVAL
			case op == 0 || op == 2:
				return p.apfsReadStats(kind, name, mode, byPath, cmd, data, req, a)
			case version == 1 && op == 1 && flags == 28:
				// limit(unmeasured): the container statistics options refused on macOS have not been measured on iOS.
				return -eNOTSUP
			case flags != 0 || op != 1 && op != 3:
				return unsupported()
			}
			enable = op == 1
		}
		mask = inodeMaintainStats | inodeStatsOrigin
	}
	if kind == ctlSystem {
		return -eROFS
	}
	if kind != ctlOwn {
		return unsupported()
	}
	if cmd != fsctlFastPromote && mode&syscall.S_IFMT != syscall.S_IFDIR {
		return -eINVAL
	}
	file, errno := id()
	if errno != 0 {
		return errno
	}
	if enable {
		if p.m.apfsFlags == nil {
			p.m.apfsFlags = make(map[hostFile]uint64)
		}
		p.m.apfsFlags[file] |= mask
	} else if flags := p.m.apfsFlags[file] &^ mask; flags != 0 {
		p.m.apfsFlags[file] = flags
	} else {
		delete(p.m.apfsFlags, file)
	}
	if cmd == fsctlDirStats {
		p.write(data, req)
	}
	return 0
}

// APFS GET_DIR_SIZE, GET_DIR_SIZE_EXT and DIR_STATS_OP share a query.
// A directory without maintained statistics gets a fresh count and size
// with generation zero. Operation 2 asks only for a statistics key.
func (p *Process) apfsReadStats(kind ctlKind, name string, mode uint16, byPath bool, cmd, data uint64, req []byte, a []uint64) int64 {
	var key, maintainedOnly bool
	switch cmd {
	case fsctlGetDirSizeExt:
		maintainedOnly = le.Uint64(req)&1 != 0
	case fsctlDirStats:
		key = le.Uint32(req[4:]) == 2
		flags := le.Uint64(req[8:])
		if !key && flags&0x19c != 0 || key && flags&0x1fd != 0 {
			return -eINVAL
		}
		if flags&^1 != 0 {
			p.unimplemented("fsctl DIR_STATS_OP query with alternate object or options", a)
			return -eNOSYS
		}
		maintainedOnly = flags == 1
	}
	if !key && mode&syscall.S_IFMT != syscall.S_IFDIR {
		return -eINVAL
	}
	if kind != ctlOwn {
		p.unimplemented("fsctl APFS directory statistics outside the home or a mount", a)
		return -eNOSYS
	}
	t, file, errno := p.changeableMeta(name, true)
	if !byPath {
		opened, err := hostFileOfFD(p.fds[a[0]])
		if err != 0 {
			return err
		}
		if errno != 0 || file != opened {
			p.unimplemented("ffsctl APFS statistics of a moved or unlinked object", a)
			return -eNOSYS
		}
	} else if errno != 0 {
		return errno
	} else if p.uid != 0 {
		if err := p.accessFor(name, 4, true); err != 0 {
			return err
		}
	}
	if p.m.apfsFlags[file]&inodeStatsOrigin != 0 || key && p.apfsInodeFlags(name, file)&inodeMaintainStats != 0 {
		p.unimplemented("fsctl APFS maintained directory statistics key or generation", a)
		return -eNOSYS
	}
	if maintainedOnly {
		return -eNOTSUP
	}
	var count, size uint64
	if !key {
		count, size, errno = p.apfsTotals(t, a)
		if errno != 0 {
			return errno
		}
	}
	switch cmd {
	case fsctlGetDirSize:
		req = le64(count, size, 0)
	case fsctlGetDirSizeExt:
		copy(req[16:], le64(count, size, 0))
	case fsctlDirStats:
		clear(req[8:])
		copy(req[56:], le64(count, size))
	}
	p.write(data, req)
	return 0
}

// Walk the merged backing tree without following symbolic links. Only
// directories and regular files contribute, once per inode.
// limit(diverge): On-demand APFS directory statistics use host block allocation, which may differ from APFS on other filesystems.
func (p *Process) apfsTotals(t target, a []uint64) (uint64, uint64, int64) {
	var count, size uint64
	remaining := make(map[hostFile]uint64)
	dirs := []string{t.rel}
	for len(dirs) > 0 {
		dir := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		names, _, err := t.mt.readDir(dir, p.m.said)
		if err != nil {
			return 0, 0, hostErrno(err)
		}
		for _, name := range names {
			rel := path.Join(dir, name)
			var st syscall.Stat_t
			if err := t.mt.statRaw(rel, false, &st); err != nil {
				return 0, 0, hostErrno(err)
			}
			id := hostFileOf(&st)
			if p.m.fifos[id] || p.m.sockets[id] != nil {
				continue
			}
			switch st.Mode & syscall.S_IFMT {
			case syscall.S_IFDIR:
				dirs = append(dirs, rel)
			case syscall.S_IFREG:
				if st.Nlink > 1 {
					if n, seen := remaining[id]; seen {
						remaining[id] = n - 1
						continue
					}
					remaining[id] = uint64(st.Nlink) - 1
				}
				size += uint64(st.Blocks) * 512
			default:
				continue
			}
			count++
		}
	}
	// APFS charges just the primary link, which stat cannot identify.
	for _, n := range remaining {
		if n != 0 {
			p.unimplemented("fsctl APFS directory statistics with a hard link outside the tree", a)
			return 0, 0, -eNOSYS
		}
	}
	return count, size, 0
}

// apfsBulkAccess is APFS's 'J' 13: of each of some numbers of files of the volume a path is on,
// whether the caller may have the file as a mode says (as access(2) says of a path), a byte each.
// The request is a count, a word, where the numbers are, where the bytes go, a word and the
// mode in the low three bits of the last (0 is to read). mds asks it of each volume it indexes,
// of number 0 alone, to read, and then of the files it imports with a map: the second word is
// its size in bytes and the fifth where it is, and of each file the caller may have, the numbers
// of the folders it is in, but the volume's root, are marked there (bit number modulo the map's
// bits), the map being emptied first, and written after the answers.
//
// As measured of a user and of root (macOS 27.3, VirtualMac2,1) of /, the data volume, Preboot
// and a disk image's volume, and of a file there by its path, which a user must be able to read
// (EACCES of a file of root's of mode 600; not as access is asked, of a file whose name only
// links to it, nor before or after the request is read), or by an open file, which is not
// looked at (a user's own of mode 000, one unlinked since, a link opened O_SYMLINK): a count of
// 0 is 0, with nothing said; a number of no file, the volume's root (2) and number 3 are
// ENOENT; root may have any file any way; a user is told what access says, of a file and of a
// directory (the data volume's /private/var/root and /private/etc/sudoers are EACCES to read,
// /private/etc/hosts is not; a file without x bits EACCES to execute; a file of mode 644 in a
// folder of root's of mode 700 EACCES); the answer is 0 whatever the bytes say. That a count
// over 1024, or no address for the numbers or the bytes, is EINVAL is read of APFS's code.
// With a map, no address for it and the mode's top bit are EINVAL, and a map too big for where it
// is EFAULT after the answers are written (measured, with maps of 1 byte to 16 MiB).
// limit(unmeasured): an address of a map with no size, a map over 16 MiB, or a mode with bits above the low three, stops; a user's answers to write a file of another's were measured only on a disk image, which ignores owners; not measured on iOS.
func (p *Process) apfsBulkAccess(kind ctlKind, name string, byPath bool, data, options uint64, a []uint64) int64 {
	if !p.onAPFS(kind, name) || options != 0 || p.cache.Platform.Embedded() {
		p.unimplemented("fsctl 'J' 13 of what is not an APFS volume of a Mac's, or with options", a)
		return -eNOSYS
	}
	if !p.readableAll(data, 40) {
		return -eFAULT
	}
	if p.uid != 0 && byPath {
		if errno := p.accessFor(name, 4, true); errno != 0 {
			return errno
		}
	}
	req := p.read(data, 40)
	count, mapSize, numbers, answers := uint64(le.Uint32(req)), uint64(le.Uint32(req[4:])), le.Uint64(req[8:]), le.Uint64(req[16:])
	bitmap, mode := le.Uint64(req[24:]), le.Uint64(req[32:])
	switch {
	case count == 0:
		return 0
	case count > 1024 || numbers == 0 || answers == 0:
		return -eINVAL
	case mapSize != 0 && (bitmap == 0 || mode&(1<<31) != 0):
		return -eINVAL
	case mapSize == 0 && bitmap != 0 || mode&^7 != 0 || mapSize > 1<<24:
		p.unimplemented(fmt.Sprintf("fsctl 'J' 13 with a map of %d bytes at %#x and mode %#x, which were not measured", mapSize, bitmap, mode), a)
		return -eNOSYS
	}
	if mode == 0 {
		mode = 4
	}
	if !p.readableAll(numbers, count*8) {
		return -eFAULT
	}
	ids := p.read(numbers, count*8)
	out := make([]byte, count)
	seen := make([]byte, mapSize)
	for i := range out {
		file, errno := p.apfsObject(name, le.Uint64(ids[i*8:]))
		switch {
		case errno != 0:
			out[i] = byte(-errno)
		case p.uid != 0:
			// A folder on the way the caller may not search is EACCES, as access says.
			p.blocked = 0
			errno := p.accessFor(file, mode, false)
			if errno < 0 && p.blocked != 0 {
				errno = -p.blocked
			}
			p.blocked = 0
			out[i] = byte(-errno)
		}
		if errno != 0 || out[i] != 0 || mapSize == 0 {
			continue
		}
		// The folders the file is in, but the volume's root, are marked in the map as passed.
		top := p.volumeAt(name).mount
		for dir := path.Dir(file); dir != "/" && dir != top && dir != "."; dir = path.Dir(dir) {
			_, info, errno := p.describePath("fsctl", dir, false)
			if errno != 0 || info.ino == rootInode {
				break
			}
			bit := info.ino % (mapSize * 8)
			seen[bit/8] |= 1 << (bit % 8)
		}
	}
	p.blocked = 0 // of the files asked of, not of the path the request is of
	if !p.writes(answers, out) || mapSize != 0 && !p.writes(bitmap, seen) {
		return -eFAULT
	}
	return 0
}

// apfsObject is the path of the file a number names on the volume a path is on: not its root
// (2) nor number 3, which 'J' 13 says are none of every volume (measured), nor a file of another
// volume of its group. ENOENT if there is none.
// limit(diverge): a file is found by its number only once this machine has seen it (as /.vol and openbyid find it); one not yet seen is said to be none.
func (p *Process) apfsObject(name string, number uint64) (string, int64) {
	v := p.volumeAt(name)
	if number <= 3 {
		return "", -eNOENT
	}
	found, errno := p.objectByID(v.fsid, number, true)
	if errno != 0 || p.volumeAt(found).mount != v.mount {
		return "", -eNOENT
	}
	return found, 0
}

// apfsPrevLink is APFS's 'J' 10, which HFS has as HFSIOC_PREV_LINK: of the number of a file of
// the volume whose root is asked, the number of the link before it of the same file, 0 for none.
// mds asks it, of the data volume, of a number of a file of its own.
//
// As measured (macOS 27.3, VirtualMac2,1): no data is EFAULT, before anything else, as the
// kernel reads the request in before it asks the file system (fsctl_internal); a directory of
// /dev is then ENOTSUP, whatever the options; a user is refused (EACCES) on a volume not its
// own, before the path is looked at; root is told EINVAL of what is not a volume's root (a file,
// or /private/tmp); a number of no file, 0, 1 and one of a file of the other volume of the group
// are ENOENT; the root (2), number 3, a directory, a symbolic link and a file of one name are 0,
// on /, the data volume and Preboot, and so are a symbolic link and a FIFO of two names. A
// regular file of more than one name has numbers of its links of APFS's own, which nothing else
// here says.
// limit(unmeasured): a regular file with more than one name stops, for the numbers of its links are not kept; a user's own volume (on a Mac, a disk image a user attached) and iOS stop; macOS releases before 27.3 are answered as it is, and were not measured.
func (p *Process) apfsPrevLink(kind ctlKind, name string, data, options uint64, a []uint64) int64 {
	if !p.readableAll(data, 8) {
		return -eFAULT
	}
	if kind == ctlDevDir && !p.cache.Platform.Embedded() {
		return -eNOTSUP
	}
	v := p.volumeAt(name)
	if !p.onAPFS(kind, name) || options != 0 || p.cache.Platform.Embedded() {
		p.unimplemented("fsctl 'J' 10 of what is not an APFS volume of a Mac's, or with options", a)
		return -eNOSYS
	}
	switch {
	case p.uid != 0:
		return -eACCES // the volumes here are root's
	case name != v.mount:
		return -eINVAL
	}
	number := p.u64(data)
	file := v.mount
	if number != rootInode && number != 3 { // 3 is said of as the root is (measured)
		var errno int64
		if file, errno = p.apfsObject(name, number); errno != 0 {
			return errno
		}
	}
	_, info, errno := p.describePath("fsctl", file, false)
	if errno != 0 {
		return -eNOENT
	}
	if info.mode&syscall.S_IFMT == syscall.S_IFREG && info.linkCount() > 1 {
		p.unimplemented(fmt.Sprintf("fsctl 'J' 10 of %s, which has %d names", file, info.linkCount()), a)
		return -eNOSYS
	}
	p.write(data, le64(0))
	return 0
}
