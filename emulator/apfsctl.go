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
