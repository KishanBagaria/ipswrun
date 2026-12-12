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
	case fsctlDevByRole:
		// limit(unmeasured): APFS's get-dev-by-role entitlement and the device path for a volume group are from the release kernelcache. Only the refusal was measured natively.
		if !p.hasEntitlementAny("com.apple.apfs.get-dev-by-role") {
			return -ePERM
		}
		if p.cache.Platform.Embedded() || req[0] != 1 || le.Uint16(req[2:]) != 0x40 || p.volumeAt(name).mount != "/" {
			return unsupported()
		}
		copy(req[4:], str(dataFiles.device))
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
