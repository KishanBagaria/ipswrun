package emulator

import "strconv"

// CTL_VFS, VFS_GENERIC (bsd/sys/mount.h). Unlike a synthetic two-word
// name2oid result, the real prefix also works with callers that append
// a type number or supply the whole MIB themselves.
var genericVFSNames = [...]string{1: "vfs.generic.maxtypenum", 2: "vfs.generic.conf"}

func (p *Process) hasVFSTable() bool {
	return p.cache != nil && !p.cache.Platform.Embedded()
}

const fsTypeNFS = 2

// The sparse type numbers, including both lifs registrations, and permanent
// flags measured on macOS 27.2 and 27.2.1. maxvfstypenum is one past the last slot.
// limit(diverge): macOS VFS registrations use the table measured on 27.2 and 27.2.1. Loading or unloading a filesystem does not change it.
var macFilesystems = [...]struct {
	name  string
	flags uint32
}{
	fsTypeNFS:   {"nfs", 0},
	fsTypeDevfs: {"devfs", 0x04000000},  // MNT_MULTILABEL
	22:          {"nullfs", 0x00100001}, // MNT_DONTBROWSE | MNT_RDONLY
	24:          {"lifs", 0},
	25:          {"hfs", 0x1000}, // MNT_LOCAL
	fsTypeAPFS:  {"apfs", 0x1000},
	27:          {"lifs", 0},
	28:          {"tmpfs", 0},
	29:          {"autofs", 0},
}

// XNU bsd/vfs/vfs_subr.c sysctl_vfs_generic_conf. struct vfsconf has
// three reserved 32-bit fields, all zero, and a 16-byte name.
func (p *Process) sysctlGenericVFS(mib []int32, about int32, oldp, oldlenp, newp uint64) int64 {
	if mib[0] <= 0 || int(mib[0]) >= len(genericVFSNames) {
		return -eNOENT
	}
	name, suffix := genericVFSNames[mib[0]], mib[1:]
	if about == 1 {
		for _, n := range suffix {
			// sysctl_sysctl_name prints each number into a ten-byte
			// buffer including the NUL (measured on macOS 27.2.1).
			part := strconv.Itoa(int(n))
			name += "." + part[:min(9, len(part))]
		}
		return p.sysctlName(name, oldp, oldlenp)
	}
	if mib[0] == 1 && len(suffix) != 0 {
		return -eISDIR
	}
	if about == 4 {
		f := sysctlFormats[name]
		return p.sysctlPieces(oldp, oldlenp, le32(f.kind), str(f.format))
	}
	if newp != 0 {
		return -ePERM
	}
	if mib[0] == 1 {
		return p.sysctlOut(name, oldp, oldlenp)
	}
	if len(suffix) == 0 {
		return -eISDIR
	}
	if len(suffix) > 1 {
		return -eNOTDIR
	}
	typ := uint32(suffix[0])
	if typ >= uint32(len(macFilesystems)) || macFilesystems[typ].name == "" {
		return -eNOTSUP
	}
	fs := macFilesystems[typ]
	var refs uint32
	for _, v := range p.mounted() {
		if v.fsType() == typ {
			refs++
		}
	}
	var b [40]byte
	copy(b[4:20], fs.name)
	le.PutUint32(b[20:], typ)
	le.PutUint32(b[24:], refs)
	le.PutUint32(b[28:], fs.flags)
	return p.sysctlPieces(oldp, oldlenp, b[:])
}
