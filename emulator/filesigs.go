package emulator

import (
	"encoding/binary"
	"slices"
)

// addFileSigs is fcntl F_ADDFILESIGS_RETURN (97) and F_ADDFILESIGS_FOR_DYLD_SIM (83), by which
// dyld hands the kernel the code signature of a file it maps (struct fsignatures: where the
// Mach-O starts in the file, where its signature starts in that and how long it is) and is told
// how far into the Mach-O the signature covers, written over the first field. As XNU
// bsd/kern/kern_descrip.c:3966 and ubc_subr.c have it and as measured on macOS 27.3
// (tests/kernel/files/filesigs.c): a descriptor of no file is EBADF; for dyld_sim the caller is
// then marked to be killed should a page it runs turn out invalid (CS_KILL), whatever follows; and
// what is covered is the code directory's code limit, rounded up to its hash page. For dyld_sim the file must be the system's own (AMFI, through
// MAC_VNODE_CHECK_DYLD_SIM): a dyld_sim Apple signed and the system's dyld are taken, and a
// program signed by nobody is EPERM. A signature that does not parse or is longer than 40 MB,
// one by a team and the signature of what is not a regular file stop, not measured.
func (p *Process) addFileSigs(f fd, cmd, arg uint64, a []uint64) int64 {
	const csKill = 0x200
	if _, errno := vnodeForControl(f); errno != 0 {
		return errno
	}
	if cmd == 83 {
		p.extraCSFlags |= csKill
	}
	if !f.isRegularFile() {
		p.unimplemented("fcntl F_ADDFILESIGS of what is not a regular file", a)
		return -eNOSYS
	}
	raw := p.read(arg, 24)
	start, blobStart, blobSize := le.Uint64(raw), le.Uint64(raw[8:]), le.Uint64(raw[16:])
	if blobSize > 40<<20 {
		// The kernel says E2BIG (CS_MAX_BLOB_SIZE) only when it holds no signature of the file
		// at that offset, and which it holds is not kept here.
		p.unimplemented("fcntl F_ADDFILESIGS of a signature longer than 40 MB", a)
		return -eNOSYS
	}
	blob, errno := f.pread(p, start+blobStart, blobSize)
	if errno != 0 {
		return errno
	}
	d, ok := strongestDirectory(blob)
	if !ok {
		p.unimplemented("fcntl F_ADDFILESIGS of a signature that does not parse", a)
		return -eNOSYS
	}
	if cmd == 83 {
		const adhoc = 0x2
		switch {
		case d.platform != 0 || d.flags&adhoc == 0 && !d.team:
		case d.flags&adhoc != 0:
			return -ePERM
		default:
			p.unimplemented("fcntl F_ADDFILESIGS_FOR_DYLD_SIM of a file a team signed", a)
			return -eNOSYS
		}
	}
	end := d.codeLimit
	if d.pageShift != 0 {
		page := uint64(1) << d.pageShift
		end = (end + page - 1) &^ (page - 1)
	}
	p.write(arg, le64(end))
	return 0
}

// codeDirectory is what the kernel reads of a code directory to take a signature.
type codeDirectory struct {
	flags               uint32
	codeLimit           uint64
	platform, pageShift uint8
	team                bool
}

// hashRank is how strong the kernel holds a code directory's hash type to be, -1 for one it
// does not know: SHA-1, SHA-256 truncated, SHA-256, SHA-384 (hashPriorities in xnu's ubc_subr.c).
func hashRank(hashType uint8) int { return slices.Index([]uint8{1, 3, 2, 4}, hashType) }

// strongestDirectory finds in a signature (a superblob) its code directory of the strongest hash
// the kernel knows, which is the one it keeps (cs_validate_csblob), and reads it as
// <kern/cs_blobs.h> lays it out.
func strongestDirectory(blob []byte) (codeDirectory, bool) {
	be := binary.BigEndian
	if len(blob) < 12 || be.Uint32(blob) != 0xfade0cc0 { // CSMAGIC_EMBEDDED_SIGNATURE
		return codeDirectory{}, false
	}
	var best codeDirectory
	rank := -1
	for i := range uint64(be.Uint32(blob[8:])) {
		at := 12 + 8*i
		if at+8 > uint64(len(blob)) {
			return codeDirectory{}, false
		}
		slot, off := be.Uint32(blob[at:]), uint64(be.Uint32(blob[at+4:]))
		if slot != 0 && (slot < 0x1000 || slot > 0x1004) { // CSSLOT_CODEDIRECTORY, _ALTERNATE_
			continue
		}
		if off+44 > uint64(len(blob)) || be.Uint32(blob[off:]) != 0xfade0c02 { // CSMAGIC_CODEDIRECTORY
			return codeDirectory{}, false
		}
		cd := blob[off:]
		version := be.Uint32(cd[8:])
		d := codeDirectory{flags: be.Uint32(cd[12:]), codeLimit: uint64(be.Uint32(cd[32:])), platform: cd[38], pageShift: cd[39]}
		if version >= 0x20200 && len(cd) >= 52 {
			d.team = be.Uint32(cd[48:]) != 0
		}
		if version >= 0x20300 && len(cd) >= 64 && be.Uint64(cd[56:]) != 0 {
			d.codeLimit = be.Uint64(cd[56:])
		}
		if r := hashRank(cd[37]); r > rank {
			best, rank = d, r
		}
	}
	return best, rank >= 0
}
