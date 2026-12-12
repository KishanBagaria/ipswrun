package emulator

// The calls of before a file's number had 64 bits: stat, fstat, lstat, fstatat and the three that
// also tell of a file's security, statfs, fstatfs, getfsstat and getdirentries. No library of an
// arm64 release calls them, and its kernel still answers each (syscall(2) reaches them), as
// measured on macOS 27.2.1: what the calls after them say, in the structures of then.
// limit(unmeasured): the calls of before 64-bit file numbers were measured on a Mac; an iPhone's kernel is taken to answer them alike, as xnu's source has them for both.

// oldStat is a struct stat of before, of a struct stat64: 120 bytes, the file's number cut to
// 32 bits and no time of birth.
func oldStat(b []byte) []byte {
	o := make([]byte, 120)
	copy(o[0:4], b[0:4])       // st_dev
	copy(o[4:8], b[8:12])      // st_ino, its low half
	copy(o[8:12], b[4:8])      // st_mode, st_nlink
	copy(o[12:24], b[16:28])   // st_uid, st_gid, st_rdev
	copy(o[24:72], b[32:80])   // when it was read, written and changed
	copy(o[72:120], b[96:144]) // st_size, st_blocks, st_blksize, st_flags, st_gen and what is spare
	return o
}

func (p *Process) oldStatAt(path string, buf uint64, follow bool) int64 {
	b, errno := p.statOf(path, follow)
	if errno != 0 {
		return errno
	}
	return p.found(buf, oldStat(b), 0)
}

func sysStat(p *Process, a []uint64) int64  { return p.oldStatAt(p.cstr(a[0]), a[1], true) }
func sysLstat(p *Process, a []uint64) int64 { return p.oldStatAt(p.cstr(a[0]), a[1], false) }

func sysFstatat(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 { return p.oldStatAt(path, a[2], a[3]&0x20 == 0) })
}

func sysFstat(p *Process, a []uint64) int64 {
	b, errno := p.fstatOf(a[0])
	if errno != 0 {
		return errno
	}
	return p.found(a[1], oldStat(b), 0)
}

func sysStatExtended(p *Process, a []uint64) int64 {
	path := p.cstr(a[0])
	return p.statExtended(a, func() int64 { return p.oldStatAt(path, a[1], true) }, true, func() (hostFile, bool) { return p.fileAt(path, true) })
}

func sysLstatExtended(p *Process, a []uint64) int64 {
	path := p.cstr(a[0])
	return p.statExtended(a, func() int64 { return p.oldStatAt(path, a[1], false) }, true, func() (hostFile, bool) { return p.fileAt(path, false) })
}

func sysFstatExtended(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	return p.statExtended(a, func() int64 { return sysFstat(p, a) }, f == nil || !isStreamFD(f), func() (hostFile, bool) {
		_, id, errno := p.changeableFD(a[0])
		return id, errno == 0
	})
}

// oldStatfsSize is the size of a struct statfs of before, which getfsstat fills whole; statfs
// and fstatfs leave what is spare at its end (33 bytes) unwritten.
const (
	oldStatfsSize    = 336
	oldStatfsWritten = 303
)

// oldStatfs is a struct statfs of before, of a struct statfs64: its numbers as longs, the
// volume's flavor and kind as shorts, and names of 15 and 90 bytes, cut to fit.
func oldStatfs(b []byte) []byte {
	o := make([]byte, oldStatfsSize)
	le.PutUint64(o[8:], uint64(le.Uint32(b[0:])))                // f_bsize
	le.PutUint64(o[16:], uint64(int64(int32(le.Uint32(b[4:]))))) // f_iosize
	copy(o[24:64], b[8:48])                                      // f_blocks, f_bfree, f_bavail, f_files, f_ffree
	copy(o[64:76], b[48:60])                                     // f_fsid, f_owner
	le.PutUint16(o[76:], uint16(le.Uint32(b[68:])))              // f_reserved1: the flavor (f_fssubtype)
	le.PutUint16(o[78:], uint16(le.Uint32(b[60:])))              // f_type
	le.PutUint64(o[80:], uint64(le.Uint32(b[64:])))              // f_flags
	name := func(to []byte, from []byte) {                       // strlcpy
		n := 0
		for n < len(from) && n < len(to)-1 && from[n] != 0 {
			n++
		}
		copy(to, from[:n])
	}
	name(o[104:119], b[72:88])
	name(o[119:209], b[88:1112])
	name(o[209:299], b[1112:2136])
	return o
}

func sysStatfs(p *Process, a []uint64) int64 {
	b, errno := p.statfsOf(p.cstr(a[0]))
	if errno != 0 {
		return errno
	}
	return p.found(a[1], oldStatfs(b)[:oldStatfsWritten], 0)
}

func sysFstatfs(p *Process, a []uint64) int64 {
	b, errno := p.fstatfsOf(a[0])
	if errno != 0 {
		return errno
	}
	return p.found(a[1], oldStatfs(b)[:oldStatfsWritten], 0)
}

// sysGetfsstat is the getfsstat of before: the volumes getfsstat64 lists, as many as there is
// whole room for, or with no buffer how many there are; a size below nothing is EINVAL, with a
// buffer as measured, and before the buffer is looked at as xnu's source has it.
func sysGetfsstat(p *Process, a []uint64) int64 {
	return p.legacyMounts(a[0], int32(a[1]), 0, 0)
}

func sysMacGetfsstat(p *Process, a []uint64) int64 {
	return p.legacyMounts(a[0], int32(a[1]), a[2], int32(a[3]))
}

// XNU bsd/vfs/vfs_syscalls.c copies the entire label pointer array before
// enumeration, then gets each label after copying out its statfs record.
// The two buffers can overlap. Keep only pointers for mounts we can visit.
func (p *Process) legacyMounts(out uint64, size int32, mac uint64, macSize int32) int64 {
	if size < 0 || macSize < 0 {
		return -eINVAL
	}
	list := p.mounted()
	slots := int(size) / oldStatfsSize
	n := min(len(list), slots)
	var labels []byte
	if mac != 0 {
		if int(macSize)/8 != slots {
			return -eINVAL
		}
		if !p.readableAll(mac, uint64(macSize)) {
			return -eFAULT
		}
		labels = p.read(mac, uint64(n)*8)
	}
	if out == 0 {
		return int64(len(list))
	}
	for i, v := range list[:n] {
		p.write(out+uint64(i)*oldStatfsSize, oldStatfs(v.statfs(p.cache.Platform.Embedded())))
		if mac != 0 {
			if errno := p.macGet(le.Uint64(labels[i*8:]), func() int64 { return 0 }); errno != 0 {
				return errno
			}
		}
	}
	return int64(n)
}

func sysGetdirentries(p *Process, a []uint64) int64 { return p.getdirentries(a, true) }
