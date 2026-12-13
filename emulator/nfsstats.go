package emulator

const (
	nfssvcExportStats = 0x010
	nfssvcUserStats   = 0x020
	nfssvcUserCount   = 0x040

	// The packed records in bsd/nfs/nfs.h use RPCMNT_PATHLEN + 1
	// for a NUL-terminated path, with no padding before the counters.
	nfsStatPath       = 1025
	nfsExportRecord   = nfsStatPath + 3*8
	nfsUserPathRecord = 1 + nfsStatPath
)

// XNU nfssvc initializes the server before dispatch. Offline exports
// have paths but no active users or RPCs. The two iovecs point at the
// data and its size.
//
// limit(unmeasured): Privileged NFS statistics follow XNU bsd/nfs/nfs_syscalls.c and nfs.h. Native unprivileged queries were denied before copyin.
func (p *Process) nfsStats(flag uint32, addr uint64) int64 {
	if !p.readableAll(addr, 32) {
		return -eFAULT
	}
	iov := p.read(addr, 32)
	buf, size := le.Uint64(iov), le.Uint64(iov[8:])
	length, room := le.Uint64(iov[16:]), le.Uint64(iov[24:])
	switch {
	case flag&nfssvcExportStats != 0:
		// Packed version and uint64 record count. With either pointer
		// absent this is a size query. Length precedes the descriptor.
		const header = 12
		total := header + uint64(len(p.m.nfsExports))*nfsExportRecord
		need := uint32(total) // XNU totlen is a uint
		if buf == 0 || length == 0 {
			if length != 0 && room >= 4 {
				p.write(length, le32(need))
			}
			return 0
		}
		if size < header || room < 4 {
			if room >= 4 {
				p.writes(length, le32(need)) // XNU ignores this copyout error
			}
			return -eNOMEM
		}
		if size < total || uint64(need) != total {
			// XNU derives the record count from the total, not the
			// supplied capacity. Do not write beyond the caller's buffer.
			p.unimplemented("nfssvc export statistics with a partial record buffer", []uint64{size, total})
			return -eNOSYS
		}
		p.write(length, le32(need))
		p.write(buf, append(le32(1), le64(uint64(len(p.m.nfsExports)))...))
		for i, e := range p.m.nfsExports {
			var record [nfsExportRecord]byte
			copy(record[:nfsStatPath-1], e.path())
			p.write(buf+header+uint64(i*nfsExportRecord), record[:])
		}
	case flag&nfssvcUserStats != 0:
		// XNU writes complete path records before the descriptor. Its
		// count is what fit, whereas the optional length reports all.
		const header = 8
		if size < header {
			return -eNOMEM
		}
		count := min((size-header)/nfsUserPathRecord, uint64(len(p.m.nfsExports)))
		for i, e := range p.m.nfsExports[:count] {
			var record [nfsUserPathRecord]byte
			record[0] = 1 // NFS_USER_STAT_PATH_REC
			copy(record[1:nfsStatPath], e.path())
			p.write(buf+header+uint64(i*nfsUserPathRecord), record[:])
		}
		p.write(buf, le32(1, uint32(count)))
		if length != 0 && room >= 4 {
			p.write(length, le32(uint32(header+len(p.m.nfsExports)*nfsUserPathRecord)))
		}
	default:
		// User count and server counters report a size_t only for
		// size queries or short data buffers.
		need := uint64(61 * 8) // sizeof(struct nfsrvstats)
		if flag&nfssvcUserCount != 0 {
			need = 4 // nfsrv_user_stat_node_count
		}
		if buf == 0 || size < need {
			if length != 0 && room >= 8 {
				ok := p.writes(length, le64(need))
				if !ok && buf == 0 {
					return -eFAULT
				}
			}
			if buf != 0 {
				return -eNOMEM
			}
			return 0
		}
		p.write(buf, make([]byte, need))
	}
	return 0
}

// NFS_NFSSTATS, requested once getvfsbyname can find NFS. The legacy
// vfs_sysctl_node passes the caller's buffer to nfs_vfs_sysctl directly,
// without advancing the request's output index. Even a full read reports
// length zero, as measured on macOS 27.2.1. The guest has no NFS client
// mounts and has issued no NFS RPCs, so every client counter is zero.
func (p *Process) nfsClientStats(suffix []int32, oldp, oldlenp, newp uint64, args []uint64) int64 {
	if newp != 0 {
		if p.uid != 0 {
			return -ePERM
		}
		p.unimplemented("sysctl write NFS_NFSSTATS", args)
		return -eNOSYS
	}
	if len(suffix) != 0 {
		return -eNOTDIR
	}
	const size = 234 * 8 // sizeof(struct nfsclntstats), nfs/nfs.h
	var result int64
	if oldp != 0 {
		if oldlenp == 0 || p.u64(oldlenp) < size {
			result = -eNOMEM
		} else if !p.writes(oldp, make([]byte, size)) {
			return -eFAULT
		}
	}
	if oldlenp != 0 {
		p.write(oldlenp, le64(0))
	}
	return result
}
