package emulator

const (
	nfssvcExportStats = 0x010
	nfssvcUserStats   = 0x020
	nfssvcUserCount   = 0x040
)

// XNU nfssvc initializes the server before dispatch. No guest can yet
// export a directory or run an NFS server, so there are no records,
// active users or RPCs. The two iovecs point at the data and its size.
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
		const need = 12
		if buf == 0 || length == 0 {
			if length != 0 && room >= 4 {
				p.write(length, le32(need))
			}
			return 0
		}
		if size < need || room < 4 {
			if room >= 4 {
				p.writes(length, le32(need)) // XNU ignores this copyout error
			}
			return -eNOMEM
		}
		p.write(length, le32(need))
		p.write(buf, le32(1, 0, 0))
	case flag&nfssvcUserStats != 0:
		// Two uint32 fields. Only a successful descriptor copy is
		// followed by an optional length, even when buf is NULL.
		const need = 8
		if size < need {
			return -eNOMEM
		}
		p.write(buf, le32(1, 0))
		if length != 0 && room >= 4 {
			p.write(length, le32(need))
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
