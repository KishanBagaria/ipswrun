package emulator

// XNU fill_pshminfo reports the object's original name even after unlink,
// and the last mapping made through this open file even after munmap.
func (p *Process) procShmInfo(about *Process, f *shmFile, header []byte, buf uint64) int64 {
	if f.shared.shmName == "" {
		p.unimplemented("POSIX shared memory record missing from an older snapshot", nil)
		return -eNOSYS
	}
	sb, errno := f.fstat(about)
	if errno != 0 {
		return errno
	}
	var out [1192]byte
	copy(out[:24], header)
	copy(out[24:160], mungeVinfoStat(sb))
	le.PutUint64(out[160:], f.status().shmAddr)
	copy(out[168:], f.shared.shmName)
	if !p.writes(buf, out[:]) {
		return -eFAULT
	}
	return int64(len(out))
}
