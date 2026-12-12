package emulator

// sysThreadSelfcounts follows bsd/kern/sys_recount.c. All six formats,
// including per-performance-level arrays, begin with the current thread's
// retired instructions and cycles. XNU copies as many bytes as will fit.
func sysThreadSelfcounts(p *Process, a []uint64) int64 {
	if kind := uint32(a[0]); kind < 1 || kind > 6 {
		return -eNOTSUP
	}
	if a[2] == 0 {
		return 0
	}
	// If even the first byte cannot be copied, no counters are exposed.
	// A fault later in the buffer may leave a prefix, so that still needs
	// the real counts.
	if r := p.findRegion(a[1] & tbiMask); r == nil || r.deny&protWrite != 0 {
		return -eFAULT
	}
	p.unimplemented("thread_selfcounts hardware performance counters", a)
	return -eNOSYS
}
