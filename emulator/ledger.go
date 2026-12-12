package emulator

import "math"

// The common prefix of the per-task template in XNU's task.c (arm64
// releases from macOS 11), measured on macOS 27.2.1. Later entries differ
// even between the public source and the shipping kernel.
var ledgerTemplate = [...][3]string{
	{"cpu_time", "sched", "ns"},
	{"tkm_private", "physmem", "bytes"},
	{"tkm_shared", "physmem", "bytes"},
	{"phys_mem", "physmem", "bytes"},
	{"wired_mem", "physmem", "bytes"},
}

// sysLedger follows bsd/kern/sys_generic.c. Copy in a signed count of
// entries before looking up the process. Only a template has no pid.
func sysLedger(p *Process, a []uint64) int64 {
	const (
		info     = 0
		entry    = 1
		template = 2
		entryV2  = 4
	)
	cmd := int32(a[0])
	out, count := a[2], a[3]
	var n int32
	switch cmd {
	case info:
	case template, entry, entryV2:
		if cmd == template {
			out, count = a[1], a[2]
		}
		n = int32(p.u32(count))
		if n < 0 {
			return -eINVAL
		}
	default: // includes LEDGER_LIMIT, available only with LEDGER_DEBUG
		return -eINVAL
	}
	var task *Process
	if cmd != template {
		pid := uint32(a[1])
		task = p.m.process(pid)
		if task == nil && pid != 0 && pid != launchdPID {
			return -eSRCH
		}
	}
	if cmd != info && n == 0 {
		p.write(count, le32(0))
		return 0
	}
	if r := p.findRegion(out & tbiMask); r == nil || r.deny&protWrite != 0 {
		return -eFAULT
	}
	switch {
	case cmd == info:
		p.unimplemented("ledger task ID and complete entry count", a)
		return -eNOSYS
	case cmd == template:
		if n > int32(len(ledgerTemplate)) {
			p.unimplemented("ledger template beyond wired_mem", a)
			return -eNOSYS
		}
		buf := make([]byte, n*96)
		for i, item := range ledgerTemplate[:n] {
			for j, field := range item {
				copy(buf[i*96+j*32:], field)
			}
		}
		p.write(out, buf)
	case n != 1 || task == nil:
		p.unimplemented("ledger entries beyond task CPU time or for a system task", a)
		return -eNOSYS
	default:
		// sched_prim.c credits the task in absolute ticks, despite
		// the template's ns label. A ledger with no limit has not
		// refilled, so last_refill is absolute time in nanoseconds.
		// limit(diverge): ledger CPU time uses the emulator's CPU accounting at query time, while XNU bills the task on dispatch and quantum expiry.
		u := task.used()
		ticks := durationTicks(u.user + u.system)
		buf := le64(ticks, ticks, 0, math.MaxInt64, 0, uint64(tickDuration(int64(p.m.clock.ticks()))))
		if cmd == entryV2 {
			buf = append(buf, le64(math.MaxUint64, 0, 0, 0, 0)...)
		}
		p.write(out, buf)
	}
	p.write(count, le32(uint32(n)))
	return 0
}
