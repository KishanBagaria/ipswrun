package emulator

import "math"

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
	records := ledgerPrefix
	if cmd == info || cmd == template && n > int32(len(records)/ledgerRecordSize) {
		var err error
		records, err = p.m.taskLedgerTemplate()
		if err != nil {
			p.unimplemented("ledger template unavailable: "+err.Error(), a)
			return -eNOSYS
		}
	}
	switch {
	case cmd == info:
		if task == nil {
			p.unimplemented("ledger ID of a system task", a)
			return -eNOSYS
		}
		// As in ledger_instantiate, the ID is assigned on task creation,
		// including exec. The task version counts exactly those creations.
		// limit(diverge): ledger IDs count the emulator's tasks, omitting XNU's other ledger allocations.
		buf := make([]byte, 32)
		copy(buf, "Per-task ledger")
		p.write(out, append(buf, le64(uint64(task.version), uint64(len(records)/ledgerRecordSize))...))
		return 0
	case cmd == template:
		n = min(n, int32(len(records)/ledgerRecordSize))
		p.write(out, records[:n*ledgerRecordSize])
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
