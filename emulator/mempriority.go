package emulator

// MEMORYSTATUS_CMD_GET_PRIORITY_LIST and GET_PRIORITY_LIST_V2.
// XNU kern_memorystatus.c validates a single PID's buffer against either
// layout but returns the size selected by command. Size queries for one
// process don't look up the PID. Internal processes (launchd and the
// kernel) aren't on the list. An unreaped child can still be queried by PID.
// limit(unmeasured): Privileged memory priority queries follow XNU. Native unprivileged calls were denied for both formats (mempriority.c).
func (p *Process) memoryPriority(command, pid uint32, buf, size uint64, a []uint64) int64 {
	entry := uint64(24)
	if command == 35 {
		entry = 128
	} else if size > 65536 {
		return -eINVAL
	}
	result := entry
	var tasks []*Process
	if pid != 0 {
		if buf == 0 {
			return int64(entry)
		}
		if size != 24 && size != 128 {
			return -eINVAL
		}
		if pid == launchdPID {
			p.unimplemented("memorystatus_control priority of launchd", a)
			return -eNOSYS
		}
		for _, q := range p.m.procs {
			if q.pid == pid && q.there() {
				tasks = []*Process{q}
				break
			}
		}
		if len(tasks) == 0 {
			return -eSRCH
		}
		entry = size
	} else {
		tasks = p.m.live()
		result = uint64(len(tasks)) * entry
		if buf == 0 {
			return int64(result)
		}
		if size < result {
			return -eINVAL
		}
	}

	// kern_fork.c puts ordinary tasks at JETSAM_PRIORITY_DEFAULT with
	// no user data. Each new task joins the tail of its priority bucket.
	// Do not substitute this priority for a job's launchd configuration
	// or an idle-exit process whose aging band is not modeled.
	out := make([]byte, 0, uint64(len(tasks))*entry)
	for _, q := range tasks {
		if q.plist != nil || q.dirtying&dirtyIdleExit != 0 || q.hasEntitlementAny(
			"com.apple.developer.kernel.increased-memory-limit", "com.apple.developer.kernel.increased-debugging-memory-limit",
			"com.apple.private.memory.legacy_footprint", "com.apple.developer.memory.ios13extended_footprint") {
			p.unimplemented("memorystatus_control priority with job, aging or memory limit overrides", a)
			return -eNOSYS
		}
		const tracked, dirty, active = 0x8, 0x20, 0x80
		var state uint32
		if q.dirtying&dirtyTracked != 0 {
			state = tracked
			if q.dirtying&dirtyHasWork != 0 {
				state |= dirty | active
			}
		} else if !q.managed {
			state = active
		}
		var limit int32
		if !q.exited {
			limit = q.defaultTaskMemlimitMB()
		}
		out = append(out, le32(q.pid, 180, 0, 0, uint32(limit), state)...)
		if entry == 128 {
			out = append(out, le64(durationTicks(q.began.Sub(q.m.clock.boot)))...)
			out = append(out, make([]byte, 96)...)
		}
	}
	p.write(buf, out)
	return int64(result)
}
