package emulator

import (
	"bytes"
	"fmt"
	"strings"
	"time"
)

// What a process tells the kernel of itself through proc_info, as the kernel's own source has
// it (xnu's proc_setcontrol, proc_dirtycontrol and memorystatus_dirty_*) and as macOS 27.2.1
// was measured to answer each thing (tests/kernel/proc/procctl.c).

// procControl records resource-starvation policy independently of an
// action being taken. XNU exposes the policy in both BSD info records.
// limit(diverge): Guest disk I/O and memory pressure do not trigger idle sleep or starvation actions.
type procControl struct {
	Policy          uint32
	DelayIdleSleep  bool
	VMResourceOwner bool
}

const delayIdleSleep = 0x40000 // P_DELAYIDLESLEEP and PROC_FLAG_DELAYIDLESLEEP

func (p *Process) procSetControl(pid uint32, flavor, arg, buf, size uint64) int64 {
	if pid != p.pid {
		return -eINVAL
	}
	switch flavor {
	case 1: // PROC_SELFSET_PCONTROL
		if uint32(arg) > 3 {
			return -eINVAL
		}
		p.control.Policy = uint32(arg)
	case 2: // PROC_SELFSET_THREADNAME
		size = uint64(uint32(size))
		if size > 63 {
			return -eNAMETOOLONG
		}
		if !p.readableAll(buf, size) {
			return -eFAULT
		}
		name, _, _ := bytes.Cut(p.read(buf, size), []byte{0})
		p.current.name = string(name)
	case 3: // PROC_SELFSET_VMRSRCOWNER
		if p.uid != 0 {
			return -ePERM
		}
		// limit(unmeasured): Only the unprivileged denial was measured. Root sets P_LVMRSRCOWNER in proc_setcontrol.
		p.control.VMResourceOwner = true
	case 4: // CONFIG_DELAY_IDLE_SLEEP in MASTER.arm64.MacOSX
		if p.cache != nil && p.cache.Platform.Embedded() {
			return -eNOTSUP
		}
		p.control.DelayIdleSleep = uint32(arg) != 0
	default:
		return -eNOTSUP
	}
	return 0
}

// dirtyTracking is what a process has told the kernel of having work in hand, so that it may
// be ended when it has none and memory is short, which it never is here: it is kept and said
// back, as the bits proc_get_dirty answers with. It is also how launchd ends a job (see
// terminate): one that keeps track and has no work is killed, and one that had work is killed
// once it says it has none. dirtyTerminated, that it was asked to end, is the kernel's own and
// not said back.
type dirtyTracking uint32

const (
	dirtyTracked, dirtyIdleExit, dirtyHasWork, dirtyLaunching dirtyTracking = 1, 2, 4, 8
	dirtyTerminated                                           dirtyTracking = 0x100
	dirtyExternal                                             dirtyTracking = 0x200 // P_DIRTY_SHUTDOWN, hidden from PROC_DIRTYCONTROL_GET
	dirtyShutdownOnClean                                      dirtyTracking = 0x400
	dirtyBusy                                                               = dirtyHasWork | dirtyExternal
)

// terminate is the kernel's part when launchd ends a job (proc_terminate, and xnu's
// memorystatus_on_terminate): the process is marked as asked to end, and the signal it is sent
// is SIGKILL if it keeps track of its work in hand and has none, else SIGTERM. As measured in a
// VM (macOS 27.2): launchctl stop of accountsd, which keeps track and had no work, ended it by
// SIGKILL at once, where a SIGTERM of its own it outlives, saying every half second that it has
// no work left (libxpc).
func (p *Process) terminate() int {
	p.dirtying |= dirtyTerminated
	if p.dirtying&dirtyTracked != 0 && p.dirtying&dirtyBusy == 0 {
		return sigKill
	}
	return sigTERM
}

// cansignal_nomac compares the sender's real or effective UID with the
// target's real or saved UID for SIGKILL. The caller checks PID 1 separately.
func (p *Process) mayTerminate(q *Process) bool {
	sender, target := p.ids(), q.ids()
	return p == q || p.uid == 0 || p.uid == target.ruid || p.uid == target.svuid ||
		sender.ruid == target.ruid || sender.ruid == target.svuid
}

// PROC_INFO_CALL_TERMINATE returns the signal selected by memorystatus.
func (p *Process) procTerminate(pid uint32) int64 {
	if int32(pid) <= 0 {
		return -eINVAL
	}
	if pid == launchdPID || pid == p.pid {
		return -ePERM
	}
	q := p.m.process(pid)
	if q == nil {
		return -eSRCH
	}
	if !p.mayTerminate(q) {
		return -ePERM
	}
	sig := q.terminate()
	q.sendSignal(pendingSignal{sig: uint64(sig), status: int32(sig)})
	return int64(sig)
}

// proc_dirtycontrol allows a parent to enroll its child. Only GET looks up
// zombies. XNU keeps a separate shutdown assertion for an external SET.
// tests/kernel/proc/dirtychild.c exercises both assertions and their release.
func (p *Process) procDirtyControl(pid uint32, flavor, arg uint64) int64 {
	const track, set, get, clear = 1, 2, 3, 4
	const tracked, idleExit, deferred, launching, deferAlways, shutdown = 1, 2, 4, 8, 0x10, 0x20
	q := p.m.process(pid)
	if pid == p.pid {
		q = p
	}
	if q == nil && flavor == get {
		if z := p.m.ended(pid); z != nil && z.unwaited() {
			q = z
		}
	}
	if q == nil && pid != 0 && pid != launchdPID {
		return -eSRCH
	}
	if flavor < track || flavor > clear {
		// The kernel switch has no default case (measured with flavor 99).
		return 0
	}
	if q == nil {
		// P_MEMSTAT_INTERNAL tasks cannot opt into dirty tracking.
		if flavor == get {
			return 0
		}
		return -ePERM
	}
	if (flavor == set || flavor == clear) && !p.mayTerminate(q) {
		return -ePERM
	}
	d, with := &q.dirtying, uint32(arg)
	kill := false
	switch flavor {
	case track:
		if p != q && q.parentPID() != p.pid && p.uid != 0 {
			return -ePERM
		}
		if *d&dirtyTerminated != 0 {
			return -eBUSY
		}
		off := with & (deferred | deferAlways)
		if with&(idleExit|launching) != 0 && with&tracked == 0 || off == deferred|deferAlways || off != 0 && with&idleExit == 0 {
			return -eINVAL
		}
		if with&tracked != 0 {
			*d |= dirtyTracked
		}
		if with&idleExit != 0 {
			*d |= dirtyIdleExit
		}
		if with&launching != 0 {
			*d |= dirtyLaunching
		}
		if with&shutdown != 0 {
			*d |= dirtyShutdownOnClean
			kill = *d&dirtyTracked != 0 && *d&dirtyBusy == 0
		}
	case set:
		flag := dirtyHasWork
		if p != q {
			flag = dirtyExternal
		}
		switch {
		case *d&dirtyTracked == 0:
			return -eINVAL
		case with != 0 && *d&dirtyTerminated != 0:
			return -eBUSY
		case (*d&flag != 0) == (with != 0):
			return -eALREADY
		}
		now := p.m.clock.ticks()
		if *d&dirtyBusy == 0 {
			q.footprint.DirtyStart = now
		} else if *d&dirtyBusy == flag {
			q.settleDirtyTime(now)
			q.footprint.DirtyStart = 0
			kill = flag == dirtyExternal || *d&dirtyShutdownOnClean != 0
		}
		*d ^= flag
		if flag == dirtyHasWork && with == 0 && *d&dirtyTerminated != 0 {
			kill = true
		}
	case get:
		return int64(*d & (dirtyTracked | dirtyIdleExit | dirtyLaunching | dirtyHasWork))
	case clear:
		if *d&dirtyTracked == 0 || with&(launching|deferred|deferAlways) == 0 {
			return -eINVAL
		}
		if with&launching != 0 {
			*d &^= dirtyLaunching
		}
	}
	if kill {
		*d |= dirtyTerminated
		q.sendSignal(pendingSignal{sig: sigKill, status: sigKill})
	}
	return 0
}

// sysProcRlimitControl is proc_rlimit_control(pid, kind, argument).
// Kind 1 is retired. Kind 2 takes a flag in the low word of the argument,
// not a pointer (kern_resource.c and task_cpu_usage_monitor_ctl): with CPUMON_MAKE_FATAL among
// whatever else it has, the task is to end when its CPU monitor fires, of the caller, a copy of
// it or another process of its user, as measured on macOS 27.3 (on iOS from the source, which is
// the same, and not measured); without it, EINVAL. A task starts without it, and so does what an
// exec makes (task.c). The monitor never fires here.
// Kind 3 (RLIMIT_THREAD_CPULIMITS): per-thread CPU cap packed into uint32(argument) as
// (ms_refill<<8)|percentage; as measured on macOS 27.2.1, only pid == -1 is accepted (own or child
// pid is EINVAL), percentage must be 1..99 and ms_refill > 0 (otherwise EINVAL).
// Kind 4 (RLIMIT_FOOTPRINT_INTERVAL): resets the footprint interval peak; as measured on macOS
// 27.2.1, accepts pid == -1, self, or another owned process, and requires uint32(argument)&1 != 0
// (FOOTPRINT_INTERVAL_RESET, otherwise EINVAL).
// Another user's process is EACCES, none ESRCH, and an unknown kind is EINVAL.
func sysProcRlimitControl(p *Process, a []uint64) int64 {
	const (
		wakeups           = 1
		cpuUsageMonitor   = 2
		threadCPULimits   = 3
		footprintInterval = 4
		makeFatal         = 0x1000
	)
	pid, kind := int32(a[0]), uint32(a[1])
	about := p
	if pid != -1 && uint32(pid) != p.pid {
		// proc_find(0) returns kernproc. Like launchd, it is owned by root.
		if about = p.m.process(uint32(pid)); about == nil && pid != 0 && uint32(pid) != launchdPID {
			return -eSRCH
		}
	}
	ruid := p.ids().ruid
	if p.uid != 0 && ruid != 0 && (about == nil || (about.uid != p.uid && about.uid != ruid)) {
		return -eACCES
	}
	switch kind {
	case wakeups:
		// XNU ignores even WAKEMON_DISABLE and WAKEMON_GET_PARAMS.
		// Neither the argument nor the interrupt ledger changes.
		return 0
	case cpuUsageMonitor:
		if uint32(a[2])&makeFatal == 0 {
			return -eINVAL
		}
		if about == nil {
			p.unimplemented(fmt.Sprintf("proc_rlimit_control CPUMON_MAKE_FATAL of system pid %d", pid), a)
			return -eNOSYS
		}
		about.cpumonFatal = true
		return 0
	case threadCPULimits:
		if pid != -1 {
			return -eINVAL
		}
		packed := uint32(a[2])
		pct, refill := packed&0xff, packed>>8
		if pct == 0 || pct >= 100 || refill == 0 {
			return -eINVAL
		}
		return 0
	case footprintInterval:
		if uint32(a[2])&1 == 0 { // FOOTPRINT_INTERVAL_RESET
			return -eINVAL
		}
		if about == nil {
			p.unimplemented(fmt.Sprintf("resetting footprint interval of system pid %d", pid), a)
			return -eNOSYS
		}
		about.footprint.Interval = about.footprint.Total.balance()
		return 0
	}
	return -eINVAL
}

// sysProcInfoExtendedID is proc_info_extended_id(call, pid, flavour, how, id, argument, buffer,
// size): proc_info, and for what is asked of a process by its pid (call 2) the process must
// also be the one with a version (1) or a number of its own (2), as a daemon asks of a client
// it knows by its audit token. One that is another by then is ESRCH, once it is found; to ask
// by both is EINVAL even for other calls. Extra bits are ignored (extidflags.c).
func sysProcInfoExtendedID(p *Process, a []uint64) int64 {
	const byVersion, byNumber = 1, 2
	how := uint32(a[3]) & (byVersion | byNumber)
	if how == byVersion|byNumber {
		return -eINVAL
	}
	var match *sameProcess
	if how != 0 {
		match = &sameProcess{byNumber: how == byNumber, id: a[4]}
	}
	return p.procInfo([]uint64{a[0], a[1], a[2], a[5], a[6], a[7]}, match)
}

// sameProcess is what a process asked of by its pid must also be: the one with a version, or
// with a number of its own.
type sameProcess struct {
	byNumber bool
	id       uint64
}

// another is whether a process is not the one that was meant.
func (s *sameProcess) another(is lineage) bool {
	if s == nil {
		return false
	}
	if s.byNumber {
		return s.id != is.unique
	}
	return s.id != uint64(is.version)
}

// sysInitgroups is initgroups(how many, groups, user): see setGroups.
func sysInitgroups(p *Process, a []uint64) int64 { return p.setGroups(a) }

// defaultTaskMemlimitMB returns the per-task physical memory footprint limit in MB as XNU's
// task_convert_phys_footprint_limit(-1) computes it: /defaults/kern.max_task_pmem from the
// release's device tree (clamped to >= 50 MB if nonzero, per XNU osfmk/kern/task.c:468,1074),
// or -1 (LEDGER_LIMIT_INFINITY >> 20, unlimited) when absent (macOS).
func (p *Process) defaultTaskMemlimitMB() int32 {
	dev := p.m.device()
	if dev == nil {
		return -1
	}
	for _, child := range dev.children {
		if child.name != "defaults" {
			continue
		}
		for _, prop := range child.properties {
			if prop.name == "kern.max_task_pmem" && len(prop.value) >= 4 {
				if v := int32(le.Uint32(prop.value)); v > 0 {
					return max(v, 50)
				}
			}
		}
	}
	return -1
}

// sysMemorystatusControl is memorystatus_control(command, pid, flags, buffer, size), by which
// daemons ask of and set how processes are ended when memory is short. It is root's, or a
// program's with the entitlement for it: any other is refused (EPERM), as the source has it
// and as measured on macOS. Freeze preference and frozen status skip that permission check.
func sysMemorystatusControl(p *Process, a []uint64) int64 {
	const entitlement = "com.apple.private.memorystatus"
	value, _ := p.targetEntitlements().get(entitlement)
	may := p.uid == 0 || value == true
	switch command := uint32(a[0]); {
	case (command == 1 || command == 35) && may:
		return p.memoryPriority(command, uint32(a[1]), a[3], a[4], a)
	case command == 8 && may:
		// MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES (8): returns memorystatus_memlimit_properties_t
		// (16 bytes) or memorystatus_memlimit_properties2_t (24 bytes) for pid, per XNU
		// bsd/kern/kern_memorystatus.c:8526-8601 (derived from XNU source + device tree;
		// unentitled EPERM measured on macOS 27.2.1).
		pid, buf, size := uint32(a[1]), a[3], a[4]
		if size > 65536 || pid == 0 || buf == 0 || (size != 16 && size != 24) {
			return -eINVAL
		}
		if pid == launchdPID {
			p.unimplemented("memorystatus_control command 8 of launchd", a)
			return -eNOSYS
		}
		if p.m.process(pid) == nil {
			return -eSRCH
		}
		limit := uint32(p.defaultTaskMemlimitMB())
		out := make([]byte, size)
		le.PutUint32(out[0:], limit) // memlimit_active
		le.PutUint32(out[8:], limit) // memlimit_inactive
		// memlimit_active_attr, memlimit_inactive_attr, and v2 increase fields stay 0.
		p.write(buf, out)
		return 0
	case (command == 9 || command == 10) && may:
		// MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_ENABLE (9) and _DISABLE (10): registers or
		// unregisters the current task as a privileged listener for low-memory pressure
		// notifications (from XNU bsd/kern/kern_memorystatus.c, not measured). Memory is never short here.
		if a[4] > 65536 {
			return -eINVAL
		}
		return 0
	case (command == 14 || command == 15) && may:
		// To be kept longer when idle and short of memory, and that taken back, which
		// containermanagerd and dasd ask of themselves. Memory is never short here, so nothing
		// is kept or ended for it. As measured in a virtual machine (macOS 27.2), of root and of
		// a user's program signed with the entitlement alike: more than a buffer may be
		// (65536) is EINVAL; of pid 0 and of launchd EINVAL; of no process ESRCH; of itself and
		// of its parent 0, each time and whatever the flags, with a buffer or without.
		switch pid := uint32(a[1]); {
		case a[4] > 65536:
			return -eINVAL
		case pid == 0 || pid == launchdPID:
			return -eINVAL
		case p.m.process(pid) == nil:
			return -eSRCH
		}
		return 0
	case (command == 16 || command == 17) && may:
		// MEMORYSTATUS_CMD_SET_PROCESS_IS_MANAGED (16) and _GET_ (17): whether a process is one
		// a manager of processes manages, which runningboardd says of each app it has launchd
		// start. As measured of root in a virtual machine (macOS 27.2), of itself and of
		// launchd (which was only said not to be): set with flags of 1 it is managed, with any other flags (0, 7) it is not,
		// and asked it is 1 or 0; of pid 0 EINVAL and of no process ESRCH, both ways. Nothing
		// else here turns on it: memory is never short, and no process is frozen.
		pid := uint32(a[1])
		about := p.m.process(pid)
		switch {
		case a[4] > 65536 || pid == 0:
			return -eINVAL
		case pid == launchdPID && (command == 17 || a[2]&0xffffffff != 1):
			return 0 // launchd, which is no process here, is not managed
		case pid == launchdPID:
			p.unimplemented("memorystatus_control command 16 of launchd, to say it is managed", a)
			return -eNOSYS
		case about == nil:
			return -eSRCH
		case command == 16:
			about.managed = a[2]&0xffffffff == 1
			return 0
		case about.managed:
			return 1
		}
		return 0
	case (command == 18 || command == 19 || command == 24) && !(p.cache != nil && p.cache.Platform.Embedded()):
		// MEMORYSTATUS_CMD_SET_PROCESS_IS_FREEZABLE (18), _GET_ (19) and
		// MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN (24), which the source lets anyone ask
		// (kern_memorystatus.c:9166): a Mac's kernel freezes no process (the source has them
		// only under CONFIG_FREEZE) and says EINVAL, of itself, another, pid 0, launchd and no
		// process, as measured of a user (tests/kernel/proc/darwinkinds.c) and, for 18 and 19,
		// of root in a virtual machine (macOS 27.2).
		return -eINVAL
	case command == 28 && may && !(p.cache != nil && p.cache.Platform.Embedded()):
		// MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB, which runningboardd asks of each process it is
		// told of: a Mac's kernel has no such command (the source has it only where processes
		// are ended for memory, CONFIG_JETSAM) and says EINVAL whatever is asked, of itself, of
		// launchd, of pid 0 and of no process, with a buffer, none or one too big, as measured of root in a
		// virtual machine (macOS 27.2).
		return -eINVAL
	case command == 28 && may:
		// limit(unmeasured): on iOS this is as the source has it (memorystatus_cmd_convert_memlimit_mb) and was measured on no device.
		// A limit above nothing is itself; one of nothing or less is what a task is held to when
		// it is given no limit of its own, the device tree's kern.max_task_pmem, or as much as
		// can be said where there is none. A process whose entitlements raise that, by amounts
		// the device says elsewhere, stops, and so does pid 0, which is the kernel's.
		pid, limit := uint32(a[1]), int32(a[2])
		about := p.m.process(pid)
		switch {
		case a[4] > 65536:
			return -eINVAL
		case pid == 0 || pid == launchdPID:
			p.unimplemented("memorystatus_control command 28 of the kernel or launchd", a)
			return -eNOSYS
		case about == nil:
			return -eSRCH
		case limit > 0:
			return int64(limit)
		}
		if about.hasMemoryLimitOverride() {
			p.unimplemented("memorystatus_control command 28 of a process whose entitlements raise its limit", a)
			return -eNOSYS
		}
		if mb := p.defaultTaskMemlimitMB(); mb > 0 {
			return int64(mb)
		}
		return 1<<31 - 1 // INT32_MAX
	case command == 18 || command == 19 || command == 24, may:
		p.unimplemented(fmt.Sprintf("memorystatus_control command %d", command), a)
		return -eNOSYS
	}
	return -ePERM
}

func (p *Process) hasMemoryLimitOverride() bool {
	return p.hasEntitlementAny("com.apple.developer.kernel.increased-memory-limit",
		"com.apple.developer.kernel.increased-debugging-memory-limit",
		"com.apple.private.memory.legacy_footprint",
		"com.apple.developer.memory.ios13extended_footprint")
}

// memorystatus_available_memory_internal excludes unmanaged processes
// enrolled in dirty tracking (isApp in kern_memorystatus.h).
// macOS returns zero without an explicit jetsam limit. On iOS an app with
// no per-process override uses task_convert_phys_footprint_limit(-1).
func sysMemorystatusAvailableMemory(p *Process, a []uint64) int64 {
	if p.cache == nil || !p.cache.Platform.Embedded() || !p.managed && p.dirtying&dirtyTracked != 0 {
		return 0
	}
	if p.plist != nil || p.hasMemoryLimitOverride() {
		p.unimplemented("memorystatus_available_memory with job or entitlement memory limits", a)
		return -eNOSYS
	}
	mb := p.defaultTaskMemlimitMB()
	if mb <= 0 {
		// LEDGER_LIMIT_INFINITY shifted to MB and converted to int32
		// is negative. XNU then rounds INT_MAX down to whole MiB.
		mb = (1<<31 - 1) >> 20
	}
	limit := uint64(mb) << 20
	return int64(limit - min(limit, p.footprint.Total.balance()))
}

// sysIdentitysvc is identitysvc(opcode, message), by which opendirectoryd makes itself the one
// the kernel asks who a user or a group is, and takes the kernel's questions. The kernel looks
// first for the entitlement for it: a program without is refused whatever it asks (EPERM), as
// the source has it and as measured of a user and of root. With the entitlement, as measured of
// a probe signed with it in a virtual machine (macOS 27.2, 26B123, with SIP off there): a user is
// refused everything; root registers (0, and again); anything else is for root's process that
// registered and no other (EPERM); it is told how many answers the kernel keeps (of groups'
// members and of users, in that order: 500 and 250 once a Mac's opendirectoryd has set them,
// from the 100 of each its log says it found), may set them (EINVAL above the 10,000 the source has; not measured between)
// or have them forgotten, and deregisters, after which it is refused as any other. An opcode that
// names nothing is taken and does nothing. A worker waits for a question of the kernel's, and
// none comes here: nothing in this kernel asks who a user is by anything but a number, so the
// wait has no end, as it had none in three seconds on a Mac and none after deregistering.
// Stopping, not having been measured: a worker's answer to a question (which there never is).
func sysIdentitysvc(p *Process, a []uint64) int64 {
	const register, answer, worker, deregister, getSizes, setSizes, clear = 0, 1, 2, 4, 8, 16, 32
	const most = 10000
	opcode := uint32(a[0])
	switch {
	case !strings.Contains(p.entitlements, "com.apple.private.identitysvc"):
		return -ePERM
	case opcode == register:
		if p.uid != 0 {
			return -ePERM
		}
		p.m.resolver = p.pid
		return 0
	case p.uid != 0 || p.m.resolver != p.pid:
		return -ePERM
	case opcode == getSizes:
		p.write(a[1], append(le32(p.m.caches[0]), le32(p.m.caches[1])...))
		return 0
	case opcode == setSizes:
		sizes := p.read(a[1], 8)
		groups, users := le.Uint32(sizes), le.Uint32(sizes[4:])
		if users > most || groups > most {
			return -eINVAL
		}
		p.m.caches = [2]uint32{groups, users}
		return 0
	case opcode == clear:
		return 0 // the kernel keeps no answers here, there being no questions
	case opcode == deregister:
		p.m.resolver = 0
		return 0
	case opcode&answer != 0:
		p.unimplemented("identitysvc with the resolver's answer to a question the kernel never asked", a)
		return -eNOSYS
	case opcode&worker != 0:
		p.wait(waitResolver, 0, time.Time{}, result{})
		return 0
	}
	return 0
}

// The mark dirhelper puts on the per-user folders it makes, so that only what the system allows
// removes them: an attribute that names their class of storage. (It also sets, by fchflags, the
// flag that they may not be unlinked.)
const (
	rootlessAttribute = "com.apple.rootless"
	flagNoUnlink      = 0x100000 // SF_NOUNLINK
)

// sandboxStorageClass is the sandbox's rootless storage-class calls, {a descriptor, the name of a
// class of storage}, by which dirhelper marks a folder it has made (260 on macOS 11-12, shifted to
// 261 on macOS 13+ when _syscall_rootless_protected_volume_fd was inserted at 260, detected per
// release from com.apple.security.sandbox in kernelprofiles.go) and then checks the mark (264).
// They are the sandbox extension's, in no source, and were measured of root in a virtual machine
// (macOS 27.2, 26B123, with SIP off there) and verified against com.apple.security.sandbox
// disassembly on macOS 11.0.1 (20B29), 12.0.1 (21A559), 12.6 (21G115), 15.0 (24A335), and 27.2.1
// (26B131). Both: no class is EINVAL, a descriptor that is not open EBADF. Set gives the file the
// attribute com.apple.rootless with the class for its value, whatever the class and whether or not
// the program has an entitlement, and a user is refused it (EACCES). Verify (264) says whether the
// file has that class: 0 if so, EINVAL if it has another, and that there is no such attribute
// (ENOATTR) if it has none. With SIP on who may set a class was not measured, and it is done as
// it was with SIP off; a user's check stops.
func (p *Process) sandboxStorageClass(a []uint64, set bool) int64 {
	const eNOATTR = 93
	args := p.read(a[2], 16)
	fd, class := le.Uint64(args), le.Uint64(args[8:])
	switch {
	case class == 0:
		return -eINVAL
	case p.fds[fd] == nil:
		return -eBADF
	}
	name := p.cstr(class)
	// A user's program that holds the entitlement for the class sets it, as a user's lsd does
	// of the data vault it makes for its database (com.apple.LaunchServices.dv, which a Mac's
	// user has, marked, in the folder kept for them); any other user's program is refused.
	//
	// limit(unmeasured): that a user's program holding com.apple.rootless.storage.<class> may set that class of storage and check it (the sandbox's rootless calls) is taken from what a Mac's lsd has made, a marked data vault of the user's own, and was not measured: no probe can hold the entitlement
	entitled := p.hasEntitlementAny("com.apple.rootless.storage." + name)
	if p.uid != 0 && set && !entitled {
		return -eACCES
	}
	if p.uid != 0 && !set && !entitled {
		p.unimplemented("a class of storage ("+name+") checked by a user", a)
		return -eNOSYS
	}
	_, id, errno := p.changeableFD(fd)
	if errno != 0 {
		p.unimplemented("the class of storage of a file that is not under the home or a mount", a)
		return -eNOSYS
	}
	if set {
		p.ensureFDUpper(p.fds[fd])
		_, id, errno = p.changeableFD(fd)
		if errno != 0 {
			p.unimplemented("the class of storage of a file that is not under the home or a mount", a)
			return -eNOSYS
		}
		p.m.mark(id, name)
		p.m.recordFlags(p.fds[fd].base().path, id) // a kept data volume keeps it for the next run
		return 0
	}
	switch has, ok := p.m.xattrs[id][rootlessAttribute]; {
	case !ok:
		return -eNOATTR
	case string(has) != name:
		return -eINVAL
	}
	return 0
}

// mark gives a host file the attribute of a class of storage.
func (m *Machine) mark(id hostFile, class string) {
	if m.xattrs[id] == nil {
		m.xattrs[id] = map[string][]byte{}
	}
	m.xattrs[id][rootlessAttribute] = []byte(class)
}

// sysProcessPolicy implements process_policy(scope, action, policy, subtype, attrp, target_pid,
// target_threadid) (syscall 323). Handles PROC_POLICY_SCOPE_PROCESS (1), PROC_POLICY_ACTION_SET
// (10), PROC_POLICY_RESOURCE_USAGE (4), PROC_POLICY_RUSAGE_CPU (3) (proc_set_cpumon_params), as in
// XNU bsd/kern/process_policy.c:135-161,326-342 and osfmk/kern/task_policy.c:2617-2654, measured on
// macOS 27.2.1:
//   - On macOS, a non-root caller targeting any other process returns EPERM (even same-uid); on
//     iOS, uid/ruid matching is permitted. Missing pid returns ESRCH; launchd as root stops.
//   - Reads the 24-byte proc_policy_cpuusage_attr_t (EFAULT if NULL), truncating ppattr_cpu_attr
//     to uint16 and clamping percentage to uint8.
//   - NONE(0)/THROTTLE(1)/NOTIFY_EXC(5) return ENOTSUP when deadline != 0, else 0;
//     SUSPEND(2)/TERMINATE(3)/NOTIFY_KQ(4) return ENOTSUP when percentage != 0, else 0;
//     other uint16 attributes return EINVAL.
//
// CPU throttling/monitoring is not enforced here (limits.md). Any other scope/action/policy/subtype
// stops as unimplemented.
func sysProcessPolicy(p *Process, a []uint64) int64 {
	const (
		scopeProcess        = 1
		actionSet           = 10
		policyResourceUsage = 4
		rusageCPU           = 3
	)
	scope, action, policy, subtype := int32(a[0]), int32(a[1]), int32(a[2]), int32(a[3])
	if scope != scopeProcess || action != actionSet || policy != policyResourceUsage || subtype != rusageCPU {
		p.unimplemented(fmt.Sprintf("process_policy scope %d action %d policy %d subtype %d", scope, action, policy, subtype), a)
		return -eNOSYS
	}
	pid := uint32(a[5])
	if pid != 0 && pid != p.pid {
		about := p.m.process(pid)
		if about == nil && pid != launchdPID {
			return -eSRCH
		}
		if p.cache.Platform.Embedded() {
			o := p.ids()
			if p.uid != 0 && o.ruid != 0 && (about == nil || (about.uid != p.uid && about.uid != o.ruid)) {
				return -ePERM
			}
		} else if p.uid != 0 {
			return -ePERM
		}
		if about == nil {
			p.unimplemented("process_policy of launchd as root", a)
			return -eNOSYS
		}
	}
	if a[4] == 0 {
		return -eFAULT
	}
	raw := p.read(a[4], 24)
	attr := uint16(le.Uint32(raw[0:4]))
	pct := uint8(min(le.Uint32(raw[4:8]), 255))
	deadline := le.Uint64(raw[16:24])
	switch attr {
	case 0, 1, 5: // NONE, THROTTLE, NOTIFY_EXC
		if deadline != 0 {
			return -eNOTSUP
		}
		return 0
	case 2, 3, 4: // SUSPEND, TERMINATE, NOTIFY_KQ
		if pct != 0 {
			return -eNOTSUP
		}
		return 0
	default:
		return -eINVAL
	}
}
