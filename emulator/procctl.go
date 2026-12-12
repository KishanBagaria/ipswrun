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

// procSetControl is proc_info's call 5, of which the one thing asked is a name for the thread
// that asks (pthread_setname_np): of up to 63 bytes (ENAMETOOLONG), and of the caller's own
// process (EINVAL). The name is kept for the thread. A process may also say that it is one that
// sees to what others use when memory is short (3, PROC_SELFSET_VMRSRCOWNER, as loginwindow
// does): root's alone to say, EPERM of a user whatever else is passed, as measured; of root the
// source sets a mark that lets the process undo what was done to others for memory's sake
// (proc_resetpcontrol), which nothing here does to any. The other things it may set stop.
func (p *Process) procSetControl(pid uint32, flavor, buf, size uint64, a []uint64) int64 {
	const threadName, resourceOwner, longest = 2, 3, 63
	switch {
	case pid != p.pid:
		return -eINVAL
	case flavor == resourceOwner && p.uid != 0:
		return -ePERM
	case flavor == resourceOwner:
		// limit(unmeasured): root's proc_info call 5 flavor 3 (PROC_SELFSET_VMRSRCOWNER) succeeds as the kernel's source has it; only a user's EPERM was measured
		return 0
	case flavor != threadName:
		p.unimplemented(fmt.Sprintf("proc_info call 5 (what a process sets of itself), flavor %d", flavor), a)
		return -eNOSYS
	case size > longest:
		return -eNAMETOOLONG
	}
	name, _, _ := bytes.Cut(p.read(buf, size), []byte{0}) // as far as its first zero
	p.current.name = string(name)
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
)

// terminate is the kernel's part when launchd ends a job (proc_terminate, and xnu's
// memorystatus_on_terminate): the process is marked as asked to end, and the signal it is sent
// is SIGKILL if it keeps track of its work in hand and has none, else SIGTERM. As measured in a
// VM (macOS 27.2): launchctl stop of accountsd, which keeps track and had no work, ended it by
// SIGKILL at once, where a SIGTERM of its own it outlives, saying every half second that it has
// no work left (libxpc).
func (p *Process) terminate() int {
	p.dirtying |= dirtyTerminated
	if p.dirtying&dirtyTracked != 0 && p.dirtying&dirtyHasWork == 0 {
		return sigKill
	}
	return sigTERM
}

// procDirtyControl is proc_info's call 8, of the caller's own process: keeping track (1), having
// work or none (2), what it is (3), and giving up that it is starting or put off (4). Before it
// keeps track there is nothing to set or give up (EINVAL), and what it says is 0; saying again
// what it has said of its work is EALREADY. Being put off is taken and changes nothing that is
// said back. Of launchd and of the kernel a user is refused keeping track (EPERM), and the
// kernel says 0; of no process it is ESRCH. One that was asked to end (see terminate) may not
// start keeping track or say it has work (EBUSY), and is killed when it says it has none, as
// xnu's memorystatus_dirty_track and memorystatus_dirty_set have it. What was not measured
// stops: any other process,
// one that has ended, and being ended as soon as it has no work (0x20), which a Mac's kernel
// does at once to one that has none.
func (p *Process) procDirtyControl(pid uint32, flavor, arg uint64, a []uint64) int64 {
	const track, set, get, clear = 1, 2, 3, 4
	const tracked, idleExit, deferred, launching, deferAlways = 1, 2, 4, 8, 0x10 // what is asked for
	if pid != p.pid {
		about := p.m.process(pid)
		switch {
		case (pid == launchdPID || pid == 0) && flavor == track && p.uid != 0:
			return -ePERM
		case pid == 0 && flavor == get:
			return 0
		case pid != launchdPID && pid != 0 && about == nil && p.m.ended(pid) == nil:
			return -eSRCH
		}
		p.unimplemented(fmt.Sprintf("proc_info call 8 (keeping track of work in hand) of another process, flavor %d", flavor), a)
		return -eNOSYS
	}
	d, with := &p.dirtying, uint32(arg)
	switch flavor {
	case track:
		// limit(unmeasured): EBUSY for keeping track, or saying there is work, once asked to end, and the SIGKILL when the work is done, are from xnu's source.
		if *d&dirtyTerminated != 0 {
			return -eBUSY
		}
		// To be ended when idle, and to be starting, are for one that keeps track; being put
		// off is one way or the other, and for one that may be ended when idle.
		off := with & (deferred | deferAlways)
		switch {
		case with&(idleExit|launching) != 0 && with&tracked == 0, off == deferred|deferAlways, off != 0 && with&idleExit == 0:
			return -eINVAL
		case with&^(tracked|idleExit|deferred|launching|deferAlways) != 0:
			p.unimplemented(fmt.Sprintf("proc_info call 8 keeping track with %#x, to be ended as soon as it has no work or what is beyond that", with), a)
			return -eNOSYS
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
	case set:
		switch has := *d&dirtyHasWork != 0; {
		case *d&dirtyTracked == 0:
			return -eINVAL
		case with != 0 && *d&dirtyTerminated != 0:
			return -eBUSY
		case has == (with != 0):
			return -eALREADY
		}
		now := p.m.clock.ticks()
		if with != 0 {
			p.footprint.DirtyStart = now
		} else {
			p.settleDirtyTime(now)
			p.footprint.DirtyStart = 0
		}
		*d ^= dirtyHasWork
		if *d&(dirtyHasWork|dirtyTerminated) == dirtyTerminated {
			p.note("  killed, as it was asked to end and has no more work in hand")
			p.sendSignal(pendingSignal{sig: sigKill, status: sigKill})
		}
	case get:
		return int64(*d &^ dirtyTerminated)
	case clear:
		if *d&dirtyTracked == 0 || with&(launching|deferred|deferAlways) == 0 {
			return -eINVAL
		}
		if with&launching != 0 {
			*d &^= dirtyLaunching
		}
	default:
		p.unimplemented(fmt.Sprintf("proc_info call 8 (keeping track of work in hand), flavor %d", flavor), a)
		return -eNOSYS
	}
	return 0
}

// sysProcRlimitControl is proc_rlimit_control(pid, kind, argument).
// Kind 1 (RLIMIT_WAKEUPS_MONITOR): the kernel takes it and keeps nothing (tests/kernel/proc/daemonasks.c).
// Kind 3 (RLIMIT_THREAD_CPULIMITS): per-thread CPU cap packed into uint32(argument) as
// (ms_refill<<8)|percentage; as measured on macOS 27.2.1, only pid == -1 is accepted (own or child
// pid is EINVAL), percentage must be 1..99 and ms_refill > 0 (otherwise EINVAL).
// Kind 4 (RLIMIT_FOOTPRINT_INTERVAL): resets the footprint interval peak; as measured on macOS
// 27.2.1, accepts pid == -1, self, or another owned process, and requires uint32(argument)&1 != 0
// (FOOTPRINT_INTERVAL_RESET, otherwise EINVAL).
// Another user's process is EACCES, none ESRCH, and an unknown kind is EINVAL. Kind 2 (process CPU
// monitor) stops as unmeasured.
func sysProcRlimitControl(p *Process, a []uint64) int64 {
	const (
		wakeups           = 1
		threadCPULimits   = 3
		footprintInterval = 4
		last              = 4
	)
	pid, kind := int32(a[0]), uint32(a[1])
	about := p
	if pid == 0 {
		p.unimplemented("proc_rlimit_control of the kernel, pid 0", a)
		return -eNOSYS
	}
	if pid != -1 && uint32(pid) != p.pid {
		if about = p.m.process(uint32(pid)); about == nil && uint32(pid) != launchdPID {
			return -eSRCH
		}
	}
	switch {
	case p.uid != 0 && (about == nil || about.uid != p.uid): // launchd is root's
		return -eACCES
	case kind == wakeups:
		return 0
	case kind == threadCPULimits:
		if pid != -1 {
			return -eINVAL
		}
		packed := uint32(a[2])
		pct, refill := packed&0xff, packed>>8
		if pct == 0 || pct >= 100 || refill == 0 {
			return -eINVAL
		}
		return 0
	case kind == footprintInterval:
		if uint32(a[2])&1 == 0 { // FOOTPRINT_INTERVAL_RESET
			return -eINVAL
		}
		if about == nil {
			p.unimplemented("resetting launchd footprint interval", a)
			return -eNOSYS
		}
		about.footprint.Interval = about.footprint.Total.balance()
		return 0
	case kind > wakeups && kind <= last:
		p.unimplemented(fmt.Sprintf("proc_rlimit_control of kind %d", kind), a)
		return -eNOSYS
	}
	return -eINVAL
}

// sysProcInfoExtendedID is proc_info_extended_id(call, pid, flavour, how, id, argument, buffer,
// size): proc_info, and for what is asked of a process by its pid (call 2) the process must
// also be the one with a version (1) or a number of its own (2), as a daemon asks of a client
// it knows by its audit token. One that is another by then is ESRCH, once it is found; to ask
// by both is EINVAL, as measured. The other calls take no notice of it, the source says.
func sysProcInfoExtendedID(p *Process, a []uint64) int64 {
	const byVersion, byNumber = 1, 2
	how := uint32(a[3])
	switch {
	case how == byVersion|byNumber:
		return -eINVAL
	case how&^(byVersion|byNumber) != 0:
		p.unimplemented(fmt.Sprintf("proc_info_extended_id told to compare %#x", how), a)
		return -eNOSYS
	case a[0] == 2 && how != 0:
		p.mustBe = &sameProcess{byNumber: how == byNumber, id: a[4]}
		defer func() { p.mustBe = nil }()
	}
	return sysProcInfo(p, []uint64{a[0], a[1], a[2], a[5], a[6], a[7]})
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
	case (command == 18 || command == 19) && !(p.cache != nil && p.cache.Platform.Embedded()):
		// MEMORYSTATUS_CMD_SET_PROCESS_IS_FREEZABLE (18) and _GET_ (19), which the source lets
		// anyone ask: a Mac's kernel freezes no process (the source has them only under
		// CONFIG_FREEZE) and says EINVAL, to root and to a user alike, of itself and of no
		// process, as measured in a virtual machine (macOS 27.2).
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
		for _, raises := range []string{"com.apple.developer.kernel.increased-memory-limit", "com.apple.developer.kernel.increased-debugging-memory-limit", "com.apple.private.memory.legacy_footprint", "com.apple.developer.memory.ios13extended_footprint"} {
			if strings.Contains(about.entitlements, raises) {
				p.unimplemented("memorystatus_control command 28 of a process whose entitlements raise its limit", a)
				return -eNOSYS
			}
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

// sysMemorystatusAvailableMemory is memorystatus_available_memory() (syscall 534): on macOS
// (built without CONFIG_JETSAM) XNU returns 0, as measured on macOS 27.2.1; embedded jetsam
// behavior was not measured and stops.
func sysMemorystatusAvailableMemory(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		p.unimplemented("memorystatus_available_memory on embedded platform", a)
		return -eNOSYS
	}
	return 0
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
