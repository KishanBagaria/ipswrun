package emulator

import (
	"fmt"
	"maps"
	"slices"
	"syscall"
	"time"
)

// The processes there are, as ps asks for them: sysctl {CTL_KERN, KERN_PROC, a kind, of what},
// which answers with a struct kinfo_proc for each. They are those of the machine that run, or
// have ended and are still to be waited for, and launchd, which is there to be asked of as on a
// Mac. A Mac's list has the kernel too (pid 0) and whatever else it runs, which are not here.
// What a record says was measured on macOS 27.2.1 (tests/kernel/proc/procs.c); what was not read off a
// real one (priorities, sizes of memory, the terminal's session) is left as zeros.

const (
	kinfoProcSize = 648
	procAll       = 0 // KERN_PROC_ALL
	procPID       = 1 // KERN_PROC_PID
	procGroup     = 2 // KERN_PROC_PGRP
	procUID       = 5 // KERN_PROC_UID
	procRealUID   = 6 // KERN_PROC_RUID

	procRunning = 2      // SRUN
	procZombie  = 5      // SZOMB
	procLP64    = 0x4    // P_LP64
	procExeced  = 0x4000 // P_EXEC: it was started as, or has become, a program
	spareProcs  = 5      // a Mac's kernel says there is room needed for five more than there are
)

// procRecord is what a struct kinfo_proc says of one process.
type procRecord struct {
	pid, parent, group uint32
	uid, gid           uint32
	name               string
	began              time.Time
	state              byte
	execed             bool // it was started as, or has become, a program
	nice               int8
	leads              bool // its session
	files              int  // the descriptors it has open
	// Its session's terminal, if it has one for its own: the device, and the group in front.
	terminal        bool
	device, inFront uint32
}

func (r procRecord) bytes() []byte {
	b := make([]byte, kinfoProcSize)
	le.PutUint64(b[0:], uint64(r.began.Unix())) // p_starttime
	le.PutUint32(b[8:], uint32(r.began.Nanosecond()/1000))
	flags := uint32(procLP64)
	if r.execed {
		flags |= procExeced
	}
	le.PutUint32(b[32:], flags)  // p_flag
	b[36] = r.state              // p_stat
	le.PutUint32(b[40:], r.pid)  // p_pid
	b[242] = byte(r.nice)        // p_nice
	copy(b[243:243+16], r.name)  // p_comm, 16 bytes and a zero
	le.PutUint32(b[392:], r.uid) // e_pcred: the real and saved user and group
	le.PutUint32(b[396:], r.uid)
	le.PutUint32(b[400:], r.gid)
	le.PutUint32(b[404:], r.gid)
	le.PutUint32(b[420:], r.uid) // e_ucred: the user, and the groups, its own first
	le.PutUint16(b[424:], 1)
	le.PutUint32(b[428:], r.gid)
	le.PutUint32(b[560:], r.parent)   // e_ppid
	le.PutUint32(b[564:], r.group)    // e_pgid
	le.PutUint32(b[572:], noTerminal) // e_tdev
	if r.terminal {                   // by the source's fill_user64_eproc, and as measured of the three
		le.PutUint32(b[32:], flags|0x2) // P_CONTROLT
		le.PutUint32(b[572:], r.device)
		le.PutUint32(b[576:], r.inFront) // e_tpgid
	}
	if r.leads {
		le.PutUint32(b[612:], 2) // e_flag: EPROC_SLEADER
	}
	return b
}

// record is what the kernel says of a process that is there.
func (p *Process) record() procRecord {
	r := procRecord{pid: p.pid, parent: p.parentPID(), group: p.group(), uid: p.uid, gid: p.gid, name: p.name, began: p.began, state: procRunning + 2*uint8(truth(p.stopped)), // SSTOP is 4, as measured
		execed: p.execed || p.parent == nil, nice: int8(p.nice), leads: p.sessionOf() == p.pid, files: len(p.fds)}
	if p.exited {
		r.state = procZombie
	}
	if t := p.ownTerminal(); t != nil {
		r.terminal, r.device, r.inFront = true, 16<<24|uint32(t.number), t.front
	}
	return r
}

// launchdRecord is what it says of launchd, which is no process of the machine's and is there.
func (m *Machine) launchdRecord() procRecord {
	return procRecord{pid: launchdPID, group: launchdPID, name: "launchd", began: m.clock.boot, state: procRunning, execed: true, leads: true}
}

// procRecords are the processes there are, the newest first, and launchd last.
func (m *Machine) procRecords() []procRecord {
	var out []procRecord
	for i := len(m.procs) - 1; i >= 0; i-- {
		if p := m.procs[i]; p.there() {
			out = append(out, p.record())
		}
	}
	return append(out, m.launchdRecord())
}

// sysctlProcs answers kern.proc: mib is what follows {CTL_KERN, KERN_PROC}.
func (p *Process) sysctlProcs(mib []int32, oldp, oldlenp uint64, a []uint64) int64 {
	if len(mib) == 0 {
		return -eINVAL
	}
	kind, of := mib[0], uint32(0)
	switch kind {
	case procAll:
	case procPID, procGroup, procUID, procRealUID:
		if len(mib) < 2 {
			return -eINVAL
		}
		of = uint32(mib[1])
	case 3, 4, 7: // by session, by terminal, by login context: there to ask on a Mac, and not measured
		p.unimplemented(fmt.Sprintf("sysctl kern.proc of kind %d", kind), a)
		return -eNOSYS
	default:
		return -eNOENT
	}
	wanted := func(r procRecord) bool {
		switch kind {
		case procPID:
			return r.pid == of
		case procGroup:
			return r.group == of
		case procUID, procRealUID: // a process here has one user
			return r.uid == of
		}
		return true
	}
	var found []byte
	for _, r := range p.m.procRecords() {
		if wanted(r) {
			found = append(found, r.bytes()...)
		}
	}
	if oldlenp == 0 {
		return 0
	}
	if oldp == 0 {
		p.write(oldlenp, le64(uint64(len(found))+spareProcs*kinfoProcSize))
		return 0
	}
	room := p.u64(oldlenp)
	fits := min(uint64(len(found)), room/kinfoProcSize*kinfoProcSize)
	p.write(oldp, found[:fits])
	if fits < uint64(len(found)) { // those that fit are written, and none is said to have been
		p.write(oldlenp, le64(0))
		return -eNOMEM
	}
	p.write(oldlenp, le64(fits))
	return 0
}

// sysctlProcArgs answers kern.procargs2, {CTL_KERN, KERN_PROCARGS2, pid}: what a process of the
// caller's user was started with, as ps shows it. It is how many arguments, and then the top of
// the process's stack as it is now (tests/kernel/proc/stacktop.c): the program's path and zeros after it
// to a multiple of 8, the arguments, the environment, and the kernel's own strings. Of another
// user's process, of one that has ended, of none and into four bytes or fewer it is EINVAL, as
// measured; into room for less than all of it, it is the count and zeros.
func (p *Process) sysctlProcArgs(mib []int32, oldp, oldlenp uint64, a []uint64) int64 {
	if len(mib) != 1 || oldlenp == 0 {
		return -eINVAL
	}
	about := p.m.process(uint32(mib[0]))
	if about == nil && uint32(mib[0]) == launchdPID && p.uid == 0 {
		p.unimplemented("sysctl kern.procargs2 of launchd, by root", a)
		return -eNOSYS
	}
	if about == nil || p.uid != 0 && about.uid != p.uid {
		return -eINVAL
	}
	block := append(le32(about.argc), about.read(about.started, stackTop-about.started)...)
	if oldp != 0 {
		room := p.u64(oldlenp)
		if room <= 4 {
			return -eINVAL
		}
		if room < uint64(len(block)) { // the count, and zeros for the rest
			block = append(block[:4], make([]byte, room-4)...)
		}
		p.write(oldp, block)
	}
	p.write(oldlenp, le64(uint64(len(block))))
	return 0
}

// sysTaskReadForPID is task_read_for_pid(the caller's task, pid, &port): a port by which a
// process's task can be read. A user is given none but its own process's (EPERM, and a port of
// 0, even for a child of its own, as measured on macOS 27.2.1 of a program with no entitlement
// asking of one that does not allow its task to be had; what one with either is told is not known); a pid there is no process of is
// ESRCH, and a task that is not the caller's EINVAL. Its own is a second name for its task, a
// right to send, the same name for as long as it has it (tests/kernel/mach/taskport.c). What root is
// given stops the run.
func sysTaskReadForPID(p *Process, a []uint64) int64 {
	pid := uint32(a[1])
	p.write(a[2], le32(0)) // no port, whatever is answered
	switch {
	case !p.isTask(uint32(a[0])):
		return -eINVAL
	case pid != launchdPID && pid != 0 && p.m.process(pid) == nil:
		return -eSRCH
	case pid == p.pid:
		// A name of its own for its task, the same while the process has it. What only the
		// task's own port may do (changing its memory) is not refused by this one here.
		p.write(a[2], le32(p.kernelSelf(&p.taskRead, kindTask)))
		return 0
	case p.uid == 0:
		p.unimplemented("task_read_for_pid by root", a)
		return -eNOSYS
	}
	return -ePERM
}

// The descriptors a process has open, as proc_pidinfo lists them (PROC_PIDLISTFDS, by which ssh
// finds what to close), measured on macOS 27.2.1: each as its number and what kind of thing it
// is of, in order, as many whole ones as there is room for, and ENOMEM into room for less than
// one. Asked with no room, it says how much the whole table of them would take, which is 20
// more than the table has places: 25 to begin with, 64 once one of that number or above is
// opened, and twice as many each time after, never fewer again.

const (
	fdRoomAtFirst = 25
	fdRoomUnknown = -1 // of a process that began with a descriptor above the first 25, which was not measured

	listedFile, listedSocket, listedShared, listedKqueue, listedPipe = 1, 2, 3, 5, 6
)

// holds notes that a descriptor of a number is opened, for how large the table of them is.
func (p *Process) holds(n uint64) {
	for p.fdRoom != fdRoomUnknown && n >= uint64(p.fdRoom) {
		p.fdRoom = max(64, 2*p.fdRoom)
	}
}

// inherits notes what a new process, or the program one becomes, has open as it starts: a table
// of the first size, as measured of one with nothing above it.
func (p *Process) inherits() {
	p.fdRoom = fdRoomAtFirst
	for n := range p.fds {
		if n >= fdRoomAtFirst {
			p.fdRoom = fdRoomUnknown
		}
	}
}

// listed is the kind proc_pidinfo says a descriptor is of. What the run itself was given to
// read and write is what the host says it is.
func (f *fd) listed() uint32 {
	switch {
	case f.kind == pipeFD:
		return listedPipe
	case f.kind == socketFD:
		return listedSocket
	case f.kq != nil:
		return listedKqueue
	case f.shared != nil:
		return listedShared
	case f.kind == stdioFD:
		var st syscall.Stat_t
		if syscall.Fstat(f.host, &st) == nil {
			switch st.Mode & syscall.S_IFMT {
			case syscall.S_IFIFO:
				return listedPipe
			case syscall.S_IFSOCK:
				return listedSocket
			}
		}
	}
	return listedFile
}

// listFDs is PROC_PIDLISTFDS of a process, for the process itself.
func (p *Process) listFDs(about *Process, buf, size uint64, a []uint64) int64 {
	switch {
	case about != p:
		p.unimplemented("proc_pidinfo's list of another process's descriptors", a)
		return -eNOSYS
	case buf == 0 && size == 0:
		if p.fdRoom == fdRoomUnknown {
			p.unimplemented("how large the table of descriptors is, of a process that began with one above the first 25", a)
			return -eNOSYS
		}
		return int64(p.fdRoom+20) * 8
	case size < 8:
		return -eNOMEM
	}
	var out []byte
	for _, n := range slices.Sorted(maps.Keys(p.fds)) {
		if uint64(len(out))+8 > size {
			break
		}
		out = append(out, le32(uint32(n), p.fds[n].listed())...)
	}
	p.write(buf, out)
	return int64(len(out))
}

// listPIDs is proc_info's first call (PROC_INFO_CALL_LISTPIDS, which proc_listpids makes): the
// numbers of the processes of a kind, the newest first, as the kernel's source has it
// (proc_listpids in bsd/kern/proc_info.c) and as measured on macOS 27.2.1
// (tests/kernel/proc/listpids.c). All of them, those of a group, of a user, of a user as it really is
// (a process here has one user) and of a parent; a kind there is not has none. With no buffer
// it says how much room they need, which a Mac says is for nineteen more than it then lists
// (the source has twenty more than there are); with room for less than one number it is
// ENOMEM, and with room for some it gives those. Not measured, and stopping: those of a
// terminal, and those the kernel's tracing is on for. From the source and not as it has it
// here: a process that has become another program is the newest on a Mac, and of those that
// have ended the last to end comes first; here each keeps the place it began in.
func (p *Process) listPIDs(kind, of uint32, buffer, size uint64, a []uint64) int64 {
	const all, group, terminal, user, realUser, parent, kdebug, spare = 1, 2, 3, 4, 5, 6, 7, 19
	size = uint64(uint32(size)) // an int, to the kernel
	records := p.m.procRecords()
	if buffer == 0 {
		return int64(len(records)+spare) * 4
	}
	if size < 4 {
		return -eNOMEM
	}
	if kind == terminal || kind == kdebug {
		p.unimplemented(fmt.Sprintf("proc_info call 1 (the processes there are) of kind %d", kind), a)
		return -eNOSYS
	}
	// Those that have ended and are still to be waited for come after all that run.
	slices.SortStableFunc(records, func(a, b procRecord) int { return int(a.state) - int(b.state) })
	var found []byte
	for _, r := range records {
		wanted := false
		switch kind {
		case all:
			wanted = true
		case group:
			wanted = r.group == of
		case user, realUser:
			wanted = r.uid == of
		case parent:
			wanted = r.parent == of
		}
		if wanted && uint64(len(found))+4 <= min(size, uint64(len(records)+spare+1)*4) {
			found = append(found, le32(r.pid)...)
		}
	}
	p.write(buffer, found)
	return int64(len(found))
}

// durationTicks converts a duration to 24 MHz mach_absolute_time ticks (timebase 125/3 ns/tick).
func durationTicks(d time.Duration) uint64 { return uint64(max(d, 0)) * 3 / 125 }

// taskInfo returns struct proc_taskinfo (96 bytes), as measured on macOS 27.2.1.
// pti_total_user, pti_total_system, pti_threads_user and pti_threads_system are in
// mach_absolute_time ticks (same units as rusage_info_t ri_user_time/ri_system_time).
func (p *Process) taskInfo() []byte {
	var vsize uint64
	for _, r := range p.regions {
		vsize += r.end - r.start
	}
	rsize := uint64(len(p.mapped)) * pageSize
	u := p.used()
	userTicks, sysTicks := durationTicks(u.user), durationTicks(u.system)
	var nThreads, nRunning int32
	for _, t := range p.threads {
		if t.state != dead {
			nThreads++
			if t.state == runnable {
				nRunning++
			}
		}
	}
	b := make([]byte, 96)
	le.PutUint64(b[0:], vsize)
	le.PutUint64(b[8:], rsize)
	le.PutUint64(b[16:], userTicks)
	le.PutUint64(b[24:], sysTicks)
	le.PutUint64(b[32:], userTicks)
	le.PutUint64(b[40:], sysTicks)
	le.PutUint32(b[48:], 1) // POLICY_TIMESHARE
	le.PutUint32(b[52:], uint32(u.minor+u.major))
	le.PutUint32(b[56:], uint32(u.major))
	le.PutUint32(b[80:], uint32(u.waits))
	le.PutUint32(b[84:], uint32(nThreads))
	le.PutUint32(b[88:], uint32(nRunning))
	le.PutUint32(b[92:], 31) // BASEPRI_DEFAULT
	return b
}

// rusageInfoSizes are sizeof(struct rusage_info_v0..v6) as measured on macOS 27.2.1.
var rusageInfoSizes = [...]int{96, 144, 160, 232, 296, 304, 464}

// pidRusage implements PROC_INFO_CALL_PIDRUSAGE (call 9, proc_pid_rusage) for RUSAGE_INFO_V0..V6,
// as measured on macOS 27.2.1.
func (p *Process) pidRusage(pid uint32, flavor, buf uint64, a []uint64) int64 {
	if flavor >= uint64(len(rusageInfoSizes)) {
		return -eINVAL
	}
	if pid == 0 {
		if p.mustBe != nil {
			p.unimplemented("proc_info_extended_id of the kernel, pid 0", a)
			return -eNOSYS
		}
		if p.uid != 0 {
			return -ePERM
		}
		p.unimplemented(fmt.Sprintf("proc_pid_rusage of pid 0 as root, flavor %d", flavor), a)
		return -eNOSYS
	}
	if pid == launchdPID {
		if p.mustBe.another(launchdLineage) {
			return -eSRCH
		}
		if p.uid != 0 {
			return -ePERM
		}
		p.unimplemented(fmt.Sprintf("proc_pid_rusage of launchd as root, flavor %d", flavor), a)
		return -eNOSYS
	}
	about := p.m.process(pid)
	if about == nil {
		if e := p.m.ended(pid); e != nil && e.unwaited() {
			about = e // macOS 27.2.1 answers proc_pid_rusage for an unreaped zombie child
		}
	}
	if about == nil || p.mustBe.another(about.lineage) {
		return -eSRCH
	}
	if p.uid != 0 && about.uid != p.uid {
		return -ePERM
	}
	if buf == 0 {
		return -eFAULT
	}
	u := about.used()
	rsize := uint64(len(about.mapped)) * pageSize
	full := make([]byte, rusageInfoSizes[6])
	copy(full[0:16], about.uuid[:])
	le.PutUint64(full[16:], durationTicks(u.user))
	le.PutUint64(full[24:], durationTicks(u.system))
	le.PutUint64(full[48:], u.major)
	le.PutUint64(full[64:], rsize)
	le.PutUint64(full[72:], rsize)
	le.PutUint64(full[80:], durationTicks(about.began.Sub(p.m.clock.boot)))
	le.PutUint64(full[240:], u.most) // ri_lifetime_max_phys_footprint (V4+)
	le.PutUint64(full[280:], u.most) // ri_interval_max_phys_footprint (V4+)
	p.write(buf, full[:rusageInfoSizes[flavor]])
	return 0
}
