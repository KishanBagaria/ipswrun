package emulator

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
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
	procTTY       = 4 // KERN_PROC_TTY
	procUID       = 5 // KERN_PROC_UID
	procRealUID   = 6 // KERN_PROC_RUID
	procLCID      = 7 // KERN_PROC_LCID

	procRunning = 2      // SRUN
	procZombie  = 5      // SZOMB
	procLP64    = 0x4    // P_LP64
	procExeced  = 0x4000 // P_EXEC: it was started as, or has become, a program
	spareProcs  = 5      // a Mac's kernel says there is room needed for five more than there are
)

// procRecord is what a struct kinfo_proc says of one process.
type procRecord struct {
	control            procControl
	pid, parent, group uint32
	uid, gid           uint32 // effective
	otherIDs                  // real and saved
	name               string
	began              time.Time // by the machine's clock
	started            time.Time // the same, by the time of day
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
	le.PutUint64(b[0:], uint64(r.started.Unix())) // p_starttime
	le.PutUint32(b[8:], uint32(r.started.Nanosecond()/1000))
	flags := uint32(procLP64)
	if r.control.DelayIdleSleep {
		flags |= delayIdleSleep
	}
	if r.execed {
		flags |= procExeced
	}
	le.PutUint32(b[32:], flags)   // p_flag
	b[36] = r.state               // p_stat
	le.PutUint32(b[40:], r.pid)   // p_pid
	b[242] = byte(r.nice)         // p_nice
	copy(b[243:243+16], r.name)   // p_comm, 16 bytes and a zero
	le.PutUint32(b[392:], r.ruid) // e_pcred: the real and saved user and group
	le.PutUint32(b[396:], r.svuid)
	le.PutUint32(b[400:], r.rgid)
	le.PutUint32(b[404:], r.svgid)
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
	r := procRecord{control: p.control, pid: p.pid, parent: p.parentPID(), group: p.group(), uid: p.uid, gid: p.gid, otherIDs: p.ids(),
		name: p.name, began: p.began, started: p.startedAt, state: procRunning + 2*uint8(truth(p.stopped)), // SSTOP is 4, as measured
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
	return procRecord{pid: launchdPID, group: launchdPID, nice: int8(m.launchdNice), name: "launchd", began: m.clock.boot, started: m.clock.boot, state: procRunning, execed: true, leads: true}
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
		return -eNOENT
	}
	kind, of := mib[0], uint32(0)
	switch kind {
	case procAll, procPID, procGroup, procTTY, procUID, procRealUID, procLCID:
	default:
		// Includes KERN_PROC_SESSION (3): XNU registers no _kern_proc node for it and returns ENOENT on macOS 27.2.1.
		return -eNOENT
	}
	// kern_newsysctl.c checks the node's read-only flag before dispatch.
	if len(a) >= 6 && a[4] != 0 && a[5] != 0 {
		return -ePERM
	}
	if len(mib) == 2 {
		of = uint32(mib[1])
	} else if kind != procAll || len(mib) != 1 {
		return -eINVAL
	}
	// XNU registers lcid, but sysctl_prochandle has no LCID filter.
	// The handler rejects it after checking the argument count.
	if kind == procLCID {
		return -eNOTSUP
	}
	wanted := func(r procRecord) bool {
		switch kind {
		case procPID:
			return r.pid == of
		case procGroup:
			return r.group == of
		case procTTY:
			return r.terminal && r.device == of
		case procUID:
			return r.uid == of
		case procRealUID:
			return r.ruid == of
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

// launchdProcArgsStack is the top-of-stack argument block XNU's load_init_program_at_path
// (bsd/kern/kern_exec.c) constructs for PID 1 (/sbin/launchd, argv={"/sbin/launchd"}, envp=NULL),
// laid out identically to process.go's exec_copyout_strings (path NUL-terminated and 8-byte
// aligned from "executable_path=" offset 16, followed by argv[0] and 8-byte alignment / empty envp
// terminator). Derived from XNU source (not measured as root on live macOS).
var launchdProcArgsStack = []byte("/sbin/launchd\x00\x00\x00/sbin/launchd\x00\x00\x00")

// sysctlProcArgs answers kern.procargs (38, withArgc=false) and kern.procargs2 (49, withArgc=true):
// what a process of the caller's user was started with, as ps shows it. With withArgc, it prefixes
// the 4-byte argc before the top of the process's stack as it is now (tests/kernel/proc/stacktop.c);
// without withArgc, it omits the 4-byte argc prefix (XNU sysctl_procargsx with argc_yes=0).
// As measured on macOS 27.2.1: KERN_PROCARGS2 rejects room <= 4 with EINVAL and fills argc+zeros
// when room < len; KERN_PROCARGS rejects room == 0 with EINVAL and fills zeros when room < len.
func (p *Process) sysctlProcArgs(mib []int32, oldp, oldlenp uint64, a []uint64, withArgc bool) int64 {
	if len(mib) != 1 || oldlenp == 0 {
		return -eINVAL
	}
	var (
		argc  uint32
		stack []byte
	)
	about := p.m.process(uint32(mib[0]))
	switch {
	case about != nil:
		if p.uid != 0 && about.uid != p.uid {
			return -eINVAL
		}
		argc, stack = about.argc, about.read(about.started, stackTop-about.started)
	case uint32(mib[0]) == launchdPID && p.uid == 0:
		argc, stack = 1, launchdProcArgsStack
	default:
		return -eINVAL
	}
	block := stack
	if withArgc {
		block = append(le32(argc), stack...)
	}
	if oldp != 0 {
		room := p.u64(oldlenp)
		if withArgc {
			if room <= 4 {
				return -eINVAL
			}
			if room < uint64(len(block)) { // the count, and zeros for the rest
				block = append(block[:4], make([]byte, room-4)...)
			}
		} else {
			if room == 0 {
				return -eINVAL
			}
			if room < uint64(len(block)) { // zeros for the whole buffer, as measured on macOS 27.2.1
				block = make([]byte, room)
			}
		}
		p.write(oldp, block)
	}
	p.write(oldlenp, le64(uint64(len(block))))
	return 0
}

// sysTaskReadForPID is task_read_for_pid(the caller's task, pid, &port): a port by which a
// process's task can be read. A user is given none but its own process's (EPERM, and a port of
// 0, even for a child of its own, as measured on macOS 27.2.1 of a program with no entitlement
// asking of one that does not allow its task to be had; what one with either is told is not
// known). The kernel's is refused (EPERM) before anything else is looked at, by root too, as
// measured on macOS 27.3; then a task that is not the caller's is EINVAL, and a pid there is no
// process of ESRCH. Its own is a second name for its task, a right to send, the same name for
// as long as it has it (tests/kernel/mach/taskport.c). Root that is entitled to read every task
// is given a port to read the process by (see kernelPort.read for what it answers), and
// launchd's stops the run, as it is no process here; for root without the entitlement, and a
// user with it, see mayHaveTask.
func sysTaskReadForPID(p *Process, a []uint64) int64 {
	pid := uint32(a[1])
	p.write(a[2], le32(0)) // no port, whatever is answered
	switch {
	case pid == 0:
		return -ePERM
	case !p.isTask(uint32(a[0])):
		return -eINVAL
	case pid != launchdPID && p.m.process(pid) == nil:
		return -eSRCH
	case pid == p.pid:
		// A name of its own for its task, the same while the process has it. What only the
		// task's own port may do (changing its memory) is not refused by this one here.
		p.write(a[2], le32(p.kernelSelf(&p.taskRead, kindTask)))
		return 0
	case p.uid == 0 && p.hasEntitlementAny("com.apple.system-task-ports.read") && pid != launchdPID:
		// One of the system's own that may read every task (ps and top, which are root's by
		// their files' modes): from the source (task_for_pid_posix_check, and the policy for a
		// port to read by), a Mac's own answer to them not being one that can be seen.
		to := p.m.process(pid)
		p.write(a[2], le32(p.kernelRightTo(&to.taskRead, kernelPort{kind: kindTask, of: to})))
		return 0
	case p.uid == 0 && p.hasEntitlementAny("com.apple.system-task-ports.read"):
		p.unimplemented("task_read_for_pid of launchd by root that may read every task", a)
		return -eNOSYS
	}
	if to, ok := p.mayHaveTask(pid, "com.apple.system-task-ports.read"); ok {
		p.write(a[2], le32(p.kernelRightTo(&to.taskRead, kernelPort{kind: kindTask, of: to})))
		return 0
	}
	return -ePERM
}

// mayHaveTask is the process pid, and whether one that may not have every task's port of the
// kind an entitlement gives is given that process's. As measured on macOS 27.3 (with protection
// on) of a port to read and to look at by: root is given that of a process of its own program,
// and not that of one of the system's (launchd, notifyd, a shell); a user without the
// entitlement no other's, not even its own child's; and one with it (vmmap) that of its own
// shell. From the source (task_for_pid_posix_check), one with the entitlement is given only that
// of a process whose user is, in every one of its ids, the one the caller acts as, that has not
// changed whom it acts as, and each of whose groups, the real and saved ones too, is among the
// caller's or is the caller's real or saved group (kauth_cred_gid_subset); a real group of
// none of these was measured on macOS 27.3 to be refused to vmmap.
func (p *Process) mayHaveTask(pid uint32, entitlement string) (*Process, bool) {
	to := p.m.process(pid)
	if to == nil || pid == launchdPID {
		return nil, false
	}
	if p.uid == 0 {
		return to, !to.platform
	}
	if !p.hasEntitlementAny(entitlement) {
		return nil, false
	}
	ids, mine := to.ids(), p.ids()
	if to.uid != p.uid || ids.ruid != p.uid || ids.svuid != p.uid || to.sugid {
		return nil, false
	}
	for _, g := range append([]uint32{to.gid, ids.rgid, ids.svgid}, to.groups...) {
		if !p.inGroup(g) && g != mine.rgid && g != mine.svgid {
			return nil, false
		}
	}
	return to, true
}

// sysTaskInspectForPID is task_inspect_for_pid(the caller's task, pid, &port): a port by which
// a process's task can be looked at, which is less than read. As measured on macOS 27.2
// (tests/kernel/mach/inspectport.c): the kernel's is refused (EPERM) before anything else is
// looked at; then a task that is not the caller's is EINVAL and a pid there is no process of
// ESRCH; a process's own is a right to send under a name that is neither its task's nor the
// one it reads it by, held once more each time; a user is given no other's (EPERM), and the
// name is written as 0 whenever none is given; nowhere to write the name is no error. Root on
// a Mac whose protection is off is given any process's, launchd's too; with it on that is for
// the system's own that may read every task, as spindump may, and is so here from the source,
// as of a port to read by (see sysTaskReadForPID), and launchd's stops the run, as it is no
// process here; for root without the entitlement, and a user with it, see mayHaveTask.
func sysTaskInspectForPID(p *Process, a []uint64) int64 {
	pid := uint32(a[1])
	p.writes(a[2], le32(0)) // no port, whatever is answered
	switch {
	case pid == 0:
		return -ePERM
	case !p.isTask(uint32(a[0])):
		return -eINVAL
	case pid != launchdPID && p.m.process(pid) == nil:
		return -eSRCH
	case pid == p.pid, p.uid == 0 && p.hasEntitlementAny("com.apple.system-task-ports.read", "com.apple.system-task-ports.inspect") && pid != launchdPID:
		to := p.m.process(pid)
		p.writes(a[2], le32(p.kernelRightTo(&to.taskInspect, kernelPort{kind: kindTaskInspect, of: to})))
		return 0
	case p.uid == 0 && p.hasEntitlementAny("com.apple.system-task-ports.read", "com.apple.system-task-ports.inspect"):
		p.unimplemented("task_inspect_for_pid of launchd by root that may look at every task", a)
		return -eNOSYS
	}
	if to, ok := p.mayHaveTask(pid, "com.apple.system-task-ports.inspect"); ok {
		p.writes(a[2], le32(p.kernelRightTo(&to.taskInspect, kernelPort{kind: kindTaskInspect, of: to})))
		return 0
	}
	if _, ok := p.mayHaveTask(pid, "com.apple.system-task-ports.read"); ok && p.uid != 0 {
		// The kernel leaves it to the security policy (mac_proc_check_get_task), whose rule is
		// not in the source, and a program that is not Apple's cannot hold the entitlement.
		// limit(unmeasured): whether a user that may read its user's tasks, and has no entitlement to look at them, may look at them
		p.unimplemented("task_inspect_for_pid by a user that may read its user's tasks and has no entitlement to look at them", a)
	}
	return -ePERM
}

// The descriptors a process has open, as proc_pidinfo lists them (PROC_PIDLISTFDS, by which ssh
// finds what to close), measured on macOS 27.2.1: each as its number and what kind of thing it
// is of, in order, as many whole ones as there is room for, and ENOMEM into room for less than
// one. Asked with no room, it says how much the whole table of them would take, which is 20
// more than the table has places: 25 to begin with, then expanded when a descriptor no longer fits.

const (
	fdRoomAtFirst = 25
	fdRoomUnknown = -1 // older snapshots omitted the size of an inherited table

	listedFile, listedSocket, listedShared, listedSem, listedKqueue, listedPipe = 1, 2, 3, 4, 5, 6
)

// The running kernel grows to a power of two, even from a copied table
// of 50 or 150 entries. Like XNU fdalloc, it caps growth at RLIMIT_NOFILE.
func (p *Process) holds(n uint64) {
	if n < uint64(p.fdRoom) {
		return
	}
	room := 64
	for n >= uint64(room) {
		room *= 2
	}
	p.fdRoom = min(room, int(p.fdLimit()))
}

// XNU copies the table through fd_afterlast before filtering descriptors or
// applying spawn actions. Above NDFILE it rounds up to a multiple of NDEXTENT.
// See tests/kernel/proc/fdtablehigh.c for fork, exec and spawn measurements.
func (p *Process) inherits(parent *Process) {
	p.fdRoom = fdRoomAtFirst
	for n := range parent.fds {
		if n >= uint64(p.fdRoom) {
			p.fdRoom = (int(n)/50 + 1) * 50
		}
	}
}

// listFDs is PROC_PIDLISTFDS of a process, for the caller's own user or root (as measured on macOS 27.2.1).
func (p *Process) listFDs(about *Process, buf, size uint64, a []uint64) int64 {
	if p.uid != 0 && about.uid != p.uid {
		return -ePERM
	}
	if buf == 0 {
		if about.fdRoom == fdRoomUnknown {
			p.unimplemented("descriptor table size missing from an older snapshot", a)
			return -eNOSYS
		}
		return int64(about.fdRoom+20) * 8
	}
	var out []byte
	for _, n := range slices.Sorted(maps.Keys(about.fds)) {
		if uint64(len(out))+8 > size {
			break
		}
		out = append(out, le32(uint32(n), fdListed(about.fds[n]))...)
	}
	p.write(buf, out)
	return int64(len(out))
}

// mungeVinfoStat converts a 144-byte struct stat64 into a 136-byte struct vinfo_stat
// (matching XNU munge_vinfo_stat in bsd/kern/proc_info.c).
func mungeVinfoStat(sb []byte) []byte {
	v := make([]byte, 136)
	copy(v[0:24], sb[0:24])     // dev, mode, nlink, ino, uid, gid
	copy(v[24:88], sb[32:96])   // atime, mtime, ctime, birthtime
	copy(v[88:116], sb[96:124]) // size, blocks, blksize, flags, gen
	copy(v[116:120], sb[24:28]) // rdev
	return v
}

func vnodeTypeFromMode(mode uint16) uint32 {
	switch mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		return 1 // VREG
	case syscall.S_IFDIR:
		return 2 // VDIR
	case syscall.S_IFBLK:
		return 3 // VBLK
	case syscall.S_IFCHR:
		return 4 // VCHR
	case syscall.S_IFLNK:
		return 5 // VLNK
	case syscall.S_IFSOCK:
		return 6 // VSOCK
	case syscall.S_IFIFO:
		return 7 // VFIFO
	}
	return 0 // VNON
}

// vnodeInfoPath builds struct vnode_info_path (1176 bytes: 152-byte vnode_info + 1024-byte path).
func (p *Process) vnodeInfoPath(sb []byte, path string) []byte {
	out := make([]byte, 1176)
	copy(out[0:136], mungeVinfoStat(sb))
	le.PutUint32(out[136:], vnodeTypeFromMode(le.Uint16(sb[4:])))
	if path != "" {
		v := p.volumeAt(path)
		le.PutUint32(out[144:], v.fsid)
		le.PutUint32(out[148:], fsTypeAPFS)
		copy(out[152:152+1023], path)
	}
	return out
}

// fileInfoOpenFlags converts open(2) access/status flags into XNU FFLAGS (FREAD=1, FWRITE=2, ...).
func fileInfoOpenFlags(f fd) uint32 {
	var raw uint32
	switch ff := f.(type) {
	case *pipeFD:
		raw = ff.flags
		if ff.both {
			raw |= 2
		}
	case *socketFD:
		raw = 2 | ff.flags
	default:
		raw = uint32(fdFileFlags(f))
	}
	return (raw &^ 3) | (((raw & 3) + 1) & 3)
}

func fdShared(f fd) bool {
	switch ff := f.(type) {
	case interface{ isShared() bool }:
		return ff.isShared()
	}
	return f.base().state != nil && f.base().state.descriptors > 1
}

func fdListed(f fd) uint32 {
	switch ff := f.(type) {
	case *pipeFD:
		return listedPipe
	case *socketFD:
		return listedSocket
	case *userKqueue:
		return listedKqueue
	case *shmFile:
		return listedShared
	case *semFD:
		return listedSem
	case *stdioFile:
		var st syscall.Stat_t
		if syscall.Fstat(ff.host, &st) == nil {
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

func fdInfoOffset(f fd) int64 {
	switch ff := f.(type) {
	case *hostFileFD:
		if off, err := syscall.Seek(ff.host, 0, 1); err == nil {
			return off
		}
	case *stdioFile:
		if off, err := syscall.Seek(ff.host, 0, 1); err == nil {
			return off
		}
	case *dataFile, *cacheFile, *shmFile:
		return f.base().pos
	}
	return 0
}

// XNU proc_fileport_info builds a temporary fileproc from the fileglob.
// Only the shared bit follows the open file. Close flags and guards belong
// to a particular descriptor and do not follow a fileport.
func (about *Process) fillFileInfo(n uint64, f fd, fileport bool) []byte {
	var status, guard uint32
	if fdShared(f) {
		status |= 1 // PROC_FP_SHARED
	}
	if !fileport {
		if about.cloexec[n] {
			status |= 2 // PROC_FP_CLEXEC
		}
		if about.guards[n] != 0 {
			status |= 4                   // PROC_FP_GUARDED
			guard = about.guards[n] & 0xf // CLOSE, DUP, SOCKET_IPC and FILEPORT
		}
		if about.clofork[n] {
			status |= 8 // PROC_FP_CLFORK
		}
	}
	b := make([]byte, 24)
	le.PutUint32(b[0:], fileInfoOpenFlags(f))
	le.PutUint32(b[4:], status)
	le.PutUint64(b[8:], uint64(fdInfoOffset(f)))
	le.PutUint32(b[16:], fdListed(f))
	le.PutUint32(b[20:], guard)
	return b
}

// vnodePathInfo answers PROC_PIDVNODEPATHINFO (flavor 9, 2352 bytes): cwd and root vnode_info_path.
func (p *Process) vnodePathInfo(about *Process, buf, size uint64) int64 {
	const length = 2352
	if p.uid != 0 && about.uid != p.uid {
		return -ePERM
	}
	_, info, errno := about.describePath("proc_pidvnodepathinfo", about.cwd, true)
	if errno != 0 {
		return errno
	}
	out := make([]byte, length)
	copy(out[0:1176], about.vnodeInfoPath(statBuf(info, about.m.user), about.cwd))
	// pvi_rdir stays zeroed when not chrooted, as measured on macOS 27.2.1.
	p.write(buf, out)
	return length
}

// listFileports answers PROC_PIDLISTFILEPORTS (flavor 14): the fileports a process holds, each
// its name and the kind of what it is of, in the order of its names (see fileports.go); asked
// with no room, how much room they would take with 20 more, or nothing if there are none. As
// measured on macOS 27.2.1 (tests/kernel/io/fileport.c, tests/kernel/proc/procinfo.c).
func (p *Process) listFileports(about *Process, buf, size uint64) int64 {
	if p.uid != 0 && about.uid != p.uid {
		return -ePERM
	}
	names, files := about.fileports()
	switch {
	case len(names) == 0:
		return 0
	case buf == 0:
		return int64(len(names)+20) * 8
	}
	var out []byte
	for i, name := range names {
		if uint64(len(out))+8 > size {
			break
		}
		out = append(out, le32(name, fdListed(files[i]))...)
	}
	p.write(buf, out)
	return int64(len(out))
}

// regionFilePath returns the guest file path backing a fileRegion, or "" for anonymous/cache/shared regions.
func (about *Process) regionFilePath(r *region) string {
	if r.kind != fileRegion {
		return ""
	}
	image, rest, _ := strings.Cut(r.name, ":")
	switch {
	case image == "dyld":
		return guestDyld
	case image == "guest":
		return about.path
	case image == "mmap" && strings.HasPrefix(rest, "/"):
		return rest
	}
	return ""
}

// regionPathInfo2 answers PROC_PIDREGIONPATHINFO2 (flavor 22, 1272 bytes): the first vnode-backed
// memory region at or above addr, skipping anonymous and shared-cache regions (as XNU's
// fill_procregioninfo_onlymappedvnodes does, measured on macOS 27.2.1).
func (p *Process) regionPathInfo2(about *Process, addr, buf, size uint64) int64 {
	const length = 1272
	if p.uid != 0 && about.uid != p.uid {
		return -ePERM
	}
	i := sort.Search(len(about.regions), func(i int) bool { return about.regions[i].end > addr })
	for ; i < len(about.regions); i++ {
		r := about.regions[i]
		path := about.regionFilePath(r)
		if path == "" {
			continue
		}
		_, info, errno := about.describePath("proc_pidregionpathinfo2", path, true)
		if errno != 0 {
			continue
		}
		out := make([]byte, length)
		// struct proc_regioninfo (96 bytes)
		le.PutUint32(out[0:], r.prot())
		maxProt := uint32(protAll)
		if r.readOnly {
			maxProt &^= 2
		}
		if r.noRun {
			maxProt &^= 4
		}
		le.PutUint32(out[4:], maxProt)
		le.PutUint32(out[8:], r.inheritance())
		le.PutUint64(out[16:], r.into)
		le.PutUint32(out[24:], r.behavior)
		le.PutUint64(out[80:], r.start)
		le.PutUint64(out[88:], r.end-r.start)
		// struct vnode_info_path (1176 bytes) at offset 96
		copy(out[96:1272], about.vnodeInfoPath(statBuf(info, about.m.user), path))
		p.write(buf, out)
		return length
	}
	return -eINVAL
}

// darwinCharRdev returns the Darwin st_rdev (major<<24|minor) for known host-backed character
// devices as measured on macOS 27.2.1 (/dev/null and /dev/zero use static major 3; /dev/random
// and /dev/urandom use major 17 on macOS 27.2.1, distinct from /dev/fsevents major 14).
func darwinCharRdev(path string) uint32 {
	switch path {
	case "/dev/null":
		return 3<<24 | 2
	case "/dev/zero":
		return 3<<24 | 3
	case "/dev/random":
		return 17<<24 | 0
	case "/dev/urandom":
		return 17<<24 | 1
	}
	return 0
}

// pidFDInfo shares XNU's fileglob records between descriptor and Mach
// fileport queries. Their flavor validation and lookup errors differ.
func (p *Process) pidFDInfo(pid uint32, flavor uint64, name uint32, buf, size uint64, a []uint64) int64 {
	const (
		fdVnodeInfo     = 1
		fdVnodePathInfo = 2
		fdSocketInfo    = 3
		fdSemInfo       = 4
		fdShmInfo       = 5
		fdPipeInfo      = 6
		fdKqueueInfo    = 7
		fdAppleTalkInfo = 8
		fdKqueueExtInfo = 9
		fdChannelInfo   = 10
	)
	byPort := a[0] == 6
	var need uint32
	switch flavor {
	case fdVnodeInfo:
		if byPort {
			return -eINVAL
		}
		need = 176
	case fdVnodePathInfo:
		need = 1200
	case fdSocketInfo:
		need = 792
	case fdSemInfo:
		if byPort {
			return -eINVAL
		}
		need = 1184
	case fdShmInfo:
		need = 1192
	case fdPipeInfo:
		need = 184
	case fdKqueueInfo, fdAppleTalkInfo, fdKqueueExtInfo, fdChannelInfo:
		if byPort {
			return -eINVAL
		}
		switch flavor {
		case fdKqueueInfo:
			need = 168
		case fdAppleTalkInfo:
			need = 160
		case fdKqueueExtInfo:
			if buf != 0 {
				need = knoteInfoSize
			}
		case fdChannelInfo:
			need = 56
		}
	default:
		return -eINVAL
	}
	if uint32(size) < need {
		return -eNOMEM
	}
	if pid == 0 || pid == launchdPID {
		if p.uid != 0 {
			return -ePERM
		}
		p.unimplemented(fmt.Sprintf("proc_info call %d of pid %d as root, flavor %d", a[0], pid, flavor), a)
		return -eNOSYS
	}
	about := p.m.process(pid)
	if about == nil {
		return -eSRCH
	}
	if p.uid != 0 && about.uid != p.uid {
		return -ePERM
	}
	switch flavor {
	case fdAppleTalkInfo:
		return -eINVAL // XNU checks the size but has no handler.
	case fdChannelInfo:
		return -eBADF // No DTYPE_CHANNEL descriptors.
	case fdKqueueInfo, fdKqueueExtInfo:
		return p.procKqueueInfo(about, name, flavor == fdKqueueExtInfo, buf, uint32(size), a)
	}
	n := uint64(name)
	var f fd
	if byPort {
		r := about.names[name]
		if r == nil || r.sends == 0 {
			return -eINVAL
		}
		port, ok := r.port.object.(*fileport)
		if !ok || port.file == nil {
			return -eINVAL
		}
		f = port.file
	} else {
		f = about.fds[n]
		if f == nil {
			return -eBADF
		}
	}
	switch flavor {
	case fdSocketInfo:
		if fdListed(f) != listedSocket {
			if byPort {
				return -eOPNOTSUPP
			}
			return -eNOTSOCK
		}
		return p.procSocketInfo(f, about.fillFileInfo(n, f, byPort), buf, a)
	case fdSemInfo:
		sf, ok := f.(*semFD)
		if !ok {
			return -eBADF
		}
		return p.procSemInfo(sf.sem, about.fillFileInfo(n, f, false), buf)
	case fdShmInfo:
		sf, ok := f.(*shmFile)
		if !ok {
			return -eBADF
		}
		return p.procShmInfo(about, sf, about.fillFileInfo(n, f, byPort), buf)
	case fdVnodeInfo, fdVnodePathInfo:
		vnode := fdListed(f) == listedFile
		switch f.(type) {
		case *fseWatcher, *necpSession, *necpClientFD:
			vnode = false
		}
		if !vnode {
			if byPort {
				return -eNOTSUP
			}
			return -eBADF
		}
		var sb []byte
		path := f.base().path
		switch td := f.(type) {
		case *fseDeviceFD:
			sb = fseventsStat()
			path = "/dev/fsevents"
		case *ttyFD:
			sb = td.statBytes(about)
			if td.own {
				path = ownTerminal
			}
		default:
			info, errno := about.describeFD(f)
			if errno != 0 {
				return errno
			}
			sb = statBuf(info, about.m.user)
			if sf, ok := f.(*stdioFile); ok && path == "" && sf.input() == inputNothing {
				path = "/dev/null"
			}
			if rdev := darwinCharRdev(path); rdev != 0 {
				le.PutUint32(sb[24:], rdev)
			}
		}
		out := make([]byte, need)
		copy(out[0:24], about.fillFileInfo(n, f, byPort))
		copy(out[24:], about.vnodeInfoPath(sb, path))
		if !p.writes(buf, out) {
			return -eFAULT
		}
		return int64(need)
	case fdPipeInfo:
		if fdListed(f) != listedPipe {
			return -eBADF
		}
		out := make([]byte, need)
		copy(out[0:24], about.fillFileInfo(n, f, byPort))
		if pf, ok := f.(*pipeFD); ok {
			q := pf.pipe
			copy(out[24:160], mungeVinfoStat(about.pipeStat(pf)))
			rHandle, wHandle := q.id<<2|1, q.id<<2|2
			if pf.writing() {
				le.PutUint64(out[160:], wHandle)
				if q.readers > 0 {
					le.PutUint64(out[168:], rHandle)
				}
			} else {
				le.PutUint64(out[160:], rHandle)
				if q.writers > 0 {
					le.PutUint64(out[168:], wHandle)
				}
			}
		} else { // stdioFD connected to a host pipe
			var st syscall.Stat_t
			sb := make([]byte, 144)
			le.PutUint16(sb[4:], modePipe)
			le.PutUint32(sb[16:], about.uid)
			le.PutUint32(sb[20:], about.gid)
			le.PutUint32(sb[112:], pipeSize)
			if sf, ok := f.(*stdioFile); ok && syscall.Fstat(sf.host, &st) == nil {
				le.PutUint64(sb[8:], st.Ino)
				le.PutUint64(sb[96:], uint64(st.Size))
			}
			copy(out[24:160], mungeVinfoStat(sb))
			le.PutUint64(out[160:], 0x8000000000000000|n)
		}
		if !p.writes(buf, out) {
			return -eFAULT
		}
		return int64(need)
	}
	return -eINVAL
}

// listPIDs is proc_info's first call (PROC_INFO_CALL_LISTPIDS, which proc_listpids makes): the
// numbers of the processes of a kind, the newest first, as the kernel's source has it
// (proc_listpids in bsd/kern/proc_info.c) and as measured on macOS 27.2.1
// (tests/kernel/proc/listpids.c and listkinds.c). With no buffer
// it says how much room they need, which a Mac says is for nineteen more than it then lists
// (the source has twenty more than there are); with room for less than one number it is
// ENOMEM, and with room for some it gives those. From the source and not as it has it
// here: a process that has become another program is the newest on a Mac, and of those that
// have ended the last to end comes first; here each keeps the place it began in.
func (p *Process) listPIDs(kind, of uint32, buffer, size uint64) int64 {
	const all, group, terminal, user, realUser, parent, kdebug, spare = 1, 2, 3, 4, 5, 6, 7, 19
	size = uint64(uint32(size)) // an int, to the kernel
	records := p.m.procRecords()
	if buffer == 0 {
		return int64(len(records)+spare) * 4
	}
	if size < 4 {
		return -eNOMEM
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
		case terminal:
			wanted = r.terminal && r.device == of
		case kdebug:
			// XNU tests p_kdebug, set only by the kdebug PID inclusion
			// and exclusion filters. Neither is enabled in the guest.
			continue
		case user:
			wanted = r.uid == of
		case realUser:
			wanted = r.ruid == of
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
	p.charge()
	var liveUser, liveSystem time.Duration
	var nThreads, nRunning int32
	for _, t := range p.threads {
		if t.state != dead {
			nThreads++
			liveUser += t.user
			liveSystem += t.system
			if t.canRun() {
				nRunning++
			}
		}
	}
	b := make([]byte, 96)
	le.PutUint64(b[0:], vsize)
	le.PutUint64(b[8:], rsize)
	le.PutUint64(b[16:], durationTicks(p.charged[0]))
	le.PutUint64(b[24:], durationTicks(p.charged[1]))
	le.PutUint64(b[32:], durationTicks(liveUser))
	le.PutUint64(b[40:], durationTicks(liveSystem))
	le.PutUint32(b[48:], 1) // POLICY_TIMESHARE
	copy(b[52:84], p.eventInfo())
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
		if p.uid != 0 {
			return -ePERM
		}
		p.unimplemented(fmt.Sprintf("proc_pid_rusage of pid 0 as root, flavor %d", flavor), a)
		return -eNOSYS
	}
	if pid == launchdPID {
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
	if about == nil {
		return -eSRCH
	}
	if p.uid != 0 && about.uid != p.uid {
		return -ePERM
	}
	if buf == 0 {
		return -eFAULT
	}
	u := about.liveUsage()
	rsize := uint64(len(about.mapped)) * pageSize
	if about.endResident != 0 {
		rsize = about.endResident // a zombie's, as it ended
	}
	full := make([]byte, rusageInfoSizes[6])
	copy(full[0:16], about.uuid[:])
	le.PutUint64(full[16:], durationTicks(u.user))
	le.PutUint64(full[24:], durationTicks(u.system))
	le.PutUint64(full[32:], about.usage.wakes.Idle)
	le.PutUint64(full[40:], about.usage.wakes.Interrupt)
	le.PutUint64(full[48:], u.major)
	le.PutUint64(full[64:], rsize)
	if !about.exited { // kern_exit.c zeroes a zombie's footprint, but keeps its resident size
		le.PutUint64(full[72:], about.footprint.Total.balance())
	}
	le.PutUint64(full[80:], durationTicks(about.began.Sub(p.m.clock.boot)))
	le.PutUint64(full[88:], about.exitTicks)
	c := about.childUsage
	copy(full[96:144], le64(c.User, c.System, c.Idle, c.Interrupt, c.Pageins, c.Elapsed))
	le.PutUint64(full[152:], about.usage.writes.Physical)
	le.PutUint64(full[232:], about.usage.writes.Logical-about.usage.writes.Invalidated)
	le.PutUint64(full[240:], about.footprint.Total.Peak) // ri_lifetime_max_phys_footprint (V4+)
	le.PutUint64(full[280:], about.footprint.Interval)   // ri_interval_max_phys_footprint (V4+)
	p.write(buf, full[:rusageInfoSizes[flavor]])
	return 0
}
