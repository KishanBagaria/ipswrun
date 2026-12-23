package emulator

import (
	"fmt"
	"slices"
	"strings"
)

// Work intervals: work_interval_ctl(operation, id, arg, length), by which a thread tells the
// scheduler that it works in intervals with deadlines (a frame, a buffer of sound), and by
// which threads say they work on one together. As the kernel's source has it
// (bsd/kern/sys_work_interval.c, osfmk/kern/work_interval.c) and as measured of a user's
// program run by hand on macOS 27.2 (tests/kernel/system/userasks.c and workintervals.c):
//
//   - to make one (4): EINVAL with nothing to read, with a number given, or in fewer bytes than
//     its record (16: a number, a port's name and flags, of which only the flags are read);
//     EFAULT from nowhere. One that says it is anybody's to make (UNRESTRICTED) is: it has to
//     be a group's too (GROUP) and of no kind or CoreAudio's, or it is EINVAL. One of an
//     application's own drawing (CA_CLIENT) is anybody's too, and any other is root's or an
//     entitled program's (EPERM). A process has one CA_CLIENT interval and never a second, even
//     with the first gone (EALREADY), and none that is a group's (EALREADY). One that threads
//     join by themselves (AUTO_JOIN) is CoreAudio's and a group's, and one that ends late
//     (DEFERRED_FINISH) is one of those (EINVAL otherwise). Then one that others can join
//     (JOINABLE) is a port, which the caller gets a send right to and no thread has joined;
//     one that is not is the calling thread's own at once, which must have none (EALREADY).
//     The record is given back with the interval's number, which counts up by one over the
//     machine, the port's name or none, and the flags as they were asked.
//   - its flags (9): EINVAL with nothing beside, in fewer than 16 bytes, or of a name that is
//     no work interval's; then the record with no number, the name and the flags.
//   - its name (10): EINVAL with nothing beside, in fewer than 32 bytes or of no port; the name
//     is read (EFAULT); EINVAL of what is no work interval, of one a thread has ever joined,
//     and of one that waits for its workload to be named. The name is the scheduler's alone.
//   - its workload (11): EINVAL as for a name, and of a workload with no name; the name is read
//     (EFAULT, ENAMETOOLONG of 64 characters or more). It is a joinable interval's that was made
//     to have one (HAS_WORKLOAD_ID) and that no thread had joined before it was named, and of
//     its kind, or EINVAL. The record is given back with the flags it was asked with, those the
//     interval was made with, no name and no system calls; asked again, whatever the name, with
//     the flags it has: that it has one, that threads may join before they run in real time,
//     and that it may tell of complexity, if it was named so. This is where the release has no
//     table of workloads for launchd to give the kernel (macOS 27.2.1 and 27.3 have none), as
//     measured in a virtual machine on macOS 27.3 (tests/kernel/system/workload.c).
//   - to join one (5): EINVAL with something beside; no port is to leave the one the thread is
//     in, which succeeds with none; EINVAL of what is no work interval, of one that waits
//     for its workload to be named, and of CoreAudio's by a thread that does not run in real
//     time. A thread is in one at a time: joining another leaves the first.
//   - to tell of one (3) where an interval started, ended and is due: EINVAL with nothing or
//     of none or in fewer than 40 bytes, EFAULT from nowhere, EINVAL of any but the one the
//     thread is in, and by any process but the one that made it. What it tells is the
//     scheduler's alone: nothing a program can ask of the kernel changes by it.
//   - to end one (2): EINVAL with something beside or of none, and of any but the one the
//     thread is in, which it then leaves.
//   - operations 6, 7 and 8, which the source does not have, are EINVAL asked with nothing, and
//     stop asked with anything; every other number is ENOTSUP.
//
// Stopping, as not measured: a name of 32 bytes that does not end; a workload with a name
// where the release has a table of them; root's or an entitled program's
// asking for one that is anybody's (UNRESTRICTED) in a way a user is refused.

// limit(unmeasured): what root, or a program with an entitlement that names work intervals, is let make (every kind, WindowServer's CA_RENDER_SERVER among them) is the kernel's source's: only a user's were measured
// limit(unmeasured): work intervals are answered on every release as macOS 27.2 answers them: which a user may make was measured there alone, and the kernel's source of older releases was not read for it
// limit(unmeasured): an application's drawing interval (CA_CLIENT) was measured of a program run by hand, which the kernel's source says macOS marks as ignored for a process that is no application: its flags read back as asked, and a daemon's were not measured

const (
	workJoinable       = 0x1  // WORK_INTERVAL_FLAG_JOINABLE
	workGroup          = 0x2  // WORK_INTERVAL_FLAG_GROUP
	workAnybodys       = 0x4  // WORK_INTERVAL_FLAG_UNRESTRICTED
	workAutoJoin       = 0x8  // WORK_INTERVAL_FLAG_ENABLE_AUTO_JOIN
	workDeferred       = 0x10 // WORK_INTERVAL_FLAG_ENABLE_DEFERRED_FINISH
	workHasID          = 0x80 // WORK_INTERVAL_FLAG_HAS_WORKLOAD_ID
	workKind           = 0xF0000000
	workCoreAudio      = 0x1 << 28
	workCAClient       = 0x3 << 28
	workloadNamed      = 0x1 // WORK_INTERVAL_WORKLOAD_ID_HAS_ID
	workloadRealtime   = 0x2 // WORK_INTERVAL_WORKLOAD_ID_RT_ALLOWED
	workloadComplexity = 0x8 // WORK_INTERVAL_WORKLOAD_ID_COMPLEXITY_ALLOWED

	// workloadTable is the table of workloads launchd gives the kernel as it starts, where a
	// release has one.
	workloadTable = "/System/Library/xpc/WorkloadProperties.plist"

	firstWorkAfter = 1 // the kernel's count starts at one, and the first made is the next
)

// workInterval is one work interval: what a port of it, and every thread in it, stands for.
type workInterval struct {
	id      uint64
	flags   uint32
	creator *Process
	joined  bool   // a thread has joined it, ever: it is named no more
	named   uint32 // its workload's flags, once it is given one
	waiting bool   // it is a group's and waits for its workload to be named, and is not joined until then
}

// A work interval's port answers no routine: the kernel has none for it.
func (*workInterval) request(*Process, uint32, []byte) (migReply, bool) { return migReply{}, false }
func (*workInterval) released()                                         {}

// workIntervalOf is the work interval a name is a send right to, if it is one.
func (p *Process) workIntervalOf(name uint32) *workInterval {
	r := p.names[name]
	if r == nil || r.sends == 0 || r.port.dead {
		return nil
	}
	w, _ := r.port.object.(*workInterval)
	return w
}

// joinWork puts the calling thread in a work interval, or in none.
func (p *Process) joinWork(w *workInterval) int64 {
	if w != nil {
		if w.waiting {
			return -eINVAL
		}
		// Explicit CoreAudio joins require a time constraint (rtjoin.c).
		if w.flags&workKind == workCoreAudio && w.named&workloadRealtime == 0 && !p.current.realtime() {
			return -eINVAL
		}
		w.joined = true
	}
	p.current.work = w
	return 0
}

func sysWorkIntervalCtl(p *Process, a []uint64) int64 {
	op, id, arg, length := uint32(a[0]), a[1], a[2], a[3]
	name := uint32(id)
	noPort := name == 0 || name == ^uint32(0) // MACH_PORT_VALID
	t := p.current
	switch op {
	case 2: // DESTROY
		if arg != 0 || id == 0 || t.work == nil || t.work.id != id {
			return -eINVAL
		}
		return p.joinWork(nil)
	case 3: // NOTIFY
		if arg == 0 || id == 0 || length < 40 {
			return -eINVAL
		}
		p.read(arg, 40)
		if t.work == nil || t.work.id != id || t.work.creator != p {
			return -eINVAL
		}
		return 0
	case 4: // CREATE2
		if arg == 0 || id != 0 || length < 16 {
			return -eINVAL
		}
		flags := le.Uint32(p.read(arg, 16)[12:])
		kind := flags & workKind
		privileged := p.uid == 0 || strings.Contains(p.entitlements, "work-interval")
		switch {
		case flags&workAnybodys != 0:
			if flags&workGroup == 0 || kind != 0 && kind != workCoreAudio && kind != workCAClient {
				if privileged {
					p.unimplemented(fmt.Sprintf("work_interval_ctl making a work interval that is anybody's with flags %#x, which a user is refused, by root or a program entitled to", flags), a)
					return -eNOSYS
				}
				return -eINVAL
			}
		case kind == workCAClient:
		case !privileged:
			return -ePERM
		}
		if flags&workJoinable == 0 && t.work != nil {
			return -eALREADY
		}
		if kind == workCAClient {
			if flags&workGroup != 0 || p.caClientWork {
				return -eALREADY
			}
			p.caClientWork = true
		}
		if flags&workAutoJoin != 0 && (kind != workCoreAudio || flags&workGroup == 0) {
			return -eINVAL
		}
		if flags&workDeferred != 0 && flags&workAutoJoin == 0 {
			return -eINVAL
		}
		p.m.workIntervals++
		w := &workInterval{id: firstWorkAfter + p.m.workIntervals, flags: flags, creator: p}
		w.waiting = flags&(workGroup|workHasID) == workGroup|workHasID
		var made uint32
		if flags&workJoinable != 0 {
			made = p.sendRight(&port{m: p.m, object: w})
		} else if r := p.joinWork(w); r != 0 {
			return r
		}
		if !p.writes(arg, slices.Concat(le64(w.id), le32(made), le32(flags))) {
			if made != 0 {
				p.releaseSend(made)
			} else {
				t.work = nil
			}
			return -eFAULT
		}
		return 0
	case 5: // JOIN
		if arg != 0 {
			return -eINVAL
		}
		if name == 0 {
			return p.joinWork(nil)
		}
		w := p.workIntervalOf(name)
		if w == nil {
			return -eINVAL
		}
		return p.joinWork(w)
	case 9: // GET_FLAGS
		if arg == 0 || length < 16 || noPort {
			return -eINVAL
		}
		w := p.workIntervalOf(name)
		if w == nil {
			return -eINVAL
		}
		if !p.writes(arg, slices.Concat(le64(0), le32(name), le32(w.flags))) {
			return -eFAULT
		}
		return 0
	case 10: // SET_NAME
		if arg == 0 || length < 32 || noPort {
			return -eINVAL
		}
		if !slices.Contains(p.read(arg, 32), 0) {
			p.unimplemented("work_interval_ctl naming a work interval with a name of 32 bytes that does not end", a)
			return -eNOSYS
		}
		if w := p.workIntervalOf(name); w == nil || w.joined || w.waiting {
			return -eINVAL
		}
		return 0
	case 11: // SET_WORKLOAD_ID
		if arg == 0 || length < 32 || noPort {
			return -eINVAL
		}
		asked := p.read(arg, 32)
		var workload []byte
		if at := le.Uint64(asked[8:]); at != 0 {
			var errno int64
			if workload, errno = p.textIn(at, 64); errno != 0 {
				return errno
			}
		}
		w := p.workIntervalOf(name)
		if len(workload) == 0 || w == nil || w.flags&workJoinable == 0 || w.flags&workHasID == 0 {
			return -eINVAL
		}
		if p.systemFile(workloadTable).File != nil {
			p.unimplemented("work_interval_ctl giving a work interval a workload by name, where the release has a table of them", a)
			return -eNOSYS
		}
		flags := le.Uint32(asked)
		if le.Uint32(asked[4:])&workKind != w.flags&workKind {
			return -eINVAL
		}
		switch {
		case w.named != 0:
			flags = w.named
		case w.joined:
			return -eINVAL
		default:
			w.named = workloadNamed | workloadRealtime | flags&workloadComplexity
			w.waiting = false
		}
		if !p.writes(arg, slices.Concat(le32(flags, w.flags), make([]byte, 24))) {
			return -eFAULT
		}
		return 0
	case 6, 7, 8:
		if id != 0 || arg != 0 || length != 0 {
			p.unimplemented(fmt.Sprintf("work_interval_ctl operation %d, which the kernel's source does not have, asked with something", op), a)
			return -eNOSYS
		}
		return -eINVAL
	}
	return -eNOTSUP
}
