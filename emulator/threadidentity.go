package emulator

import "fmt"

// A thread of a process that is root's may take another user's and group's place for what it
// asks of the kernel (settid, which libpthread calls pthread_setugid_np), and go back to the
// process's own: fseventsd does for the one it tells of a file. From the kernel's
// bsd/kern/kern_prot.c and measured, of a user natively and of root in a virtual machine
// (macOS 27.2; tests/kernel/system/threadid.c):
//
//   - a process that is not root is refused (EPERM), whatever it asks;
//   - going back (the user that is none, KAUTH_UID_NONE, with any group) is refused a thread
//     that has taken no one's place (EPERM), as is taking a place over one already taken;
//   - the thread is then that user and that group wholly, really and in effect, in that group
//     only, and gettid says so, where it says ESRCH of a thread that has not;
//   - a thread it starts (bsdthread_create) has taken the same place; the threads there
//     already and the work it gives to a queue are the process's own;
//   - a file it makes is that user's, and what root may and a user may not is refused it.
//
// So the place is the thread's (thread.taken), and put on the process for as long as a call of
// that thread's takes (wear): whoever else asks about the process meanwhile, and what it sends
// by Mach, sees the process's own. A process such a thread makes, by posix_spawn or fork, and
// the program a copy so made runs, is that user and group wholly, really, in effect and as
// saved, in that group only, not said to have changed whom it is (issetugid 0), and its threads
// have taken no place (measured as root in a virtual machine, macOS 27.2;
// tests/kernel/system/threadspawn.c; the source's fork gives the child kauth_cred_get(), the
// thread's). The process limit such a start is held to is that user's (threadnproc.c). What was not measured of such a thread stops: vfork, the process becoming another
// program, and changing whom the process is (setuid on such a thread was measured to leave the
// process no longer root's, which is not built).
type identity struct {
	uid, gid uint32
	groups   []uint32
	listed   []uint32
	others   *otherIDs
}

// takenPlace is whose place a thread has taken: the user and group it then really is, and the
// groups it is in, the first of them the one it acts as. It is in its group only until it sets
// others (setgroups and initgroups, which are then the thread's and not the process's).
type takenPlace struct {
	uid, gid uint32
	groups   []uint32
}

// unmeasuredTaken are the calls that stop on a thread that has taken another's place.
var unmeasuredTaken = map[string]bool{
	"vfork": true, "execve": true, "__mac_execve": true, "posix_spawn(POSIX_SPAWN_SETEXEC)": true,
	"setuid": true, "seteuid": true, "setreuid": true, "setgid": true, "setegid": true, "setregid": true,
	"setsgroups": true, "setwgroups": true, "setlogin": true,
}

func (p *Process) whoItIs() identity {
	return identity{p.uid, p.gid, p.groups, p.listed, p.others}
}

// ownIDs is the process's own real and saved ids, whatever place the thread whose call it is in
// has taken.
func (p *Process) ownIDs() otherIDs {
	if p.itself == nil {
		return p.ids()
	}
	if p.itself.others != nil {
		return *p.itself.others
	}
	return otherIDs{p.itself.uid, p.itself.uid, p.itself.gid, p.itself.gid}
}

func (p *Process) become(i identity) {
	p.uid, p.gid, p.groups, p.listed, p.others = i.uid, i.gid, i.groups, i.listed, i.others
}

// wear puts the place the running thread has taken on the process for one call, and gives what
// puts back whom the process was held to be before it. A call made while another has not
// returned is its own thread's: the process's own if that thread has taken no place.
func (p *Process) wear() (takeOff func()) { return p.wearOf(p.current) }

// wearOf is wear for a thread's call that is finished between two stretches of emulation, when
// the running thread may be another (a process it makes: see sysPosixSpawn and sysFork).
func (p *Process) wearOf(by *thread) (takeOff func()) {
	t := by.taken
	if t == nil && p.itself == nil {
		return func() {}
	}
	was, wasItself := p.whoItIs(), p.itself
	if t == nil {
		p.itself = nil
		p.become(*wasItself)
		return func() {
			*wasItself = p.whoItIs()
			p.become(was)
			p.itself = wasItself
		}
	}
	own := was
	if wasItself != nil {
		own = *wasItself
	}
	p.itself = &own
	worn := identity{uid: t.uid, gid: t.groups[0], groups: t.groups[1:], listed: t.groups}
	if t.gid != t.groups[0] {
		worn.others = &otherIDs{t.uid, t.uid, t.gid, t.gid}
	}
	p.become(worn)
	return func() {
		p.become(was)
		p.itself = wasItself
	}
}

// sysSettid is settid(uid, gid).
func sysSettid(p *Process, a []uint64) int64 {
	uid, gid := uint32(a[0]), uint32(a[1])
	root, t := p.uid == 0, p.current
	if p.itself != nil {
		root = p.itself.uid == 0
	}
	switch {
	case !root:
		return -ePERM
	case (uid == kauthUIDNone) == (t.taken == nil): // back with none taken, or one over another
		return -ePERM
	case uid == kauthUIDNone:
		t.taken = nil
	default:
		t.taken = &takenPlace{uid, gid, []uint32{gid}}
	}
	return 0
}

// sysGettid is gettid(uid, gid): whose place the thread has taken, each in four bytes as the
// source has it.
func sysGettid(p *Process, a []uint64) int64 {
	t := p.current.taken
	if t == nil {
		return -eSRCH
	}
	p.write(a[0], le32(t.uid))
	p.write(a[1], le32(t.gid))
	return 0
}

// takenStops stops a call that was not measured of a thread that has taken another's place.
func (p *Process) takenStops(call string, a []uint64) bool {
	if p.current.taken == nil || !unmeasuredTaken[call] {
		return false
	}
	p.unimplemented(fmt.Sprintf("%s by a thread that has taken another user's place (settid), which was not measured", call), a)
	return true
}

// setGroups is setgroups and initgroups: the groups root's process is in, the first of them
// the one it acts as, and whom it really is left as it was; none is the group 0 alone. They
// are kept and said back as given, one named twice too. More than 16 is EINVAL and a list that
// cannot be read EFAULT, before who asks is looked at; a process that is not root's is refused
// (EPERM). It is then said to have changed whom it is (issetugid). Asked by a thread that has
// taken another's place, they are that thread's, and of the threads it starts after: the
// process's are left, and nothing is said to have changed. All as measured of root in a
// virtual machine (macOS 27.2; tests/kernel/system/setgroups.c) and of a user natively. The
// user initgroups names besides, for whom a Mac asks its directory which other groups there
// are, is not kept: nothing here asks.
func (p *Process) setGroups(a []uint64) int64 {
	n := uint32(a[0])
	if n > 16 {
		return -eINVAL
	}
	groups := []uint32{0}
	if n > 0 {
		data := p.read(a[1], 4*uint64(n))
		groups = make([]uint32, n)
		for i := range groups {
			groups[i] = le.Uint32(data[4*i:])
		}
	}
	root := p.uid == 0
	if p.itself != nil {
		root = p.itself.uid == 0
	}
	if !root {
		return -ePERM
	}
	if t := p.current.taken; t != nil {
		t.groups = groups
		return 0
	}
	p.setIDs(p.uid, groups[0], p.ids())
	p.groups, p.listed, p.sugid = groups[1:], groups, true
	return 0
}

func sysSetgroups(p *Process, a []uint64) int64 { return p.setGroups(a) }
