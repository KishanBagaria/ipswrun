package emulator

import (
	"fmt"
	"slices"
	"strings"
)

// auditSessionObject is the port of an audit session, which audit_session_self and
// audit_session_port give a right to send to: one port for a session, whoever of the machine
// asks. Any unmeasured MIG message sent to it stops cleanly via unimplemented.
type auditSessionObject struct {
	m       *Machine
	session uint32
}

func (auditSessionObject) request(*Process, uint32, []byte) (migReply, bool) {
	return migReply{}, false
}
func (a auditSessionObject) released() { delete(a.m.auditPorts, a.session) }

// auditSessionPort is the port of an audit session of the machine's, made when it is first
// asked for and gone with the last right to it.
func (m *Machine) auditSessionPort(session uint32) *port {
	if m.auditPorts == nil {
		m.auditPorts = map[uint32]*port{}
	}
	if m.auditPorts[session] == nil {
		m.auditPorts[session] = &port{m: m, object: auditSessionObject{m, session}}
	}
	return m.auditPorts[session]
}

// sysThreadSelfusage implements thread_selfusage() (syscall 482): returns the calling thread's
// cumulative CPU runtime (user + system) in 24 MHz Mach absolute time ticks (125/3 ns per tick),
// matching XNU thread_get_runtime_self and measured on macOS 27.2.1.
func sysThreadSelfusage(p *Process, a []uint64) int64 {
	p.charge()
	total := p.current.user + p.current.system
	if total <= 0 {
		return 0
	}
	return int64(uint64(total) * 3 / 125)
}

// sysAuditSessionSelf implements audit_session_self() (syscall 428): returns ENOSYS on iOS
// (!CONFIG_AUDIT, matching XNU audit_syscalls.c and getaudit_addr); on macOS returns a Mach send
// right to the port of the audit session the process is in (reusing the same port name and
// incrementing its send uref count on repeated calls, as measured on macOS 27.2.1).
func sysAuditSessionSelf(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	return int64(p.sendRight(p.m.auditSessionPort(p.auditSessionOf())))
}

// sysAuditSessionPort is audit_session_port(session, name): a right to send to the port of an
// audit session by its number, the name of it written where the caller says. As measured as a
// user and as root on macOS 27.2 (tests/kernel/system/sessionport.c): the caller's own session,
// by its number or by -1, is anyone's for the asking and the right audit_session_self gives,
// held once more; any other number is root's to ask (EPERM, whether there is such a session
// or not), and a session there is not is EINVAL to root; a name that cannot be written is
// EFAULT and the right is not kept. An iPhone's kernel is built without audit (ENOSYS, from
// the source).
func sysAuditSessionPort(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	session, own := uint32(a[0]), p.auditSessionOf()
	if session == ^uint32(0) {
		session = own
	}
	if session != own {
		if p.uid != 0 {
			return -ePERM
		}
		if session != auditSession && session != loginSession {
			return -eINVAL
		}
	}
	name := p.sendRight(p.m.auditSessionPort(session))
	if !p.writes(a[1], le32(name)) {
		p.releaseSend(name)
		return -eFAULT
	}
	return 0
}

// sysDebugSyscallReject implements debug_syscall_reject(547) and debug_syscall_reject_config(548):
// unconditionally returns ENOTSUP on release macOS and iOS kernels (#if !CONFIG_DEBUG_SYSCALL_REJECTION),
// without dereferencing user pointers, as measured on macOS 27.2.1.
func sysDebugSyscallReject(p *Process, a []uint64) int64 {
	return -eNOTSUP
}

// hasEntitlementAny reports whether p holds a non-false entitlement (from DER or XML) matching
// any of the given exact keys.
func (p *Process) hasEntitlementAny(keys ...string) bool {
	ents := p.targetEntitlements()
	for _, key := range keys {
		if v, ok := ents.get(key); ok {
			if b, isBool := v.(bool); !isBool || b {
				return true
			}
		}
	}
	return false
}

// hasEntitlementPrefix reports whether p holds any non-false entitlement (from DER or XML) whose
// key begins with prefix.
func (p *Process) hasEntitlementPrefix(prefix string) bool {
	for _, kv := range p.targetEntitlements() {
		if strings.HasPrefix(kv.key, prefix) {
			if b, isBool := kv.val.(bool); !isBool || b {
				return true
			}
		}
	}
	return false
}

// sysLogData implements log_data(tag, flags, buffer, size) (syscall 533): returns EPERM for
// unentitled non-root callers before touching user pointers (measured on macOS 27.2.1); root or
// callers holding the private entitlement stop as unimplemented.
func sysLogData(p *Process, a []uint64) int64 {
	if p.uid != 0 && !p.hasEntitlementAny("com.apple.private.log-data", "com.apple.private.oslog.log-data") {
		return -ePERM
	}
	p.unimplemented("log_data by root or entitled caller", a)
	return -eNOSYS
}

// sysRecordSystemEvent implements record_system_event(type, subsystem, event, payload) (syscall 552):
// returns EPERM for unentitled non-root callers before touching user pointers (measured on macOS
// 27.2.1); root or entitled callers stop as unimplemented.
func sysRecordSystemEvent(p *Process, a []uint64) int64 {
	if p.uid != 0 && !p.hasEntitlementAny("com.apple.private.record_system_event", "com.apple.private.kernel.record-system-event") {
		return -ePERM
	}
	p.unimplemented("record_system_event by root or entitled caller", a)
	return -eNOSYS
}

// sysOslogCoprocReg implements oslog_coproc_reg (syscall 67) and sysOslogCoproc implements
// oslog_coproc (syscall 68): returns EPERM for unentitled non-root callers before touching user
// pointers (measured on macOS 27.2.1); root or entitled callers stop as unimplemented.
func (p *Process) oslogCoproc(name string, a []uint64) int64 {
	if p.uid != 0 && !p.hasEntitlementAny("com.apple.private.oslog.coproc", "com.apple.private.oslog") {
		return -ePERM
	}
	p.unimplemented(name+" by root or entitled caller", a)
	return -eNOSYS
}

func sysOslogCoprocReg(p *Process, a []uint64) int64 { return p.oslogCoproc("oslog_coproc_reg", a) }
func sysOslogCoproc(p *Process, a []uint64) int64    { return p.oslogCoproc("oslog_coproc", a) }

// sysCrossarchTrap implements crossarch_trap(op, ...) (syscall 38): returns ENOTSUP for op == 0
// and EINVAL for any other op, as measured on macOS 27.2.1.
func sysCrossarchTrap(p *Process, a []uint64) int64 {
	if int32(a[0]) == 0 {
		return -eNOTSUP
	}
	return -eINVAL
}

// sysWorkIntervalCtl is work_interval_ctl(operation, id, arg, length), by which a thread's work
// is told to the scheduler as intervals. No work interval is ever made here (a user is refused,
// and root's making one stops), so every operation on one finds none. As the kernel's source
// orders it (bsd/kern/sys_work_interval.c) and as measured of a user on macOS 27.2.1
// (tests/kernel/system/userasks.c):
//
//   - to make one (4): EINVAL with nothing to read, with a number given, or in fewer bytes than
//     its record (16); EFAULT from nowhere; and then a user is refused (EPERM).
//   - its flags (9), its name (10) and its workload (11): EINVAL with nothing beside, in too
//     few bytes (16, 32 and 32), or of no port; the name and the workload are then read (EFAULT
//     from nowhere); and what the port is is no work interval (EINVAL).
//   - to end one (2): EINVAL with something beside or of none, and of one there is not.
//   - to tell of one (3): EINVAL with nothing or of none or in fewer than 40 bytes, EFAULT from
//     nowhere, and EINVAL of one there is not.
//   - to join one (5): EINVAL with something beside; none is to leave, which succeeds whatever
//     the length; a port is no work interval (EINVAL).
//   - operations 6, 7 and 8, which the source does not have, are EINVAL asked with nothing, and
//     stop asked with anything; every other number is ENOTSUP.
//
// Not measured, and stopping: root, or a program with an entitlement that names work intervals,
// making one; a name of 32 bytes that does not end; a workload with a name.
func sysWorkIntervalCtl(p *Process, a []uint64) int64 {
	op, id, arg, length := uint32(a[0]), a[1], a[2], a[3]
	noPort := uint32(id) == 0 || uint32(id) == ^uint32(0) // MACH_PORT_VALID
	switch op {
	case 2: // DESTROY
		return -eINVAL
	case 3: // NOTIFY
		if arg == 0 || id == 0 || length < 40 {
			return -eINVAL
		}
		p.read(arg, 40)
		return -eINVAL
	case 4: // CREATE2
		if arg == 0 || id != 0 || length < 16 {
			return -eINVAL
		}
		p.read(arg, 16)
		if p.uid != 0 && !strings.Contains(p.entitlements, "work-interval") {
			return -ePERM
		}
		p.unimplemented("work_interval_ctl making a work interval, by root or a program entitled to", a)
		return -eNOSYS
	case 5: // JOIN
		if arg != 0 {
			return -eINVAL
		}
		if id == 0 {
			return 0
		}
		return -eINVAL
	case 9: // GET_FLAGS
		return -eINVAL
	case 10: // SET_NAME
		if arg == 0 || length < 32 || noPort {
			return -eINVAL
		}
		if !slices.Contains(p.read(arg, 32), 0) {
			p.unimplemented("work_interval_ctl naming a work interval with a name of 32 bytes that does not end", a)
			return -eNOSYS
		}
		return -eINVAL
	case 11: // SET_WORKLOAD_ID
		if arg == 0 || length < 32 || noPort {
			return -eINVAL
		}
		if le.Uint64(p.read(arg, 32)[8:]) != 0 {
			p.unimplemented("work_interval_ctl giving a work interval a workload by name", a)
			return -eNOSYS
		}
		return -eINVAL
	case 6, 7, 8:
		if id != 0 || arg != 0 || length != 0 {
			p.unimplemented(fmt.Sprintf("work_interval_ctl operation %d, which the kernel's source does not have, asked with something", op), a)
			return -eNOSYS
		}
		return -eINVAL
	}
	return -eNOTSUP
}

// newCoalitions are the two coalitions launchd makes for a thing it starts, one of each kind
// (what it uses, and what is put out of memory with it): the next two numbers the kernel comes
// to, as every job of a Mac's launchd was measured to have (macOS 27.2). The kernel makes four
// as it starts, as its source has it (osfmk/kern/coalition.c): its own of each kind, 1 and 3,
// which launchd is in too as measured, and one of each for what is left of processes that
// crashed, 2 and 4. What a process starts is in its coalitions, as measured of a copy of a
// process and of a shell's programs. A program run by hand is in the coalitions of the
// application its terminal is, which is not here: it has a pair of its own.
func (m *Machine) newCoalitions() [2]uint64 {
	m.coalitions += 2
	return [2]uint64{3 + m.coalitions, 4 + m.coalitions}
}

// coalitionsOf are the coalitions a process is in: launchd, which nothing here started, in
// the kernel's.
func (p *Process) coalitionsOf() [2]uint64 {
	if p.coalitions == [2]uint64{} {
		return [2]uint64{1, 3}
	}
	return p.coalitions
}

// sysCoalitionPolicy is coalition_policy_set(which, flavour, value) and coalition_policy_get(which,
// flavour): whether the coalition that is put out of memory together is held in the background,
// as the program that manages processes says of each it takes up. As the kernel's source orders
// it (bsd/kern/sys_coalition.c) and as measured on macOS 27.2.1, of a user and of root alike,
// with the entitlement in a virtual machine that honours one signed by hand: without
// com.apple.private.coalition-policy EPERM whatever is asked; a coalition there is not ESRCH; one
// of what is used, the kernel's first among them, ENOTSUP; a flavour other than the one (1)
// EINVAL; a value other than held (1) or not (0) EINVAL; and what is set is what is then said, of
// the kernel's own and of a job's, where none has set it not held. A process of a coalition so
// held says of itself that it is not in the background (getpriority), as measured; what else
// being held does to it is the scheduler's and the disk's, which are not here. A coalition
// launchd made that nothing is in any longer is not known to be there or gone, and stops.
func sysCoalitionPolicy(set bool) func(p *Process, a []uint64) int64 {
	return func(p *Process, a []uint64) int64 {
		cid, flavor := a[0], uint32(a[1])
		if !p.hasEntitlementAny("com.apple.private.coalition-policy") {
			return -ePERM
		}
		m := p.m
		if cid == 0 || cid > 4+m.coalitions {
			return -eSRCH
		}
		if cid == 1 || cid == 2 || cid > 4 && cid%2 == 1 {
			return -eNOTSUP
		}
		if cid == 4 {
			p.unimplemented("coalition policy of the coalition of what crashed", a)
			return -eNOSYS
		}
		if cid > 4 && !slices.ContainsFunc(m.procs, func(q *Process) bool { return !q.exited && q.coalitions[1] == cid }) {
			p.unimplemented("coalition policy of a coalition nothing is in", a)
			return -eNOSYS
		}
		if flavor != 1 {
			return -eINVAL
		}
		if !set {
			if m.coalitionsHeld[cid] {
				return 1
			}
			return 0
		}
		if uint32(a[2]) > 1 {
			return -eINVAL
		}
		if m.coalitionsHeld == nil {
			m.coalitionsHeld = map[uint64]bool{}
		}
		m.coalitionsHeld[cid] = uint32(a[2]) == 1
		return 0
	}
}

// sysCoalitionInfo is coalition_info(flavor, which, buffer, how much): what a coalition of
// processes has used. Nothing here says which coalition a process is in, and the one there is
// is the first, launchd's. As the kernel's source orders it (bsd/kern/sys_coalition.c) and as
// measured of a user on macOS 27.2.1 (tests/kernel/system/userasks.c): which is read first
// (EFAULT from nowhere); a coalition there is not is ESRCH, whatever the flavour; how much is
// read then (EFAULT); a flavour there is not is EINVAL; and what the first has used, asked in
// no bytes, is given in none (0, with a buffer or without), and in some bytes to nowhere is
// EFAULT. What it has used, into a buffer, would be a Mac's own counts, and stops. From the
// source, not measured (to ask would be to set them): the flavours that set a coalition's name
// and its efficiency are of the kind that is ended together, which the first is not (EINVAL).
func sysCoalitionInfo(p *Process, a []uint64) int64 {
	flavor, buffer := uint32(a[0]), a[2]
	if p.u64(a[1]) != 1 {
		return -eSRCH
	}
	size := p.u64(a[3])
	switch {
	case flavor != 1: // 2 and 3 are of a coalition of the other kind, which the first is not
		return -eINVAL
	case flavor == 1 && size == 0:
		return 0
	case flavor == 1 && buffer == 0:
		return -eFAULT
	}
	p.unimplemented("coalition_info of what the first coalition has used", a)
	return -eNOSYS
}

// kauthUIDNone is KAUTH_UID_NONE (<sys/kauth.h>): no user.
const kauthUIDNone = ^uint32(0) - 100 // 0xffffff9b
