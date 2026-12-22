package emulator

import (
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
		if p.m.auditInfoOf(session) == nil {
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

// sysAuditSessionJoin is audit_session_join(port): the caller is put in the audit session a
// right to send names the port of, and told the session's number. As measured on macOS 27.2.1
// (tests/kernel/system/sessionjoin.c): the right audit_session_self gives joins one's own
// session, which changes nothing, and is not used up; a name that is no right to send to a
// session's port (none, a dead one, a task's, one's own port) is EINVAL. That it takes no
// more than the right to join another's session, as SecurityAgent joins the one of the login
// window it is to ask for, is from the kernel's source (audit_session_join_internal), such a
// right being root's alone to get. An iPhone's kernel is built without audit (ENOSYS, from the
// source).
// limit(unmeasured): joining another's audit session by a right to its port is from the kernel's source; only one's own session and names that are no such right were measured
// limit(divergence): a process that joins another audit session keeps its own masks; the kernel's source gives it the session's, which are not kept here
func sysAuditSessionJoin(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	session, ok := p.sessionNamed(uint32(a[0]))
	if !ok {
		return -eINVAL
	}
	p.joinSession(session)
	return int64(session)
}

// sessionNamed is the audit session whose port name is a right to send to in p, if it is one.
func (p *Process) sessionNamed(name uint32) (uint32, bool) {
	r := p.names[name]
	if r == nil || r.sends == 0 || r.port == nil {
		return 0, false
	}
	of, isSession := r.port.object.(auditSessionObject)
	if !isSession || p.m.auditInfoOf(of.session) == nil {
		return 0, false
	}
	return of.session, true
}

// joinSession puts p in an audit session, which changes nothing if it is already in it.
func (p *Process) joinSession(session uint32) {
	if session != p.auditSessionOf() {
		p.auditAsid = session
	}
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

// newCoalition is a coalition launchd makes for a thing it starts, which has one of each kind
// (what it uses, and what is put out of memory with it): the next number the kernel comes to,
// two in a row of a job started first, as every job of a Mac's launchd was measured to have
// (macOS 27.2). The kernel makes four
// as it starts, as its source has it (osfmk/kern/coalition.c): its own of each kind, 1 and 3,
// which launchd is in too as measured, and one of each for what is left of processes that
// crashed, 2 and 4. What a process starts is in its coalitions, as measured of a copy of a
// process and of a shell's programs. A program run by hand is in the coalitions of the
// application its terminal is, which is not here: it has a pair of its own.
func (m *Machine) newCoalition() uint64 {
	m.coalitions++
	return 4 + m.coalitions
}

// jobCoalitions are the coalitions of what launchd starts, as measured of a virtual Mac's jobs
// (macOS 27.3): a process's own service bundle is in both of its client's; an extension is in one
// of its own of what it uses, and in its host's of what is put out of memory together; a job
// started again is in the two it was in; and an app opened again is in the one it was in of what
// it uses, and in a new one of the other.
func (m *Machine) jobCoalitions(p *Process, g *Guest) (ids [2]uint64) {
	ext := g.Job != nil && g.Job.plist != nil && g.Job.plist.ext != nil
	if g.client != nil && !ext {
		return g.client.coalitionsOf()
	}
	switch {
	case ext && g.client != nil:
		ids[1] = g.client.coalitionsOf()[1]
		for _, q := range slices.Backward(m.procs) {
			if q != p && q.appClient == g.client && q.appInstance == g.instance && q.plist != nil && q.plist.Label == g.Job.Label {
				ids[0] = q.coalitions[0]
				break
			}
		}
	case g.Job != nil && !g.Job.legacy && g.instance == "":
		if q := m.lastJob(g.Job.key(), p); q != nil {
			if ids[0] = q.coalitions[0]; g.Job.plist == nil || g.Job.plist.submitted == nil {
				ids[1] = q.coalitions[1]
			}
		}
	}
	for kind := range ids { // only those it is not already in are made
		if ids[kind] == 0 {
			ids[kind] = m.newCoalition()
		}
	}
	return ids
}

// coalitionJob is the process launchd last started for the job whose coalition this is, and
// whether the coalition is gone, as measured of launchd (macOS 27.3): a job's are there while
// the job is, whether it runs or not. An app's of what it uses outlives the job, and the other
// is gone once the last process in it is; and an extension's own is gone once its host is. The
// process is nil if the coalition is no job's.
func (m *Machine) coalitionJob(cid uint64) (leader *Process, gone bool) {
	which := 0
	for _, q := range slices.Backward(m.procs) {
		if q.plist == nil || q.plist.plist == nil {
			continue
		}
		ext := q.plist.plist.ext != nil
		if q.appClient != nil && !ext {
			continue // in its client's
		}
		if q.coalitions[0] == cid {
			leader = q
			break
		}
		if q.coalitions[1] == cid && !ext {
			leader, which = q, 1
			break
		}
	}
	switch {
	case leader == nil || !leader.exited:
	case leader.plist.plist.ext != nil:
		gone = leader.appClient == nil || leader.appClient.exited
	case leader.plist.plist.submitted != nil && which == 1:
		gone = !slices.ContainsFunc(m.procs, func(q *Process) bool { return !q.exited && q.coalitions[1] == cid })
	}
	return leader, gone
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
		if cid == 1 || cid == 2 || slices.ContainsFunc(m.procs, func(q *Process) bool { return q.coalitions[0] == cid }) {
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
