package emulator

import (
	"fmt"
	"strings"
)

// auditSessionObject represents the kernel audit session port returned by audit_session_self(428).
// Any unmeasured MIG message sent to this port stops cleanly via unimplemented.
type auditSessionObject struct {
	at **port
}

func (auditSessionObject) request(*Process, uint32, []byte) (migReply, bool) { return migReply{}, false }
func (a auditSessionObject) released() {
	if a.at != nil {
		*a.at = nil
	}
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
// right to the process's audit session port (reusing the same port name and incrementing its send
// uref count on repeated calls, as measured on macOS 27.2.1).
func sysAuditSessionSelf(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	if p.auditPort == nil {
		p.auditPort = &port{m: p.m, object: auditSessionObject{at: &p.auditPort}}
	}
	return int64(p.sendRight(p.auditPort))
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

// sysWorkIntervalCtl implements work_interval_ctl(op, work_interval_id, arg, len) (syscall 499),
// matching XNU bsd/kern/kern_work_interval.c and measured on macOS 27.2.1:
//   - op 0, 1 (deprecated CREATE/DESTROY): ENOTSUP
//   - op 4 (CREATE2): EINVAL if arg == 0 or len < 16; EPERM for unentitled non-root; stops for root/entitled
//   - op 5 (JOIN): EINVAL if arg != 0 or len != 0; 0 for id == 0 (leave work interval); EINVAL for invalid id
//   - op 2 (DESTROY), 3 (NOTIFY), 9 (GET_FLAGS): EINVAL for id == 0; stops for non-zero id
//   - all other ops: EINVAL
func sysWorkIntervalCtl(p *Process, a []uint64) int64 {
	op, id, arg, length := uint32(a[0]), a[1], a[2], a[3]
	switch op {
	case 0, 1:
		return -eNOTSUP
	case 2, 3, 9:
		if id == 0 {
			return -eINVAL
		}
		p.unimplemented(fmt.Sprintf("work_interval_ctl op %d with non-zero id %#x", op, id), a)
		return -eNOSYS
	case 4: // WORK_INTERVAL_OPERATION_CREATE2
		if arg == 0 || length < 16 {
			return -eINVAL
		}
		// XNU kern_work_interval.c copies in the create params before checking privilege (EFAULT on bad ptr).
		p.read(arg, min(length, 48))
		if p.uid != 0 && !p.hasEntitlementPrefix("com.apple.private.work-interval") {
			return -ePERM
		}
		p.unimplemented("work_interval_ctl CREATE2 by root or entitled caller", a)
		return -eNOSYS
	case 5: // WORK_INTERVAL_OPERATION_JOIN
		if arg != 0 || length != 0 {
			return -eINVAL
		}
		if id == 0 {
			return 0
		}
		return -eINVAL
	default:
		return -eINVAL
	}
}

// sysCoalitionInfo implements coalition_info(flavor, &cid, buffer, &bufsize) (syscall 459),
// matching XNU bsd/kern/sys_coalition.c and measured on macOS 27.2.1:
//   - NULL or unmapped cid/buffer/bufsize pointers -> EFAULT
//   - flavors other than 1 (RESOURCE_USAGE) and 5 -> EINVAL
//   - unknown cid (anything other than 1) -> ESRCH
//   - cid == 1 with *bufsize == 0 -> 0; non-zero buffer stops as unimplemented (no synthetic metrics)
func sysCoalitionInfo(p *Process, a []uint64) int64 {
	flavor, cidPtr, bufPtr, szPtr := uint32(a[0]), a[1], a[2], a[3]
	if cidPtr == 0 || bufPtr == 0 || szPtr == 0 {
		return -eFAULT
	}
	cid := p.u64(cidPtr)
	sz := p.u64(szPtr)
	if flavor != 1 && flavor != 5 {
		return -eINVAL
	}
	if cid != 1 {
		return -eSRCH
	}
	if sz == 0 {
		return 0
	}
	p.unimplemented(fmt.Sprintf("coalition_info flavor %d for cid 1", flavor), a)
	return -eNOSYS
}

// sysSettid implements settid(uid, gid) (syscall 285 / pthread_setugid_np), matching XNU
// bsd/kern/kern_prot.c:
//   - non-root callers (proc_suser(p) != 0) always receive EPERM (measured on macOS 27.2.1);
//   - root reverting with uid == KAUTH_UID_NONE (~(uid_t)0 - 100 = 0xffffff9b) when the thread
//     is not assuming a per-thread override identity (UT_SETUID == 0, matching gettid -> ESRCH)
//     receives EPERM (from XNU source, not measured as root);
//   - root attempting to assume a per-thread override identity stops as unimplemented.
func sysSettid(p *Process, a []uint64) int64 {
	uid := uint32(a[0])
	if p.uid != 0 {
		return -ePERM
	}
	if uid == kauthUIDNone {
		return -ePERM
	}
	p.unimplemented(fmt.Sprintf("settid assuming per-thread identity (%d, %d) as root", uid, uint32(a[1])), a)
	return -eNOSYS
}

// kauthUIDNone is KAUTH_UID_NONE (<sys/kauth.h>): no user.
const kauthUIDNone = ^uint32(0) - 100 // 0xffffff9b
