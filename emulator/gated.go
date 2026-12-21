package emulator

import (
	"bytes"
	pathpkg "path"
	"strings"
	"syscall"
)

// Calls a Mac's kernel keeps for those it trusts, and what it says to those it does not, as
// measured on macOS 27.2.1 as a user and, in a virtual machine of 27.2 with SIP off, as root.
// Whom it trusts is root for some and for others a process with an entitlement that is the
// call's own, whose names were not all found: a process that is root's where root was heard, or
// that holds any of Apple's private entitlements, stops here and names the call, since what it
// would have been told was not measured.
// limit(unmeasured): the calls a Mac's kernel refuses a user (gated.go) are refused on an iPhone as measured on a Mac; xnu's source has their checks the same for both, and none was measured on a device.

const sigSys = 12 // SIGSYS

// refused is the answer to a call only the trusted may make: errno for a user who holds none of
// Apple's private entitlements (and for root too, if root was measured to be refused the same),
// and a stop for anyone else.
func refused(name string, errno int64, rootToo bool) func(*Process, []uint64) int64 {
	return func(p *Process, a []uint64) int64 {
		if (p.uid != 0 || rootToo) && !p.hasEntitlementPrefix("com.apple.private.") {
			return -errno
		}
		p.unimplemented(name+" by root or a process with private entitlements, which was not measured", a)
		return -eNOSYS
	}
}

// refusedWithout is a call only a process with an entitlement may make, root or not: errno for
// one without it, and a stop for one with it. The entitlement is the one the kernel's Sandbox
// policy grants the call's privilege for, as its table of them in the kernelcache names it.
// limit(unmeasured): which entitlement grants the privilege is read from the kernelcache: a probe with one is killed on a Mac with SIP on.
func refusedWithout(name string, errno int64, entitlement string) func(*Process, []uint64) int64 {
	return func(p *Process, a []uint64) int64 {
		if !p.hasBoolEntitlement(entitlement) {
			return -errno
		}
		p.unimplemented(name+" by a process with "+entitlement+", which was not measured", a)
		return -eNOSYS
	}
}

// Those calls are in bsdHandlers (bsd.go). Refused whoever asks, root too, whatever they were
// given (measured with several arguments each, nothing and what cannot be read among them): undelete, which xnu's
// source no longer has do anything; coalition, which is for a process of launchd's own
// coalition; usrctl and pivot_root, which are for launchd itself (xnu's source), and no guest is
// it. Refused root as well as a user, by an entitlement neither had: system_override (of
// PRIV_SYSTEM_OVERRIDE, com.apple.private.kernel.system-override, see refusedWithout), proc_trace_log, fs_snapshot, the two stackshot calls, grab_pgo_data, tracker_action, graftdmg
// and ungraftdmg. Refused a user, where root was answered otherwise: kas_info, audit, auditctl,
// getfh, fhopen, proc_uuid_policy and coalition_ledger (EPERM), and socket_delegate (EACCES).

func init() {
	for _, name := range []string{"funmount", "__mac_get_fd", "__mac_set_fd"} {
		descriptorArgs[name] = 1
	}
	for name, ints := range map[string]uint8{"settid_with_pid": 1 | 2, "pid_hibernate": 1, "__mac_get_pid": 1, "copyfile": 4 | 8, "vm_pressure_monitor": 1 | 2} {
		int32Args[name] = ints
	}
}

// embeddedNoAudit is a call of the audit system's, which an iPhone's kernel is built without
// (ENOSYS, from xnu's source, as audit_session_self is).
func embeddedNoAudit(fn func(*Process, []uint64) int64) func(*Process, []uint64) int64 {
	return func(p *Process, a []uint64) int64 {
		if p.cache != nil && p.cache.Platform.Embedded() {
			return -eNOSYS
		}
		return fn(p, a)
	}
}

// sysSettidWithPid is settid_with_pid(pid, assume): the thread takes the place of the user a
// process is, or gives it back. As measured: a process there is not is ESRCH, whoever asks; a
// user is refused (EPERM); root's thread takes the place and gives it back (0). Taking one over
// another, and giving back with none taken, were not measured and stop. The process is looked
// for only to take its place (xnu's source): giving back is told nothing of it.
// limit(unmeasured): settid_with_pid giving back looks no process up (measured of a user, who is refused whatever the pid); root giving back with another's pid succeeding is from xnu's source.
func sysSettidWithPid(p *Process, a []uint64) int64 {
	assume := int32(a[1]) != 0
	var target *Process
	if assume {
		target = p.m.process(uint32(a[0]))
		if target == nil && uint32(a[0]) != launchdPID {
			return -eSRCH
		}
	}
	root, t := p.uid == 0, p.current
	if p.itself != nil {
		root = p.itself.uid == 0
	}
	if !root {
		return -ePERM
	}
	switch {
	case assume && target == nil:
		p.unimplemented("settid_with_pid of launchd, which was not measured", a)
		return -eNOSYS
	case assume == (t.taken != nil):
		p.unimplemented("settid_with_pid over a place already taken, or back with none taken, which was not measured", a)
		return -eNOSYS
	case assume && target.others != nil:
		p.unimplemented("settid_with_pid of a process whose real, saved, and effective IDs differ, which was not measured", a)
		return -eNOSYS
	}
	if !assume {
		t.taken = nil
		return 0
	}
	t.taken = &takenPlace{target.uid, target.gid, []uint32{target.gid}}
	return 0
}

// sysPidHibernate is pid_hibernate, which a Mac's kernel has not: the call that is no call
// (ENOSYS, and SIGSYS to the thread first), as measured. An iPhone's kernel has it, and what it
// says there was not measured.
func sysPidHibernate(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		p.unimplemented("pid_hibernate on an embedded platform, which was not measured", a)
		return -eNOSYS
	}
	p.sendSignal(pendingSignal{sig: sigSys, status: sigSys, pid: p.pid, uid: p.uid, to: p.current})
	return -eNOSYS
}

// sysRevoke is revoke(path): every descriptor of a device is made useless. As measured: only a
// device can be revoked (ENOTSUP of a file or a directory), by its owner or by root (EPERM).
// Revoking one, which was measured to be done for root, is not implemented and stops.
func sysRevoke(p *Process, a []uint64) int64 {
	path := p.cstr(a[0])
	b, errno := p.statOf(path, true)
	if errno != 0 {
		return errno
	}
	if kind := le.Uint16(b[4:]) & syscall.S_IFMT; kind != syscall.S_IFCHR && kind != syscall.S_IFBLK {
		return -eNOTSUP
	}
	if owner := le.Uint32(b[16:]); p.uid != 0 && p.uid != owner {
		return -ePERM
	}
	p.unimplemented("revoke of a device by its owner or root", a)
	return -eNOSYS
}

// mountedOn says whether a canonical path is where a volume is mounted, as statfs names it.
func (p *Process) mountedOn(path string) bool {
	b := p.statfsAt(path)
	on, _, _ := bytes.Cut(b[88:1112], []byte{0})
	return pathpkg.Clean(path) == string(on)
}

// unmounted is unmount of what is at a canonical path. As measured: what is not where a volume
// is mounted is EINVAL, and a user unmounts nothing (EPERM). Root was heard that the root is
// busy and nothing else, and stops.
func (p *Process) unmounted(path string, a []uint64) int64 {
	if !p.mountedOn(path) {
		return -eINVAL
	}
	if p.uid != 0 {
		return -ePERM
	}
	p.unimplemented("unmount by root", a)
	return -eNOSYS
}

func sysUnmount(p *Process, a []uint64) int64 {
	path := p.cstr(a[0])
	if _, errno := p.statOf(path, true); errno != 0 {
		return errno
	}
	t, ok := p.followedMeta(p.resolveMeta(path)) // a link to where a volume is mounted is followed there
	if !ok {
		return -eNOENT
	}
	return p.unmounted(t.path, a)
}

func sysFunmount(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	if isNoFileFD(f) {
		p.unimplemented("funmount of what is no file", a)
		return -eNOSYS
	}
	return p.unmounted(f.base().path, a)
}

// sysCopyfile is copyfile(from, to, mode, flags), the call, which no volume of a Mac's does:
// APFS answers ENOTSUP once everything about the two names is found to be in order, and the
// library's copyfile(3) never asks it. As measured, in the order xnu's source checks: the file
// to copy has to be there; so has the directory of the new name; a name already taken is EEXIST
// unless it may be replaced (flag 1); a directory on either side is EISDIR; the file has to be
// readable and the directory writable; a file copied onto itself is done (0). Flags above 4
// were not measured and stop.
func sysCopyfile(p *Process, a []uint64) int64 {
	if a[3]&^7 != 0 {
		p.unimplemented("copyfile with flags that were not measured", a)
		return -eNOSYS
	}
	from := p.cstr(a[0])
	fb, errno := p.statOf(from, false)
	if errno != 0 {
		return errno
	}
	to := p.cstr(a[1]) // read once the file to copy is found, as xnu's source looks the names up
	if to == "" {
		return -eNOENT
	}
	parent := pathpkg.Dir(to)
	if strings.HasSuffix(to, "/") {
		parent = to
	}
	if _, errno := p.statOf(parent, true); errno != 0 {
		return errno
	}
	tb, errno := p.statOf(to, false)
	if errno != 0 && errno != -eNOENT { // a new name under what is no directory, or that may not be searched
		return errno
	}
	exists := errno == 0
	if exists && a[3]&1 == 0 {
		return -eEXIST
	}
	isDir := func(b []byte) bool { return le.Uint16(b[4:])&syscall.S_IFMT == syscall.S_IFDIR }
	if isDir(fb) || exists && isDir(tb) {
		return -eISDIR
	}
	if errno := p.accessAs(true, from, 4, true); errno != 0 {
		return errno
	}
	if errno := p.accessAs(true, parent, 2, true); errno != 0 {
		return errno
	}
	if exists && bytes.Equal(fb[0:4], tb[0:4]) && bytes.Equal(fb[8:16], tb[8:16]) {
		return 0
	}
	return -eNOTSUP
}

// sysVMPressureMonitor is vm_pressure_monitor(wait, nanoseconds, pages reclaimed): how many
// pages the machine took back from its processes of late, written where the caller says if it
// says, and for an answer how many it still wants. The machine here takes none back and wants
// none; waiting until it does would never end, and stops.
// limit(diverge): vm_pressure_monitor says no pages were reclaimed and none are wanted; a Mac's kernel reclaims some all the time.
func sysVMPressureMonitor(p *Process, a []uint64) int64 {
	if int32(a[0]) != 0 {
		p.unimplemented("vm_pressure_monitor that waits for pressure", a)
		return -eNOSYS
	}
	if a[2] != 0 {
		p.write(a[2], le32(0))
	}
	return 0
}

// The calls for the labels the kernel's policies keep on a process, a file and a descriptor
// (__mac_get_* and __mac_set_*), each given a struct mac: how long a buffer and where, the
// buffer holding the names of the policies asked, with commas between. No policy of a Mac's
// has a label to say or takes one, as measured on macOS 27.2.1: a name is ENOENT unless a ?
// before it says it may be missing or it is *, for all there are, and then what is said is
// nothing (an empty string, written back); malformed labels are EINVAL and unclaimed ones ENOPOLICY. Before that, in the
// order xnu's source has: a struct that cannot be read is EFAULT, a length of nothing or above
// 8192 EINVAL, names that do not end within the length ENAMETOOLONG, and then what is asked of
// has to be there (ESRCH of a process, EBADF of a descriptor, ENOENT of a file).

// macAsked reads the struct mac at addr: the names asked and where they are.
func (p *Process) macAsked(addr uint64) (names string, at uint64, errno int64) {
	if addr == 0 {
		return "", 0, -eFAULT
	}
	length, at := p.u64(addr), p.u64(addr+8)
	if length == 0 || length > 8192 {
		return "", 0, -eINVAL
	}
	b := p.read(at, 1)
	for b[len(b)-1] != 0 {
		if uint64(len(b)) == length {
			return "", 0, -eNAMETOOLONG
		}
		b = append(b, p.read(at+uint64(len(b)), 1)...)
	}
	return string(b[:len(b)-1]), at, 0
}

// macGet is a call for labels, of something found to be there (0) or not.
func (p *Process) macGet(addr uint64, there func() int64) int64 {
	names, at, errno := p.macAsked(addr)
	if errno != 0 {
		return errno
	}
	if errno := there(); errno != 0 {
		return errno
	}
	for _, name := range strings.Split(names, ",") {
		if name != "*" && !strings.HasPrefix(name, "?") {
			return -eNOENT
		}
	}
	p.write(at, []byte{0})
	return 0
}

// macSet is a call to set labels, which no policy takes.
func (p *Process) macSet(addr uint64, there func() int64) int64 {
	text, _, errno := p.macAsked(addr)
	if errno != 0 {
		return errno
	}
	if errno := there(); errno != 0 {
		return errno
	}
	// mac_internalize in XNU security/mac_base.c stops at the first
	// element with an error. No policy here takes even the first one.
	first, _, _ := strings.Cut(text, ",")
	if strings.Contains(first, "/") {
		return -eNOPOLICY
	}
	return -eINVAL
}

// __mac_execve checks the requested credential label before looking up
// the executable. With no label, execve follows this same path in XNU.
func sysMacExecve(p *Process, a []uint64) int64 {
	if a[3] != 0 {
		if errno := p.macSet(a[3], func() int64 { return 0 }); errno != 0 {
			return errno
		}
	}
	return sysExecve(p, a)
}

// fileThere is whether the file at a guest's path is there, the path read only once the struct
// mac has been, as xnu's source reads them.
func (p *Process) fileThere(path uint64, follow bool) func() int64 {
	return func() int64 {
		_, errno := p.statOf(p.cstr(path), follow)
		return errno
	}
}

// MAC labels and fmount require a vnode, with different errors for
// other descriptor types (maclabels.c and mountargs.c).
func hasVnode(f fd) bool {
	switch f.(type) {
	case *hostFileFD, *stdioFile, *dirFile, *dataFile, *cacheFile, *symlinkFD, *ttyFD, *fseDeviceFD:
		return true
	}
	return false
}

func (p *Process) fdLabelled(a []uint64) func() int64 {
	return func() int64 {
		f := p.fds[a[0]]
		if f == nil {
			return -eBADF
		}
		if !hasVnode(f) {
			return -eNOSYS
		}
		return 0
	}
}

func sysMacGetProc(p *Process, a []uint64) int64 {
	return p.macGet(a[0], func() int64 { return 0 })
}

func sysMacGetPid(p *Process, a []uint64) int64 {
	return p.macGet(a[1], func() int64 {
		if n := uint32(a[0]); n != 0 && n != launchdPID && p.m.process(n) == nil { // the kernel, pid 0, has labels to ask for as a process has (measured)
			return -eSRCH
		}
		return 0
	})
}

func sysMacGetFile(p *Process, a []uint64) int64 { return p.macGet(a[1], p.fileThere(a[0], true)) }
func sysMacGetLink(p *Process, a []uint64) int64 { return p.macGet(a[1], p.fileThere(a[0], false)) }

// sysMacGetMount is __mac_get_mount(path, mac), the labels of the volume a file is on: unlike
// the others, the file is looked up before the struct mac is read (measured).
func sysMacGetMount(p *Process, a []uint64) int64 {
	if errno := p.fileThere(a[0], true)(); errno != 0 {
		return errno
	}
	return p.macGet(a[1], func() int64 { return 0 })
}
func sysMacGetFD(p *Process, a []uint64) int64 { return p.macGet(a[1], p.fdLabelled(a)) }

func sysMacSetProc(p *Process, a []uint64) int64 {
	return p.macSet(a[0], func() int64 { return 0 })
}

// A label is refused before the file it was to be set on is looked for, as measured.
func sysMacSetFile(p *Process, a []uint64) int64 {
	return p.macSet(a[1], func() int64 { return 0 })
}
func sysMacSetFD(p *Process, a []uint64) int64 { return p.macSet(a[1], p.fdLabelled(a)) }
