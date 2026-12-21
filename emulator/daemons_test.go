package emulator

import (
	"bytes"
	"encoding/binary"
	"math"
	"slices"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
	"github.com/blacktop/go-plist"
)

func TestProcPidPlatformInfoAndMachOPlatform(t *testing.T) {
	// Verify machoPlatform parses LC_BUILD_VERSION (e.g. Catalyst=6, iOS=2) and LC_VERSION_MIN_*.
	buildSyntheticMachO := func(loadCmd uint32, word3 uint32) []byte {
		var cmd []byte
		if loadCmd == uint32(types.LC_BUILD_VERSION) {
			cmd = make([]byte, 24)
			binary.LittleEndian.PutUint32(cmd[0:], loadCmd)
			binary.LittleEndian.PutUint32(cmd[4:], 24)
			binary.LittleEndian.PutUint32(cmd[8:], word3) // platform
		} else {
			cmd = make([]byte, 16)
			binary.LittleEndian.PutUint32(cmd[0:], loadCmd)
			binary.LittleEndian.PutUint32(cmd[4:], 16)
		}
		hdr := make([]byte, 32)
		binary.LittleEndian.PutUint32(hdr[0:], 0xfeedfacf) // MH_MAGIC_64
		binary.LittleEndian.PutUint32(hdr[4:], 0x0100000c) // CPU_TYPE_ARM64
		binary.LittleEndian.PutUint32(hdr[12:], 2)         // MH_EXECUTE
		binary.LittleEndian.PutUint32(hdr[16:], 1)         // ncmds
		binary.LittleEndian.PutUint32(hdr[20:], uint32(len(cmd)))
		return append(hdr, cmd...)
	}
	for _, tc := range []struct {
		name    string
		loadCmd uint32
		word3   uint32
		want    uint32
	}{
		{"LC_BUILD_VERSION macOS", uint32(types.LC_BUILD_VERSION), 1, 1},
		{"LC_BUILD_VERSION iOS", uint32(types.LC_BUILD_VERSION), 2, 2},
		{"LC_BUILD_VERSION MacCatalyst", uint32(types.LC_BUILD_VERSION), 6, 6},
		{"LC_VERSION_MIN_MACOSX", uint32(types.LC_VERSION_MIN_MACOSX), 0, 1},
		{"LC_VERSION_MIN_IPHONEOS", uint32(types.LC_VERSION_MIN_IPHONEOS), 0, 2},
	} {
		f, err := macho.NewFile(bytes.NewReader(buildSyntheticMachO(tc.loadCmd, tc.word3)))
		if err != nil {
			t.Fatalf("%s: macho.NewFile: %v", tc.name, err)
		}
		if got := machoPlatform(f); got != tc.want {
			t.Errorf("%s: machoPlatform = %d, want %d", tc.name, got, tc.want)
		}
	}

	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		p.cache.Platform = dyldcache.MacOS
		p.platformID = 6 // e.g. Mac Catalyst binary running on macOS
		procInfo := number(t, "proc_info")
		procInfoExt := number(t, "proc_info_extended_id")
		const buf = dataAddr + 0x80

		// Live self reports process's Mach-O platformID (6), not cache platform (1)
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidPlatformInfo, 0, buf, 4); carry || x0 != 4 || p.u32(buf) != 6 {
			t.Errorf("self platform = carry:%v x0:%d val:%d, want 4, 6", carry, x0, p.u32(buf))
		}
		// Short buffer -> ENOMEM even for missing pid or NULL buf (XNU checks size before proc_find)
		if x0, carry, _ := p.trap(procInfo, 2, 999999, pidPlatformInfo, 0, 0, 2); !carry || x0 != eNOMEM {
			t.Errorf("short buf missing pid = carry:%v x0:%d, want ENOMEM", carry, x0)
		}
		// Kernel (pid 0) -> 4, platform 0 (PLATFORM_UNKNOWN)
		p.write(buf, le32(99))
		if x0, carry, _ := p.trap(procInfo, 2, 0, pidPlatformInfo, 0, buf, 4); carry || x0 != 4 || p.u32(buf) != 0 {
			t.Errorf("kernel platform = carry:%v x0:%d val:%d, want 4, 0", carry, x0, p.u32(buf))
		}
		// NULL buffer with size >= 4 -> EFAULT
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidPlatformInfo, 0, 0, 4); !carry || x0 != eFAULT {
			t.Errorf("NULL buf = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		// launchd (pid 1) allowed for non-root (NO_CHECK_SAME_USER)
		p.write(buf, le32(0))
		if x0, carry, _ := p.trap(procInfo, 2, launchdPID, pidPlatformInfo, 0, buf, 4); carry || x0 != 4 || p.u32(buf) != 1 {
			t.Errorf("launchd platform = carry:%v x0:%d val:%d, want 4, 1", carry, x0, p.u32(buf))
		}
		// Missing pid -> ESRCH
		if x0, carry, _ := p.trap(procInfo, 2, 999999, pidPlatformInfo, 0, buf, 4); !carry || x0 != eSRCH {
			t.Errorf("missing pid = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// Unreaped zombie child (findzomb = 1) -> returns its platformID
		z := siblingProcess(t, p, 501)
		z.parent = p
		z.platformID = 2
		z.exited = true
		if x0, carry, _ := p.trap(procInfo, 2, uint64(z.pid), pidPlatformInfo, 0, buf, 4); carry || x0 != 4 || p.u32(buf) != 2 {
			t.Errorf("zombie iOS platform = carry:%v x0:%d val:%d, want 4, 2", carry, x0, p.u32(buf))
		}
		// Reaped zombie -> ESRCH for both PROC_PIDPLATFORMINFO and proc_pid_rusage
		z.reaped = true
		if x0, carry, _ := p.trap(procInfo, 2, uint64(z.pid), pidPlatformInfo, 0, buf, 4); !carry || x0 != eSRCH {
			t.Errorf("reaped pid platform = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 9, uint64(z.pid), 0, 0, buf, 0); !carry || x0 != eSRCH {
			t.Errorf("reaped pid rusage = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// proc_info_extended_id matching & mismatching version
		p.write(buf, le32(0))
		if x0, carry, _ := p.trap(procInfoExt, 2, uint64(p.pid), pidPlatformInfo, 1, uint64(p.version), 0, buf, 4); carry || x0 != 4 || p.u32(buf) != 6 {
			t.Errorf("extended_id good version = carry:%v x0:%d val:%d, want 4, 6", carry, x0, p.u32(buf))
		}
		if x0, carry, _ := p.trap(procInfoExt, 2, uint64(p.pid), pidPlatformInfo, 1, uint64(p.version+99), 0, buf, 4); !carry || x0 != eSRCH {
			t.Errorf("extended_id bad version = carry:%v x0:%d, want ESRCH", carry, x0)
		}
	})
}

func TestQuarantine182AndSandbox28_29(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		p.gid = 20
		p.cache.Platform = dyldcache.MacOS
		p.responsible = responsibleToken{uid: p.uid, gid: p.gid, pid: p.pid, version: p.version}
		macSys := number(t, "__mac_syscall")
		const qPol, sbPol = dataAddr + 0x20, dataAddr + 0x40
		const argAddr, outAddr, optAddr = dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x280
		p.write(qPol, append([]byte("Quarantine"), 0))
		p.write(sbPol, append([]byte("Sandbox"), 0))
		writeQ182 := func(words ...uint64) {
			buf := make([]byte, 200)
			for i, w := range words {
				le.PutUint64(buf[i*8:], w)
			}
			p.write(argAddr, buf)
		}

		// Quarantine 182: NULL arg -> EFAULT
		if x0, carry, _ := p.trap(macSys, qPol, 182, 0); !carry || x0 != eFAULT {
			t.Errorf("Quarantine 182 (NULL arg) = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		// Valid self (w3=0) writes 32-byte responsible audit_token_t
		writeQ182(uint64(p.pid), uint64(p.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Fatalf("Quarantine 182 (valid) = carry:%v x0:%d", carry, x0)
		}
		wantTok := p.auditToken(p.uid, p.gid, p.pid, p.version, p.auditSessionOf())
		if got := p.read(outAddr, 32); !bytes.Equal(got, wantTok) {
			t.Errorf("Quarantine 182 token = %x, want %x", got, wantTok)
		}
		// Child inherits parent's responsible token (via handOn)
		child := siblingProcess(t, p, 501)
		p.handOn(child, true)
		writeQ182(uint64(child.pid), uint64(child.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Fatalf("Quarantine 182 (child) = carry:%v x0:%d", carry, x0)
		}
		if got := p.read(outAddr, 32); !bytes.Equal(got, wantTok) {
			t.Errorf("Quarantine 182 child token = %x, want parent %x", got, wantTok)
		}
		// w3 pointing to 0 succeeds without mutating *w3
		p.write(optAddr, le64(0))
		writeQ182(uint64(p.pid), uint64(p.version), outAddr, optAddr)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 || p.u64(optAddr) != 0 {
			t.Errorf("Quarantine 182 (w3=&0) = carry:%v x0:%d opt=%#x", carry, x0, p.u64(optAddr))
		}
		// Bad version / high bits -> ESRCH
		writeQ182(uint64(p.pid), uint64(p.version+1), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eSRCH {
			t.Errorf("Quarantine 182 (bad ver) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		writeQ182((1<<32)|uint64(p.pid), uint64(p.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eSRCH {
			t.Errorf("Quarantine 182 (high pid) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// NULL outTok is optional and succeeds; unmapped outTok -> EFAULT
		writeQ182(uint64(p.pid), uint64(p.version), 0, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Errorf("Quarantine 182 (NULL out) = carry:%v x0:%d, want 0", carry, x0)
		}
		writeQ182(uint64(p.pid), uint64(p.version), 0x1000, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eFAULT {
			t.Errorf("Quarantine 182 (unmapped out) = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		// Non-root querying launchd (pid 1, valid ver) or another user's process -> EPERM
		writeQ182(launchdPID, uint64(launchdLineage.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != ePERM {
			t.Errorf("Quarantine 182 (non-root launchd) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		otherUser := siblingProcess(t, p, 241)
		writeQ182(uint64(otherUser.pid), uint64(otherUser.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != ePERM {
			t.Errorf("Quarantine 182 (other user) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		// Root querying launchd succeeds and returns launchd's audit token
		p.uid = 0
		writeQ182(launchdPID, uint64(launchdLineage.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Errorf("Quarantine 182 (root launchd) = carry:%v x0:%d, want 0", carry, x0)
		}
		if got := p.read(outAddr, 32); !bytes.Equal(got, le32(^uint32(0), 0, 0, 0, 0, launchdPID, auditSession, launchdLineage.version)) {
			t.Errorf("Quarantine 182 (root launchd) token = %x", got)
		}
		// Root querying another user's process succeeds
		writeQ182(uint64(otherUser.pid), uint64(otherUser.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Errorf("Quarantine 182 (root other user) = carry:%v x0:%d, want 0", carry, x0)
		}
		p.uid = 501
		// Zombie child -> ESRCH
		z := siblingProcess(t, p, 501)
		z.exited = true
		writeQ182(uint64(z.pid), uint64(z.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eSRCH {
			t.Errorf("Quarantine 182 (zombie) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// Attribution output field (w5 = outBinaryOffsetAddr) writes textOff
		p.textOff = 0x4000
		p.write(optAddr, le64(999))
		writeQ182(uint64(p.pid), uint64(p.version), outAddr, 0, 0, optAddr)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 || p.u64(optAddr) != 0x4000 {
			t.Errorf("Quarantine 182 (w5 binaryOffset) = carry:%v x0:%d off=%#x, want 0/0x4000", carry, x0, p.u64(optAddr))
		}
		// iOS has no Quarantine MAC policy -> ENOPOLICY (103)
		p.cache.Platform = dyldcache.IOS
		writeQ182(uint64(p.pid), uint64(p.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eNOPOLICY {
			t.Errorf("Quarantine 182 (iOS) = carry:%v x0:%d, want ENOPOLICY (%d)", carry, x0, eNOPOLICY)
		}
		p.cache.Platform = dyldcache.MacOS

		// Sandbox 28 & 29: unentitled or false entitlement -> EPERM before pid/arg lookup
		p.write(argAddr, le64(999999, 1, optAddr))
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != ePERM {
			t.Errorf("Sandbox 28 (unentitled) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry, _ := p.trap(macSys, sbPol, 29, 0); !carry || x0 != ePERM {
			t.Errorf("Sandbox 29 (unentitled) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		p.entitlements = "<plist><dict><key>com.apple.private.security.sandbox-reference</key><false/></dict></plist>"
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != ePERM {
			t.Errorf("Sandbox 28 (false entitlement) = carry:%v x0:%d, want EPERM", carry, x0)
		}

		// Entitled Sandbox 28 + Sandbox 2 by-reference + Sandbox 29 release
		p.entitlements = "<plist><dict><key>com.apple.private.security.sandbox-reference</key><true/></dict></plist>"
		// Missing pid, launchd, and zombie -> ESRCH
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != eSRCH {
			t.Errorf("Sandbox 28 (missing) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		p.write(argAddr, le64(launchdPID, uint64(launchdLineage.version), optAddr))
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != eSRCH {
			t.Errorf("Sandbox 28 (launchd) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		p.write(argAddr, le64(uint64(z.pid), uint64(z.version), optAddr))
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != eSRCH {
			t.Errorf("Sandbox 28 (zombie) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// Self -> EINVAL (matches Sandbox kext)
		p.write(argAddr, le64(uint64(p.pid), uint64(p.version), optAddr))
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != eINVAL {
			t.Errorf("Sandbox 28 (self) = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		// Live peer with NULL outRef -> EFAULT (and does not allocate handle)
		p.write(argAddr, le64(uint64(child.pid), uint64(child.version), 0))
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != eFAULT {
			t.Errorf("Sandbox 28 (NULL outRef) = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		// Live peer with valid outRef -> 0 and handle == 1
		p.write(optAddr, le64(0))
		p.write(argAddr, le64(uint64(child.pid), uint64(child.version), optAddr))
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); carry || x0 != 0 || p.u64(optAddr) != 1 {
			t.Fatalf("Sandbox 28 (peer) = carry:%v x0:%d ref=%d, want 0, 1", carry, x0, p.u64(optAddr))
		}
		// Sandbox 2 check by reference with valid handle -> 0 (allowed)
		const opAddr, resAddr = dataAddr + 0x300, dataAddr + 0x340
		p.write(opAddr, append([]byte("distributed-notification-post"), 0))
		p.write(resAddr, le64(99))
		p.write(argAddr, le64(resAddr, 0, opAddr, 0, 0, 0xc0000000, 1))
		if x0, carry, _ := p.trap(macSys, sbPol, 2, argAddr); carry || x0 != 0 || p.u64(resAddr) != 0 {
			t.Errorf("Sandbox 2 by-ref (valid) = carry:%v x0:%d res=%d, want 0, 0", carry, x0, p.u64(resAddr))
		}
		// Sandbox 29 release: invalid (0 or >uint32) -> EINVAL, valid (1) -> 0, double release -> ENOENT
		p.write(argAddr, le64(0))
		if x0, carry, _ := p.trap(macSys, sbPol, 29, argAddr); !carry || x0 != eINVAL {
			t.Errorf("Sandbox 29 (ref=0) = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		p.write(argAddr, le64(1))
		if x0, carry, _ := p.trap(macSys, sbPol, 29, argAddr); carry || x0 != 0 {
			t.Errorf("Sandbox 29 (ref=1) = carry:%v x0:%d, want 0", carry, x0)
		}
		if x0, carry, _ := p.trap(macSys, sbPol, 29, argAddr); !carry || x0 != eNOENT {
			t.Errorf("Sandbox 29 (double release) = carry:%v x0:%d, want ENOENT", carry, x0)
		}
		// Sandbox 2 check by reference after release -> ENOENT
		p.write(argAddr, le64(resAddr, 0, opAddr, 0, 0, 0xc0000000, 1))
		if x0, carry, _ := p.trap(macSys, sbPol, 2, argAddr); !carry || x0 != eNOENT {
			t.Errorf("Sandbox 2 by-ref (released) = carry:%v x0:%d, want ENOENT", carry, x0)
		}
	})
}

func TestGetauditAddrSessions(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.cache.Platform = dyldcache.MacOS
		ga := number(t, "getaudit_addr")
		const buf = dataAddr + 0x100

		// Login session user (matches m.user.uid)
		p.systemAudit = false
		p.uid = p.m.user.uid
		if x0, carry, _ := p.trap(ga, buf, 48); carry || x0 != 0 {
			t.Fatalf("user getaudit_addr = carry:%v x0:%d", carry, x0)
		}
		got := p.read(buf, 48)
		if le.Uint32(got[0:]) != p.m.user.uid || le.Uint32(got[4:]) != ^uint32(0) || le.Uint64(got[40:]) != 0x6030 {
			t.Errorf("user auditinfo_addr = %x", got)
		}
		// Non-root user after setuid to another uid still keeps login session auid
		p.uid = 241
		if x0, carry, _ := p.trap(ga, buf, 48); carry || x0 != 0 {
			t.Fatalf("setuid login getaudit_addr = carry:%v x0:%d", carry, x0)
		}
		got = p.read(buf, 48)
		if le.Uint32(got[0:]) != p.m.user.uid || le.Uint64(got[40:]) != 0x6030 {
			t.Errorf("setuid login auditinfo_addr = %x, want login auid %d flags 0x6030", got, p.m.user.uid)
		}
		// --root guest (root in the login session) is told the masks as they are
		p.uid = 0
		if x0, carry, _ := p.trap(ga, buf, 48); carry || x0 != 0 {
			t.Fatalf("root login getaudit_addr = carry:%v x0:%d", carry, x0)
		}
		got = p.read(buf, 48)
		if le.Uint32(got[0:]) != p.m.user.uid || le.Uint32(got[4:]) != 0 || le.Uint32(got[8:]) != 0 || le.Uint32(got[36:]) != loginSession {
			t.Errorf("root login auditinfo_addr = %x", got)
		}

		// LaunchDaemon in launchd's initial system session (root): ai_auid=-1, ai_mask={0,0}, ai_flags=1 (AU_SESSION_FLAG_IS_INITIAL)
		p.systemAudit = true
		p.uid = 0
		if x0, carry, _ := p.trap(ga, buf, 48); carry || x0 != 0 {
			t.Fatalf("root daemon getaudit_addr = carry:%v x0:%d", carry, x0)
		}
		got = p.read(buf, 48)
		if le.Uint32(got[0:]) != ^uint32(0) || le.Uint32(got[4:]) != 0 || le.Uint32(got[8:]) != 0 || le.Uint32(got[36:]) != auditSession || le.Uint64(got[40:]) != 1 {
			t.Errorf("root daemon auditinfo_addr = %x", got)
		}

		// Non-root LaunchDaemon (e.g. _distnote uid=241): ai_auid=-1, ai_mask={~0,~0}, ai_flags=1
		p.uid = 241
		if x0, carry, _ := p.trap(ga, buf, 48); carry || x0 != 0 {
			t.Fatalf("non-root daemon getaudit_addr = carry:%v x0:%d", carry, x0)
		}
		got = p.read(buf, 48)
		if le.Uint32(got[0:]) != ^uint32(0) || le.Uint32(got[4:]) != ^uint32(0) || le.Uint32(got[8:]) != ^uint32(0) || le.Uint64(got[40:]) != 1 {
			t.Errorf("non-root daemon auditinfo_addr = %x", got)
		}

		// NULL buffer: len 0 succeeds, len 48 faults
		if x0, carry, _ := p.trap(ga, 0, 0); carry || x0 != 0 {
			t.Errorf("getaudit_addr(NULL, 0) = carry:%v x0:%d, want 0", carry, x0)
		}
		if x0, carry, _ := p.trap(ga, 0, 48); !carry || x0 != eFAULT {
			t.Errorf("getaudit_addr(NULL, 48) = carry:%v x0:%d, want EFAULT", carry, x0)
		}

		// iOS -> ENOSYS
		p.cache.Platform = dyldcache.IOS
		if x0, carry, _ := p.trap(ga, buf, 48); !carry || x0 != eNOSYS {
			t.Errorf("iOS getaudit_addr = carry:%v x0:%d, want ENOSYS", carry, x0)
		}
	})
}

func TestLaunchdRoutine401PlistTypesAndPasswdFallback(t *testing.T) {
	// Unmarshal a real XML LaunchEvents plist using howett.net/plist (which produces uint64 for
	// non-negative <integer> and time.Time for <date>) and verify XPC wire types match Apple's
	// xpc_create_from_plist (int64, double, date, bool, string, data, array).
	const xmlPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>Label</key><string>com.apple.secd</string>
	<key>ProgramArguments</key><array><string>/usr/libexec/secd</string></array>
	<key>LaunchEvents</key><dict>
		<key>com.apple.xpc.activity</key><dict>
			<key>com.apple.securityd.daily</key><dict>
				<key>Priority</key><string>Utility</string>
				<key>Interval</key><integer>86400</integer>
				<key>Skew</key><integer>-7</integer>
				<key>Ratio</key><real>1.5</real>
				<key>Active</key><true/>
				<key>When</key><date>2025-01-02T03:04:05Z</date>
				<key>Blob</key><data>AQID</data>
				<key>Groups</key><array><string>privacy</string></array>
			</dict>
		</dict>
	</dict>
</dict></plist>`
	var decoded map[string]any
	if _, err := plist.Unmarshal([]byte(xmlPlist), &decoded); err != nil {
		t.Fatalf("plist.Unmarshal: %v", err)
	}
	job, err := parseLaunchdJob(decoded, false, plistEnv{})
	if err != nil {
		t.Fatalf("parseLaunchdJob: %v", err)
	}

	// Verify routine 401 (xpc_copy_event) through Machine.launchd.
	p := newProcess(t)
	onMain(func() {
		call401 := func(stream, name string) (*xpcDictionary, bool) {
			replyPort := p.newReceive()
			req := (&xpcDictionary{}).set("stream", stream).set("name", name)
			payload, _ := xpcEncode(req)
			msg := message{
				bits:   makeSendOnce << 8,
				remote: bootstrapPort,
				local:  replyPort.name,
				id:     0x40000000 | routineEventCopy,
			}
			raw := append(header(0, 0, bootstrapPort, 0), payload...)
			if !p.m.launchd(p, msg, raw) {
				return nil, false
			}
			if len(replyPort.queue) != 1 {
				t.Fatalf("expected 1 reply message, got %d", len(replyPort.queue))
			}
			answer := replyPort.queue[0]
			ports, body, _ := xpcBody(le.Uint32(answer.data), answer.data)
			out, err := xpcDecode(body, ports)
			if err != nil {
				t.Fatalf("xpcDecode reply: %v", err)
			}
			return out, true
		}

		// Non-demanded process -> error 113
		if rep, ok := call401("com.apple.xpc.activity", "daily"); !ok || rep.uint("error") != 113 {
			t.Errorf("non-demanded 401 = %v (ok=%v), want error 113", rep, ok)
		}

		// Demanded daemon with LaunchEvents parsed from real XML plist
		p.demanded = true
		p.plist = &Job{Label: job.Label, events: job.LaunchEvents}
		repFound, ok := call401("com.apple.xpc.activity", "com.apple.securityd.daily")
		if !ok || repFound.uint("error") != 0 {
			t.Fatalf("demanded 401 (found) = %v (ok=%v)", repFound, ok)
		}
		ev, ok := repFound.values["event"].(*xpcDictionary)
		if !ok {
			t.Fatalf("demanded 401 event = %#v, want *xpcDictionary", repFound.values["event"])
		}
		// Crucial: Interval must be int64 (XPC_TYPE_INT64), NOT uint64!
		if v, ok := ev.values["Interval"].(int64); !ok || v != 86400 {
			t.Errorf("Interval = %T(%v), want int64(86400)", ev.values["Interval"], ev.values["Interval"])
		}
		if v, ok := ev.values["Skew"].(int64); !ok || v != -7 {
			t.Errorf("Skew = %T(%v), want int64(-7)", ev.values["Skew"], ev.values["Skew"])
		}
		if v, ok := ev.values["Ratio"].(float64); !ok || math.Abs(v-1.5) > 1e-9 {
			t.Errorf("Ratio = %T(%v), want float64(1.5)", ev.values["Ratio"], ev.values["Ratio"])
		}
		if v, ok := ev.values["When"].(xpcDateValue); !ok || int64(v) != 1735787045000000000 {
			t.Errorf("When = %T(%v), want xpcDateValue(1735787045000000000)", ev.values["When"], ev.values["When"])
		}
		if v, ok := ev.values["Blob"].([]byte); !ok || !bytes.Equal(v, []byte{1, 2, 3}) {
			t.Errorf("Blob = %#v, want [1 2 3]", ev.values["Blob"])
		}
		if arr, ok := ev.values["Groups"].([]any); !ok || !slices.Equal(arr, []any{"privacy"}) {
			t.Errorf("Groups = %#v, want [privacy]", ev.values["Groups"])
		}
		// Absent name or stream -> error 3 (ESRCH)
		if rep, ok := call401("com.apple.xpc.activity", "com.apple.missing"); !ok || rep.uint("error") != noSuchService {
			t.Errorf("demanded 401 (absent name) = %v (ok=%v), want error %d", rep, ok, noSuchService)
		}
		if rep, ok := call401("com.apple.missing.stream", "x"); !ok || rep.uint("error") != noSuchService {
			t.Errorf("demanded 401 (absent stream) = %v (ok=%v), want error %d", rep, ok, noSuchService)
		}

		// Non-dict stream, non-dict entry, and unsupported value type must call p.unimplemented
		p.survey = true
		for _, tc := range []struct {
			name   string
			events map[string]any
		}{
			{"non-dict stream", map[string]any{"s": "not-a-dict"}},
			{"non-dict entry", map[string]any{"s": map[string]any{"n": "not-a-dict"}}},
			{"unsupported value", map[string]any{"s": map[string]any{"n": map[string]any{"k": uint64(math.MaxUint64)}}}},
		} {
			p.missing = nil
			p.plist = &Job{Label: "com.example.bad", events: tc.events}
			if _, ok := call401("s", "n"); ok || len(p.missing) == 0 {
				t.Errorf("401 %s: ok=%v missing=%d, want false + unimplemented", tc.name, ok, len(p.missing))
			}
		}
		p.survey = false
	})

	// Verify loadPasswd falls back to /System/Library/Templates/Data/private/etc/passwd on SSV macOS.
	users, err := loadPasswd(func(path string) ([]byte, bool, error) {
		if path == "/System/Library/Templates/Data/private/etc/passwd" {
			return []byte("# comment\n_distnote:*:241:241:DistNote:/var/empty:/usr/bin/false\n"), true, nil
		}
		return nil, false, nil
	})
	if err != nil {
		t.Fatalf("loadPasswd fallback: %v", err)
	}
	if got := users["_distnote"]; got != (Owner{241, 241}) {
		t.Errorf("loadPasswd _distnote = %+v, want {241 241}", got)
	}
}

// TestLaunchdRoutine400SetEvent holds xpc_set_event (routine 400) to what was measured on macOS
// 27.2.1: refused (113) of a process launchd did not start; of a job, kept with a token of 0
// where nothing publishes the stream, read back by xpc_copy_event (401), and taken away by an
// event of none.
func TestLaunchdRoutine400SetEvent(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		call := func(routine uint64, req *xpcDictionary) (*xpcDictionary, bool) {
			replyPort := p.newReceive()
			payload, _ := xpcEncode(req)
			msg := message{bits: makeSendOnce << 8, remote: bootstrapPort, local: replyPort.name, id: 0x40000000 | uint32(routine)}
			if !p.m.launchd(p, msg, append(header(0, 0, bootstrapPort, 0), payload...)) {
				return nil, false
			}
			answer := replyPort.queue[0]
			ports, body, _ := xpcBody(le.Uint32(answer.data), answer.data)
			out, err := xpcDecode(body, ports)
			if err != nil {
				t.Fatalf("xpcDecode reply: %v", err)
			}
			return out, true
		}
		set := func(stream, name string, event *xpcDictionary) (*xpcDictionary, bool) {
			req := (&xpcDictionary{}).set("stream", stream).set("name", name).set("flags", uint64(0))
			if event != nil {
				req.set("descriptor", event)
			}
			return call(routineEventSet, req)
		}
		copyEvent := func(stream, name string) (*xpcDictionary, bool) {
			return call(routineEventCopy, (&xpcDictionary{}).set("stream", stream).set("name", name))
		}
		event := (&xpcDictionary{}).set("_SequenceNumber", uint64(1)).set("PostInstall", true)

		if rep, ok := set("com.apple.xpc.activity", "com.example.postinstall", event); !ok || rep.uint("error") != 113 {
			t.Errorf("400 by a process launchd did not start = %v (ok=%v), want error 113", rep, ok)
		}

		p.demanded, p.plist = true, &Job{Label: "com.example.job"}
		rep, ok := set("com.apple.xpc.activity", "com.example.postinstall", event)
		if token, has := rep.values["token"].(uint64); !ok || !has || token != 0 || rep.uint("error") != 0 {
			t.Fatalf("400 by a job = %v (ok=%v), want token 0", rep, ok)
		}
		rep, ok = copyEvent("com.apple.xpc.activity", "com.example.postinstall")
		got, isDictionary := rep.values["event"].(*xpcDictionary)
		if !ok || !isDictionary || got.uint("_SequenceNumber") != 1 || !got.bool("PostInstall") {
			t.Errorf("401 after 400 = %v (ok=%v), want the event set", rep, ok)
		}
		if rep, ok := set("com.apple.xpc.activity", "com.example.postinstall", nil); !ok || rep.uint("error") != 0 {
			t.Errorf("400 of none = %v (ok=%v), want token 0", rep, ok)
		}
		if rep, ok := copyEvent("com.apple.xpc.activity", "com.example.postinstall"); !ok || rep.uint("error") != noSuchService {
			t.Errorf("401 after the event was taken away = %v (ok=%v), want error %d", rep, ok, noSuchService)
		}

		p.survey = true
		withFlags := (&xpcDictionary{}).set("stream", "s").set("name", "n").set("flags", uint64(1)).set("descriptor", event)
		if _, ok := call(routineEventSet, withFlags); ok || len(p.missing) == 0 {
			t.Errorf("400 with flags: ok=%v missing=%d, want false + unimplemented", ok, len(p.missing))
		}
		p.survey = false
	})
}

// TestPersonaByAuditToken holds persona request 10 (kpersona_pidinfo_audit_token) to what was
// measured on macOS 27.2.1 (tests/kernel/system/personatoken.c), and to stopping on iOS.
func TestPersonaByAuditToken(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.cache.Platform = dyldcache.MacOS
		persona := number(t, "persona")
		const info, token, idlen = dataAddr + 0x100, dataAddr + 0x300, dataAddr + 0x400
		p.write(idlen, le64(8))
		ask := func(pid, version uint32, at uint64) (uint64, bool) {
			p.write(token, append(make([]byte, 20), le32(pid, 0, version)...))
			x0, carry, _ := p.trap(persona, 10, 0, info, at, idlen, 0)
			return x0, carry
		}
		p.uid = p.m.user.uid
		for _, tc := range []struct {
			what         string
			pid, version uint32
			at           uint64
			want         uint64
		}{
			{"itself", p.pid, p.version, token, eSRCH},
			{"itself, of another execution", p.pid, p.version + 1, token, ePERM},
			{"launchd", 1, 1, token, ePERM},
			{"no token", p.pid, p.version, 0, eFAULT},
		} {
			if x0, carry := ask(tc.pid, tc.version, tc.at); !carry || x0 != tc.want {
				t.Errorf("as a user, of %s: carry:%v x0:%d, want %d", tc.what, carry, x0, tc.want)
			}
		}
		p.uid = 0
		if x0, carry := ask(1, 1, token); !carry || x0 != eSRCH {
			t.Errorf("as root, of launchd: carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// On iOS, a system persona of the version asked for, and nothing past it.
		p.cache.Platform = dyldcache.IOS
		for _, version := range []uint32{1, 2} {
			p.write(info, append(le32(version), make([]byte, 400)...))
			p.write(info+344, le32(0xAAAAAAAA)) // v2's uid, past what v1 has
			if x0, carry := ask(p.pid, p.version, token); carry || x0 != 0 {
				t.Fatalf("on iOS, version %d: carry:%v x0:%d, want 0", version, carry, x0)
			}
			got := p.read(info, 352)
			if le.Uint32(got) != version || le.Uint32(got[8:]) != 4 || string(got[88:94]) != "system" {
				t.Errorf("on iOS, version %d: version %d, type %d, name %q", version, le.Uint32(got), le.Uint32(got[8:]), got[88:94])
			}
			if kept := le.Uint32(got[344:]) == 0xAAAAAAAA; kept != (version == 1) {
				t.Errorf("on iOS, version %d: the 4 bytes after the first 344 kept: %v", version, kept)
			}
		}
		p.write(info, le32(3))
		if x0, carry := ask(p.pid, p.version, token); !carry || x0 != eINVAL {
			t.Errorf("on iOS, version 3: carry:%v x0:%d, want EINVAL", carry, x0)
		}
	})
}

// The user's domain is of the audit session the login window is in as it moves to it: what
// launchd starts there afterwards is in that session, what of the user's ran before keeps its
// own, and the system's daemons stay in launchd's (see loggedInAt).
func TestLoginGivesTheUsersDomainTheLoginWindowsAuditSession(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		p.systemAudit, p.auditAsid = false, 0
		if got := p.auditSessionOf(); got != loginSession {
			t.Fatalf("a user's program before a login is in session %d, want %d", got, loginSession)
		}
		const made = loginSession + 1
		m.loggedInAt(&Process{m: m, auditAsid: made})
		if got := p.auditSessionOf(); got != loginSession {
			t.Errorf("a user's program from before the login is in session %d, want the %d it was in", got, loginSession)
		}
		if got := (&Process{m: m}).auditSessionOf(); got != made {
			t.Errorf("an agent started after the login is in session %d, want the login window's %d", got, made)
		}
		if got := (&Process{m: m, systemAudit: true}).auditSessionOf(); got != auditSession {
			t.Errorf("a daemon after the login is in session %d, want launchd's %d", got, auditSession)
		}
	})
}

// launchd says of a service bundle's process what it was measured to say of ViewBridgeAuxiliary's
// and of an application's own (routine 712, macOS 27.2): see serviceBundleAttrs.
func TestServiceBundleAttrs(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const program = "/System/Library/PrivateFrameworks/ViewBridge.framework/Versions/A/XPCServices/ViewBridgeAuxiliary.xpc/Contents/MacOS/ViewBridgeAuxiliary"
		job := &launchdJob{Label: "com.apple.ViewBridgeAuxiliary", Program: program, MachServices: map[string]any{"com.apple.ViewBridgeAuxiliary": true}, agent: true, xpcService: true}
		attrs, why := p.m.serviceBundleAttrs(job, p)
		if attrs == nil {
			t.Fatalf("no attributes: %s", why)
		}
		if n := len(attrs.keys); n != 15 {
			t.Errorf("%d keys, want the 15 measured: %v", n, attrs.keys)
		}
		for key, want := range map[string]any{
			"label": "com.apple.ViewBridgeAuxiliary", "bundle-id": "com.apple.ViewBridgeAuxiliary", "program": program,
			"path": program[:len(program)-len("/Contents/MacOS/ViewBridgeAuxiliary")], "version": "1.0.0",
			"process-type": uint64(1536), "service-type": uint64(5), "jp-priority": int64(40), "XPCExtensionPID": int64(p.pid),
			"extension": false, "XPCExtensionXPCBundle": true, "run-at-load": false, "keep-alive": false, "enable-transactions": true,
		} {
			if got := attrs.valueOrNil(key); got != want {
				t.Errorf("%s = %v, want %v", key, got, want)
			}
		}
		job.bundleVersion = "371.8"
		if attrs, _ = p.m.serviceBundleAttrs(job, p); attrs.valueOrNil("version") != "371.8" {
			t.Errorf("version = %v, want the bundle's", attrs.valueOrNil("version"))
		}
		job.service = map[string]any{"RunLoopType": "_NSApplicationMain"}
		if attrs, _ = p.m.serviceBundleAttrs(job, p); attrs.valueOrNil("process-type") != uint64(256) {
			t.Errorf("process-type = %v of an application's run loop, want 256", attrs.valueOrNil("process-type"))
		}
		// An application's own, started for Finder, whose plist says its identifier.
		job.application, job.service = true, map[string]any{"ServiceType": "Application"}
		if attrs, _ = p.m.serviceBundleAttrs(job, p); attrs != nil {
			t.Errorf("an application's own service bundle started for no application is said, unmeasured")
		}
		finder := &Process{pid: 361, plist: &Job{plist: &launchdJob{Label: "com.apple.Finder", raw: map[string]any{"CFBundleIdentifier": "com.apple.finder"}}}}
		p.appClient = finder
		attrs, why = p.m.serviceBundleAttrs(job, p)
		if attrs == nil {
			t.Fatalf("no attributes of an application's own: %s", why)
		}
		if n := len(attrs.keys); n != 17 {
			t.Errorf("%d keys, want the 17 measured: %v", n, attrs.keys)
		}
		if attrs.valueOrNil("XPCExtensionHostPID") != int64(361) || attrs.valueOrNil("XPCExtensionHostBundleIdentifier") != "com.apple.finder" || attrs.valueOrNil("process-type") != uint64(1536) {
			t.Errorf("host %v %v, process-type %v, want Finder's and 1536", attrs.valueOrNil("XPCExtensionHostPID"), attrs.valueOrNil("XPCExtensionHostBundleIdentifier"), attrs.valueOrNil("process-type"))
		}
		finder.plist.plist.raw = map[string]any{} // the Dock's says none
		if attrs, _ = p.m.serviceBundleAttrs(job, p); attrs.valueOrNil("XPCExtensionHostBundleIdentifier") != nil {
			t.Errorf("a host whose job says no identifier is given one")
		}
		// An instance, of a bundle that tells RunningBoard not to freeze it: as of Metal's compiler
		// service's, no version but the instance, and an endpoint that needs no activation.
		job.service["_AdditionalProperties"] = map[string]any{"RunningBoard": map[string]any{"DisableFreezing": true}}
		p.appInstance = " 07136f6cb0134956851abd0c9a1fe47c"
		attrs, why = p.m.serviceBundleAttrs(job, p)
		if attrs == nil {
			t.Fatalf("no attributes of an instance: %s", why)
		}
		endpoints, _ := attrs.valueOrNil("XPCServiceEndpoints").([]any)
		endpoint, _ := endpoints[0].(*xpcDictionary)
		more, _ := attrs.valueOrNil("additional-properties").(*xpcDictionary)
		if attrs.valueOrNil("version") != nil || attrs.valueOrNil("instance") != (xpcUUIDValue{0x07, 0x13, 0x6f, 0x6c, 0xb0, 0x13, 0x49, 0x56, 0x85, 0x1a, 0xbd, 0x0c, 0x9a, 0x1f, 0xe4, 0x7c}) ||
			endpoint.valueOrNil("XPCServiceEndpointNeedsActivation") != false || more == nil || len(attrs.keys) != 17 { // 18 with the host's identifier
			t.Errorf("an instance: %v", attrs)
		}
		p.appClient, p.appInstance = nil, ""
	})
}

// A job's bundle identifier, as launchd says it of a coalition's leader (routine 829) and of an
// application's service bundle's host (712), measured natively (macOS 27.2) of each kind.
func TestJobBundleID(t *testing.T) {
	submitted := (&xpcDictionary{}).set("CFBundleIdentifier", "com.apple.systempreferences")
	for _, c := range []struct {
		job  *launchdJob
		want string
	}{
		{&launchdJob{Label: "com.apple.Finder", raw: map[string]any{"CFBundleIdentifier": "com.apple.finder"}}, "com.apple.finder"},
		{&launchdJob{Label: "com.apple.Dock.agent", raw: map[string]any{}}, ""},
		{&launchdJob{Label: "com.apple.ViewBridgeAuxiliary", xpcService: true}, "com.apple.ViewBridgeAuxiliary"},
		{&launchdJob{Label: "application.com.apple.systempreferences.1.2", submitted: submitted}, "com.apple.systempreferences"},
	} {
		if got := jobBundleID(&Process{plist: &Job{plist: c.job}}); got != c.want {
			t.Errorf("%s: %q, want %q", c.job.Label, got, c.want)
		}
	}
	if got := jobBundleID(&Process{}); got != "" {
		t.Errorf("a process of no job: %q", got)
	}
}

// An XML property list with a control character in its text is read as Apple's parser reads
// it, but for the character (see writtenPlist).
func TestWrittenPlistWithAControlCharacter(t *testing.T) {
	data := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>a</key><string>\x03\xc2\xa9 b</string></dict></plist>")
	var m map[string]any
	if _, err := plist.Unmarshal(writtenPlist(data), &m); err != nil || m["a"] != "\u00a9 b" {
		t.Fatalf("read %q, %v", m["a"], err)
	}
	binary := []byte("bplist00\x03")
	if got := writtenPlist(binary); !bytes.Equal(got, binary) {
		t.Fatalf("a binary list was changed: %q", got)
	}
}

// launchd gives an extension's endpoints' ports to the one entitled to manage jobs as its
// manager, and to no other (see extensionAttrs).
func TestExtensionEndpointPortsAreTheManagers(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		host, manager, other := &Process{m: m, pid: 700}, &Process{m: m, pid: 701}, &Process{m: m, pid: 702}
		manager.entitlements = "<plist><dict><key>com.apple.private.xpc.launchd.job-manager</key><string>com.apple.runningboard</string></dict></plist>"
		other.entitlements = "<plist><dict><key>com.apple.private.xpc.launchd.job-manager</key><string>com.apple.other</string></dict></plist>"
		host.appServices = map[string]*service{"com.example.ext": {demanded: true}}
		job := &launchdJob{Label: "com.example.ext", Program: "/x.appex/Contents/MacOS/x", path: "/x.appex", MachServices: map[string]any{"com.example.ext": true},
			ext: &extensionBundle{more: &xpcDictionary{}, version: "1"}}
		p.plist = &Job{plist: job}
		m.extensionProcs = map[*Process]*extensionJob{p: {host: host, proc: p}}
		port := func(asker *Process) (xpcPort, bool) {
			attrs, why := m.extensionAttrs(p, asker)
			if attrs == nil {
				t.Fatalf("no attributes: %s", why)
			}
			endpoints := attrs.valueOrNil("XPCServiceEndpoints").([]any)
			if len(endpoints) != 1 {
				t.Fatalf("%d endpoints", len(endpoints))
			}
			got, ok := endpoints[0].(*xpcDictionary).valueOrNil("XPCServiceEndpointPort").(xpcPort)
			return got, ok
		}
		job.ext.version = ""
		if attrs, _ := m.extensionAttrs(p, nil); attrs == nil || attrs.string("version") != "1.0.0" {
			t.Errorf("an extension whose bundle says no version is said to be of %v, not 1.0.0", attrs)
		}
		job.ext.version = "1"
		for _, asker := range []*Process{nil, other} {
			if _, ok := port(asker); ok {
				t.Errorf("a port was given to one that is not the manager")
			}
		}
		got, ok := port(manager)
		if !ok || got.kind != xpcSend || got.name == 0 || host.appServices["com.example.ext"].port == nil {
			t.Errorf("the manager got %v, %v", got, ok)
		}
	})
}
