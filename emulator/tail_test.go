package emulator

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestProcInfoKernMsgBuf(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		procInfo := number(t, "proc_info")
		if x0, carry, _ := p.trap(procInfo, 4, 0, 0, 0, dataAddr, 64); !carry || x0 != ePERM {
			t.Errorf("non-root proc_info call 4 = carry:%v x0:%d, want EPERM", carry, x0)
		}
		p.uid = 0
		p.survey = true
		p.missing = nil
		if x0, carry, _ := p.trap(procInfo, 4, 0, 0, 0, dataAddr, 64); !carry || x0 != eNOSYS {
			t.Errorf("root proc_info call 4 = carry:%v x0:%d, want ENOSYS", carry, x0)
		}
		if len(p.missing) == 0 {
			t.Errorf("expected root proc_info call 4 to record unimplemented")
		}
	})
}

func TestSandboxForbiddenTCCManage(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const policyAddr, resAddr, opAddr, argsAddr = dataAddr + 0x20, dataAddr + 0x40, dataAddr + 0x80, dataAddr + 0x100
		p.write(policyAddr, append([]byte("Sandbox"), 0))
		p.write(opAddr, append([]byte("forbidden-tcc-manage"), 0))
		p.write(resAddr, le64(0xaaaa))
		args := slices.Concat(le64(resAddr, uint64(p.pid), opAddr, 0, 0, 0))
		p.write(argsAddr, args)
		if x0, carry, _ := p.trap(number(t, "__mac_syscall"), policyAddr, 2, argsAddr); carry || x0 != 0 {
			t.Fatalf("__mac_syscall(Sandbox 2, forbidden-tcc-manage) = carry:%v x0:%d, want 0", carry, x0)
		}
		if got := p.u64(resAddr); got != 0 {
			t.Errorf("sandboxCheck result = %#x, want 0", got)
		}
	})
}

func TestDarwinPriority(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		q := siblingProcess(t, p, 501)
		getp, setp := number(t, "getpriority"), number(t, "setpriority")

		// PRIO_DARWIN_THREAD: who != 0 is EINVAL
		if x0, carry, _ := p.trap(getp, prioDarwinThread, uint64(p.pid)); !carry || x0 != eINVAL {
			t.Errorf("getpriority(THREAD, self) = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		if x0, carry, _ := p.trap(setp, prioDarwinThread, uint64(p.pid), prioDarwinBG); !carry || x0 != eINVAL {
			t.Errorf("setpriority(THREAD, self, BG) = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		if x0, carry, _ := p.trap(setp, prioDarwinThread, 0, prioDarwinBG); carry || x0 != 0 {
			t.Errorf("setpriority(THREAD, 0, BG) = carry:%v x0:%d", carry, x0)
		}
		if x0, carry, _ := p.trap(getp, prioDarwinThread, 0); carry || x0 != 1 {
			t.Errorf("thread BG after set = carry:%v x0:%d, want 1", carry, x0)
		}
		// NONUI on THREAD clears BG
		if x0, carry, _ := p.trap(setp, prioDarwinThread, 0, 0x1001); carry || x0 != 0 {
			t.Errorf("setpriority(THREAD, 0, NONUI) = carry:%v x0:%d", carry, x0)
		}
		if x0, carry, _ := p.trap(getp, prioDarwinThread, 0); carry || x0 != 0 {
			t.Errorf("thread BG after NONUI = carry:%v x0:%d, want 0", carry, x0)
		}

		// PRIO_DARWIN_PROCESS: NONUI is ignored (preserves BG)
		if x0, carry, _ := p.trap(setp, prioDarwinProcess, 0, prioDarwinBG); carry || x0 != 0 {
			t.Errorf("setpriority(PROCESS, 0, BG) = carry:%v x0:%d", carry, x0)
		}
		if x0, carry, _ := p.trap(setp, prioDarwinProcess, 0, 0x1001); carry || x0 != 0 {
			t.Errorf("setpriority(PROCESS, 0, NONUI) = carry:%v x0:%d", carry, x0)
		}
		if x0, carry, _ := p.trap(getp, prioDarwinProcess, uint64(p.pid)); carry || x0 != 1 {
			t.Errorf("getpriority(PROCESS, self) after NONUI = carry:%v x0:%d, want 1", carry, x0)
		}

		// Cross-process internal vs external (XNU kern_resource.c:1206-1208):
		// p sets external BG on q -> q's self getpriority is 0, q's cross-process getpriority is 1.
		if x0, carry, _ := p.trap(setp, prioDarwinProcess, uint64(q.pid), prioDarwinBG); carry || x0 != 0 {
			t.Fatalf("p setpriority(PROCESS, q, BG) = carry:%v x0:%d", carry, x0)
		}
		if x0, carry, _ := q.trap(getp, prioDarwinProcess, 0); carry || x0 != 0 {
			t.Errorf("q getpriority(PROCESS, 0) = carry:%v x0:%d, want 0", carry, x0)
		}
		if x0, carry, _ := q.trap(getp, prioDarwinProcess, uint64(p.pid)); carry || x0 != 1 {
			t.Errorf("q getpriority(PROCESS, p) = carry:%v x0:%d, want 1", carry, x0)
		}

		// Permission & missing pid
		if x0, carry, _ := p.trap(getp, prioDarwinProcess, launchdPID); !carry || x0 != ePERM {
			t.Errorf("getpriority(PROCESS, launchd) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry, _ := p.trap(getp, prioDarwinProcess, 999999); !carry || x0 != eSRCH {
			t.Errorf("getpriority(PROCESS, missing) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// PRIO_DARWIN_GPU, _GAME_MODE and _CARPLAY_MODE: a user without the entitlement is
		// refused; setting the GPU of who 0 is EINVAL; root may ask, which stops.
		for _, kind := range []uint64{prioDarwinGPU, prioDarwinGame, prioDarwinCarPlay} {
			if x0, carry, _ := p.trap(getp, kind, 0); !carry || x0 != ePERM {
				t.Errorf("getpriority(%d, 0) = carry:%v x0:%d, want EPERM", kind, carry, x0)
			}
			if x0, carry, _ := p.trap(setp, kind, launchdPID, 1); !carry || x0 != ePERM {
				t.Errorf("setpriority(%d, launchd) = carry:%v x0:%d, want EPERM", kind, carry, x0)
			}
			if x0, carry, _ := p.trap(getp, kind, 999999); !carry || x0 != eSRCH {
				t.Errorf("getpriority(%d, missing) = carry:%v x0:%d, want ESRCH", kind, carry, x0)
			}
		}
		if x0, carry, _ := p.trap(setp, prioDarwinGPU, 0, 1); !carry || x0 != eINVAL {
			t.Errorf("setpriority(GPU, 0) = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		p.survey = true
		p.missing = nil
		uid := p.uid
		p.uid = 0
		if x0, carry, _ := p.trap(getp, prioDarwinGame, 0); !carry || x0 != eNOSYS || len(p.missing) == 0 {
			t.Errorf("getpriority(GAME_MODE, 0) as root = carry:%v x0:%d missing=%d, want ENOSYS + missing", carry, x0, len(p.missing))
		}
		p.uid = uid
		// A Darwin kind with no handler (past PRIO_DARWIN_CARPLAY_MODE, 8) still stops.
		p.missing = nil
		if x0, carry, _ := p.trap(getp, 9, 0); !carry || x0 != eNOSYS || len(p.missing) == 0 {
			t.Errorf("getpriority(9, 0) = carry:%v x0:%d missing=%d, want ENOSYS + missing", carry, x0, len(p.missing))
		}
	})
}

func TestCsopsPIDOffsetSetStatusAndAuditToken(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		p.signed = true
		p.platform = true
		p.textOff = 0x4000
		csopsNum := number(t, "csops")
		csopsTokNum := number(t, "csops_audittoken")

		const buf = dataAddr + 0x80
		const tokAddr = dataAddr + 0xc0
		// CS_OPS_PIDOFFSET ignores size (0, 4, 8) and writes 8-byte textOff
		for _, sz := range []uint64{0, 4, 8} {
			p.write(buf, le64(0xdeadbeef))
			if x0, carry, _ := p.trap(csopsNum, 0, csOpsPIDOffset, buf, sz); carry || x0 != 0 {
				t.Errorf("csops(PIDOFFSET, size=%d) = carry:%v x0:%d", sz, carry, x0)
			}
			if got := p.u64(buf); got != 0x4000 {
				t.Errorf("csops(PIDOFFSET, size=%d) wrote %#x, want 0x4000", sz, got)
			}
		}
		if x0, carry, _ := p.trap(csopsNum, 0, csOpsPIDOffset, 0, 8); !carry || x0 != eFAULT {
			t.Errorf("csops(PIDOFFSET, NULL) = carry:%v x0:%d, want EFAULT", carry, x0)
		}

		// CS_OPS_SET_STATUS: non-root non-self checks EPERM BEFORE pid lookup (999999 -> EPERM, not ESRCH)
		if x0, carry, _ := p.trap(csopsNum, 999999, csOpsSetStatus, buf, 4); !carry || x0 != ePERM {
			t.Errorf("csops(999999, SET_STATUS) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry, _ := p.trap(csopsNum, launchdPID, csOpsSetStatus, buf, 4); !carry || x0 != ePERM {
			t.Errorf("csops(launchd, SET_STATUS) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry, _ := p.trap(csopsNum, 0, csOpsSetStatus, buf, 2); !carry || x0 != eRANGE {
			t.Errorf("csops(SET_STATUS, size=2) = carry:%v x0:%d, want ERANGE", carry, x0)
		}
		// Root on launchd stops as unimplemented
		p.uid = 0
		p.survey = true
		p.missing = nil
		if x0, carry, _ := p.trap(csopsNum, launchdPID, csOpsSetStatus, buf, 4); !carry || x0 != eNOSYS || len(p.missing) == 0 {
			t.Errorf("root csops(launchd, SET_STATUS) = carry:%v x0:%d missing=%d, want ENOSYS", carry, x0, len(p.missing))
		}
		p.uid = 501
		p.survey = false

		// csops_audittoken validates pid & version
		p.write(tokAddr, le32(0, 0, 0, 0, 0, p.pid, 0, p.version+99))
		if x0, carry, _ := p.trap(csopsTokNum, 0, csOpsStatus, buf, 4, tokAddr); !carry || x0 != eSRCH {
			t.Errorf("csops_audittoken(bad version) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		p.write(tokAddr, le32(0, 0, 0, 0, 0, p.pid, 0, p.version))
		if x0, carry, _ := p.trap(csopsTokNum, 0, csOpsStatus, buf, 4, tokAddr); carry || x0 != 0 {
			t.Errorf("csops_audittoken(valid) = carry:%v x0:%d, want 0", carry, x0)
		}

		// Unsigned process on macOS -> unimplemented + EINVAL
		p.cache.Platform = dyldcache.MacOS
		p.signed = false
		p.platform = false
		p.survey = true
		p.missing = nil
		p.write(buf, le32(0x100))
		if x0, carry, _ := p.trap(csopsNum, 0, csOpsSetStatus, buf, 4); !carry || x0 != eINVAL || len(p.missing) == 0 {
			t.Errorf("unsigned csops(SET_STATUS) = carry:%v x0:%d missing=%d, want EINVAL + missing", carry, x0, len(p.missing))
		}
		p.survey = false
		p.signed = true
		p.platform = true

		// Valid SET_STATUS masks to settable bits and CS_EXEC_SET_* translates on exec/spawn
		p.write(buf, le32(0x1000|0x2000|0x700000|0x10000000))
		if x0, carry, _ := p.trap(csopsNum, 0, csOpsSetStatus, buf, 4); carry || x0 != 0 {
			t.Fatalf("csops(SET_STATUS) = carry:%v x0:%d", carry, x0)
		}
		if p.extraCSFlags != 0x703000 {
			t.Errorf("extraCSFlags = %#x, want 0x703000", p.extraCSFlags)
		}
		if got := execInheritedCSFlags(p.extraCSFlags); got != 0x1300 {
			t.Errorf("execInheritedCSFlags(%#x) = %#x, want 0x1300 (CS_HARD|CS_KILL|CS_ENFORCEMENT)", p.extraCSFlags, got)
		}
	})
}

func TestQuarantine84And87(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		macSys := number(t, "__mac_syscall")
		const policyAddr, idStrAddr, argsAddr, q87Addr = dataAddr + 0x40, dataAddr + 0x60, dataAddr + 0x100, dataAddr + 0x180
		const idBuf, dataBuf, trackBuf = dataAddr + 0x200, dataAddr + 0x380, dataAddr + 0x400
		p.write(policyAddr, append([]byte("Quarantine"), 0))

		// Missing pointers -> EINVAL
		p.write(argsAddr, make([]byte, 64))
		if x0, carry, _ := p.trap(macSys, policyAddr, 84, argsAddr); !carry || x0 != eINVAL {
			t.Errorf("Quarantine 84 (null ptrs) = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		// Unmapped idBuf while unquarantined -> succeeds with 0 (no write attempted)
		p.write(argsAddr, le64(99, 1, 99, dataBuf, 99, trackBuf, 99, 0))
		if x0, carry, _ := p.trap(macSys, policyAddr, 84, argsAddr); carry || x0 != 0 {
			t.Fatalf("Quarantine 84 (unmapped idBuf, clean) = carry:%v x0:%d, want 0", carry, x0)
		}

		// Non-UTF-8 raw bytes round-trip faithfully; w0 != 0 still applies to self
		rawID := []byte{'a', 0xff, 0xfe, 'z'}
		p.write(idStrAddr, append(slices.Clone(rawID), 0))
		p.write(q87Addr, le64(999999, idStrAddr, 0, 0, 0, 0, 0, 0, 6))
		if x0, carry, _ := p.trap(macSys, policyAddr, 87, q87Addr); carry || x0 != 0 {
			t.Fatalf("Quarantine 87 = carry:%v x0:%d", carry, x0)
		}
		// Unmapped idBuf when quarantined -> EFAULT
		p.write(argsAddr, le64(0, 1, 0, dataBuf, 0, trackBuf, 0, 0))
		if x0, carry, _ := p.trap(macSys, policyAddr, 84, argsAddr); !carry || x0 != eFAULT {
			t.Errorf("Quarantine 84 (unmapped idBuf, quarantined) = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		// Read back exact raw bytes
		p.write(idBuf, bytes.Repeat([]byte{0xaa}, 16))
		p.write(argsAddr, le64(0, idBuf, 0, dataBuf, 0, trackBuf, 0, 0))
		if x0, carry, _ := p.trap(macSys, policyAddr, 84, argsAddr); carry || x0 != 0 {
			t.Fatalf("Quarantine 84 after 87 = carry:%v x0:%d", carry, x0)
		}
		out := p.read(argsAddr, 64)
		if le.Uint64(out[0:]) != 4 || le.Uint64(out[48:]) != 6 {
			t.Errorf("Quarantine 84 outputs: idLen=%d flags=%#x", le.Uint64(out[0:]), le.Uint64(out[48:]))
		}
		got := p.read(idBuf, 5)
		if !bytes.Equal(got[:4], rawID) || got[4] != 0xaa {
			t.Errorf("Quarantine 84 bytes = %x, want %x + sentinel 0xaa", got, rawID)
		}

		// 256-byte cap
		longID := append(bytes.Repeat([]byte{'A'}, 400), 0)
		const longAddr = dataAddr + 0x500
		p.write(longAddr, longID)
		p.write(q87Addr, le64(0, longAddr, 0, 0, 0, 0, 0, 0, 6))
		if x0, carry, _ := p.trap(macSys, policyAddr, 87, q87Addr); carry || x0 != 0 {
			t.Fatalf("Quarantine 87 (long) = carry:%v x0:%d", carry, x0)
		}
		if len(p.qtnID) != 256 {
			t.Errorf("Quarantine 87 capped len = %d, want 256", len(p.qtnID))
		}
	})
}

func TestMemorystatusAndProcessPolicy(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		sib := siblingProcess(t, p, 501)
		msNum := number(t, "memorystatus_control")
		ppNum := number(t, "process_policy")

		// memorystatus_control 9/10 unentitled -> EPERM
		if x0, carry, _ := p.trap(msNum, 9, uint64(p.pid), 0, 0, 0); !carry || x0 != ePERM {
			t.Errorf("unentitled memorystatus 9 = carry:%v x0:%d, want EPERM", carry, x0)
		}
		p.entitlements = "<plist><dict><key>com.apple.private.memorystatus</key><true/></dict></plist>"
		if x0, carry, _ := p.trap(msNum, 9, uint64(p.pid), 0, 0, 0); carry || x0 != 0 {
			t.Errorf("entitled memorystatus 9 = carry:%v x0:%d", carry, x0)
		}
		if x0, carry, _ := p.trap(msNum, 10, uint64(p.pid), 0, 0, 0); carry || x0 != 0 {
			t.Errorf("entitled memorystatus 10 = carry:%v x0:%d", carry, x0)
		}
		if x0, carry, _ := p.trap(msNum, 9, uint64(p.pid), 0, 0, 70000); !carry || x0 != eINVAL {
			t.Errorf("memorystatus 9 oversized = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		// memorystatus_control command 8 (MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES)
		const msBuf = dataAddr + 0x100
		if x0, carry, _ := p.trap(msNum, 8, 0, 0, msBuf, 16); !carry || x0 != eINVAL {
			t.Errorf("memorystatus 8 pid=0 = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		if x0, carry, _ := p.trap(msNum, 8, uint64(p.pid), 0, 0, 16); !carry || x0 != eINVAL {
			t.Errorf("memorystatus 8 buf=0 = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		if x0, carry, _ := p.trap(msNum, 8, uint64(p.pid), 0, msBuf, 8); !carry || x0 != eINVAL {
			t.Errorf("memorystatus 8 size=8 = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		if x0, carry, _ := p.trap(msNum, 8, 999999, 0, msBuf, 16); !carry || x0 != eSRCH {
			t.Errorf("memorystatus 8 missing pid = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// Without device tree kern.max_task_pmem (macOS), limits are -1 (unlimited), attrs 0.
		for _, sz := range []uint64{16, 24} {
			p.write(msBuf, bytes.Repeat([]byte{0xaa}, int(sz)))
			if x0, carry, _ := p.trap(msNum, 8, uint64(p.pid), 0, msBuf, sz); carry || x0 != 0 {
				t.Fatalf("memorystatus 8 (size=%d) = carry:%v x0:%d, want 0", sz, carry, x0)
			}
			got := p.read(msBuf, sz)
			if int32(le.Uint32(got[0:])) != -1 || le.Uint32(got[4:]) != 0 || int32(le.Uint32(got[8:])) != -1 || le.Uint32(got[12:]) != 0 {
				t.Errorf("memorystatus 8 (macOS, size=%d) = %x, want [-1,0,-1,0]", sz, got)
			}
			if sz == 24 && (le.Uint32(got[16:]) != 0 || le.Uint32(got[20:]) != 0) {
				t.Errorf("memorystatus 8 v2 increase fields = %x, want 0", got[16:24])
			}
		}
		// With iOS device tree /defaults/kern.max_task_pmem = 3072 MB.
		p.m.ioRoot = &ioEntry{name: "Root", root: true, children: []*ioEntry{{
			name: "device-tree",
			children: []*ioEntry{{
				name:       "defaults",
				properties: []ioProperty{{name: "kern.max_task_pmem", value: le32(3072)}},
			}},
		}}}
		if x0, carry, _ := p.trap(msNum, 8, uint64(p.pid), 0, msBuf, 16); carry || x0 != 0 {
			t.Fatalf("memorystatus 8 (iOS DT) = carry:%v x0:%d", carry, x0)
		}
		gotDT := p.read(msBuf, 16)
		if int32(le.Uint32(gotDT[0:])) != 3072 || int32(le.Uint32(gotDT[8:])) != 3072 {
			t.Errorf("memorystatus 8 (iOS DT) = %x, want 3072 MB", gotDT)
		}
		p.m.ioRoot = nil
		// Command 8 on launchd and unimplemented command 24 still stop.
		p.survey = true
		p.missing = nil
		if x0, carry, _ := p.trap(msNum, 8, launchdPID, 0, msBuf, 16); !carry || x0 != eNOSYS || len(p.missing) == 0 {
			t.Errorf("entitled memorystatus 8 launchd = carry:%v x0:%d missing=%d, want ENOSYS", carry, x0, len(p.missing))
		}
		// Command 24 is EINVAL on a Mac, which freezes nothing, and stops on iOS.
		if x0, carry, _ := p.trap(msNum, 24, uint64(p.pid), 0, msBuf, 16); !carry || x0 != eINVAL {
			t.Errorf("entitled memorystatus 24 (macOS) = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		p.missing = nil
		cache := p.cache
		p.cache = &dyldcache.Cache{Platform: dyldcache.IOS}
		if x0, carry, _ := p.trap(msNum, 24, uint64(p.pid), 0, msBuf, 16); !carry || x0 != eNOSYS || len(p.missing) == 0 {
			t.Errorf("entitled memorystatus 24 (iOS) = carry:%v x0:%d missing=%d, want ENOSYS", carry, x0, len(p.missing))
		}
		p.cache = cache
		p.survey = false

		// process_policy dispatched via 7-arg syscall table
		const attrAddr = dataAddr + 0x80
		for _, tc := range []struct {
			attr, pct uint32
			deadline  uint64
			want      uint64
		}{
			{0, 50, 0, 0},
			{1, 50, 0, 0},
			{0x10001, 50, 0, 0}, // uint16 truncation -> THROTTLE
			{0x10006, 50, 0, eINVAL},
			{0, 50, 1, eNOTSUP},
			{1, 50, 1, eNOTSUP},
			{5, 50, 0, 0},
			{5, 50, 1, eNOTSUP},
			{2, 0, 0, 0},
			{2, 50, 0, eNOTSUP},
			{3, 0, 0, 0},
			{3, 50, 0, eNOTSUP},
			{4, 0, 0, 0},
			{4, 50, 0, eNOTSUP},
			{6, 50, 0, eINVAL},
		} {
			p.write(attrAddr, slices.Concat(le32(tc.attr, tc.pct), le64(60, tc.deadline)))
			x0, carry, _ := p.trap(ppNum, 1, 10, 4, 3, attrAddr, uint64(p.pid), 0)
			if (tc.want == 0 && (carry || x0 != 0)) || (tc.want != 0 && (!carry || x0 != tc.want)) {
				t.Errorf("process_policy(attr=%#x pct=%d dl=%d) = carry:%v x0:%d, want %d", tc.attr, tc.pct, tc.deadline, carry, x0, tc.want)
			}
		}
		// Platform permission model: macOS rejects same-uid sibling with EPERM; iOS allows it.
		p.write(attrAddr, slices.Concat(le32(1, 50), le64(60, 0)))
		p.cache.Platform = dyldcache.MacOS
		if x0, carry, _ := p.trap(ppNum, 1, 10, 4, 3, attrAddr, uint64(sib.pid), 0); !carry || x0 != ePERM {
			t.Errorf("macOS process_policy(sibling) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		p.cache.Platform = dyldcache.IOS
		if x0, carry, _ := p.trap(ppNum, 1, 10, 4, 3, attrAddr, uint64(sib.pid), 0); carry || x0 != 0 {
			t.Errorf("iOS process_policy(sibling) = carry:%v x0:%d, want 0", carry, x0)
		}
		p.cache.Platform = dyldcache.MacOS
		if x0, carry, _ := p.trap(ppNum, 1, 10, 4, 3, 0, uint64(p.pid), 0); !carry || x0 != eFAULT {
			t.Errorf("process_policy NULL attr = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		if x0, carry, _ := p.trap(ppNum, 1, 10, 4, 3, attrAddr, 999999, 0); !carry || x0 != eSRCH {
			t.Errorf("process_policy missing pid = carry:%v x0:%d, want ESRCH", carry, x0)
		}
	})
}

func TestHostAndThreadTailMIG(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		hostKP := kernelPort{kind: kindHost}
		psetKP := kernelPort{kind: kindPsetName}
		threadKP := kernelPort{kind: kindThread, thread: p.current}

		// 201: host_kernel_version via kernelPort.request
		if rep, _ := hostKP.request(p, 201, make([]byte, 24)); !rep.none {
			t.Errorf("host_kernel_version without version should return none")
		}
		p.m.cfg.KernelReading = func(_ string, _ func([]byte) ([]byte, error)) ([]byte, error) {
			return []byte("Darwin Kernel Version 27.2.0: test; root:xnu-1/RELEASE_ARM64_T8103"), nil
		}
		rep, ok := hostKP.request(p, 201, make([]byte, 24))
		if !ok || rep.none || len(rep.body) < 20 {
			t.Fatalf("host_kernel_version failed: ok=%v none=%v len=%d", ok, rep.none, len(rep.body))
		}
		if !bytes.HasPrefix(rep.body[20:], []byte("Darwin Kernel Version 27.2.0: test; root:xnu-1/RELEASE_ARM64_T8103\x00")) {
			t.Errorf("host_kernel_version body mismatch: %q", rep.body[20:])
		}

		// 204: host_processor_info (BASIC has is_master=1, 3 -> KERN_NO_ACCESS, 0x10000003/4 stop, 99 -> KERN_FAILURE)
		r204, ok := hostKP.request(p, 204, append(make([]byte, 32), le32(1)...))
		if !ok || !r204.complex || len(r204.memory) != 1 || len(r204.memory[0].data) != 20 {
			t.Fatalf("host_processor_info(BASIC) bad reply: %+v", r204)
		}
		if le.Uint32(r204.memory[0].data[0:4]) != cpuARM64 || le.Uint32(r204.memory[0].data[8:12]) != 1 || le.Uint32(r204.memory[0].data[16:20]) != 1 {
			t.Errorf("host_processor_info(BASIC) unexpected words: %x", r204.memory[0].data)
		}
		if r3, ok := hostKP.request(p, 204, append(make([]byte, 32), le32(3)...)); !ok || le.Uint32(r3.body[8:12]) != kernNoAccess {
			t.Errorf("host_processor_info(3) = ok:%v ret:%v, want KERN_NO_ACCESS(8)", ok, r3.body)
		}
		for _, unimpl := range []uint32{0x10000003, 0x10000004} {
			if rU, _ := hostKP.request(p, 204, append(make([]byte, 32), le32(unimpl)...)); !rU.none {
				t.Errorf("host_processor_info(%#x) should stop (none)", unimpl)
			}
		}
		if rBad, ok := hostKP.request(p, 204, append(make([]byte, 32), le32(99)...)); !ok || le.Uint32(rBad.body[8:12]) != kernFailure {
			t.Errorf("host_processor_info(99) ret=%v, want KERN_FAILURE(5)", rBad.body)
		}

		// 213 + kindPsetName routing (4000/4009 accepted on kindPsetName, rejected with KERN_INVALID_ARGUMENT on kindHost)
		r213, ok := hostKP.request(p, 213, make([]byte, 24))
		if !ok || !r213.complex || len(r213.body) < 16 {
			t.Fatalf("processor_set_default bad reply")
		}
		psetPort := le.Uint32(r213.body[4:8])
		if r, ok := hostKP.request(p, 4009, append(make([]byte, 32), le32(5, 2)...)); !ok || le.Uint32(r.body[8:12]) != kernInvalidArg {
			t.Errorf("routine 4009 on host port = ok:%v body:%x, want KERN_INVALID_ARGUMENT", ok, r.body)
		}
		if r, ok := hostKP.request(p, 4000, append(make([]byte, 32), le32(4, 4)...)); !ok || le.Uint32(r.body[8:12]) != kernInvalidArg {
			t.Errorf("routine 4000 on host port = ok:%v body:%x, want KERN_INVALID_ARGUMENT", ok, r.body)
		}
		// All 8 processor_set_info flavors
		for _, tc := range []struct {
			flavor uint32
			want   []uint32
		}{
			{3, []uint32{7}},
			{5, []uint32{1, 1}},
			{10, []uint32{31}},
			{11, []uint32{95}},
			{20, []uint32{31, 1}},
			{21, []uint32{95}},
			{30, []uint32{31}},
			{31, []uint32{95}},
		} {
			r, ok := psetKP.request(p, 4009, append(make([]byte, 32), le32(tc.flavor, 8)...))
			if !ok || !r.complex || le.Uint32(r.body[24:28]) != uint32(len(tc.want)) {
				t.Fatalf("processor_set_info(%d) bad reply: ok=%v body=%x", tc.flavor, ok, r.body)
			}
			for i, w := range tc.want {
				if got := le.Uint32(r.body[28+4*i:]); got != w {
					t.Errorf("processor_set_info(%d) word %d = %d, want %d", tc.flavor, i, got, w)
				}
			}
		}
		if rSmall, ok := psetKP.request(p, 4009, append(make([]byte, 32), le32(5, 1)...)); !ok || le.Uint32(rSmall.body[8:12]) != kernFailure {
			t.Errorf("processor_set_info(5, cnt=1) = %v, want KERN_FAILURE", rSmall.body)
		}
		if rInv, ok := psetKP.request(p, 4009, append(make([]byte, 32), le32(999, 8)...)); !ok || le.Uint32(rInv.body[8:12]) != kernInvalidArg {
			t.Errorf("processor_set_info(999) = %v, want KERN_INVALID_ARGUMENT", rInv.body)
		}
		if r4000, ok := psetKP.request(p, 4000, append(make([]byte, 32), le32(4, 4)...)); !ok || le.Uint32(r4000.body[28:32]) != 1000 {
			t.Errorf("processor_set_statistics(4) bad reply: %x", r4000.body)
		}

		// 3624: thread_set_policy rejects NULL, pset_name, host, task, and DEAD with KERN_INVALID_ARGUMENT
		mk3624 := func(portName uint32) []byte {
			b := make([]byte, 60)
			le.PutUint32(b[0:4], bitsComplex)
			le.PutUint32(b[24:28], 1)
			copy(b[28:40], portDescriptor(portName, copySend))
			return b
		}
		for _, pn := range []uint32{0, psetPort, p.kernelSelf(&p.m.host, kindHost), portDead} {
			if r, ok := threadKP.request(p, 3624, mk3624(pn)); !ok || le.Uint32(r.body[8:12]) != kernInvalidArg {
				t.Errorf("thread_set_policy(%#x) = ok:%v body:%x, want KERN_INVALID_ARGUMENT", pn, ok, r.body)
			}
		}

		// 3613 + 3614: thread_set_exception_ports validation + round-trip via thread_get_exception_ports
		userPort := p.newReceive().name
		p.names[userPort].sends++
		p.names[userPort].port.sends++
		mk3613 := func(portName, mask, beh, flav uint32) []byte {
			b := make([]byte, 60)
			le.PutUint32(b[0:4], bitsComplex)
			le.PutUint32(b[24:28], 1)
			copy(b[28:40], portDescriptor(portName, copySend))
			le.PutUint32(b[48:52], mask)
			le.PutUint32(b[52:56], beh)
			le.PutUint32(b[56:60], flav)
			return b
		}
		if r, _ := threadKP.request(p, 3613, mk3613(0, 1<<14, 1, 0)); le.Uint32(r.body[8:12]) != kernInvalidArg {
			t.Errorf("invalid mask = %d, want KERN_INVALID_ARGUMENT", le.Uint32(r.body[8:12]))
		}
		if r, _ := threadKP.request(p, 3613, mk3613(userPort, 1<<11, 99, 6)); le.Uint32(r.body[8:12]) != kernInvalidArg {
			t.Errorf("bad behavior = %d, want KERN_INVALID_ARGUMENT", le.Uint32(r.body[8:12]))
		}
		if r, _ := threadKP.request(p, 3613, mk3613(userPort, 1<<11, 1, 999)); le.Uint32(r.body[8:12]) != kernInvalidArg {
			t.Errorf("bad flavor = %d, want KERN_INVALID_ARGUMENT", le.Uint32(r.body[8:12]))
		}
		if r, _ := threadKP.request(p, 3613, mk3613(userPort, 1<<11, 4, 6)); le.Uint32(r.body[8:12]) != kernInvalidArg {
			t.Errorf("PROTECTED without CODES = %d, want KERN_INVALID_ARGUMENT", le.Uint32(r.body[8:12]))
		}
		if r, _ := threadKP.request(p, 3613, mk3613(p.kernelSelf(&p.m.host, kindHost), 1<<11, 1, 6)); le.Uint32(r.body[8:12]) != 17 {
			t.Errorf("host port as exc port = %d, want KERN_INVALID_RIGHT(17)", le.Uint32(r.body[8:12]))
		}
		if r, _ := threadKP.request(p, 3613, mk3613(0, 1<<11, 99, 0)); le.Uint32(r.body[8:12]) != 0 {
			t.Errorf("NULL port with bad behavior = %d, want 0", le.Uint32(r.body[8:12]))
		}
		if r, _ := threadKP.request(p, 3613, mk3613(0, 1<<11, 1, 999)); le.Uint32(r.body[8:12]) != kernInvalidArg {
			t.Errorf("NULL port with bad flavor = %d, want KERN_INVALID_ARGUMENT", le.Uint32(r.body[8:12]))
		}
		if r, _ := threadKP.request(p, 3613, mk3613(portDead, 1<<11, 1, 0)); le.Uint32(r.body[8:12]) != 0 {
			t.Errorf("DEAD port = %d, want 0", le.Uint32(r.body[8:12]))
		}
		// Fault mask with valid port succeeds; unsupported mask (EXC_MASK_CRASH = 1<<10) stops
		if r, ok := threadKP.request(p, 3613, mk3613(userPort, 2, 1, 6)); !ok || r.none || le.Uint32(r.body[8:12]) != 0 {
			t.Errorf("fault mask with valid port = ok:%v none:%v body:%x, want 0", ok, r.none, r.body)
		}
		if r, _ := threadKP.request(p, 3613, mk3613(0, 2, 1, 0)); le.Uint32(r.body[8:12]) != 0 {
			t.Errorf("clear fault mask = %x, want 0", r.body)
		}
		if r, _ := threadKP.request(p, 3613, mk3613(userPort, 1<<10, 1, 6)); !r.none {
			t.Errorf("unsupported EXC_MASK_CRASH with valid port should stop")
		}
		// Set EXC_MASK_RESOURCE and read it back via thread_get_exception_ports (3614)
		const beh = 0x80000001
		if r, ok := threadKP.request(p, 3613, mk3613(userPort, 1<<11, beh, 6)); !ok || le.Uint32(r.body[8:12]) != 0 {
			t.Fatalf("set RESOURCE = ok:%v body:%x", ok, r.body)
		}
		rGet, ok := threadKP.request(p, 3614, append(make([]byte, 32), le32(1<<11)...))
		if !ok || !rGet.complex || le.Uint32(rGet.body[396:400]) != 1 {
			t.Fatalf("get RESOURCE after set: ok=%v len=%d cnt=%d", ok, len(rGet.body), le.Uint32(rGet.body[396:400]))
		}
		if gotPort := le.Uint32(rGet.body[4:8]); gotPort != userPort {
			t.Errorf("get RESOURCE port = %#x, want %#x", gotPort, userPort)
		}
		if gotMask, gotBeh, gotFlav := le.Uint32(rGet.body[400:404]), le.Uint32(rGet.body[404:408]), le.Uint32(rGet.body[408:412]); gotMask != 1<<11 || gotBeh != beh || gotFlav != 6 {
			t.Errorf("get RESOURCE = (%#x, %#x, %d), want (0x800, %#x, 6)", gotMask, gotBeh, gotFlav, beh)
		}
		// Clear and confirm empty again
		if r, _ := threadKP.request(p, 3613, mk3613(0, 1<<11, 1, 0)); le.Uint32(r.body[8:12]) != 0 {
			t.Fatalf("clear RESOURCE failed")
		}
		rGet2, _ := threadKP.request(p, 3614, append(make([]byte, 32), le32(1<<11)...))
		if le.Uint32(rGet2.body[396:400]) != 0 {
			t.Errorf("get RESOURCE after clear cnt=%d, want 0", le.Uint32(rGet2.body[396:400]))
		}
	})
}

func TestSetexecCloforkLocksAndKqueue(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// kqueue is born with FD_CLOEXEC | FD_CLOFORK
		kq := sysKqueue(p, nil)
		if kq < 0 {
			t.Fatalf("sysKqueue = %d", kq)
		}
		if !p.cloexec[uint64(kq)] || !p.clofork[uint64(kq)] {
			t.Errorf("kqueue fd %d: cloexec=%v clofork=%v, want true, true", kq, p.cloexec[uint64(kq)], p.clofork[uint64(kq)])
		}

		// Create a real temp host file with a range lock owned by p, and a second temp host file to be closed.
		dir := t.TempDir()
		fKeepPath := filepath.Join(dir, "keep")
		fDropPath := filepath.Join(dir, "drop")
		os.WriteFile(fKeepPath, []byte("hello"), 0600)
		os.WriteFile(fDropPath, []byte("world"), 0600)
		hKeep, err := syscall.Open(fKeepPath, syscall.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		hDrop, err := syscall.Open(fDropPath, syscall.O_RDWR, 0)
		if err != nil {
			syscall.Close(hKeep)
			t.Fatal(err)
		}
		var stKeep, stDrop syscall.Stat_t
		syscall.Fstat(hKeep, &stKeep)
		syscall.Fstat(hDrop, &stDrop)
		idKeep, idDrop := hostFileOf(&stKeep), hostFileOf(&stDrop)

		nKeep := p.newFD(&hostFileFD{fdBase: fdBase{flags: syscall.O_RDWR}, host: hKeep})
		_ = p.newFD(&hostFileFD{fdBase: fdBase{flags: syscall.O_RDWR}, host: hDrop})
		p.clofork[nKeep] = true // triggers nil-map panic if next.clofork is nil!

		// Also add a dup'd pipe fd to verify refcount accounting on releaseForExec.
		pp := &pipe{readers: 1, writers: 1}
		pf := &pipeFD{refFD: refFD{refs: 2}, pipe: pp}
		nPipe1 := p.newFD(pf)
		nPipe2 := p.newFD(pf)
		p.cloexec[nPipe2] = true

		// Install range locks owned by p on both host files.
		owner := lockOwner{pid: p.pid}
		if p.m.ranges == nil {
			p.m.ranges = map[hostFile][]rangeLock{}
		}
		p.m.ranges[idKeep] = []rangeLock{{from: 0, to: 5, write: true, owner: owner}}
		p.m.ranges[idDrop] = []rangeLock{{from: 0, to: 5, write: true, owner: owner}}

		// Simulate SETEXEC with CLOEXEC_DEFAULT and addinherit(nKeep) + addinherit(nPipe1)
		next, err := p.m.newProcess(p.exePath, p.exe, p.path)
		if err != nil {
			t.Fatal(err)
		}
		defer p.m.discard(next)
		next.pid = p.pid
		// Build spawn file actions: 8-byte header + two addinherit actions (kind=3)
		actions := make([]byte, 8+2*spawnActionSize)
		le.PutUint32(actions[8:], 3)
		le.PutUint32(actions[12:], uint32(nKeep))
		le.PutUint32(actions[8+spawnActionSize:], 3)
		le.PutUint32(actions[12+spawnActionSize:], uint32(nPipe1))

		if errno := next.inheritFDs(p, actions, true, true); errno != 0 {
			t.Fatalf("inheritFDs(forExec) = %d", errno)
		}
		if !next.clofork[nKeep] {
			t.Errorf("clofork mark not preserved across SETEXEC")
		}
		if next.fds[uint64(kq)] != nil {
			t.Errorf("kqueue must not survive SETEXEC")
		}

		p.becoming = true
		p.releaseForExec(next)

		if len(p.m.ranges[idKeep]) != 1 {
			t.Errorf("lock on kept host file was dropped on SETEXEC: %v", p.m.ranges[idKeep])
		}
		if len(p.m.ranges[idDrop]) != 0 {
			t.Errorf("lock on closed host file was not released on SETEXEC: %v", p.m.ranges[idDrop])
		}
		if pf.refs != 1 {
			t.Errorf("kept pipe fd refs = %d, want 1", pf.refs)
		}
		if pp.readers != 1 {
			t.Errorf("kept pipe readers = %d, want 1", pp.readers)
		}
	})
}

func siblingProcess(t *testing.T, p *Process, uid uint32) *Process {
	t.Helper()
	q, err := p.m.newProcess(p.exePath, p.exe, p.path)
	if err != nil {
		t.Fatal(err)
	}
	q.uid = uid
	q.gid = p.gid
	return q
}

func TestSysvSemIPCS(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.cache.Platform = dyldcache.MacOS
		const (
			cmdIn  = dataAddr + 0x40
			cmdOut = dataAddr + 0x80
			lenPtr = dataAddr + 0xc0
			outBuf = dataAddr + 0x100
		)
		call := func(magic, op uint32, cursor int32, dlen uint32, oldp, oldlen uint64) int64 {
			p.write(cmdIn, slices.Concat(le32(magic, op, uint32(cursor), dlen), le64(outBuf)))
			p.write(lenPtr, le64(oldlen))
			return p.ipcsSysctl("kern.sysv.ipcs.sem", oldp, lenPtr, cmdIn, 24, nil)
		}

		// Initial CONF: semmap=30, semmni/semmns/semmnu=0, semmsl=87381, semopm=5, semume=10, semusz=32, semvmx=32767, semaem=16384.
		if errno := call(1, 0x10, 0, 40, cmdOut, 24); errno != 0 {
			t.Fatalf("initial CONF = %d, want 0", errno)
		}
		if p.u64(lenPtr) != 0 {
			t.Errorf("CONF oldlen = %d, want 0", p.u64(lenPtr))
		}
		got := p.read(outBuf, 40)
		wantInit := []uint32{30, 0, 0, 0, 87381, 5, 10, 32, 32767, 16384}
		for i, w := range wantInit {
			if v := le.Uint32(got[4*i:]); v != w {
				t.Errorf("initial seminfo[%d] = %d, want %d", i, v, w)
			}
		}

		// Validation errors.
		if errno := call(2, 0x10, 0, 40, cmdOut, 24); errno != -eINVAL {
			t.Errorf("bad magic = %d, want -EINVAL", errno)
		}
		if errno := call(1, 0x30, 0, 40, cmdOut, 24); errno != -eINVAL {
			t.Errorf("bad op = %d, want -EINVAL", errno)
		}
		if errno := call(1, 0x10, 1, 40, cmdOut, 24); errno != -eINVAL {
			t.Errorf("CONF cursor=1 = %d, want -EINVAL", errno)
		}
		if errno := call(1, 0x10, 0, 36, cmdOut, 24); errno != -eRANGE {
			t.Errorf("CONF datalen=36 = %d, want -ERANGE", errno)
		}
		if errno := call(1, 0x20, 0, 72, cmdOut, 24); errno != -eRANGE {
			t.Errorf("ITER empty (capMni=0) = %d, want -ERANGE", errno)
		}

		// Create 2 semaphore sets and apply a SEM_UNDO op to grow semmni/semmns/semmnu.
		id1 := sysSemget(p, []uint64{0, 3, ipcCreate | 0o640})
		id2 := sysSemget(p, []uint64{0, 5, ipcCreate | 0o600})
		if id1 < 0 || id2 < 0 {
			t.Fatalf("semget failed: id1=%d id2=%d", id1, id2)
		}
		const opBuf = dataAddr + 0x200
		p.write(opBuf, []byte{0, 0, 1, 0, 0, 0x10}) // {num=0, op=+1, flg=SEM_UNDO(0x1000)}
		if errno := sysSemop(p, []uint64{uint64(id1), opBuf, 1}); errno != 0 {
			t.Fatalf("semop(SEM_UNDO) = %d", errno)
		}
		if errno := call(1, 0x10, 0, 40, cmdOut, 24); errno != 0 {
			t.Fatalf("CONF after semget = %d", errno)
		}
		got = p.read(outBuf, 40)
		if le.Uint32(got[4:]) != 32 || le.Uint32(got[8:]) != 64 || le.Uint32(got[12:]) != 32 {
			t.Errorf("grown seminfo = (mni=%d mns=%d mnu=%d), want (32, 64, 32)", le.Uint32(got[4:]), le.Uint32(got[8:]), le.Uint32(got[12:]))
		}

		// Iterate sets and check cursor advancement + ENOENT + ERANGE + ENOMEM.
		if errno := call(1, 0x20, 0, 68, cmdOut, 24); errno != -eINVAL {
			t.Errorf("ITER datalen=68 = %d, want -EINVAL", errno)
		}
		if errno := call(1, 0x20, 32, 72, cmdOut, 24); errno != -eRANGE {
			t.Errorf("ITER cursor=32 = %d, want -ERANGE", errno)
		}
		if errno := call(1, 0x20, 0, 72, cmdOut, 16); errno != -eNOMEM {
			t.Errorf("ITER oldlen=16 = %d, want -ENOMEM", errno)
		}
		if errno := call(1, 0x20, 0, 72, cmdOut, 24); errno != 0 {
			t.Fatalf("ITER step 0 = %d", errno)
		}
		if c := int32(le.Uint32(p.read(cmdOut+8, 4))); c != 1 {
			t.Errorf("ITER step 0 next cursor = %d, want 1", c)
		}
		if nsems := le.Uint16(p.read(outBuf+28, 2)); nsems != 3 {
			t.Errorf("ITER step 0 nsems = %d, want 3", nsems)
		}
		if errno := call(1, 0x20, 1, 72, cmdOut, 24); errno != 0 {
			t.Fatalf("ITER step 1 = %d", errno)
		}
		if nsems := le.Uint16(p.read(outBuf+28, 2)); nsems != 5 {
			t.Errorf("ITER step 1 nsems = %d, want 5", nsems)
		}
		if errno := call(1, 0x20, 2, 72, cmdOut, 24); errno != -eNOENT {
			t.Errorf("ITER step 2 = %d, want -ENOENT", errno)
		}
		// Remove id1 and verify ITER skips slot 0 and returns slot 1 with next cursor=2.
		sysSemctl(p, []uint64{uint64(id1), 0, 0, 0})
		if errno := call(1, 0x20, 0, 72, cmdOut, 24); errno != 0 {
			t.Fatalf("ITER after rmid = %d", errno)
		}
		if c := int32(le.Uint32(p.read(cmdOut+8, 4))); c != 2 {
			t.Errorf("ITER after rmid next cursor = %d, want 2", c)
		}
		// Embedded platforms do not expose kern.sysv.ipcs.sem.
		p.cache.Platform = dyldcache.IOS
		if p.ipcsName("kern.sysv.ipcs.sem") {
			t.Errorf("iOS should not expose kern.sysv.ipcs.sem")
		}
	})
}

func TestLsofProcInfo(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		sibSame := siblingProcess(t, p, 501)
		sibOther := siblingProcess(t, p, 502)
		procInfo := number(t, "proc_info")
		const buf = dataAddr + 0x100

		// Flavor 9: PROC_PIDVNODEPATHINFO (2352 bytes).
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidVnodePathInfo, 0, buf, 2351); !carry || x0 != eNOMEM {
			t.Errorf("flavor 9 small = carry:%v x0:%d, want ENOMEM", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 2, launchdPID, pidVnodePathInfo, 0, buf, 2352); !carry || x0 != ePERM {
			t.Errorf("flavor 9 launchd = carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 2, uint64(sibOther.pid), pidVnodePathInfo, 0, buf, 2352); !carry || x0 != ePERM {
			t.Errorf("flavor 9 other uid = carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 2, uint64(sibSame.pid), pidVnodePathInfo, 0, buf, 2352); carry || x0 != 2352 {
			t.Fatalf("flavor 9 same-uid sibling = carry:%v x0:%d, want 2352", carry, x0)
		}
		vpi := p.read(buf, 2352)
		if le.Uint32(vpi[136:]) != 2 || vpi[152] != '/' {
			t.Errorf("flavor 9 cdir type=%d path[0]=%q, want VDIR(2) and '/'", le.Uint32(vpi[136:]), vpi[152])
		}
		if le.Uint32(vpi[1176+136:]) != 0 || vpi[1176+152] != 0 {
			t.Errorf("flavor 9 rdir should be zeroed")
		}

		// Flavor 14: PROC_PIDLISTFILEPORTS.
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidListFileports, 0, 0, 0); carry || x0 != 0 {
			t.Errorf("flavor 14 NULL/0 = carry:%v x0:%d, want 0", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidListFileports, 0, buf, 4); !carry || x0 != eNOMEM {
			t.Errorf("flavor 14 small = carry:%v x0:%d, want ENOMEM", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 2, launchdPID, pidListFileports, 0, 0, 0); !carry || x0 != ePERM {
			t.Errorf("flavor 14 launchd = carry:%v x0:%d, want EPERM", carry, x0)
		}

		// Flavor 22: PROC_PIDREGIONPATHINFO2 (1272 bytes).
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidRegionPathInfo2, 0, buf, 1271); !carry || x0 != eNOMEM {
			t.Errorf("flavor 22 small = carry:%v x0:%d, want ENOMEM", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 2, launchdPID, pidRegionPathInfo2, 0, buf, 1272); !carry || x0 != ePERM {
			t.Errorf("flavor 22 launchd = carry:%v x0:%d, want EPERM", carry, x0)
		}
		// Add a real hostFD mmap at non-zero file offset and verify flavor 22 reports pri_offset (r.into) and ends with EINVAL.
		fPath := filepath.Join(p.m.cfg.Home, "mapped.bin")
		gPath := GuestHome + "/mapped.bin"
		os.WriteFile(fPath, make([]byte, 2*pageSize), 0o644)
		mh, err := syscall.Open(fPath, syscall.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		mFD := p.newFD(&hostFileFD{fdBase: fdBase{path: gPath}, host: mh})
		mapAddr, carry, _ := p.trap(number(t, "mmap"), 0, pageSize, 1, 2, mFD, pageSize)
		if carry || mapAddr == 0 {
			t.Fatalf("mmap(hostFD, off=pageSize): carry=%v addr=%#x", carry, mapAddr)
		}
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidRegionPathInfo2, mapAddr, buf, 1272); carry || x0 != 1272 {
			t.Fatalf("flavor 22 mapped file = carry:%v x0:%d, want 1272", carry, x0)
		}
		rpi := p.read(buf, 1272)
		if le.Uint32(rpi[8:]) != inheritCopy || le.Uint64(rpi[16:]) != pageSize || le.Uint64(rpi[80:]) != mapAddr || le.Uint64(rpi[88:]) != pageSize || !bytes.HasPrefix(rpi[96+152:], []byte(gPath+"\x00")) {
			t.Errorf("flavor 22 returned inh=%d off=%#x addr=%#x size=%#x path=%q", le.Uint32(rpi[8:]), le.Uint64(rpi[16:]), le.Uint64(rpi[80:]), le.Uint64(rpi[88:]), rpi[96+152:96+192])
		}
		sysClose(p, []uint64{mFD})
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidRegionPathInfo2, 0x7fffff000000, buf, 1272); !carry || x0 != eINVAL {
			t.Errorf("flavor 22 past end = carry:%v x0:%d, want EINVAL", carry, x0)
		}

		// Call 3: PROC_INFO_CALL_PIDFDINFO flavors 2 (vnode) and 6 (pipe).
		h, err := syscall.Open(fPath, syscall.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		syscall.Seek(h, 5, 0)
		hf := &hostFileFD{fdBase: fdBase{path: gPath, state: &status{descriptors: 2, flags: flagWritten}}, host: h}
		nFile := p.newFD(hf)
		p.cloexec[nFile] = true
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 2, nFile, buf, 1200); carry || x0 != 1200 {
			t.Fatalf("call 3 flavor 2 = carry:%v x0:%d, want 1200", carry, x0)
		}
		vfi := p.read(buf, 1200)
		if le.Uint32(vfi[0:]) != 0x10003 || le.Uint32(vfi[4:]) != 3 || le.Uint64(vfi[8:]) != 5 || le.Uint32(vfi[16:]) != listedFile {
			t.Errorf("call 3 flavor 2 pfi: openflags=%#x status=%#x off=%d type=%d", le.Uint32(vfi[0:]), le.Uint32(vfi[4:]), le.Uint64(vfi[8:]), le.Uint32(vfi[16:]))
		}
		if le.Uint32(vfi[24+136:]) != 1 || le.Uint32(vfi[24+116:]) != 0 || !bytes.HasPrefix(vfi[24+152:], []byte(gPath+"\x00")) {
			t.Errorf("call 3 flavor 2 vnode: type=%d rdev=%#x path=%q", le.Uint32(vfi[24+136:]), le.Uint32(vfi[24+116:]), vfi[24+152:24+192])
		}
		// Darwin char device vst_rdev mapping (independent of host OS rdev).
		for _, dev := range []struct {
			path string
			rdev uint32
		}{
			{"/dev/null", 3<<24 | 2},
			{"/dev/zero", 3<<24 | 3},
			{"/dev/random", 17<<24 | 0},
			{"/dev/urandom", 17<<24 | 1},
		} {
			dh, err := syscall.Open(dev.path, syscall.O_RDONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			dFD := p.newFD(&hostFileFD{fdBase: fdBase{path: dev.path}, host: dh})
			if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 2, dFD, buf, 1200); carry || x0 != 1200 {
				t.Fatalf("call 3 flavor 2 %s = carry:%v x0:%d, want 1200", dev.path, carry, x0)
			}
			gotRdev := le.Uint32(p.read(buf+24+116, 4))
			if gotRdev != dev.rdev {
				t.Errorf("%s vst_rdev = %#x, want %#x", dev.path, gotRdev, dev.rdev)
			}
			sysClose(p, []uint64{dFD})
		}
		// stdioFD connected to /dev/null also reports path "/dev/null" and Darwin rdev 3<<24|2.
		if nh, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0); err == nil {
			sFD := p.newFD(&stdioFile{host: nh})
			if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 2, sFD, buf, 1200); carry || x0 != 1200 {
				t.Fatalf("call 3 flavor 2 stdio /dev/null = carry:%v x0:%d, want 1200", carry, x0)
			}
			svfi := p.read(buf, 1200)
			if le.Uint32(svfi[24+116:]) != 3<<24|2 || !bytes.HasPrefix(svfi[24+152:], []byte("/dev/null\x00")) {
				t.Errorf("stdio /dev/null: rdev=%#x path=%q", le.Uint32(svfi[24+116:]), svfi[24+152:24+168])
			}
			sysClose(p, []uint64{sFD})
		}

		// O_RDWR FIFO reports FREAD|FWRITE (3), and with O_NONBLOCK reports 7.
		qFifo := &pipe{id: 4, size: fifoSize, readers: 1, writers: 1, fifo: true}
		nFifoRW := p.newFD(&pipeFD{refFD: refFD{refs: 1}, pipe: qFifo, both: true})
		nFifoRWNB := p.newFD(&pipeFD{refFD: refFD{fdBase: fdBase{flags: flagNonblock}, refs: 1}, pipe: qFifo, both: true})
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 6, nFifoRW, buf, 184); carry || x0 != 184 {
			t.Fatalf("call 3 flavor 6 O_RDWR fifo = carry:%v x0:%d, want 184", carry, x0)
		}
		if fl := le.Uint32(p.read(buf, 4)); fl != 3 {
			t.Errorf("O_RDWR fifo fi_openflags = %#x, want 0x3 (FREAD|FWRITE)", fl)
		}
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 6, nFifoRWNB, buf, 184); carry || x0 != 184 {
			t.Fatalf("call 3 flavor 6 O_RDWR|O_NONBLOCK fifo = carry:%v x0:%d, want 184", carry, x0)
		}
		if fl := le.Uint32(p.read(buf, 4)); fl != 3|flagNonblock {
			t.Errorf("O_RDWR|O_NONBLOCK fifo fi_openflags = %#x, want %#x", fl, 3|flagNonblock)
		}

		// A short buffer returns ENOMEM without writing guest memory.
		const shortSize = 3
		p.write(buf, le64(0xdeadbeefcafebabe))
		for _, tc := range []struct {
			name   string
			call   uint64
			flavor uint64
			arg    uint64
		}{
			{"platform", 2, pidPlatformInfo, 0},
			{"vnodepath", 2, pidVnodePathInfo, 0},
			{"fileports", 2, pidListFileports, 0},
			{"regionpath2", 2, pidRegionPathInfo2, 0},
			{"taskall", 2, pidTaskAllInfo, 0},
			{"task", 2, pidTaskInfo, 0},
			{"listfds", 2, pidListFDs, 0},
			{"regionpath", 2, pidRegionPath, 0},
			{"fdvnode", 3, 2, nFile},
			{"fdpipe", 3, 6, nFifoRW},
		} {
			if x0, carry, _ := p.trap(procInfo, tc.call, uint64(p.pid), tc.flavor, tc.arg, buf, shortSize); !carry || x0 != eNOMEM {
				t.Errorf("short buffersize %s = carry:%v x0:%d, want ENOMEM", tc.name, carry, x0)
			}
		}
		if got := le.Uint64(p.read(buf, 8)); got != 0xdeadbeefcafebabe {
			t.Errorf("short buffersize overwrote guest buffer: got %#x", got)
		}

		// The syscall takes a uint32_t size, including when its high bit is set.
		for _, tc := range []struct{ call, flavor, arg, want uint64 }{
			{2, pidPlatformInfo, 0, 4}, {2, pidTaskAllInfo, 0, 232}, {2, pidTaskInfo, 0, 96},
			{3, 2, nFile, 1200}, {3, 6, nFifoRW, 184},
		} {
			if x0, carry, _ := p.trap(procInfo, tc.call, uint64(p.pid), tc.flavor, tc.arg, buf, 0xffffffff); carry || x0 != tc.want {
				t.Errorf("unsigned buffersize call %d flavor %d = carry:%v x0:%d, want %d", tc.call, tc.flavor, carry, x0, tc.want)
			}
		}

		// Pipe fds for flavor 6, with consecutive pipe IDs (2 and 3) to verify distinct handles.
		q := &pipe{id: 2, size: pipeSize, readers: 1, writers: 1, data: []byte("abc")}
		nR := p.newFD(&pipeFD{refFD: refFD{refs: 1}, pipe: q})
		nW := p.newFD(&pipeFD{refFD: refFD{fdBase: fdBase{flags: flagWriteOnly | flagWritten}, refs: 1}, pipe: q})
		q2 := &pipe{id: 3, size: pipeSize, readers: 1, writers: 1}
		nR2 := p.newFD(&pipeFD{refFD: refFD{refs: 1}, pipe: q2})
		nW2 := p.newFD(&pipeFD{refFD: refFD{fdBase: fdBase{flags: flagWriteOnly}, refs: 1}, pipe: q2})
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 6, nR, buf, 184); carry || x0 != 184 {
			t.Fatalf("call 3 flavor 6 read end = carry:%v x0:%d, want 184", carry, x0)
		}
		p0 := p.read(buf, 184)
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 6, nW, buf, 184); carry || x0 != 184 {
			t.Fatalf("call 3 flavor 6 write end = carry:%v x0:%d, want 184", carry, x0)
		}
		p1 := p.read(buf, 184)
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 6, nR2, buf, 184); carry || x0 != 184 {
			t.Fatalf("call 3 flavor 6 pipe2 read end = carry:%v x0:%d, want 184", carry, x0)
		}
		p2r := p.read(buf, 184)
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 6, nW2, buf, 184); carry || x0 != 184 {
			t.Fatalf("call 3 flavor 6 pipe2 write end = carry:%v x0:%d, want 184", carry, x0)
		}
		p2w := p.read(buf, 184)
		if le.Uint32(p0[0:]) != 1 || le.Uint32(p1[0:]) != 0x10002 {
			t.Errorf("pipe openflags = (%#x, %#x), want (0x1, 0x10002)", le.Uint32(p0[0:]), le.Uint32(p1[0:]))
		}
		h0r, h0w := le.Uint64(p0[160:]), le.Uint64(p1[160:])
		h2r, h2w := le.Uint64(p2r[160:]), le.Uint64(p2w[160:])
		if h0r == 0 || h0r != le.Uint64(p1[168:]) || h0w != le.Uint64(p0[168:]) {
			t.Errorf("pipe handles not cross-linked: r=(%#x,%#x) w=(%#x,%#x)", h0r, le.Uint64(p0[168:]), h0w, le.Uint64(p1[168:]))
		}
		if h2r == 0 || h2r != le.Uint64(p2w[168:]) || h2w != le.Uint64(p2r[168:]) {
			t.Errorf("pipe2 handles not cross-linked: r=(%#x,%#x) w=(%#x,%#x)", h2r, le.Uint64(p2r[168:]), h2w, le.Uint64(p2w[168:]))
		}
		if h0r == h2r || h0r == h2w || h0w == h2r || h0w == h2w {
			t.Errorf("distinct pipes collided handles: pipe1=(%#x,%#x) pipe2=(%#x,%#x)", h0r, h0w, h2r, h2w)
		}
		// Type mismatch & validation errors.
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 2, nR, buf, 1200); !carry || x0 != eBADF {
			t.Errorf("call 3 pipe as vnode = carry:%v x0:%d, want EBADF", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 6, nFile, buf, 184); !carry || x0 != eBADF {
			t.Errorf("call 3 file as pipe = carry:%v x0:%d, want EBADF", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 3, uint64(p.pid), 99, nFile, buf, 1200); !carry || x0 != eINVAL {
			t.Errorf("call 3 bad flavor = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 3, launchdPID, 2, 0, buf, 1200); !carry || x0 != ePERM {
			t.Errorf("call 3 launchd = carry:%v x0:%d, want EPERM", carry, x0)
		}
		// listFDs on same-uid sibling succeeds; other-uid sibling returns EPERM.
		if x0, carry, _ := p.trap(procInfo, 2, uint64(sibSame.pid), pidListFDs, 0, 0, 0); carry || x0 <= 0 {
			t.Errorf("listFDs same-uid sibling = carry:%v x0:%d, want >0", carry, x0)
		}
		if x0, carry, _ := p.trap(procInfo, 2, uint64(sibOther.pid), pidListFDs, 0, 0, 0); !carry || x0 != ePERM {
			t.Errorf("listFDs other-uid sibling = carry:%v x0:%d, want EPERM", carry, x0)
		}
		syscall.Close(h)
	})
}

func TestLaunchdRoutines101And906(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		send := func(routine uint32, req *xpcDictionary) (*xpcDictionary, bool) {
			replyPort := p.newReceive()
			body, _ := xpcEncode(req)
			hdr := make([]byte, 24)
			le.PutUint32(hdr[0:], 0x1513) // makeSendOnce local, copySend remote
			le.PutUint32(hdr[4:], uint32(24+len(body)))
			le.PutUint32(hdr[8:], bootstrapPort)
			le.PutUint32(hdr[12:], replyPort.name)
			le.PutUint32(hdr[20:], 0x40000000|routine)
			raw := append(hdr, body...)
			msg := message{bits: 0x1513, local: replyPort.name, id: 0x40000000 | routine}
			if !p.m.launchd(p, msg, raw) {
				return nil, false
			}
			if len(replyPort.queue) == 0 {
				t.Fatalf("launchd routine %d queued no reply", routine)
			}
			repRaw := replyPort.queue[0].data
			_, payload, ok := xpcBody(le.Uint32(repRaw), repRaw)
			if !ok {
				t.Fatalf("invalid reply body for routine %d", routine)
			}
			dec, err := xpcDecode(payload, nil)
			if err != nil {
				t.Fatalf("xpcDecode reply for routine %d: %v", routine, err)
			}
			return dec, true
		}

		// Routine 101 (launch_socket_service_check_in): non-job gets error 113; a job without its plist stops.
		req101 := (&xpcDictionary{}).set("type", uint64(6)).set("handle", uint64(0))
		rep, ok := send(routineSocketCheckIn, req101)
		if !ok || rep.uint("error") != 113 {
			t.Fatalf("routine 101 non-job: ok=%v rep=%v, want error 113", ok, rep)
		}
		p.plist = &Job{Label: "com.apple.test"}
		if _, ok := send(routineSocketCheckIn, req101); ok {
			t.Errorf("routine 101 answered without the job plist")
		}
		p.plist = nil

		// Routine 906 (service-stats monitor unregister): unentitled -> 144, XML <false/> -> 144,
		// DER false -> 144, valid XML <true/> or DER true -> missing key 22 / unknown id 2.
		const statsEnt = "com.apple.private.xpc.launchd.service-stats"
		req906 := (&xpcDictionary{}).set("monitor_id", "com.apple.hangtracerd")
		rep, ok = send(routineServiceStatsUnreg, req906)
		if !ok || rep.uint("error") != 144 {
			t.Fatalf("routine 906 unentitled: ok=%v rep=%v, want error 144", ok, rep)
		}
		p.entitlements = "<plist><dict><key>" + statsEnt + "</key><false/></dict></plist>"
		rep, ok = send(routineServiceStatsUnreg, req906)
		if !ok || rep.uint("error") != 144 {
			t.Fatalf("routine 906 XML false: ok=%v rep=%v, want error 144", ok, rep)
		}
		p.entitlements = "<plist><dict><key>" + statsEnt + "</key><true/></dict></plist>"
		rep, ok = send(routineServiceStatsUnreg, &xpcDictionary{})
		if !ok || rep.uint("error") != eINVAL {
			t.Fatalf("routine 906 XML true missing monitor_id: ok=%v rep=%v, want error 22", ok, rep)
		}
		rep, ok = send(routineServiceStatsUnreg, req906)
		if !ok || rep.uint("error") != eNOENT {
			t.Fatalf("routine 906 XML true: ok=%v rep=%v, want error 2", ok, rep)
		}
		// DER-only entitlements (common on iOS): false -> 144, true -> EINVAL/ENOENT.
		p.entitlements = ""
		p.entitlementsDER = derCE(derMap(derPair(statsEnt, derBool(false))))
		rep, ok = send(routineServiceStatsUnreg, req906)
		if !ok || rep.uint("error") != 144 {
			t.Fatalf("routine 906 DER false: ok=%v rep=%v, want error 144", ok, rep)
		}
		p.entitlementsDER = derCE(derMap(derPair(statsEnt, derBool(true))))
		rep, ok = send(routineServiceStatsUnreg, &xpcDictionary{})
		if !ok || rep.uint("error") != eINVAL {
			t.Fatalf("routine 906 DER true missing monitor_id: ok=%v rep=%v, want error 22", ok, rep)
		}
		rep, ok = send(routineServiceStatsUnreg, req906)
		if !ok || rep.uint("error") != eNOENT {
			t.Fatalf("routine 906 DER true: ok=%v rep=%v, want error 2", ok, rep)
		}
		p.entitlementsDER = nil
	})
}

func TestKeventReadOnUserKqueue(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		kqFD := uint64(sysKqueue(p, nil))
		uq := p.fds[kqFD].(*userKqueue)
		if errno := p.changeNote(uq, kevent{ident: 42, filter: filterUser, flags: evAdd | evClear}); errno != 0 {
			t.Fatalf("add EVFILT_USER: %d", errno)
		}
		if errno := p.changeNote(uq, kevent{ident: 30, filter: filterSignal, flags: evAdd}); errno != 0 {
			t.Fatalf("add EVFILT_SIGNAL: %d", errno)
		}

		wl := p.kqueue(0x1234)
		// EVFILT_WRITE on a kqueue fd is refused with EINVAL.
		p.change(wl, []kevent{{ident: kqFD, filter: filterWrite, flags: evAdd}})
		if len(wl.errors) != 1 || wl.errors[0].data != eINVAL {
			t.Fatalf("EVFILT_WRITE on kq errors = %+v, want EINVAL", wl.errors)
		}
		wl.errors = nil

		// Register EVFILT_READ with EV_DISPATCH (as libdispatch does for iostat).
		p.change(wl, []kevent{{ident: kqFD, filter: filterRead, flags: evAdd | evEnable | evDispatch, udata: 0xbeef}})
		if p.ignored[filterRead] != 0 {
			t.Errorf("EVFILT_READ on kq was ignored")
		}
		now := p.m.clock.now()
		p.watchedKQs(wl, now)
		if len(wl.ready) != 0 {
			t.Fatalf("expected no ready events before trigger, got %+v", wl.ready)
		}

		// Trigger EVFILT_USER -> ready with data=1 and auto-disabled by EV_DISPATCH.
		p.changeNote(uq, kevent{ident: 42, filter: filterUser, fflags: noteTrigger})
		p.watchedKQs(wl, now)
		if len(wl.ready) != 1 || wl.ready[0].data != 1 || wl.ready[0].udata != 0xbeef {
			t.Fatalf("after EVFILT_USER: ready = %+v, want 1 event with data=1", wl.ready)
		}
		wl.ready = nil

		// Also deliver SIGUSR1 (30) and re-enable -> ready with data=2.
		p.signalled(30)
		p.change(wl, []kevent{{ident: kqFD, filter: filterRead, flags: evEnable, udata: 0xbeef}})
		p.watchedKQs(wl, now)
		if len(wl.ready) != 1 || wl.ready[0].data != 2 {
			t.Fatalf("after EVFILT_USER+SIGNAL: ready = %+v, want data=2", wl.ready)
		}

		// EV_DISABLE, EV_ADD|EV_DISABLE, and EV_DELETE drop stale ready events.
		p.change(wl, []kevent{{ident: kqFD, filter: filterRead, flags: evDisable, udata: 0xbeef}})
		if len(wl.ready) != 0 {
			t.Fatalf("EV_DISABLE did not drop stale ready event: %+v", wl.ready)
		}
		p.change(wl, []kevent{{ident: kqFD, filter: filterRead, flags: evEnable, udata: 0xbeef}})
		p.watchedKQs(wl, now)
		if len(wl.ready) != 1 {
			t.Fatalf("re-enable did not re-queue ready event: %+v", wl.ready)
		}
		p.change(wl, []kevent{{ident: kqFD, filter: filterRead, flags: evAdd | evDisable, udata: 0xbeef}})
		if len(wl.ready) != 0 {
			t.Fatalf("EV_ADD|EV_DISABLE did not drop stale ready event: %+v", wl.ready)
		}
		p.change(wl, []kevent{{ident: kqFD, filter: filterRead, flags: evEnable, udata: 0xbeef}})
		p.watchedKQs(wl, now)
		if len(wl.ready) != 1 {
			t.Fatalf("re-enable before delete did not re-queue ready event: %+v", wl.ready)
		}

		// Deleting watch drops stale ready event and leaves workloop idle.
		p.change(wl, []kevent{{ident: kqFD, filter: filterRead, flags: evDelete, udata: 0xbeef}})
		if len(wl.ready) != 0 || !wl.idle() {
			t.Errorf("workloop should drop stale ready and be idle after deleting kqueue watch: ready=%+v", wl.ready)
		}
	})
}

// Whether a process is managed is set and asked by root or the entitled, as measured; a Mac
// has no freezing of processes to set or ask.
func TestMemorystatusManaged(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		ms := number(t, "memorystatus_control")
		call := func(command, pid, flags uint64) (uint64, bool) {
			x0, carry, _ := p.trap(ms, command, pid, flags, 0, 0)
			return x0, carry
		}
		me := uint64(p.pid)
		for _, command := range []uint64{16, 17} {
			if x0, carry := call(command, me, 1); !carry || x0 != ePERM {
				t.Errorf("unentitled memorystatus %d = carry:%v x0:%d, want EPERM", command, carry, x0)
			}
		}
		for _, command := range []uint64{18, 19} {
			if x0, carry := call(command, me, 1); !carry || x0 != eINVAL {
				t.Errorf("memorystatus %d = carry:%v x0:%d, want EINVAL", command, carry, x0)
			}
		}
		p.entitlements = "<plist><dict><key>com.apple.private.memorystatus</key><true/></dict></plist>"
		for _, step := range []struct {
			command, pid, flags, want uint64
			fails                     bool
		}{
			{17, me, 0, 0, false}, {16, me, 1, 0, false}, {17, me, 0, 1, false}, {16, me, 7, 0, false}, {17, me, 0, 0, false},
			{16, 0, 1, eINVAL, true}, {17, 0, 0, eINVAL, true}, {16, 999999, 1, eSRCH, true}, {17, 999999, 0, eSRCH, true},
			{16, 1, 0, 0, false}, {17, 1, 0, 0, false},
		} {
			if x0, carry := call(step.command, step.pid, step.flags); carry != step.fails || x0 != step.want {
				t.Errorf("memorystatus %d of %d with flags %d = carry:%v x0:%d, want carry:%v x0:%d", step.command, step.pid, step.flags, carry, x0, step.fails, step.want)
			}
		}
	})
}

// proc_pidinfo of another user's process, as measured on macOS 27.2: too little room is said
// before the refusal of a flavour that is not answered, the kernel's regions and workqueue are
// refused before the size is looked at, and a flavour whose size is not known, or one of the
// kernel's that is not answered, stops rather than being refused or not found.
func TestProcPidInfoSizeBeforeRefusal(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		procInfo := number(t, "proc_info")
		other := siblingProcess(t, p, 0)
		p.uid = 501
		ask := func(pid, flavor, size uint64) (uint64, bool) {
			x0, carry, _ := p.trap(procInfo, 2, pid, flavor, 0, dataAddr, size)
			return x0, carry
		}
		for flavor, least := range map[uint64]uint64{pidThreadInfo: 112, pidRegionPathInfo3: 1272, pidExitReasonInfo: 32, pidExitReasonBasicInfo: 24, pidThreadCounts: 8} {
			if x0, carry := ask(uint64(other.pid), flavor, least-1); !carry || x0 != eNOMEM {
				t.Errorf("flavor %d of %d bytes: carry:%v x0:%d, want ENOMEM", flavor, least-1, carry, x0)
			}
			if x0, carry := ask(uint64(other.pid), flavor, least); !carry || x0 != ePERM {
				t.Errorf("flavor %d of %d bytes: carry:%v x0:%d, want EPERM", flavor, least, carry, x0)
			}
		}
		if x0, carry, _ := p.trap(procInfo, 2, uint64(other.pid), pidListUPtrs, 0, 0, 0); !carry || x0 != ePERM {
			t.Errorf("flavor 26 with no buffer: carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry := ask(0, pidRegionInfo, 0); !carry || x0 != ePERM {
			t.Errorf("the kernel's regions: carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry := ask(0, pidWorkqueueInfo, 0); !carry || x0 != eINVAL {
			t.Errorf("the kernel's workqueue: carry:%v x0:%d, want EINVAL", carry, x0)
		}
		if x0, carry := ask(0, pidPathInfo, 1024); !carry || x0 != eSRCH {
			t.Errorf("where the kernel's program is: carry:%v x0:%d, want ESRCH", carry, x0)
		}
		p.survey = true
		for _, c := range []struct{ pid, flavor uint64 }{{uint64(other.pid), 35}, {0, 35}, {0, 16}, {0, pidShortBSDInfo}} {
			p.missing = nil
			if x0, carry := ask(c.pid, c.flavor, 4096); !carry || x0 != eNOSYS || len(p.missing) == 0 {
				t.Errorf("flavor %d of pid %d: carry:%v x0:%d, want it to stop", c.flavor, c.pid, carry, x0)
			}
		}
	})
}
