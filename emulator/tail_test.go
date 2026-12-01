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
		// Other Darwin kind (> 4) still stops
		p.survey = true
		p.missing = nil
		if x0, carry, _ := p.trap(getp, 5, 0); !carry || x0 != eNOSYS || len(p.missing) == 0 {
			t.Errorf("getpriority(5, 0) = carry:%v x0:%d missing=%d, want ENOSYS + missing", carry, x0, len(p.missing))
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
		p.entitlements = "<key>com.apple.private.memorystatus</key><true/>"
		if x0, carry, _ := p.trap(msNum, 9, uint64(p.pid), 0, 0, 0); carry || x0 != 0 {
			t.Errorf("entitled memorystatus 9 = carry:%v x0:%d", carry, x0)
		}
		if x0, carry, _ := p.trap(msNum, 10, uint64(p.pid), 0, 0, 0); carry || x0 != 0 {
			t.Errorf("entitled memorystatus 10 = carry:%v x0:%d", carry, x0)
		}
		if x0, carry, _ := p.trap(msNum, 9, uint64(p.pid), 0, 0, 70000); !carry || x0 != eINVAL {
			t.Errorf("memorystatus 9 oversized = carry:%v x0:%d, want EINVAL", carry, x0)
		}
		p.survey = true
		p.missing = nil
		if x0, carry, _ := p.trap(msNum, 8, uint64(p.pid), 0, dataAddr, 16); !carry || x0 != eNOSYS || len(p.missing) == 0 {
			t.Errorf("entitled memorystatus 8 = carry:%v x0:%d missing=%d, want ENOSYS", carry, x0, len(p.missing))
		}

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
		// Fault mask with valid port stops
		if r, _ := threadKP.request(p, 3613, mk3613(userPort, 2, 1, 6)); !r.none {
			t.Errorf("fault mask with valid port should stop")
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

		nKeep := p.newFD(&fd{kind: hostFD, host: hKeep, flags: syscall.O_RDWR})
		_ = p.newFD(&fd{kind: hostFD, host: hDrop, flags: syscall.O_RDWR})
		p.clofork[nKeep] = true // triggers nil-map panic if next.clofork is nil!

		// Also add a dup'd pipe fd to verify refcount accounting on releaseForExec.
		pp := &pipe{readers: 1, writers: 1}
		pf := &fd{kind: pipeFD, pipe: pp, refs: 2}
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
