package emulator

import (
	"bytes"
	"slices"
	"testing"
)

func TestProcInfoKernMsgBuf(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		if r := sysProcInfo(p, []uint64{4, 0, 0, 0, dataAddr, 64}); r != -ePERM {
			t.Errorf("non-root proc_info call 4 = %d, want -EPERM", r)
		}
		p.uid = 0
		p.survey = true
		p.missing = nil
		if r := sysProcInfo(p, []uint64{4, 0, 0, 0, dataAddr, 64}); r != -eNOSYS {
			t.Errorf("root proc_info call 4 = %d, want -ENOSYS", r)
		}
		if len(p.missing) == 0 {
			t.Errorf("expected root proc_info call 4 to record unimplemented")
		}
	})
}

func TestSandboxForbiddenTCCManage(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const resAddr, opAddr, argsAddr = dataAddr + 0x40, dataAddr + 0x80, dataAddr + 0x100
		p.write(opAddr, append([]byte("forbidden-tcc-manage"), 0))
		p.write(resAddr, le64(0xaaaa))
		args := slices.Concat(le64(resAddr, uint64(p.pid), opAddr, 0, 0, 0))
		p.write(argsAddr, args)
		if r := p.sandboxCheck([]uint64{0, 2, argsAddr}); r != 0 {
			t.Fatalf("sandboxCheck(forbidden-tcc-manage) = %d, want 0", r)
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
		// PRIO_DARWIN_THREAD: who != 0 is EINVAL
		if r := sysGetpriority(p, []uint64{prioDarwinThread, uint64(p.pid)}); r != -eINVAL {
			t.Errorf("getpriority(THREAD, self) = %d, want -EINVAL", r)
		}
		if r := sysSetpriority(p, []uint64{prioDarwinThread, uint64(p.pid), prioDarwinBG}); r != -eINVAL {
			t.Errorf("setpriority(THREAD, self, BG) = %d, want -EINVAL", r)
		}
		if r := sysGetpriority(p, []uint64{prioDarwinThread, 0}); r != 0 {
			t.Errorf("initial thread BG = %d, want 0", r)
		}
		if r := sysSetpriority(p, []uint64{prioDarwinThread, 0, prioDarwinBG}); r != 0 {
			t.Errorf("setpriority(THREAD, 0, BG) = %d, want 0", r)
		}
		if r := sysGetpriority(p, []uint64{prioDarwinThread, 0}); r != 1 {
			t.Errorf("thread BG after set = %d, want 1", r)
		}
		if r := sysGetpriority(p, []uint64{prioDarwinProcess, 0}); r != 0 {
			t.Errorf("process BG unaffected by thread BG = %d, want 0", r)
		}
		// Non-BG values clear BG (including PRIO_DARWIN_NONUI = 0x1001)
		if r := sysSetpriority(p, []uint64{prioDarwinThread, 0, 0x1001}); r != 0 {
			t.Errorf("setpriority(THREAD, 0, NONUI) = %d, want 0", r)
		}
		if r := sysGetpriority(p, []uint64{prioDarwinThread, 0}); r != 0 {
			t.Errorf("thread BG after NONUI = %d, want 0", r)
		}

		// PRIO_DARWIN_PROCESS
		if r := sysSetpriority(p, []uint64{prioDarwinProcess, 0, prioDarwinBG}); r != 0 {
			t.Errorf("setpriority(PROCESS, 0, BG) = %d, want 0", r)
		}
		if r := sysGetpriority(p, []uint64{prioDarwinProcess, uint64(p.pid)}); r != 1 {
			t.Errorf("getpriority(PROCESS, self) = %d, want 1", r)
		}
		if r := sysGetpriority(p, []uint64{prioDarwinProcess, launchdPID}); r != -ePERM {
			t.Errorf("getpriority(PROCESS, launchd) = %d, want -EPERM", r)
		}
		if r := sysSetpriority(p, []uint64{prioDarwinProcess, launchdPID, prioDarwinBG}); r != -ePERM {
			t.Errorf("setpriority(PROCESS, launchd, BG) = %d, want -EPERM", r)
		}
		if r := sysGetpriority(p, []uint64{prioDarwinProcess, 999999}); r != -eSRCH {
			t.Errorf("getpriority(PROCESS, missing) = %d, want -ESRCH", r)
		}
		// Other Darwin kind (> 4) still stops
		p.survey = true
		p.missing = nil
		if r := sysGetpriority(p, []uint64{5, 0}); r != -eNOSYS || len(p.missing) == 0 {
			t.Errorf("getpriority(5, 0) = %d missing=%d, want -ENOSYS + missing", r, len(p.missing))
		}
	})
}

func TestCsopsPIDOffsetAndSetStatus(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		p.signed = true
		p.platform = true
		p.textOff = 0x4000

		const buf = dataAddr + 0x80
		// CS_OPS_PIDOFFSET ignores size (0, 4, 8) and writes 8-byte textOff
		for _, sz := range []uint64{0, 4, 8} {
			p.write(buf, le64(0xdeadbeef))
			if r := sysCsops(p, []uint64{0, csOpsPIDOffset, buf, sz}); r != 0 {
				t.Errorf("csops(PIDOFFSET, size=%d) = %d, want 0", sz, r)
			}
			if got := p.u64(buf); got != 0x4000 {
				t.Errorf("csops(PIDOFFSET, size=%d) wrote %#x, want 0x4000", sz, got)
			}
		}
		if r := sysCsops(p, []uint64{0, csOpsPIDOffset, 0, 8}); r != -eFAULT {
			t.Errorf("csops(PIDOFFSET, NULL) = %d, want -EFAULT", r)
		}

		// CS_OPS_SET_STATUS
		if r := sysCsops(p, []uint64{0, csOpsSetStatus, buf, 2}); r != -eRANGE {
			t.Errorf("csops(SET_STATUS, size=2) = %d, want -ERANGE", r)
		}
		if r := sysCsops(p, []uint64{launchdPID, csOpsSetStatus, buf, 4}); r != -ePERM {
			t.Errorf("csops(launchd, SET_STATUS) = %d, want -EPERM", r)
		}
		p.write(buf, le32(0x1000|0x2000|0x10000000)) // CS_ENFORCEMENT|CS_REQUIRE_LV + ignored CS_DEBUGGED
		if r := sysCsops(p, []uint64{0, csOpsSetStatus, buf, 4}); r != 0 {
			t.Fatalf("csops(SET_STATUS) = %d, want 0", r)
		}
		if p.extraCSFlags != 0x3000 {
			t.Errorf("extraCSFlags = %#x, want 0x3000", p.extraCSFlags)
		}
		if r := sysCsops(p, []uint64{0, csOpsStatus, buf, 4}); r != 0 {
			t.Fatalf("csops(STATUS) = %d, want 0", r)
		}
		if st := p.u32(buf); st&0x3000 != 0x3000 || st&0x10000000 != 0 {
			t.Errorf("status = %#x, want 0x3000 set and 0x10000000 clear", st)
		}
	})
}

func TestQuarantine84And87(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const argsAddr = dataAddr + 0x100
		const idBuf, dataBuf, trackBuf = dataAddr + 0x200, dataAddr + 0x280, dataAddr + 0x300
		// Missing pointers -> EINVAL
		p.write(argsAddr, make([]byte, 64))
		if r := p.quarantineSelf([]uint64{0, 84, argsAddr}); r != -eINVAL {
			t.Errorf("Quarantine 84 (null ptrs) = %d, want -EINVAL", r)
		}
		// Unquarantined -> idLen=0, dataLen=0, trackLen=0, flags=0
		p.write(argsAddr, le64(99, idBuf, 99, dataBuf, 99, trackBuf, 99, 0))
		if r := p.quarantineSelf([]uint64{0, 84, argsAddr}); r != 0 {
			t.Fatalf("Quarantine 84 (clean) = %d, want 0", r)
		}
		out := p.read(argsAddr, 64)
		if le.Uint64(out[0:]) != 0 || le.Uint64(out[16:]) != 0 || le.Uint64(out[32:]) != 0 || le.Uint64(out[48:]) != 0 {
			t.Errorf("Quarantine 84 (clean) outputs non-zero: %x", out)
		}
		// Apply Quarantine 87 then read back via Quarantine 84
		const policyAddr, idStrAddr, q87Addr = dataAddr + 0x40, dataAddr + 0x60, dataAddr + 0x380
		p.write(policyAddr, append([]byte("Quarantine"), 0))
		p.write(idStrAddr, append([]byte("com.example.qtn"), 0))
		p.write(q87Addr, le64(0, idStrAddr, 0, 0, 0, 0, 0, 0, 6))
		if r := sysMacSyscall(p, []uint64{policyAddr, 87, q87Addr}); r != 0 {
			t.Fatalf("Quarantine 87 = %d, want 0", r)
		}
		p.write(argsAddr, le64(0, idBuf, 0, dataBuf, 0, trackBuf, 0, 0))
		if r := sysMacSyscall(p, []uint64{policyAddr, 84, argsAddr}); r != 0 {
			t.Fatalf("Quarantine 84 after 87 = %d, want 0", r)
		}
		out = p.read(argsAddr, 64)
		idLen := le.Uint64(out[0:])
		flags := le.Uint64(out[48:])
		if idLen != uint64(len("com.example.qtn")) || flags != 6 {
			t.Errorf("Quarantine 84 after 87: idLen=%d flags=%#x", idLen, flags)
		}
		if got := string(p.read(idBuf, idLen)); got != "com.example.qtn" {
			t.Errorf("Quarantine 84 id = %q, want com.example.qtn", got)
		}
	})
}

func TestMemorystatusAndProcessPolicy(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		// memorystatus_control 9/10 unentitled -> EPERM
		if r := sysMemorystatusControl(p, []uint64{9, uint64(p.pid), 0, 0, 0}); r != -ePERM {
			t.Errorf("unentitled memorystatus 9 = %d, want -EPERM", r)
		}
		p.entitlements = "<key>com.apple.private.memorystatus</key><true/>"
		if r := sysMemorystatusControl(p, []uint64{9, uint64(p.pid), 0, 0, 0}); r != 0 {
			t.Errorf("entitled memorystatus 9 = %d, want 0", r)
		}
		if r := sysMemorystatusControl(p, []uint64{10, uint64(p.pid), 0, 0, 0}); r != 0 {
			t.Errorf("entitled memorystatus 10 = %d, want 0", r)
		}
		if r := sysMemorystatusControl(p, []uint64{9, uint64(p.pid), 0, 0, 70000}); r != -eINVAL {
			t.Errorf("memorystatus 9 oversized = %d, want -EINVAL", r)
		}
		// Command 8 still stops for entitled callers
		p.survey = true
		p.missing = nil
		if r := sysMemorystatusControl(p, []uint64{8, uint64(p.pid), 0, dataAddr, 16}); r != -eNOSYS || len(p.missing) == 0 {
			t.Errorf("entitled memorystatus 8 = %d missing=%d, want -ENOSYS + missing", r, len(p.missing))
		}

		// process_policy (1, 10, 4, 3)
		const attrAddr = dataAddr + 0x80
		for _, tc := range []struct {
			attr uint32
			want int64
		}{
			{0, 0}, {1, 0}, {2, -eNOTSUP}, {3, -eNOTSUP}, {4, -eNOTSUP}, {5, 0}, {6, -eINVAL}, {99, -eINVAL},
		} {
			p.write(attrAddr, slices.Concat(le32(tc.attr, 50), le64(60, 0)))
			if r := sysProcessPolicy(p, []uint64{1, 10, 4, 3, attrAddr, uint64(p.pid), 0}); r != tc.want {
				t.Errorf("process_policy attr=%d = %d, want %d", tc.attr, r, tc.want)
			}
		}
		if r := sysProcessPolicy(p, []uint64{1, 10, 4, 3, 0, uint64(p.pid), 0}); r != -eFAULT {
			t.Errorf("process_policy NULL attr = %d, want -EFAULT", r)
		}
		if r := sysProcessPolicy(p, []uint64{1, 10, 4, 3, attrAddr, launchdPID, 0}); r != -ePERM {
			t.Errorf("process_policy launchd = %d, want -EPERM", r)
		}
		if r := sysProcessPolicy(p, []uint64{1, 10, 4, 3, attrAddr, 999999, 0}); r != -eSRCH {
			t.Errorf("process_policy missing pid = %d, want -ESRCH", r)
		}
		p.missing = nil
		if r := sysProcessPolicy(p, []uint64{2, 10, 4, 3, attrAddr, uint64(p.pid), 0}); r != -eNOSYS || len(p.missing) == 0 {
			t.Errorf("process_policy unknown scope = %d missing=%d, want -ENOSYS + missing", r, len(p.missing))
		}
	})
}

func TestHostAndThreadTailMIG(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// 201: host_kernel_version stops without version, encodes c_string with version
		if rep := migHostKernelVersion(p, make([]byte, 24)); !rep.none {
			t.Errorf("host_kernel_version without version should return none")
		}
		p.m.cfg.KernelReading = func(_ string, _ func([]byte) ([]byte, error)) ([]byte, error) {
			return []byte("Darwin Kernel Version 27.2.0: test; root:xnu-1/RELEASE_ARM64_T8103"), nil
		}
		rep := migHostKernelVersion(p, make([]byte, 24))
		if rep.none || len(rep.body) < 20 {
			t.Fatalf("host_kernel_version failed: none=%v len=%d", rep.none, len(rep.body))
		}
		cnt := le.Uint32(rep.body[16:20])
		if want := uint32(len("Darwin Kernel Version 27.2.0: test; root:xnu-1/RELEASE_ARM64_T8103") + 1); cnt != want {
			t.Errorf("host_kernel_version cnt=%d, want %d", cnt, want)
		}
		if !bytes.HasPrefix(rep.body[20:], []byte("Darwin Kernel Version 27.2.0: test; root:xnu-1/RELEASE_ARM64_T8103\x00")) {
			t.Errorf("host_kernel_version body mismatch: %q", rep.body[20:])
		}
		if (len(rep.body)-20)%4 != 0 {
			t.Errorf("host_kernel_version string not 4-byte padded: %d", len(rep.body)-20)
		}

		// 204: host_processor_info
		req204 := append(make([]byte, 32), le32(1)...)
		r204 := migHostProcessorInfo(p, req204)
		if !r204.complex || len(r204.memory) != 1 || len(r204.memory[0].data) != 20 {
			t.Fatalf("host_processor_info(BASIC) bad reply: %+v", r204)
		}
		if le.Uint32(r204.memory[0].data[0:4]) != cpuARM64 || le.Uint32(r204.memory[0].data[8:12]) != 1 || le.Uint32(r204.memory[0].data[16:20]) != 0 {
			t.Errorf("host_processor_info(BASIC) unexpected words: %x", r204.memory[0].data)
		}
		req204Bad := append(make([]byte, 32), le32(99)...)
		if got := le.Uint32(migHostProcessorInfo(p, req204Bad).body[8:12]); got != kernFailure {
			t.Errorf("host_processor_info(99) ret=%d, want KERN_FAILURE(5)", got)
		}

		// 213 + 4009 + 4000 + 3624
		r213 := migHostProcessorSetDefault(p, make([]byte, 24))
		if !r213.complex || len(r213.body) < 16 {
			t.Fatalf("processor_set_default bad reply")
		}
		psetPort := le.Uint32(r213.body[4:8])
		// 4009: PROCESSOR_SET_BASIC_INFO (5)
		req4009 := append(make([]byte, 32), le32(5, 2)...)
		r4009 := migProcessorSetInfo(p, req4009)
		if !r4009.complex || le.Uint32(r4009.body[24:28]) != 2 || le.Uint32(r4009.body[28:32]) != 1 || le.Uint32(r4009.body[32:36]) != 1 {
			t.Errorf("processor_set_info(BASIC) bad reply: %x", r4009.body)
		}
		req4009Small := append(make([]byte, 32), le32(5, 1)...)
		if got := le.Uint32(migProcessorSetInfo(p, req4009Small).body[8:12]); got != kernFailure {
			t.Errorf("processor_set_info(BASIC, cnt=1) = %d, want KERN_FAILURE", got)
		}
		// 4000: PROCESSOR_SET_LOAD_INFO (4)
		req4000 := append(make([]byte, 32), le32(4, 4)...)
		r4000 := migProcessorSetStatistics(p, req4000)
		if le.Uint32(r4000.body[8:12]) != 0 || le.Uint32(r4000.body[12:16]) != 4 || le.Uint32(r4000.body[28:32]) != 1000 {
			t.Errorf("processor_set_statistics(LOAD) bad reply: %x", r4000.body)
		}
		// 3624: thread_set_policy rejects psetPort (name port) and null port with KERN_INVALID_ARGUMENT
		mk3624 := func(portName uint32) []byte {
			b := make([]byte, 60)
			le.PutUint32(b[0:4], bitsComplex)
			le.PutUint32(b[24:28], 1)
			copy(b[28:40], portDescriptor(portName, copySend))
			return b
		}
		if got := le.Uint32(migThreadSetPolicy(p, mk3624(psetPort)).body[8:12]); got != kernInvalidArg {
			t.Errorf("thread_set_policy(psetName) = %d, want KERN_INVALID_ARGUMENT", got)
		}
		if got := le.Uint32(migThreadSetPolicy(p, mk3624(0)).body[8:12]); got != kernInvalidArg {
			t.Errorf("thread_set_policy(NULL) = %d, want KERN_INVALID_ARGUMENT", got)
		}
		if rep := migThreadSetPolicy(p, mk3624(p.kernelSelf(&p.m.host, kindHost))); !rep.none {
			t.Errorf("thread_set_policy(non-pset) should return none")
		}

		// 3613: thread_set_exception_ports
		mk3613 := func(portName, mask uint32) []byte {
			b := make([]byte, 60)
			le.PutUint32(b[0:4], bitsComplex)
			le.PutUint32(b[24:28], 1)
			le.PutUint32(b[28:32], portName)
			le.PutUint32(b[48:52], mask)
			return b
		}
		if got := le.Uint32(migThreadSetExceptionPorts(p, mk3613(0, 1<<14)).body[8:12]); got != kernInvalidArg {
			t.Errorf("thread_set_exception_ports(invalid mask) = %d, want KERN_INVALID_ARGUMENT", got)
		}
		if got := le.Uint32(migThreadSetExceptionPorts(p, mk3613(0, 2)).body[8:12]); got != 0 {
			t.Errorf("thread_set_exception_ports(null, BAD_ACCESS) = %d, want 0", got)
		}
		if got := le.Uint32(migThreadSetExceptionPorts(p, mk3613(0x999, 1<<11)).body[8:12]); got != 0 {
			t.Errorf("thread_set_exception_ports(port, RESOURCE) = %d, want 0", got)
		}
		if rep := migThreadSetExceptionPorts(p, mk3613(0x999, 2)); !rep.none {
			t.Errorf("thread_set_exception_ports(port, BAD_ACCESS) should return none")
		}

		// HOST_BASIC_INFO physical/logical CPU count == 1
		req200 := append(make([]byte, 32), le32(1, 12)...)
		r200 := migHostInfo(p, req200)
		// words start at offset 16 (ndr 8 + ret 4 + cnt 4): physical_cpu is word 6 (+40), logical_cpu is word 8 (+48)
		if le.Uint32(r200.body[16+6*4:]) != 1 || le.Uint32(r200.body[16+8*4:]) != 1 {
			t.Errorf("HOST_BASIC_INFO phys=%d log=%d, want 1, 1", le.Uint32(r200.body[16+6*4:]), le.Uint32(r200.body[16+8*4:]))
		}
	})
}
