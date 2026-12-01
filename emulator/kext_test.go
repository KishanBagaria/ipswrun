package emulator

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestIsIOSurfaceMatch(t *testing.T) {
	cases := []struct {
		dict map[string]any
		want bool
	}{
		{map[string]any{"IOProviderClass": "IOSurfaceRoot"}, true},
		{map[string]any{"IOProviderClass": "IOCoreSurfaceRoot"}, true},
		{map[string]any{"IONameMatch": "IOSurfaceRoot"}, true},
		{map[string]any{"IONameMatch": "IOCoreSurfaceRoot"}, true},
		{map[string]any{"IOProviderClass": "AppleKeyStore"}, false},
		{map[string]any{"IONameMatch": "AppleSPU"}, false},
		{map[string]any{}, false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := isIOSurfaceMatch(tc.dict); got != tc.want {
			t.Errorf("isIOSurfaceMatch(%v) = %v, want %v", tc.dict, got, tc.want)
		}
	}
}

// Non-IOSurface IOKit lookups must never fetch the kernelcache or spin up the kext CPU engine.
func TestKextLazyActivation(t *testing.T) {
	p := newProcess(t)
	fetched := 0
	p.m.cfg.KernelCache = func() ([]byte, error) {
		fetched++
		return nil, nil
	}
	onMain(func() {
		class := "AppleKeyStore"
		d := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|16)
		d = append(append(d, "IOProviderClass\x00"...), le32(ioLast|ioStringType<<24|uint32(len(class)))...)
		d = xpcPadded(append(d, class...))
		if ports := p.m.matching(p, d); len(ports) != 0 {
			t.Fatalf("unexpected match for AppleKeyStore: %d", len(ports))
		}
	})
	if fetched != 0 {
		t.Fatalf("KernelCache fetched %d times for non-IOSurface lookup, want 0", fetched)
	}
	if p.m.kext != nil {
		t.Fatalf("kextHost initialized for non-IOSurface lookup")
	}
}

// newTestKextHost creates a minimal kextHost backed by the test process's engine (Hypervisor or
// Unicorn) without loading a kernelcache, for testing the KPI trap boundary, heap, locks, and
// EL1 system-instruction emulation directly.
func newTestKextHost(t *testing.T, p *Process) *kextHost {
	t.Helper()
	k := &kextHost{
		m:          p.m,
		mapped:     map[uint64]uint32{},
		symByName:  map[string]uint64{},
		symByAddr:  map[uint64]string{},
		traps:      map[uint64]*kextTrap{},
		nextStub:   kextStubStart,
		heapNext:   kextHeapBase,
		heapMapped: kextHeapBase,
		allocs:     map[uint64]uint64{},
		freeLists:  map[uint64][]uint64{},
		sharedNext: kextSharedBase,
		procToTask: map[*Process]uint64{},
		taskToProc: map[uint64]*Process{},
		taskRefs:   map[uint64]int{},
		procToBSD:  map[*Process]uint64{},
		bsdToProc:  map[uint64]*Process{},
		memDescs:   map[uint64]*kextMemDesc{},
		memMaps:    map[uint64]*kextMemMap{},
		sharedMaps: map[*sharedMemory]*kextSharedMap{},
		objPorts:   map[uint64]*port{},
		services:   map[string]uint64{},
		zoneSizes:  map[uint64]uint64{},
		rwLocks:    map[uint64]kextRWLock{},
		recLocks:   map[uint64]int{},
		semaphores: map[uint64]int64{},
		cmdGates:   map[uint64]kextCmdGate{},
		sp:         kextStackTop - 0x100,
	}
	uc, err := newEngine(p.m.backend, kextHooks{k})
	if err != nil {
		t.Fatalf("create kext CPU engine: %v", err)
	}
	k.uc = uc
	if err := k.setupEngine(); err != nil {
		k.close()
		t.Fatalf("setupEngine: %v", err)
	}
	t.Cleanup(k.close)
	return k
}

// An unimplemented KPI trap (handler == nil) must stop with StopUnimplemented and name the exact
// kernel symbol rather than returning a fake zero.
func TestKextUnimplementedKPITrap(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	const fnAddr = kextImageBase + 0x10000
	k.mapZero(fnAddr, pageSize, protAll)
	k.patchAddr(fnAddr, "_example_unimplemented_kpi", nil)

	var caught any
	onMain(func() {
		defer func() { caught = recover() }()
		k.call(fnAddr)
	})
	st, ok := caught.(stop)
	if !ok {
		t.Fatalf("expected stop panic on unimplemented KPI, got %T (%v)", caught, caught)
	}
	if st.kind != StopUnimplemented {
		t.Errorf("stop kind = %v, want StopUnimplemented", st.kind)
	}
	if !strings.Contains(st.message, "_example_unimplemented_kpi") {
		t.Errorf("stop message = %q, want symbol name _example_unimplemented_kpi", st.message)
	}
}

// Verify ARM64 execution, KPI trap dispatch, reentrant return, MRS TPIDR_EL1 / DAIF handling,
// heap allocation, and RW lock state tracking across both Hypervisor and Unicorn backends.
func TestKextExecutionKPIAndSysInsn(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	const codePage = kextImageBase + 0x20000
	const helperFn = codePage + 0x000
	const kpiFn = codePage + 0x100
	const sysFn = codePage + 0x200
	k.mapZero(codePage, pageSize, protAll)

	// Patched KPI: returns x0*3 + x1.
	k.patchAddr(kpiFn, "_test_kpi_mul_add", func(k *kextHost) {
		k.setX(0, k.x(0)*3+k.x(1))
	})

	// helperFn(a, b): stp x29, x30, [sp, #-16]!; bl kpiFn; add x0, x0, #1; ldp x29, x30, [sp], #16; ret
	blOff := int32((int64(kpiFn) - int64(helperFn+4)) / 4)
	blInsn := uint32(0x94000000) | (uint32(blOff) & 0x03ffffff)
	k.write(helperFn, le32(
		0xA9BF7BFD, // stp x29, x30, [sp, #-16]!
		blInsn,     // bl kpiFn
		0x91000400, // add x0, x0, #1
		0xA8C17BFD, // ldp x29, x30, [sp], #16
		0xD65F03C0, // ret
	))

	// sysFn(): mrs x0, TPIDR_EL1; mrs x1, DAIF; and x1, x1, #0x200; orr x0, x0, x1; ret
	k.write(sysFn, le32(
		0xD538D080, // mrs x0, TPIDR_EL1
		0xD53B4221, // mrs x1, DAIF
		0x92770021, // and x1, x1, #0x200
		0xAA010000, // orr x0, x0, x1
		0xD65F03C0, // ret
	))

	onMain(func() {
		if got := k.call(helperFn, 10, 5); got != 36 {
			t.Errorf("helperFn(10, 5) = %d, want 36", got)
		}
		if got := k.call(sysFn); got != kextThreadAddr|0x200 {
			t.Errorf("sysFn() = %#x, want %#x (TPIDR_EL1 | DAIF.D)", got, kextThreadAddr|0x200)
		}

		// Heap alloc / zero / free.
		a := k.mallocZero(128)
		if a < kextHeapBase || k.u64(a) != 0 {
			t.Fatalf("mallocZero(128) = %#x, first qword = %#x", a, k.u64(a))
		}
		k.write(a, le64(0x1122334455667788))
		if got := k.u64(a); got != 0x1122334455667788 {
			t.Errorf("heap roundtrip = %#x, want 0x1122334455667788", got)
		}
		k.free(a)

		// RW lock mode tracking: exclusive(2) -> done returns 2; shared(1) -> done returns 1.
		lock := k.mallocZero(64)
		k.setX(0, lock)
		kpiLckRWLockExclusive(k)
		k.setX(0, lock)
		kpiLckRWDone(k)
		if got := k.x(0); got != 2 {
			t.Errorf("lck_rw_done after exclusive = %d, want 2", got)
		}
		k.setX(0, lock)
		kpiLckRWLockShared(k)
		k.setX(0, lock)
		kpiLckRWDone(k)
		if got := k.x(0); got != 1 {
			t.Errorf("lck_rw_done after shared = %d, want 1", got)
		}
	})
}

func TestKextFilesetRejectsNonFileset(t *testing.T) {
	p := newProcess(t)
	if _, err := newKextHost(p.m, []byte("not a mach-o")); err == nil {
		t.Fatal("expected error for invalid kernelcache bytes")
	}
	// Minimal 64-bit Mach-O header with MH_EXECUTE (2) instead of MH_FILESET (12).
	hdr := make([]byte, 32)
	binary.LittleEndian.PutUint32(hdr[0:], 0xfeedfacf) // MH_MAGIC_64
	binary.LittleEndian.PutUint32(hdr[4:], 0x0100000c) // CPU_TYPE_ARM64
	binary.LittleEndian.PutUint32(hdr[12:], 2)         // MH_EXECUTE
	if _, err := newKextHost(p.m, hdr); err == nil || !strings.Contains(err.Error(), "MH_FILESET") {
		t.Fatalf("expected MH_FILESET error, got %v", err)
	}
}

func TestQuarantineResponsibilityGet(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const pol = dataAddr + 0x100
		const args = dataAddr + 0x200
		const outPid = dataAddr + 0x240
		const outVer = dataAddr + 0x248
		p.write(pol, append([]byte("Quarantine"), 0))
		p.write(outPid, le64(0xdeadbeef))
		p.write(outVer, le64(0xdeadbeef))
		// 40-byte struct {pid, outPidAddr, outPidVerAddr, inoutPathLenAddr, outPathBuf}.
		p.write(args, le64(uint64(p.pid), outPid, outVer, 0, 0))
		x0, errBit, stopped := p.trap(381, pol, 180, args)
		if stopped != "" || errBit || x0 != 0 {
			t.Fatalf("mac_syscall(Quarantine, 180): x0=%#x err=%v stopped=%q", x0, errBit, stopped)
		}
		if got := p.u64(outPid); got != uint64(p.pid) {
			t.Errorf("responsibility pid = %d, want %d", got, p.pid)
		}
		if got := p.u64(outVer); got != uint64(p.version) {
			t.Errorf("responsibility version = %d, want %d", got, p.version)
		}
	})
}

func TestKextCopyClientEntitlement(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	const fnAddr = kextImageBase + 0x30000
	k.mapZero(fnAddr, pageSize, protAll)
	k.patchAddr(fnAddr, "__ZN12IOUserClient21copyClientEntitlementEP4taskPKc", kpiCopyClientEntitlement)

	onMain(func() {
		task := k.taskFor(p)
		key := k.allocCString("com.apple.private.iosurfaceinfo")
		defer k.free(key)

		// Unentitled process returns NULL (0).
		if got := k.call(fnAddr, task, key); got != 0 {
			t.Fatalf("unentitled copyClientEntitlement = %#x, want 0", got)
		}

		// Process holding the entitlement must stop with StopUnimplemented rather than returning NULL.
		p.entitlements = `<plist><dict><key>com.apple.private.iosurfaceinfo</key><true/></dict></plist>`
		var caught any
		func() {
			defer func() { caught = recover() }()
			k.call(fnAddr, task, key)
		}()
		st, ok := caught.(stop)
		if !ok || st.kind != StopUnimplemented || !strings.Contains(st.message, "com.apple.private.iosurfaceinfo") {
			t.Fatalf("entitled copyClientEntitlement caught %#v, want StopUnimplemented naming key", caught)
		}
	})
}
