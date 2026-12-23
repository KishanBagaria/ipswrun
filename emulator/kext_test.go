package emulator

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

func TestCanonicalServiceNameAndMatching(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"IOSurfaceRoot", "IOSurfaceRoot"},
		{"IOCoreSurfaceRoot", "IOSurfaceRoot"},
		{"AppleKeyStore", "AppleKeyStore"},
		{"com_apple_driver_FairPlayIOKit", "com_apple_driver_FairPlayIOKit"},
	}
	for _, tc := range cases {
		if got := canonicalServiceName(tc.in); got != tc.want {
			t.Errorf("canonicalServiceName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	p := newProcess(t)
	k := newTestKextHost(t, p)
	p.m.kext = k
	const surfObj, fpObj = 0x111000, 0x222000
	k.services["IOSurfaceRoot"] = surfObj
	k.services["com_apple_driver_FairPlayIOKit"] = fpObj
	k.registered[surfObj] = true
	k.registered[fpObj] = true

	matchDict := func(key, val string) []byte {
		d := le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|uint32(len(key)+1))
		d = xpcPadded(append(append(d, key...), 0))
		d = append(d, le32(ioLast|ioStringType<<24|uint32(len(val)))...)
		return xpcPadded(append(d, val...))
	}
	for _, tc := range []struct {
		key, val string
		wantObj  uint64
		wantCls  string
	}{
		{"IOProviderClass", "IOSurfaceRoot", surfObj, "IOSurfaceRoot"},
		{"IOProviderClass", "IOCoreSurfaceRoot", surfObj, "IOSurfaceRoot"},
		{"IONameMatch", "IOCoreSurfaceRoot", surfObj, "IOSurfaceRoot"},
		{"IOProviderClass", "com_apple_driver_FairPlayIOKit", fpObj, "com_apple_driver_FairPlayIOKit"},
		{"IONameMatch", "com_apple_driver_FairPlayIOKit", fpObj, "com_apple_driver_FairPlayIOKit"},
		{"IOProviderClass", "AppleSPU", 0, ""},
	} {
		got := p.m.matching(p, matchDict(tc.key, tc.val))
		if tc.wantObj == 0 {
			if len(got) != 0 {
				t.Errorf("matching(%s=%s) = %d items, want 0", tc.key, tc.val, len(got))
			}
			continue
		}
		if len(got) != 1 {
			t.Fatalf("matching(%s=%s) = %d items, want 1", tc.key, tc.val, len(got))
		}
		ks, ok := got[0].(kextService)
		if !ok || ks.obj != tc.wantObj || ks.class != tc.wantCls {
			t.Errorf("matching(%s=%s) = %#v, want kextService{obj:%#x class:%s}", tc.key, tc.val, got[0], tc.wantObj, tc.wantCls)
		}
	}
}

// An IOKit lookup of a class no driver of the kernelcache's IOResources personalities has
// never spins up the kext CPU engine: at most the kernelcache is read for its personalities.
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
	if fetched > 1 {
		t.Fatalf("KernelCache fetched %d times for one lookup, want at most once", fetched)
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
		m:            p.m,
		mapped:       map[uint64]uint32{},
		symByName:    map[string]uint64{},
		symByAddr:    map[uint64]string{},
		traps:        map[uint64]*kextTrap{},
		nextStub:     kextStubStart,
		heapNext:     kextHeapBase,
		heapMapped:   kextHeapBase,
		allocs:       map[uint64]uint64{},
		freeLists:    map[uint64][]uint64{},
		sharedNext:   kextSharedBase,
		procToTask:   map[*Process]uint64{},
		taskToProc:   map[uint64]*Process{},
		taskRefs:     map[uint64]int{},
		procToBSD:    map[*Process]uint64{},
		bsdToProc:    map[uint64]*Process{},
		memDescs:     map[uint64]*kextMemDesc{},
		memMaps:      map[uint64]*kextMemMap{},
		sharedMaps:   map[*sharedMemory]*kextSharedMap{},
		objPorts:     map[uint64]*port{},
		services:     map[string]uint64{},
		serviceNames: map[string]uint64{},
		metaClasses:  map[string]*kextMetaClass{},
		metaByAddr:   map[uint64]*kextMetaClass{},
		metaAlloc:    map[string]kextMetaAlloc{},
		loadedKexts:  map[string]bool{},
		inited:       map[string]bool{},
		categories:   map[string]bool{},
		drivers:      map[string]uint64{},
		registered:   map[uint64]bool{},
		servicePorts: map[string]*port{},
		ipcPorts:     map[uint64]*port{},
		portToIPC:    map[*port]uint64{},
		vmCopies:     map[uint64][]byte{},
		zoneSizes:    map[uint64]uint64{},
		rwLocks:      map[uint64]kextRWLock{},
		recLocks:     map[uint64]int{},
		semaphores:   map[uint64]int64{},
		cmdGates:     map[uint64]kextCmdGate{},
		threadCalls:  map[uint64]*kextThreadCall{},
		sp:           kextStackTop - 0x100,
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

func TestKextMemMapUnmapAndFreeUnmapsGuest(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	onMain(func() {
		// Install a trivial allocClass / releaseOSObject via metaAlloc so createMappingInTask works without a kernelcache.
		const allocFn = kextImageBase + 0x40000
		const releaseFn = kextImageBase + 0x40100
		const retainFn = kextImageBase + 0x40200
		k.mapZero(allocFn, pageSize, protAll)
		k.patchAddr(allocFn, "_test_alloc_obj", func(k *kextHost) {
			k.setX(0, k.mallocZero(64))
		})
		refCounts := map[uint64]int{}
		k.patchAddr(retainFn, "__ZNK8OSObject6retainEv", func(k *kextHost) {
			refCounts[k.x(0)]++
			k.setX(0, 0)
		})
		k.patchAddr(releaseFn, "__ZNK8OSObject7releaseEv", func(k *kextHost) {
			refCounts[k.x(0)]--
			k.setX(0, 0)
		})
		k.registerSymbol("__ZNK8OSObject6retainEv", retainFn)
		k.registerSymbol("__ZNK8OSObject7releaseEv", releaseFn)
		k.metaAlloc = map[string]kextMetaAlloc{
			"IOBufferMemoryDescriptor": {metaAddr: 1, allocFn: allocFn},
			"IOMemoryMap":              {metaAddr: 2, allocFn: allocFn},
		}

		task := k.taskFor(p)
		mdObj := k.allocBufferMD(task, 0, pageSize, pageSize)
		if mdObj == 0 {
			t.Fatal("allocBufferMD returned 0")
		}
		md := k.memDescs[mdObj]
		if md == nil || md.shared == nil {
			t.Fatal("expected shared-backed kextMemDesc")
		}
		if sm := k.sharedMaps[md.shared]; sm == nil || sm.refs != 1 {
			t.Fatalf("sharedMaps refs = %+v, want refs=1", sm)
		}

		// Map into guest process and verify unmap() actually unmaps guest VA (#1).
		k.setX(0, mdObj)
		k.setX(1, task)
		k.setX(2, 0)
		k.setX(3, ioMapAnywhere)
		k.setX(4, 0)
		k.setX(5, pageSize)
		kpiMDCreateMappingInTask(k)
		mapObj1 := k.x(0)
		if mapObj1 == 0 {
			t.Fatal("createMappingInTask returned 0")
		}
		if refCounts[mdObj] != 1 {
			t.Errorf("mdObj retain count after map = %d, want 1", refCounts[mdObj])
		}
		mm1 := k.memMaps[mapObj1]
		guestAddr1 := mm1.guestAddr
		if guestAddr1 == 0 || p.findRegion(guestAddr1) == nil {
			t.Fatalf("expected mapped guest region at %#x", guestAddr1)
		}
		if p.footprint.IOKit != pageSize || p.footprint.Alternate != 0 {
			t.Fatalf("IOKit before fault: %+v", p.footprint)
		}
		beforeFault := p.footprint.Total.balance() - p.footprint.Tables
		// Touch the page so it is mapped in the CPU engine too.
		p.write(guestAddr1, le64(0xfeedfacecafebeef))
		if !p.isMapped(guestAddr1) {
			t.Fatalf("expected page %#x mapped in guest engine", guestAddr1)
		}

		if p.footprint.Alternate != pageSize || p.footprint.Total.balance()-p.footprint.Tables != beforeFault {
			t.Fatalf("IOKit double charge: %+v", p.footprint)
		}
		k.setX(0, mapObj1)
		kpiMemMapUnmap(k)
		if p.footprint.IOKit != 0 || p.footprint.Alternate != 0 || p.footprint.Total.balance()-p.footprint.Tables != beforeFault-pageSize {
			t.Fatalf("IOKit after unmap: %+v", p.footprint)
		}
		if mm1.guestAddr != 0 {
			t.Errorf("mm1.guestAddr after unmap = %#x, want 0", mm1.guestAddr)
		}
		if p.findRegion(guestAddr1) != nil || p.isMapped(guestAddr1) {
			t.Errorf("guest region %#x still mapped after kpiMemMapUnmap", guestAddr1)
		}
		k.setX(0, mapObj1)
		kpiMemMapFree(k)
		if refCounts[mdObj] != 0 {
			t.Errorf("mdObj retain count after map free = %d, want 0", refCounts[mdObj])
		}

		// Map a second time and verify kpiMemMapFree unmaps directly (#1).
		k.setX(0, mdObj)
		k.setX(1, task)
		k.setX(2, 0)
		k.setX(3, ioMapAnywhere)
		k.setX(4, 0)
		k.setX(5, pageSize)
		kpiMDCreateMappingInTask(k)
		mapObj2 := k.x(0)
		guestAddr2 := k.memMaps[mapObj2].guestAddr
		p.write(guestAddr2, le64(0x1234))
		k.setX(0, mapObj2)
		kpiMemMapFree(k)
		if p.findRegion(guestAddr2) != nil || p.isMapped(guestAddr2) {
			t.Errorf("guest region %#x still mapped after kpiMemMapFree", guestAddr2)
		}

		// Freeing the last descriptor unmaps sharedMemory from kext engine (#8a).
		s := md.shared
		kextAddr := md.kextAddr
		k.setX(0, mdObj)
		kpiMemDescFree(k)
		if k.sharedMaps[s] != nil {
			t.Errorf("sharedMemory still in k.sharedMaps after last descriptor freed")
		}
		if _, mapped := k.mapped[kextAddr/pageSize]; mapped {
			t.Errorf("kext page %#x still tracked in k.mapped after unmapSharedInKext", kextAddr)
		}

		// User mapping of a kernel-only (shared == nil) descriptor must fail, never leaking kextAddr (#14).
		kernOnlyObj := k.mallocZero(64)
		k.memDescs[kernOnlyObj] = &kextMemDesc{kextAddr: kextHeapBase, size: pageSize, capacity: pageSize}
		k.setX(0, kernOnlyObj)
		k.setX(1, task)
		k.setX(2, 0)
		k.setX(3, ioMapAnywhere)
		k.setX(4, 0)
		k.setX(5, pageSize)
		kpiMDCreateMappingInTask(k)
		if got := k.x(0); got != 0 {
			t.Errorf("createMappingInTask on user task with nil shared returned %#x, want 0", got)
		}
	})
}

func TestKextCopyioAndMDReadWriteFaults(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	onMain(func() {
		k.caller = p
		defer func() { k.caller = nil }()

		kbuf := k.mallocZero(64)
		defer k.free(kbuf)
		k.write(kbuf, []byte("hello-kext"))

		// Valid copyout + copyin roundtrip.
		const guestBuf = dataAddr + 0x400
		k.setX(0, kbuf)
		k.setX(1, guestBuf)
		k.setX(2, 10)
		kpiCopyout(k)
		if got := k.x(0); got != 0 {
			t.Fatalf("valid copyout = %d, want 0", got)
		}
		kbuf2 := k.mallocZero(64)
		defer k.free(kbuf2)
		k.setX(0, guestBuf)
		k.setX(1, kbuf2)
		k.setX(2, 10)
		kpiCopyin(k)
		if got := k.x(0); got != 0 || string(k.read(kbuf2, 10)) != "hello-kext" {
			t.Fatalf("valid copyin = %d %q, want 0 \"hello-kext\"", k.x(0), string(k.read(kbuf2, 10)))
		}

		// Unmapped / NULL guest pointers must return EFAULT, never panic with fault (#2).
		k.setX(0, 0)
		k.setX(1, kbuf2)
		k.setX(2, 8)
		kpiCopyin(k)
		if got := k.x(0); got != eFAULT {
			t.Errorf("copyin(NULL) = %d, want EFAULT (%d)", got, eFAULT)
		}
		k.setX(0, kbuf)
		k.setX(1, 0x12340000)
		k.setX(2, 8)
		kpiCopyout(k)
		if got := k.x(0); got != eFAULT {
			t.Errorf("copyout(unmapped) = %d, want EFAULT (%d)", got, eFAULT)
		}
		// Read-only guest page must return EFAULT on copyout.
		roAddr, ok := p.alloc(pageSize, allocation{kind: zeroRegion, name: "ro-test", deny: denied(1)})
		if !ok {
			t.Fatal("alloc ro page failed")
		}
		k.setX(0, kbuf)
		k.setX(1, roAddr)
		k.setX(2, 8)
		kpiCopyout(k)
		if got := k.x(0); got != eFAULT {
			t.Errorf("copyout(read-only) = %d, want EFAULT (%d)", got, eFAULT)
		}
		// Exceeding COPYIO_MAX_SIZE must return EFAULT.
		k.setX(0, guestBuf)
		k.setX(1, kbuf2)
		k.setX(2, copyIOMaxSize+1)
		kpiCopyin(k)
		if got := k.x(0); got != eFAULT {
			t.Errorf("copyin(>COPYIO_MAX_SIZE) = %d, want EFAULT (%d)", got, eFAULT)
		}

		// kpiMDReadBytes / kpiMDWriteBytes on bad userProc VA must return 0 bytes instead of panicking (#2).
		badMD := k.mallocZero(64)
		k.memDescs[badMD] = &kextMemDesc{userProc: p, userAddr: 0x12340000, size: 64, capacity: 64}
		k.setX(0, badMD)
		k.setX(1, 0)
		k.setX(2, kbuf2)
		k.setX(3, 16)
		kpiMDReadBytes(k)
		if got := k.x(0); got != 0 {
			t.Errorf("MDReadBytes(unmapped user) = %d, want 0", got)
		}
		k.setX(0, badMD)
		k.setX(1, 0)
		k.setX(2, kbuf)
		k.setX(3, 16)
		kpiMDWriteBytes(k)
		if got := k.x(0); got != 0 {
			t.Errorf("MDWriteBytes(unmapped user) = %d, want 0", got)
		}
	})
}

func TestKextKernelThreadStartPriority(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	onMain(func() {
		out2 := k.mallocZero(8)
		out3 := k.mallocZero(8)
		k.booting = true

		// kernel_thread_start(cont, param, &thread) writes to x2.
		k.setX(0, kextImageBase)
		k.setX(1, 0)
		k.setX(2, out2)
		kpiKernelThreadStart(k)
		if k.x(0) != 0 || k.u64(out2) == 0 {
			t.Fatalf("kernel_thread_start: ret=%d out=%#x", k.x(0), k.u64(out2))
		}

		// kernel_thread_start_priority(cont, param, prio=31, &thread) writes to x3, not x2 (#3).
		k.setX(0, kextImageBase)
		k.setX(1, 0)
		k.setX(2, 31) // priority integer — would crash if treated as pointer!
		k.setX(3, out3)
		kpiKernelThreadStartPriority(k)
		if k.x(0) != 0 || k.u64(out3) == 0 {
			t.Fatalf("kernel_thread_start_priority: ret=%d out=%#x", k.x(0), k.u64(out3))
		}

		// Each is a thread made to run, as one started once the kernel is up is.
		if len(k.runnableThreads) != 2 || k.u64(out2) != k.runnableThreads[0].obj || k.u64(out3) != k.runnableThreads[1].obj {
			t.Fatalf("kernel_thread_start(_priority) during boot: runnable %+v", k.runnableThreads)
		}
		k.runnableThreads, k.kernelThreads = nil, nil

		// A kext's thread started once the kernel is up is made, to run, with its own thread_t.
		k.booting = false
		k.write(out3, le64(0))
		k.setX(0, kextImageBase)
		k.setX(1, 0x1234)
		k.setX(2, 31)
		k.setX(3, out3)
		kpiKernelThreadStartPriority(k)
		if len(k.runnableThreads) != 1 || k.runnableThreads[0].fn != kextImageBase || k.runnableThreads[0].param != 0x1234 {
			t.Fatalf("post-boot kernel_thread_start_priority: runnable %+v, want one running %#x with 0x1234", k.runnableThreads, kextImageBase)
		}
		if k.x(0) != 0 || k.u64(out3) != k.runnableThreads[0].obj || k.u64(out3) == 0 {
			t.Fatalf("post-boot kernel_thread_start_priority: ret=%d out=%#x", k.x(0), k.u64(out3))
		}
		k.runnableThreads, k.kernelThreads = nil, nil
	})
}

func TestKextMachineCloseWithRegisteredUserClient(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	// Attach kextHost to the machine and register an ioConnection backed by kextUserClient (#5).
	p.m.kext = k
	const closeFn = kextImageBase + 0x50000
	k.mapZero(closeFn, pageSize, protAll)
	closedCalled := 0
	k.patchAddr(closeFn, "__ZN12IOUserClient11clientCloseEv", func(k *kextHost) {
		closedCalled++
		k.setX(0, 0)
	})
	k.registerSymbol("__ZN12IOUserClient11clientCloseEv", closeFn)

	onMain(func() {
		uc := &kextUserClient{k: k, proc: p, ptr: k.mallocZero(64)}
		connName := p.kernelRight(&ioConnection{client: uc})
		p.registered[0] = p.takeIn(connName, moveSend)

		// Machine.Close() must not panic on nil k.uc and should close client cleanly.
		p.m.Close()
		if closedCalled != 1 {
			t.Errorf("clientClose called %d times during Machine.Close(), want 1", closedCalled)
		}
		// Calling closeUserClient after k.uc == nil must also be a safe no-op.
		k.closeUserClient(p, 0x1000)
	})
}

func TestKextProcPIDVersion(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		target := &Process{pid: 733, unique: 2143, version: 41}
		proc := k.bsdProcFor(target)
		for _, version := range []uint32{41, 42, 0x80000001} {
			target.version = version
			k.setX(0, proc)
			kpiProcPIDVersion(k)
			if got := k.x(0); got != uint64(version) {
				t.Fatalf("proc_pidversion = %d, want %d", got, version)
			}
		}
	})
}

func TestKextTaskAndBSDProcHeapAllocationAndCleanup(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	onMain(func() {
		seen := map[uint64]bool{}
		procs := make([]*Process, 120)
		for i := range procs {
			gp := &Process{pid: uint32(1000 + i)}
			procs[i] = gp
			tk := k.taskFor(gp)
			bp := k.bsdProcFor(gp)
			if tk < kextHeapBase || bp < kextHeapBase {
				t.Fatalf("process %d: task=%#x bsd=%#x not on kext heap", i, tk, bp)
			}
			if seen[tk] || seen[bp] || tk == bp {
				t.Fatalf("process %d: colliding slot task=%#x bsd=%#x", i, tk, bp)
			}
			seen[tk] = true
			seen[bp] = true
		}
		// Simulate task_reference holding a task alive past process exit until task_deallocate (#7).
		gp0 := procs[0]
		t0 := k.taskFor(gp0)
		k.setX(0, t0)
		kpiTaskReference(k)
		gp0.exited = true
		k.releaseProcess(gp0)
		if k.procToBSD[gp0] != 0 {
			t.Errorf("bsdProc entry not cleaned up on releaseProcess")
		}
		if k.taskToProc[t0] == nil {
			t.Errorf("task entry released while task_reference still held")
		}
		k.setX(0, t0)
		kpiTaskDeallocate(k)
		if k.taskToProc[t0] != nil || k.procToTask[gp0] != 0 {
			t.Errorf("task entry leaked after final task_deallocate on exited process")
		}
	})
}

func TestKextRecursiveLockSemaphoreSysctlAndTimebase(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	onMain(func() {
		// IORecursiveLockHaveLock (#9).
		rl := k.mallocZero(64)
		k.setX(0, rl)
		kpiRecLockHaveLock(k)
		if k.x(0) != 0 {
			t.Fatalf("HaveLock unlocked = %d, want 0", k.x(0))
		}
		k.setX(0, rl)
		kpiRecLockLock(k)
		k.setX(0, rl)
		kpiRecLockLock(k)
		k.setX(0, rl)
		kpiRecLockUnlock(k)
		k.setX(0, rl)
		kpiRecLockHaveLock(k)
		if k.x(0) != 1 {
			t.Fatalf("HaveLock depth=1 = %d, want 1", k.x(0))
		}
		k.setX(0, rl)
		kpiRecLockUnlock(k)
		k.setX(0, rl)
		kpiRecLockHaveLock(k)
		if k.x(0) != 0 {
			t.Fatalf("HaveLock after final unlock = %d, want 0", k.x(0))
		}

		// Semaphore counting and blocking StopUnimplemented (#9).
		semOut := k.mallocZero(8)
		k.setX(0, kextTaskAddr)
		k.setX(1, semOut)
		k.setX(2, 0)
		k.setX(3, 1)
		kpiSemaphoreCreate(k)
		sem := k.u64(semOut)
		k.setX(0, sem)
		kpiSemaphoreWait(k) // decrements 1 -> 0
		if k.x(0) != 0 {
			t.Fatalf("semaphore_wait(count=1) = %d, want 0", k.x(0))
		}
		k.setX(0, sem)
		k.setX(1, 0) // zero timeout
		kpiSemaphoreTimedWait(k)
		if k.x(0) != 49 { // KERN_OPERATION_TIMED_OUT
			t.Fatalf("semaphore_timedwait(count=0, timeout=0) = %d, want 49", k.x(0))
		}
		var caught any
		func() {
			defer func() { caught = recover() }()
			k.setX(0, sem)
			kpiSemaphoreWait(k)
		}()
		if st, ok := caught.(stop); !ok || st.kind != StopUnimplemented {
			t.Fatalf("blocking semaphore_wait caught %#v, want StopUnimplemented", caught)
		}
		k.setX(0, sem)
		kpiSemaphoreSignal(k)
		k.setX(0, sem)
		kpiSemaphoreWait(k)
		if k.x(0) != 0 {
			t.Fatalf("semaphore_wait after signal = %d, want 0", k.x(0))
		}

		// _sysctlbyname (#9).
		name := k.allocCString("hw.cachelinesize")
		oldp := k.mallocZero(8)
		oldlenp := k.mallocZero(8)
		k.write(oldlenp, le64(8))
		k.setX(0, name)
		k.setX(1, oldp)
		k.setX(2, oldlenp)
		k.setX(3, 0)
		k.setX(4, 0)
		kpiSysctlByName(k)
		if k.x(0) != 0 || k.u64(oldp) != 128 || k.u64(oldlenp) != 8 {
			t.Errorf("sysctlbyname(hw.cachelinesize) = ret %d val %d len %d, want 0 128 8", k.x(0), k.u64(oldp), k.u64(oldlenp))
		}
		badName := k.allocCString("kern.nonexistent_test_oid")
		k.setX(0, badName)
		k.setX(1, oldp)
		k.setX(2, oldlenp)
		k.setX(3, 0)
		kpiSysctlByName(k)
		if k.x(0) != eNOENT {
			t.Errorf("sysctlbyname(unknown) = %d, want ENOENT (%d)", k.x(0), eNOENT)
		}

		// Timebase matches clock.ticks() uptime, not Unix epoch (#13).
		before := k.m.clock.ticks()
		kpiMachAbsoluteTime(k)
		gotTicks := k.x(0)
		after := k.m.clock.ticks()
		if gotTicks < before || gotTicks > after+24_000_000 {
			t.Errorf("mach_absolute_time = %d, outside uptime window [%d, %d]", gotTicks, before, after)
		}
		dlOut := k.mallocZero(8)
		// Pass dirty upper 32 bits in x0/x1 to verify uint32 narrowing (#13).
		k.setX(0, 0xdeadbeef00000001)
		k.setX(1, 0xcafebabe3b9aca00) // 1e9 ns (1 second)
		k.setX(2, dlOut)
		kpiClockIntervalToDeadline(k)
		dl := k.u64(dlOut)
		if dl < gotTicks+24_000_000-1000 || dl > after+48_000_000 {
			t.Errorf("clock_interval_to_deadline(1s) = %d, want ~%d", dl, gotTicks+24_000_000)
		}
	})
}

func TestKextMallocAlignedBoundsAndOverflow(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	onMain(func() {
		// Aligned allocations (#14).
		for _, alignReq := range []uint64{64, 4096, pageSize} {
			_ = k.malloc(16) // advance heapNext off alignment boundary
			k.setX(0, 128)
			k.setX(1, alignReq)
			kpiMallocAligned(k)
			addr := k.x(0)
			if addr == 0 || addr%alignReq != 0 {
				t.Errorf("IOMallocAligned(128, %d) = %#x, not aligned", alignReq, addr)
			}
		}

		// Split kalloc_ext vs kalloc_data ABI (#14): small kheap ID in x0 must NOT be treated as size.
		k.setX(0, 1) // KHEAP ID = 1
		k.setX(1, 256)
		kpiKallocExt(k)
		if k.x(0) == 0 || k.x(1) != 256 {
			t.Errorf("kpiKallocExt(kheap=1, size=256) = (%#x, %d), want size 256", k.x(0), k.x(1))
		}

		// Unsigned overflow guards (#14).
		mdObj := k.mallocZero(64)
		k.memDescs[mdObj] = &kextMemDesc{kextAddr: kextHeapBase, size: 64, capacity: 128}
		k.setX(0, mdObj)
		k.setX(1, ^uint64(0)-8)
		k.setX(2, 16)
		kpiBufferMDGetBytesNoCopyRange(k)
		if k.x(0) != 0 {
			t.Errorf("GetBytesNoCopyRange overflow returned %#x, want 0", k.x(0))
		}
		k.setX(0, mdObj)
		k.setX(1, kextHeapBase)
		k.setX(2, ^uint64(0))
		kpiBufferMDAppendBytes(k)
		if k.x(0) != 0 {
			t.Errorf("AppendBytes overflow/nil-shared returned %d, want 0", k.x(0))
		}
		if got := k.allocBufferMD(kextTaskAddr, 0, ^uint64(0), pageSize); got != 0 {
			t.Errorf("allocBufferMD(MaxUint64) = %#x, want 0", got)
		}
		k.setX(0, mdObj)
		k.setX(1, 100)
		k.setX(2, 64)
		k.setX(3, 0)
		kpiSubMDWithSubRange(k)
		if k.x(0) != 0 {
			t.Errorf("SubMD out-of-range returned %#x, want 0", k.x(0))
		}
	})
}

func TestKextStackOverflowSIMDAndDecodeBaseReg(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	// Instruction base register decoding (#15).
	if rn, rm, ok := decodeLoadStoreBaseRegs(0xF9400420); !ok || rn != 1 || rm != -1 { // ldr x0, [x1, #8]
		t.Errorf("decode ldr imm = (%d, %d, %v), want (1, -1, true)", rn, rm, ok)
	}
	if rn, rm, ok := decodeLoadStoreBaseRegs(0xF8626820); !ok || rn != 1 || rm != 2 { // ldr x0, [x1, x2]
		t.Errorf("decode ldr reg = (%d, %d, %v), want (1, 2, true)", rn, rm, ok)
	}
	if _, _, ok := decodeLoadStoreBaseRegs(0x8B020020); ok { // add x0, x1, x2
		t.Errorf("decode add unexpectedly matched as load/store")
	}
	if _, _, ok := decodeLoadStoreBaseRegs(0x58000040); ok { // ldr x0, #8 (literal)
		t.Errorf("decode ldr literal unexpectedly matched as base-reg load/store")
	}

	onMain(func() {
		// SIMD preservation across reentrant k.call (#15).
		const innerFn = kextImageBase + 0x60000
		const outerFn = kextImageBase + 0x60100
		const kpiTrap = kextImageBase + 0x60200
		k.mapZero(innerFn, pageSize, protAll)

		// innerFn: clobber v8 with zeroes (movi v8.16b, #0 = 0x4F00E408) and ret.
		k.write(innerFn, le32(0x4F00E408, 0xD65F03C0))
		k.patchAddr(kpiTrap, "_test_reentrant_simd", func(k *kextHost) {
			k.call(innerFn)
			k.setX(0, 0)
		})
		// outerFn: set d8 = x0 (fmov d8, x0 = 0x9E670008), call kpiTrap, read x0 = d8 (fmov x0, d8 = 0x9E660100), ret.
		blOff := int32((int64(kpiTrap) - int64(outerFn+8)) / 4)
		blInsn := uint32(0x94000000) | (uint32(blOff) & 0x03ffffff)
		k.write(outerFn, le32(
			0xA9BF7BFD, // stp x29, x30, [sp, #-16]!
			0x9E670008, // fmov d8, x0
			blInsn,     // bl kpiTrap
			0x9E660100, // fmov x0, d8
			0xA8C17BFD, // ldp x29, x30, [sp], #16
			0xD65F03C0, // ret
		))
		const sentinel = 0x1122334455667788
		if got := k.call(outerFn, sentinel); got != sentinel {
			t.Errorf("reentrant k.call clobbered D8: got %#x, want %#x", got, sentinel)
		}

		// Stack overflow must stop rather than silently resetting SP (#15).
		k.uc.setReg(regSP, kextStackBase+0x100)
		var caught any
		func() {
			defer func() { caught = recover() }()
			k.call(innerFn)
		}()
		k.uc.setReg(regSP, k.sp)
		st, ok := caught.(stop)
		if !ok || !strings.Contains(st.message, "stack overflow") {
			t.Fatalf("stack overflow caught %#v, want stop mentioning stack overflow", caught)
		}
	})
}

func TestKextRWLockFullTracking(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	onMain(func() {
		lock := k.mallocZero(64)

		// Nested shared acquisitions must keep returning SHARED (1) until count reaches 0 (#17).
		k.setX(0, lock)
		kpiLckRWLockShared(k)
		k.setX(0, lock)
		kpiLckRWLockShared(k)
		// try_lock_exclusive must fail while shared readers hold the lock.
		k.setX(0, lock)
		kpiLckRWTryLockExclusive(k)
		if k.x(0) != 0 {
			t.Fatalf("try_lock_exclusive while shared = %d, want 0", k.x(0))
		}
		// shared_to_exclusive fails with 2 readers and releases caller's shared hold (leaving 1 reader).
		k.setX(0, lock)
		kpiLckRWLockSharedToExclusive(k)
		if k.x(0) != 0 {
			t.Fatalf("shared_to_exclusive with 2 readers = %d, want 0", k.x(0))
		}
		// Remaining reader calls lck_rw_done -> must return SHARED (1), NOT EXCLUSIVE (2).
		k.setX(0, lock)
		kpiLckRWDone(k)
		if k.x(0) != lckRWTypeShared {
			t.Fatalf("lck_rw_done for remaining shared reader = %d, want %d", k.x(0), lckRWTypeShared)
		}

		// Sole reader upgrade to exclusive -> downgrade to shared -> unlock_shared clears map.
		k.setX(0, lock)
		kpiLckRWLockShared(k)
		k.setX(0, lock)
		kpiLckRWLockSharedToExclusive(k)
		if k.x(0) != 1 {
			t.Fatalf("shared_to_exclusive sole reader = %d, want 1", k.x(0))
		}
		k.setX(0, lock)
		kpiLckRWLockExclusiveToShared(k)
		k.setX(0, lock)
		kpiLckRWUnlockShared(k)
		if _, exists := k.rwLocks[lock]; exists {
			t.Errorf("rwLocks entry still present after unlock_shared")
		}

		// unlock_exclusive and kpiLockFree clear tracking.
		k.setX(0, lock)
		kpiLckRWLockExclusive(k)
		k.setX(0, lock)
		kpiLckRWUnlockExclusive(k)
		if _, exists := k.rwLocks[lock]; exists {
			t.Errorf("rwLocks entry still present after unlock_exclusive")
		}
		k.setX(0, lock)
		kpiLckRWLockShared(k)
		k.setX(0, lock)
		kpiLockFree(k)
		if _, exists := k.rwLocks[lock]; exists {
			t.Errorf("rwLocks entry leaked after kpiLockFree")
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

func TestKextTaskHasEntitlement(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	const fn = kextImageBase + 0x30000
	k.mapZero(fn, pageSize, protAll)
	k.patchAddr(fn, "_IOTaskHasEntitlement", kpiTaskHasEntitlement)
	onMain(func() {
		const name = "com.example.access"
		key := k.allocCString(name)
		defer k.free(key)
		task := k.taskFor(p)
		k.caller = &Process{entitlements: `<plist><dict><key>com.example.access</key><true/></dict></plist>`}
		if k.call(fn, 0, key) != 1 || k.call(fn, task, key) != 0 || k.call(fn, kextTaskAddr, key) != 0 || k.call(fn, 0, 0) != 0 {
			t.Error("incorrect task selection or null key handling")
		}
		k.thread = &kextKernelThread{}
		k.setX(0, 0)
		k.setX(1, key)
		kpiTaskHasEntitlement(k)
		if k.x(0) != 0 {
			t.Error("kernel thread inherited caller entitlement")
		}
		k.thread = nil
		p.entitlementsDER = []byte{0x70}
		var caught any
		func() {
			defer func() { caught = recover() }()
			k.call(fn, task, key)
		}()
		if st, ok := caught.(stop); !ok || st.kind != StopUnimplemented {
			t.Errorf("malformed entitlements: caught %v, want StopUnimplemented", caught)
		}
		p.entitlements = k.caller.entitlements
		p.entitlementsDER = derCE(derMap())
		if k.call(fn, task, key) != 0 {
			t.Error("empty DER dictionary should take precedence over XML")
		}
		for _, tc := range []struct {
			value []byte
			want  uint64
		}{{derBool(true), 1}, {derBool(false), 0}, {derInt(1), 0}, {derStr("true"), 0}} {
			p.entitlementsDER = derCE(derMap(derPair(name, tc.value)))
			if got := k.call(fn, task, key); got != tc.want {
				t.Errorf("DER value %x: got %d, want %d", tc.value, got, tc.want)
			}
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

func TestKextMallocZeroAlignedBucket(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	onMain(func() {
		// Allocate a 16-byte block, fill all 16 bytes with non-zero data, and free it.
		first := k.malloc(16)
		k.write(first, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		k.free(first)

		// Reallocating via mallocZero(8) reuses the 16-byte bucket (which kalloc_ext
		// reports as size 16). All 16 bytes must be zeroed so callers using kr.size
		// (like OSArray::initWithCapacity) never observe stale pointers past byte 8.
		reused := k.mallocZero(8)
		if reused != first {
			t.Fatalf("expected bucket reuse: got %#x, want %#x", reused, first)
		}
		got := k.read(reused, 16)
		for i, b := range got {
			if b != 0 {
				t.Fatalf("byte %d of mallocZero(8) block = %#x, want 0 (full: % x)", i, b, got)
			}
		}
	})
}

func TestKextCopyClientEntitlementTypes(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	const base = kextImageBase + 0x70000
	k.mapZero(base, pageSize, protAll)

	type fakeObj struct {
		kind  string
		bval  bool
		nval  uint64
		sval  string
		dval  []byte
		elems []uint64
		dict  map[string]uint64
	}
	objs := map[uint64]*fakeObj{}
	nextObj := uint64(0x9000_0000_1000)
	mkObj := func(o *fakeObj) uint64 {
		id := nextObj
		nextObj += 0x10
		objs[id] = o
		return id
	}

	off := uint64(0)
	reg := func(sym string, h kextKPIHandler) uint64 {
		addr := base + off
		off += 4
		k.registerSymbol(sym, addr)
		k.patchAddr(addr, sym, h)
		return addr
	}

	fnCopyEnt := reg("__ZN12IOUserClient21copyClientEntitlementEP4taskPKc", kpiCopyClientEntitlement)
	reg("__ZN9OSBoolean11withBooleanEb", func(k *kextHost) {
		k.setX(0, mkObj(&fakeObj{kind: "bool", bval: k.x(0) != 0}))
	})
	reg("__ZN8OSNumber10withNumberEyj", func(k *kextHost) {
		k.setX(0, mkObj(&fakeObj{kind: "num", nval: k.x(0)}))
	})
	reg("__ZN8OSString11withCStringEPKc", func(k *kextHost) {
		k.setX(0, mkObj(&fakeObj{kind: "str", sval: k.cstr(k.x(0))}))
	})
	reg("__ZN6OSData9withBytesEPKvj", func(k *kextHost) {
		var b []byte
		if n := k.x(1); n > 0 {
			b = k.read(k.x(0), n)
		}
		k.setX(0, mkObj(&fakeObj{kind: "data", dval: b}))
	})
	reg("__ZN7OSArray12withCapacityEj", func(k *kextHost) {
		k.setX(0, mkObj(&fakeObj{kind: "array"}))
	})
	reg("__ZN7OSArray9setObjectEPK15OSMetaClassBase", func(k *kextHost) {
		o := objs[k.x(0)]
		o.elems = append(o.elems, k.x(1))
		k.setX(0, 1)
	})
	reg("__ZN12OSDictionary12withCapacityEj", func(k *kextHost) {
		k.setX(0, mkObj(&fakeObj{kind: "dict", dict: map[string]uint64{}}))
	})
	reg("__ZN12OSDictionary9setObjectEPKcPK15OSMetaClassBase", func(k *kextHost) {
		o := objs[k.x(0)]
		o.dict[k.cstr(k.x(1))] = k.x(2)
		k.setX(0, 1)
	})
	reg("__ZNK8OSObject7releaseEv", func(k *kextHost) { k.setX(0, 0) })

	// XML-only entitlements (no DER blob), covering bool, signed/unsigned int, string, data, array, dict.
	p.entitlements = `<plist version="1.0"><dict>
		<key>com.apple.private.iosurfaceinfo</key><true/>
		<key>flag.false</key><false/>
		<key>num.neg</key><integer>-42</integer>
		<key>num.u64</key><integer>18446744073709551615</integer>
		<key>str.key</key><string>hello</string>
		<key>data.key</key><data>AQID</data>
		<key>arr.key</key><array><string>a</string><integer>7</integer></array>
		<key>dict.key</key><dict><key>nested</key><true/></dict>
	</dict></plist>`

	onMain(func() {
		task := k.taskFor(p)
		lookup := func(name string) *fakeObj {
			cs := k.allocCString(name)
			defer k.free(cs)
			ptr := k.call(fnCopyEnt, task, cs)
			if ptr == 0 {
				return nil
			}
			return objs[ptr]
		}

		if got := lookup("com.apple.private.iosurfaceinfo"); got == nil || got.kind != "bool" || !got.bval {
			t.Fatalf("iosurfaceinfo = %+v, want bool(true)", got)
		}
		if got := lookup("flag.false"); got == nil || got.kind != "bool" || got.bval {
			t.Fatalf("flag.false = %+v, want bool(false)", got)
		}
		if got := lookup("num.neg"); got == nil || got.kind != "num" || int64(got.nval) != -42 {
			t.Fatalf("num.neg = %+v, want -42", got)
		}
		if got := lookup("num.u64"); got == nil || got.kind != "num" || got.nval != ^uint64(0) {
			t.Fatalf("num.u64 = %+v, want max uint64", got)
		}
		if got := lookup("str.key"); got == nil || got.kind != "str" || got.sval != "hello" {
			t.Fatalf("str.key = %+v, want hello", got)
		}
		if got := lookup("data.key"); got == nil || got.kind != "data" || !bytes.Equal(got.dval, []byte{1, 2, 3}) {
			t.Fatalf("data.key = %+v, want [1 2 3]", got)
		}
		if got := lookup("arr.key"); got == nil || got.kind != "array" || len(got.elems) != 2 || objs[got.elems[0]].sval != "a" || objs[got.elems[1]].nval != 7 {
			t.Fatalf("arr.key = %+v, want [a, 7]", got)
		}
		if got := lookup("dict.key"); got == nil || got.kind != "dict" || objs[got.dict["nested"]] == nil || !objs[got.dict["nested"]].bval {
			t.Fatalf("dict.key = %+v, want {nested: true}", got)
		}
		if got := lookup("missing.key"); got != nil {
			t.Fatalf("missing.key = %+v, want nil", got)
		}
	})
}

func TestKextVarOutputOSSerialize(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	const base = kextImageBase + 0x74000
	k.mapZero(base, pageSize, protAll)

	// Set up minimal OSObject vtable with getMetaClass slot + synthetic OSSerialize object.
	const (
		vtBase           = base + 0x200
		metaAddr         = base + 0x400
		uc22MetaAddr     = base + 0x420
		ucClientMetaAddr = base + 0x440
		uc22VT           = base + 0x600
		clientVT         = base + 0x700
	)
	payload := []byte("bplist00-test-payload")
	var payloadAddr, serObj, client uint64
	var released bool

	off := uint64(0)
	reg := func(sym string, h kextKPIHandler) uint64 {
		addr := base + off
		off += 4
		k.registerSymbol(sym, addr)
		k.patchAddr(addr, sym, h)
		return addr
	}

	fnGetMeta := reg("__ZNK8OSObject12getMetaClassEv", func(k *kextHost) {
		if k.x(0) == client {
			k.setX(0, ucClientMetaAddr)
			return
		}
		k.setX(0, metaAddr)
	})
	k.registerSymbol("__ZTV8OSObject", vtBase)
	k.write(vtBase+0x10, le64(fnGetMeta))
	k.metaClasses = map[string]*kextMetaClass{
		"OSSerialize":             {name: "OSSerialize", metaAddr: metaAddr},
		"IOUserClient2022":        {name: "IOUserClient2022", metaAddr: uc22MetaAddr},
		"IOSurfaceRootUserClient": {name: "IOSurfaceRootUserClient", metaAddr: ucClientMetaAddr, superAddr: uc22MetaAddr},
	}
	k.metaByAddr = map[uint64]*kextMetaClass{
		metaAddr:         k.metaClasses["OSSerialize"],
		uc22MetaAddr:     k.metaClasses["IOUserClient2022"],
		ucClientMetaAddr: k.metaClasses["IOSurfaceRootUserClient"],
	}

	reg("__ZNK11OSSerialize9getLengthEv", func(k *kextHost) {
		if k.x(0) == serObj {
			k.setX(0, uint64(len(payload)))
			return
		}
		k.setX(0, 0)
	})
	reg("__ZNK11OSSerialize4textEv", func(k *kextHost) {
		if k.x(0) == serObj {
			k.setX(0, payloadAddr)
			return
		}
		k.setX(0, 0)
	})
	reg("__ZNK8OSObject7releaseEv", func(k *kextHost) {
		if k.x(0) == serObj {
			released = true
		}
		k.setX(0, 0)
	})
	pureVirt := reg("___cxa_pure_virtual", func(k *kextHost) { k.setX(0, 0) })
	k.registerSymbol("__ZTV16IOUserClient2022", uc22VT)
	k.registerSymbol("__ZN16IOUserClient202214externalMethodEjP31IOExternalMethodArgumentsOpaque", pureVirt)
	k.write(uc22VT+3*8, le64(pureVirt))

	clientExt := reg("__ZN23IOSurfaceRootUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque", func(k *kextHost) {
		argsAddr := k.x(2)
		varOutPtrAddr := k.u64(argsAddr + 0x78)
		k.write(varOutPtrAddr, le64(serObj))
		k.setX(0, 0)
	})
	k.write(clientVT+2*8, le64(fnGetMeta))
	k.write(clientVT+3*8, le64(clientExt))

	onMain(func() {
		payloadAddr = k.malloc(uint64(len(payload)))
		k.write(payloadAddr, payload)
		serObj = k.mallocZero(32)
		k.write(serObj, le64(vtBase+0x10)) // vptr pointing to vtable slot 2

		client = k.mallocZero(32)
		k.write(client, le64(clientVT+0x10))
		res, varOut := k.callUserClientExt(p, client, Call{Selector: 30}, true, nil)
		if res.Code != 0 {
			t.Fatalf("callUserClientExt code = %#x, want 0", res.Code)
		}
		if !bytes.Equal(varOut, payload) {
			t.Fatalf("varOut = %q, want %q", varOut, payload)
		}
		if !released {
			t.Fatal("expected OSSerialize varOutput object to be released")
		}
	})
}

func TestFairPlayIOAESAndMatching(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	p.m.kext = k
	const fpObj = 0x333000
	k.services["com_apple_driver_FairPlayIOKit"] = fpObj
	k.registered[fpObj] = true
	if obj, cls := k.findMatchingService("com_apple_driver_FairPlayIOKit"); obj != fpObj || cls != "com_apple_driver_FairPlayIOKit" {
		t.Fatalf("findMatchingService(FairPlay) = (%#x, %q), want (%#x, com_apple_driver_FairPlayIOKit)", obj, cls, fpObj)
	}
	if obj, _ := k.findMatchingService("IOSurfaceRoot"); obj != 0 {
		t.Fatalf("findMatchingService(IOSurfaceRoot) = %#x, want 0", obj)
	}

	plain := []byte("0123456789abcdefFEDCBA9876543210")
	iv := []byte("abcdefghijklmnop")

	// Hardware key handles 0x899..0x89c encrypt/decrypt round-trip and return chaining IV.
	for _, handle := range []uint32{0x899, 0x89a, 0x89b, 0x89c} {
		keyData := make([]byte, 40)
		binary.LittleEndian.PutUint32(keyData[32:36], 128)
		binary.LittleEndian.PutUint32(keyData[36:40], handle)

		ct, encNextIV, err := ioAESExecute(plain, iv, 0, keyData)
		if err != nil {
			t.Fatalf("handle %#x encrypt: %v", handle, err)
		}
		if string(ct) == string(plain) {
			t.Fatalf("handle %#x ciphertext equals plaintext", handle)
		}
		if string(encNextIV) != string(ct[len(ct)-16:]) {
			t.Fatalf("handle %#x encNextIV mismatch", handle)
		}
		dec, decNextIV, err := ioAESExecute(ct, iv, 1, keyData)
		if err != nil {
			t.Fatalf("handle %#x decrypt: %v", handle, err)
		}
		if string(dec) != string(plain) {
			t.Fatalf("handle %#x round-trip mismatch: got %q, want %q", handle, dec, plain)
		}
		if string(decNextIV) != string(ct[len(ct)-16:]) {
			t.Fatalf("handle %#x decNextIV mismatch", handle)
		}
	}

	// Software AES-128 key (handle 0).
	swKey := make([]byte, 40)
	copy(swKey[:16], []byte("0123456789abcdef"))
	binary.LittleEndian.PutUint32(swKey[32:36], 128)
	ct, _, err := ioAESExecute(plain, iv, 0, swKey)
	if err != nil {
		t.Fatalf("sw encrypt: %v", err)
	}
	dec, _, err := ioAESExecute(ct, iv, 1, swKey)
	if err != nil || string(dec) != string(plain) {
		t.Fatalf("sw decrypt: err=%v dec=%q", err, dec)
	}

	// Unsupported hardware key handle must return an error.
	badKey := make([]byte, 40)
	binary.LittleEndian.PutUint32(badKey[36:40], 0xdead)
	if _, _, err := ioAESExecute(plain, iv, 0, badKey); err == nil {
		t.Fatal("expected error for unsupported hardware key handle")
	}

	// Unsupported hardware key bit width must return an error.
	badBits := make([]byte, 40)
	binary.LittleEndian.PutUint32(badBits[32:36], 192)
	binary.LittleEndian.PutUint32(badBits[36:40], 0x899)
	if _, _, err := ioAESExecute(plain, iv, 0, badBits); err == nil {
		t.Fatal("expected error for unsupported hardware key bit width")
	}
}

func TestFairPlayKPIEdgeCases(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	onMain(func() {
		// IOBufferMemoryDescriptor::withBytes(NULL, len > 0) returns 0.
		k.setX(0, 0)
		k.setX(1, 32)
		k.setX(2, 3)
		kpiBufferMDWithBytes(k)
		if got := k.x(0); got != 0 {
			t.Fatalf("withBytes(NULL, 32) = %#x, want 0", got)
		}

		// IOAESAccelerator::performAES(ptr) with invalid task_t must return ioReturnBadArgument
		// instead of dereferencing user addresses in kext memory.
		k.setX(0, 0)
		k.setX(1, 0x1000)
		k.setX(2, 0x2000)
		k.setX(3, 0xdeadbeef) // unknown task_t
		k.setX(4, 16)
		k.setX(5, k.mallocZero(16))
		k.setX(6, 0)
		k.setX(7, k.mallocZero(40))
		kpiIOAESPerformPtr(k)
		if got := uint32(k.x(0)); got != ioReturnBadArgument {
			t.Fatalf("performAES(ptr) invalid task = %#x, want %#x", got, ioReturnBadArgument)
		}

		// vm_deallocate must remove any vmCopies entry at that address to prevent address aliasing.
		buf := k.malloc(32)
		k.vmCopies[buf] = []byte("payload")
		k.setX(0, 0)
		k.setX(1, buf)
		k.setX(2, 32)
		kpiVMDeallocate(k)
		if _, exists := k.vmCopies[buf]; exists {
			t.Fatal("vmCopies entry survived vm_deallocate")
		}

		// mach_msg_destroy_from_kernel_proper must release OOL vmCopies and heap buffers.
		oolBuf := k.malloc(32)
		k.vmCopies[oolBuf] = []byte("ool")
		msgAddr := k.mallocZero(52)
		k.write(msgAddr+0, le32(bitsComplex, 52))
		k.write(msgAddr+32, le32(1)) // 1 descriptor
		k.write(msgAddr+36, le64(oolBuf))
		k.write(msgAddr+36+11, []byte{1}) // MACH_MSG_OOL_DESCRIPTOR
		k.write(msgAddr+36+12, le32(3))
		k.setX(0, msgAddr)
		kpiMachMsgDestroyFromKernelProper(k)
		if _, exists := k.vmCopies[oolBuf]; exists {
			t.Fatal("vmCopies entry survived mach_msg_destroy_from_kernel_proper")
		}
		if _, exists := k.allocs[oolBuf]; exists {
			t.Fatal("oolBuf alloc survived mach_msg_destroy_from_kernel_proper")
		}

		// clock_get_calendar_microtime must write full 8-byte LP64 clock_sec_t (clearing upper 32 bits).
		secBuf := k.malloc(8)
		usecBuf := k.malloc(4)
		k.write(secBuf, le64(0xdeadbeefcafebabe))
		k.setX(0, secBuf)
		k.setX(1, usecBuf)
		kpiClockGetCalendarMicrotime(k)
		if got := k.u64(secBuf); got>>32 != 0 || got == 0 {
			t.Fatalf("clock_get_calendar_microtime secs = %#x, want 64-bit unix seconds with zero upper bits", got)
		}

		// ipcPortFor must not reuse dead port stub addresses (prevents stale ipc_port_t aliasing).
		p1 := &port{m: p.m}
		a1 := k.ipcPortFor(p1)
		p1.dead = true
		if got := k.ipcPortFor(p1); got != 0 {
			t.Fatalf("ipcPortFor(dead) = %#x, want 0", got)
		}
		p2 := &port{m: p.m}
		a2 := k.ipcPortFor(p2)
		if a2 == a1 {
			t.Fatalf("ipcPortFor reused dead stub address %#x", a1)
		}

		// host_get_special_port rejects invalid host, HOST_SECURITY_PORT (0), and out-of-range slots.
		outPort := k.mallocZero(8)
		for _, tc := range []struct {
			host  uint64
			which uint64
		}{
			{0, 17},
			{kextHostPrivAddr, 0},
			{kextHostPrivAddr, 0xffffffff},
			{kextHostPrivAddr, 37},
		} {
			k.setX(0, tc.host)
			k.setX(1, 0)
			k.setX(2, tc.which)
			k.setX(3, outPort)
			kpiHostGetSpecialPort(k)
			if got := k.x(0); got != kernInvalidArg {
				t.Errorf("host_get_special_port(host=%#x, which=%d) = %#x, want %#x", tc.host, tc.which, got, kernInvalidArg)
			}
		}

		// vm_deallocate must stop on unknown addresses instead of silently returning KERN_SUCCESS.
		var caught any
		func() {
			defer func() { caught = recover() }()
			k.setX(0, kextTaskAddr)
			k.setX(1, 0xdeadbeef)
			k.setX(2, 16)
			kpiVMDeallocate(k)
		}()
		if st, ok := caught.(stop); !ok || st.kind != StopUnimplemented {
			t.Fatalf("vm_deallocate(unknown) caught %#v, want StopUnimplemented", caught)
		}
	})
}

func TestStrippedFairPlayResolvers(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	const textPage = kextImageBase + 0x80000
	k.mapZero(textPage, pageSize, protAll)

	// Synthetic arm64e kernel functions matching real stripped iOS 18/27 FairPlay GOT targets.
	const (
		fnCopyout     = textPage + 0x000
		fnCopyin      = textPage + 0x040
		fnMicroUptime = textPage + 0x080
		fnMachAbs     = textPage + 0x0c0 // must NOT be mistaken for _clock_interval_to_deadline
		fnDeadline    = textPage + 0x100
		fnReadRandom  = textPage + 0x140
		fnHostPriv    = textPage + 0x180
		fnLockFree    = textPage + 0x1c0
		fnRWLockFree  = textPage + 0x1e0
		fnOSBool      = textPage + 0x200
		fnInTaskOpts  = textPage + 0x240 // hands x0..x3 on to init as x1..x4, x5 = 0
		fnWithBytes   = textPage + 0x280 // loads _kernel_task
		bmdMetaAddr   = textPage + 0x800
		kernelTask    = textPage + 0x810
	)

	// _vm_map_copyout (with BTI C prefix)
	k.write(fnCopyout, le32(
		0xD503245F, // bti c
		0xB4000082, // cbz x2, +16
		0xF9401043, // ldr x3, [x2, #0x20]
		0x52800024, // mov w4, #1
		0x14000010, // b +0x40
		0xF900003F, // str xzr, [x1]
		0x52800000, // mov w0, #0
		0xD65F03C0, // ret
	))
	// _vm_map_copyin (with BTI C prefix)
	k.write(fnCopyin, le32(
		0xD503245F, // bti c
		0x7100007F, // cmp w3, #0
		0x1A9F07E3, // cset w3, ne
		0x14000001, // b +4
		0xD65F03C0, // ret
	))
	// _microuptime: TPIDR_EL1, S3_4_C15_C10_6, and tick-to-usec conversion (udiv/mul).
	k.write(fnMicroUptime, le32(
		0xD538D088, // mrs x8, TPIDR_EL1
		0xD53CFACA, // mrs x10, S3_4_C15_C10_6
		0x9AC90908, // udiv x8, x8, x9
		0xD65F03C0, // ret
	))
	// _mach_absolute_time (no multiply): must NOT match _clock_interval_to_deadline
	k.write(fnMachAbs, le32(
		0xD53CFAC0, // mrs x0, S3_4_C15_C10_6
		0xD65F03C0, // ret
	))
	// _clock_interval_to_deadline: reads S3_4_C15_C10_6 AND multiplies interval*scale
	k.write(fnDeadline, le32(
		0xD503245F, // bti c
		0x9B217C08, // umull x8, w0, w1
		0xD53CFAC9, // mrs x9, S3_4_C15_C10_6
		0x8B090108, // add x8, x8, x9
		0xF9000048, // str x8, [x2]
		0xD65F03C0, // ret
	))
	// _read_random: PACIBSP + TPIDR_EL1 + MOV W25, #0x100
	k.write(fnReadRandom, le32(
		0xD503237F, // pacibsp
		0xD538D098, // mrs x24, TPIDR_EL1
		0x52802019, // mov w25, #0x100
		0xD65F0FFF, // retab
	))
	// _host_priv_self: adrp x0, ...; add x0, x0, #off; ret
	k.write(fnHostPriv, le32(
		0x90000000, // adrp x0, #0
		0x91004000, // add x0, x0, #0x10
		0xD65F03C0, // ret
	))
	// _IOLockFree and _IORWLockFree share the same 3-insn shape; both must be kept without overwrite.
	k.write(fnLockFree, le32(
		0x90000008, // adrp x8, #0
		0xF9400501, // ldr x1, [x8, #8]
		0x14000008, // b +0x20
	))
	k.write(fnRWLockFree, le32(
		0x90000008, // adrp x8, #0
		0xF9400501, // ldr x1, [x8, #8]
		0x1400000C, // b +0x30
	))
	// OSBoolean::withBoolean(bool) with BTI C prefix
	k.write(fnOSBool, le32(
		0xD503245F, // bti c
		0xB0000008, // adrp x8, #0
		0x91004108, // add x8, x8, #0x10
		0xB0000009, // adrp x9, #0
		0x91006129, // add x9, x9, #0x18
		0x7100001F, // cmp w0, #0
		0x9A891108, // csel x8, x8, x9, ne
		0xF9400100, // ldr x0, [x8]
		0xD65F03C0, // ret
	))
	// IOBufferMemoryDescriptor::inTaskWithOptions(task, options, capacity, alignment): allocates
	// and hands its four arguments on to initWithPhysicalMask with no physical mask (xnu).
	k.write(fnInTaskOpts, le32(
		0xAA0003F3, // mov x19, x0
		0xAA0103F4, // mov x20, x1
		0xAA0203F5, // mov x21, x2
		0xAA0303F6, // mov x22, x3
		0x90000000, // adrp x0, textPage
		0x91200000, // add x0, x0, #0x800 (bmdMetaAddr)
		0xD73F0910, // blraa x8, x16: alloc
		0xAA1303E1, // mov x1, x19
		0xAA1403E2, // mov x2, x20
		0xAA1503E3, // mov x3, x21
		0xAA1603E4, // mov x4, x22
		0xD2800005, // mov x5, #0
		0xD73F0910, // blraa x8, x16: initWithPhysicalMask
		0xD65F03C0, // ret
	))
	// IOBufferMemoryDescriptor::withBytes(bytes, length, direction, contiguous): makes its buffer
	// in kernel_task, which it loads, and then appends the bytes it was given (xnu).
	k.write(fnWithBytes, le32(
		0xAA0003F3, // mov x19, x0
		0xAA0103F4, // mov x20, x1
		0xAA0203F5, // mov x21, x2
		0xAA0303F6, // mov x22, x3
		0x90000000, // adrp x0, textPage
		0x91200000, // add x0, x0, #0x800 (bmdMetaAddr)
		0x90000009, // adrp x9, textPage
		0xF9440921, // ldr x1, [x9, #0x810] (kernelTask)
		0x321F02A2, // orr w2, w21, #2: the options it makes of the direction
		0xAA1403E3, // mov x3, x20
		0xD73F0910, // blraa x8, x16: initWithPhysicalMask
		0xAA1303E1, // mov x1, x19
		0xAA1403E2, // mov x2, x20
		0xD73F0910, // blraa x8, x16: appendBytes
		0xD65F03C0, // ret
	))

	k.metaAlloc = map[string]kextMetaAlloc{
		"IOBufferMemoryDescriptor": {metaAddr: bmdMetaAddr},
	}
	k.registerSymbol("_kernel_task", kernelTask)

	idx := newStrippedIdx(k, nil, nil, nil)
	kernB := &strippedBundle{id: "com.apple.kernel", textStart: textPage, textEnd: textPage + 0x300, code: k.read(textPage, 0x300)}
	idx.kernB = kernB
	idx.kTextStart, idx.kTextEnd = textPage, textPage+0x300
	idx.bundles["com.apple.kernel"] = kernB
	idx.order = []*strippedBundle{kernB}
	idx.resolveGOTTargets([]uint64{
		fnCopyout,
		fnCopyin,
		fnMicroUptime,
		fnMachAbs,
		fnDeadline,
		fnReadRandom,
		fnHostPriv,
		fnLockFree,
		fnRWLockFree,
		fnInTaskOpts,
		fnWithBytes,
	})
	idx.resolveOSStringAndDictHelpers()

	want := map[string]uint64{
		"_vm_map_copyout":               fnCopyout,
		"_vm_map_copyin":                fnCopyin,
		"_microuptime":                  fnMicroUptime,
		"_clock_interval_to_deadline":   fnDeadline,
		"_read_random":                  fnReadRandom,
		"_host_priv_self":               fnHostPriv,
		"_IOLockFree":                   fnLockFree,
		"_IORWLockFree":                 fnRWLockFree,
		"__ZN9OSBoolean11withBooleanEb": fnOSBool,
		"__ZN24IOBufferMemoryDescriptor9withBytesEPKvmjb":             fnWithBytes,
		"__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm": fnInTaskOpts,
	}
	for sym, addr := range want {
		if got := k.symByName[sym]; got != addr {
			t.Errorf("symbol %s = %#x, want %#x", sym, got, addr)
		}
	}
}

// A thread call is run when the call that entered it has returned, with what it was made and
// entered with; entered twice it is run once, cancelled it is not run, and it is not freed
// while it is to be run.
func TestKextThreadCallRunsAfterTheCall(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	const codePage = kextImageBase + 0x20000
	const outerFn, callbackFn, noteFn, enterFn = codePage, codePage + 0x100, codePage + 0x200, codePage + 0x300
	k.mapZero(codePage, pageSize, protAll)
	var notes []uint64
	k.patchAddr(noteFn, "_test_note", func(k *kextHost) {
		if k.x(0) == 107 && k.currentProcess() != nil {
			t.Error("deferred callback inherited the initiating process")
		}
		notes = append(notes, k.x(0))
	})
	k.patchAddr(enterFn, "_thread_call_enter1", kpiThreadCallEnter)
	bl := func(from, to uint64) uint32 { return 0x94000000 | uint32((int64(to)-int64(from))/4)&0x03ffffff }
	// outer(call): thread_call_enter1(call, 7) twice, noting what each said.
	k.write(outerFn, le32(
		0xA9BF7BFD, // stp x29, x30, [sp, #-16]!
		0xAA0003F3, // mov x19, x0
		0xD28000E1, // mov x1, #7
		bl(outerFn+12, enterFn),
		bl(outerFn+16, noteFn),
		0xAA1303E0, // mov x0, x19
		0xD28000E1, // mov x1, #7
		bl(outerFn+28, enterFn),
		bl(outerFn+32, noteFn),
		0xA8C17BFD, // ldp x29, x30, [sp], #16
		0xD65F03C0, // ret
	))
	// callback(param0, param1): notes their sum.
	k.write(callbackFn, le32(
		0xA9BF7BFD, // stp x29, x30, [sp, #-16]!
		0x8B010000, // add x0, x0, x1
		bl(callbackFn+8, noteFn),
		0xA8C17BFD, // ldp x29, x30, [sp], #16
		0xD65F03C0, // ret
	))

	onMain(func() {
		k.setX(0, callbackFn)
		k.setX(1, 100)
		kpiThreadCallAlloc(k)
		call := k.x(0)
		k.caller = p
		k.call(outerFn, call)
		if k.caller != p {
			t.Error("callback did not restore the initiating process")
		}
		if want := []uint64{0, 1, 107}; !slices.Equal(notes, want) {
			t.Errorf("entered twice and run: noted %v, want %v", notes, want)
		}
		notes = nil
		k.threadCalls[call].pending = true
		k.threadCallQueue = append(k.threadCallQueue, call)
		k.setX(0, call)
		kpiThreadCallFree(k)
		if k.x(0) != 0 || k.threadCalls[call] == nil {
			t.Errorf("freed while it is to be run: said %d", k.x(0))
		}
		k.setX(0, call)
		kpiThreadCallCancel(k)
		if k.x(0) != 1 {
			t.Errorf("cancelled while it is to be run: said %d, want 1", k.x(0))
		}
		k.write(noteFn+0x80, le32(0xD65F03C0)) // ret
		k.call(noteFn+0x80, 0)                 // nothing is run after a call once it is cancelled
		k.setX(0, call)
		kpiThreadCallFree(k)
		if k.x(0) != 1 || k.threadCalls[call] != nil || len(notes) != 0 {
			t.Errorf("freed once cancelled: said %d, noted %v", k.x(0), notes)
		}
	})
}

// A service that was found after the first of its class keeps its one port when that first is
// gone and the class's name is free again.
func TestKextServiceKeepsItsPortOnceTheFirstIsGone(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	first, second := kextService{k: k, class: "AppleAPFSVolume", obj: 0x1000}, kextService{k: k, class: "AppleAPFSVolume", obj: 0x2000}
	first.found(p)
	second.found(p)
	k.servicePorts["AppleAPFSVolume"].dead = true
	second.found(p)
	held := 0
	for _, q := range k.servicePorts {
		if o, ok := q.object.(kextService); ok && !q.dead && o.obj == second.obj {
			held++
		}
	}
	if held != 1 {
		t.Fatalf("the second service has %d ports, want 1", held)
	}
}

// Two services of one class are two ports: a search that finds both hands a program both, not
// the first twice.
func TestKextServicesOfOneClassHaveTheirOwnPorts(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	first, second := kextService{k: k, class: "AppleAPFSVolume", obj: 0x1000}, kextService{k: k, class: "AppleAPFSVolume", obj: 0x2000}
	first.found(p)
	second.found(p)
	first.found(p)
	if len(k.servicePorts) != 2 {
		t.Fatalf("two services of a class have %d ports, want 2", len(k.servicePorts))
	}
	for _, s := range []kextService{first, second} {
		held := 0
		for _, q := range k.servicePorts {
			if o, ok := q.object.(kextService); ok && o.obj == s.obj {
				held++
			}
		}
		if held != 1 {
			t.Errorf("service %#x is the object of %d ports, want 1", s.obj, held)
		}
	}
}

func TestKextCurrentProc(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		kernel := k.mallocZero(64)
		global := k.mallocZero(8)
		k.symByName["_kernproc"] = global
		k.write(global, le64(kernel))
		caller := &Process{pid: 123, version: 42, identity: "com.example.test", signed: true}
		k.caller = caller
		kpiCurrentProc(k)
		proc := k.x(0)
		if k.bsdToProc[proc] != caller {
			t.Fatal("driver did not see its caller")
		}
		identity := func(at uint64) uint64 {
			k.setX(0, at)
			kpiCSIdentityGet(k)
			return k.x(0)
		}
		k.kernelCtx = k.mallocZero(16)
		k.setX(0, k.kernelCtx)
		kpiVfsContextPid(k)
		if k.x(0) != 123 {
			t.Error("context without a thread lost current PID")
		}
		at := identity(proc)
		if at == 0 || identity(proc) != at || k.cstr(at) != caller.identity {
			t.Fatal("signing identity unavailable or unstable")
		}
		caller.signed = false
		if identity(proc) != 0 {
			t.Error("unsigned executable retained a signing identity")
		}
		k.thread = &kextKernelThread{}
		kpiCurrentProc(k)
		if k.x(0) != kernel || identity(kernel) != 0 {
			t.Fatal("kernel thread inherited a guest identity")
		}
		k.setX(0, kernel)
		kpiProcPIDVersion(k)
		if k.x(0) != 0 {
			t.Error("kernel process has nonzero PID version")
		}
		kpiProcSelfPID(k)
		if k.x(0) != 0 {
			t.Error("kernel thread inherited a guest PID")
		}
		k.setX(0, kernel)
		kpiCSGetCDHash(k)
		if k.x(0) != 0 {
			t.Error("kernel has an executable hash")
		}
		k.setX(0, kernel)
		kpiProcGetCDHash(k)
		if k.x(0) != eINVAL {
			t.Error("proc_getcdhash accepted kernproc")
		}
		k.installCredKPIs()
		// Supply a label position for this test's synthetic credential.
		k.credLabelAt, k.credLabelRead = 64, true
		k.setX(0, kernel)
		kpiKauthCredProcRef(k)
		at = k.x(0)
		kpiKauthCredGetWithRef(k)
		cred := k.creds[at]
		if at == 0 || at != k.x(0) || cred == nil || cred.refs != 3 || cred.uid != 0 || cred.gid != 0 {
			t.Fatalf("kernel credential: %#x %+v", at, cred)
		}
		if cred.audit == 0 || k.u32(cred.audit) != ^uint32(0) || k.u32(cred.audit+16) != 4 || k.u32(cred.audit+36) != 0 {
			t.Error("kernel credential lacks its default audit session")
		}
		k.unrefCred(at)
		k.unrefCred(at)
		kpiCurrentTask(k)
		if k.x(0) != kextTaskAddr {
			t.Error("kernel thread inherited guest task")
		}
		kpiGetBSDTaskInfo(k)
		if k.x(0) != kernel {
			t.Error("kernel task lost kernel process")
		}
		ctx := k.currentContext()
		k.setX(0, ctx)
		kpiVfsContextProc(k)
		if k.x(0) != kernel {
			t.Error("kernel VFS context lost kernel process")
		}
		k.setX(0, ctx)
		kpiVfsContextUcred(k)
		if k.x(0) != at {
			t.Error("kernel VFS context lost kernel credential")
		}
		if cred.refs != 1 {
			t.Error("kernel lost its borrowed credential")
		}
		k.thread, k.caller = nil, nil
		kpiProcSelf(k)
		if k.x(0) != kernel {
			t.Error("kernel context has no process")
		}
		k.setX(0, 0)
		kpiProcPID(k)
		if int32(k.x(0)) != -1 {
			t.Error("proc_pid(NULL) did not return -1")
		}
	})
}

func TestKextZoneRequire(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		zone, other := k.mallocZero(64), k.mallocZero(64)
		k.zoneSizes[zone], k.zoneSizes[other] = 32, 32
		k.setX(0, zone)
		kpiZallocFlags(k)
		addr := k.x(0)
		check := func(expected uint64, wantStop bool) {
			t.Helper()
			var caught any
			func() {
				defer func() { caught = recover() }()
				k.setX(0, expected)
				k.setX(1, addr)
				kpiZoneRequire(k)
			}()
			if wantStop {
				if st, ok := caught.(stop); !ok || !strings.Contains(st.message, "zone_require") {
					t.Errorf("want zone_require stop for zone %#x, got %v", expected, caught)
				}
			} else if caught != nil {
				t.Errorf("live zone element rejected: %v", caught)
			}
		}
		check(zone, false)
		check(other, true)
		k.free(addr)
		check(zone, true)
		k.setX(0, other)
		kpiZallocExt(k)
		addr = k.x(0)
		check(other, false)
		check(zone, true)

		// A typed allocation belongs to the zone installed in the view.
		// A different zone of the same size cannot claim the allocation.
		view := k.mallocZero(64)
		k.write(view, le64(zone))
		k.setX(0, view)
		kpiKallocTypeImpl(k)
		addr = k.x(0)
		check(zone, false)
		check(other, true)
		check(view, true)
		k.setX(0, view)
		k.setX(1, addr)
		kpiKfreeTypeImpl(k)
		check(zone, true)
	})
}

func TestStrippedFramedZoneCheck(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		s := &strippedIdx{k: k}
		const fn = kextImageBase + 0x10000
		k.mapZero(fn, pageSize, protAll)
		// A representative load from the zone, page index of the element,
		// comparison against the zone and conditional panic past the return.
		k.write(fn, le32(0x79400408, 0xd34eb429, 0xeb00011f, 0x54000041, 0xd65f03c0, 0x94000001))
		if !s.framedZoneCheck(fn, fn+20) {
			t.Error("framed zone check not recognized")
		}
		if s.framedZoneCheck(fn+4, fn+20) {
			t.Error("accepted function without element size")
		}
		k.write(fn+12, le32(0x54000061))
		if s.framedZoneCheck(fn, fn+20) {
			t.Error("accepted branch past the panic call")
		}
	})
}

func TestKextWaitqWake(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		const event = 42
		first := &kextKernelThread{sleeping: true, event: event}
		second := &kextKernelThread{asserted: event}
		other := &kextKernelThread{sleeping: true, event: event + 1}
		k.kernelThreads = []*kextKernelThread{first, second, other}
		k.setX(1, event)
		k.setX(2, 2)
		k.setX(3, 0)
		kpiWaitqWakeAll(k)
		if k.x(0) != 0 || first.sleeping || !second.woken || !other.sleeping || first.wakeResult != 2 || second.wakeResult != 2 {
			t.Error("wake-all should deliver the result to each waiter on the event")
		}
		kpiWaitqWakeAll(k)
		if k.x(0) != 48 {
			t.Errorf("empty queue returned %d, want KERN_NOT_WAITING", k.x(0))
		}
		first.sleeping, second.asserted, second.woken = true, event, false
		k.setX(4, 0xffffffff)
		kpiWaitqWakeupNThreads(k)
		if k.x(0) != 2 {
			t.Errorf("wake count %d, want 2", k.x(0))
		}
	})
}

func TestStrippedWaitqWakeAll(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		const fn = kextImageBase + 0x10000
		s := &strippedIdx{k: k, kTextStart: fn}
		k.mapZero(fn, pageSize, protAll)
		k.write(fn, le32(
			0x34000081,                         // cbz w1, all
			0xaa0803e1, 0x52800003, 0x14000008, // event, flags, tail to wake-one
			0xaa0803e1, 0x52800003, 0x1400000c, // event, flags, tail to wake-all
		))
		if !s.waitqWakeAll(fn+24) || s.waitqWakeAll(fn+12) {
			t.Error("wake-all must be the tail call selected by one_thread == 0")
		}
		k.write(fn+16, le32(0xaa0903e1))
		if s.waitqWakeAll(fn + 24) {
			t.Error("different event arguments must not match")
		}
	})
}

func TestFixedTypeZoneIdentity(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		zones := make(map[kallocTypeKey]uint64)
		k.ktSizeOff = 40
		zone := func(name, sig string, size uint64) uint64 {
			view := k.mallocZero(64)
			k.write(view+16, le64(k.allocCString(name)))
			k.write(view+32, le64(k.allocCString(sig)))
			return k.fixedTypeZone(view, size, zones)
		}
		first := zone("site.example", "2112", 32)
		if first == 0 || k.zoneSizes[first] != 32 || zone("site.example", "2112", 32) != first {
			t.Fatal("identical types in separate views need the same zone")
		}
		if zone("site.other", "2112", 32) == first || zone("site.example", "1112", 32) == first ||
			zone("site.example", "2112", 64) == first || zone("site.example", "", 32) == zone("site.example", "", 32) {
			t.Fatal("unrelated or incomplete views shared a zone")
		}
	})
}

func TestKernelSysctlReadTrace(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	k.caller = p
	onMain(func() {
		name := k.allocCString("kern.monotonicclock")
		out, size := k.mallocZero(8), k.mallocZero(8)
		k.write(out, le64(^uint64(0)))
		read := func(dst, n uint64) {
			k.write(size, le64(n))
			k.setX(0, name)
			k.setX(1, dst)
			k.setX(2, size)
			k.setX(3, 0)
			kpiKernelSysctlByName(k)
		}
		start := p.log.count
		read(0, 0)
		if k.x(0) != 0 || k.u64(size) != 4 || p.log.count != start {
			t.Fatal("a size query must not report a clock read")
		}
		read(out, 3)
		if k.x(0) != eNOMEM || k.u64(size) != 0 || k.u64(out) != ^uint64(0) || p.log.count != start {
			t.Fatal("a short buffer must not get a value or a read trace")
		}
		read(out, 8)
		if k.x(0) != 0 || k.u64(size) != 4 || k.u32(out) == ^uint32(0) || k.u32(out+4) != ^uint32(0) ||
			p.log.count != start+1 || !strings.Contains(p.log.last(1)[0], `kernel_sysctlbyname("kern.monotonicclock"): 4 bytes`) {
			t.Fatal("expected one traced four-byte clock copy")
		}
	})
}

// io_service_wait_quiet answers an entry that is no IOService kIOReturnBadArgument, as
// is_io_service_wait_quiet's CHECK does, without calling a slot its table has not, and reads
// getBusyState's UInt32 alone.
func TestKextServiceWaitQuiet(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		const objectMeta, entryMeta, serviceMeta = 0x5000, 0x5100, 0x5200
		k.metaClasses = map[string]*kextMetaClass{
			"OSObject":        {name: "OSObject", metaAddr: objectMeta},
			"IORegistryEntry": {name: "IORegistryEntry", metaAddr: entryMeta, superAddr: objectMeta},
			"IOService":       {name: "IOService", metaAddr: serviceMeta, superAddr: entryMeta},
		}
		k.metaByAddr = map[uint64]*kextMetaClass{}
		for _, mc := range k.metaClasses {
			k.metaByAddr[mc.metaAddr] = mc
		}
		var root, service uint64
		getMeta := k.allocStub("getMetaClass", func(k *kextHost) {
			if k.x(0) == root {
				k.setX(0, entryMeta)
			} else {
				k.setX(0, serviceMeta)
			}
		})
		calledBusy := false
		busy := k.allocStub("getBusyState", func(k *kextHost) {
			calledBusy = true
			k.setX(0, 0xffffffff_00000000) // nothing but the low 32 bits is the state
		})
		objectVT, serviceVT, rootVT := k.mallocZero(48), k.mallocZero(48), k.mallocZero(48)
		k.write(objectVT+16, le64(getMeta))
		k.write(serviceVT+16, le64(getMeta))
		k.write(serviceVT+24, le64(busy))
		k.write(rootVT+16, le64(getMeta))
		k.symByName["__ZTV8OSObject"] = objectVT
		k.symByName["__ZNK8OSObject12getMetaClassEv"] = getMeta
		k.symByName["__ZTV9IOService"] = serviceVT
		k.symByName["__ZN9IOService12getBusyStateEv"] = busy
		root, service = k.mallocZero(16), k.mallocZero(16)
		k.write(root, le64(rootVT+16))
		k.write(service, le64(serviceVT+16))

		body := make([]byte, 40)
		for _, tc := range []struct {
			obj   uint64
			class string
			want  uint32
		}{
			{root, "IORegistryRoot", ioReturnBadArgument},
			{service, "IOService", 0},
		} {
			calledBusy = false
			r, ok := kextService{k: k, class: tc.class, obj: tc.obj}.request(p, 2832, body)
			if !ok || len(r.body) < 12 || binary.LittleEndian.Uint32(r.body[8:]) != tc.want {
				t.Errorf("%s: answered %v %x, want %#x", tc.class, ok, r.body, tc.want)
			}
			if calledBusy != (tc.want == 0) {
				t.Errorf("%s: getBusyState called %v", tc.class, calledBusy)
			}
		}
	})
}

// An interrupt the host raises is taken by the kexts on the backend they run on: on Unicorn,
// which has no virtual CPU to hand the work to, it is done where it is raised.
func TestKextHostRaisedUnicorn(t *testing.T) {
	_, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	k := newTestKextHost(t, p)
	p.m.kext = k
	onMain(k.hostRaised)
}

// A service's port, and an iterator that lists it, each hold the kernel's object while they are
// there, as the kernel's IOKit port and the OSArray behind an iterator do: a driver that lets go
// of an entry a program still has, as APFS does of a volume it takes away, does not free it
// beneath the program.
func TestKextServicePortsHoldTheirObjects(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		refs := map[uint64]int{}
		k.symByName["__ZNK8OSObject6retainEv"] = k.allocStub("retain", func(k *kextHost) { refs[k.x(0)]++ })
		k.symByName["__ZNK8OSObject7releaseEv"] = k.allocStub("release", func(k *kextHost) { refs[k.x(0)]-- })
		const first, second = 0x1000, 0x2000
		it := newIOIterator(p.m, []ioFound{kextService{k: k, class: "AppleAPFSVolume", obj: first}, kextService{k: k, class: "AppleAPFSVolume", obj: second}})
		if refs[first] != 1 || refs[second] != 1 {
			t.Fatalf("an iterator holds %v, want each once", refs)
		}
		r, _ := it.request(p, 2802, nil) // io_iterator_next: the first, to a port of its own
		if refs[first] != 2 {
			t.Fatalf("the first is held %d times once its port is made, want 2", refs[first])
		}
		it.released()
		if refs[first] != 1 || refs[second] != 0 {
			t.Fatalf("once the iterator is let go of, held %v, want the first once (by its port) and the second not", refs)
		}
		name := binary.LittleEndian.Uint32(r.body[4:])
		q := p.names[name].port
		release(q)
		if refs[first] != 0 || !q.dead {
			t.Fatalf("once its last right is gone the first is held %d times, want none", refs[first])
		}
	})
}

// What a kext may have a buffer's memory count as: as the process it runs for may, or, when it says
// that it asks for itself (4), anything.
func TestMDSetOwnership(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		k.caller = p
		mine, other := k.taskFor(p), k.taskFor(&Process{m: p.m})
		for _, c := range []struct{ task, tag, flags, want uint64 }{
			{mine, 1, 0, 0},
			{0, 1, 0, 0},
			{mine, ledgerGraphics, 1, kernNoAccess},
			{other, 1, 0, kernNoAccess},
			{kextTaskAddr, 1, 0, kernNoAccess},
			{mine, ledgerGraphics, 4, 0},
			{other, ledgerGraphics, 4, 0},
			{kextTaskAddr, ledgerGraphics, 5, 0},
			{mine, ledgerNeural + 1, 4, kernInvalidArg},
			{mine, 1, 8, kernInvalidArg},
		} {
			k.setX(1, c.task)
			k.setX(2, c.tag)
			k.setX(3, c.flags)
			kpiMDSetOwnership(k)
			if got := k.x(0); got != c.want {
				t.Errorf("task %#x, tag %d, flags %d: %d, want %d", c.task, c.tag, c.flags, got, c.want)
			}
		}
	})
}
