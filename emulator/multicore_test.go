//go:build (darwin && arm64) || (linux && arm64)

package emulator

import (
	"strings"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func newMultiCoreProcess(t *testing.T, cpus int) *Process {
	t.Helper()
	backend := requireNative(t)
	m, err := NewMachine(Config{
		Backend: backend,
		CPUs:    cpus,
		Cache:   &dyldcache.Cache{},
		Home:    t.TempDir(),
		Dyld:    le32(0xFEEDFACF, cpuARM64, 0, 0, 0, 0, 0, 0),
		OS:      map[string]string{"build": "24G90", "version": "15.6.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	exe := t.TempDir() + "/guest"
	p, err := m.newProcess(exe, []byte("not run"), GuestExe)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	p.uc.memMap(codeAddr, pageSize, protAll)
	p.uc.memMap(dataAddr, 2*pageSize, protAll)
	p.mapped[codeAddr/pageSize] = untrackedPage
	p.mapped[dataAddr/pageSize] = untrackedPage
	p.mapped[(dataAddr+pageSize)/pageSize] = untrackedPage
	p.addRegion(&region{start: codeAddr, end: codeAddr + pageSize, name: "code"})
	p.addRegion(&region{start: dataAddr, end: dataAddr + 2*pageSize, name: "data"})
	return p
}

// TestMultiCoreTrueParallelism proves two guest threads execute simultaneously on distinct
// hardware vCPUs: thread 0 spins in EL0 with zero syscalls waiting for thread 1 to write a shared
// memory flag, both exchange a two-way memory handshake, and both record their hardware CPU ID
// from TPIDR_EL0[11:0].
func TestMultiCoreTrueParallelism(t *testing.T) {
	p := newMultiCoreProcess(t, 2)
	const (
		t0PC = codeAddr
		t1PC = codeAddr + 0x100
		t0SP = dataAddr + 0x3000
		t1SP = dataAddr + 0x3800
	)
	// Thread 0 (x0 = dataAddr):
	//   mrs x2, TPIDR_EL0
	//   and x2, x2, #0xfff
	//   str x2, [x0, #16]
	// spin:
	//   ldr x5, [x0]
	//   cmp x5, #1
	//   b.ne spin (-8)
	//   mov x1, #2
	//   str x1, [x0, #8]
	//   mov x0, #0
	//   mov x16, #1 (exit)
	//   svc #0x80
	p.write(t0PC, le32(
		0xD53BD042, // mrs x2, TPIDR_EL0
		0x92402C42, // and x2, x2, #0xfff
		0xF9000802, // str x2, [x0, #16]
		0xF9400005, // ldr x5, [x0]
		0xF10004BF, // cmp x5, #1
		0x54FFFFC1, // b.ne -8
		0xD2800041, // mov x1, #2
		0xF9000401, // str x1, [x0, #8]
		0xD2800000, // mov x0, #0
		0xD2800030, // mov x16, #1 (exit)
		0xD4001001, // svc #0x80
	))

	// Thread 1 (x0 = dataAddr):
	//   mov x4, #20000
	// delay:
	//   subs x4, x4, #1
	//   b.ne delay (-4)
	//   mrs x2, TPIDR_EL0
	//   and x2, x2, #0xfff
	//   str x2, [x0, #24]
	//   mov x1, #1
	//   str x1, [x0]
	// wait:
	//   ldr x5, [x0, #8]
	//   cmp x5, #2
	//   b.ne wait (-8)
	//   mov x0, #0; mov x1, #0; mov x2, #0; mov x3, #0
	//   mov x16, #361 (bsdthread_terminate)
	//   svc #0x80
	p.write(t1PC, le32(
		0xD289C404, // mov x4, #20000
		0xF1000484, // subs x4, x4, #1
		0x54FFFFE1, // b.ne -4
		0xD53BD042, // mrs x2, TPIDR_EL0
		0x92402C42, // and x2, x2, #0xfff
		0xF9000C02, // str x2, [x0, #24]
		0xD2800021, // mov x1, #1
		0xF9000001, // str x1, [x0]
		0xF9400405, // ldr x5, [x0, #8]
		0xF10008BF, // cmp x5, #2
		0x54FFFFC1, // b.ne -8
		0xD2800000, // mov x0, #0
		0xD2800001, // mov x1, #0
		0xD2800002, // mov x2, #0
		0xD2800003, // mov x3, #0
		0xD2802D30, // mov x16, #361
		0xD4001001, // svc #0x80
	))

	p.launch(p.current, t0PC, t0SP, dataAddr)
	t1 := p.newThread()
	p.launch(t1, t1PC, t1SP, dataAddr)

	start := time.Now()
	if err := p.m.Run(5 * time.Second); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !p.exited || p.exitCode != 0 {
		t.Fatalf("exited=%v code=%d signal=%d", p.exited, p.exitCode, p.endSignal)
	}
	if got := p.u64(dataAddr); got != 1 {
		t.Errorf("flag0 = %d, want 1", got)
	}
	if got := p.u64(dataAddr + 8); got != 2 {
		t.Errorf("flag1 = %d, want 2", got)
	}
	cpu0 := p.u64(dataAddr + 16)
	cpu1 := p.u64(dataAddr + 24)
	if cpu0 >= 2 || cpu1 >= 2 || cpu0 == cpu1 {
		t.Errorf("expected distinct CPU IDs in {0,1}, got cpu0=%d cpu1=%d", cpu0, cpu1)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("parallel handshake took %v, expected < 2s", elapsed)
	}
}

// TestMultiCoreSharedMemoryAtomics runs 4 threads concurrently on 4 vCPUs performing 50,000
// LL/SC atomic increments each on a shared counter, verifying cache-coherent shared memory
// and exact final count (200,000).
func TestMultiCoreSharedMemoryAtomics(t *testing.T) {
	const (
		nThreads = 4
		iters    = 50000
	)
	p := newMultiCoreProcess(t, nThreads)
	const (
		workerPC = codeAddr
		mainPC   = codeAddr + 0x100
	)
	// Worker (x0 = counterAddr, x1 = doneAddr):
	//   mov x4, #50000
	// outer:
	//   ldaxr x5, [x0]
	//   add x5, x5, #1
	//   stlxr w6, x5, [x0]
	//   cbnz w6, -12
	//   subs x4, x4, #1
	//   b.ne outer (-20)
	// done_inc:
	//   ldaxr x5, [x1]
	//   add x5, x5, #1
	//   stlxr w6, x5, [x1]
	//   cbnz w6, -12
	//   mov x0, #0; mov x1, #0; mov x2, #0; mov x3, #0
	//   mov x16, #361 (bsdthread_terminate)
	//   svc #0x80
	p.write(workerPC, le32(
		0xD2986A04, // mov x4, #50000
		0xC85FFC05, // ldaxr x5, [x0]
		0x910004A5, // add x5, x5, #1
		0xC806FC05, // stlxr w6, x5, [x0]
		0x35FFFFA6, // cbnz w6, -12
		0xF1000484, // subs x4, x4, #1
		0x54FFFF61, // b.ne -20
		0xC85FFC25, // ldaxr x5, [x1]
		0x910004A5, // add x5, x5, #1
		0xC806FC25, // stlxr w6, x5, [x1]
		0x35FFFFA6, // cbnz w6, -12
		0xD2800000, // mov x0, #0
		0xD2800001, // mov x1, #0
		0xD2800002, // mov x2, #0
		0xD2800003, // mov x3, #0
		0xD2802D30, // mov x16, #361
		0xD4001001, // svc #0x80
	))

	// Main thread (x0 = counterAddr, x1 = doneAddr):
	// Also does 50,000 increments, then waits until [x1] == 4, then exit(0).
	p.write(mainPC, le32(
		0xD2986A04, // mov x4, #50000
		0xC85FFC05, // ldaxr x5, [x0]
		0x910004A5, // add x5, x5, #1
		0xC806FC05, // stlxr w6, x5, [x0]
		0x35FFFFA6, // cbnz w6, -12
		0xF1000484, // subs x4, x4, #1
		0x54FFFF61, // b.ne -20
		0xC85FFC25, // ldaxr x5, [x1]
		0x910004A5, // add x5, x5, #1
		0xC806FC25, // stlxr w6, x5, [x1]
		0x35FFFFA6, // cbnz w6, -12
		// wait:
		0xF9400025, // ldr x5, [x1]
		0xF10010BF, // cmp x5, #4
		0x54FFFFC1, // b.ne -8
		0xD2800000, // mov x0, #0
		0xD2800030, // mov x16, #1 (exit)
		0xD4001001, // svc #0x80
	))

	p.launch(p.current, mainPC, dataAddr+0x2000, dataAddr, dataAddr+8)
	for i := 1; i < nThreads; i++ {
		th := p.newThread()
		p.launch(th, workerPC, dataAddr+0x2000+uint64(i)*0x400, dataAddr, dataAddr+8)
	}

	if err := p.m.Run(5 * time.Second); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !p.exited || p.exitCode != 0 {
		t.Fatalf("exited=%v code=%d signal=%d", p.exited, p.exitCode, p.endSignal)
	}
	if got, want := p.u64(dataAddr), uint64(nThreads*iters); got != want {
		t.Errorf("atomic counter = %d, want %d", got, want)
	}
}

// TestMultiCoreOversubscribedAndTimeout verifies quantum preemption when there are more
// runnable threads than vCPUs (6 threads on 2 CPUs), and verifies timeout kicks spinning vCPUs.
func TestMultiCoreOversubscribedAndTimeout(t *testing.T) {
	t.Run("oversubscribed", func(t *testing.T) {
		const nThreads = 6
		p := newMultiCoreProcess(t, 2)
		const (
			workerPC = codeAddr
			mainPC   = codeAddr + 0x100
		)
		// Each worker loops 5000 times, atomically increments [x0], and terminates.
		p.write(workerPC, le32(
			0xD2827104, // mov x4, #5000
			0xF1000484, // subs x4, x4, #1
			0x54FFFFE1, // b.ne -4
			0xC85FFC05, // ldaxr x5, [x0]
			0x910004A5, // add x5, x5, #1
			0xC806FC05, // stlxr w6, x5, [x0]
			0x35FFFFA6, // cbnz w6, -12
			0xD2800000, // mov x0, #0
			0xD2800001, // mov x1, #0
			0xD2800002, // mov x2, #0
			0xD2800003, // mov x3, #0
			0xD2802D30, // mov x16, #361
			0xD4001001, // svc #0x80
		))
		// Main thread spins until [x0] == 5, then exits.
		p.write(mainPC, le32(
			0xF9400005, // ldr x5, [x0]
			0xF10014BF, // cmp x5, #5
			0x54FFFFC1, // b.ne -8
			0xD2800000, // mov x0, #0
			0xD2800030, // mov x16, #1 (exit)
			0xD4001001, // svc #0x80
		))
		p.launch(p.current, mainPC, dataAddr+0x2000, dataAddr)
		for i := 1; i < nThreads; i++ {
			th := p.newThread()
			p.launch(th, workerPC, dataAddr+0x2000+uint64(i)*0x300, dataAddr)
		}
		if err := p.m.Run(5 * time.Second); err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if got := p.u64(dataAddr); got != nThreads-1 {
			t.Errorf("completed workers = %d, want %d", got, nThreads-1)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		p := newMultiCoreProcess(t, 2)
		p.write(codeAddr, le32(0x14000000)) // b .
		p.launch(p.current, codeAddr, dataAddr+0x2000)
		t1 := p.newThread()
		p.launch(t1, codeAddr, dataAddr+0x2800)

		start := time.Now()
		err := p.m.Run(80 * time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("err = %v, want timed out error", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("timeout took %v, expected < 2s", elapsed)
		}
	})
}

// TestMultiCoreTLBShootdownOnProtect verifies that mprotect(..., PROT_NONE) on one vCPU
// invalidates stale TLB entries on another vCPU actively reading that page.
func TestMultiCoreTLBShootdownOnProtect(t *testing.T) {
	p := newMultiCoreProcess(t, 2)
	const (
		targetPage = dataAddr + pageSize
		readerPC   = codeAddr
		protPC     = codeAddr + 0x100
	)
	// Thread 0 (x0 = dataAddr, x1 = targetPage):
	// First reads [x1] to populate its TLB, stores 1 to [x0] to signal thread 1, then loops
	// reading [x1] forever until PROT_NONE shootdown triggers a fatal SIGBUS.
	p.write(readerPC, le32(
		0xF9400025, // ldr x5, [x1]
		0xD2800026, // mov x6, #1
		0xF9000006, // str x6, [x0]
		0xF9400025, // ldr x5, [x1]
		0x17FFFFFF, // b -4
	))
	// Thread 1 (x0 = dataAddr, x1 = targetPage, x2 = pageSize):
	// Waits for [x0] == 1, calls mprotect(targetPage, pageSize, 0), then spins forever
	// waiting for thread 0's SIGBUS to terminate the process.
	p.write(protPC, le32(
		0xF9400005, // ldr x5, [x0]
		0xF10004BF, // cmp x5, #1
		0x54FFFFC1, // b.ne -8
		0xAA0103E0, // mov x0, x1 (addr = targetPage)
		0xAA0203E1, // mov x1, x2 (len = pageSize)
		0xD2800002, // mov x2, #0 (PROT_NONE)
		0xD2800950, // mov x16, #74 (mprotect)
		0xD4001001, // svc #0x80
		0x14000000, // b .
	))

	p.launch(p.current, readerPC, dataAddr+0x2000, dataAddr, targetPage)
	t1 := p.newThread()
	p.launch(t1, protPC, dataAddr+0x2800, dataAddr, targetPage, pageSize)

	if err := p.m.Run(5 * time.Second); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !p.exited || p.endSignal != sigBus {
		t.Fatalf("exited=%v code=%d signal=%d, want SIGBUS (%d)", p.exited, p.exitCode, p.endSignal, sigBus)
	}
}

// TestMultiCoreCPUReporting verifies that commpage, sysctl, Mach host/processor/pset info,
// and bsdthread_ctl all consistently report the configured CPU count.
func TestMultiCoreCPUReporting(t *testing.T) {
	const ncpus = 4
	p := newMultiCoreProcess(t, ncpus)

	// 1. Commpage fields.
	comm := p.read(commPage, 0x300)
	if got := comm[0x22]; got != ncpus {
		t.Errorf("_COMM_PAGE_NCPUS = %d, want %d", got, ncpus)
	}
	if got := comm[0x34]; got != ncpus {
		t.Errorf("_COMM_PAGE_ACTIVE_CPUS = %d, want %d", got, ncpus)
	}
	if got := comm[0x35]; got != ncpus {
		t.Errorf("_COMM_PAGE_PHYSICAL_CPUS = %d, want %d", got, ncpus)
	}
	if got := comm[0x36]; got != ncpus {
		t.Errorf("_COMM_PAGE_LOGICAL_CPUS = %d, want %d", got, ncpus)
	}
	if got := comm[0x2F]; got != 1 {
		t.Errorf("_COMM_PAGE_CPU_CLUSTERS = %d, want 1", got)
	}
	if got := (le.Uint64(comm[0x10:0x18]) >> 16) & 0xFF; got != ncpus {
		t.Errorf("_COMM_PAGE_CPU_CAPABILITIES64 ncpus = %d, want %d", got, ncpus)
	}
	if got := (le.Uint32(comm[0x20:0x24]) >> 16) & 0xFF; got != ncpus {
		t.Errorf("_COMM_PAGE_CPU_CAPABILITIES ncpus = %d, want %d", got, ncpus)
	}
	for i := 0x200; i < 0x300; i++ {
		if comm[i] != 0 {
			t.Errorf("_COMM_PAGE_CPU_TO_CLUSTER[%#x] = %d, want 0", i-0x200, comm[i])
			break
		}
	}

	// 2. Sysctls.
	for _, name := range []string{
		"hw.ncpu", "hw.activecpu",
		"hw.physicalcpu", "hw.physicalcpu_max",
		"hw.logicalcpu", "hw.logicalcpu_max",
		"hw.perflevel0.physicalcpu", "hw.perflevel0.physicalcpu_max",
		"hw.perflevel0.logicalcpu", "hw.perflevel0.logicalcpu_max",
	} {
		p.write(dataAddr, append([]byte(name), 0))
		p.write(dataAddr+0x100, le64(8))
		x0, carry, stopped := p.trap(number(t, "sysctlbyname"), dataAddr, uint64(len(name)), dataAddr+0x200, dataAddr+0x100)
		if stopped != "" || carry || x0 != 0 {
			t.Fatalf("sysctlbyname(%s): x0=%d carry=%v stopped=%q", name, x0, carry, stopped)
		}
		if got := p.u32(dataAddr + 0x200); got != ncpus {
			t.Errorf("sysctl %s = %d, want %d", name, got, ncpus)
		}
	}

	// 3. Mach host_info(HOST_BASIC_INFO), host_processor_info, processor_set_info.
	hostKP := kernelPort{kind: kindHost}
	// host_info (routine 200), flavor=1 (HOST_BASIC_INFO), count=12
	r200, ok := hostKP.request(p, 200, append(make([]byte, 32), le32(1, 12)...))
	if !ok || r200.none || len(r200.body) < 16+12*4 {
		t.Fatalf("host_info(HOST_BASIC_INFO) bad reply: ok=%v none=%v len=%d", ok, r200.none, len(r200.body))
	}
	info := r200.body[16:]
	for _, f := range []struct {
		name string
		off  int
	}{
		{"max_cpus", 0}, {"avail_cpus", 4},
		{"physical_cpu", 24}, {"physical_cpu_max", 28},
		{"logical_cpu", 32}, {"logical_cpu_max", 36},
	} {
		if got := le.Uint32(info[f.off : f.off+4]); got != ncpus {
			t.Errorf("HOST_BASIC_INFO.%s = %d, want %d", f.name, got, ncpus)
		}
	}

	// host_processor_info (routine 204), flavor=1 (PROCESSOR_BASIC_INFO)
	r204, ok := hostKP.request(p, 204, append(make([]byte, 32), le32(1)...))
	if !ok || !r204.complex || len(r204.memory) != 1 || len(r204.memory[0].data) != ncpus*20 {
		t.Fatalf("host_processor_info(BASIC) bad reply: ok=%v len=%d", ok, len(r204.memory))
	}
	for i := range ncpus {
		entry := r204.memory[0].data[i*20 : (i+1)*20]
		wantMaster := uint32(0)
		if i == 0 {
			wantMaster = 1
		}
		if slot := le.Uint32(entry[12:16]); slot != uint32(i) {
			t.Errorf("processor[%d].slot_num = %d, want %d", i, slot, i)
		}
		if master := le.Uint32(entry[16:20]); master != wantMaster {
			t.Errorf("processor[%d].is_master = %d, want %d", i, master, wantMaster)
		}
	}

	// host_processor_info (routine 204), flavor=2 (PROCESSOR_CPU_LOAD_INFO)
	r204Load, ok := hostKP.request(p, 204, append(make([]byte, 32), le32(2)...))
	if !ok || !r204Load.complex || len(r204Load.memory) != 1 || len(r204Load.memory[0].data) != ncpus*16 {
		t.Fatalf("host_processor_info(CPU_LOAD) bad reply: ok=%v", ok)
	}

	// processor_set_info (routine 4009), flavor=5 (PROCESSOR_SET_BASIC_INFO)
	// migPortData layout: 16-byte port descriptor + 8-byte NDR + 4-byte count + words...
	psetKP := kernelPort{kind: kindPsetName}
	r4009, ok := psetKP.request(p, 4009, append(make([]byte, 32), le32(5, 2)...))
	if !ok || !r4009.complex || len(r4009.body) < 36 {
		t.Fatalf("processor_set_info(BASIC) bad reply: ok=%v complex=%v len=%d", ok, r4009.complex, len(r4009.body))
	}
	if got := le.Uint32(r4009.body[28:32]); got != ncpus {
		t.Errorf("PROCESSOR_SET_BASIC_INFO.processor_count = %d, want %d", got, ncpus)
	}

	// 4. bsdthread_ctl(BSDTHREAD_CTL_QOS_MAX_PARALLELISM = 0x800).
	x0, carry, stopped := p.trap(number(t, "bsdthread_ctl"), 0x800, 4, 0, 0)
	if stopped != "" || carry || x0 != ncpus {
		t.Errorf("bsdthread_ctl(MAX_PARALLELISM) = x0:%d carry:%v stopped:%q, want %d", x0, carry, stopped, ncpus)
	}
	x0, carry, stopped = p.trap(number(t, "bsdthread_ctl"), 0x800, 4, 4, 0)
	if stopped != "" || carry || x0 != 1 {
		t.Errorf("bsdthread_ctl(CLUSTER_COUNT) = x0:%d carry:%v stopped:%q, want 1", x0, carry, stopped)
	}
}

func TestMultiCoreValidationErrors(t *testing.T) {
	if _, err := NewMachine(Config{
		Backend: BackendUnicorn,
		CPUs:    2,
		Cache:   &dyldcache.Cache{},
		Home:    t.TempDir(),
	}); err == nil || !strings.Contains(err.Error(), "unicorn") {
		t.Errorf("Unicorn CPUs=2 error = %v, want unicorn error", err)
	}

	backend := requireNative(t)
	if _, err := NewMachine(Config{
		Backend: backend,
		CPUs:    vmMaxVCPUs + 100,
		Cache:   &dyldcache.Cache{},
		Home:    t.TempDir(),
	}); err == nil {
		t.Errorf("CPUs=%d succeeded, want error", vmMaxVCPUs+100)
	}
}

func TestPsynchCondPrepost(t *testing.T) {
	p := newMultiCoreProcess(t, 2)
	const cv = dataAddr

	// Broadcast with 0 queued waiters and diff=0x200 (2 in-flight waiters): returns 0x2.
	if got := sysPsynchCvbroad(p, []uint64{cv, 0x200, 0x200, 0, 0, 0, 0}); got != condPrepostPending {
		t.Fatalf("cvbroad(0 queued, diff=0x200) = %#x, want %#x", got, condPrepostPending)
	}
	// First in-flight waiter (L=0x100) arrives: consumes 1 prepost, 1 left -> 0x102, stays runnable.
	if got := sysPsynchCvwait(p, []uint64{cv, 0x100, 0, 0, 0, 0xa0, 0, 0}); got != condIncrement|condPrepostPending {
		t.Fatalf("cvwait(L=0x100) = %#x, want %#x", got, condIncrement|condPrepostPending)
	}
	if p.current.state != runnable {
		t.Fatalf("cvwait(L=0x100) parked thread")
	}
	// Second in-flight waiter (L=0x200) arrives: consumes last prepost -> 0x101, stays runnable.
	if got := sysPsynchCvwait(p, []uint64{cv, 0x200, 0, 0, 0, 0xa0, 0, 0}); got != condIncrement|condPrepostClear {
		t.Fatalf("cvwait(L=0x200) = %#x, want %#x", got, condIncrement|condPrepostClear)
	}
	if p.current.state != runnable {
		t.Fatalf("cvwait(L=0x200) parked thread")
	}
	// Signal with 0 queued waiters and L=0x300 > U=0x200: preposts 1 -> returns 0x2.
	if got := sysPsynchCvsignal(p, []uint64{cv, 0x300, 0x200, 0, 0, 0, 0, 0}); got != condPrepostPending {
		t.Fatalf("cvsignal(0 queued) = %#x, want %#x", got, condPrepostPending)
	}
	// cvclrprepost clears it so L=0x300 now waits.
	sysPsynchCvclrprepost(p, []uint64{cv, 0x300, 0x300, 0x300, 0x100, 0x300, 0})
	if got := sysPsynchCvwait(p, []uint64{cv, 0x300, 0x200, 0, 0, 0xa0, 0, 0}); got != 0 || p.current.state != waiting {
		t.Fatalf("cvwait after clrprepost: ret=%#x state=%v, want 0/waiting", got, p.current.state)
	}
}

// An unlock that comes before the reader it lets in, of a lock whose words were reset (I, which
// stays in L until an unlock is taken): the reader that then comes with the same L gets the lock
// and does not wait, the reset having been seen already. As opendirectoryd met it with libc's
// lock of the time zone, read from L and S as it called.
func TestPsynchRWResetOwed(t *testing.T) {
	p := newMultiCoreProcess(t, 2)
	const rw = dataAddr
	if got := sysPsynchRWUnlock(p, []uint64{rw, 0x19e83, 0x19d00, 0x19d02, 0x20}); got != 0x19e83 {
		t.Fatalf("unlock before its waiter = %#x, want L back", got)
	}
	got := sysPsynchRWRdlock(p, []uint64{rw, 0x19e83, 0x19c00, 0x19d00, 0x20})
	if got == 0 || p.current.state == waiting {
		t.Fatalf("rdlock owed the lock: ret=%#x state=%v, want it let in", got, p.current.state)
	}
}

func TestHandlerRespectsMulticoreRoundRobin(t *testing.T) {
	m := &Machine{cpus: 2}
	p, q := &Process{m: m}, &Process{m: m}
	m.procs = []*Process{p, q}
	first, second := &thread{of: p}, &thread{of: p}
	other, running, target := &thread{of: q}, &thread{of: q, runningOn: &vmVCPU{}}, &thread{of: q}
	p.threads = []*thread{first, second}
	q.threads = []*thread{other, running, target}
	q.sigactions[30].handler = codeAddr
	q.pending = []pendingSignal{{sig: 30, to: running}, {sig: 30, to: target}}
	for i, want := range []*thread{target, first, target, other, target, second, target} {
		owner, got := m.mcNextRunnableLocked()
		if got != want || owner != want.of {
			t.Fatalf("turn %d: advanced the ordinary cursor or double-scheduled a recipient", i)
		}
	}
}

func TestSignalTurnsRotateRecipients(t *testing.T) {
	m := &Machine{cpus: 2}
	p := &Process{m: m}
	m.procs = []*Process{p}
	for range 12 {
		p.threads = append(p.threads, &thread{of: p})
	}
	a, b := &thread{of: p}, &thread{of: p}
	p.threads = append(p.threads, a, b)
	p.sigactions[30].handler = codeAddr
	p.pending = []pendingSignal{{sig: 30, to: a}, {sig: 30, to: b}}
	// Both handlers are reposted before every dispatch. Each should
	// get a chance between ordinary turns, even with equal initial ages.
	for i, want := range []*thread{a, b, a, b, a, b} {
		if _, got := m.mcNextRunnableLocked(); got != want {
			t.Fatalf("signal turn %d did not rotate recipients", i)
		}
		if _, got := m.mcNextRunnableLocked(); got != p.threads[i] {
			t.Fatalf("lost ordinary turn %d", i)
		}
	}
}
