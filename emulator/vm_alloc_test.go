package emulator

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseBackend(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Backend
		ok   bool
	}{
		{"", BackendAuto, true},
		{"auto", BackendAuto, true},
		{"automatic", BackendAuto, true},
		{"hypervisor", BackendHypervisor, true},
		{"HVF", BackendHypervisor, true},
		{"kvm", BackendKVM, true},
		{"unicorn", BackendUnicorn, true},
		{"qemu", "", false},
	} {
		got, err := ParseBackend(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("ParseBackend(%q) = (%q, %v), want (%q, ok=%v)", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

func TestStage1Config(t *testing.T) {
	// 40-bit IPA host with 40-bit PARange (2) and TGran4=0 (supported).
	tcr, limit, is16, ok := stage1Config(40, 2, 0x1_0000_0000, false)
	if !ok || is16 || limit != 1<<40 {
		t.Fatalf("stage1Config(40, PARange=2): ok=%v 16K=%v limit=%#x", ok, is16, limit)
	}
	if (tcr>>32)&7 != 2 || tcr&0x3F != 16 || (tcr>>14)&3 != 0 || (tcr>>16)&0x3F != 16 || (tcr>>30)&3 != 2 || (tcr>>37)&1 != 1 {
		t.Errorf("unexpected 4 KiB TCR_EL1 %#x", tcr)
	}
	// Host with PARange=1 (36-bit) clamps 40-bit request down to 36-bit.
	tcr, limit, _, ok = stage1Config(40, 1, 0x1_0000_0000, false)
	if !ok || limit != 1<<36 || (tcr>>32)&7 != 1 {
		t.Errorf("stage1Config clamp to 36-bit: ok=%v limit=%#x tcr=%#x", ok, limit, tcr)
	}
	// TGran4 = 0xF (unsupported).
	if _, _, _, ok := stage1Config(40, 0xF<<28|2, 0x1_0000_0000, false); ok {
		t.Errorf("stage1Config succeeded when TGran4=0xF")
	}
	// IPA base past limit fails.
	if _, _, _, ok := stage1Config(32, 0, 1<<32, false); ok {
		t.Errorf("stage1Config succeeded when ipaBase >= ipaLimit")
	}
	// TGran16 = 1: 16 KiB, 47-bit spaces, even with no 4 KiB granule.
	tcr, _, is16, ok = stage1Config(40, 0xF<<28|1<<20|2, 0x1_0000_0000, true)
	if !ok || !is16 || tcr&0x3F != 17 || (tcr>>14)&3 != 2 || (tcr>>16)&0x3F != 17 || (tcr>>30)&3 != 1 || (tcr>>32)&7 != 2 {
		t.Errorf("16 KiB: ok=%v 16K=%v TCR_EL1 %#x", ok, is16, tcr)
	}
	// TGran16 = 0: 4 KiB, though 16 KiB was wanted.
	if _, _, is16, ok = stage1Config(40, 2, 0x1_0000_0000, true); !ok || is16 {
		t.Errorf("no TGran16: ok=%v 16K=%v", ok, is16)
	}
}

func TestASIDAllocator(t *testing.T) {
	a := newASIDAllocator()
	id1, asid1 := a.allocate()
	id2, asid2 := a.allocate()
	if asid1 == 0 || asid2 == 0 || asid1 == asid2 || id1 == id2 {
		t.Fatalf("allocated (%d,%d) and (%d,%d)", id1, asid1, id2, asid2)
	}
	a.release(asid1)
	if a.liveCount() != 1 {
		t.Errorf("liveCount = %d, want 1", a.liveCount())
	}
	// Allocate 255 more to wrap around and reuse asid1.
	reused := false
	for range 255 {
		_, asid := a.allocate()
		reused = reused || asid == asid1
		a.release(asid)
	}
	if !reused {
		t.Errorf("ASID %d was not reused", asid1)
	}
}

func TestIPAAllocator(t *testing.T) {
	a := newIPAAllocator(0x10_0000, 0x10_0000+0x40000, 0x4000)
	p1, err := a.allocate(0x10000)
	if err != nil || p1 != 0x10_0000 {
		t.Fatalf("alloc 1: %#x %v", p1, err)
	}
	p2, err := a.allocate(0x10000)
	if err != nil || p2 != 0x11_0000 {
		t.Fatalf("alloc 2: %#x %v", p2, err)
	}
	p3, err := a.allocate(0x20000)
	if err != nil || p3 != 0x12_0000 {
		t.Fatalf("alloc 3: %#x %v", p3, err)
	}
	if _, err := a.allocate(0x4000); err == nil {
		t.Errorf("expected exhaustion error")
	}
	// Release p1 and p2: should coalesce into one 0x20000 free block.
	a.release(p1, 0x10000)
	a.release(p2, 0x10000)
	p4, err := a.allocate(0x20000)
	if err != nil || p4 != 0x10_0000 {
		t.Fatalf("coalesced alloc: %#x %v", p4, err)
	}
	a.release(p4, 0x20000)
	a.release(p3, 0x20000)
	if a.allocatedBytes() != 0 || a.cursor != a.base {
		t.Errorf("after full release: allocated=%d cursor=%#x base=%#x", a.allocatedBytes(), a.cursor, a.base)
	}
}

func TestMemslotAllocator(t *testing.T) {
	m := newMemslotAllocator(1, 3)
	s1, err := m.allocate()
	if err != nil || s1 != 1 {
		t.Fatalf("slot 1: %d %v", s1, err)
	}
	s2, err := m.allocate()
	if err != nil || s2 != 2 {
		t.Fatalf("slot 2: %d %v", s2, err)
	}
	if _, err := m.allocate(); err == nil {
		t.Errorf("expected slot exhaustion")
	}
	m.release(s1)
	s3, err := m.allocate()
	if err != nil || s3 != s1 {
		t.Errorf("reused slot: got %d, want %d (err %v)", s3, s1, err)
	}
}

func TestARM64Topology(t *testing.T) {
	if got := parseCPUList("0-3,6,4-5"); !slices.Equal(got, []int{0, 1, 2, 3, 4, 5, 6}) {
		t.Errorf("parseCPUList = %v", got)
	}
	// Homogeneous host -> nil.
	homo := []arm64CPUInfo{
		{id: 0, midr: 0x410fd490, hasMIDR: true, capacity: 1024, hasCap: true},
		{id: 1, midr: 0x410fd491, hasMIDR: true, capacity: 1024, hasCap: true}, // stepping differs only
	}
	if got := preferredCPUCluster(homo); got != nil {
		t.Errorf("homogeneous host returned %v, want nil", got)
	}
	// Heterogeneous big.LITTLE host -> selects big cluster [4,5,6,7].
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "online"), []byte("0-7\n"), 0o644)
	writeCPU := func(id int, midr, capVal, freq string) {
		dir := filepath.Join(root, "cpu"+string(rune('0'+id)))
		_ = os.MkdirAll(filepath.Join(dir, "regs/identification"), 0o755)
		_ = os.MkdirAll(filepath.Join(dir, "cpufreq"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, "regs/identification/midr_el1"), []byte(midr+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "cpu_capacity"), []byte(capVal+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "cpufreq/cpuinfo_max_freq"), []byte(freq+"\n"), 0o644)
	}
	for i := range 4 {
		writeCPU(i, "0x412fd050", "450", "1800000")
	}
	for i := 4; i < 8; i++ {
		writeCPU(i, "0x414fd0b0", "1024", "2400000")
	}
	if got := detectPreferredCPUCluster(root); !slices.Equal(got, []int{4, 5, 6, 7}) {
		t.Errorf("detectPreferredCPUCluster = %v, want [4 5 6 7]", got)
	}
}

func TestUndefinedFallbacks(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		runUndef := func(insn uint32) bool {
			p.write(codeAddr, le32(insn))
			p.uc.setReg(regPC, codeAddr)
			return p.undefined()
		}

		// PACIA x0, x1 (no-op with keys off)
		p.setX(0, 0x11223344)
		p.setX(1, 0x55667788)
		if !runUndef(0xDAC10020) || p.x(0) != 0x11223344 || p.uc.reg(regPC) != codeAddr+4 {
			t.Fatalf("pacia: x0=%#x pc=%#x", p.x(0), p.uc.reg(regPC))
		}
		// PACIZA x0 (no-op with keys off)
		if !runUndef(0xDAC123E0) || p.x(0) != 0x11223344 || p.uc.reg(regPC) != codeAddr+4 {
			t.Fatalf("paciza: x0=%#x pc=%#x", p.x(0), p.uc.reg(regPC))
		}
		// XPACI x0 strips bits [54:48] while keeping TBI byte [63:56]
		p.setX(0, 0xAB55_1234_5678_9ABC)
		if !runUndef(0xDAC143E0) || p.x(0) != 0xAB00_1234_5678_9ABC {
			t.Fatalf("xpaci: x0=%#x", p.x(0))
		}
		// RETAA returns to LR without advancing PC+4
		p.uc.setReg(regLR, 0x10002000)
		if !runUndef(0xD65F0BFF) || p.uc.reg(regPC) != 0x10002000 {
			t.Fatalf("retaa: pc=%#x", p.uc.reg(regPC))
		}
		// BLRAA x2, x3 sets LR=pc+4 and PC=x2
		p.setX(2, 0x20003000)
		if !runUndef(0xD73F0843) || p.uc.reg(regPC) != 0x20003000 || p.uc.reg(regLR) != codeAddr+4 {
			t.Fatalf("blraa: pc=%#x lr=%#x", p.uc.reg(regPC), p.uc.reg(regLR))
		}
		// BRAAZ x2 jumps to x2 without clobbering LR
		p.uc.setReg(regLR, 0xCAFEBABE)
		if !runUndef(0xD61F085F) || p.uc.reg(regPC) != 0x20003000 || p.uc.reg(regLR) != 0xCAFEBABE {
			t.Fatalf("braaz: pc=%#x lr=%#x", p.uc.reg(regPC), p.uc.reg(regLR))
		}
		// LDRAA x0, [x1, #8]!
		p.write(dataAddr+8, le64(0xDEADBEEF12345678))
		p.setX(1, dataAddr)
		if !runUndef(0xF8201C20) || p.x(0) != 0xDEADBEEF12345678 || p.x(1) != dataAddr+8 {
			t.Fatalf("ldraa!: x0=%#x x1=%#x", p.x(0), p.x(1))
		}
		// LDAPR x0, [x1]
		p.write(dataAddr, le64(0x0102030405060708))
		p.setX(1, dataAddr)
		if !runUndef(0xF8BFC020) || p.x(0) != 0x0102030405060708 {
			t.Fatalf("ldapr: x0=%#x", p.x(0))
		}
		// LSE CASAL x0, x2, [x1]: swap *x1 from 10 to 20 when x0==10
		p.write(dataAddr, le64(10))
		p.setX(0, 10)
		p.setX(1, dataAddr)
		p.setX(2, 20)
		if !runUndef(0xC8E0FC22) || p.x(0) != 10 || p.u64(dataAddr) != 20 {
			t.Fatalf("casal: x0=%d mem=%d", p.x(0), p.u64(dataAddr))
		}
		// LSE LDADDAL x2, x0, [x1]: *x1 += 5, x0 = old (20)
		p.setX(2, 5)
		if !runUndef(0xF8E20020) || p.x(0) != 20 || p.u64(dataAddr) != 25 {
			t.Fatalf("ldaddal: x0=%d mem=%d", p.x(0), p.u64(dataAddr))
		}
		// LSE SWPAL x2, x0, [x1]: *x1 = 99, x0 = old (25)
		p.setX(2, 99)
		if !runUndef(0xF8E28020) || p.x(0) != 25 || p.u64(dataAddr) != 99 {
			t.Fatalf("swpal: x0=%d mem=%d", p.x(0), p.u64(dataAddr))
		}
	})
}
