package emulator

import (
	"bytes"
	"errors"
	"testing"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A header's addresses are slid once, however often the page it is on is mapped anew.
func TestSlideHeaderOnce(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		mh := k.mallocZero(0x100)
		k.slide = mh - 0x8000 // __TEXT is linked at 0x8000
		k.write(mh+16, le32(1))
		k.write(mh+32, le32(0x19, 0x48))
		k.write(mh+32+0x18, le64(0x8000))
		for range 2 {
			k.slideHeader(mh)
			if at := k.u64(mh + 32 + 0x18); at != mh {
				t.Fatalf("__TEXT at %#x, want %#x", at, mh)
			}
		}
	})
}

// IORecursiveLockLock reads the lock's count of x0, or of a register it has moved x0 to
// (macOS 15.0), and not of another.
func TestRecLockFields(t *testing.T) {
	for name, lock := range map[string][]uint32{
		"x0":    {ldrW(8, 0, 0x20), 0xD65F03C0},
		"moved": {0xAA0003F3, ldrW(8, 20, 0x30), ldrW(8, 19, 0x20), 0xD65F03C0},
	} {
		k := newTestKextHost(t, newProcess(t))
		onMain(func() {
			have, take := k.mallocZero(16), k.mallocZero(32)
			k.write(have, le32(ldrX(8, 0, 0x18), 0xD65F03C0))
			k.write(take, le32(lock...))
			k.symByName["_IORecursiveLockHaveLock"], k.symByName["_IORecursiveLockLock"] = have, take
			if owner, count, ok := k.recLockFields(); !ok || owner != 0x18 || count != 0x20 {
				t.Errorf("%s: owner %#x, count %#x, %v", name, owner, count, ok)
			}
		})
	}
}

func TestFlashNVRAM(t *testing.T) {
	bank := flashNVRAM.freshFlashBank()
	if len(bank) != int(flashNVRAM.size) || string(bank[:4]) != "3VVN" || le.Uint32(bank[4:]) != flashNVRAM.size ||
		le.Uint32(bank[16:])+le.Uint32(bank[20:]) != flashNVRAM.size || !bytes.Equal(bank[24:], bytes.Repeat([]byte{0xFF}, len(bank)-24)) {
		t.Errorf("a fresh bank of %#x bytes begins % x", len(bank), bank[:32])
	}
	for model, known := range map[string]bool{"Mac15,9": true, "Macmini9,1": false} {
		m := &Machine{cfg: Config{OS: map[string]string{"model": model}}}
		chosen := &ioEntry{name: "chosen"}
		m.handNVRAM(&ioEntry{children: []*ioEntry{chosen}})
		for _, name := range []string{"nvram-current-bank", "nvram-raw", "nvram-proxy-data"} {
			if _, ok := property(chosen.loaded, name); !ok {
				t.Errorf("%s: the kernel is not told %s", model, name)
			}
		}
		// What was not measured is not shown to a guest.
		if _, shown := property(chosen.properties, "nvram-current-bank"); shown != known {
			t.Errorf("%s: a guest sees nvram-current-bank: %v", model, shown)
		}
	}
}

func TestMarkBootProcessor(t *testing.T) {
	for _, test := range []struct {
		model string
		index int
		shown bool
	}{{"Mac15,9", 4, true}, {"Macmini9,1", 0, false}} {
		m := &Machine{cfg: Config{OS: map[string]string{"model": test.model}}}
		cpus := &ioEntry{name: "cpus"}
		for range 8 {
			waiting := []ioProperty{{name: "state", value: []byte("waiting\x00")}}
			cpus.children = append(cpus.children, &ioEntry{name: "cpu", loaded: append([]ioProperty(nil), waiting...), properties: waiting})
		}
		device := &ioEntry{children: []*ioEntry{cpus}}
		m.markBootProcessor(device)
		m.markBootProcessor(device) // one is running already
		for i, cpu := range cpus.children {
			loaded, _ := property(cpu.loaded, "state")
			seen, _ := property(cpu.properties, "state")
			if (string(loaded) == "running\x00") != (i == test.index) || (string(seen) == "running\x00") != (i == test.index && test.shown) {
				t.Errorf("%s: processor %d is %q to the kernel and %q to a guest", test.model, i, loaded, seen)
			}
		}
	}
}

// A Mac's user logs in where its keystore runs whole, on a Mac whose devices are modelled, and
// not on one whose NVRAM alone is known.
func TestLogsIn(t *testing.T) {
	for _, test := range []struct {
		model    string
		platform dyldcache.Platform
		logsIn   bool
	}{{"VirtualMac2,1", dyldcache.MacOS, true}, {"Mac15,9", dyldcache.MacOS, false}, {"Macmini9,1", dyldcache.MacOS, false}, {"VirtualMac2,1", dyldcache.IOS, false}} {
		if got := LogsIn(test.model, test.platform); got != test.logsIn {
			t.Errorf("%s (%d): logs in %v", test.model, test.platform, got)
		}
	}
}

// An SPTM that cannot be read is left out of its debug header, and the TXM that started stays.
func TestDebugHeaderUnreadSPTM(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	saved := k.m.cfg.SPTM
	t.Cleanup(func() { k.m.cfg.SPTM = saved })
	k.m.cfg.SPTM = func() ([]byte, error) { return nil, errors.New("encrypted") }
	k.txm = &txmHost{lo: txmImageBase}
	onMain(func() {
		header := k.debugHeader()
		if sptm, txm := k.u64(header+debugHeaderSPTM), k.u64(header+debugHeaderTXM); sptm != txmUnset || txm != txmImageBase {
			t.Errorf("SPTM at %#x, TXM at %#x", sptm, txm)
		}
	})
	if k.txmErr != nil || k.sptmErr == nil {
		t.Errorf("TXM's error %v, SPTM's %v", k.txmErr, k.sptmErr)
	}
}

// The driver of a real device's interrupt controller is not started, as no other driver of its
// hardware is.
func TestUnmodelledInterruptController(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	savedOS, savedRoot := k.m.cfg.OS, k.m.ioRoot
	t.Cleanup(func() { k.m.cfg.OS, k.m.ioRoot = savedOS, savedRoot })
	k.m.cfg.OS = map[string]string{"model": "Mac15,9"}
	ic := &ioEntry{name: "aic", loaded: []ioProperty{{name: "AAPL,phandle", value: le32(1)}}}
	device := &ioEntry{name: "device-tree", children: []*ioEntry{ic}}
	k.m.ioRoot = &ioEntry{root: true, children: []*ioEntry{device}}
	device.parent, ic.parent = k.m.ioRoot, device
	k.lookedFor, k.catalogued = map[string]bool{}, map[string]bool{}
	pers := kextPersonality{bundle: "com.apple.driver.AppleInterruptController", name: "AIC"}
	k.dtPers = []dtPersonality{{pers: pers, node: ic}}
	func() {
		defer func() { recover() }() // a driver catalogued would be loaded, from no kernelcache
		k.startInterruptController("IOInterruptController00000001")
	}()
	if k.catalogued[pers.bundle+"\x00"+pers.name] {
		t.Error("the interrupt controller's driver was catalogued")
	}
}

// On a virtual Mac whose IOKit was not brought up, the kernel is not asked for what its own code
// published, and no device's driver is started for it.
func TestPublishedByKernelWithoutIOKit(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	savedOS := k.m.cfg.OS
	t.Cleanup(func() { k.m.cfg.OS = savedOS })
	k.m.cfg.OS = map[string]string{"model": "VirtualMac2,1"}
	if k.bootsIOKit() || k.publishedByKernel("IONVRAM") || k.lookedFor["IONVRAMController"] {
		t.Error("IONVRAM was looked for in a kernel whose IOKit did not boot")
	}
}

// A kernel with SPTM whose iterator reads the root past its first return has it found by the
// lookup, and the lookup's root is the one checked.
func TestFindSecureDTRootFromLookup(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	const base = kextImageBase + 0x40000
	k.mapZero(base, pageSize, protAll)
	iter, getProp, alloc, lookup := base, base+0x100, base+0x200, base+0x300
	const ret = 0xD65F03C0
	k.write(iter, le32(adrp(8, 0x10), ldrW(8, 8, 0x20), ret))
	k.write(getProp, le32(adrp(9, 0x11), ldrX(9, 9, 0x30), adrp(10, 0x12), ldrX(10, 10, 0x40), ret))
	k.write(alloc, le32(ret))
	k.write(lookup, le32(adrp(8, 0x10), ldrW(8, 8, 0x20), adrp(9, 0x11), ldrX(9, 9, 0x30), 0x9A800120, adrp(11, 0x12), ldrX(11, 11, 0x40), ret))
	for name, at := range map[string]uint64{"_SecureDTInitEntryIterator": iter, "_SecureDTGetProperty": getProp, "__Z17IODeviceTreeAllocPv": alloc, "_SecureDTLookupEntry": lookup} {
		k.symByName[name], k.symByAddr[at] = at, name
	}
	k.kernFile = sptmKernel()
	dt, ok := k.findSecureDT()
	want := secureDT{initialized: base + 0x10020, root: base + 0x11030, end: base + 0x12040}
	if !ok || dt != want {
		t.Errorf("%+v, %v; want %+v", dt, ok, want)
	}
}

// Where the kernel takes its spin locks itself, a spin lock is made free.
func TestLckSpinInit(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		lock := k.mallocZero(16)
		k.write(lock, le64(0xdeadbeef, 0x11))
		k.setX(0, lock)
		kpiLckSpinInit(k)
		if word := k.u64(lock); word != 0 {
			t.Errorf("the lock's word is %#x", word)
		}
	})
}

// What a function calls is looked for past its bti c, which the kernels of a Mac from the M2 on
// begin one with, and within the same number of instructions as in a kernel that has none.
func TestBranchFindersAfterBTI(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		const bti, nop = 0xD503245F, 0xD503201F
		at := k.mallocZero(0x100)
		write := func(insns ...uint32) { k.write(at, le32(insns...)) }
		write(nop, 0x14000040) // b .+0x100
		plain := [3]uint64{k.tailBranchTarget(at, 2), k.firstBranchTarget(at, 2), k.tailBranchTarget(at, 1)}
		write(bti, nop, 0x14000040)
		after := [3]uint64{k.tailBranchTarget(at, 2), k.firstBranchTarget(at, 2), k.tailBranchTarget(at, 1)}
		if plain != [3]uint64{at + 0x104, at + 0x104, 0} || after != [3]uint64{at + 0x108, at + 0x108, 0} {
			t.Errorf("from %#x: %#x, after a bti c %#x", at, plain, after)
		}
		write(bti, nop, 0x94000010) // bl .+0x40
		if to := k.firstBL(at, 2); to != at+0x48 {
			t.Errorf("firstBL is %#x, want %#x", to, at+0x48)
		}
		if k.afterBTI(0) != 0 {
			t.Error("a function that was not found has code")
		}
	})
}

// A virtual Mac's chip is its host's, said to be virtual, as the host names it; a Mac's own
// tree is left as it is.
func TestNameVirtualChip(t *testing.T) {
	host := hostChipName()
	for _, model := range []string{"VirtualMac2,1", "Mac15,9"} {
		m := &Machine{cfg: Config{OS: map[string]string{"model": model}}}
		product := &ioEntry{name: "product"}
		m.nameVirtualChip(&ioEntry{children: []*ioEntry{product}})
		loaded, _ := property(product.loaded, "product-soc-name")
		seen, _ := property(product.properties, "product-soc-name")
		want := ""
		if name := virtualChipName(host); model == "VirtualMac2,1" && name != "" {
			want = name + "\x00"
		}
		if string(loaded) != want || string(seen) != want {
			t.Errorf("%s: the chip is %q to the kernel and %q to a guest, want %q", model, loaded, seen, want)
		}
	}
}

// A host's chip is said to be virtual once; a host that is itself virtual, which no real virtual
// Mac has, gives no name.
func TestVirtualChipName(t *testing.T) {
	for host, want := range map[string]string{"Apple M3 Max": "Apple M3 Max (Virtual)", "Apple M3 Max (Virtual)": "", "": ""} {
		if got := virtualChipName(host); got != want {
			t.Errorf("on %q: %q, want %q", host, got, want)
		}
	}
}

// Only the function that names a string is said to, at any of its instructions: a kext that asks
// for the ECID in one function and panics in the next has not panicked for want of it.
func TestNamedAt(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		at := k.mallocZero(2 * pageSize)
		page := (at + 0xFFF) &^ 0xFFF
		k.write(page, le32(0xD503237F, 0x90000000, 0x91000000|0x808<<10, 0xD65F03C0)) // adrp x0; add x0, x0, #0x808
		k.write(page+16, le32(0xD503237F, 0xD503201F, 0xD65F03C0))
		sub := withCStrings(&macho.File{}, "chip-id", "unique-chip-id")
		sub.Sections[0].Addr = page + 0x800
		sub.Sections = append(sub.Sections, &types.Section{SectionHeader: types.SectionHeader{Name: "__text", Seg: "__TEXT_EXEC", Addr: page, Size: 28}})
		for off, want := range map[uint64]bool{0: true, 12: true, 16: false, 24: false} {
			if got := k.namedAt(sub, page+off, "unique-chip-id"); got != want {
				t.Errorf("at +%#x: %v, want %v", off, got, want)
			}
		}
		if k.namedAt(sub, page+12, "chip-id") {
			t.Error("the function names chip-id, which only ends the string it names")
		}
	})
}
