package emulator

import "testing"

func blTo(from, to uint64) uint32 { return 0x94000000 | uint32(int64(to-from)/4)&0x03FFFFFF }

// strippedTestIdx is an index of a kernel without names whose code is page.
func strippedTestIdx(k *kextHost, page uint64, funcs ...uint64) *strippedIdx {
	s := newStrippedIdx(k, nil, nil, nil)
	s.kernB = &strippedBundle{id: "com.apple.kernel", textStart: page, textEnd: page + pageSize, code: k.read(page, pageSize), funcs: funcs}
	s.kTextStart, s.kTextEnd = page, page+pageSize
	s.bundles["com.apple.kernel"] = s.kernB
	s.order = []*strippedBundle{s.kernB}
	return s
}

func checkSymbols(t *testing.T, k *kextHost, want map[string]uint64) {
	t.Helper()
	for name, at := range want {
		if got := k.symByName[name]; got != at {
			t.Errorf("%s = %#x, want %#x", name, got, at)
		}
	}
}

func TestStrippedROZoneCalls(t *testing.T) {
	for _, bti := range []bool{false, true} {
		testStrippedROZoneCalls(t, bti)
	}
}

// testStrippedROZoneCalls has each function begin with a bti c before its pacibsp where bti.
func testStrippedROZoneCalls(t *testing.T, bti bool) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		const (
			page  = kextImageBase + 0x80000
			alloc = page + 0x100
			free  = page + 0x200
			set   = page + 0x300
			other = page + 0x400 // indexes by its second argument
			mut   = page + 0x500
			clear = page + 0x600
			ext   = page + 0x700
		)
		k.mapZero(page, pageSize, protAll)
		// pacibsp; umaddl x0, w0, w9, x8; ldr x1, [x0, #8]; bl zalloc_ext; ret
		k.write(alloc, le32(0xD503237F, 0x9BA92000, 0xF9400401, blTo(alloc+12, ext), 0xD65F03C0))
		// pacibsp; umaddl x20, w0, w9, x8; ldr x21, [x20, #8]; bl zalloc_ro_clear; bl zfree_ext; ret
		k.write(free, le32(0xD503237F, 0x9BA92014, 0xF9400695, blTo(free+12, clear), blTo(free+16, ext), 0xD65F03C0))
		// pacibsp; nop (3); cmn x2, #1; mov w4, #8; bl zalloc_ro_mut; ret
		k.write(set, le32(0xD503237F, 0xD503201F, 0xD503201F, 0xD503201F, 0xB100045F, 0x52800104, blTo(set+24, mut), 0xD65F03C0))
		k.write(other, le32(0xD503237F, 0x9BA92020, 0xF9400401, blTo(other+12, ext), 0xD65F03C0))
		start := func(fn uint64) uint64 { return fn }
		if bti {
			start = func(fn uint64) uint64 { return fn - 4 }
			for _, fn := range []uint64{alloc, free, set, other} {
				k.write(fn-4, le32(0xD503245F))
			}
		}
		strippedTestIdx(k, page, start(alloc), start(free), start(set), start(other)).resolveROZoneCalls()
		checkSymbols(t, k, map[string]uint64{
			"_zalloc_ro": start(alloc), "_zfree_ro": start(free), "_zalloc_ro_clear": clear, "_zalloc_ro_mut": mut, "_mac_label_set": start(set),
		})
	})
}

func TestStrippedROZoneCallsAmbiguous(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		const page = kextImageBase + 0x80000
		k.mapZero(page, pageSize, protAll)
		for _, fn := range []uint64{page + 0x100, page + 0x200} {
			k.write(fn, le32(0xD503237F, 0x9BA92000, 0xF9400401, blTo(fn+12, page+0x300), 0xD65F03C0))
		}
		strippedTestIdx(k, page, page+0x100, page+0x200).resolveROZoneCalls()
		if at := k.symByName["_zalloc_ro"]; at != 0 {
			t.Errorf("one of two functions of the same shape was taken for zalloc_ro: %#x", at)
		}
	})
}

func TestStrippedProcCalls(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		const (
			page    = kextImageBase + 0x80000
			current = page + 0x100
			self    = page + 0x200
			id      = page + 0x300
			rele    = page + 0x400
			ref     = page + 0x500
			unref   = page + 0x600
			ro      = page + 0x700
			kext    = page + pageSize
		)
		k.mapZero(page, 2*pageSize, protAll)
		// Each loads kernproc, at page+0x800, where current_thread_ro's part names no process.
		k.write(current, le32(0xD503237F, 0xA9BF7BFD, 0x910003FD, blTo(current+12, ro),
			0xF9400400, 0xB4000060, 0xA8C17BFD, 0xD65F03C0, // ldr x0, [x0, #8]; cbz x0; ldp; ret
			0x90000008, 0xF9440100, 0xD65F03C0)) // adrp x8; ldr x0, [x8, #0x800]; ret
		k.write(self, le32(0xD503237F, 0xA9BF7BFD, 0x910003FD, 0xD503201F, blTo(self+16, ro),
			0xF9400413, 0xB4000073, 0xAA1303E0, 0xD65F03C0, // ldr x19, [x0, #8]; cbz x19; mov x0, x19; ret
			0x90000008, 0xF9440113, 0xD65F03C0))
		// adrp x8; ldr x8, [x8, #0x800]; cmp x8, x0; ldr x9, [x0, #0x18]; ldr x0, [x9, #16]; ret
		k.write(id, le32(0xD503237F, 0x90000008, 0xF9440108, 0xEB00011F, 0xF9400C09, 0xF9400920, 0xD65F03C0))
		for _, fn := range []uint64{rele, ref, unref, ro} {
			k.write(fn, le32(0xD65F03C0))
		}
		k.write(kext, le32(
			blTo(kext, self), 0xB4000100, 0xAA0003F3, blTo(kext+12, id), 0xAA0003F4, 0xAA1303E0, blTo(kext+24, rele),
			blTo(kext+28, ref), 0xF90007E0, 0x910023E0, blTo(kext+40, unref), 0xAA1303E0, blTo(kext+48, rele),
		))
		s := strippedTestIdx(k, page, current, self, id, rele, ref, unref, ro)
		if got := s.currentProc(s.kernB); got != current {
			t.Fatalf("current_proc = %#x, want %#x", got, uint64(current))
		}
		k.registerSymbol("_current_proc", current)
		b := &strippedBundle{id: "kext", textStart: kext, textEnd: kext + pageSize, code: k.read(kext, pageSize)}
		s.bundles[b.id], s.order = b, append(s.order, b)
		s.resolveProcCalls(b)
		s.resolveProcCredential(b)
		checkSymbols(t, k, map[string]uint64{
			"_proc_self": self, "_proc_uniqueid": id, "_proc_rele": rele, "_kauth_cred_proc_ref": ref, "_kauth_cred_unref": unref,
		})
	})
}

// A load of a global in the last two instructions of the code is not taken for proc_uniqueid's,
// whose next instruction compares it.
func TestStrippedProcUniqueIDAtEnd(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		const page = kextImageBase + 0x80000
		k.mapZero(page, pageSize, protAll)
		fn := uint64(page + pageSize - 8)
		k.write(fn, le32(0x90000008, 0xF9440108)) // adrp x8; ldr x8, [x8, #0x800]
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("the code's end stopped the search: %v", r)
			}
		}()
		if got := strippedTestIdx(k, page, fn).procUniqueIDKernproc(fn); got != 0 {
			t.Errorf("kernproc = %#x, want none", got)
		}
	})
}

// getOSEntitlements calls amfi_cslot_get, which loads AMFI's slot and goes on to mac_label_get,
// with or without a bti c first.
func TestStrippedAMFIBundle(t *testing.T) {
	for _, bti := range []bool{false, true} {
		k := newTestKextHost(t, newProcess(t))
		onMain(func() {
			const (
				page  = kextImageBase + 0x80000
				get   = page + 0x100
				cslot = page + 0x200
				label = page + 0x300
			)
			k.mapZero(page, pageSize, protAll)
			// pacibsp; adr x0, its message; bl amfi_cslot_get; ret
			k.write(get, le32(0xD503237F, 0x10000000, blTo(get+8, cslot), 0xD65F03C0))
			at := uint64(cslot)
			if bti {
				k.write(at, le32(0xD503245F))
				at += 4
			}
			// adrp x8; ldr w1, [x8, #0x800]; b mac_label_get
			k.write(at, le32(0x90000008, 0xB9480101, 0x14000000|uint32(label-(at+8))/4))
			k.write(label, le32(0xD65F03C0))
			s := strippedTestIdx(k, page, get, cslot, label)
			s.kernB.strXrefs = map[string][]uint64{"%s called with NULL cred": {get + 4}}
			s.resolveAMFIBundle(s.kernB)
			checkSymbols(t, k, map[string]uint64{"_amfi_mac_slot": page + 0x800, "_mac_label_get": label})
		})
	}
}

func TestStrippedSMRHashInit(t *testing.T) {
	// pacibsp; nop; subs x8, x1, #1; clz x8, x8; ret, after a function that counts another's bits
	code := le32(0xD503237F, 0xF1000448, 0xDAC01108, 0xD65F03C0, 0xD503237F, 0xD503201F, 0xF1000428, 0xDAC01108, 0xD65F03C0)
	kb := &strippedBundle{textStart: 0x1000, code: code}
	if got := smrHashInit(kb); got != 0x1010 {
		t.Errorf("smr_hash_init = %#x, want 0x1010", got)
	}
	kb.code = append(code, code[16:]...)
	if got := smrHashInit(kb); got != 0 {
		t.Errorf("one of two functions of the same shape was taken for smr_hash_init: %#x", got)
	}
}

// A kernel without names in which AMFI's calls were not found stops when entitlements are asked
// for, also once it is restored from a snapshot, which keeps no index of it.
func TestStrippedLabelEntitlementsUnfound(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	k.isIOS, k.inited[amfiBundle] = true, true
	var caught any
	onMain(func() {
		defer func() { caught = recover() }()
		k.labelEntitlements(p, 0)
	})
	if st, ok := caught.(stop); !ok || st.kind != StopUnimplemented {
		t.Errorf("got %v, want a stop", caught)
	}
}
