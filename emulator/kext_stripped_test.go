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

// Each function begins with its pacibsp, and then with a bti c before it.
func TestStrippedROZoneCalls(t *testing.T) {
	for _, off := range []uint64{0, 4} {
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
			if off != 0 {
				for _, fn := range []uint64{alloc, free, set, other} {
					k.write(fn-off, le32(0xD503245F))
				}
			}
			strippedTestIdx(k, page, alloc-off, free-off, set-off, other-off).resolveROZoneCalls()
			checkSymbols(t, k, map[string]uint64{
				"_zalloc_ro": alloc - off, "_zfree_ro": free - off, "_zalloc_ro_clear": clear, "_zalloc_ro_mut": mut, "_mac_label_set": set - off,
			})
		})
	}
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

// getPlatform is the one call of the function that names "SecureRoot" that only loads a global,
// with or without a bti c first. Two of them are not told apart.
func TestStrippedGetPlatform(t *testing.T) {
	for _, bti := range []uint64{0, 4} {
		for _, two := range []bool{false, true} {
			k := newTestKextHost(t, newProcess(t))
			onMain(func() {
				const (
					page   = kextImageBase + 0x80000
					secure = page + 0x100
					symbol = page + 0x200
					get    = page + 0x300
					other  = page + 0x400
				)
				k.mapZero(page, pageSize, protAll)
				// pacibsp; adr x0, "SecureRoot"; bl OSSymbol::withCString; bl getPlatform; bl other; ret
				k.write(secure, le32(0xD503237F, 0x10000000, blTo(secure+8, symbol), blTo(secure+12, get), blTo(secure+16, other), 0xD65F03C0))
				k.write(symbol, le32(0xD503237F, 0xD65F03C0))
				k.write(other, le32(0xD65F03C0))
				load := le32(0xB0000008, 0xF9419D00, 0xD65F03C0) // adrp x8; ldr x0, [x8, #0x338]; ret
				for _, fn := range []uint64{get, other} {
					if fn == other && !two {
						continue
					}
					if bti != 0 {
						k.write(fn, le32(0xD503245F))
					}
					k.write(fn+bti, load)
				}
				s := strippedTestIdx(k, page, secure, symbol, get, other)
				s.kernB.strXrefs = map[string][]uint64{"SecureRoot": {secure + 4}}
				s.resolveGetPlatform(s.kernB)
				want := uint64(get)
				if two {
					want = 0
				}
				checkSymbols(t, k, map[string]uint64{"__ZN9IOService11getPlatformEv": want})
			})
		}
	}
}

// A kext that asks for the platform expert where none has started stops the run.
func TestGetPlatformUnstarted(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	var caught any
	onMain(func() {
		defer func() { caught = recover() }()
		kpiGetPlatform(k)
	})
	if st, ok := caught.(stop); !ok || st.kind != StopUnimplemented {
		t.Errorf("got %v, want a stop", caught)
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

// Which general registers an instruction writes, of each kind of instruction the code scanners
// read past: encodings as llvm-mc makes them.
func TestGPRWrites(t *testing.T) {
	const call = 1<<19 - 1 | 1<<30
	for _, c := range []struct {
		w    uint32
		asm  string
		want uint32
	}{
		{0x90000008, "adrp x8, 0", 1 << 8},
		{0x91004109, "add x9, x8, #16", 1 << 9},
		{0x910043FF, "add sp, sp, #16", 0},
		{0x528000A3, "movz w3, #5", 1 << 3},
		{0xD34210A4, "ubfx x4, x5, #2, #3", 1 << 4},
		{0x94000000, "bl 0", call},
		{0xD63F00E0, "blr x7", call},
		{0xD73F08E8, "blraa x7, x8", call},
		{0xD63F08FF, "blraaz x7", call},
		{0xD61F00E0, "br x7", 0},
		{0xD65F03C0, "ret", 0},
		{0x54000000, "b.eq 0", 0},
		{0xB4000003, "cbz x3, 0", 0},
		{0xD4001001, "svc #0x80", 0},
		{0xD538D085, "mrs x5, tpidr_el1", 1 << 5},
		{0xD51BD045, "msr tpidr_el0, x5", 0},
		{0xD5287506, "sysl x6, #0, c7, c5, #0", 1 << 6},
		{0xD5033FDF, "isb", 0},
		{0x8B030041, "add x1, x2, x3", 1 << 1},
		{0xEB02003F, "cmp x1, x2", 0},
		{0xFA420020, "ccmp x1, x2, #0, eq", 0},
		{0x9A820029, "csel x9, x1, x2, eq", 1 << 9},
		{0x9B051883, "madd x3, x4, x5, x6", 1 << 3},
		{0x9E660027, "fmov x7, d1", 1 << 7},
		{0x9E6700E1, "fmov d1, x7", 0},
		{0x1E380008, "fcvtzs w8, s0", 1 << 8},
		{0x0E0C3C09, "umov w9, v0.s[1]", 1 << 9},
		{0x4E040C40, "dup v0.4s, w2", 0},
		{0x1E622820, "fadd d0, d1, d2", 0},
		{0xF9400909, "ldr x9, [x8, #16]", 1 << 9},
		{0xB9401109, "ldr w9, [x8, #16]", 1 << 9},
		{0xF9000909, "str x9, [x8, #16]", 0},
		{0x39000109, "strb w9, [x8]", 0},
		{0xB9800109, "ldrsw x9, [x8]", 1 << 9},
		{0xF8410D09, "ldr x9, [x8, #16]!", 1<<8 | 1<<9},
		{0xF8410509, "ldr x9, [x8], #16", 1<<8 | 1<<9},
		{0xF81F0D09, "str x9, [x8, #-16]!", 1 << 8},
		{0xF85F8109, "ldur x9, [x8, #-8]", 1 << 9},
		{0xF8400909, "ldtr x9, [x8]", 1 << 9},
		{0xF86A6909, "ldr x9, [x8, x10]", 1 << 9},
		{0xF82A7909, "str x9, [x8, x10, lsl #3]", 0},
		{0xF9800100, "prfm pldl1keep, [x8]", 0},
		{0xF8801100, "prfum pldl1keep, [x8, #1]", 0},
		{0x58000209, "ldr x9, #64", 1 << 9},
		{0x18000209, "ldr w9, #64", 1 << 9},
		{0x98000209, "ldrsw x9, #64", 1 << 9},
		{0xD8000200, "prfm pldl1keep, #64", 0},
		{0x9C000200, "ldr q0, #64", 0},
		{0xFD400100, "ldr d0, [x8]", 0},
		{0x3C810D00, "str q0, [x8, #16]!", 1 << 8},
		{0xA9412909, "ldp x9, x10, [x8, #16]", 1<<9 | 1<<10},
		{0xA8C12909, "ldp x9, x10, [x8], #16", 1<<8 | 1<<9 | 1<<10},
		{0xA9BF7BFD, "stp x29, x30, [sp, #-16]!", 0},
		{0xA9002909, "stp x9, x10, [x8]", 0},
		{0x69402909, "ldpsw x9, x10, [x8]", 1<<9 | 1<<10},
		{0xAD400500, "ldp q0, q1, [x8]", 0},
		{0xC85FFD09, "ldaxr x9, [x8]", 1 << 9},
		{0xC87F2909, "ldxp x9, x10, [x8]", 1<<9 | 1<<10},
		{0xC80B7D09, "stxr w11, x9, [x8]", 1 << 11},
		{0xC82BA909, "stlxp w11, x9, x10, [x8]", 1 << 11},
		{0xC8DFFD09, "ldar x9, [x8]", 1 << 9},
		{0xC89FFD09, "stlr x9, [x8]", 0},
		{0xC8AB7D09, "cas x11, x9, [x8]", 1 << 11},
		{0x482A7D0C, "casp x10, x11, x12, x13, [x8]", 1<<10 | 1<<11},
		{0xF82B0109, "ldadd x11, x9, [x8]", 1 << 9},
		{0xF82B011F, "stadd x11, [x8]", 0},
		{0xF82B8109, "swp x11, x9, [x8]", 1 << 9},
		{0xF8BFC109, "ldapr x9, [x8]", 1 << 9},
		{0xF8202509, "ldraa x9, [x8, #16]", 1 << 9},
		{0xF8A02D09, "ldrab x9, [x8, #16]!", 1<<8 | 1<<9},
		{0xD95F8109, "ldapur x9, [x8, #-8]", 1 << 9},
		{0xD91F8109, "stlur x9, [x8, #-8]", 0},
		{0x4CDF7900, "ld1 {v0.4s}, [x8], #16", 1 << 8},
		{0x4C407900, "ld1 {v0.4s}, [x8]", 0},
		{0x0D9F9100, "st1 {v0.s}[1], [x8], #4", 1 << 8},
		{0x9E58F001, "fcvtzs x1, d0, #4", 1 << 1},
		{0x1E19E001, "fcvtzu w1, s0, #8", 1 << 1},
		{0x9E42F020, "scvtf d0, x1, #4", 0},
		{0xBA018421, "rmif x1, #3, #1", 0},
		{0x3A00082D, "setf8 w1", 0},
		{0x3A0049AD, "setf16 w13", 0},
		{0xD503233F, "paciasp", 1 << 30},
		{0xD50323FF, "autibsp", 1 << 30},
		{0xD503231F, "paciaz", 1 << 30},
		{0xD50320FF, "xpaclri", 1 << 30},
		{0xD503211F, "pacia1716", 1 << 17},
		{0xD50321DF, "autib1716", 1 << 17},
		{0xD503245F, "bti c", 0},
		{0x04A00000, "an SVE instruction", 1<<31 - 1},
	} {
		if got := gprWrites(c.w); got != c.want {
			t.Errorf("%s (%#08x): writes %#x, want %#x", c.asm, c.w, got, c.want)
		}
	}
	// Signing, authenticating or stripping a pointer writes it, and leaves the address it is.
	for _, w := range []uint32{0xDAC10230 /* pacia x16, x17 */, 0xD503233F /* paciasp */, 0xD503211F /* pacia1716 */} {
		if gprWrites(w) == 0 || addressWrites(w) != 0 {
			t.Errorf("%#08x: writes %#x, changes the address in %#x", w, gprWrites(w), addressWrites(w))
		}
	}
}
