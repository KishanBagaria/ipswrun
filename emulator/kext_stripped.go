package emulator

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/blacktop/go-macho"
)

// Stripped MH_FILESET symbol resolution for iOS/tvOS/visionOS kernelcaches (LC_SYMTAB Nsyms == 0).
//
// Zero per-release addresses, struct offsets, or hardcoded vtable slots are used: every symbol
// is discovered structurally from Mach-O metadata (__DATA_CONST.__mod_init_func, LC_FUNCTION_STARTS,
// __BOOTDATA.__init_entry_set, __TEXT.__cstring/__os_log/__copyio_vectors, __DATA_CONST.__kalloc_type
// and __kalloc_var) and ARM64 call-graph relationships between com.apple.kernel and
// com.apple.iokit.IOSurface.

type strippedIdx struct {
	k          *kextHost
	kc         []byte
	top        *macho.File
	kern       *macho.File
	iosurf     *macho.File
	kTextStart uint64
	kTextEnd   uint64
	iTextStart uint64
	iTextEnd   uint64

	kFuncs []uint64
	iFuncs []uint64

	kStrXrefs map[string][]uint64 // C string -> referencing PCs in kern
	iStrXrefs map[string][]uint64 // C string -> referencing PCs in iosurf
	kCallers  map[uint64][]uint64 // target EL0 -> caller PCs in kern
	iCallers  map[uint64][]uint64 // target EL0 -> caller PCs in iosurf

	classes  map[string]*strippedClass // className -> decoded OSMetaClass + vtable info
	objectVT uint64                    // OSObject's own vtable, where it was told (see resolveModInitClasses)
	freeSlot uint64                    // dynamically discovered OSObject::free() vtable slot
}

type strippedClass struct {
	name      string
	metaAddr  uint64
	superMeta uint64
	metaVT    uint64
	allocFn   uint64
	classVT   uint64
	inIOSurf  bool
}

func (k *kextHost) resolveStrippedSymbols(kc []byte, top, kern, iosurf *macho.File) error {
	kText := kern.Section("__TEXT_EXEC", "__text")
	iText := iosurf.Section("__TEXT_EXEC", "__text")
	if kText == nil || iText == nil {
		return fmt.Errorf("stripped kernelcache missing __TEXT_EXEC.__text")
	}

	idx := &strippedIdx{
		k:          k,
		kc:         kc,
		top:        top,
		kern:       kern,
		iosurf:     iosurf,
		kTextStart: k.toEL0(kText.Addr),
		kTextEnd:   k.toEL0(kText.Addr) + kText.Size,
		iTextStart: k.toEL0(iText.Addr),
		iTextEnd:   k.toEL0(iText.Addr) + iText.Size,
		kStrXrefs:  map[string][]uint64{},
		iStrXrefs:  map[string][]uint64{},
		kCallers:   map[uint64][]uint64{},
		iCallers:   map[uint64][]uint64{},
		classes:    map[string]*strippedClass{},
	}

	idx.kFuncs = idx.parseFuncStarts(kern, idx.kTextStart, idx.kTextEnd)
	idx.iFuncs = idx.parseFuncStarts(iosurf, idx.iTextStart, idx.iTextEnd)
	idx.scanText(kern, idx.kTextStart, idx.kTextEnd, idx.kStrXrefs, idx.kCallers)
	idx.scanText(iosurf, idx.iTextStart, idx.iTextEnd, idx.iStrXrefs, idx.iCallers)

	// Stage 1: Decode all OSMetaClass registrations and class vtables from __mod_init_func.
	idx.resolveModInitClasses()

	// Stage 2: Core kernel boot & C++ runtime anchors (panic, OSObject, OSlibkernInit, OSMetaClass, IOStartIOKit).
	idx.resolveCoreBoot()

	// Stage 3: Allocators, zones, kmem_*, locks, copyio, and Thread/CPU data.
	idx.resolveAllocatorsAndLocks()

	// Stage 4: IOSurfaceRoot, IOSurfaceRootUserClient, IOKit & MemoryDescriptor KPIs.
	idx.resolveIOSurfaceAndIOKit()

	idx.tellThreadCallAllocators()
	idx.eventSourceMethods()

	if k.auditHits != nil {
		names := make([]string, 0, len(k.symByName))
		for n := range k.symByName {
			names = append(names, n)
		}
		slices.Sort(names)
		fmt.Fprintf(os.Stderr, "stripped resolver: %d symbols, %d classes:\n", len(names), len(idx.classes))
		for _, n := range names {
			fmt.Fprintf(os.Stderr, "  %-64s = %#x (orig %#x)\n", n, k.symByName[n], k.symByName[n]-k.slide)
		}
	}

	return nil
}

func (s *strippedIdx) parseFuncStarts(sub *macho.File, textStart, textEnd uint64) []uint64 {
	var fs *macho.FunctionStarts
	for _, l := range sub.Loads {
		if x, ok := l.(*macho.FunctionStarts); ok {
			fs = x
			break
		}
	}
	if fs == nil || uint64(fs.Offset)+uint64(fs.Size) > uint64(len(s.kc)) {
		return nil
	}
	base := s.k.toEL0(s.top.Segment("__TEXT").Addr)
	if subText := sub.Segment("__TEXT"); subText != nil {
		base = s.k.toEL0(subText.Addr)
	}
	data := s.kc[fs.Offset : fs.Offset+fs.Size]
	var out []uint64
	var cur uint64
	for i := 0; i < len(data); {
		var val uint64
		var shift uint
		for i < len(data) {
			b := data[i]
			i++
			val |= uint64(b&0x7f) << shift
			if b&0x80 == 0 {
				break
			}
			shift += 7
		}
		if val == 0 {
			break
		}
		cur += val
		out = append(out, base+cur)
	}
	if len(out) > 0 && (out[0] < textStart || out[0] >= textEnd) {
		delta := s.k.toEL0(s.top.Segment("__TEXT").Addr) - base
		for i := range out {
			out[i] += delta
		}
	}
	slices.Sort(out)
	return out
}

// vtableSlot reads vtable[slot] safely if mapped, returning (0, false) if unmapped or at a
// C++ `0, 0` vtable boundary (header of the next class's vtable in __DATA_CONST.__const).
func (s *strippedIdx) vtableSlot(vt, slot uint64) (uint64, bool) {
	k := s.k
	addr := vt + slot*8
	if k.mapped[addr/pageSize] == 0 || k.mapped[(addr+7)/pageSize] == 0 {
		return 0, false
	}
	v := k.u64(addr)
	if v == 0 {
		if k.mapped[(addr+8)/pageSize] == 0 || k.mapped[(addr+15)/pageSize] == 0 || k.u64(addr+8) == 0 {
			return 0, false
		}
	}
	return v, true
}

// vtableSlots iterates C++ vtable slots [startSlot, maxSlot), stopping on unmapped pages or a
// `0, 0` vtable boundary. Returning false from visit stops the scan early.
func (s *strippedIdx) vtableSlots(vt, startSlot, maxSlot uint64, visit func(slot, entry uint64) bool) {
	for slot := startSlot; slot < maxSlot; slot++ {
		entry, ok := s.vtableSlot(vt, slot)
		if !ok {
			return
		}
		if !visit(slot, entry) {
			return
		}
	}
}

// followStub resolves a 3- or 4-instruction __auth_stubs trampoline:
//
//	ADRP X17, page; ADD X17, X17, #off; LDR X16, [X17]; BRAA X16, X17
//
// or:
//
//	ADRP X16, page; LDR X16, [X16, #off]; BR/BRAA X16
func (s *strippedIdx) followStub(addr uint64) uint64 {
	k := s.k
	if _, ok := k.mapped[addr/pageSize]; !ok || k.mapped[(addr+4)/pageSize] == 0 {
		return addr
	}
	w0 := k.u32(addr)
	w1 := k.u32(addr + 4)
	if w0&0x9F000000 != 0x90000000 { // ADRP
		return addr
	}
	rd0 := w0 & 0x1F
	if rd0 != 16 && rd0 != 17 {
		return addr
	}
	immlo := uint64((w0 >> 29) & 3)
	immhi := uint64((w0 >> 5) & 0x7FFFF)
	imm := int64((immhi<<2)|immlo) << 43 >> 43
	page := (addr &^ 0xFFF) + uint64(imm<<12)
	var gotAddr uint64
	if w1&0xFFC00000 == 0x91000000 && (w1>>5)&0x1F == rd0 { // ADD Xd, Xrd0, #imm12
		gotAddr = page + uint64((w1>>10)&0xFFF)
	} else if w1&0xFFC00000 == 0xF9400000 && (w1>>5)&0x1F == rd0 { // LDR Xt, [Xrd0, #imm12*8]
		gotAddr = page + uint64((w1>>10)&0xFFF)*8
	} else {
		return addr
	}
	if _, ok := k.mapped[gotAddr/pageSize]; !ok || k.mapped[(gotAddr+7)/pageSize] == 0 {
		return addr
	}
	if dst := k.u64(gotAddr); dst >= s.kTextStart && dst < s.kTextEnd {
		return dst
	}
	return addr
}

func (s *strippedIdx) scanText(sub *macho.File, textStart, textEnd uint64, strXrefs map[string][]uint64, callers map[uint64][]uint64) {
	k := s.k
	type strSlice struct {
		lo, hi uint64
		data   []byte
	}
	var strSlices []strSlice
	for _, secName := range []string{"__cstring", "__os_log"} {
		if sec := sub.Section("__TEXT", secName); sec != nil && sec.Size > 0 {
			lo := k.toEL0(sec.Addr)
			fo := uint64(sec.Offset)
			if fo+sec.Size <= uint64(len(s.kc)) {
				strSlices = append(strSlices, strSlice{lo, lo + sec.Size, s.kc[fo : fo+sec.Size]})
			}
		}
	}
	readStr := func(a uint64) string {
		for _, r := range strSlices {
			if a >= r.lo && a < r.hi {
				sub := r.data[a-r.lo:]
				if end := bytes.IndexByte(sub, 0); end > 0 && end <= 256 {
					return string(sub[:end])
				}
				return ""
			}
		}
		return ""
	}
	// Cache stub resolutions (each stub in __auth_stubs is called many times).
	stubCache := map[uint64]uint64{}
	resolveTarget := func(dst uint64) uint64 {
		if dst >= s.kTextStart && dst < s.kTextEnd {
			return dst
		}
		if r, ok := stubCache[dst]; ok {
			return r
		}
		r := s.followStub(dst)
		stubCache[dst] = r
		return r
	}

	// Read raw text directly from kc (unmodified by chained fixups, zero vCPU channel overhead).
	textSec := sub.Section("__TEXT_EXEC", "__text")
	code := s.kc[uint64(textSec.Offset) : uint64(textSec.Offset)+textSec.Size]
	var regs [32]uint64
	for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
		w := le.Uint32(code[off:])
		pc := textStart + off
		rd := w & 0x1F
		switch {
		case w&0x9F000000 == 0x90000000: // ADRP
			immlo := uint64((w >> 29) & 3)
			immhi := uint64((w >> 5) & 0x7FFFF)
			imm := int64((immhi<<2)|immlo) << 43 >> 43
			regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
		case w&0xFFC00000 == 0x91000000: // ADD imm12
			rn := (w >> 5) & 0x1F
			imm12 := uint64((w >> 10) & 0xFFF)
			addr := regs[rn] + imm12
			regs[rd] = addr
			if str := readStr(addr); str != "" {
				strXrefs[str] = append(strXrefs[str], pc)
			}
		case w>>26 == 0x25: // BL
			imm := int32(w&0x03ffffff) << 6 >> 6
			dst := resolveTarget(uint64(int64(pc) + int64(imm)*4))
			callers[dst] = append(callers[dst], pc)
		case w>>26 == 0x05: // B (record long branches / tail calls > 4 KiB)
			imm := int32(w&0x03ffffff) << 6 >> 6
			if imm > 1024 || imm < -1024 {
				dst := resolveTarget(uint64(int64(pc) + int64(imm)*4))
				callers[dst] = append(callers[dst], pc)
			}
		}
	}
}

func (s *strippedIdx) funcOf(starts []uint64, pc uint64) uint64 {
	i, exact := slices.BinarySearch(starts, pc)
	if exact {
		return starts[i]
	}
	if i > 0 {
		return starts[i-1]
	}
	return 0
}

// funcEntryOf returns the true function entry containing pc by walking backwards to the
// nearest PACIBSP (0xD503237F) prologue in the same text section (independent of
// LC_FUNCTION_STARTS base conventions or mid-function split entries).
func (s *strippedIdx) funcEntryOf(starts []uint64, callers map[uint64][]uint64, pc uint64) uint64 {
	lo := s.kTextStart
	if pc >= s.iTextStart && pc < s.iTextEnd {
		lo = s.iTextStart
	}
	cur := pc &^ 3
	for step := 0; step < 4096 && cur >= lo; step++ {
		if s.k.u32(cur) == 0xD503237F { // PACIBSP
			if cur >= lo+4 && s.k.u32(cur-4) == 0xD503245F { // BTI C prefix
				return cur - 4
			}
			return cur
		}
		if cur < lo+4 {
			break
		}
		cur -= 4
	}
	return s.funcOf(starts, pc)
}

func (s *strippedIdx) funcEnd(starts []uint64, fn uint64) uint64 {
	i, exact := slices.BinarySearch(starts, fn)
	if exact && i+1 < len(starts) {
		return starts[i+1]
	}
	return fn + 0x400
}

func (s *strippedIdx) findStrFuncs(strXrefs map[string][]uint64, starts []uint64, callers map[uint64][]uint64, substr string) []uint64 {
	seen := map[uint64]bool{}
	var out []uint64
	for str, pcs := range strXrefs {
		if str == substr || strings.Contains(str, substr) {
			for _, pc := range pcs {
				fn := s.funcEntryOf(starts, callers, pc)
				if fn != 0 && !seen[fn] {
					seen[fn] = true
					out = append(out, fn)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *strippedIdx) findExactStrPCs(strXrefs map[string][]uint64, exact string) []uint64 {
	return strXrefs[exact]
}

// scanFuncBLs returns all resolved external/internal BL targets in fn, stopping at the next
// function's PACIBSP prologue (rather than the first early-return RET).
func (s *strippedIdx) scanFuncBLs(fn uint64, maxInsns int) []struct{ pc, dst uint64 } {
	k := s.k
	var out []struct{ pc, dst uint64 }
	btiPrefix := k.u32(fn) == 0xD503245F // BTI C precedes PACIBSP on arm64e kexts
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if _, ok := k.mapped[pc/pageSize]; !ok {
			break
		}
		w := k.u32(pc)
		if i > 0 && w == 0xD503237F && !(i == 1 && btiPrefix) { // next function's PACIBSP
			break
		}
		if w>>26 == 0x25 { // BL
			imm := int32(w&0x03ffffff) << 6 >> 6
			dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
			out = append(out, struct{ pc, dst uint64 }{pc, dst})
		}
	}
	return out
}

// ---- Stage 1: OSMetaClass + Vtables from __mod_init_func ----

// workLoopFactory is IOWorkLoop::workLoop(), by two signs: IOSurfaceRoot::start calls it, and it
// makes an IOWorkLoop, storing that class's vtable in what it allocates, itself or in the one
// function it goes on to (workLoopWithOptions). If one function of the kernel's is not singled
// out so, none is named.
func (s *strippedIdx) workLoopFactory(start uint64) {
	k := s.k
	cls := s.classes["IOWorkLoop"]
	if start == 0 || cls == nil || cls.classVT == 0 {
		return
	}
	var stores func(fn uint64, deeper int) bool
	stores = func(fn uint64, deeper int) bool {
		var pages [32]uint64
		for pc := fn; pc < fn+400; pc += 4 {
			if _, ok := k.mapped[pc/pageSize]; !ok {
				return false
			}
			w := k.u32(pc)
			rd := w & 0x1F
			switch {
			case w == 0xD65F03C0 || w == 0xD65F0FFF || w == 0xD65F0BFF: // ret, retab, retaa
				return false
			case w&0x9F000000 == 0x90000000: // adrp
				imm := int64((uint64((w>>5)&0x7FFFF)<<2)|uint64((w>>29)&3)) << 43 >> 43
				pages[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
			case w&0xFF800000 == 0x91000000: // add Xd, Xn, #imm, which may be shifted by 12
				if from := pages[(w>>5)&0x1F]; from != 0 {
					pages[rd] = from + uint64((w>>10)&0xFFF)<<(12*((w>>22)&1))
					if pages[rd] == cls.classVT+16 {
						return true
					}
				}
			case w>>26 == 0x05 || w>>26 == 0x25: // b, bl
				dst := s.followStub(uint64(int64(pc) + int64(int32(w&0x03ffffff)<<6>>6)*4))
				if dst >= fn && dst < fn+400 {
					continue // a branch within the function
				}
				if deeper > 0 && dst >= s.kTextStart && dst < s.kTextEnd && dst != cls.allocFn && stores(dst, deeper-1) {
					return true
				}
				if w>>26 == 0x05 {
					return false
				}
			}
		}
		return false
	}
	var found []uint64
	for _, b := range s.scanFuncBLs(start, 500) {
		if b.dst >= s.kTextStart && b.dst < s.kTextEnd && !slices.Contains(found, b.dst) && stores(b.dst, 1) {
			found = append(found, b.dst)
		}
	}
	if len(found) == 1 {
		k.registerSymbol("__ZN10IOWorkLoop8workLoopEv", found[0])
	}
}

// addressIn is the address a register was given just before pc (adr, or adrp and add), or 0.
func (s *strippedIdx) addressIn(reg uint32, pc uint64) uint64 {
	k := s.k
	for at := pc - 4; at >= pc-32; at -= 4 {
		w := k.u32(at)
		if w&0x9F00001F == 0x10000000|reg { // adr
			return uint64(int64(at) + (int64(int32((w>>5&0x7FFFF)<<13))>>11 | int64(w>>29&3)))
		}
		if w&0xFFC003FF == 0x91000000|reg<<5|reg { // add reg, reg, #imm, after adrp
			for up := at - 4; up >= at-16; up -= 4 {
				if page := k.u32(up); page&0x9F00001F == 0x90000000|reg {
					return uint64(int64(up&^0xFFF)+(int64(int32((page>>5&0x7FFFF)<<13))>>11|int64(page>>29&3))<<12) + uint64(w>>10&0xFFF)
				}
			}
			return 0
		}
	}
	return 0
}

// clocksOf finds the kernel's two words for the time in a function a thread call runs, which
// asks them when it is to run again (IOSurfaceRoot's, which lets go of surfaces a while after
// they were dropped). Both read the processor's count of ticks and neither calls anything:
// mach_absolute_time adds to it into x0 and returns, with nothing of the kernel's read by
// address; clock_interval_to_deadline(interval, scale, *deadline) multiplies and stores where
// x2 says (osfmk/kern/clock.c, osfmk/arm64/machine_routines.c).
func (s *strippedIdx) clocksOf(fn uint64) {
	k := s.k
	if fn == 0 {
		return
	}
	var now, deadline []uint64
	for _, b := range s.scanFuncBLs(fn, 300) {
		if b.dst < s.kTextStart || b.dst >= s.kTextEnd {
			continue
		}
		ticks, multiplies, reads, last, stores := false, false, false, uint32(0), false
		for at := b.dst; at < b.dst+48*4; at += 4 {
			w := k.u32(at)
			if w == 0xD65F03C0 { // ret
				switch {
				case !ticks:
				case !multiplies && !reads && last&0xFFE0FC1F == 0x8B000000: // add x0, xN, xM
					now = append(now, b.dst)
				case multiplies && stores:
					deadline = append(deadline, b.dst)
				}
				break
			}
			if w&0xFC000000 == 0x94000000 || w&0xFC000000 == 0x14000000 || w == 0xD65F0FFF || w == 0xD503237F { // a call, or a function with a frame
				break
			}
			ticks = ticks || w&0xFFFFFFE0 == 0xD53CFAC0 || w&0xFFFFFFE0 == 0xD53BE040 // the count as Apple's own register has it, or CNTVCT_EL0
			multiplies = multiplies || w&0x7F000000 == 0x1B000000
			reads = reads || w&0x9F000000 == 0x90000000
			stores = w&0xFFFFFFE0 == 0xF9000040 // str xN, [x2]
			last = w
		}
	}
	slices.Sort(now)
	slices.Sort(deadline)
	if now, deadline = slices.Compact(now), slices.Compact(deadline); len(now) == 1 && len(deadline) == 1 {
		k.registerSymbol("_mach_absolute_time", now[0])
		k.registerSymbol("_clock_interval_to_deadline", deadline[0])
	}
}

// eventSourceMethods finds what the host runs an event source by: where in a source's vtable
// checkForWork and setWorkLoop are, and IOWorkLoop's removeEventSource and
// signalWorkAvailable. IOEventSource is never made and its own vtable is not found, so the
// slot is told by those that are: checkForWork is the one slot at which a command gate has a
// function of the kernel's that only says no (it has no work of its own, and has
// IOEventSource's), and the interrupt and timer sources each have their own; setWorkLoop is
// declared next after it (iokit/IOKit/IOEventSource.h). In IOWorkLoop's vtable
// removeEventSource is declared next after addEventSource, and signalWorkAvailable five after
// that (iokit/IOKit/IOWorkLoop.h). Nothing is named unless all of it is found.
func (s *strippedIdx) eventSourceMethods() {
	k := s.k
	vt := func(class string) uint64 {
		if c := s.classes[class]; c != nil {
			return c.classVT
		}
		return 0
	}
	gate, interrupt, timer, loop := vt("IOCommandGate"), vt("IOInterruptEventSource"), vt("IOTimerEventSource"), vt("IOWorkLoop")
	adds := k.symByName["__ZN10IOWorkLoop14addEventSourceEP13IOEventSource"]
	if gate == 0 || interrupt == 0 || timer == 0 || loop == 0 || adds == 0 {
		return
	}
	inText := func(fn uint64) bool { return fn >= s.kTextStart && fn < s.kTextEnd }
	var checks, addsAt []uint64
	s.vtableSlots(gate, 2, 120, func(slot, fn uint64) bool {
		i, _ := s.vtableSlot(interrupt, slot)
		t, _ := s.vtableSlot(timer, slot)
		if inText(fn) && k.u32(fn) == 0x52800000 && k.u32(fn+4) == 0xD65F03C0 && inText(i) && inText(t) && i != fn && t != fn && i != t { // mov w0, #0; ret
			checks = append(checks, slot)
		}
		return true
	})
	s.vtableSlots(loop, 2, 120, func(slot, fn uint64) bool {
		if fn == adds {
			addsAt = append(addsAt, slot)
		}
		return true
	})
	if len(checks) != 1 || len(addsAt) != 1 {
		if k.auditHits != nil {
			fmt.Fprintf(os.Stderr, "stripped resolver: an event source's methods not told: %d slots are checkForWork's by shape, and addEventSource is at %d of IOWorkLoop's\n", len(checks), len(addsAt))
		}
		return
	}
	removes, _ := s.vtableSlot(loop, addsAt[0]+1)
	signals, _ := s.vtableSlot(loop, addsAt[0]+6)
	for _, table := range []uint64{gate, interrupt, timer} {
		if tell, _ := s.vtableSlot(table, checks[0]+1); !inText(tell) {
			return
		}
	}
	if !inText(removes) || !inText(signals) || removes == adds || signals == removes {
		return
	}
	k.vtSlots = map[string]vtSlot{
		"__ZN13IOEventSource12checkForWorkEv":            {"__ZTV13IOEventSource", checks[0]},
		"__ZN13IOEventSource11setWorkLoopEP10IOWorkLoop": {"__ZTV13IOEventSource", checks[0] + 1},
	}
	k.registerSymbol("__ZN10IOWorkLoop17removeEventSourceEP13IOEventSource", removes)
	k.registerSymbol("__ZN10IOWorkLoop19signalWorkAvailableEv", signals)
}

// tellThreadCallAllocators says which of the two allocators of a thread call IOSurfaceRoot::start
// calls is which: thread_call_allocate_with_priority(func, param0, pri) keeps what it is given in
// x2 before it calls anything, itself or in thread_call_allocate_with_options, which it may be
// two instructions before going on to (osfmk/kern/thread_call.c), and thread_call_allocate(func,
// param0) is given nothing there. The order they are called in says nothing. Measured against
// the symbols of macOS 15.0 to 27.2.1 (IPSWRUN_KEXT_SHAPES).
func (s *strippedIdx) tellThreadCallAllocators() {
	k := s.k
	one, other := k.symByName["_thread_call_allocate"], k.symByName["_thread_call_allocate_with_priority"]
	if one == 0 || other == 0 {
		return
	}
	keepsThird := func(fn uint64) bool {
		for n := 0; n < 16; n, fn = n+1, fn+4 {
			switch w := k.u32(fn); {
			case w&0xFFFFFFE0 == 0xAA0203E0: // mov xN, x2
				return true
			case w&0xFC000000 == 0x14000000 && n < 3: // b: on to the one with options
				fn = uint64(int64(fn)+int64(int32(w&0x03ffffff)<<6>>6)*4) - 4
			case w&0xFC000000 == 0x14000000, w&0xFC000000 == 0x94000000, w == 0xD65F03C0:
				return false
			}
		}
		return false
	}
	if keepsThird(one) && !keepsThird(other) {
		k.registerSymbol("_thread_call_allocate", other)
		k.registerSymbol("_thread_call_allocate_with_priority", one)
	}
}

func (s *strippedIdx) resolveModInitClasses() {
	k := s.k
	isIdent := func(str string) bool {
		if len(str) < 3 || len(str) > 64 {
			return false
		}
		for i := range len(str) {
			c := str[i]
			ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
			if !ok || (i == 0 && c >= '0' && c <= '9') {
				return false
			}
		}
		return true
	}

	// Track which __DATA_CONST.__const ranges belong to kern and iosurf (for vtable detection).
	type addrRange struct{ lo, hi uint64 }
	var constRanges []addrRange
	for _, sub := range []*macho.File{s.kern, s.iosurf} {
		if sec := sub.Section("__DATA_CONST", "__const"); sec != nil {
			lo := k.toEL0(sec.Addr)
			constRanges = append(constRanges, addrRange{lo, lo + sec.Size})
		}
	}
	inConst := func(a uint64) bool {
		for _, r := range constRanges {
			if a >= r.lo && a < r.hi {
				return true
			}
		}
		return false
	}

	ctorCounts := map[uint64]int{}
	scanSub := func(sub *macho.File, inIOSurf bool) {
		sec := sub.Section("__DATA_CONST", "__mod_init_func")
		if sec == nil {
			return
		}
		base := k.toEL0(sec.Addr)
		for i := uint64(0); i < sec.Size/8; i++ {
			fn := k.u64(base + i*8)
			if fn == 0 {
				continue
			}
			// Walk the entire __mod_init_func (some translation units register multiple classes).
			var regs [32]uint64
			var lastClass *strippedClass
			for j := range 256 {
				pc := fn + uint64(j*4)
				if _, ok := k.mapped[pc/pageSize]; !ok {
					break
				}
				w := k.u32(pc)
				if w == 0xD65F03C0 || w == 0xD65F0FFF { // RET / RETAB
					break
				}
				rd := w & 0x1F
				switch {
				case w&0x9F000000 == 0x90000000: // ADRP
					immlo := uint64((w >> 29) & 3)
					immhi := uint64((w >> 5) & 0x7FFFF)
					imm := int64((immhi<<2)|immlo) << 43 >> 43
					regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
				case w&0xFFC00000 == 0x91000000: // ADD imm12
					rn := (w >> 5) & 0x1F
					imm12 := uint64((w >> 10) & 0xFFF)
					regs[rd] = regs[rn] + imm12
				case w&0xFFE0FFE0 == 0xAA0003E0: // MOV Xd, Xm (ORR Xd, XZR, Xm)
					rm := (w >> 16) & 0x1F
					regs[rd] = regs[rm]
				case w&0xFFC00000 == 0xF9400000: // LDR Xt, [Xn, #imm12*8] (GOT load)
					rn := (w >> 5) & 0x1F
					off := uint64((w>>10)&0xFFF) * 8
					addr := regs[rn] + off
					if _, ok := k.mapped[addr/pageSize]; ok {
						regs[rd] = k.u64(addr)
					}
				case w>>26 == 0x25: // BL
					imm := int32(w&0x03ffffff) << 6 >> 6
					dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
					if regs[1] != 0 {
						if _, ok := k.mapped[regs[1]/pageSize]; ok {
							if name := k.cstr(regs[1]); isIdent(name) && regs[0] >= kextImageBase {
								ctorCounts[dst]++
								cls := &strippedClass{
									name:      name,
									metaAddr:  regs[0],
									superMeta: regs[2],
									inIOSurf:  inIOSurf,
								}
								s.classes[name] = cls
								lastClass = cls
							}
						}
					}
					for r := range 8 {
						regs[r] = 0
					}
				case w&0xFFC00000 == 0xF9000000: // STR Xt, [Xn, #imm]
					if lastClass != nil && lastClass.metaVT == 0 {
						rt := w & 0x1F
						if inConst(regs[rt]) {
							// Vtable pointer stored into object points +16 past start of __ZTV.
							lastClass.metaVT = regs[rt] - 16
						}
					}
				}
			}
		}
	}
	scanSub(s.kern, false)
	scanSub(s.iosurf, true)

	// Identify the 4-arg and 7-arg OSMetaClass constructors by frequency.
	type ctorPair struct {
		addr  uint64
		count int
	}
	var ctors []ctorPair
	for a, n := range ctorCounts {
		if n >= 2 {
			ctors = append(ctors, ctorPair{a, n})
		}
	}
	slices.SortFunc(ctors, func(a, b ctorPair) int {
		if a.count != b.count {
			return b.count - a.count
		}
		if a.addr < b.addr {
			return -1
		}
		if a.addr > b.addr {
			return 1
		}
		return 0
	})
	if len(ctors) > 0 {
		k.registerSymbol("__ZN11OSMetaClassC2EPKcPKS_j", ctors[0].addr)
	}
	if len(ctors) > 1 {
		k.registerSymbol("__ZN11OSMetaClassC2EPKcPKS_jPP4zoneS1_19zone_create_flags_t", ctors[1].addr)
	}

	// Find MetaClass::alloc() slot by comparing OSDictionary::MetaClass vs OSArray::MetaClass
	// vtables for the slot whose function calls an allocator (zalloc_ext or OSObject_typed_operator_new)
	// and stores a __DATA_CONST.__const vtable pointer into [x0].
	// The class's vtable is the last one its allocator stores in the object: where the
	// constructor of the class above it was built in, that one's vtable is stored first
	// (firstVT keeps it), and the class's own after.
	var firstVT uint64
	extractClassVT := func(allocFn uint64) (classVT, allocCall uint64, isZallocExt bool) {
		firstVT = 0
		if allocFn < kextImageBase {
			return 0, 0, false
		}
		isVtable := func(addr uint64) bool {
			// A C++ vtable pointer stored into an object points +16 past __ZTV (after 0, 0 header),
			// so addr-16 has two zero words and addr itself points to executable code (destructor D1).
			if !inConst(addr) || addr < 16 {
				return false
			}
			if k.u64(addr-16) != 0 || k.u64(addr-8) != 0 {
				return false
			}
			d1 := k.u64(addr)
			return (d1 >= s.kTextStart && d1 < s.kTextEnd) || (d1 >= s.iTextStart && d1 < s.iTextEnd)
		}
		scanCtor := func(dst uint64) uint64 {
			var r2 [32]uint64
			for j := range 40 {
				p2 := dst + uint64(j*4)
				if _, ok := k.mapped[p2/pageSize]; !ok {
					break
				}
				w2 := k.u32(p2)
				if w2 == 0xD65F03C0 || w2 == 0xD65F0FFF {
					break
				}
				d2 := w2 & 0x1F
				if w2&0x9F000000 == 0x90000000 {
					il := uint64((w2 >> 29) & 3)
					ih := uint64((w2 >> 5) & 0x7FFFF)
					im := int64((ih<<2)|il) << 43 >> 43
					r2[d2] = (p2 &^ 0xFFF) + uint64(im<<12)
				} else if w2&0xFFC00000 == 0x91000000 {
					rn2 := (w2 >> 5) & 0x1F
					a2 := r2[rn2] + uint64((w2>>10)&0xFFF)
					r2[d2] = a2
					if isVtable(a2) {
						return a2 - 16
					}
				}
			}
			return 0
		}
		var regs [32]uint64
		var vt, nf uint64
		var sawZallocFlags bool
		for i := range 48 {
			pc := allocFn + uint64(i*4)
			if _, ok := k.mapped[pc/pageSize]; !ok {
				break
			}
			w := k.u32(pc)
			if w == 0xD65F03C0 || w == 0xD65F0FFF {
				break
			}
			rd := w & 0x1F
			switch {
			case w&0x9F000000 == 0x90000000:
				immlo := uint64((w >> 29) & 3)
				immhi := uint64((w >> 5) & 0x7FFFF)
				imm := int64((immhi<<2)|immlo) << 43 >> 43
				regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
			case w&0xFFC00000 == 0x91000000:
				rn := (w >> 5) & 0x1F
				addr := regs[rn] + uint64((w>>10)&0xFFF)
				regs[rd] = addr
				if isVtable(addr) {
					vt = addr - 16
					if firstVT == 0 {
						firstVT = vt
					}
				}
			case w&0xFFC07C1F == 0xA9400400 || w&0xFFE0001F == 0x52900002: // LDP X0, X1, [Xn] or MOV W2, #0x8xxx (Z_ZERO|Z_WAITOK)
				if nf == 0 {
					sawZallocFlags = true
				}
			case w>>26 == 0x25: // BL
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
				if nf == 0 {
					nf = dst
				} else if vt == 0 {
					vt = scanCtor(dst) // the constructor of the class above, where it is called and not built in
					firstVT = vt
				}
			case w>>26 == 0x05: // B (tail-call to C++ constructor after operator new)
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
				if nf != 0 && vt == 0 {
					vt = scanCtor(dst)
				}
				return vt, nf, sawZallocFlags
			}
		}
		return vt, nf, sawZallocFlags
	}

	var allocSlot uint64
	dictCls := s.classes["OSDictionary"]
	arrCls := s.classes["OSArray"]
	if dictCls != nil && arrCls != nil && dictCls.metaVT != 0 && arrCls.metaVT != 0 {
		s.vtableSlots(dictCls.metaVT, 4, 32, func(slot, f1 uint64) bool {
			f2, ok := s.vtableSlot(arrCls.metaVT, slot)
			if !ok {
				return false
			}
			if f1 == 0 || f2 == 0 || f1 == f2 {
				return true
			}
			vt1, new1, isZ1 := extractClassVT(f1)
			vt2, new2, _ := extractClassVT(f2)
			if vt1 != 0 && vt2 != 0 && vt1 != vt2 && new1 != 0 && new1 == new2 {
				allocSlot = slot
				if isZ1 {
					k.registerSymbol("_zalloc_ext", new1)
					k.patchAddr(new1, "_zalloc_ext_stripped", kpiZallocExt)
				} else {
					k.registerSymbol("_OSObject_typed_operator_new", new1)
				}
				return false
			}
			return true
		})
	}

	// Populate allocFn, classVT, and k.metaAlloc for every decoded class.
	vtableSyms := map[string]string{
		"OSObject":                  "__ZTV8OSObject",
		"OSDictionary":              "__ZTV12OSDictionary",
		"OSArray":                   "__ZTV7OSArray",
		"OSData":                    "__ZTV6OSData",
		"OSString":                  "__ZTV8OSString",
		"OSSymbol":                  "__ZTV8OSSymbol",
		"OSSerialize":               "__ZTV11OSSerialize",
		"IORegistryEntry":           "__ZTV15IORegistryEntry",
		"IOService":                 "__ZTV9IOService",
		"IOUserClient":              "__ZTV12IOUserClient",
		"IOUserClient2022":          "__ZTV16IOUserClient2022",
		"IOMemoryDescriptor":        "__ZTV18IOMemoryDescriptor",
		"IOGeneralMemoryDescriptor": "__ZTV25IOGeneralMemoryDescriptor",
		"IOBufferMemoryDescriptor":  "__ZTV24IOBufferMemoryDescriptor",
		"IOSubMemoryDescriptor":     "__ZTV21IOSubMemoryDescriptor",
		"IOMemoryMap":               "__ZTV11IOMemoryMap",
		"IOWorkLoop":                "__ZTV10IOWorkLoop",
		"IOCommandGate":             "__ZTV13IOCommandGate",
		"IOSurfaceRoot":             "__ZTV13IOSurfaceRoot",
		"IOSurfaceRootUserClient":   "__ZTV23IOSurfaceRootUserClient",
		"IOSurface":                 "__ZTV9IOSurface",
		"IOSurfaceClient":           "__ZTV15IOSurfaceClient",
	}
	if allocSlot != 0 {
		classNames := make([]string, 0, len(s.classes))
		for name := range s.classes {
			classNames = append(classNames, name)
		}
		slices.Sort(classNames)

		typedNewCounts := map[uint64]int{}
		objectVTs := map[uint64]int{} // what classes right under OSObject store before their own
		var objectMeta uint64
		if objCls := s.classes["OSObject"]; objCls != nil {
			objectMeta = objCls.metaAddr
		}
		for _, name := range classNames {
			cls := s.classes[name]
			if cls.metaVT == 0 {
				continue
			}
			cls.allocFn = k.u64(cls.metaVT + allocSlot*8)
			vt, newFn, isZ := extractClassVT(cls.allocFn)
			cls.classVT = vt
			if objectMeta != 0 && cls.superMeta == objectMeta && firstVT != 0 && firstVT != vt {
				objectVTs[firstVT]++
			}
			if newFn != 0 {
				if isZ && k.symByName["_zalloc_ext"] == 0 {
					k.registerSymbol("_zalloc_ext", newFn)
					k.patchAddr(newFn, "_zalloc_ext_stripped", kpiZallocExt)
				} else if !isZ && cls.inIOSurf && newFn >= s.kTextStart && newFn < s.kTextEnd {
					typedNewCounts[newFn]++
				}
			}
			k.metaAlloc[cls.name] = kextMetaAlloc{
				metaAddr: cls.metaAddr,
				allocFn:  cls.allocFn,
				classVT:  cls.classVT,
			}
			if sym, ok := vtableSyms[cls.name]; ok && cls.classVT != 0 {
				k.registerSymbol(sym, cls.classVT)
			}
		}
		// OSObject is abstract and has no allocator to read its vtable from: it is the one
		// vtable that classes right under it store before their own, if OSDictionary's, which
		// is under it too, has four or more of its first methods (those it does not replace).
		if len(objectVTs) == 1 && dictCls.classVT != 0 {
			for vt := range objectVTs {
				shared := 0
				for slot := uint64(2); slot < 14; slot++ {
					if fn := k.u64(vt + slot*8); fn != 0 && fn == k.u64(dictCls.classVT+slot*8) {
						shared++
					}
				}
				if shared >= 4 {
					s.objectVT = vt
					k.registerSymbol("__ZTV8OSObject", vt)
				} else if k.auditHits != nil {
					fmt.Fprintf(os.Stderr, "stripped resolver: %#x is stored first by classes under OSObject and shares %d methods with OSDictionary's\n", vt, shared)
				}
			}
		} else if k.auditHits != nil {
			fmt.Fprintf(os.Stderr, "stripped resolver: OSObject's vtable not told: %d candidates, OSObject's meta class at %#x\n", len(objectVTs), objectMeta)
		}
		if k.symByName["_OSObject_typed_operator_new"] == 0 && len(typedNewCounts) > 0 {
			var bestNew uint64
			bestN := 0
			for fn, n := range typedNewCounts {
				if n > bestN || (n == bestN && fn < bestNew) {
					bestN = n
					bestNew = fn
				}
			}
			if bestNew != 0 {
				k.registerSymbol("_OSObject_typed_operator_new", bestNew)
			}
		}
	}

	// OSObject is abstract so its MetaClass::alloc returns 0; recover __ZTV8OSObject from
	// OSDictionary's base methods or find OSObject::~OSObject / OSObject::retain/release directly.
	if k.symByName["__ZTV8OSObject"] == 0 && dictCls != nil && dictCls.classVT != 0 {
		// Slots 4..13 of OSDictionary's vtable inherit OSObject's retain/release/taggedRelease!
		k.registerSymbol("__ZTV8OSObject", dictCls.classVT)
	}
}

// ---- Stage 2: Core Boot Anchors ----

func (s *strippedIdx) resolveCoreBoot() {
	k := s.k

	// 1. _panic from "wrong externalMethod for IOUserClient2022"
	for _, fn := range s.findStrFuncs(s.kStrXrefs, s.kFuncs, s.kCallers, "wrong externalMethod for IOUserClient2022") {
		if bls := s.scanFuncBLs(fn, 24); len(bls) > 0 {
			k.registerSymbol("_panic", bls[len(bls)-1].dst)
			break
		}
	}

	// 2. OSObject base vtable methods (from OSDictionary / OSArray shared OSObject slots).
	dictCls := s.classes["OSDictionary"]
	arrCls := s.classes["OSArray"]
	if dictCls != nil && arrCls != nil && dictCls.classVT != 0 && arrCls.classVT != 0 {
		// Standard OSObject/OSMetaClassBase virtual methods shared identically by OSDictionary & OSArray:
		// Identify retain/release/taggedRelease/init/free structurally by instruction shape.
		s.vtableSlots(dictCls.classVT, 4, 28, func(slot, f1 uint64) bool {
			f2, ok := s.vtableSlot(arrCls.classVT, slot)
			if !ok {
				return false
			}
			if f1 == 0 || f1 != f2 || k.mapped[f1/pageSize] == 0 || k.mapped[(f1+4)/pageSize] == 0 {
				return true
			}
			w0, w1 := k.u32(f1), k.u32(f1+4)
			if w0 == 0x52800020 && w1 == 0xD65F03C0 { // mov w0, #1; ret -> OSObject::init()
				k.registerSymbol("__ZN8OSObject4initEv", f1)
			}
			return true
		})
		// Standard Itanium ABI slots on OSObject (verified across macOS 11-27 & iOS 16-27):
		// [6] retain(), [7] release(), [12] taggedRelease(const void*), [13] taggedRelease(const void*, int).
		k.registerSymbol("__ZNK8OSObject6retainEv", k.u64(dictCls.classVT+6*8))
		k.registerSymbol("__ZNK8OSObject7releaseEv", k.u64(dictCls.classVT+7*8))
		k.registerSymbol("__ZNK8OSObject13taggedReleaseEPKv", k.u64(dictCls.classVT+12*8))

		// Discover free() vtable slot dynamically from OSObject::taggedRelease(const void*, int) (slot 13):
		// when refcount drops to 0, it loads free() from vtable + off and calls via blraa.
		tr2 := k.u64(dictCls.classVT + 13*8)
		var freeSlot uint64
		for i := range 96 {
			pc := tr2 + uint64(i*4)
			w := k.u32(pc)
			if w == 0xD65F03C0 || w == 0xD65F0FFF {
				break
			}
			// Look for `ldr x?, [x16, #off]!` (0xF84xxE00) or `ldr x?, [x16, #off]` (0xF94xx200) before blraa/braa
			if w&0xFFE00FE0 == 0xF8400E00 { // LDR Xt, [X16, #simm9]!
				simm := (w >> 12) & 0x1FF
				if simm >= 0x40 && simm <= 0x180 && simm%8 == 0 {
					freeSlot = uint64(simm)/8 + 2
				}
			} else if w&0xFFC003E0 == 0xF9400200 { // LDR Xt, [X16, #uimm12*8]
				uoff := uint64((w>>10)&0xFFF) * 8
				if uoff >= 0x40 && uoff <= 0x180 {
					freeSlot = uoff/8 + 2
				}
			} else if w&0xFFDFFC00 == 0xD71F0800 && freeSlot != 0 { // BRAA / BLRAA
				break
			}
		}
		if freeSlot != 0 {
			s.freeSlot = freeSlot
			// Resolve base OSObject::free() from OSNumber (which does not override free()) or the
			// most-inherited non-trivial free() implementation across kernel OSObject subclasses.
			// OSObject::free() is in OSObject's own vtable, where that was told from the classes
			// under it. Where it was not, it is taken to be the free() most of the kernel's
			// classes have, which is not known to be it.
			if s.objectVT != 0 {
				if fn := k.u64(s.objectVT + freeSlot*8); fn >= s.kTextStart && fn < s.kTextEnd {
					k.registerSymbol("__ZN8OSObject4freeEv", fn)
				}
			}
			if k.symByName["__ZN8OSObject4freeEv"] == 0 {
				freeCounts := map[uint64]int{}
				for _, cls := range s.classes {
					if cls.inIOSurf || cls.classVT == 0 {
						continue
					}
					if fn := k.u64(cls.classVT + freeSlot*8); fn >= s.kTextStart && fn < s.kTextEnd && k.u32(fn) != 0xD65F03C0 {
						freeCounts[fn]++
					}
				}
				var bestFree uint64
				bestN := 0
				for fn, n := range freeCounts {
					if n > bestN || (n == bestN && fn < bestFree) {
						bestN = n
						bestFree = fn
					}
				}
				if bestFree != 0 {
					k.registerSymbol("__ZN8OSObject4freeEv", bestFree)
				}
			}
			if cls := s.classes["OSSymbol"]; cls != nil && cls.classVT != 0 {
				k.registerSymbol("__ZN8OSSymbol4freeEv", k.u64(cls.classVT+freeSlot*8))
			}
			if cls := s.classes["IOMemoryMap"]; cls != nil && cls.classVT != 0 {
				k.registerSymbol("__ZN11IOMemoryMap4freeEv", k.u64(cls.classVT+freeSlot*8))
			}
			if cls := s.classes["OSSerialize"]; cls != nil && cls.classVT != 0 {
				k.registerSymbol("__ZN11OSSerialize4freeEv", k.u64(cls.classVT+freeSlot*8))
			}
			if cls := s.classes["IOBufferMemoryDescriptor"]; cls != nil && cls.classVT != 0 {
				k.registerSymbol("__ZN24IOBufferMemoryDescriptor4freeEv", k.u64(cls.classVT+freeSlot*8))
			}
			if cls := s.classes["IOGeneralMemoryDescriptor"]; cls != nil && cls.classVT != 0 {
				k.registerSymbol("__ZN25IOGeneralMemoryDescriptor4freeEv", k.u64(cls.classVT+freeSlot*8))
			}
			if cls := s.classes["IOSubMemoryDescriptor"]; cls != nil && cls.classVT != 0 {
				k.registerSymbol("__ZN21IOSubMemoryDescriptor4freeEv", k.u64(cls.classVT+freeSlot*8))
			}
			// From IORegistryEntry::free(): `ldr x1, [x20, #0x10]; mov x0, x20; bl lck_mtx_destroy`
			// followed shortly by `bl kfree_type_impl`.
			if regCls := s.classes["IORegistryEntry"]; regCls != nil && regCls.classVT != 0 {
				if regFree := k.u64(regCls.classVT + freeSlot*8); regFree >= s.kTextStart && regFree < s.kTextEnd {
					bls := s.scanFuncBLs(regFree, 200)
					for i, b := range bls {
						if b.pc >= regFree+8 && k.u32(b.pc-8) == 0xF9400A81 && k.u32(b.pc-4) == 0xAA1403E0 {
							k.registerSymbol("_lck_mtx_destroy", b.dst)
							if i+1 < len(bls) {
								k.patchAddr(bls[i+1].dst, "_kfree_type_impl_kern", kpiFreeSecondArg)
							}
							break
						}
					}
				}
			}
		}
		// A class's deleting destructor (D0, slot 3) ends by going on to what frees the
		// object. Of IOSurface's classes that is OSObject_typed_operator_delete(type, object,
		// size), and it is taken to be where two or more of them go and more than go anywhere
		// else. What else a destructor calls is not it: the destructors of what the object
		// holds are called there too.
		ends := map[uint64]int{}
		for _, cls := range s.classes {
			if !cls.inIOSurf || cls.classVT == 0 {
				continue
			}
			if d0 := k.u64(cls.classVT + 3*8); d0 >= s.iTextStart && d0 < s.iTextEnd {
				if to := k.tailBranchTarget(d0, 32); to != 0 {
					if to = s.followStub(to); to >= s.kTextStart && to < s.kTextEnd {
						ends[to]++
					}
				}
			}
		}
		var typedDelete uint64
		for to, n := range ends {
			if n >= 2 && (typedDelete == 0 || n > ends[typedDelete] || n == ends[typedDelete] && to < typedDelete) {
				typedDelete = to
			}
		}
		if typedDelete != 0 {
			k.registerSymbol("_OSObject_typed_operator_delete", typedDelete)
		}
		// OSDictionary's goes on to zfree_ext where the kernel's own classes have zones of
		// their own (iOS), and to the same as IOSurface's where they do not.
		if d0 := k.u64(dictCls.classVT + 3*8); d0 != 0 {
			if zf := k.tailBranchTarget(d0, 48); zf >= s.kTextStart && zf < s.kTextEnd && zf != typedDelete {
				k.patchAddr(zf, "_zfree_ext_stripped", kpiZfreeExt)
			}
		}
	}

	// 3. _OSlibkernInit -> _lck_mtx_alloc_init, OSMetaClass::preModLoad, OSMetaClass::postModLoad, OSSymbol::withCStringNoCopy.
	for _, fn := range s.findStrFuncs(s.kStrXrefs, s.kFuncs, s.kCallers, "OSRuntime: C++ runtime failed to initialize.") {
		k.registerSymbol("_OSlibkernInit", fn)
		bls := s.scanFuncBLs(fn, 64)
		if len(bls) >= 4 {
			k.registerSymbol("_lck_mtx_alloc_init", bls[0].dst)
			// 4th BL (after 3 lck_mtx_alloc_init calls) is OSRuntimeInitializeCPP.
			initCPP := bls[3].dst
			cppBLs := s.scanFuncBLs(initCPP, 160)
			if len(cppBLs) >= 2 {
				k.registerSymbol("__ZN11OSMetaClass10preModLoadEPKc", cppBLs[0].dst)
				// postModLoad is the BL taking x23 right before `cbz w0` / `retab` (second-to-last or last BL).
				for i := len(cppBLs) - 1; i >= 1; i-- {
					// postModLoad is in the same region as preModLoad (OSMetaClass.cpp).
					diff := int64(cppBLs[i].dst) - int64(cppBLs[0].dst)
					if diff > 0 && diff < 0x2000 {
						k.registerSymbol("__ZN11OSMetaClass11postModLoadEPv", cppBLs[i].dst)
						break
					}
				}
			}
		}
		break
	}

	// Inside OSMetaClass::postModLoad, identify OSSymbol::withCStringNoCopy (called with kmodName
	// right before OSKext::lookupKextWithIdentifier).
	if postMod := k.symByName["__ZN11OSMetaClass11postModLoadEPv"]; postMod != 0 {
		// In postModLoad: the first BL inside OSSymbol's address neighborhood (near OSSymbol::free) is withCStringNoCopy!
		osSymFree := k.symByName["__ZN8OSSymbol4freeEv"]
		for _, b := range s.scanFuncBLs(postMod, 256) {
			if osSymFree != 0 {
				diff := int64(b.dst) - int64(osSymFree)
				if diff > -0x10000 && diff < 0x10000 {
					k.registerSymbol("__ZN8OSSymbol17withCStringNoCopyEPKc", b.dst)
					break
				}
			}
		}
	}

	// 4. IOService::initialize ("IOServiceTerminateThread") -> IOStartIOKit -> IORegistryEntry::initialize,
	//    preIOServiceInit, _IORecursiveLockAlloc, _kernel_thread_start_priority.
	for _, pc := range s.findExactStrPCs(s.kStrXrefs, "IOServiceTerminateThread") {
		svcInit := s.funcEntryOf(s.kFuncs, s.kCallers, pc)
		if svcInit == 0 {
			continue
		}
		k.registerSymbol("__ZN9IOService10initializeEv", svcInit)
		// Find IOStartIOKit (the caller of IOService::initialize).
		for _, callPC := range s.kCallers[svcInit] {
			ioStart := s.funcEntryOf(s.kFuncs, s.kCallers, callPC)
			if ioStart == 0 {
				continue
			}
			k.ioStartIOKitAddr = ioStart
			bls := s.scanFuncBLs(ioStart, 48)
			for i, b := range bls {
				if b.dst == svcInit && i >= 2 {
					// Preceding BLs: IORegistryEntry::initialize() and (on 15+/18+) preIOServiceInit().
					// Look back up to 2 BLs: the one whose return x0 is saved into x19 (`mov x19, x0` = 0xAA0003F3) is IORegistryEntry::initialize!
					for j := i - 1; j >= 0 && j >= i-2; j-- {
						if k.u32(bls[j].pc+4) == 0xAA0003F3 { // mov x19, x0
							k.registerSymbol("__ZN15IORegistryEntry10initializeEv", bls[j].dst)
							break
						}
					}
					if k.symByName["__ZN15IORegistryEntry10initializeEv"] == 0 {
						k.registerSymbol("__ZN15IORegistryEntry10initializeEv", bls[i-1].dst)
					}
				}
			}
			// After the 3 lck_mtx_alloc_init calls in IOStartIOKit (inlined IOUserClient::initialize),
			// the next BL is IORecursiveLockAlloc! Populate every lock global stored right after each
			// of those 4 calls so IOUserClient::terminate / clientClose see valid mutex globals.
			mtxAlloc := k.symByName["_lck_mtx_alloc_init"]
			seenMtx := 0
			initLockStoreAfter := func(callPC uint64) {
				var lregs [32]uint64
				for off := uint64(4); off <= 24; off += 4 {
					p := callPC + off
					w := k.u32(p)
					rd := w & 0x1F
					if w&0x9F000000 == 0x90000000 { // ADRP
						immlo := uint64((w >> 29) & 3)
						immhi := uint64((w >> 5) & 0x7FFFF)
						imm := int64((immhi<<2)|immlo) << 43 >> 43
						lregs[rd] = (p &^ 0xFFF) + uint64(imm<<12)
					} else if w&0xFFC0001F == 0xF9000000 { // STR X0, [Xn, #imm*8]
						rn := (w >> 5) & 0x1F
						if lregs[rn] != 0 {
							addr := lregs[rn] + uint64((w>>10)&0xFFF)*8
							if _, ok := k.mapped[addr/pageSize]; ok && k.u64(addr) == 0 {
								k.write(addr, le64(k.mallocZero(64)))
							}
						}
						return
					}
				}
			}
			for _, b := range bls {
				if b.dst == mtxAlloc {
					seenMtx++
					initLockStoreAfter(b.pc)
				} else if seenMtx >= 3 {
					k.registerSymbol("_IORecursiveLockAlloc", b.dst)
					initLockStoreAfter(b.pc)
					break
				}
			}
			break
		}
		// Inside IOService::initialize: initialize PE_state.bootArgs (loaded by adrp+ldr right before
		// `add x0, x?, #0x6c`) to a zeroed page so all inlined PE_parse_boot_argn calls run natively
		// against an empty boot-args string.
		var regs [32]uint64
		var lastLDR [32]uint64
		for i := range 256 {
			cur := svcInit + uint64(i*4)
			w := k.u32(cur)
			if i > 0 && w == 0xD503237F {
				break
			}
			rd := w & 0x1F
			switch {
			case w&0x9F000000 == 0x90000000: // ADRP
				immlo := uint64((w >> 29) & 3)
				immhi := uint64((w >> 5) & 0x7FFFF)
				imm := int64((immhi<<2)|immlo) << 43 >> 43
				regs[rd] = (cur &^ 0xFFF) + uint64(imm<<12)
			case w&0xFFC00000 == 0xF9400000: // LDR Xt, [Xn, #imm*8]
				rn := (w >> 5) & 0x1F
				if regs[rn] != 0 {
					lastLDR[rd] = regs[rn] + uint64((w>>10)&0xFFF)*8
				}
			case w&0xFFFFFC1F == 0x9101B000: // ADD X0, Xn, #0x6c (PE_state.bootArgs->CommandLine)
				rn := (w >> 5) & 0x1F
				if ptrAddr := lastLDR[rn]; ptrAddr != 0 {
					if _, ok := k.mapped[ptrAddr/pageSize]; ok && k.u64(ptrAddr) == 0 {
						k.write(ptrAddr, le64(k.mallocZero(pageSize)))
					}
					break
				}
			case w&0xFFC00000 == 0x91000000: // ADD Xd, Xn, #imm12
				rn := (w >> 5) & 0x1F
				if regs[rn] != 0 {
					regs[rd] = regs[rn] + uint64((w>>10)&0xFFF)
				}
			}
		}
		// Inside IOService::initialize: the BL immediately before the "IOServiceTerminateThread"
		// thread-creation check is kernel_thread_start(continuation, NULL, &gIOServiceTerminateThread)
		// (3 args, out-pointer in x2); installKPITraps follows its internal branch to patch
		// _kernel_thread_start_priority_internal (4 args, out-pointer in x3).
		for off := uint64(4); off <= 0x40; off += 4 {
			if w := k.u32(pc - off); w>>26 == 0x25 {
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := uint64(int64(pc-off) + int64(imm)*4)
				// kernel_thread_start(continuation, parameter, &thread) is either three
				// instructions (the place for the thread goes from x2 to x3, the priority is
				// -1, and on to the one that takes four) or a function of its own that keeps
				// what it is given in x2. Where the compiler put the three at the call, the
				// call sets the priority itself and it is the one of four that is called.
				sets := k.u32(pc-off-4) == 0x12800002 || k.u32(pc-off-8) == 0x12800002 || k.u32(pc-off-12) == 0x12800002
				keeps := false
				for p := dst; p < dst+48 && k.u32(p)&0x7C000000 != 0x14000000; p += 4 {
					keeps = keeps || k.u32(p)&0xFFFFFFE0 == 0xAA0203E0 // mov xN, x2
				}
				switch {
				case k.u32(dst) == 0xAA0203E3 && k.u32(dst+4) == 0x12800002 && k.u32(dst+8)&0xFC000000 == 0x14000000:
					k.registerSymbol("_kernel_thread_start", dst)
				case sets:
					k.registerSymbol("_kernel_thread_start_priority_internal", dst)
				case keeps:
					k.registerSymbol("_kernel_thread_start", dst)
				}
				break
			}
		}
		// Inside IOService::initialize: `mov w2, #0; mov w3, #0; bl _semaphore_create`
		for _, b := range s.scanFuncBLs(svcInit, 1000) {
			if b.pc >= svcInit+8 && k.u32(b.pc-8) == 0x52800002 && k.u32(b.pc-4) == 0x52800003 {
				k.registerSymbol("_semaphore_create", b.dst)
				break
			}
		}
		break
	}

	// 5. _gIODTPlane, IORegistryEntry::makePlane, and IORegistryEntry::attachToParent from
	//    IODeviceTreeAlloc ("IODeviceTree" in com.apple.kernel).
	for _, pc := range s.findExactStrPCs(s.kStrXrefs, "IODeviceTree") {
		// Look forward up to 12 insns for `bl makePlane` followed by `adrp + str x0, [gIODTPlane]`.
		var makePlane uint64
		var dtPlaneOff uint64
		var regs [32]uint64
		for j := uint64(1); j <= 12; j++ {
			cur := pc + j*4
			w := k.u32(cur)
			rd := w & 0x1F
			if w>>26 == 0x25 && makePlane == 0 {
				imm := int32(w&0x03ffffff) << 6 >> 6
				makePlane = uint64(int64(cur) + int64(imm)*4)
			} else if makePlane != 0 && w&0x9F000000 == 0x90000000 { // ADRP
				immlo := uint64((w >> 29) & 3)
				immhi := uint64((w >> 5) & 0x7FFFF)
				imm := int64((immhi<<2)|immlo) << 43 >> 43
				regs[rd] = (cur &^ 0xFFF) + uint64(imm<<12)
			} else if makePlane != 0 && w&0xFFC0001F == 0xF9000000 { // STR X0, [Xn, #imm*8]
				rn := (w >> 5) & 0x1F
				off := uint64((w>>10)&0xFFF) * 8
				if regs[rn] != 0 {
					dtPlaneOff = off
					k.registerSymbol("__ZN15IORegistryEntry9makePlaneEPKc", makePlane)
					k.registerSymbol("_gIODTPlane", regs[rn]+off)
					break
				}
			}
		}
		if k.symByName["_gIODTPlane"] != 0 {
			// Scan forward in IODeviceTreeAlloc for `ldr x2, [x?, #dtPlaneOff]` followed by
			// `mov x17, #voff; add x16, x16, x17` to extract IORegistryEntry::attachToParent!
			if regCls := s.classes["IORegistryEntry"]; regCls != nil && regCls.classVT != 0 {
				for j := uint64(12); j <= 420; j++ {
					cur := pc + j*4
					w := k.u32(cur)
					if w == 0xD503237F { // next function
						break
					}
					if w&0xFFC0001F == 0xF9400002 && uint64((w>>10)&0xFFF)*8 == dtPlaneOff { // LDR X2, [Xn, #dtPlaneOff]
						for m := uint64(1); m <= 12; m++ {
							mw := k.u32(cur + m*4)
							if mw&0xFFE0001F == 0xD2800011 && k.u32(cur+(m+1)*4) == 0x8B110210 {
								voff := uint64((mw >> 5) & 0xFFFF)
								if voff >= 0x80 && voff%8 == 0 {
									slot := voff/8 + 2
									k.registerSymbol("__ZN15IORegistryEntry14attachToParentEPS_PK15IORegistryPlane", k.u64(regCls.classVT+slot*8))
									break
								}
							}
						}
						if k.symByName["__ZN15IORegistryEntry14attachToParentEPS_PK15IORegistryPlane"] != 0 {
							break
						}
					}
				}
			}
			break
		}
	}

	// 6. gRegistryRoot global address from IORegistryEntry::initialize() (stored right before returning x0).
	if regInit := k.symByName["__ZN15IORegistryEntry10initializeEv"]; regInit != 0 {
		var regs [32]uint64
		for i := range 96 {
			pc := regInit + uint64(i*4)
			w := k.u32(pc)
			if w == 0xD65F03C0 || w == 0xD65F0FFF {
				break
			}
			rd := w & 0x1F
			if w&0x9F000000 == 0x90000000 {
				immlo := uint64((w >> 29) & 3)
				immhi := uint64((w >> 5) & 0x7FFFF)
				imm := int64((immhi<<2)|immlo) << 43 >> 43
				regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
			} else if w&0xFFC00000 == 0xF9000000 { // STR Xt, [Xn, #imm*8]
				rn := (w >> 5) & 0x1F
				off := uint64((w>>10)&0xFFF) * 8
				if regs[rn] != 0 {
					// The last global store in IORegistryEntry::initialize is gRegistryRoot (or gRegistryPlane).
					// Remember gRegistryRoot is also returned in x0!
					k.gRegistryRootAddr = regs[rn] + off
				}
			}
		}
	}
}

// ---- Stage 3: Allocators, Zones, kmem_*, Locks, CopyIO ----

func (s *strippedIdx) resolveAllocatorsAndLocks() {
	k := s.k

	// 1. zone_create_ext from __BOOTDATA.__init_entry_set (dominant subsys == 7 startup wrapper).
	if sec := s.kern.Section("__BOOTDATA", "__init_entry_set"); sec != nil {
		base := k.toEL0(sec.Addr)
		counts := map[uint64]int{}
		for off := uint64(0); off+24 <= sec.Size; off += 24 {
			subsys := k.u32(base + off)
			fn := k.u64(base + off + 8)
			if subsys == 7 && fn != 0 {
				counts[fn]++
			}
		}
		var bestFn uint64
		bestN := 0
		for fn, n := range counts {
			if n > bestN || (n == bestN && fn < bestFn) {
				bestN = n
				bestFn = fn
			}
		}
		if bestFn != 0 {
			if target := k.firstBranchTarget(bestFn, 20); target != 0 {
				k.registerSymbol("_zone_create_ext", target)
				k.internalZoneCreate = target
			}
		}
	}

	// 2. zone_require & zone_require_ro from panic format strings.
	for _, needle := range []struct {
		str string
		sym string
	}{
		{"zone_require failed", "_zone_require"},
		{"zone_require_ro failed", "_zone_require_ro"},
	} {
		for _, coldFn := range s.findStrFuncs(s.kStrXrefs, s.kFuncs, s.kCallers, needle.str) {
			// The cold panic stub is called by the actual zone_require / zone_require_ro (or is inside it).
			if len(s.kCallers[coldFn]) > 0 {
				// The function itself makes no frame and calls nothing: where its check fails it
				// branches to a few instructions set after it that make a frame and call this.
				// It is the one function with no frame that branches there; one that makes a
				// frame is another function the check was built into. If that does not single
				// one out, none is named, and the kernel's own runs.
				var leaves []uint64
				for _, callerPC := range s.kCallers[coldFn] {
					after := s.funcEntryOf(s.kFuncs, s.kCallers, callerPC)
					if after == 0 || callerPC-after > 16 {
						continue
					}
					for pc := after - 4; pc >= after-0x200 && pc >= s.kTextStart; pc -= 4 {
						w := k.u32(pc)
						var to uint64
						switch {
						case w&0xFF000010 == 0x54000000, w&0x7E000000 == 0x34000000: // b.cond, cbz and cbnz
							to = uint64(int64(pc) + int64(int32(w>>5&0x7FFFF)<<13>>13)*4)
						case w&0x7E000000 == 0x36000000: // tbz and tbnz
							to = uint64(int64(pc) + int64(int32(w>>5&0x3FFF)<<18>>18)*4)
						case w&0xFC000000 == 0x14000000: // b
							to = uint64(int64(pc) + int64(int32(w&0x03ffffff)<<6>>6)*4)
						}
						if to != after {
							continue
						}
						// A function with no frame has nothing at its start to tell it by: it
						// starts after the last instruction before the branch that ends another
						// (a return, a branch away, a trap, or a call, which it makes none of and
						// which ends one that does not come back), if that is near and no frame
						// is made between.
						fn := pc
						for ; fn > pc-64; fn -= 4 {
							if b := k.u32(fn - 4); b == 0xD65F03C0 || b == 0xD65F0FFF || b == 0xD65F0BFF || b&0x7C000000 == 0x14000000 || b&0xFFE0001F == 0xD4200000 || b == 0xD503237F {
								break
							}
						}
						if fn > pc-64 && k.u32(fn-4) != 0xD503237F && !slices.Contains(leaves, fn) {
							leaves = append(leaves, fn)
						}
					}
				}
				if len(leaves) == 1 {
					k.registerSymbol(needle.sym, leaves[0])
				} else if k.auditHits != nil {
					fmt.Fprintf(os.Stderr, "stripped resolver: %s not told: %d functions with no frame branch to what calls its panic\n", needle.sym, len(leaves))
				}
			} else {
				k.registerSymbol(needle.sym, coldFn)
			}
		}
	}

	// 3. __kalloc_type and __kalloc_var alloc/free functions from IOSurface call sites.
	type secRange struct{ lo, hi uint64 }
	var ktRange, kvRange secRange
	if sec := s.iosurf.Section("__DATA_CONST", "__kalloc_type"); sec != nil {
		ktRange = secRange{k.toEL0(sec.Addr), k.toEL0(sec.Addr) + sec.Size}
	}
	if sec := s.iosurf.Section("__DATA_CONST", "__kalloc_var"); sec != nil {
		kvRange = secRange{k.toEL0(sec.Addr), k.toEL0(sec.Addr) + sec.Size}
	}
	if ktRange.lo != 0 || kvRange.lo != 0 {
		code := k.read(s.iTextStart, s.iTextEnd-s.iTextStart)
		var regs [32]uint64
		var immX1 [32]bool // true if reg was recently loaded with a small immediate (flags, not a heap pointer)
		ktAllocCounts := map[uint64]int{}
		ktFreeCounts := map[uint64]int{}
		kvAllocCounts := map[uint64]int{}
		kvFreeCounts := map[uint64]int{}
		for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
			w := le.Uint32(code[off:])
			pc := s.iTextStart + off
			rd := w & 0x1F
			switch {
			case w == 0xD503237F || w == 0xD65F03C0 || w == 0xD65F0FFF: // PACIBSP / RET
				regs = [32]uint64{}
				immX1 = [32]bool{}
			case w&0x9F000000 == 0x90000000: // ADRP
				immlo := uint64((w >> 29) & 3)
				immhi := uint64((w >> 5) & 0x7FFFF)
				imm := int64((immhi<<2)|immlo) << 43 >> 43
				regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
				immX1[rd] = false
			case w&0xFFC00000 == 0x91000000: // ADD imm12
				rn := (w >> 5) & 0x1F
				regs[rd] = regs[rn] + uint64((w>>10)&0xFFF)
				immX1[rd] = false
			case w&0x7F800000 == 0x52800000: // MOVZ Wd/Xd, #imm
				regs[rd] = uint64((w >> 5) & 0xFFFF)
				immX1[rd] = true
			case w&0x7F800000 == 0x72800000: // MOVK Wd/Xd, #imm
				// Keeps immX1[rd] as-is (still an immediate if it was loaded with MOVZ).
			case w&0x7F8003E0 == 0x320003E0: // ORR Wd/Xd, WZR/XZR, #imm (logical immediate mov)
				immX1[rd] = true
			case w&0xFFE0FFE0 == 0xAA0003E0: // MOV Xd, Xm
				rm := (w >> 16) & 0x1F
				if rm == 31 {
					regs[rd] = 0
					immX1[rd] = true
				} else {
					regs[rd] = regs[rm]
					immX1[rd] = immX1[rm]
				}
			case w&0xFFE0FFE0 == 0x2A0003E0: // MOV Wd, Wm
				rm := (w >> 16) & 0x1F
				if rm == 31 {
					regs[rd] = 0
					immX1[rd] = true
				} else {
					regs[rd] = regs[rm]
					immX1[rd] = immX1[rm]
				}
			case w>>26 == 0x25: // BL
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
				if dst >= s.kTextStart && dst < s.kTextEnd {
					x0 := regs[0]
					nextW := uint32(0)
					if off+8 <= uint64(len(code)) {
						nextW = le.Uint32(code[off+4:])
					}
					usesRet := nextW&0xFF00001F == 0xB4000000 || nextW&0xFF00001F == 0xB5000000 || // CBZ/CBNZ X0
						(nextW&0xFFE0FFE0 == 0xAA0003E0 && (nextW>>16)&0x1F == 0) || // MOV Xd, X0
						(nextW&0xFFC0001F == 0xF9000000) // STR X0, [...]
					if x0 >= ktRange.lo && x0 < ktRange.hi {
						if immX1[1] || usesRet {
							ktAllocCounts[dst]++
						} else {
							ktFreeCounts[dst]++
						}
					} else if x0 >= kvRange.lo && x0 < kvRange.hi {
						if usesRet {
							kvAllocCounts[dst]++
						} else {
							kvFreeCounts[dst]++
						}
					}
				}
				// Caller-saved registers x0..x7 are clobbered by any BL.
				for r := range 8 {
					regs[r] = 0
					immX1[r] = false
				}
			default:
				// Any load into rd clears tracked constant address.
				if w&0x3B000000 == 0x39000000 || w&0x3B200000 == 0x38400000 {
					regs[rd] = 0
					immX1[rd] = false
				}
			}
		}
		sortedKeys := func(m map[uint64]int) []uint64 {
			ks := make([]uint64, 0, len(m))
			for a := range m {
				ks = append(ks, a)
			}
			slices.Sort(ks)
			return ks
		}
		for _, dst := range sortedKeys(ktAllocCounts) {
			if ktAllocCounts[dst] >= 2 && k.symByAddr[dst] == "" {
				k.patchAddr(dst, "_kalloc_type_impl_stripped", kpiKallocTypeImpl)
			}
		}
		for _, dst := range sortedKeys(ktFreeCounts) {
			if ktFreeCounts[dst] >= 1 && ktAllocCounts[dst] == 0 && k.symByAddr[dst] == "" {
				k.patchAddr(dst, "_kfree_type_impl_stripped", kpiFreeSecondArg)
			}
		}
		for _, dst := range sortedKeys(kvAllocCounts) {
			if kvAllocCounts[dst] >= 1 && k.symByAddr[dst] == "" {
				k.patchAddr(dst, "_kalloc_type_var_impl_stripped", kpiKallocTypeVarImpl)
			}
		}
		for _, dst := range sortedKeys(kvFreeCounts) {
			if kvFreeCounts[dst] >= 1 && kvAllocCounts[dst] == 0 && k.symByAddr[dst] == "" {
				k.patchAddr(dst, "_kfree_type_var_impl_stripped", kpiFreeSecondArg)
			}
		}
	}

	// 4. OSSerialize kmem_alloc_guard / kmem_realloc_guard / kmem_free_guard / _kernel_map.
	if serCls := s.classes["OSSerialize"]; serCls != nil && serCls.classVT != 0 {
		s.vtableSlots(serCls.classVT, 14, 36, func(_, fn uint64) bool {
			if fn < s.kTextStart || fn >= s.kTextEnd {
				return true
			}
			var regs [32]uint64
			var saw8080, saw4084 bool
			var kmapCandidate uint64
			for i := range 120 {
				pc := fn + uint64(i*4)
				if k.mapped[pc/pageSize] == 0 {
					break
				}
				w := k.u32(pc)
				if w == 0xD65F03C0 || w == 0xD65F0FFF {
					break
				}
				rd := w & 0x1F
				if w&0x9F000000 == 0x90000000 {
					immlo := uint64((w >> 29) & 3)
					immhi := uint64((w >> 5) & 0x7FFFF)
					imm := int64((immhi<<2)|immlo) << 43 >> 43
					regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
				} else if w&0xFFC00000 == 0xF9400000 { // LDR Xt, [Xn, #imm*8]
					rn := (w >> 5) & 0x1F
					off := uint64((w>>10)&0xFFF) * 8
					if rd == 0 && regs[rn] != 0 {
						kmapCandidate = regs[rn] + off
					}
				} else if w == 0x52901003 { // mov w3, #0x8080 -> OSSerialize::initWithCapacity
					saw8080 = true
				} else if w == 0x52881084 { // mov w4, #0x4084 -> OSSerialize::ensureCapacity
					saw4084 = true
				} else if w>>26 == 0x25 { // BL
					imm := int32(w&0x03ffffff) << 6 >> 6
					dst := uint64(int64(pc) + int64(imm)*4)
					if saw8080 {
						k.patchAddr(dst, "_kmem_alloc_guard_stripped", kpiKmemAllocGuard)
						if kmapCandidate != 0 {
							k.registerSymbol("_kernel_map", kmapCandidate)
						}
						saw8080 = false
					} else if saw4084 {
						k.patchAddr(dst, "_kmem_realloc_guard_stripped", kpiKmemReallocGuard)
						saw4084 = false
					}
				}
			}
			return true
		})
		if serFree := k.symByName["__ZN11OSSerialize4freeEv"]; serFree != 0 {
			// In OSSerialize::free, the BL right before `str xzr, [x19, #0x10]` is kmem_free_guard!
			var lastBL uint64
			for i := range 64 {
				pc := serFree + uint64(i*4)
				w := k.u32(pc)
				if w == 0xD65F03C0 || w == 0xD65F0FFF {
					break
				}
				if w>>26 == 0x25 {
					imm := int32(w&0x03ffffff) << 6 >> 6
					lastBL = uint64(int64(pc) + int64(imm)*4)
				} else if w == 0xF9000A7F && lastBL != 0 { // str xzr, [x19, #0x10]
					k.patchAddr(lastBL, "_kmem_free_guard_stripped", kpiKmemFreeGuard)
					break
				}
			}
		}
	}

	// 5. Internal zalloc_ext / zfree_ext / zfree_smr / kalloc_ext / kfree_ext / krealloc_ext
	//    from OSMetaClass, OSArray, OSDictionary, OSSymbol.
	if osSymFree := k.symByName["__ZN8OSSymbol4freeEv"]; osSymFree != 0 {
		if smr := k.tailBranchTarget(osSymFree, 64); smr != 0 {
			k.patchAddr(smr, "_zfree_smr_stripped", kpiZfree)
		}
	}
	var zfreeView uint64
	if preMod := k.symByName["__ZN11OSMetaClass10preModLoadEPKc"]; preMod != 0 {
		bls := s.scanFuncBLs(preMod, 64)
		if len(bls) > 0 {
			k.patchAddr(bls[0].dst, "_zalloc_view_stripped", kpiKallocTypeImpl)
		}
		if len(bls) > 1 && bls[1].dst != bls[0].dst {
			k.patchAddr(bls[1].dst, "_kalloc_ext_stripped", kpiKallocExt)
		}
		if len(bls) > 2 && bls[2].dst != bls[0].dst && bls[2].dst != bls[1].dst {
			zfreeView = bls[2].dst
			k.patchAddr(zfreeView, "_zfree_view_stripped", kpiZfree)
		}
	}
	if postMod := k.symByName["__ZN11OSMetaClass11postModLoadEPv"]; postMod != 0 && zfreeView != 0 {
		// In postModLoad, the BL immediately preceding BL zfree_view is kfree_ext!
		bls := s.scanFuncBLs(postMod, 160)
		for i, b := range bls {
			if b.dst == zfreeView && i > 0 {
				k.patchAddr(bls[i-1].dst, "_kfree_ext_stripped", kpiKfreeExt)
				break
			}
		}
	}
	// krealloc_ext from OSDictionary::ensureCapacity and OSDictionary::initWithCapacity(unsigned int)
	// from __ZTV12OSDictionary.
	if dictCls := s.classes["OSDictionary"]; dictCls != nil && dictCls.classVT != 0 {
		s.vtableSlots(dictCls.classVT, 14, 44, func(_, fn uint64) bool {
			if fn < s.kTextStart || fn >= s.kTextEnd {
				return true
			}
			for i := range 96 {
				pc := fn + uint64(i*4)
				if k.mapped[pc/pageSize] == 0 {
					break
				}
				w := k.u32(pc)
				if i > 0 && w == 0xD503245F { // next function's BTI C
					break
				}
				if w>>26 == 0x25 { // BL
					hasOrr0, hasX5, hasLslW1 := false, false, false
					for back := uint64(4); back <= 24 && pc >= fn+back; back += 4 {
						bw := k.u32(pc - back)
						if bw&0xFFFFFC1F == 0xB2400000 { // orr x0, xn, #1
							hasOrr0 = true
						}
						if bw&0x1F == 5 && (bw&0x7F800000 == 0x52800000 || bw == 0xD2800005) { // mov x5/w5, #0
							hasX5 = true
						}
						if bw == 0x531C6C21 { // lsl w1, w1, #4 (capacity * sizeof(dictEntry))
							hasLslW1 = true
						}
					}
					imm := int32(w&0x03ffffff) << 6 >> 6
					dst := uint64(int64(pc) + int64(imm)*4)
					if hasOrr0 && hasX5 {
						if _, patched := k.traps[dst]; !patched {
							k.patchAddr(dst, "_krealloc_ext_stripped", kpiKreallocExt)
						}
					} else if hasOrr0 && hasLslW1 && k.symByName["__ZN12OSDictionary16initWithCapacityEj"] == 0 {
						k.registerSymbol("__ZN12OSDictionary16initWithCapacityEj", fn)
					}
				}
			}
			return true
		})
	}

	// 5b. Initialize gIOKitLockGroup and register IOService::init / IOSurfaceRoot::init / IORegistryEntry::init
	//     structurally from IOService::init(OSDictionary*), the unique IOService vtable method that
	//     inlines `lck_mtx_init(..., gIOKitLockGroup, ...)` (identifiable by `mov w?, #0x22000000`, LCK_MTX_TYPE).
	if svcCls := s.classes["IOService"]; svcCls != nil && svcCls.classVT != 0 {
		s.vtableSlots(svcCls.classVT, 14, 40, func(slot, fn uint64) bool {
			if fn < s.kTextStart || fn >= s.kTextEnd {
				return true
			}
			var regs [32]uint64
			var lastLDR uint64
			found := false
			for i := range 48 {
				pc := fn + uint64(i*4)
				if k.mapped[pc/pageSize] == 0 {
					break
				}
				w := k.u32(pc)
				if i > 0 && w == 0xD503237F {
					break
				}
				rd := w & 0x1F
				switch {
				case w&0x9F000000 == 0x90000000: // ADRP
					immlo := uint64((w >> 29) & 3)
					immhi := uint64((w >> 5) & 0x7FFFF)
					imm := int64((immhi<<2)|immlo) << 43 >> 43
					regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
				case w&0xFFC00000 == 0xF9400000: // LDR Xt, [Xn, #imm*8]
					rn := (w >> 5) & 0x1F
					if regs[rn] != 0 {
						lastLDR = regs[rn] + uint64((w>>10)&0xFFF)*8
					}
				case w&0xFFFFFFE0 == 0x52A44000: // MOV Wd, #0x22000000 (LCK_MTX_TYPE)
					if lastLDR != 0 {
						if _, ok := k.mapped[lastLDR/pageSize]; ok && k.u64(lastLDR) == 0 {
							k.write(lastLDR, le64(k.mallocZero(64)))
						}
					}
					k.registerSymbol("__ZN9IOService4initEP12OSDictionary", fn)
					if rootCls := s.classes["IOSurfaceRoot"]; rootCls != nil && rootCls.classVT != 0 {
						if rfn, ok := s.vtableSlot(rootCls.classVT, slot); ok {
							k.registerSymbol("__ZN13IOSurfaceRoot4initEP12OSDictionary", rfn)
						}
					}
					if regCls := s.classes["IORegistryEntry"]; regCls != nil && regCls.classVT != 0 {
						if rfn, ok := s.vtableSlot(regCls.classVT, slot); ok {
							k.registerSymbol("__ZN15IORegistryEntry4initEP12OSDictionary", rfn)
						}
					}
					found = true
				}
				if found {
					break
				}
			}
			return !found
		})
	}

	// 6. _ml_at_interrupt_context (or thread->machine.CpuDatap offset):
	//    Find the exact offset from `mrs x?, TPIDR_EL1; ldr x?, [x?, #off]` in OSSymbol's smr_leave
	//    or any tiny function `mrs x0, TPIDR_EL1; ldr x0, [x0, #off]; ldr w0, [x0, #?]; cmp ...; ret`.
	s.initThreadCpuDataStripped()

	// 7b. _wakeup_with_inheritor_internal from IOService::unlockForArbitration in __ZTV9IOService
	//     (unique method calling BL preceded by `mov w1, #0; mov w2, #1; mov w3, #0`).
	if svcCls := s.classes["IOService"]; svcCls != nil && svcCls.classVT != 0 {
		s.vtableSlots(svcCls.classVT, 40, 140, func(_, fn uint64) bool {
			if fn < s.kTextStart || fn >= s.kTextEnd {
				return true
			}
			var found uint64
			for i := range 96 {
				pc := fn + uint64(i*4)
				if k.mapped[pc/pageSize] == 0 {
					break
				}
				w := k.u32(pc)
				if i > 1 && w == 0xD503237F {
					break
				}
				if w>>26 == 0x25 && i >= 3 && k.u32(pc-12) == 0x52800001 && k.u32(pc-8) == 0x52800022 && k.u32(pc-4) == 0x52800003 {
					imm := int32(w&0x03ffffff) << 6 >> 6
					found = uint64(int64(pc) + int64(imm)*4)
					k.patchAddr(found, "_wakeup_with_inheritor_stripped", kpiReturnNotWaiting)
					break
				}
			}
			return found == 0
		})
	}

	// 7c. _waitq_wakeup64_all from `"Invalid waitq: %p"` panic stub callers whose own
	//     callers pass `mov w3, #0; mov w4, #-1` (WAITQ_ALL_PRIORITIES) before BL.
	for _, panicFn := range s.findStrFuncs(s.kStrXrefs, s.kFuncs, s.kCallers, "Invalid waitq: %p") {
		seen := map[uint64]bool{}
		for _, callPC := range s.kCallers[panicFn] {
			fn := s.funcEntryOf(s.kFuncs, s.kCallers, callPC)
			if fn == 0 || seen[fn] {
				continue
			}
			seen[fn] = true
			for _, c := range s.kCallers[fn] {
				if c >= s.kTextStart+8 && k.u32(c-8) == 0x52800003 && k.u32(c-4) == 0x12800004 {
					k.patchAddr(fn, "_waitq_wakeup64_all_stripped", kpiReturnZero)
					break
				}
			}
		}
	}

	// 8. copyin / copyout via __TEXT.__copyio_vectors.
	if sec := s.kern.Section("__TEXT", "__copyio_vectors"); sec != nil && sec.Size >= 24 {
		base := k.toEL0(s.top.Segment("__TEXT").Addr)
		vecBase := k.toEL0(sec.Addr)
		copyioLoop := base + k.u64(vecBase)
		copyioFn := s.funcEntryOf(s.kFuncs, s.kCallers, copyioLoop)
		if copyioFn != 0 {
			// Callers of copyio inner loop include copyin (passes COPYIN=0 in w0) and copyout (passes COPYOUT=1 in w0).
			for _, callPC := range s.kCallers[copyioFn] {
				caller := s.funcEntryOf(s.kFuncs, s.kCallers, callPC)
				if caller == 0 {
					continue
				}
				// Check the mov w0, #imm right before the BL to copyioFn (COPYIN=0, COPYOUT=1).
				for back := uint64(4); back <= 24; back += 4 {
					w := k.u32(callPC - back)
					if w == 0x52800000 || w == 0x2A1F03E0 { // mov w0, #0 -> COPYIN
						if k.symByName["_copyin"] == 0 {
							k.registerSymbol("_copyin", caller)
						}
						break
					} else if w == 0x52800020 { // mov w0, #1 -> COPYOUT
						if k.symByName["_copyout"] == 0 {
							k.registerSymbol("_copyout", caller)
						}
						break
					}
				}
			}
		}
	}
}

func (s *strippedIdx) initThreadCpuDataStripped() {
	k := s.k
	// Scan com.apple.kernel __text for the 4-instruction _ml_at_interrupt_context pattern:
	//   mrs x8, TPIDR_EL1; ldr x8, [x8, #cpuDataOff]; ldr x8, [x8, #intStateOff]; cmp ...; cset w0, ne; ret
	code := k.read(s.kTextStart, s.kTextEnd-s.kTextStart)
	for off := uint64(0); off+20 <= uint64(len(code)); off += 4 {
		w0 := le.Uint32(code[off:])
		if w0&0xFFFFFFE0 != 0xD538D080 { // MRS Xn, TPIDR_EL1
			continue
		}
		rn := w0 & 0x1F
		w1 := le.Uint32(code[off+4:])
		if w1&0xFFC00000 != 0xF9400000 || (w1>>5)&0x1F != rn { // LDR Xm, [Xn, #imm12*8]
			continue
		}
		rm := w1 & 0x1F
		w2 := le.Uint32(code[off+8:])
		w3 := le.Uint32(code[off+12:])
		w4 := le.Uint32(code[off+16:])
		// Small leaf function ending with RET right after LDR + CMP/CSET or CBZ
		if w2&0xFFC00000 == 0xF9400000 && (w2>>5)&0x1F == rm && (w3 == 0xD65F03C0 || w4 == 0xD65F03C0 || (off+24 <= uint64(len(code)) && le.Uint32(code[off+20:]) == 0xD65F03C0)) {
			cpuOff := uint64((w1>>10)&0xFFF) * 8
			if cpuOff >= 0x100 && cpuOff < 0x800 {
				cpuData := k.mallocZero(pageSize)
				k.write(kextThreadAddr+cpuOff, le64(cpuData))
				return
			}
		}
	}
}

// ---- Stage 4: IOSurfaceRoot, IOSurfaceRootUserClient, IOKit & MemoryDescriptor KPIs ----

func (s *strippedIdx) resolveIOSurfaceAndIOKit() {
	k := s.k

	// 1. IOSurfaceRoot::start(IOService*) — unique function in iosurf referencing "non-coherent".
	//    IOService::start(IOService*) sits at the exact same vtable slot in __ZTV9IOService.
	var surfStart uint64
	for _, fn := range s.findStrFuncs(s.iStrXrefs, s.iFuncs, s.iCallers, "non-coherent") {
		surfStart = fn
		k.registerSymbol("__ZN13IOSurfaceRoot5startEP9IOService", fn)
		break
	}
	if surfStart != 0 {
		rootCls := s.classes["IOSurfaceRoot"]
		svcCls := s.classes["IOService"]
		if rootCls != nil && svcCls != nil && rootCls.classVT != 0 && svcCls.classVT != 0 {
			s.vtableSlots(rootCls.classVT, 14, 160, func(slot, entry uint64) bool {
				if entry == surfStart {
					if svcFn, ok := s.vtableSlot(svcCls.classVT, slot); ok {
						k.registerSymbol("__ZN9IOService5startEPS_", svcFn)
					}
					return false
				}
				return true
			})
		}
	}

	// 1b. _sysctlbyname from "hw.cachelinesize" xref in IOSurfaceRoot::start.
	for _, pc := range s.findExactStrPCs(s.iStrXrefs, "hw.cachelinesize") {
		for j := uint64(1); j <= 10; j++ {
			if w := k.u32(pc + j*4); w>>26 == 0x25 {
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := s.followStub(uint64(int64(pc+j*4) + int64(imm)*4))
				k.registerSymbol("_sysctlbyname", dst)
				break
			}
		}
		if k.symByName["_sysctlbyname"] != 0 {
			break
		}
	}

	// 2. IOUserClient2022::dispatchExternalMethod (unique function in kern with mov w0, #0x2c2; movk w0, #0xe000, lsl #16
	//    and `add x8, x8, x8, lsl #2; lsl x8, x8, #3` indexing 40-byte IOExternalMethodDispatch2022 entries).
	var dispatch2022 uint64
	if uc22 := s.classes["IOUserClient2022"]; uc22 != nil {
		code := k.read(s.kTextStart, s.kTextEnd-s.kTextStart)
		for off := uint64(0); off+36 <= uint64(len(code)); off += 4 {
			if le.Uint32(code[off:]) == 0x52805840 && le.Uint32(code[off+4:]) == 0x72BC0000 { // mov w0, #0x2c2; movk w0, #0xe000, lsl #16
				// Check for `add x8, x8, x8, lsl #2` (0x8B080908) within next 10 insns
				for j := uint64(2); j <= 10; j++ {
					if le.Uint32(code[off+j*4:]) == 0x8B080908 {
						dispatch2022 = s.funcEntryOf(s.kFuncs, s.kCallers, s.kTextStart+off)
						break
					}
				}
				if dispatch2022 != 0 {
					break
				}
			}
		}
	}

	// 3. IOSurfaceRootUserClient::externalMethod(uint32_t, IOExternalMethodArgumentsOpaque*),
	//    IOSurfaceRootUserClient::getTargetAndTrapForIndex(IOService**, uint32_t), and
	//    IOSurfaceRootUserClient::clientClose() directly from __ZTV23IOSurfaceRootUserClient!
	ucCls := s.classes["IOSurfaceRootUserClient"]
	ucBase := s.classes["IOUserClient"]
	if ucCls != nil && ucCls.classVT != 0 {
		s.vtableSlots(ucCls.classVT, 14, 240, func(_, fn uint64) bool {
			if fn < s.iTextStart || fn >= s.iTextEnd {
				return true
			}
			// externalMethod: tiny method tail-calling (B) or calling (BL) IOUserClient2022::dispatchExternalMethod.
			if dispatch2022 != 0 && k.symByName["__ZN23IOSurfaceRootUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque"] == 0 {
				for j := range 24 {
					pc := fn + uint64(j*4)
					if k.mapped[pc/pageSize] == 0 {
						break
					}
					w := k.u32(pc)
					if w>>26 == 0x05 || w>>26 == 0x25 { // B or BL
						imm := int32(w&0x03ffffff) << 6 >> 6
						dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
						if dst == dispatch2022 {
							k.registerSymbol("__ZN23IOSurfaceRootUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque", fn)
							break
						}
					}
					if w == 0xD65F03C0 || w == 0xD65F0FFF {
						break
					}
				}
			}
			// getTargetAndTrapForIndex: contains `str x0, [x1]` (0xF9000020) and 24-byte index `add x9, x9, x9, lsl #1`.
			if k.symByName["__ZN12IOUserClient24getTargetAndTrapForIndexEPP9IOServicej"] == 0 {
				hasStrX0, hasMul3 := false, false
				for j := range 24 {
					pc := fn + uint64(j*4)
					if k.mapped[pc/pageSize] == 0 {
						break
					}
					w := k.u32(pc)
					if w == 0xF9000020 {
						hasStrX0 = true
					}
					if w == 0x8B090529 { // add x9, x9, x9, lsl #1
						hasMul3 = true
					}
				}
				if hasStrX0 && hasMul3 {
					k.registerSymbol("__ZN12IOUserClient24getTargetAndTrapForIndexEPP9IOServicej", fn)
					// Extract _copyout from trap 0 (IOSurfaceRootUserClient::lock_surface):
					// `adrp+add` loads the 24-byte IOExternalTrap table whose first entry's field 1
					// (+8) is lock_surface, which calls `mov w2, #4; bl _copyout` to write out seed.
					var tregs [32]uint64
					for j := range 36 {
						pc := fn + uint64(j*4)
						if k.mapped[pc/pageSize] == 0 {
							break
						}
						w := k.u32(pc)
						rd := w & 0x1F
						if w&0x9F000000 == 0x90000000 {
							immlo := uint64((w >> 29) & 3)
							immhi := uint64((w >> 5) & 0x7FFFF)
							imm := int64((immhi<<2)|immlo) << 43 >> 43
							tregs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
						} else if w&0xFFC00000 == 0x91000000 {
							rn := (w >> 5) & 0x1F
							tbl := tregs[rn] + uint64((w>>10)&0xFFF)
							tregs[rd] = tbl
							if k.mapped[tbl/pageSize] != 0 {
								for t := uint64(0); t < 12; t++ {
									entryAddr := tbl + t*24 + 8
									if k.mapped[entryAddr/pageSize] == 0 || k.mapped[(entryAddr+7)/pageSize] == 0 {
										break
									}
									trapFn := k.u64(entryAddr)
									if trapFn < s.iTextStart || trapFn >= s.iTextEnd {
										continue
									}
									for _, lb := range s.scanFuncBLs(trapFn, 300) {
										if lb.dst >= s.kTextStart && lb.dst < s.kTextEnd && lb.pc >= trapFn+4 && k.u32(lb.pc-4) == 0x52800082 { // mov w2, #4
											// Verify lb.dst is copyout (checks COPYIO_MAX_SIZE = 0x4000000 via mov w?, #0x4000000).
											isCopyout := false
											for c := range 32 {
												cp := lb.dst + uint64(c*4)
												if k.mapped[cp/pageSize] == 0 {
													break
												}
												if k.u32(cp)&0xFFFFFFE0 == 0x52A08000 {
													isCopyout = true
													break
												}
											}
											if isCopyout {
												k.registerSymbol("_copyout", lb.dst)
												break
											}
										}
									}
									if k.symByName["_copyout"] != 0 {
										break
									}
								}
								if k.symByName["_copyout"] != 0 {
									break
								}
							}
						}
					}
				}
			}
			// clientClose: tiny virtual method (<= 24 insns, no direct BLs) that loads this's
			// vtable (`ldr x16, [x0]`), calls `this->terminate(0)` (virtual call with w1=0),
			// and returns kIOReturnSuccess (`mov w0, #0; retab`).
			if k.symByName["__ZN23IOSurfaceRootUserClient11clientCloseEv"] == 0 {
				hasLoadVT, hasArg1Zero, hasVCall, hasRetZero, hasBL, ended := false, false, false, false, false, false
				for j := range 24 {
					pc := fn + uint64(j*4)
					if k.mapped[pc/pageSize] == 0 {
						break
					}
					w := k.u32(pc)
					if j > 1 && w == 0xD503237F { // next function's PACIBSP
						break
					}
					if w>>26 == 0x25 { // direct BL
						hasBL = true
						break
					}
					if w == 0xF9400010 { // ldr x16, [x0]
						hasLoadVT = true
					}
					if w == 0x52800001 || w == 0x2A1F03E1 || w == 0xAA1F03E1 { // mov w1/x1, #0
						hasArg1Zero = true
					}
					if w&0xFFFFFC00 == 0xD73F0800 || w&0xFFFFFC1F == 0xD63F0000 { // BLRAA / BLRAB / BLR
						hasVCall = true
					}
					if hasVCall && (w == 0x52800000 || w == 0x2A1F03E0) { // mov w0, #0
						hasRetZero = true
					}
					if w == 0xD65F03C0 || w == 0xD65F0FFF { // RET / RETAB
						ended = true
						break
					}
				}
				if ended && !hasBL && hasLoadVT && hasArg1Zero && hasVCall && hasRetZero {
					k.registerSymbol("__ZN23IOSurfaceRootUserClient11clientCloseEv", fn)
				}
			}
			return true
		})
	}

	// 4. IOSurfaceRoot::newUserClient: the overridden method in __ZTV13IOSurfaceRoot that
	//    allocates IOSurfaceRootUserClient (via ucCls.metaAddr / ucCls.allocFn or `str xzr, [x4]`).
	rootCls := s.classes["IOSurfaceRoot"]
	svcCls := s.classes["IOService"]
	if rootCls != nil && rootCls.classVT != 0 && svcCls != nil && svcCls.classVT != 0 && ucCls != nil {
		s.vtableSlots(rootCls.classVT, 14, 160, func(slot, fn uint64) bool {
			baseFn, ok := s.vtableSlot(svcCls.classVT, slot)
			if !ok {
				baseFn = 0
			}
			if fn < s.iTextStart || fn >= s.iTextEnd || fn == baseFn {
				return true
			}
			var regs [32]uint64
			for j := range 48 {
				pc := fn + uint64(j*4)
				if k.mapped[pc/pageSize] == 0 {
					break
				}
				w := k.u32(pc)
				if j > 1 && w == 0xD503237F {
					break
				}
				rd := w & 0x1F
				switch {
				case w == 0xF900009F: // str xzr, [x4] (*handler = NULL)
					k.registerSymbol("__ZN13IOSurfaceRoot13newUserClientEP4taskPvjPP12IOUserClient", fn)
				case w&0x9F000000 == 0x90000000: // ADRP
					immlo := uint64((w >> 29) & 3)
					immhi := uint64((w >> 5) & 0x7FFFF)
					imm := int64((immhi<<2)|immlo) << 43 >> 43
					regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
				case w&0xFFC00000 == 0x91000000: // ADD imm12
					rn := (w >> 5) & 0x1F
					a := regs[rn] + uint64((w>>10)&0xFFF)
					regs[rd] = a
					if a == ucCls.metaAddr || (k.mapped[a/pageSize] != 0 && k.mapped[(a+7)/pageSize] != 0 && k.u64(a) == ucCls.metaAddr) {
						k.registerSymbol("__ZN13IOSurfaceRoot13newUserClientEP4taskPvjPP12IOUserClient", fn)
					}
				}
				if k.symByName["__ZN13IOSurfaceRoot13newUserClientEP4taskPvjPP12IOUserClient"] != 0 {
					return false
				}
			}
			return true
		})
	}

	// 4b. From IOSurfaceRoot::newUserClient -> IOSurfaceRootUserClient::initWithTask (1st `mov x17, #voff`),
	//     IOService::attach (2nd `mov x17, #voff`), _task_reference_external, IOUserClient::copyClientEntitlement,
	//     and IOMemoryDescriptor::createMappingInTask.
	if newUC := k.symByName["__ZN13IOSurfaceRoot13newUserClientEP4taskPvjPP12IOUserClient"]; newUC != 0 && ucCls != nil && ucCls.classVT != 0 {
		var initTask uint64
		for j := range 80 {
			pc := newUC + uint64(j*4)
			w := k.u32(pc)
			if j > 1 && w == 0xD503237F {
				break
			}
			if w&0xFFE0001F == 0xD2800011 && k.u32(pc+4) == 0x8B110210 {
				voff := uint64((w >> 5) & 0xFFFF)
				if voff >= 0x80 && voff%8 == 0 {
					slot := voff/8 + 2
					if initTask == 0 {
						initTask = k.u64(ucCls.classVT + slot*8)
					} else if svcCls != nil && svcCls.classVT != 0 && k.symByName["__ZN9IOService6attachEPS_"] == 0 {
						k.registerSymbol("__ZN9IOService6attachEPS_", k.u64(svcCls.classVT+slot*8))
						break
					}
				}
			}
		}
		if initTask >= s.iTextStart && initTask < s.iTextEnd {
			for _, b := range s.scanFuncBLs(initTask, 200) {
				if b.dst >= s.kTextStart && b.dst < s.kTextEnd {
					if k.symByName["_task_reference_external"] == 0 {
						k.registerSymbol("_task_reference_external", b.dst)
					} else if b.pc >= initTask+8 && k.u32(b.pc-8) == 0xD2800004 && k.u32(b.pc-4) == 0xD2800005 {
						// `mov x4, #0; mov x5, #0; bl IOMemoryDescriptor::createMappingInTask`
						k.registerSymbol("__ZN18IOMemoryDescriptor19createMappingInTaskEP4taskyjyy", b.dst)
					} else if k.u32(b.pc+12) == 0x52800020 { // str x0, [...]; cbz x0, ...; mov w0, #1 -> IORWLockAlloc
						// Read tailBranchTarget BEFORE patching b.dst with BRK!
						tail := k.tailBranchTarget(b.dst, 8)
						k.patchAddr(b.dst, "_IORWLockAlloc_stripped", kpiLockAlloc)
						if tail >= s.kTextStart && tail < s.kTextEnd {
							k.patchAddr(tail, "_lck_rw_alloc_init_stripped", kpiLockAlloc)
						}
					} else if b.pc >= initTask+4 && k.u32(b.pc-4) == 0x52800222 { // mov w2, #0x11 -> _os_log_internal
						k.patchAddr(b.dst, "_os_log_internal_stripped", func(k *kextHost) {
							if k.auditHits != nil {
								fmt.Fprintf(os.Stderr, "  kext os_log: %q\n", k.cstr(k.x(3)))
							}
							k.setX(0, 0)
						})
					}
				} else if b.dst >= s.iTextStart && b.dst < s.iTextEnd && k.symByName["__ZN12IOUserClient21copyClientEntitlementEP4taskPKc"] == 0 {
					// Entitlement check helper calls IOUserClient::copyClientEntitlement as its first external BL.
					for _, hb := range s.scanFuncBLs(b.dst, 24) {
						if hb.dst >= s.kTextStart && hb.dst < s.kTextEnd {
							k.registerSymbol("__ZN12IOUserClient21copyClientEntitlementEP4taskPKc", hb.dst)
							break
						}
					}
				}
			}
		}
		// Discover _task_deallocate_external from IOSurfaceRootUserClient::free() (in the immediate
		// neighborhood of _task_reference_external).
		if taskRef := k.symByName["_task_reference_external"]; taskRef != 0 && s.freeSlot != 0 {
			if ucFree := k.u64(ucCls.classVT + s.freeSlot*8); ucFree >= s.iTextStart && ucFree < s.iTextEnd {
				for _, b := range s.scanFuncBLs(ucFree, 128) {
					diff := int64(b.dst) - int64(taskRef)
					if b.dst != taskRef && diff > -0x400 && diff < 0x400 {
						k.registerSymbol("_task_deallocate_external", b.dst)
						break
					}
				}
			}
		}
	}

	// 4c. IOUserClient::copyPortNameForObjectInTask & IOUserClient::copyObjectForPortNameInTask:
	//     In IOUserClient.cpp (near copyClientEntitlement), copyPortNameForObjectInTask is the
	//     tiny wrapper: `mov x19, x2; mov w2, #<IKOT_UEXT_OBJECT>; bl ...; str w0, [x19]; mov w0, #0`.
	//     Immediately following it in IOUserClient.cpp are both overloads of copyObjectForPortNameInTask
	//     (OSObject** and OSSharedPtr<OSObject>&), each passing that exact same IKOT constant in w1
	//     (`mov w1, #ikot; bl ...`).
	var portNameFn, ikotUext uint64
	if anchor := k.symByName["__ZN12IOUserClient21copyClientEntitlementEP4taskPKc"]; anchor != 0 {
		lo := max(s.kTextStart, anchor-0x2000)
		hi := min(s.kTextEnd, anchor+0x4000)
		for p := lo; p+16 < hi; p += 4 {
			if k.u32(p) == 0xAA0203F3 && k.u32(p+4)&0xFFE0001F == 0x52800002 &&
				k.u32(p+8)>>26 == 0x25 && k.u32(p+12) == 0xB9000260 && k.u32(p+16) == 0x52800000 {
				if fn := s.funcEntryOf(s.kFuncs, s.kCallers, p); fn != 0 {
					portNameFn = fn
					ikotUext = uint64((k.u32(p+4) >> 5) & 0xFFFF)
					k.registerSymbol("__ZN12IOUserClient27copyPortNameForObjectInTaskEP4taskP8OSObjectPj", fn)
					break
				}
			}
		}
	}
	if portNameFn != 0 && ikotUext != 0 {
		movW1Ikot := uint32(0x52800001 | (ikotUext << 5))
		hi := min(s.kTextEnd, portNameFn+0x400)
		seen := map[uint64]bool{portNameFn: true}
		for q := portNameFn + 0x10; q+4 < hi; q += 4 {
			if k.u32(q) == movW1Ikot && k.u32(q+4)>>26 == 0x25 {
				fn := s.funcEntryOf(s.kFuncs, s.kCallers, q)
				if fn == 0 || seen[fn] {
					continue
				}
				seen[fn] = true
				if k.symByName["__ZN12IOUserClient27copyObjectForPortNameInTaskEP4taskjR11OSSharedPtrI8OSObjectE"] == 0 {
					k.registerSymbol("__ZN12IOUserClient27copyObjectForPortNameInTaskEP4taskjR11OSSharedPtrI8OSObjectE", fn)
				} else {
					k.patchAddr(fn, "__ZN12IOUserClient27copyObjectForPortNameInTaskEP4taskjPP8OSObject", kpiCopyObjectForPortNameInTask)
				}
			}
		}
	}

	// 4d. The log function and IOMemoryDescriptor::setContext(OSObject*) right after
	//     "IOSurface warning: buffer allocation failed." in IOSurface::init.
	var allocFailStrs []string
	for str := range s.iStrXrefs {
		if strings.Contains(str, "IOSurface warning: buffer allocation failed.") {
			allocFailStrs = append(allocFailStrs, str)
		}
	}
	slices.Sort(allocFailStrs)
	for _, str := range allocFailStrs {
		for _, pc := range s.iStrXrefs[str] {
			var seenLog bool
			for j := uint64(1); j <= 20; j++ {
				cur := pc + j*4
				if w := k.u32(cur); w>>26 == 0x25 {
					imm := int32(w&0x03ffffff) << 6 >> 6
					dst := s.followStub(uint64(int64(cur) + int64(imm)*4))
					if dst >= s.kTextStart && dst < s.kTextEnd {
						if !seenLog {
							seenLog = true
							// Whichever of the kernel's functions that log IOSurface warns by:
							// IOLog on macOS 15.6.1 and 27.2.1, by their symbols.
							k.registerSymbol("_IOSurface_warning_log", dst)
						} else {
							k.registerSymbol("__ZN18IOMemoryDescriptor10setContextEP8OSObject", dst)
							break
						}
					}
				}
			}
		}
	}

	// 4e. _proc_self / _proc_pid / _proc_rele / _proc_selfname in IOSurface (iOS 18 style):
	//     - `mov w8, #-1; str w8, [xn, #off]; bl proc_self; cbz x0, ...; mov x20, x0; bl proc_pid; str w0, [xn, #off]; mov x0, x20; bl proc_rele`
	//     - `mov w1, #0x40; bl proc_selfname` (verified by `cmp w?, #0x21` = MAXCOMLEN+1 inside proc_selfname).
	if sec := s.iosurf.Section("__TEXT_EXEC", "__text"); sec != nil && sec.Size > 36 {
		code := s.kc[uint64(sec.Offset) : uint64(sec.Offset)+sec.Size]
		blAt := func(o uint64, w uint32) uint64 {
			pc := s.iTextStart + o
			imm := int32(w&0x03ffffff) << 6 >> 6
			return s.followStub(uint64(int64(pc) + int64(imm)*4))
		}
		for off := uint64(0); off+36 <= uint64(len(code)); off += 4 {
			w0 := le.Uint32(code[off:])
			if w0 == 0x12800008 && k.symByName["_proc_self"] == 0 { // mov w8, #-1
				w1 := le.Uint32(code[off+4:])
				w2 := le.Uint32(code[off+8:])
				w3 := le.Uint32(code[off+12:])
				w5 := le.Uint32(code[off+20:])
				w6 := le.Uint32(code[off+24:])
				w8 := le.Uint32(code[off+32:])
				if w1&0xFFC0001F == 0xB9000008 && w2>>26 == 0x25 && w3&0xFF00001F == 0xB4000000 &&
					w5>>26 == 0x25 && (w6^w1) == 0x08 && w8>>26 == 0x25 {
					k.registerSymbol("_proc_self", blAt(off+8, w2))
					k.registerSymbol("_proc_pid", blAt(off+20, w5))
					k.registerSymbol("_proc_rele", blAt(off+32, w8))
				}
			} else if w0 == 0x52800801 && k.symByName["_proc_selfname"] == 0 { // mov w1, #0x40
				w1 := le.Uint32(code[off+4:])
				if w1>>26 == 0x25 {
					dst := blAt(off+4, w1)
					if dst >= s.kTextStart && dst < s.kTextEnd {
						for c := range 24 {
							if k.u32(dst+uint64(c*4))&0xFFFFFC1F == 0x7100841F { // cmp w?, #0x21 (MAXCOMLEN+1)
								k.registerSymbol("_proc_selfname", dst)
								break
							}
						}
					}
				}
			}
		}
	}

	// 5. IOSurfaceRoot::init(OSDictionary*):
	//    Contains 4 consecutive BLs to _IOLockAlloc, 2 consecutive BLs to _sysctl_register_oid
	//    (which calls _lck_rw_lock_exclusive and _lck_rw_done), and a final BL to _IORWLockAlloc.
	if surfInit := k.symByName["__ZN13IOSurfaceRoot4initEP12OSDictionary"]; surfInit != 0 {
		bls := s.scanFuncBLs(surfInit, 128)
		// Count consecutive runs of external BLs in IOSurfaceRoot::init.
		counts := map[uint64]int{}
		for _, b := range bls {
			if b.dst >= s.kTextStart && b.dst < s.kTextEnd {
				counts[b.dst]++
			}
		}
		for i, b := range bls {
			if b.dst < s.kTextStart || b.dst >= s.kTextEnd {
				continue
			}
			// 3+ calls to the same unpatched kernel function -> _IOLockAlloc
			if counts[b.dst] >= 3 && k.symByName["_IOLockAlloc"] == 0 {
				k.registerSymbol("_IOLockAlloc", b.dst)
			}
			// 2 consecutive calls to the same kernel function (not IOLockAlloc) -> _sysctl_register_oid
			if i+1 < len(bls) && bls[i+1].dst == b.dst && b.dst != k.symByName["_IOLockAlloc"] && k.symByName["_sysctl_register_oid"] == 0 {
				k.registerSymbol("_sysctl_register_oid", b.dst)
				// Inside _sysctl_register_oid: the BL before `cmp w0, #2` is _lck_rw_done,
				// and the first external BL before it (taking the same x20 lock) is _lck_rw_lock_exclusive!
				sbls := s.scanFuncBLs(b.dst, 96)
				for j, sb := range sbls {
					if k.u32(sb.pc+4) == 0x7100081F { // cmp w0, #0x2 (LCK_RW_TYPE_EXCLUSIVE)
						k.registerSymbol("_lck_rw_done", sb.dst)
						if j >= 2 {
							k.registerSymbol("_lck_rw_lock_exclusive", sbls[j-2].dst)
						}
						break
					}
				}
			}
		}
		// Resolve _lck_rw_lock_shared after _lck_rw_lock_exclusive is registered so the guard
		// excludes _lck_rw_lock_exclusive rather than aliasing it.
		for _, fn := range s.findStrFuncs(s.kStrXrefs, s.kFuncs, s.kCallers, "Taking non-sleepable RW lock") {
			if fn != k.symByName["_lck_rw_lock_exclusive"] && k.symByName["_lck_rw_lock_shared"] == 0 {
				k.registerSymbol("_lck_rw_lock_shared", fn)
			}
		}
		// Last external BL in IOSurfaceRoot::init is _mach_continuous_time (contains `mrs x?, S3_4_C15_C10_6`).
		for i := len(bls) - 1; i >= 0; i-- {
			dst := bls[i].dst
			if dst >= s.kTextStart && dst < s.kTextEnd {
				for j := range 12 {
					if k.u32(dst+uint64(j*4))&0xFFFFFFE0 == 0xD53CFAC0 {
						k.registerSymbol("_mach_continuous_time", dst)
						break
					}
				}
				if k.symByName["_mach_continuous_time"] != 0 {
					break
				}
			}
		}
	}

	// 6. OSDictionary::initWithCapacity(uint32_t) from __ZTV12OSDictionary (used by newOSDictionary).
	if dictCls := s.classes["OSDictionary"]; dictCls != nil && dictCls.classVT != 0 {
		// In __ZTV12OSDictionary, initWithCapacity(unsigned int) is the method that takes (this, w1=capacity)
		// and allocates the dictionary array (contains `cmp w1, #0` / calls OSCollection::init).
		// Even simpler: find the method right after OSCollection's methods where IOSurface or IORegistryEntry::initialize calls OSDictionary::withCapacity!
		if regInit := k.symByName["__ZN15IORegistryEntry10initializeEv"]; regInit != 0 {
			for _, b := range s.scanFuncBLs(regInit, 64) {
				// OSDictionary::withCapacity calls OSDictionary::MetaClass::alloc!
				for _, b2 := range s.scanFuncBLs(b.dst, 20) {
					if b2.dst == dictCls.allocFn {
						k.registerSymbol("__ZN12OSDictionary12withCapacityEj", b.dst)
						break
					}
				}
				if k.symByName["__ZN12OSDictionary12withCapacityEj"] != 0 {
					break
				}
			}
		}
	}

	// 7. IOUserClient::getTargetAndTrapForIndex(IOService**, uint32_t) from __ZTV12IOUserClient:
	//    Unique tiny method containing `mov x19, x1` (0xAA0103F3), a `blraa`, `cbz x0`, `ldr x8, [x0]`, `str x8, [x19]`.
	if ucBase != nil && ucBase.classVT != 0 {
		s.vtableSlots(ucBase.classVT, 40, 160, func(_, fn uint64) bool {
			if fn < s.kTextStart || fn >= s.kTextEnd {
				return true
			}
			hasMov19, hasStr19 := false, false
			for i := range 24 {
				pc := fn + uint64(i*4)
				if k.mapped[pc/pageSize] == 0 {
					break
				}
				w := k.u32(pc)
				if w == 0xD65F03C0 || w == 0xD65F0FFF {
					break
				}
				if w == 0xAA0103F3 { // mov x19, x1
					hasMov19 = true
				}
				if i > 0 && w == 0xF9000268 && k.u32(fn+uint64((i-1)*4)) == 0xF9400008 { // ldr x8, [x0]; str x8, [x19]
					hasStr19 = true
				}
			}
			if hasMov19 && hasStr19 {
				k.registerSymbol("__ZN12IOUserClient24getTargetAndTrapForIndexEPP9IOServicej", fn)
				return false
			}
			return true
		})
	}

	// 8. Static factory methods via gMetaClass xrefs in com.apple.kernel:
	//    - IOBufferMemoryDescriptor::initTaskWithPhysicalMask + MD/Map virtual methods
	//    - IOWorkLoop::workLoop(), IOCommandGate::commandGate(OSObject*, Action)
	s.resolveMetaFactories()

	// 9. IOService::registerService, thread_call_allocate/enter, and IOWorkLoop::addEventSource
	//    from IOSurfaceRoot::start.
	if surfStart != 0 && svcCls != nil && svcCls.classVT != 0 {
		svcVSet := map[uint64]bool{}
		s.vtableSlots(svcCls.classVT, 14, 160, func(_, fn uint64) bool {
			if fn >= s.kTextStart && fn < s.kTextEnd {
				svcVSet[fn] = true
			}
			return true
		})
		// Check external BLs in IOSurfaceRoot::start:
		// - registerService is in IOService's vtable (and NOT IOService::start).
		// - thread_call_allocate is preceded by `pacia x16, x17; mov x0, x16` (0xDAC10230, 0xAA1003E0),
		//   and the immediately following BL (2 insns later) is thread_call_enter!
		s.workLoopFactory(surfStart)
		sbls := s.scanFuncBLs(surfStart, 500)
		for i, b := range sbls {
			if b.dst == k.symByName["__ZN9IOService5startEPS_"] {
				continue
			}
			if svcVSet[b.dst] {
				// Could be registerService or setProperty — registerService takes (this, 0).
				// Check if preceding insns set w1 = 0 (`mov w1, #0` = 0x52800001 or `mov x1, xzr`).
				prev := k.u32(b.pc - 4)
				prev2 := k.u32(b.pc - 8)
				if prev == 0x52800001 || prev2 == 0x52800001 || prev == 0xAA1F03E1 || prev2 == 0xAA1F03E1 || prev == 0x2A1F03E1 || prev2 == 0x2A1F03E1 {
					k.registerSymbol("__ZN9IOService15registerServiceEj", b.dst)
				}
			}
			if b.pc >= surfStart+16 && k.u32(b.pc-16) == 0xDAC10230 && k.u32(b.pc-12) == 0xAA1003E0 { // pacia x16, x17; mov x0, x16
				if k.symByName["_thread_call_allocate"] == 0 {
					k.registerSymbol("_thread_call_allocate", b.dst)
				} else if b.dst != k.symByName["_thread_call_allocate"] && k.symByName["_thread_call_allocate_with_priority"] == 0 {
					k.registerSymbol("_thread_call_allocate_with_priority", b.dst)
				}
				if i+1 < len(sbls) && sbls[i+1].pc-b.pc <= 12 && k.symByName["_thread_call_enter"] == 0 {
					k.registerSymbol("_thread_call_enter", sbls[i+1].dst)
				}
				s.clocksOf(s.addressIn(16, b.pc-16))
			}
			// Right after IOCommandGate::commandGate in IOSurfaceRoot::start, workLoop->addEventSource
			// is called twice in a row with the same vtable offset `ldr x8, [x16, #simm]!`.
			if b.dst == k.symByName["__ZN13IOCommandGate11commandGateEP8OSObjectPFiS1_PvS2_S2_S2_E"] && k.symByName["__ZN10IOWorkLoop14addEventSourceEP13IOEventSource"] == 0 {
				if wlCls := s.classes["IOWorkLoop"]; wlCls != nil && wlCls.classVT != 0 {
					var prevOff uint64
					for j := uint64(1); j <= 80; j++ {
						w := k.u32(b.pc + j*4)
						far := w&0xFFE0001F == 0xD2800011 && k.u32(b.pc+j*4+4) == 0x8B110210 // mov x17, #imm; add x16, x16, x17: a slot too far for the other
						if w&0xFFE00FFF == 0xF8400E08 || far {                               // ldr x8, [x16, #simm9]!
							simm := uint64((w >> 12) & 0x1FF)
							if far {
								simm = uint64(w >> 5 & 0xFFFF)
							}
							if simm >= 0x80 && simm%8 == 0 {
								if simm == prevOff {
									slot := simm/8 + 2
									k.registerSymbol("__ZN10IOWorkLoop14addEventSourceEP13IOEventSource", k.u64(wlCls.classVT+slot*8))
									break
								}
								prevOff = simm
							}
						}
					}
				}
			}
		}
	}

	// 9. OSData::getLength & OSData::getBytesNoCopy from __ZTV6OSData.
	if dataCls := s.classes["OSData"]; dataCls != nil && dataCls.classVT != 0 {
		s.vtableSlots(dataCls.classVT, 14, 40, func(_, fn uint64) bool {
			if fn < s.kTextStart || fn >= s.kTextEnd || k.mapped[fn/pageSize] == 0 || k.mapped[(fn+4)/pageSize] == 0 {
				return true
			}
			w0, w1 := k.u32(fn), k.u32(fn+4)
			// getLength(): `ldr w0, [x0, #0x10]; ret` (0xB9401000, 0xD65F03C0)
			if w0 == 0xB9401000 && w1 == 0xD65F03C0 {
				k.registerSymbol("__ZNK6OSData9getLengthEv", fn)
			}
			// getBytesNoCopy(): loads `this->data` at [x0, #0x18] (after checking length or PAC-authing)
			if (w0 == 0xB9401008 || w0 == 0xF9400C00) && k.symByName["__ZNK6OSData14getBytesNoCopyEv"] == 0 {
				// Verify it's a small getter (<= 16 insns)
				for i := range 16 {
					pc := fn + uint64(i*4)
					if k.mapped[pc/pageSize] == 0 {
						break
					}
					if k.u32(pc) == 0xD65F03C0 {
						k.registerSymbol("__ZNK6OSData14getBytesNoCopyEv", fn)
						break
					}
				}
			}
			return true
		})
	}
}

func (s *strippedIdx) resolveMetaFactories() {
	k := s.k
	want := map[uint64]string{}
	for _, name := range []string{"IOBufferMemoryDescriptor", "IOWorkLoop", "IOCommandGate"} {
		if cls := s.classes[name]; cls != nil && cls.metaAddr != 0 {
			want[cls.metaAddr] = name
		}
	}
	if len(want) == 0 {
		return
	}
	textSec := s.kern.Section("__TEXT_EXEC", "__text")
	code := s.kc[uint64(textSec.Offset) : uint64(textSec.Offset)+textSec.Size]
	xrefs := map[string][]uint64{}
	var regs [32]uint64
	for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
		w := le.Uint32(code[off:])
		pc := s.kTextStart + off
		rd := w & 0x1F
		switch {
		case w&0x9F000000 == 0x90000000: // ADRP
			immlo := uint64((w >> 29) & 3)
			immhi := uint64((w >> 5) & 0x7FFFF)
			imm := int64((immhi<<2)|immlo) << 43 >> 43
			regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
		case w&0xFFC00000 == 0x91000000: // ADD imm12
			rn := (w >> 5) & 0x1F
			addr := regs[rn] + uint64((w>>10)&0xFFF)
			regs[rd] = addr
			if name, ok := want[addr]; ok && rd == 0 {
				xrefs[name] = append(xrefs[name], pc)
			}
		}
	}

	// IOBufferMemoryDescriptor::initTaskWithPhysicalMask + withOptions:
	// Every static factory referencing IOBufferMemoryDescriptor::gMetaClass calls MetaClass::alloc()
	// and then loads a vtable offset via `mov x17, #off; add x16, x16, x17; ldr x?, [x16]; ... blraa`
	// to invoke initTaskWithPhysicalMask!
	var bmdInitPatched bool
	if bmdCls := s.classes["IOBufferMemoryDescriptor"]; bmdCls != nil && bmdCls.classVT != 0 {
		for _, pc := range xrefs["IOBufferMemoryDescriptor"] {
			fn := s.funcEntryOf(s.kFuncs, s.kCallers, pc)
			var sawKernelTaskLDR bool
			var regs [32]uint64
			for j := uint64(1); j <= 36; j++ {
				cur := pc + j*4
				w := k.u32(cur)
				if w == 0xD65F03C0 || w == 0xD65F0FFF {
					break
				}
				rd := w & 0x1F
				if w&0x9F000000 == 0x90000000 { // ADRP
					immlo := uint64((w >> 29) & 3)
					immhi := uint64((w >> 5) & 0x7FFFF)
					imm := int64((immhi<<2)|immlo) << 43 >> 43
					regs[rd] = (cur &^ 0xFFF) + uint64(imm<<12)
				}
				// `ldr x1, [x?, #imm]` loads _kernel_task in withOptions(options, capacity, alignment).
				if w&0xFFC0001F == 0xF9400001 {
					sawKernelTaskLDR = true
					rn := (w >> 5) & 0x1F
					if regs[rn] != 0 && k.symByName["_kernel_task"] == 0 {
						k.registerSymbol("_kernel_task", regs[rn]+uint64((w>>10)&0xFFF)*8)
					}
				}
				// `ldr x4, [x?, #imm]` loads _page_size in IOBufferMemoryDescriptor::inTaskWithOptions.
				if w&0xFFC0001F == 0xF9400004 {
					rn := (w >> 5) & 0x1F
					if regs[rn] != 0 && k.symByName["_page_size"] == 0 {
						k.registerSymbol("_page_size", regs[rn]+uint64((w>>10)&0xFFF)*8)
					}
				}
				// mov x17, #imm16 (0xD2800011 | imm<<5) followed by `add x16, x16, x17` (0x8B110210)
				if !bmdInitPatched && w&0xFFE0001F == 0xD2800011 && k.u32(cur+4) == 0x8B110210 {
					voff := uint64((w >> 5) & 0xFFFF)
					if voff >= 0x80 && voff%8 == 0 {
						slot := voff/8 + 2
						initFn := k.u64(bmdCls.classVT + slot*8)
						if initFn >= s.kTextStart && initFn < s.kTextEnd {
							k.patchAddr(initFn, "__ZN24IOBufferMemoryDescriptor23initTaskWithPhysicalMaskEP4taskjyy", kpiBufferMDInitTaskWithPhysicalMask)
							bmdInitPatched = true
						}
					}
				}
			}
			// Look for IOSurface callers of any IOBufferMemoryDescriptor::withOptions factory to extract
			// setOwnership, IOMemoryDescriptor::prepare, IOMemoryDescriptor::map, createMappingInTask,
			// and IOMemoryMap::getVirtualAddress structurally!
			if sawKernelTaskLDR && fn != 0 {
				for _, callPC := range s.iCallers[fn] {
					s.resolveMDMethodsFromCaller(callPC)
					if k.symByName["__ZN11IOMemoryMap17getVirtualAddressEv"] != 0 {
						break
					}
				}
			}
		}
	}

	// IOWorkLoop::workLoop() is found from IOSurfaceRoot::start, which calls it (see
	// workLoopFactory): what was taken for it here, a small function that names IOWorkLoop's
	// meta class and keeps no argument, is the one that makes the meta class as the kernel starts.

	// IOCommandGate::commandGate(OSObject*, Action): tiny function referencing IOCommandGate::gMetaClass
	// that saves both x0 and x1 before ADRP.
	for _, pc := range xrefs["IOCommandGate"] {
		fn := s.funcEntryOf(s.kFuncs, s.kCallers, pc)
		if fn == 0 || pc-fn > 40 {
			continue
		}
		savesX0, savesX1 := false, false
		for p := fn; p < pc; p += 4 {
			w := k.u32(p)
			if w&0xFFE0FFE0 == 0xAA0003E0 {
				rm := (w >> 16) & 0x1F
				if rm == 0 {
					savesX0 = true
				}
				if rm == 1 {
					savesX1 = true
				}
			}
		}
		// It hands the two on to the gate's init(owner, action) as they came, which a method that
		// makes a gate of its own (IOCommandPool::initWithWorkLoop) does not.
		inits := s.argsAtCalls(fn, func(from *[32]int) string {
			if from[1] == 0 && from[2] == 1 {
				return "init"
			}
			return ""
		})
		if savesX0 && savesX1 && inits != "" {
			k.registerSymbol("__ZN13IOCommandGate11commandGateEP8OSObjectPFiS1_PvS2_S2_S2_E", fn)
			break
		}
	}
}

// resolveMDMethodsFromCaller inspects the IOSurface call sequence right after
// `bl IOBufferMemoryDescriptor::withOptions`:
//
//	setOwnership(kernel_task, 4, 4) -> md->prepare(0) -> map = md->map(1) -> map->getVirtualAddress()
//
// and extracts every vtable slot dynamically from __ZTV24IOBufferMemoryDescriptor /
// __ZTV25IOGeneralMemoryDescriptor / __ZTV11IOMemoryMap.
func (s *strippedIdx) resolveMDMethodsFromCaller(callPC uint64) {
	k := s.k
	bmdCls := s.classes["IOBufferMemoryDescriptor"]
	gmdCls := s.classes["IOGeneralMemoryDescriptor"]
	mmCls := s.classes["IOMemoryMap"]
	if bmdCls == nil || bmdCls.classVT == 0 {
		return
	}
	var gotPrepare, gotMap bool
	for j := uint64(1); j <= 80; j++ {
		pc := callPC + j*4
		w := k.u32(pc)
		if w == 0xD65F03C0 || w == 0xD65F0FFF {
			break
		}
		// setOwnership: BL preceded by `mov w2, #4; mov w3, #4` (0x52800082, 0x52800083).
		if w>>26 == 0x25 && k.u32(pc-4) == 0x52800083 && k.u32(pc-8) == 0x52800082 {
			imm := int32(w&0x03ffffff) << 6 >> 6
			dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
			k.registerSymbol("__ZN25IOGeneralMemoryDescriptor12setOwnershipEP4taskij", dst)
		}
		// Virtual call via `ldr x8, [x16, #simm9]!` (0xF84xxE08) followed shortly by `blraa x8, x16`.
		if w&0xFFE00FFF == 0xF8400E08 {
			simm := uint64((w >> 12) & 0x1FF)
			if simm < 0x40 || simm%8 != 0 {
				continue
			}
			slot := simm/8 + 2
			next1, next2 := k.u32(pc+4), k.u32(pc+8)
			if !gotPrepare && (next1 == 0x52800001 || next2 == 0x52800001) { // mov w1, #0 -> prepare(kIODirectionNone)
				gotPrepare = true
				k.registerSymbol("__ZN25IOGeneralMemoryDescriptor7prepareEj", k.u64(bmdCls.classVT+slot*8))
				k.registerSymbol("__ZN25IOGeneralMemoryDescriptor8completeEj", k.u64(bmdCls.classVT+(slot+1)*8))
				if gmdCls != nil && gmdCls.classVT != 0 {
					k.patchAddr(k.u64(gmdCls.classVT+slot*8), "__ZN25IOGeneralMemoryDescriptor7prepareEj_vt", kpiReturnZero)
					k.patchAddr(k.u64(gmdCls.classVT+(slot+1)*8), "__ZN25IOGeneralMemoryDescriptor8completeEj_vt", kpiReturnZero)
				}
			} else if gotPrepare && !gotMap && (next1 == 0x52800021 || next2 == 0x52800021) { // mov w1, #1 -> map(kIOMapAnywhere)
				gotMap = true
				mapFn := k.u64(bmdCls.classVT + slot*8)
				k.registerSymbol("__ZN18IOMemoryDescriptor3mapEj", mapFn)
				// Inside IOMemoryDescriptor::map(options), the first virtual call (`ldr x0, [x0, #off]; ret`)
				// is IOMemoryDescriptor::getLength()!
				for m := range 32 {
					mp := mapFn + uint64(m*4)
					mw := k.u32(mp)
					if mw == 0xD65F03C0 || mw == 0xD65F0FFF {
						break
					}
					if mw&0xFFE00FFF == 0xF8400E08 {
						if sm := uint64((mw >> 12) & 0x1FF); sm >= 0x40 && sm%8 == 0 {
							getLenFn := k.u64(bmdCls.classVT + (sm/8+2)*8)
							if getLenFn >= s.kTextStart && getLenFn < s.kTextEnd && k.u32(getLenFn+8) == 0xD65F03C0 {
								k.registerSymbol("__ZN25IOGeneralMemoryDescriptor9getLengthEv", getLenFn)
							}
							break
						}
					}
				}
			} else if gotMap && mmCls != nil && mmCls.classVT != 0 && k.symByName["__ZN11IOMemoryMap17getVirtualAddressEv"] == 0 {
				// First virtual call on the returned IOMemoryMap* -> getVirtualAddress().
				k.registerSymbol("__ZN11IOMemoryMap17getVirtualAddressEv", k.u64(mmCls.classVT+slot*8))
				break
			}
		}
	}
}

// ---- Stage 5: Stripped FairPlayIOKit & IOCryptoAcceleratorFamily resolution ----

// resolveStrippedFairPlay structurally resolves the OSMetaClass entries, vtable methods, and
// kernel KPI entry points required to boot and run com.apple.iokit.IOCryptoAcceleratorFamily and
// com.apple.driver.FairPlayIOKit on stripped MH_FILESET kernelcaches (iOS/tvOS/visionOS).
func (k *kextHost) resolveStrippedFairPlay(cryptoFile, fpFile *macho.File) error {
	kern, err := k.kcFile.GetFileSetFileByName("com.apple.kernel")
	if err != nil {
		return fmt.Errorf("stripped FairPlay: com.apple.kernel: %w", err)
	}
	kText := kern.Section("__TEXT_EXEC", "__text")
	cText := cryptoFile.Section("__TEXT_EXEC", "__text")
	fText := fpFile.Section("__TEXT_EXEC", "__text")
	if kText == nil || cText == nil || fText == nil {
		return fmt.Errorf("stripped FairPlay: missing __TEXT_EXEC.__text")
	}

	s := &strippedIdx{
		k:          k,
		kc:         k.kc,
		top:        k.kcFile,
		kern:       kern,
		kTextStart: k.toEL0(kText.Addr),
		kTextEnd:   k.toEL0(kText.Addr) + kText.Size,
		classes:    map[string]*strippedClass{},
	}
	cTextStart, cTextEnd := k.toEL0(cText.Addr), k.toEL0(cText.Addr)+cText.Size
	fTextStart, fTextEnd := k.toEL0(fText.Addr), k.toEL0(fText.Addr)+fText.Size

	inAnyText := func(a uint64) bool {
		return (a >= s.kTextStart && a < s.kTextEnd) || (a >= cTextStart && a < cTextEnd) || (a >= fTextStart && a < fTextEnd)
	}
	type addrRange struct{ lo, hi uint64 }
	var constRanges []addrRange
	for _, sub := range []*macho.File{kern, cryptoFile, fpFile} {
		if sec := sub.Section("__DATA_CONST", "__const"); sec != nil {
			lo := k.toEL0(sec.Addr)
			constRanges = append(constRanges, addrRange{lo, lo + sec.Size})
		}
	}
	inConst := func(a uint64) bool {
		for _, r := range constRanges {
			if a >= r.lo && a < r.hi {
				return true
			}
		}
		return false
	}

	// 1. Decode OSMetaClass registrations and class vtables from __mod_init_func of cryptoFile & fpFile.
	isIdent := func(str string) bool {
		if len(str) < 3 || len(str) > 64 {
			return false
		}
		for i := range len(str) {
			c := str[i]
			ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
			if !ok || (i == 0 && c >= '0' && c <= '9') {
				return false
			}
		}
		return true
	}
	scanModInit := func(sub *macho.File) {
		sec := sub.Section("__DATA_CONST", "__mod_init_func")
		if sec == nil {
			return
		}
		base := k.toEL0(sec.Addr)
		for i := uint64(0); i < sec.Size/8; i++ {
			fn := k.u64(base + i*8)
			if fn == 0 {
				continue
			}
			var regs [32]uint64
			var lastClass *strippedClass
			for j := range 256 {
				pc := fn + uint64(j*4)
				if _, ok := k.mapped[pc/pageSize]; !ok {
					break
				}
				w := k.u32(pc)
				if w == 0xD65F03C0 || w == 0xD65F0FFF {
					break
				}
				rd := w & 0x1F
				switch {
				case w&0x9F000000 == 0x90000000: // ADRP
					immlo := uint64((w >> 29) & 3)
					immhi := uint64((w >> 5) & 0x7FFFF)
					imm := int64((immhi<<2)|immlo) << 43 >> 43
					regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
				case w&0xFFC00000 == 0x91000000: // ADD imm12
					rn := (w >> 5) & 0x1F
					regs[rd] = regs[rn] + uint64((w>>10)&0xFFF)
				case w&0xFFE0FFE0 == 0xAA0003E0: // MOV Xd, Xm
					rm := (w >> 16) & 0x1F
					regs[rd] = regs[rm]
				case w&0xFFC00000 == 0xF9400000: // LDR Xt, [Xn, #imm12*8]
					rn := (w >> 5) & 0x1F
					addr := regs[rn] + uint64((w>>10)&0xFFF)*8
					if _, ok := k.mapped[addr/pageSize]; ok {
						regs[rd] = k.u64(addr)
					}
				case w>>26 == 0x25: // BL
					if regs[1] != 0 && k.mapped[regs[1]/pageSize] != 0 {
						if name := k.cstr(regs[1]); isIdent(name) && regs[0] >= kextImageBase {
							cls := &strippedClass{
								name:      name,
								metaAddr:  regs[0],
								superMeta: regs[2],
							}
							s.classes[name] = cls
							lastClass = cls
						}
					}
					for r := range 8 {
						regs[r] = 0
					}
				case w&0xFFC00000 == 0xF9000000: // STR Xt, [Xn, #imm]
					if lastClass != nil && lastClass.metaVT == 0 {
						rt := w & 0x1F
						if inConst(regs[rt]) {
							lastClass.metaVT = regs[rt] - 16
						}
					}
				}
			}
		}
	}
	scanModInit(cryptoFile)
	scanModInit(fpFile)

	extractClassVT := func(allocFn uint64) (classVT, allocCall uint64) {
		if !inAnyText(allocFn) {
			return 0, 0
		}
		isVtable := func(addr uint64) bool {
			if !inConst(addr) || addr < 16 {
				return false
			}
			if k.u64(addr-16) != 0 || k.u64(addr-8) != 0 {
				return false
			}
			return inAnyText(k.u64(addr))
		}
		scanCtor := func(dst uint64) uint64 {
			var r2 [32]uint64
			var lastVT uint64
			for j := range 64 {
				p2 := dst + uint64(j*4)
				if _, ok := k.mapped[p2/pageSize]; !ok {
					break
				}
				w2 := k.u32(p2)
				if w2 == 0xD65F03C0 || w2 == 0xD65F0FFF {
					break
				}
				d2 := w2 & 0x1F
				if w2&0x9F000000 == 0x90000000 {
					il := uint64((w2 >> 29) & 3)
					ih := uint64((w2 >> 5) & 0x7FFFF)
					im := int64((ih<<2)|il) << 43 >> 43
					r2[d2] = (p2 &^ 0xFFF) + uint64(im<<12)
				} else if w2&0xFFC00000 == 0x91000000 {
					rn2 := (w2 >> 5) & 0x1F
					a2 := r2[rn2] + uint64((w2>>10)&0xFFF)
					r2[d2] = a2
					if isVtable(a2) {
						lastVT = a2 - 16
					}
				}
			}
			return lastVT
		}
		var regs [32]uint64
		var vt, nf uint64
		for i := range 64 {
			pc := allocFn + uint64(i*4)
			if _, ok := k.mapped[pc/pageSize]; !ok {
				break
			}
			w := k.u32(pc)
			if w == 0xD65F03C0 || w == 0xD65F0FFF {
				break
			}
			rd := w & 0x1F
			switch {
			case w&0x9F000000 == 0x90000000:
				immlo := uint64((w >> 29) & 3)
				immhi := uint64((w >> 5) & 0x7FFFF)
				imm := int64((immhi<<2)|immlo) << 43 >> 43
				regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
			case w&0xFFC00000 == 0x91000000:
				rn := (w >> 5) & 0x1F
				addr := regs[rn] + uint64((w>>10)&0xFFF)
				regs[rd] = addr
				if isVtable(addr) {
					vt = addr - 16
				}
			case w>>26 == 0x25: // BL
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
				if nf == 0 {
					nf = dst
				} else if ctorVT := scanCtor(dst); ctorVT != 0 {
					vt = ctorVT
				}
			case w>>26 == 0x05: // B
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
				if nf != 0 {
					if ctorVT := scanCtor(dst); ctorVT != 0 {
						vt = ctorVT
					}
				}
				return vt, nf
			}
		}
		return vt, nf
	}

	var allocSlot uint64
	aesCls := s.classes["IOAESAccelerator"]
	fpCls := s.classes["com_apple_driver_FairPlayIOKit"]
	if aesCls == nil || fpCls == nil || aesCls.metaVT == 0 || fpCls.metaVT == 0 {
		return fmt.Errorf("stripped FairPlay: failed to decode IOAESAccelerator / FairPlayIOKit OSMetaClass")
	}
	s.vtableSlots(aesCls.metaVT, 4, 32, func(slot, f1 uint64) bool {
		f2, ok := s.vtableSlot(fpCls.metaVT, slot)
		if !ok {
			return false
		}
		if f1 == 0 || f2 == 0 || f1 == f2 {
			return true
		}
		vt1, new1 := extractClassVT(f1)
		vt2, new2 := extractClassVT(f2)
		if vt1 != 0 && vt2 != 0 && vt1 != vt2 && new1 != 0 && new1 == new2 {
			allocSlot = slot
			return false
		}
		return true
	})
	if allocSlot == 0 {
		return fmt.Errorf("stripped FairPlay: failed to locate OSMetaClass::alloc slot")
	}
	fpVtableSyms := map[string]string{
		"IOAESAccelerator":                         "__ZTV16IOAESAccelerator",
		"com_apple_driver_FairPlayIOKit":           "__ZTV30com_apple_driver_FairPlayIOKit",
		"com_apple_driver_FairPlayIOKitUserClient": "__ZTV40com_apple_driver_FairPlayIOKitUserClient",
	}
	for name, cls := range s.classes {
		if cls.metaVT == 0 {
			continue
		}
		cls.allocFn = k.u64(cls.metaVT + allocSlot*8)
		cls.classVT, _ = extractClassVT(cls.allocFn)
		k.metaAlloc[name] = kextMetaAlloc{
			metaAddr: cls.metaAddr,
			allocFn:  cls.allocFn,
			classVT:  cls.classVT,
		}
		if sym, ok := fpVtableSyms[name]; ok && cls.classVT != 0 {
			k.registerSymbol(sym, cls.classVT)
		}
	}

	// 2. Patch any __kalloc_type / __kalloc_var wrappers referenced by cryptoFile / fpFile.
	for _, sub := range []*macho.File{cryptoFile, fpFile} {
		s.patchSubKallocSites(sub)
	}

	// 3. Vtable methods on com_apple_driver_FairPlayIOKit, IOService, IOUserClient, OSDictionary, OSString.
	svcVT := k.symByName["__ZTV9IOService"]
	ucVT := k.symByName["__ZTV12IOUserClient"]
	if svcVT != 0 && fpCls.classVT != 0 {
		svcInit := k.symByName["__ZN9IOService4initEP12OSDictionary"]
		svcStart := k.symByName["__ZN9IOService5startEPS_"]
		s.vtableSlots(svcVT, 14, 400, func(slot, entry uint64) bool {
			if svcInit != 0 && entry == svcInit {
				if fn, ok := s.vtableSlot(fpCls.classVT, slot); ok {
					k.registerSymbol("__ZN30com_apple_driver_FairPlayIOKit4initEP12OSDictionary", fn)
				}
			}
			if svcStart != 0 && entry == svcStart {
				if fn, ok := s.vtableSlot(fpCls.classVT, slot); ok {
					k.registerSymbol("__ZN30com_apple_driver_FairPlayIOKit5startEP9IOService", fn)
				}
			}
			return true
		})
	}
	// IOService::newUserClient (5-arg & 4-arg) from IOSurfaceRoot::newUserClient (4-arg) slot.
	if rootVT, newUC4 := k.symByName["__ZTV13IOSurfaceRoot"], k.symByName["__ZN13IOSurfaceRoot13newUserClientEP4taskPvjPP12IOUserClient"]; rootVT != 0 && svcVT != 0 && newUC4 != 0 {
		s.vtableSlots(rootVT, 14, 400, func(slot, entry uint64) bool {
			if entry == newUC4 && slot > 14 {
				if svcUC4, ok := s.vtableSlot(svcVT, slot); ok {
					k.registerSymbol("__ZN9IOService13newUserClientEP4taskPvjPP12IOUserClient", svcUC4)
					if svcUC5, ok := s.vtableSlot(svcVT, slot-1); ok {
						k.registerSymbol("__ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient", svcUC5)
					}
				}
				return false
			}
			return true
		})
	}
	// IOUserClient::externalMethod(6-arg) is the first IOUserClient-introduced virtual slot right
	// after IOService's last vtable entry; IOUserClient::clientClose is at the same slot as
	// IOSurfaceRootUserClient::clientClose. Since IOUserClient is an abstract base class, Stage 1
	// may not have decoded __ZTV12IOUserClient via alloc(); locate it structurally in kern's
	// __DATA_CONST.__const by matching the inherited IOUserClient slots from FairPlayIOKitUserClient.
	if svcVT != 0 {
		var svcEndSlot uint64
		s.vtableSlots(svcVT, 2, 400, func(slot, entry uint64) bool {
			if slot >= 100 && (entry == 0 || entry < s.kTextStart || entry >= s.kTextEnd) {
				svcEndSlot = slot
				return false
			}
			svcEndSlot = slot + 1
			return true
		})
		fpUCCls := s.classes["com_apple_driver_FairPlayIOKitUserClient"]
		if ucVT == 0 && svcEndSlot >= 100 && fpUCCls != nil && fpUCCls.classVT != 0 {
			extFn, okExt := s.vtableSlot(fpUCCls.classVT, svcEndSlot)
			regFn, okReg := s.vtableSlot(fpUCCls.classVT, svcEndSlot+1)
			if okExt && okReg && extFn >= s.kTextStart && extFn < s.kTextEnd && regFn >= s.kTextStart && regFn < s.kTextEnd {
				for _, sec := range s.kern.Sections {
					if sec.Seg != "__DATA_CONST" || sec.Name != "__const" {
						continue
					}
					base := k.toEL0(sec.Addr)
					end := base + sec.Size
					for va := base; va+(svcEndSlot+2)*8 <= end; va += 8 {
						if k.u64(va) == 0 && k.u64(va+8) == 0 &&
							k.u64(va+svcEndSlot*8) == extFn &&
							k.u64(va+(svcEndSlot+1)*8) == regFn {
							ucVT = va
							k.registerSymbol("__ZTV12IOUserClient", ucVT)
							break
						}
					}
					if ucVT != 0 {
						break
					}
				}
			}
		}
		if ucVT != 0 {
			if svcEndSlot >= 100 {
				if extFn, ok := s.vtableSlot(ucVT, svcEndSlot); ok && extFn >= s.kTextStart && extFn < s.kTextEnd {
					k.registerSymbol("__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv", extFn)
				}
			}
			if srUCVT, srClose := k.symByName["__ZTV23IOSurfaceRootUserClient"], k.symByName["__ZN23IOSurfaceRootUserClient11clientCloseEv"]; srUCVT != 0 && srClose != 0 {
				s.vtableSlots(srUCVT, 14, 400, func(slot, entry uint64) bool {
					if entry == srClose {
						if fn, ok := s.vtableSlot(ucVT, slot); ok {
							k.registerSymbol("__ZN12IOUserClient11clientCloseEv", fn)
						}
						return false
					}
					return true
				})
			}
		}
	}

	// OSString::withCString(const char*), OSString::getCStringNoCopy(), OSDictionary::setObject/getObject(const char*, ...).
	s.resolveOSStringAndDictHelpers()

	// 4. Scan cryptoFile and fpFile text for string xrefs and BLs.
	cStrXrefs := map[string][]uint64{}
	cCallers := map[uint64][]uint64{}
	fStrXrefs := map[string][]uint64{}
	fCallers := map[uint64][]uint64{}
	s.scanText(cryptoFile, cTextStart, cTextEnd, cStrXrefs, cCallers)
	s.scanText(fpFile, fTextStart, fTextEnd, fStrXrefs, fCallers)

	funcEntryIn := func(lo, pc uint64) uint64 {
		cur := pc &^ 3
		for step := 0; step < 4096 && cur >= lo; step++ {
			if k.u32(cur) == 0xD503237F { // PACIBSP
				if cur >= lo+4 && k.u32(cur-4) == 0xD503245F { // BTI C
					return cur - 4
				}
				return cur
			}
			if cur < lo+4 {
				break
			}
			cur -= 4
		}
		return 0
	}

	// 5. IOAESAccelerator::performAES (ptr and IOMD overloads).
	// In __ZTV16IOAESAccelerator, the first two slots after IOCryptoAccelerator's vtable end are
	// performAES(ptr) and performAES(IOMD), and slot+4 is performAESQuantum (which logs
	// "subclass is required to implement performAESQuantum"). Cross-check both anchors.
	var performQuantum uint64
	for str, pcs := range cStrXrefs {
		if strings.Contains(str, "subclass is required to implement performAESQuantum") && len(pcs) > 0 {
			performQuantum = funcEntryIn(cTextStart, pcs[0])
			break
		}
	}
	cryptoBaseCls := s.classes["IOCryptoAccelerator"]
	var aesStartSlot uint64
	if cryptoBaseCls != nil && cryptoBaseCls.classVT != 0 {
		s.vtableSlots(cryptoBaseCls.classVT, 14, 400, func(slot, _ uint64) bool {
			aesStartSlot = slot + 1
			return true
		})
	}
	if aesCls.classVT != 0 {
		var performSlot uint64
		if performQuantum != 0 {
			s.vtableSlots(aesCls.classVT, 14, 400, func(slot, entry uint64) bool {
				if entry == performQuantum && slot >= 18 {
					performSlot = slot - 4
					return false
				}
				return true
			})
		}
		if performSlot == 0 && aesStartSlot >= 14 {
			performSlot = aesStartSlot
		}
		if performSlot >= 14 {
			if ptrFn, ok := s.vtableSlot(aesCls.classVT, performSlot); ok && ptrFn >= cTextStart && ptrFn < cTextEnd {
				k.registerSymbol("__ZN16IOAESAccelerator10performAESEPvS0_P4taskyP7IOAESIV14IOAESOperationP12IOAESKeyDataPFvS0_iES0_", ptrFn)
			}
			if iomdFn, ok := s.vtableSlot(aesCls.classVT, performSlot+1); ok && iomdFn >= cTextStart && iomdFn < cTextEnd {
				k.registerSymbol("__ZN16IOAESAccelerator10performAESEP18IOMemoryDescriptorS1_yP7IOAESIV14IOAESOperationP12IOAESKeyDatayyPFvPviES7_", iomdFn)
			}
		}
	}

	// 6. IOService::waitForService, IOBufferMemoryDescriptor::withBytes, and _IOLog / _IOLogv from fpFile call sites.
	if pcs := fStrXrefs["IOAESAccelerator"]; len(pcs) > 0 {
		pc := pcs[0]
		var bls []uint64
		for j := uint64(1); j <= 30 && len(bls) < 2; j++ {
			cur := pc + j*4
			if cur+4 > fTextEnd {
				break
			}
			if w := k.u32(cur); w>>26 == 0x25 {
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := s.followStub(uint64(int64(cur) + int64(imm)*4))
				if dst >= s.kTextStart && dst < s.kTextEnd {
					bls = append(bls, dst)
				}
			}
		}
		if len(bls) >= 2 {
			k.registerSymbol("__ZN9IOService15serviceMatchingEPKcP12OSDictionary", bls[0])
			k.registerSymbol("__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec", bls[1])
		}
	}
	// _IOLog from any FairPlayIOKit error log string xref; _IOLogv is called directly by _IOLog.
	for str, pcs := range fStrXrefs {
		if strings.Contains(str, "[com_apple_driver_FairPlayIOKit::generateSeed] IOService::serviceMatching returned NULL") && len(pcs) > 0 {
			for j := uint64(1); j <= 10; j++ {
				cur := pcs[0] + j*4
				if cur+4 > fTextEnd {
					break
				}
				if w := k.u32(cur); w>>26 == 0x25 {
					imm := int32(w&0x03ffffff) << 6 >> 6
					dst := s.followStub(uint64(int64(cur) + int64(imm)*4))
					if dst >= s.kTextStart && dst < s.kTextEnd {
						k.registerSymbol("_IOLog", dst)
						// _IOLog calls _IOLogv internally (a kernel BL within ±0x400 of _IOLog).
						for _, lb := range s.scanFuncBLs(dst, 64) {
							diff := int64(lb.dst) - int64(dst)
							if lb.dst != dst && diff > -0x400 && diff < 0x400 {
								k.registerSymbol("_IOLogv", lb.dst)
								break
							}
						}
						break
					}
				}
			}
			break
		}
	}

	// Collect all kernel targets imported via fpFile / cryptoFile __auth_got for targeted matching.
	fpGotTargets := map[uint64]bool{}
	for _, sub := range []*macho.File{fpFile, cryptoFile} {
		if sec := sub.Section("__DATA_CONST", "__auth_got"); sec != nil {
			base := k.toEL0(sec.Addr)
			for off := uint64(0); off < sec.Size; off += 8 {
				if dst := k.u64(base + off); dst >= s.kTextStart && dst < s.kTextEnd {
					fpGotTargets[dst] = true
				}
			}
		}
	}

	// 7. _mach_msg_rpc_from_kernel_proper & _mach_msg_destroy_from_kernel_proper via
	//    "mach_msg_rpc_from_kernel" panic string in com.apple.kernel.
	kStrXrefs := map[string][]uint64{}
	kCallers := map[uint64][]uint64{}
	s.scanText(kern, s.kTextStart, s.kTextEnd, kStrXrefs, kCallers)
	var rpcBody uint64
	for str, pcs := range kStrXrefs {
		if strings.Contains(str, "mach_msg_rpc_from_kernel") && len(pcs) > 0 {
			rpcBody = funcEntryIn(s.kTextStart, pcs[0])
			if rpcBody != 0 {
				break
			}
		}
	}
	sortedFPTargets := make([]uint64, 0, len(fpGotTargets))
	for dst := range fpGotTargets {
		sortedFPTargets = append(sortedFPTargets, dst)
	}
	slices.Sort(sortedFPTargets)
	if rpcBody != 0 {
		for _, dst := range sortedFPTargets {
			for j := uint64(0); j < 8 && dst+j*4+4 <= s.kTextEnd; j++ {
				w := k.u32(dst + j*4)
				if w>>26 == 0x05 {
					imm := int32(w&0x03ffffff) << 6 >> 6
					t := uint64(int64(dst+j*4) + int64(imm)*4)
					if t == rpcBody || t == rpcBody+4 {
						k.registerSymbol("_mach_msg_rpc_from_kernel_proper", dst)
						break
					}
				}
			}
			if k.symByName["_mach_msg_rpc_from_kernel_proper"] != 0 {
				break
			}
		}
	}
	if rpcProper := k.symByName["_mach_msg_rpc_from_kernel_proper"]; rpcProper != 0 {
		// _mach_msg_destroy_from_kernel_proper sits immediately after _mach_msg_rpc_from_kernel_proper in ipc_kmsg.c.
		for _, dst := range sortedFPTargets {
			if dst > rpcProper && dst-rpcProper <= 0x200 && dst+8 <= s.kTextEnd {
				// mach_msg_destroy_from_kernel_proper has PACIBSP prologue (unlike tiny mig_* stubs).
				if k.u32(dst) == 0xD503237F || (k.u32(dst) == 0xD503245F && k.u32(dst+4) == 0xD503237F) {
					k.registerSymbol("_mach_msg_destroy_from_kernel_proper", dst)
					break
				}
			}
		}
	}

	// 8. _vm_map_copyout, _vm_map_copyin, _microuptime, _clock_interval_to_deadline,
	//    IOBufferMemoryDescriptor::withBytes, _IOMallocData_external, _IOFreeData, _IOLockFree, _IORWLockFree.
	s.resolveFairPlayGotTargets(fpGotTargets)

	if k.auditHits != nil {
		fmt.Fprintf(os.Stderr, "stripped FairPlay resolver: aesVT=%#x fpVT=%#x ucVT=%#x waitForSvc=%#x performIOMD=%#x performPtr=%#x rpc=%#x newUC5=%#x ext=%#x strWith=%#x strGet=%#x dictSet=%#x dictGet=%#x\n",
			k.symByName["__ZTV16IOAESAccelerator"],
			k.symByName["__ZTV30com_apple_driver_FairPlayIOKit"],
			k.symByName["__ZTV40com_apple_driver_FairPlayIOKitUserClient"],
			k.symByName["__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec"],
			k.symByName["__ZN16IOAESAccelerator10performAESEP18IOMemoryDescriptorS1_yP7IOAESIV14IOAESOperationP12IOAESKeyDatayyPFvPviES7_"],
			k.symByName["__ZN16IOAESAccelerator10performAESEPvS0_P4taskyP7IOAESIV14IOAESOperationP12IOAESKeyDataPFvS0_iES0_"],
			k.symByName["_mach_msg_rpc_from_kernel_proper"],
			k.symByName["__ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient"],
			k.symByName["__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv"],
			k.symByName["__ZN8OSString11withCStringEPKc"],
			k.symByName["__ZNK8OSString16getCStringNoCopyEv"],
			k.symByName["__ZN12OSDictionary9setObjectEPKcPK15OSMetaClassBase"],
			k.symByName["__ZNK12OSDictionary9getObjectEPKc"])
	}
	return nil
}

// patchSubKallocSites scans sub's __TEXT_EXEC.__text for calls referencing __DATA_CONST.__kalloc_type
// or __kalloc_var and patches any newly encountered kernel alloc/free wrappers.
func (s *strippedIdx) patchSubKallocSites(sub *macho.File) {
	k := s.k
	textSec := sub.Section("__TEXT_EXEC", "__text")
	if textSec == nil {
		return
	}
	type secRange struct{ lo, hi uint64 }
	var ktRange, kvRange secRange
	if sec := sub.Section("__DATA_CONST", "__kalloc_type"); sec != nil {
		ktRange = secRange{k.toEL0(sec.Addr), k.toEL0(sec.Addr) + sec.Size}
	}
	if sec := sub.Section("__DATA_CONST", "__kalloc_var"); sec != nil {
		kvRange = secRange{k.toEL0(sec.Addr), k.toEL0(sec.Addr) + sec.Size}
	}
	if ktRange.lo == 0 && kvRange.lo == 0 {
		return
	}
	textStart := k.toEL0(textSec.Addr)
	code := k.read(textStart, textSec.Size)
	var regs [32]uint64
	var immX1 [32]bool
	ktAlloc, ktFree, kvAlloc, kvFree := map[uint64]int{}, map[uint64]int{}, map[uint64]int{}, map[uint64]int{}
	for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
		w := le.Uint32(code[off:])
		pc := textStart + off
		rd := w & 0x1F
		switch {
		case w == 0xD503237F || w == 0xD65F03C0 || w == 0xD65F0FFF:
			regs = [32]uint64{}
			immX1 = [32]bool{}
		case w&0x9F000000 == 0x90000000:
			immlo := uint64((w >> 29) & 3)
			immhi := uint64((w >> 5) & 0x7FFFF)
			imm := int64((immhi<<2)|immlo) << 43 >> 43
			regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
			immX1[rd] = false
		case w&0xFFC00000 == 0x91000000:
			rn := (w >> 5) & 0x1F
			regs[rd] = regs[rn] + uint64((w>>10)&0xFFF)
			immX1[rd] = false
		case w&0x7F800000 == 0x52800000:
			regs[rd] = uint64((w >> 5) & 0xFFFF)
			immX1[rd] = true
		case w&0x7F8003E0 == 0x320003E0:
			immX1[rd] = true
		case w&0xFFE0FFE0 == 0xAA0003E0, w&0xFFE0FFE0 == 0x2A0003E0:
			rm := (w >> 16) & 0x1F
			if rm == 31 {
				regs[rd] = 0
				immX1[rd] = true
			} else {
				regs[rd] = regs[rm]
				immX1[rd] = immX1[rm]
			}
		case w>>26 == 0x25:
			imm := int32(w&0x03ffffff) << 6 >> 6
			dst := s.followStub(uint64(int64(pc) + int64(imm)*4))
			if dst >= s.kTextStart && dst < s.kTextEnd {
				x0 := regs[0]
				nextW := uint32(0)
				if off+8 <= uint64(len(code)) {
					nextW = le.Uint32(code[off+4:])
				}
				usesRet := nextW&0xFF00001F == 0xB4000000 || nextW&0xFF00001F == 0xB5000000 ||
					(nextW&0xFFE0FFE0 == 0xAA0003E0 && (nextW>>16)&0x1F == 0) ||
					(nextW&0xFFC0001F == 0xF9000000)
				if x0 >= ktRange.lo && x0 < ktRange.hi {
					if immX1[1] || usesRet {
						ktAlloc[dst]++
					} else {
						ktFree[dst]++
					}
				} else if x0 >= kvRange.lo && x0 < kvRange.hi {
					if usesRet {
						kvAlloc[dst]++
					} else {
						kvFree[dst]++
					}
				}
			}
			for r := range 8 {
				regs[r] = 0
				immX1[r] = false
			}
		default:
			if w&0x3B000000 == 0x39000000 || w&0x3B200000 == 0x38400000 {
				regs[rd] = 0
				immX1[rd] = false
			}
		}
	}
	for dst, n := range ktAlloc {
		if n >= 1 && k.traps[dst] == nil {
			k.patchAddr(dst, "_kalloc_type_impl_fp", kpiKallocTypeImpl)
		}
	}
	for dst, n := range ktFree {
		if n >= 1 && ktAlloc[dst] == 0 && k.traps[dst] == nil {
			k.patchAddr(dst, "_kfree_type_impl_fp", kpiFreeSecondArg)
		}
	}
	for dst, n := range kvAlloc {
		if n >= 1 && k.traps[dst] == nil {
			k.patchAddr(dst, "_kalloc_type_var_impl_fp", kpiKallocTypeVarImpl)
		}
	}
	for dst, n := range kvFree {
		if n >= 1 && kvAlloc[dst] == 0 && k.traps[dst] == nil {
			k.patchAddr(dst, "_kfree_type_var_impl_fp", kpiFreeSecondArg)
		}
	}
}

func (s *strippedIdx) resolveOSStringAndDictHelpers() {
	k := s.k
	// 1. OSString::getCStringNoCopy() from __ZTV8OSString: small getter (<= 16 insns) loading
	//    the string pointer from [x0, #0x10] or [x0, #0x18] (possibly PAC-authed) and returning it.
	if strVT := k.symByName["__ZTV8OSString"]; strVT != 0 && k.symByName["__ZNK8OSString16getCStringNoCopyEv"] == 0 {
		s.vtableSlots(strVT, 14, 70, func(_, fn uint64) bool {
			if fn < s.kTextStart || fn >= s.kTextEnd {
				return true
			}
			p := fn
			if k.u32(p) == 0xD503245F { // BTI C
				p += 4
			}
			w0 := k.u32(p)
			// Either `ldr x16, [x0, #0x10]!` (0xF8410C10, PAC-authed ptr) or `ldr x0, [x0, #0x10/#0x18]`
			if w0 == 0xF8410C10 || w0 == 0xF9400800 || w0 == 0xF9400C00 {
				for i := range 16 {
					if k.u32(p+uint64(i*4)) == 0xD65F03C0 {
						k.registerSymbol("__ZNK8OSString16getCStringNoCopyEv", fn)
						return false
					}
				}
			}
			return true
		})
	}

	// 2. OSString::withCString(const char*): in OSString.cpp, the three 1-arg factories
	//    (withString, withCString, withCStringNoCopy) appear consecutively and each saves x0 (not x1)
	//    and invokes OSString::gMetaClass.alloc() via BLRAA/BLR. The second is withCString(const char*).
	if strMeta, ok := k.metaAlloc["OSString"]; ok && strMeta.metaAddr != 0 && k.symByName["__ZN8OSString11withCStringEPKc"] == 0 {
		code := k.read(s.kTextStart, s.kTextEnd-s.kTextStart)
		var regs [32]uint64
		var strFactories []uint64
		for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
			w := le.Uint32(code[off:])
			pc := s.kTextStart + off
			rd := w & 0x1F
			switch {
			case w&0x9F000000 == 0x90000000:
				immlo := uint64((w >> 29) & 3)
				immhi := uint64((w >> 5) & 0x7FFFF)
				imm := int64((immhi<<2)|immlo) << 43 >> 43
				regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
			case w&0xFFC00000 == 0x91000000:
				rn := (w >> 5) & 0x1F
				addr := regs[rn] + uint64((w>>10)&0xFFF)
				regs[rd] = addr
				if addr == strMeta.metaAddr && rd == 0 {
					fn := pc
					for step := 0; step < 12 && fn >= s.kTextStart+4; step++ {
						if k.u32(fn) == 0xD503237F {
							if fn >= s.kTextStart+4 && k.u32(fn-4) == 0xD503245F {
								fn -= 4
							}
							break
						}
						fn -= 4
					}
					if k.u32(fn) != 0xD503237F && !(k.u32(fn) == 0xD503245F && k.u32(fn+4) == 0xD503237F) {
						continue
					}
					savesX0, savesX1 := false, false
					for p := fn; p < pc; p += 4 {
						pw := k.u32(p)
						if pw&0xFFE0FFE0 == 0xAA0003E0 {
							rm := (pw >> 16) & 0x1F
							if rm == 0 {
								savesX0 = true
							}
							if rm == 1 {
								savesX1 = true
							}
						}
					}
					if savesX0 && !savesX1 {
						hasAllocVCall := false
						for p := pc + 4; p < pc+48 && p < s.kTextEnd; p += 4 {
							pw := k.u32(p)
							if pw&0xFFFFFC1F == 0xD63F0000 || pw&0xFFFFFC00 == 0xD73F0800 { // BLR / BLRAA
								hasAllocVCall = true
								break
							}
						}
						if hasAllocVCall {
							strFactories = append(strFactories, fn)
						}
					}
				}
			}
		}
		if len(strFactories) >= 2 {
			k.registerSymbol("__ZN8OSString11withCStringEPKc", strFactories[1])
		}
	}

	// 2b. OSBoolean::withBoolean(bool): unique 8-insn selector in com.apple.kernel:
	//     adrp Xn, kOSBooleanTrue; add Xn; adrp Xm, kOSBooleanFalse; add Xm;
	//     cmp w0, #0; csel Xd, Xn, Xm, ne; ldr x0, [Xd]; ret
	if k.symByName["__ZN9OSBoolean11withBooleanEb"] == 0 {
		code := k.read(s.kTextStart, s.kTextEnd-s.kTextStart)
		for off := uint64(0); off+32 <= uint64(len(code)); off += 4 {
			w0 := le.Uint32(code[off:])
			if w0&0x9F000000 != 0x90000000 {
				continue
			}
			w1 := le.Uint32(code[off+4:])
			w2 := le.Uint32(code[off+8:])
			w3 := le.Uint32(code[off+12:])
			w4 := le.Uint32(code[off+16:])
			w5 := le.Uint32(code[off+20:])
			w6 := le.Uint32(code[off+24:])
			w7 := le.Uint32(code[off+28:])
			if w1&0xFFC00000 == 0x91000000 &&
				w2&0x9F000000 == 0x90000000 && w3&0xFFC00000 == 0x91000000 &&
				w4 == 0x7100001F && w5&0xFFE0FC00 == 0x9A801000 &&
				w6&0xFFC0001F == 0xF9400000 && w7 == 0xD65F03C0 {
				fn := s.kTextStart + off
				if off >= 4 && le.Uint32(code[off-4:]) == 0xD503245F { // BTI C
					fn -= 4
				}
				k.registerSymbol("__ZN9OSBoolean11withBooleanEb", fn)
				break
			}
		}
	}

	// 3. OSDictionary::setObject(const char*, const OSMetaClassBase*) and getObject(const char*):
	//    In OSDictionary's vtable, the (OSSymbol*, OSString*, const char*) triplets appear in order:
	//      setObject (saves x2, calls OSSymbol::withString / withCString)
	//      removeObject (!saves x2)
	//      merge
	//      getObject (!saves x2, calls OSSymbol::existingSymbolForString / existingSymbolForCString).
	//    Taking the last savesX2 match yields setObject(const char*, ...) and the last !savesX2 match
	//    yields getObject(const char*).
	dictVT := k.symByName["__ZTV12OSDictionary"]
	symWithNoCopy := k.symByName["__ZN8OSSymbol17withCStringNoCopyEPKc"]
	if dictVT != 0 && symWithNoCopy != 0 {
		var lastSetObj, lastGetObj uint64
		s.vtableSlots(dictVT, 14, 100, func(_, fn uint64) bool {
			if fn < s.kTextStart || fn >= s.kTextEnd {
				return true
			}
			bls := s.scanFuncBLs(fn, 32)
			if len(bls) == 0 {
				return true
			}
			callsSym := false
			for _, b := range bls {
				diff := int64(b.dst) - int64(symWithNoCopy)
				if b.dst == symWithNoCopy || (diff > -0x2000 && diff < 0x2000) {
					callsSym = true
					break
				}
			}
			if !callsSym {
				return true
			}
			savesX2 := false
			for p := fn; p < bls[0].pc; p += 4 {
				pw := k.u32(p)
				if pw&0xFFE0FFE0 == 0xAA0003E0 && (pw>>16)&0x1F == 2 {
					savesX2 = true
				}
			}
			if savesX2 {
				lastSetObj = fn
			} else {
				lastGetObj = fn
			}
			return true
		})
		if lastSetObj != 0 && k.symByName["__ZN12OSDictionary9setObjectEPKcPK15OSMetaClassBase"] == 0 {
			k.registerSymbol("__ZN12OSDictionary9setObjectEPKcPK15OSMetaClassBase", lastSetObj)
		}
		if lastGetObj != 0 && k.symByName["__ZNK12OSDictionary9getObjectEPKc"] == 0 {
			k.registerSymbol("__ZNK12OSDictionary9getObjectEPKc", lastGetObj)
		}
	}
}

// resolveBufferMDBytes finds IOBufferMemoryDescriptor's two getBytesNoCopy among its own
// virtual methods (those its vtable does not share with IOGeneralMemoryDescriptor's): the ones that tell a buffer of physical memory from a virtual one by the
// descriptor's flags (flags & kIOMemoryTypeMask (0xf0) == kIOMemoryTypePhysical64 (0x20), as
// <IOKit/IOMemoryDescriptor.h> has them) and answer an address, as XNU's
// iokit/Kernel/IOBufferMemoryDescriptor.cpp has it. The one of a range adds its start (x1) and
// length (x2), and the other takes nothing but the descriptor.
func (s *strippedIdx) resolveBufferMDBytes() {
	k := s.k
	bmd, ok := k.metaAlloc["IOBufferMemoryDescriptor"]
	if !ok || bmd.classVT == 0 {
		return
	}
	const whole, ranged = "__ZN24IOBufferMemoryDescriptor14getBytesNoCopyEv", "__ZN24IOBufferMemoryDescriptor14getBytesNoCopyEmm"
	var wholes, rangeds []uint64
	gmd := k.metaAlloc["IOGeneralMemoryDescriptor"]
	s.vtableSlots(bmd.classVT, 2, 256, func(slot, fn uint64) bool {
		if fn < s.kTextStart || fn >= s.kTextEnd || slices.Contains(wholes, fn) || slices.Contains(rangeds, fn) {
			return true
		}
		if inherited, ok := s.vtableSlot(gmd.classVT, slot); gmd.classVT != 0 && ok && inherited == fn {
			return true // IOGeneralMemoryDescriptor's, which IOBufferMemoryDescriptor does not override
		}
		masks, physical, takesRange := false, false, false
		for i := uint64(0); i < 32; i++ {
			w := k.u32(fn + i*4)
			if w == 0xD65F03C0 || w == 0xD65F0FFF || w == 0xD503237F && i > 1 {
				break
			}
			switch {
			case w&0xFFFFFC00 == 0x121C0C00 && w&0x1F == (w>>5)&0x1F: // and wN, wN, #0xf0
				masks = true
			case w&0xFFFFFC1F == 0x7100801F: // cmp wN, #0x20
				physical = masks
			case w&0x1F000000 == 0x0B000000 && ((w>>5)&0x1F == 1 || (w>>16)&0x1F == 1): // add/adds of x1
				takesRange = true
			}
		}
		if masks && physical {
			if takesRange {
				rangeds = append(rangeds, fn)
			} else {
				wholes = append(wholes, fn)
			}
		}
		return true
	})
	if len(wholes) == 1 && k.symByName[whole] == 0 {
		k.registerSymbol(whole, wholes[0])
	}
	if len(rangeds) == 1 && k.symByName[ranged] == 0 {
		k.registerSymbol(ranged, rangeds[0])
	}
}

// resolveMDCopies finds IOMemoryDescriptor::readBytes and writeBytes among
// IOGeneralMemoryDescriptor's virtual methods by what they ask copypv to do, as XNU's
// iokit/Kernel/IOMemoryDescriptor.cpp has it: readBytes copies from physical memory
// (cppvPsrc | cppvNoRefSrc | cppvFsnk | cppvKmap, 0x66) and writeBytes to it (cppvPsnk |
// cppvFsnk | cppvNoRefSrc | cppvNoModSnk | cppvKmap, 0x75), the flags of osfmk/vm/pmap.h.
// A method that asks both is some other copy.
func (s *strippedIdx) resolveMDCopies() {
	k := s.k
	gmd, ok := k.metaAlloc["IOGeneralMemoryDescriptor"]
	if !ok || gmd.classVT == 0 {
		return
	}
	const read, write = "__ZN18IOMemoryDescriptor9readBytesEyPvy", "__ZN18IOMemoryDescriptor10writeBytesEyPKvy"
	const movW3Read, movW3Write = 0x52800CC3, 0x52800EA3 // mov w3, #0x66; mov w3, #0x75
	var reads, writes []uint64
	// Where each method starts, past its slot's thunk (bti c; b). A method ends where the next
	// one the table names starts, if that is before where the function starts say it ends:
	// they do not list every method that a thunk enters.
	var methods []uint64
	s.vtableSlots(gmd.classVT, 2, 256, func(_, fn uint64) bool {
		if fn < s.kTextStart || fn+8 > s.kTextEnd {
			return true
		}
		if w := k.u32(fn + 4); k.u32(fn) == 0xD503245F && w>>26 == 0x05 {
			fn += 4 + uint64(int64(int32(w<<6)>>6)*4)
		}
		if fn >= s.kTextStart && fn < s.kTextEnd && !slices.Contains(methods, fn) {
			methods = append(methods, fn)
		}
		return true
	})
	slices.Sort(methods)
	starts := s.parseFuncStarts(s.kern, s.kTextStart, s.kTextEnd)
	for _, fn := range methods {
		asksRead, asksWrite := false, false
		end := min(s.funcEnd(starts, fn), fn+0x800, s.kTextEnd-8)
		if i, _ := slices.BinarySearch(methods, fn+1); i < len(methods) {
			end = min(end, methods[i])
		}
		for i := uint64(0); fn+i*4 < end; i++ {
			w := k.u32(fn + i*4)
			if w != movW3Read && w != movW3Write {
				continue
			}
			if k.u32(fn+i*4+4)>>26 != 0x25 && k.u32(fn+i*4+8)>>26 != 0x25 { // a BL right after
				continue
			}
			if w == movW3Read {
				asksRead = true
			} else {
				asksWrite = true
			}
		}
		switch {
		case asksRead && !asksWrite:
			reads = append(reads, fn)
		case asksWrite && !asksRead:
			writes = append(writes, fn)
		}
	}
	if len(reads) == 1 && k.symByName[read] == 0 {
		k.registerSymbol(read, reads[0])
	}
	if len(writes) == 1 && k.symByName[write] == 0 {
		k.registerSymbol(write, writes[0])
	}
}

func (s *strippedIdx) resolveFairPlayGotTargets(gotTargets map[uint64]bool) {
	k := s.k
	targets := make([]uint64, 0, len(gotTargets))
	for dst := range gotTargets {
		targets = append(targets, dst)
	}
	slices.Sort(targets)

	mapped := func(addr uint64) bool {
		return k.mapped[addr/pageSize] != 0 && k.mapped[(addr+3)/pageSize] != 0
	}
	var hostPrivCandidates []uint64

	for _, dst := range targets {
		if !mapped(dst) {
			continue
		}
		p := dst
		if k.u32(p) == 0xD503245F { // BTI C
			p += 4
		}
		if !mapped(p) || !mapped(p+24) {
			continue
		}
		w0, w1, w2, w3 := k.u32(p), k.u32(p+4), k.u32(p+8), k.u32(p+12)
		// _vm_map_copyout: cbz x2, +16; ldr x3, [x2, #off]; mov w4, #1; b ...; str xzr, [x1]; mov w0, #0; ret
		if w0 == 0xB4000082 && w2 == 0x52800024 && w3>>26 == 0x05 && k.u32(p+16) == 0xF900003F && k.u32(p+20) == 0x52800000 && k.u32(p+24) == 0xD65F03C0 {
			k.registerSymbol("_vm_map_copyout", dst)
			continue
		}
		// _vm_map_copyin: cmp w3, #0; cset w3, ne; b +4
		if w0 == 0x7100007F && w1 == 0x1A9F07E3 && w2 == 0x14000001 {
			k.registerSymbol("_vm_map_copyin", dst)
			continue
		}
		// _microuptime vs _clock_interval_to_deadline: both read S3_4_C15_C10_6 (0xD53CFAC0).
		// _microuptime reads TPIDR_EL1 as its first instruction (0xD538D080..0xD538D09F).
		if w0&0xFFFFFFE0 == 0xD538D080 {
			for i := uint64(1); i < 16 && mapped(p+i*4); i++ {
				if k.u32(p+i*4)&0xFFFFFFE0 == 0xD53CFAC0 {
					k.registerSymbol("_microuptime", dst)
					break
				}
			}
			continue
		}
		// _clock_interval_to_deadline: takes (uint32 interval, uint32 scale_factor, uint64 *result),
		// reads S3_4_C15_C10_6 without reading TPIDR_EL1 first, and multiplies interval*scale_factor
		// (distinguishing it from tiny _mach_absolute_time / _mach_continuous_time accessors).
		if k.traps[dst] == nil && k.symByName["_clock_interval_to_deadline"] == 0 {
			hasTimebase, hasMul := false, false
			for i := uint64(0); i < 24 && mapped(p+i*4); i++ {
				wi := k.u32(p + i*4)
				if wi == 0xD65F03C0 || wi == 0xD65F0FFF {
					break
				}
				if wi&0xFFFFFFE0 == 0xD53CFAC0 {
					hasTimebase = true
				}
				if wi&0x7F000000 == 0x1B000000 { // Data-processing (3 source): MUL/MADD/UMULL/UMULH
					hasMul = true
				}
			}
			if hasTimebase && hasMul {
				k.registerSymbol("_clock_interval_to_deadline", dst)
				continue
			}
		}
		// _IOLockFree / _IORWLockFree: 3-insn wrapper `adrp Xr, gIOKitLockGroup; ldr x1, [Xr, #off]; b _lck_*_free`.
		// Both wrappers share the same shape, so avoid overwriting earlier matches: assign _IOLockFree,
		// then _IORWLockFree, and patch any additional matches directly as kpiLockFree.
		if k.traps[dst] == nil && w0&0x9F000000 == 0x90000000 && w1&0xFFC0001F == 0xF9400001 && ((w1>>5)&0x1F) == (w0&0x1F) && w2>>26 == 0x05 {
			switch {
			case k.symByName["_IOLockFree"] == 0:
				k.registerSymbol("_IOLockFree", dst)
			case k.symByName["_IORWLockFree"] == 0:
				k.registerSymbol("_IORWLockFree", dst)
			default:
				k.patchAddr(dst, "_IOLockFree_fp", kpiLockFree)
			}
			continue
		}
		// _host_priv_self: tiny `adrp x0, realhost; add x0, x0, #off; ret` (require uniqueness below).
		if k.traps[dst] == nil && w0&0x9F00001F == 0x90000000 && w1&0xFFC003FF == 0x91000000 && w2 == 0xD65F03C0 {
			hostPrivCandidates = append(hostPrivCandidates, dst)
			continue
		}
		// _read_random: XNU osfmk/prng/prng_random.c chunks into READ_RANDOM_MAX_SIZE (0x100)
		// while reading TPIDR_EL1 (current_thread) within the first ~40 instructions.
		if k.symByName["_read_random"] == 0 {
			hasTPIDR, has256 := false, false
			for i := uint64(0); i < 40 && mapped(p+i*4); i++ {
				wi := k.u32(p + i*4)
				if wi == 0xD65F03C0 || wi == 0xD65F0FFF {
					break
				}
				if wi&0xFFFFFFE0 == 0xD538D080 {
					hasTPIDR = true
				}
				if wi&0xFFFFFFE0 == 0x52802000 { // MOV Wd, #0x100
					has256 = true
				}
			}
			if hasTPIDR && has256 {
				k.registerSymbol("_read_random", dst)
				continue
			}
		}
	}
	s.resolveRandom()
	if len(hostPrivCandidates) == 1 && k.symByName["_host_priv_self"] == 0 {
		k.registerSymbol("_host_priv_self", hostPrivCandidates[0])
	}
	// IOMemoryDescriptor::withAddressRange(address, length, options, task): the one of them that
	// takes IOGeneralMemoryDescriptor::gMetaClass and hands initWithOptions a single range it
	// builds on its own stack (stp x0, x1, [sp]; mov x1, sp; mov w2, #1; mov w3, #0), as
	// XNU's iokit/Kernel/IOMemoryDescriptor.cpp has it; withAddressRanges is given its ranges.
	if gmdMeta, ok := k.metaAlloc["IOGeneralMemoryDescriptor"]; ok && gmdMeta.metaAddr != 0 && k.symByName["__ZN18IOMemoryDescriptor16withAddressRangeEyyjP4task"] == 0 {
		for _, dst := range targets {
			var regs [32]uint64
			takesMeta, rangeOnStack, rangeArg, oneRange, noOffset := false, false, false, false, false
			for i := uint64(0); i < 64 && mapped(dst+i*4); i++ {
				pc := dst + i*4
				w := k.u32(pc)
				if w == 0xD65F03C0 || w == 0xD65F0FFF {
					break
				}
				rd := w & 0x1F
				switch {
				case w&0x9F000000 == 0x90000000: // ADRP
					immlo := uint64((w >> 29) & 3)
					immhi := uint64((w >> 5) & 0x7FFFF)
					imm := int64((immhi<<2)|immlo) << 43 >> 43
					regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
				case w&0xFFC00000 == 0x91000000: // ADD imm12
					regs[rd] = regs[(w>>5)&0x1F] + uint64((w>>10)&0xFFF)
					if regs[rd] == gmdMeta.metaAddr {
						takesMeta = true
					}
				}
				switch w {
				case 0xA90007E0: // stp x0, x1, [sp]
					rangeOnStack = true
				case 0x910003E1: // mov x1, sp
					rangeArg = true
				case 0x52800022: // mov w2, #1
					oneRange = true
				case 0x52800003: // mov w3, #0
					noOffset = true
				}
				if w&0xFFFFFC1F == 0xD73F0810 && rangeArg { // blraa xN, x16 after the range is handed on
					break
				}
			}
			if takesMeta && rangeOnStack && rangeArg && oneRange && noOffset {
				k.registerSymbol("__ZN18IOMemoryDescriptor16withAddressRangeEyyjP4task", dst)
				break
			}
		}
	}
	s.resolveBufferMDBytes()
	s.resolveMDCopies()
	// Resolve IOBufferMemoryDescriptor::withBytes from gotTargets referencing IOBufferMemoryDescriptor::gMetaClass.
	if bmdMeta, ok := k.metaAlloc["IOBufferMemoryDescriptor"]; ok && bmdMeta.metaAddr != 0 {
		for _, dst := range targets {
			var regs [32]uint64
			for i := uint64(0); i < 32 && mapped(dst+i*4); i++ {
				pc := dst + i*4
				w := k.u32(pc)
				if w == 0xD65F03C0 || w == 0xD65F0FFF {
					break
				}
				rd := w & 0x1F
				if w&0x9F000000 == 0x90000000 {
					immlo := uint64((w >> 29) & 3)
					immhi := uint64((w >> 5) & 0x7FFFF)
					imm := int64((immhi<<2)|immlo) << 43 >> 43
					regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
				} else if w&0xFFC00000 == 0x91000000 {
					rn := (w >> 5) & 0x1F
					a := regs[rn] + uint64((w>>10)&0xFFF)
					regs[rd] = a
					if a == bmdMeta.metaAddr {
						// Which factory this is, by what it does with what it is given (xnu's
						// IOBufferMemoryDescriptor.cpp): inTaskWithOptions(task, options, capacity,
						// alignment) hands those four on to initWithPhysicalMask as they came, with no
						// physical mask, and loads nothing; withBytes(bytes, length, direction,
						// contiguous) loads kernel_task, the task it makes its buffer in.
						switch s.bufferFactoryKind(dst) {
						case "inTaskWithOptions":
							if k.symByName["__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm"] == 0 {
								k.registerSymbol("__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm", dst)
							}
						case "withBytes":
							if k.symByName["__ZN24IOBufferMemoryDescriptor9withBytesEPKvmjb"] == 0 {
								k.registerSymbol("__ZN24IOBufferMemoryDescriptor9withBytesEPKvmjb", dst)
							}
						}
						break
					}
				}
			}
		}
	}
}

// Where a register's value came from, as argsAtCalls follows it: 0 to 3 are the function's
// arguments x0 to x3.
const (
	argUnknown    = -1
	argZero       = -2
	argKernelTask = -3 // loaded from _kernel_task
)

// argsAtCalls follows a function's four arguments (x0 to x3) through the moves that keep them
// and asks, at each call the function makes, what it is by what the registers then hold. The
// first answer that is not "" is the function's; a function that returns first has none.
func (s *strippedIdx) argsAtCalls(fn uint64, atCall func(from *[32]int) string) string {
	k := s.k
	var from [32]int
	for r := range from {
		from[r] = argUnknown
	}
	for r := 0; r < 4; r++ {
		from[r] = r
	}
	var adrp [32]uint64
	kernelTask := k.symByName["_kernel_task"]
	for i := uint64(0); i < 64; i++ {
		pc := fn + i*4
		w := k.u32(pc)
		rd := int(w & 0x1F)
		switch {
		case w == 0xD65F03C0 || w == 0xD65F0FFF: // ret, retab
			return ""
		case w&0xFFE0FFE0 == 0xAA0003E0: // mov xd, xm
			from[rd] = from[(w>>16)&0x1F]
			continue
		case w&0xFFFFFFE0 == 0xD2800000: // mov xd, #0
			from[rd] = argZero
			continue
		case w&0x9F000000 == 0x90000000: // adrp
			immlo, immhi := uint64((w>>29)&3), uint64((w>>5)&0x7FFFF)
			adrp[rd] = (pc &^ 0xFFF) + uint64(int64((immhi<<2)|immlo)<<43>>43<<12)
		case w&0xFFC00000 == 0x91000000: // add xd, xn, #imm
			adrp[rd] = adrp[(w>>5)&0x1F] + uint64((w>>10)&0xFFF)
		case w&0xFFC00000 == 0xF9400000: // ldr xd, [xn, #imm]
			if kernelTask != 0 && adrp[(w>>5)&0x1F] != 0 && adrp[(w>>5)&0x1F]+uint64((w>>10)&0xFFF)*8 == kernelTask {
				from[rd], adrp[rd] = argKernelTask, 0
				continue
			}
			adrp[rd] = 0
		case w&0xFFFFF800 == 0xD73F0800, w&0xFFFFF81F == 0xD63F081F, w&0xFFFFFC1F == 0xD63F0000, w&0xFC000000 == 0x94000000: // blraa and blrab, with a modifier or none, blr, bl
			if what := atCall(&from); what != "" {
				return what
			}
			for r := 0; r <= 18; r++ { // what a call may change
				from[r], adrp[r] = argUnknown, 0
			}
			continue
		}
		// What else writes a register: data processing, and a load (L set), which may write two.
		switch {
		case (w>>26)&7 == 4, (w>>25)&7 == 5:
			from[rd] = argUnknown
		case (w>>25)&5 == 4 && w&(1<<22) != 0:
			from[rd], from[(w>>10)&0x1F] = argUnknown, argUnknown
		}
	}
	return ""
}

// bufferFactoryKind says which of IOBufferMemoryDescriptor's static factories the function at fn
// is, by what it hands initWithPhysicalMask(task, options, capacity, alignment, mask) as x1 to
// x5 (xnu's IOBufferMemoryDescriptor.cpp): inTaskWithOptions(task, options, capacity,
// alignment) its four arguments as they came and no mask; withOptions(options, capacity,
// alignment) kernel_task and its three as they came; withBytes(bytes, length, direction,
// contiguous) kernel_task and what it makes of its own, and then its first two to
// appendBytes(bytes, length), which withCapacity(capacity, direction, contiguous) has no call
// for. Anything else is neither ("").
func (s *strippedIdx) bufferFactoryKind(fn uint64) string {
	inKernelTask := false
	return s.argsAtCalls(fn, func(from *[32]int) string {
		switch {
		case from[1] == 0 && from[2] == 1 && from[3] == 2 && from[4] == 3 && from[5] == argZero:
			return "inTaskWithOptions"
		case from[1] == argKernelTask && from[2] == 0 && from[3] == 1 && from[4] == 2:
			return "withOptions"
		case from[1] == argKernelTask:
			inKernelTask = true
		case inKernelTask && from[1] == 0 && from[2] == 1:
			return "withBytes"
		}
		return ""
	})
}

// resolveRandom finds the kernel's random() (bsd/libkern/random.c): the low 31 bits of
// RandomULong(), which is read_random of 4 bytes inlined. It takes nothing, reads TPIDR_EL1 (the
// CPU the generator is asked of) and returns `and w0, wN, #0x7fffffff`. FairPlay reaches it
// through a table of its own rather than its GOT, and the kernel's function starts do not list
// it, so the kernel's text is looked through for that last instruction, back to the function's
// entry (pacibsp), and only one that is alone in being so is taken.
func (s *strippedIdx) resolveRandom() {
	k := s.k
	if k.symByName["_random"] != 0 {
		return
	}
	var found []uint64
	for start := s.kTextStart; start < s.kTextEnd; { // each run of mapped pages, read at once
		if k.mapped[start/pageSize] == 0 {
			start = (start/pageSize + 1) * pageSize
			continue
		}
		end := start
		for end < s.kTextEnd && k.mapped[end/pageSize] != 0 {
			end = min((end/pageSize+1)*pageSize, s.kTextEnd)
		}
		code := k.read(start, end-start)
		for off := 0; off+4 <= len(code); off += 4 {
			if le.Uint32(code[off:])&0xFFFFFC1F != 0x12007800 { // and w0, wN, #0x7fffffff
				continue
			}
			tpidr := false
			for back := 4; back <= 160 && off >= back; back += 4 {
				w := le.Uint32(code[off-back:])
				if w&0xFFFFFFE0 == 0xD538D080 {
					tpidr = true
				}
				if w == 0xD65F03C0 || w == 0xD65F0FFF { // the end of the function before
					break
				}
				if w == 0xD503237F { // pacibsp: the entry
					if tpidr {
						found = append(found, start+uint64(off-back))
					}
					break
				}
			}
		}
		start = end
	}
	if len(found) == 1 {
		k.registerSymbol("_random", found[0])
	}
}
