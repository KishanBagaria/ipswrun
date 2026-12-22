package emulator

import (
	"bytes"
	"fmt"
	"math/bits"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/blacktop/go-macho"
)

// Stripped MH_FILESET symbol resolution for iOS/tvOS/visionOS kernelcaches (LC_SYMTAB Nsyms == 0).
//
// Zero per-release addresses, struct offsets, or hardcoded vtable slots are used: every symbol
// is discovered structurally from Mach-O metadata (__DATA_CONST.__mod_init_func, LC_FUNCTION_STARTS,
// __BOOTDATA.__init_entry_set, __TEXT.__cstring/__os_log/__copyio_vectors, __DATA_CONST.__kalloc_type
// and __kalloc_var) and ARM64 call-graph relationships across indexed fileset bundles.

type secRange struct{ lo, hi uint64 }

func (r secRange) contains(a uint64) bool { return r.lo != 0 && a >= r.lo && a < r.hi }

type blSite struct{ pc, dst uint64 }

type strippedBundle struct {
	id         string
	file       *macho.File
	textStart  uint64
	textEnd    uint64
	constRng   secRange
	ktRng      secRange
	kvRng      secRange
	funcs      []uint64
	code       []byte              // __TEXT_EXEC.__text as shipped, before any trap is written
	strXrefs   map[string][]uint64 // C string -> referencing ADD PCs in text
	callers    map[uint64][]uint64 // target EL0 -> caller PCs in text
	gotTargets []uint64            // sorted __auth_got/__got targets into com.apple.kernel
}

type strippedClass struct {
	name      string
	bundle    *strippedBundle
	metaAddr  uint64
	superMeta uint64
	metaVT    uint64
	allocFn   uint64
	classVT   uint64
}

type strippedIdx struct {
	k          *kextHost
	kc         []byte
	top        *macho.File
	kern       *macho.File
	kernB      *strippedBundle
	kTextStart uint64
	kTextEnd   uint64

	bundles map[string]*strippedBundle
	order   []*strippedBundle
	classes map[string]*strippedClass

	allocSlot    uint64
	metaSlot     uint64
	objectVT     uint64
	freeSlot     uint64
	dispatch2022 uint64
}

// exportedVtableSyms limits __ZTV<len><name> registrations in symByName to the public
// libkern/IOKit/driver C++ vtable symbols expected across macOS and iOS. Internal helper
// classes still get k.metaAlloc / k.metaClasses / k.metaByAddr entries.
var exportedVtableSyms = map[string]string{
	"OSObject":                       "__ZTV8OSObject",
	"OSDictionary":                   "__ZTV12OSDictionary",
	"OSArray":                        "__ZTV7OSArray",
	"OSData":                         "__ZTV6OSData",
	"OSString":                       "__ZTV8OSString",
	"OSSymbol":                       "__ZTV8OSSymbol",
	"OSSerialize":                    "__ZTV11OSSerialize",
	"IORegistryEntry":                "__ZTV15IORegistryEntry",
	"IOService":                      "__ZTV9IOService",
	"IOUserClient":                   "__ZTV12IOUserClient",
	"IOUserClient2022":               "__ZTV16IOUserClient2022",
	"IOMemoryDescriptor":             "__ZTV18IOMemoryDescriptor",
	"IOGeneralMemoryDescriptor":      "__ZTV25IOGeneralMemoryDescriptor",
	"IOBufferMemoryDescriptor":       "__ZTV24IOBufferMemoryDescriptor",
	"IOSubMemoryDescriptor":          "__ZTV21IOSubMemoryDescriptor",
	"IOMemoryMap":                    "__ZTV11IOMemoryMap",
	"IOWorkLoop":                     "__ZTV10IOWorkLoop",
	"IOCommandGate":                  "__ZTV13IOCommandGate",
	"IOSurfaceRoot":                  "__ZTV13IOSurfaceRoot",
	"IOSurfaceRootUserClient":        "__ZTV23IOSurfaceRootUserClient",
	"IOSurface":                      "__ZTV9IOSurface",
	"IOSurfaceClient":                "__ZTV15IOSurfaceClient",
	"IOAESAccelerator":               "__ZTV16IOAESAccelerator",
	"com_apple_driver_FairPlayIOKit": "__ZTV30com_apple_driver_FairPlayIOKit",
	"com_apple_driver_FairPlayIOKitUserClient": "__ZTV40com_apple_driver_FairPlayIOKitUserClient",
}

func newStrippedIdx(k *kextHost, kc []byte, top, kern *macho.File) *strippedIdx {
	return &strippedIdx{
		k:       k,
		kc:      kc,
		top:     top,
		kern:    kern,
		bundles: map[string]*strippedBundle{},
		classes: map[string]*strippedClass{},
	}
}

// resolveKernel performs stripped symbol resolution on com.apple.kernel alone.
func (s *strippedIdx) resolveKernel() error {
	if s.kern == nil {
		return fmt.Errorf("stripped kernelcache missing com.apple.kernel")
	}
	b, err := s.addBundle("com.apple.kernel", s.kern)
	if err != nil {
		return err
	}
	s.kernB = b
	s.kTextStart, s.kTextEnd = b.textStart, b.textEnd

	s.resolveKernelClasses(b)
	s.resolveCoreBoot()
	s.resolveAllocatorsAndLocks()
	s.resolveKernelIOKit()

	if s.k.auditHits != nil {
		s.dumpResolved("kernel")
	}
	return nil
}

// resolveBundle incrementally resolves a newly mapped driver or family kext bundle.
func (s *strippedIdx) resolveBundle(id string, sub *macho.File) error {
	if sub == nil {
		return nil
	}
	b, err := s.addBundle(id, sub)
	if err != nil {
		return fmt.Errorf("stripped bundle %s: %w", id, err)
	}

	// Stage 1: OSMetaClass registrations and class vtables.
	classes := s.decodeBundleClasses(b, nil)
	s.populateBundleVtables(classes)

	// Stage 2: __kalloc_type / __kalloc_var alloc & free wrappers referenced by this bundle.
	s.patchKallocSites(b)

	// Stage 3: Generic GOT targets, IOUserClient subclasses, MemoryDescriptor/WorkLoop callers.
	s.resolveGOTTargets(b.gotTargets)
	s.resolveBundleIOUserClients(b, classes)
	s.resolveMetaFactoryCallers(b)
	s.resolveProcCalls(b)
	s.resolveProcCredential(b)
	s.resolveGetPlatform(b)

	// Stage 4: Family/kext-specific structural anchors when those classes exist.
	if s.classes["IOSurfaceRoot"] != nil && s.classes["IOSurfaceRoot"].bundle == b {
		s.resolveIOSurfaceBundle(b)
	}
	if id == amfiBundle {
		s.resolveAMFIBundle(b)
	}
	if s.classes["IOAESAccelerator"] != nil && s.classes["IOAESAccelerator"].bundle == b {
		s.resolveCryptoBundle(b)
	}
	if s.classes["com_apple_driver_FairPlayIOKit"] != nil && s.classes["com_apple_driver_FairPlayIOKit"].bundle == b {
		if err := s.resolveFairPlayBundle(b); err != nil {
			return err
		}
	}

	if s.k.auditHits != nil {
		s.dumpResolved(id)
	}
	return nil
}

func (s *strippedIdx) dumpResolved(stage string) {
	k := s.k
	names := make([]string, 0, len(k.symByName))
	for n := range k.symByName {
		names = append(names, n)
	}
	slices.Sort(names)
	fmt.Fprintf(os.Stderr, "stripped resolver (%s): %d symbols, %d classes:\n", stage, len(names), len(s.classes))
	for _, n := range names {
		fmt.Fprintf(os.Stderr, "  %-64s = %#x (orig %#x)\n", n, k.symByName[n], k.symByName[n]-k.slide)
	}
}

// ---- Core Bundle Indexing & ARM64 Code Queries ----

func (s *strippedIdx) u32(addr uint64) uint32 {
	return s.k.origWord(addr)
}

func (s *strippedIdx) mapped4(addr uint64) bool {
	return s.k.mapped[addr/pageSize] != 0 && s.k.mapped[(addr+3)/pageSize] != 0
}

func (s *strippedIdx) mapped8(addr uint64) bool {
	return s.k.mapped[addr/pageSize] != 0 && s.k.mapped[(addr+7)/pageSize] != 0
}

func (s *strippedIdx) inKernelText(addr uint64) bool {
	return s.kTextStart != 0 && addr >= s.kTextStart && addr < s.kTextEnd
}

func (s *strippedIdx) inAnyText(addr uint64) bool {
	for _, b := range s.order {
		if addr >= b.textStart && addr < b.textEnd {
			return true
		}
	}
	return false
}

func (s *strippedIdx) inConst(addr uint64) bool {
	for _, b := range s.order {
		if b.constRng.contains(addr) {
			return true
		}
	}
	return false
}

func (s *strippedIdx) bundleFor(pc uint64) *strippedBundle {
	for _, b := range s.order {
		if pc >= b.textStart && pc < b.textEnd {
			return b
		}
	}
	return nil
}

func (s *strippedIdx) addBundle(id string, sub *macho.File) (*strippedBundle, error) {
	if existing := s.bundles[id]; existing != nil {
		return existing, nil
	}
	k := s.k
	textSec := sub.Section("__TEXT_EXEC", "__text")
	if textSec == nil {
		return nil, fmt.Errorf("missing __TEXT_EXEC.__text")
	}
	b := &strippedBundle{
		id:        id,
		file:      sub,
		textStart: k.toEL0(textSec.Addr),
		textEnd:   k.toEL0(textSec.Addr) + textSec.Size,
		code:      s.kc[uint64(textSec.Offset) : uint64(textSec.Offset)+textSec.Size],
		strXrefs:  map[string][]uint64{},
		callers:   map[uint64][]uint64{},
	}
	if sec := sub.Section("__DATA_CONST", "__const"); sec != nil {
		lo := k.toEL0(sec.Addr)
		b.constRng = secRange{lo, lo + sec.Size}
	}
	if sec := sub.Section("__DATA_CONST", "__kalloc_type"); sec != nil {
		lo := k.toEL0(sec.Addr)
		b.ktRng = secRange{lo, lo + sec.Size}
	}
	if sec := sub.Section("__DATA_CONST", "__kalloc_var"); sec != nil {
		lo := k.toEL0(sec.Addr)
		b.kvRng = secRange{lo, lo + sec.Size}
	}
	b.funcs = s.parseFuncStarts(sub, b.textStart, b.textEnd)
	s.scanBundleText(b)
	if id != "com.apple.kernel" {
		b.gotTargets = s.collectGOTTargets(sub)
	}
	s.bundles[id] = b
	s.order = append(s.order, b)
	return b, nil
}

func (s *strippedIdx) collectGOTTargets(sub *macho.File) []uint64 {
	k := s.k
	seen := map[uint64]bool{}
	for _, loc := range []struct{ seg, sec string }{
		{"__DATA_CONST", "__auth_got"},
		{"__DATA_CONST", "__got"},
		{"__DATA", "__got"},
	} {
		if sec := sub.Section(loc.seg, loc.sec); sec != nil {
			base := k.toEL0(sec.Addr)
			for off := uint64(0); off+8 <= sec.Size; off += 8 {
				if s.mapped8(base + off) {
					if dst := k.u64(base + off); s.inKernelText(dst) {
						seen[dst] = true
					}
				}
			}
		}
	}
	out := make([]uint64, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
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
	if len(out) > 0 {
		mid := out[len(out)/2]
		if mid < textStart || mid >= textEnd {
			delta := s.k.toEL0(s.top.Segment("__TEXT").Addr) - base
			for i := range out {
				out[i] += delta
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *strippedIdx) scanBundleText(b *strippedBundle) {
	k := s.k
	type strSlice struct {
		lo, hi uint64
		data   []byte
	}
	var strSlices []strSlice
	for _, secName := range []string{"__cstring", "__os_log"} {
		if sec := b.file.Section("__TEXT", secName); sec != nil && sec.Size > 0 {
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
	stubCache := map[uint64]uint64{}
	resolveTarget := func(dst uint64) uint64 {
		if s.inKernelText(dst) {
			return dst
		}
		if r, ok := stubCache[dst]; ok {
			return r
		}
		r := s.followStub(dst)
		stubCache[dst] = r
		return r
	}

	code := b.code
	var regs [32]uint64
	for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
		w := le.Uint32(code[off:])
		pc := b.textStart + off
		if rd, page, ok := decodeADRP(pc, w); ok {
			regs[rd] = page
		} else if rd, rn, imm, ok := decodeADDImm(w); ok {
			addr := regs[rn] + imm
			regs[rd] = addr
			if str := readStr(addr); str != "" {
				b.strXrefs[str] = append(b.strXrefs[str], pc)
			}
		} else {
			forget(&regs, addressWrites(w), 0)
			isBL, isB, dst := decodeBranch(pc, w)
			if imm := int32(w&0x03ffffff) << 6 >> 6; isBL || isB && (imm > 1024 || imm < -1024) {
				resolved := resolveTarget(dst)
				b.callers[resolved] = append(b.callers[resolved], pc)
			}
		}
	}
}

// ---- ARM64 Decoding Helpers ----

func decodeADRP(pc uint64, w uint32) (rd uint32, page uint64, ok bool) {
	if w&0x9F000000 != 0x90000000 {
		return 0, 0, false
	}
	immlo := uint64((w >> 29) & 3)
	immhi := uint64((w >> 5) & 0x7FFFF)
	imm := int64((immhi<<2)|immlo) << 43 >> 43
	return w & 0x1F, (pc &^ 0xFFF) + uint64(imm<<12), true
}

func decodeADDImm(w uint32) (rd, rn uint32, imm uint64, ok bool) {
	if w&0xFF800000 != 0x91000000 {
		return 0, 0, 0, false
	}
	shift := uint64(0)
	if (w>>22)&1 != 0 {
		shift = 12
	}
	return w & 0x1F, (w >> 5) & 0x1F, uint64((w>>10)&0xFFF) << shift, true
}

func decodeLDRU64(w uint32) (rt, rn uint32, off uint64, ok bool) {
	if w&0xFFC00000 != 0xF9400000 {
		return 0, 0, 0, false
	}
	return w & 0x1F, (w >> 5) & 0x1F, uint64((w>>10)&0xFFF) * 8, true
}

func decodeBranch(pc uint64, w uint32) (isBL, isB bool, dst uint64) {
	switch w >> 26 {
	case 0x25:
		imm := int32(w&0x03ffffff) << 6 >> 6
		return true, false, uint64(int64(pc) + int64(imm)*4)
	case 0x05:
		imm := int32(w&0x03ffffff) << 6 >> 6
		return false, true, uint64(int64(pc) + int64(imm)*4)
	}
	return false, false, 0
}

// gprWrites is the general registers, x0 to x30 as bits, that an A64 instruction may leave
// changed: its destinations, a load's or store's base written back, the status of a store
// exclusive, and for a call those its callee may change as well (x0 to x18, as the platform's
// calls do, and x30). An encoding not told apart here is taken to change them all.
func gprWrites(w uint32) uint32 {
	const all = 1<<31 - 1
	rt, rn, rt2, rs := w&31, w>>5&31, w>>10&31, w>>16&31
	regs := func(rs ...uint32) (m uint32) {
		for _, r := range rs {
			m |= 1 << r
		}
		return m & all // 31 is the zero register or sp
	}
	switch {
	case w>>26&7 == 4: // data processing, an immediate: adr, adrp, add, logical, movz, bitfield, extract
		return regs(rt)
	case w>>26 == 0x25, w&0xFEFF0000 == 0xD63F0000: // bl, and blr, blraa, blrab, blraaz, blrabz
		return 1<<19 - 1 | 1<<30
	case w>>26&7 == 5: // the rest of the branches, and the system instructions: those that read one out (mrs, sysl), and the hints that sign or authenticate x30 or x17
		switch hint := w >> 5 & 0x7F; {
		case w&0xFFE00000 == 0xD5200000:
			return regs(rt)
		case !isHint(w):
		case hint == 7, hint >= 24 && hint <= 31: // xpaclri, paciaz to autibsp
			return 1 << 30
		case hint == 8, hint == 10, hint == 12, hint == 14: // pacia1716, pacib1716, autia1716, autib1716
			return 1 << 17
		}
		return 0
	case w>>25&7 == 5: // data processing, registers, but a conditional compare, rmif and setf, which set only the flags
		if w&0x1FE00000 == 0x1A400000 || w&0xFFE00410 == 0xBA000400 || w&0xFFE0BC1F == 0x3A00080D {
			return 0
		}
		return regs(rt)
	case w>>25&7 == 7: // floating point and SIMD: only a conversion to an integer (fixed point too), fmov, smov and umov to a general register write one
		if op := w >> 16 & 7; w&0x5F20FC00 == 0x1E200000 && op != 2 && op != 3 && op != 7 || w&0x5F3E0000 == 0x1E180000 || w&0xBFE0EC00 == 0x0E002C00 {
			return regs(rt)
		}
		return 0
	case w>>25&5 != 4: // not a load or store, and so none of the above: unallocated, SVE or SME
		return all
	}
	simd := w>>26&1 == 1
	switch {
	case w&0x3F000000 == 0x08000000: // exclusive, ordered, compare and swap
		o2, load, o1 := w>>23&1, w>>22&1, w>>21&1
		switch {
		case o2 == 0 && o1 == 1 && w>>31 == 0: // casp
			return regs(rs, rs|1)
		case o2 == 1 && o1 == 1: // cas
			return regs(rs)
		case load == 1 && o2 == 0 && o1 == 1: // ldxp, ldaxp
			return regs(rt, rt2)
		case load == 1: // ldxr, ldar
			return regs(rt)
		case o2 == 0: // stxr, stxp: the status
			return regs(rs)
		}
		return 0 // stlr
	case w&0x3B000000 == 0x18000000: // a literal: ldr, ldrsw, but not prfm or into a SIMD register
		if !simd && w>>30 != 3 {
			return regs(rt)
		}
		return 0
	case w&0x3F200C00 == 0x19000000: // ldapur, stlur
		if w>>22&3 != 0 {
			return regs(rt)
		}
		return 0
	case w&0x38000000 == 0x28000000: // a pair, its base written back before or after
		var m uint32
		if w>>22&1 == 1 && !simd {
			m = regs(rt, rt2)
		}
		if w>>23&1 == 1 {
			m |= regs(rn)
		}
		return m
	case w&0x38000000 == 0x38000000: // one register
		size, opc := w>>30, w>>22&3
		load := !simd && opc != 0 && !(size == 3 && opc == 2) // not a store or a prefetch
		var m uint32
		switch {
		case w>>24&1 == 1: // an unsigned offset
		case w>>21&1 == 0: // a 9-bit offset, its base written back before or after (bit 10)
			if w>>10&1 == 1 {
				m = regs(rn)
			}
		case w>>10&3 == 2: // a register offset
		case w>>10&3 == 0: // an atomic: ldadd, swp, ldapr (st* are of the zero register)
			load = !simd
		default: // ldraa, ldrab, the base written back by bit 11
			load = !simd
			if w>>11&1 == 1 {
				m = regs(rn)
			}
		}
		if load {
			m |= regs(rt)
		}
		return m
	case simd && w&0x38000000 == 0x08000000: // SIMD structures, the base written back after
		if w>>23&1 == 1 {
			return regs(rn)
		}
		return 0
	}
	return all
}

// isHint is whether an A64 instruction is a hint (nop, bti, pacibsp, autia1716 and their kin).
func isHint(w uint32) bool { return w&0xFFFFF01F == 0xD503201F }

// addressWrites is the registers whose address an instruction changes: those it writes, but for
// signing a pointer, authenticating it or stripping its signature (pacda, autia, xpaci and the
// rest of data processing's one-source pointer authentication, and the hints paciasp,
// autia1716, xpaclri and their kin), which leave the address it is.
func addressWrites(w uint32) uint32 {
	if w&0xFFFF0000 == 0xDAC10000 || isHint(w) {
		return 0
	}
	return gprWrites(w)
}

// forget sets what a scanner that follows addresses knows of each register of m (as
// addressWrites has an instruction's) to none.
func forget[T any](regs *[32]T, m uint32, none T) {
	for ; m != 0; m &= m - 1 {
		regs[bits.TrailingZeros32(m)] = none
	}
}

func isPrologueStart(w uint32) bool {
	return w == 0xD503237F // PACIBSP
}

func isReturnInsn(w uint32) bool {
	return w == 0xD65F03C0 || w == 0xD65F0FFF || w == 0xD65F0BFF // RET / RETAB / RETAA
}

// followStub resolves a 3- or 4-instruction __auth_stubs trampoline into kernel text.
func (s *strippedIdx) followStub(addr uint64) uint64 {
	if !s.mapped4(addr) || !s.mapped4(addr+4) {
		return addr
	}
	w0, w1 := s.u32(addr), s.u32(addr+4)
	rd0, page, ok := decodeADRP(addr, w0)
	if !ok || (rd0 != 16 && rd0 != 17) {
		return addr
	}
	var gotAddr uint64
	if _, rn, imm, ok := decodeADDImm(w1); ok && rn == rd0 && (w1>>22)&1 == 0 {
		gotAddr = page + imm
	} else if _, rn, off, ok := decodeLDRU64(w1); ok && rn == rd0 {
		gotAddr = page + off
	} else {
		return addr
	}
	if !s.mapped8(gotAddr) {
		return addr
	}
	if dst := s.k.u64(gotAddr); s.inKernelText(dst) {
		return dst
	}
	return addr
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

func (s *strippedIdx) funcEntryOf(pc uint64) uint64 {
	b := s.bundleFor(pc)
	lo := s.kTextStart
	var starts []uint64
	if b != nil {
		lo = b.textStart
		starts = b.funcs
	}
	cur := pc &^ 3
	for step := 0; step < 4096 && cur >= lo; step++ {
		if s.mapped4(cur) && isPrologueStart(s.u32(cur)) {
			if cur >= lo+4 && s.mapped4(cur-4) && s.u32(cur-4) == 0xD503245F { // BTI C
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

func (s *strippedIdx) funcEnd(b *strippedBundle, fn uint64) uint64 {
	if b != nil {
		i, exact := slices.BinarySearch(b.funcs, fn)
		if exact && i+1 < len(b.funcs) {
			return b.funcs[i+1]
		}
	}
	return fn + 0x400
}

func (s *strippedIdx) findStrFuncs(b *strippedBundle, substr string) []uint64 {
	if b == nil {
		return nil
	}
	seen := map[uint64]bool{}
	var out []uint64
	for str, pcs := range b.strXrefs {
		if strings.Contains(str, substr) {
			for _, pc := range pcs {
				if fn := s.funcEntryOf(pc); fn != 0 && !seen[fn] {
					seen[fn] = true
					out = append(out, fn)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *strippedIdx) scanFuncBLs(fn uint64, maxInsns int) []blSite {
	if fn == 0 || !s.mapped4(fn) {
		return nil
	}
	var out []blSite
	btiPrefix := s.u32(fn) == 0xD503245F
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if !s.mapped4(pc) {
			break
		}
		w := s.u32(pc)
		if i > 0 && isPrologueStart(w) && !(i == 1 && btiPrefix) {
			break
		}
		if isBL, _, dst := decodeBranch(pc, w); isBL {
			out = append(out, blSite{pc, s.followStub(dst)})
		}
	}
	return out
}

func (s *strippedIdx) tailBranchTarget(fn uint64, maxInsns int) uint64 {
	if fn == 0 {
		return 0
	}
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if !s.mapped4(pc) {
			return 0
		}
		w := s.u32(pc)
		if isReturnInsn(w) {
			return 0
		}
		if _, isB, dst := decodeBranch(pc, w); isB {
			if dst < fn || dst >= fn+uint64(maxInsns*4) {
				return s.followStub(dst)
			}
		}
	}
	return 0
}

// callsVOff reports whether the kernel function at fn, within maxInsns and before the next
// prologue, makes a virtual call at vtable offset voff: `ldr x?, [x16, #voff]`, or
// `mov x17, #voff; add x16, x16, x17` for the PAC-signed form.
func (s *strippedIdx) callsVOff(fn, voff uint64, maxInsns int) bool {
	if !s.inKernelText(fn) || voff < 0x80 || voff%8 != 0 {
		return false
	}
	ldrMatch := uint32(0xF9400200) | uint32((voff/8)<<10)
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if !s.mapped4(pc) {
			break
		}
		w := s.u32(pc)
		if i > 0 && isPrologueStart(w) {
			break
		}
		if w&0xFFFFFFE0 == ldrMatch || (w&0xFFE0001F == 0xD2800011 && uint64((w>>5)&0xFFFF) == voff && s.u32(pc+4) == 0x8B110210) {
			return true
		}
	}
	return false
}

// vtableSlot reads vtable[slot] safely, stopping at an unmapped page or `0, 0` table header.
func (s *strippedIdx) vtableSlot(vt, slot uint64) (uint64, bool) {
	addr := vt + slot*8
	if !s.mapped8(addr) {
		return 0, false
	}
	v := s.k.u64(addr)
	if v == 0 {
		if !s.mapped8(addr+8) || s.k.u64(addr+8) == 0 {
			return 0, false
		}
	}
	return v, true
}

func (s *strippedIdx) vtableSlots(vt, startSlot, maxSlot uint64, visit func(slot, entry uint64) bool) {
	for slot := startSlot; slot < maxSlot; slot++ {
		entry, ok := s.vtableSlot(vt, slot)
		if !ok || !visit(slot, entry) {
			return
		}
	}
}

// sameSlot returns the entry of toVT at the slot where fromVT holds fn: the override in a
// subclass of a base method, or the base method a subclass overrides. 0 if not found.
func (s *strippedIdx) sameSlot(fromVT, fn, toVT uint64) uint64 {
	if fromVT == 0 || fn == 0 || toVT == 0 {
		return 0
	}
	var out uint64
	s.vtableSlots(fromVT, 14, 400, func(slot, entry uint64) bool {
		if entry != fn {
			return true
		}
		out, _ = s.vtableSlot(toVT, slot)
		return false
	})
	return out
}

func (s *strippedIdx) vtableLen(vt uint64) uint64 {
	var n uint64
	s.vtableSlots(vt, 2, 512, func(slot, entry uint64) bool {
		if slot >= 6 && !s.inAnyText(entry) {
			return false
		}
		n = slot + 1
		return true
	})
	return n
}

// addressIn returns the address a register was given just before pc (ADR, or ADRP+ADD), or 0.
func (s *strippedIdx) addressIn(reg uint32, pc uint64) uint64 {
	for at := pc - 4; at >= pc-32; at -= 4 {
		if !s.mapped4(at) {
			break
		}
		w := s.u32(at)
		if w&0x9F00001F == 0x10000000|reg { // ADR
			return uint64(int64(at) + (int64(int32((w>>5&0x7FFFF)<<13))>>11 | int64(w>>29&3)))
		}
		if rd, rn, imm, ok := decodeADDImm(w); ok && rd == reg && rn == reg && (w>>22)&1 == 0 {
			for up := at - 4; up >= at-16; up -= 4 {
				if !s.mapped4(up) {
					break
				}
				if d, page, ok := decodeADRP(up, s.u32(up)); ok && d == reg {
					return page + imm
				}
			}
			return 0
		}
	}
	return 0
}

const (
	argUnknown    = -1
	argZero       = -2
	argKernelTask = -3 // loaded from _kernel_task
)

// argsAtCalls tracks x0..x3 across moves in fn and evaluates atCall at each call instruction.
func (s *strippedIdx) argsAtCalls(fn uint64, atCall func(from *[32]int) string) string {
	var from [32]int
	for r := range from {
		from[r] = argUnknown
	}
	for r := 0; r < 4; r++ {
		from[r] = r
	}
	var adrp [32]uint64
	kernelTask := s.k.symByName["_kernel_task"]
	for i := uint64(0); i < 64; i++ {
		pc := fn + i*4
		if !s.mapped4(pc) {
			break
		}
		w := s.u32(pc)
		rd := int(w & 0x1F)
		set, arg, page := true, argUnknown, uint64(0) // what rd holds after w, if w sets it as followed here
		switch {
		case w == 0xD65F03C0 || w == 0xD65F0FFF: // ret, retab
			return ""
		case w&0xFFE0FFE0 == 0xAA0003E0: // mov xd, xm
			arg = from[(w>>16)&0x1F]
		case w&0xFFFFFFE0 == 0xD2800000: // mov xd, #0
			arg = argZero
		case w&0x9F000000 == 0x90000000:
			_, page, _ = decodeADRP(pc, w)
		case w&0xFF800000 == 0x91000000:
			_, rn, imm, _ := decodeADDImm(w)
			page = adrp[rn] + imm
		case w&0xFFC00000 == 0xF9400000:
			_, rn, off, _ := decodeLDRU64(w)
			if kernelTask != 0 && adrp[rn] != 0 && adrp[rn]+off == kernelTask {
				arg = argKernelTask
			}
		case w&0xFFFFF800 == 0xD73F0800, w&0xFFFFF81F == 0xD63F081F, w&0xFFFFFC1F == 0xD63F0000, w&0xFC000000 == 0x94000000:
			if what := atCall(&from); what != "" {
				return what
			}
			set = false
		default:
			set = false
		}
		m := addressWrites(w)
		forget(&from, m, argUnknown)
		forget(&adrp, m, 0)
		if set {
			from[rd], adrp[rd] = arg, page
		}
	}
	return ""
}

// ---- Stage 1: Generic OSMetaClass & Vtable Discovery ----

func isCXXIdent(str string) bool {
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

func (s *strippedIdx) decodeBundleClasses(b *strippedBundle, ctorCounts map[uint64]int) []*strippedClass {
	k := s.k
	sec := b.file.Section("__DATA_CONST", "__mod_init_func")
	if sec == nil {
		return nil
	}
	var decoded []*strippedClass
	base := k.toEL0(sec.Addr)
	for i := uint64(0); i < sec.Size/8; i++ {
		if !s.mapped8(base + i*8) {
			break
		}
		fn := k.u64(base + i*8)
		if fn == 0 {
			continue
		}
		var regs [32]uint64
		var lastClass *strippedClass
		for j := range 256 {
			pc := fn + uint64(j*4)
			if !s.mapped4(pc) {
				break
			}
			w := s.u32(pc)
			if isReturnInsn(w) {
				break
			}
			rd := w & 0x1F
			var val uint64 // what rd holds after w, as followed here
			switch {
			case w&0x9F000000 == 0x90000000:
				_, val, _ = decodeADRP(pc, w)
			case w&0xFF800000 == 0x91000000:
				_, rn, imm, _ := decodeADDImm(w)
				val = regs[rn] + imm
			case w&0xFFE0FFE0 == 0xAA0003E0:
				val = regs[(w>>16)&0x1F]
			case w&0xFFC00000 == 0xF9400000:
				_, rn, off, _ := decodeLDRU64(w)
				if addr := regs[rn] + off; s.mapped8(addr) {
					val = k.u64(addr)
				}
			case w>>26 == 0x25: // BL OSMetaClass ctor
				_, _, rawDst := decodeBranch(pc, w)
				dst := s.followStub(rawDst)
				if regs[1] != 0 && s.mapped4(regs[1]) {
					if name := k.cstr(regs[1]); isCXXIdent(name) && regs[0] >= kextImageBase {
						if ctorCounts != nil {
							ctorCounts[dst]++
						}
						cls := &strippedClass{
							name:      name,
							bundle:    b,
							metaAddr:  regs[0],
							superMeta: regs[2],
						}
						s.classes[name] = cls
						decoded = append(decoded, cls)
						lastClass = cls
						if !k.checkingShapes {
							mc := &kextMetaClass{
								name:      name,
								metaAddr:  regs[0],
								superAddr: regs[2],
							}
							k.metaClasses[name] = mc
							k.metaByAddr[regs[0]] = mc
						}
					}
				}
			case w&0xFFC00000 == 0xF9000000: // STR Xt, [Xn, #imm]
				if lastClass != nil && lastClass.metaVT == 0 {
					if s.inConst(regs[rd]) && regs[rd] >= 16 {
						lastClass.metaVT = regs[rd] - 16
					}
				}
			}
			forget(&regs, addressWrites(w), 0)
			if val != 0 {
				regs[rd] = val
			}
		}
	}
	return decoded
}

// extractClassVT inspects a class's MetaClass::alloc() implementation, returning its own vtable
// (classVT, i.e., the last __DATA_CONST.__const vtable stored into the allocated object),
// the very first vtable stored by the base constructor (firstVT), the allocator function called,
// and whether zalloc flags/patterns were passed.
func (s *strippedIdx) extractClassVT(allocFn uint64) (classVT, firstVT, allocCall uint64, sawZallocFlags bool) {
	if !s.inAnyText(allocFn) || allocFn < kextImageBase {
		return 0, 0, 0, false
	}
	k := s.k
	isVtable := func(addr uint64) bool {
		if !s.inConst(addr) || addr < 16 || !s.mapped8(addr-16) || !s.mapped8(addr-8) || !s.mapped8(addr) {
			return false
		}
		if k.u64(addr-16) != 0 || k.u64(addr-8) != 0 {
			return false
		}
		return s.inAnyText(k.u64(addr))
	}
	scanCtor := func(dst uint64) (first, last uint64) {
		var r2 [32]uint64
		for j := range 64 {
			p2 := dst + uint64(j*4)
			if !s.mapped4(p2) {
				break
			}
			w2 := s.u32(p2)
			if isReturnInsn(w2) {
				break
			}
			if rd, page, ok := decodeADRP(p2, w2); ok {
				r2[rd] = page
			} else if rd, rn, imm, ok := decodeADDImm(w2); ok {
				a2 := r2[rn] + imm
				r2[rd] = a2
				if isVtable(a2) {
					vt2 := a2 - 16
					if first == 0 {
						first = vt2
					}
					last = vt2
				}
			}
		}
		return first, last
	}
	var regs [32]uint64
	var vt, nf uint64
	for i := range 64 {
		pc := allocFn + uint64(i*4)
		if !s.mapped4(pc) {
			break
		}
		w := s.u32(pc)
		if isReturnInsn(w) {
			break
		}
		switch {
		case w&0x9F000000 == 0x90000000:
			rd, page, _ := decodeADRP(pc, w)
			regs[rd] = page
		case w&0xFF800000 == 0x91000000:
			rd, rn, imm, _ := decodeADDImm(w)
			addr := regs[rn] + imm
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
			_, _, rawDst := decodeBranch(pc, w)
			dst := s.followStub(rawDst)
			if nf == 0 {
				nf = dst
			} else if vt == 0 {
				if firstCtor, lastCtor := scanCtor(dst); lastCtor != 0 {
					vt = lastCtor
					if firstVT == 0 {
						firstVT = firstCtor
					}
				}
			}
		case w>>26 == 0x05: // B (tail-call to C++ constructor after operator new)
			_, _, rawDst := decodeBranch(pc, w)
			dst := s.followStub(rawDst)
			if nf != 0 && vt == 0 {
				if firstCtor, lastCtor := scanCtor(dst); lastCtor != 0 {
					vt = lastCtor
					if firstVT == 0 {
						firstVT = firstCtor
					}
				}
			}
			return vt, firstVT, nf, sawZallocFlags
		}
	}
	return vt, firstVT, nf, sawZallocFlags
}

func (s *strippedIdx) evalReturnADRPADD(fn uint64) uint64 {
	if !s.inKernelText(fn) {
		return 0
	}
	var regs [32]uint64
	for i := range 10 {
		pc := fn + uint64(i*4)
		if !s.mapped4(pc) {
			break
		}
		w := s.u32(pc)
		if rd, page, ok := decodeADRP(pc, w); ok {
			regs[rd] = page
		} else if rd, rn, imm, ok := decodeADDImm(w); ok {
			regs[rd] = regs[rn] + imm
		} else if w&0x9F00001F == 0x10000000 { // ADR X0, ...
			regs[0] = uint64(int64(pc) + (int64(int32((w>>5&0x7FFFF)<<13))>>11 | int64(w>>29&3)))
		} else if w&0xFFE0FFE0 == 0xAA0003E0 { // MOV Xd, Xm
			regs[w&0x1F] = regs[(w>>16)&0x1F]
		} else if isReturnInsn(w) {
			return regs[0]
		} else if i > 0 && isPrologueStart(w) {
			break
		}
	}
	return 0
}

func (s *strippedIdx) resolveKernelClasses(kernB *strippedBundle) {
	k := s.k
	ctorCounts := map[uint64]int{}
	classes := s.decodeBundleClasses(kernB, ctorCounts)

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
		// When __kalloc_type uses zone views (ktSizeOff != 0), OSMetaClass's constructor
		// calls _kalloc_type_impl_external as its first BL; resolving it now prevents
		// unpatched zone_view->z_pcpu dereferences when booting kernel C++ objects.
		if k.ktSizeOff != 0 {
			if bls := s.scanFuncBLs(ctors[0].addr, 48); len(bls) > 0 && s.inKernelText(bls[0].dst) {
				k.registerSymbol("_kalloc_type_impl_external", bls[0].dst)
			}
		}
	}
	if len(ctors) > 1 {
		k.registerSymbol("__ZN11OSMetaClassC2EPKcPKS_jPP4zoneS1_19zone_create_flags_t", ctors[1].addr)
	}

	// Discover MetaClass::alloc() vtable slot once by comparing OSDictionary vs OSArray.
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
			vt1, _, new1, isZ1 := s.extractClassVT(f1)
			vt2, _, new2, _ := s.extractClassVT(f2)
			if vt1 != 0 && vt2 != 0 && vt1 != vt2 && new1 != 0 && new1 == new2 {
				s.allocSlot = slot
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

	s.populateBundleVtables(classes)

	// Identify OSObject::getMetaClass() slot via OSDictionary/OSArray vtables returning their gMetaClass,
	// then pinpoint __ZTV8OSObject directly in com.apple.kernel even before external bundles load.
	if dictCls != nil && arrCls != nil && dictCls.classVT != 0 && arrCls.classVT != 0 {
		for slot := uint64(2); slot < 16; slot++ {
			dFn, okD := s.vtableSlot(dictCls.classVT, slot)
			aFn, okA := s.vtableSlot(arrCls.classVT, slot)
			if okD && okA && s.evalReturnADRPADD(dFn) == dictCls.metaAddr && s.evalReturnADRPADD(aFn) == arrCls.metaAddr {
				s.metaSlot = slot
				break
			}
		}
		if s.metaSlot != 0 && s.objectVT == 0 {
			if objCls := s.classes["OSObject"]; objCls != nil && objCls.metaAddr != 0 {
				concreteVTs := map[uint64]bool{}
				for _, c := range s.classes {
					if c.classVT != 0 {
						concreteVTs[c.classVT] = true
					}
				}
				for _, sec := range s.kern.Sections {
					if sec.Seg != "__DATA_CONST" || sec.Name != "__const" {
						continue
					}
					base := k.toEL0(sec.Addr)
					end := base + sec.Size
					for va := base; va+(s.metaSlot+1)*8 <= end; va += 8 {
						if concreteVTs[va] || !s.mapped8(va) || k.u64(va) != 0 || k.u64(va+8) != 0 {
							continue
						}
						metaFn, okM := s.vtableSlot(va, s.metaSlot)
						if !okM || s.evalReturnADRPADD(metaFn) != objCls.metaAddr {
							continue
						}
						shared := 0
						for sl := uint64(4); sl < s.metaSlot; sl++ {
							if fn := k.u64(va + sl*8); fn != 0 && fn == k.u64(dictCls.classVT+sl*8) {
								shared++
							}
						}
						if shared >= 2 {
							s.objectVT = va
							k.registerSymbol("__ZTV8OSObject", va)
							k.registerSymbol("__ZNK8OSObject12getMetaClassEv", metaFn)
							break
						}
					}
					if s.objectVT != 0 {
						break
					}
				}
			}
		} else if s.metaSlot != 0 && s.objectVT != 0 {
			if metaFn, ok := s.vtableSlot(s.objectVT, s.metaSlot); ok && s.inKernelText(metaFn) {
				k.registerSymbol("__ZNK8OSObject12getMetaClassEv", metaFn)
			}
		}
	}

	if k.symByName["__ZTV8OSObject"] == 0 && dictCls != nil && dictCls.classVT != 0 {
		k.registerSymbol("__ZTV8OSObject", dictCls.classVT)
	}
}

func (s *strippedIdx) populateBundleVtables(classes []*strippedClass) {
	if s.allocSlot == 0 || len(classes) == 0 {
		return
	}
	k := s.k
	sorted := slices.Clone(classes)
	slices.SortFunc(sorted, func(a, b *strippedClass) int {
		return strings.Compare(a.name, b.name)
	})

	var objectMeta uint64
	if objCls := s.classes["OSObject"]; objCls != nil {
		objectMeta = objCls.metaAddr
	}
	dictCls := s.classes["OSDictionary"]
	objectVTs := map[uint64]int{}
	typedNewCounts := map[uint64]int{}
	typedDelCounts := map[uint64]int{}

	for _, cls := range sorted {
		if cls.metaVT == 0 {
			continue
		}
		if !s.mapped8(cls.metaVT + s.allocSlot*8) {
			continue
		}
		cls.allocFn = k.u64(cls.metaVT + s.allocSlot*8)
		vt, firstVT, newFn, isZ := s.extractClassVT(cls.allocFn)
		cls.classVT = vt
		isKernelClass := cls.bundle == s.kernB

		if objectMeta != 0 && cls.superMeta == objectMeta && firstVT != 0 && firstVT != vt {
			objectVTs[firstVT]++
		}
		if newFn != 0 {
			if isZ && k.symByName["_zalloc_ext"] == 0 {
				k.registerSymbol("_zalloc_ext", newFn)
				k.patchAddr(newFn, "_zalloc_ext_stripped", kpiZallocExt)
			} else if !isZ && !isKernelClass && s.inKernelText(newFn) {
				typedNewCounts[newFn]++
			}
		}
		k.metaAlloc[cls.name] = kextMetaAlloc{
			metaAddr: cls.metaAddr,
			allocFn:  cls.allocFn,
			classVT:  cls.classVT,
		}
		if sym, ok := exportedVtableSyms[cls.name]; ok && cls.classVT != 0 {
			k.registerSymbol(sym, cls.classVT)
		}

		// External-bundle deleting destructors (slot 3) tail-branch into OSObject_typed_operator_delete.
		if !isKernelClass && cls.classVT != 0 && s.mapped8(cls.classVT+3*8) {
			if d0 := k.u64(cls.classVT + 3*8); cls.bundle != nil && d0 >= cls.bundle.textStart && d0 < cls.bundle.textEnd {
				if to := s.tailBranchTarget(d0, 32); to != 0 && s.inKernelText(to) {
					typedDelCounts[to]++
				}
			}
		}
	}

	if s.objectVT == 0 && len(objectVTs) == 1 && dictCls != nil && dictCls.classVT != 0 {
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
				if s.metaSlot != 0 {
					if mfn, ok := s.vtableSlot(vt, s.metaSlot); ok && s.inKernelText(mfn) {
						k.registerSymbol("__ZNK8OSObject12getMetaClassEv", mfn)
					}
				}
				if s.freeSlot != 0 {
					if fn := k.u64(vt + s.freeSlot*8); s.inKernelText(fn) {
						k.registerSymbol("__ZN8OSObject4freeEv", fn)
					}
				}
			} else if k.auditHits != nil {
				fmt.Fprintf(os.Stderr, "stripped resolver: %#x is stored first by classes under OSObject and shares %d methods with OSDictionary's\n", vt, shared)
			}
		}
	} else if s.objectVT == 0 && k.auditHits != nil && classes[0].bundle != s.kernB {
		fmt.Fprintf(os.Stderr, "stripped resolver: OSObject's vtable not told: %d candidates (objectMeta=%#x): %v\n", len(objectVTs), objectMeta, objectVTs)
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

	if k.symByName["_OSObject_typed_operator_delete"] == 0 && len(typedDelCounts) > 0 {
		var typedDel uint64
		for to, n := range typedDelCounts {
			if n >= 2 && (typedDel == 0 || n > typedDelCounts[typedDel] || (n == typedDelCounts[typedDel] && to < typedDel)) {
				typedDel = to
			}
		}
		if typedDel != 0 {
			k.registerSymbol("_OSObject_typed_operator_delete", typedDel)
		}
	}
}

// patchKallocSites scans b's __TEXT_EXEC.__text for call sites passing __DATA_CONST.__kalloc_type
// or __kalloc_var in x0 and patches newly discovered kernel alloc/free wrappers.
func (s *strippedIdx) patchKallocSites(b *strippedBundle) {
	if b == nil || (b.ktRng.lo == 0 && b.kvRng.lo == 0) {
		return
	}
	k := s.k
	code := b.code
	var regs [32]uint64
	var immX1 [32]bool
	ktAlloc, ktFree, kvAlloc, kvFree := map[uint64]int{}, map[uint64]int{}, map[uint64]int{}, map[uint64]int{}

	for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
		w := le.Uint32(code[off:])
		pc := b.textStart + off
		rd := w & 0x1F
		set, val, imm := true, uint64(0), false // what rd holds after w, if w sets it as followed here
		switch {
		case w == 0xD503237F || w == 0xD65F03C0 || w == 0xD65F0FFF:
			regs = [32]uint64{}
			immX1 = [32]bool{}
			set = false
		case w&0x9F000000 == 0x90000000:
			_, val, _ = decodeADRP(pc, w)
		case w&0xFF800000 == 0x91000000:
			_, rn, add, _ := decodeADDImm(w)
			val = regs[rn] + add
		case w&0x7F800000 == 0x52800000: // MOVZ
			val, imm = uint64((w>>5)&0xFFFF), true
		case w&0x7F800000 == 0x72800000: // MOVK (preserve immX1)
			val, imm = regs[rd], immX1[rd]
		case w&0x7F8003E0 == 0x320003E0: // ORR Wd/Xd, WZR/XZR, #imm
			imm = true
		case w&0xFFE0FFE0 == 0xAA0003E0, w&0xFFE0FFE0 == 0x2A0003E0: // MOV Xd, Xm / MOV Wd, Wm
			if rm := (w >> 16) & 0x1F; rm == 31 {
				imm = true
			} else {
				val, imm = regs[rm], immX1[rm]
			}
		case w>>26 == 0x25: // BL
			set = false
			_, _, rawDst := decodeBranch(pc, w)
			dst := s.followStub(rawDst)
			if s.inKernelText(dst) {
				x0 := regs[0]
				var nextW uint32
				if off+8 <= uint64(len(code)) {
					nextW = le.Uint32(code[off+4:])
				}
				usesRet := nextW&0xFF00001F == 0xB4000000 || nextW&0xFF00001F == 0xB5000000 ||
					(nextW&0xFFE0FFE0 == 0xAA0003E0 && (nextW>>16)&0x1F == 0) ||
					(nextW&0xFFC0001F == 0xF9000000)
				if b.ktRng.contains(x0) {
					if immX1[1] || usesRet {
						ktAlloc[dst]++
					} else {
						ktFree[dst]++
					}
				} else if b.kvRng.contains(x0) {
					if usesRet {
						kvAlloc[dst]++
					} else {
						kvFree[dst]++
					}
				}
			}
		default:
			set = false
		}
		m := addressWrites(w)
		forget(&regs, m, 0)
		forget(&immX1, m, false)
		if set {
			regs[rd], immX1[rd] = val, imm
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
	minKTAlloc := 1
	if len(ktAlloc) > 1 {
		for _, n := range ktAlloc {
			if n >= 2 {
				minKTAlloc = 2
				break
			}
		}
	}
	for _, dst := range sortedKeys(ktAlloc) {
		if ktAlloc[dst] >= minKTAlloc && k.traps[dst] == nil && k.symByAddr[dst] == "" {
			k.patchAddr(dst, "_kalloc_type_impl_"+b.id, kpiKallocTypeImpl)
		}
	}
	for _, dst := range sortedKeys(ktFree) {
		if ktFree[dst] >= 1 && ktAlloc[dst] == 0 && k.traps[dst] == nil && k.symByAddr[dst] == "" {
			k.patchAddr(dst, "_kfree_type_impl_"+b.id, kpiFreeSecondArg)
		}
	}
	for _, dst := range sortedKeys(kvAlloc) {
		if kvAlloc[dst] >= 1 && k.traps[dst] == nil && k.symByAddr[dst] == "" {
			k.patchAddr(dst, "_kalloc_type_var_impl_"+b.id, kpiKallocTypeVarImpl)
		}
	}
	for _, dst := range sortedKeys(kvFree) {
		if kvFree[dst] >= 1 && kvAlloc[dst] == 0 && k.traps[dst] == nil && k.symByAddr[dst] == "" {
			k.patchAddr(dst, "_kfree_type_var_impl_"+b.id, kpiFreeSecondArg)
		}
	}
}

// ---- Stage 2: Core Boot Anchors ----

func (s *strippedIdx) resolveCoreBoot() {
	k := s.k
	kb := s.kernB

	// 1. _panic from "wrong externalMethod for IOUserClient2022"
	for _, fn := range s.findStrFuncs(kb, "wrong externalMethod for IOUserClient2022") {
		if bls := s.scanFuncBLs(fn, 24); len(bls) > 0 {
			k.registerSymbol("_panic", bls[len(bls)-1].dst)
			break
		}
	}

	// 2. OSObject base vtable methods (from OSDictionary / OSArray shared OSObject slots).
	dictCls := s.classes["OSDictionary"]
	arrCls := s.classes["OSArray"]
	if dictCls != nil && arrCls != nil && dictCls.classVT != 0 && arrCls.classVT != 0 {
		s.vtableSlots(dictCls.classVT, 4, 28, func(slot, f1 uint64) bool {
			f2, ok := s.vtableSlot(arrCls.classVT, slot)
			if !ok {
				return false
			}
			if f1 == 0 || f1 != f2 || !s.mapped4(f1) || !s.mapped4(f1+4) {
				return true
			}
			if s.u32(f1) == 0x52800020 && s.u32(f1+4) == 0xD65F03C0 { // mov w0, #1; ret -> OSObject::init()
				k.registerSymbol("__ZN8OSObject4initEv", f1)
			}
			return true
		})
		k.registerSymbol("__ZNK8OSObject6retainEv", k.u64(dictCls.classVT+6*8))
		k.registerSymbol("__ZNK8OSObject7releaseEv", k.u64(dictCls.classVT+7*8))
		k.registerSymbol("__ZNK8OSObject13taggedReleaseEPKv", k.u64(dictCls.classVT+12*8))

		// Discover free() vtable slot dynamically from OSObject::taggedRelease(const void*, int) (slot 13).
		tr2 := k.u64(dictCls.classVT + 13*8)
		var freeSlot uint64
		for i := range 96 {
			pc := tr2 + uint64(i*4)
			if !s.mapped4(pc) {
				break
			}
			w := s.u32(pc)
			if isReturnInsn(w) {
				break
			}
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
			if s.objectVT != 0 {
				if fn := k.u64(s.objectVT + freeSlot*8); s.inKernelText(fn) {
					k.registerSymbol("__ZN8OSObject4freeEv", fn)
				}
			}
			if k.symByName["__ZN8OSObject4freeEv"] == 0 {
				freeCounts := map[uint64]int{}
				for _, cls := range s.classes {
					if cls.bundle != kb || cls.classVT == 0 {
						continue
					}
					if fn := k.u64(cls.classVT + freeSlot*8); s.inKernelText(fn) && s.u32(fn) != 0xD65F03C0 {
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
			for clsName, sym := range map[string]string{
				"OSSymbol":                  "__ZN8OSSymbol4freeEv",
				"IOMemoryMap":               "__ZN11IOMemoryMap4freeEv",
				"OSSerialize":               "__ZN11OSSerialize4freeEv",
				"IOBufferMemoryDescriptor":  "__ZN24IOBufferMemoryDescriptor4freeEv",
				"IOGeneralMemoryDescriptor": "__ZN25IOGeneralMemoryDescriptor4freeEv",
				"IOSubMemoryDescriptor":     "__ZN21IOSubMemoryDescriptor4freeEv",
			} {
				if cls := s.classes[clsName]; cls != nil && cls.classVT != 0 {
					k.registerSymbol(sym, k.u64(cls.classVT+freeSlot*8))
				}
			}
			if regCls := s.classes["IORegistryEntry"]; regCls != nil && regCls.classVT != 0 {
				if regFree := k.u64(regCls.classVT + freeSlot*8); s.inKernelText(regFree) {
					bls := s.scanFuncBLs(regFree, 200)
					for i, b := range bls {
						if b.pc >= regFree+8 && s.u32(b.pc-8) == 0xF9400A81 && s.u32(b.pc-4) == 0xAA1403E0 {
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

		// OSDictionary's deleting destructor D0 tail-branches to zfree_ext where kernel classes
		// own private zones (iOS, 2 args) vs typed_operator_delete (macOS, 3 args passing size in w2).
		if d0 := k.u64(dictCls.classVT + 3*8); d0 != 0 {
			if zf := s.tailBranchTarget(d0, 48); s.inKernelText(zf) && !s.passesArg2Immediate(d0, 48) {
				k.patchAddr(zf, "_zfree_ext_stripped", kpiZfreeExt)
			}
		}
	}

	// 3. _OSlibkernInit -> _lck_mtx_alloc_init, OSMetaClass::preModLoad, OSMetaClass::postModLoad, OSSymbol::withCStringNoCopy.
	for _, fn := range s.findStrFuncs(kb, "OSRuntime: C++ runtime failed to initialize.") {
		k.registerSymbol("_OSlibkernInit", fn)
		bls := s.scanFuncBLs(fn, 64)
		if len(bls) >= 4 {
			k.registerSymbol("_lck_mtx_alloc_init", bls[0].dst)
			cppBLs := s.scanFuncBLs(bls[3].dst, 160)
			if len(cppBLs) >= 2 {
				k.registerSymbol("__ZN11OSMetaClass10preModLoadEPKc", cppBLs[0].dst)
				for i := len(cppBLs) - 1; i >= 1; i-- {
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
	if postMod := k.symByName["__ZN11OSMetaClass11postModLoadEPv"]; postMod != 0 {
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

	// 4. IOService::initialize ("IOServiceTerminateThread") -> IOStartIOKit, IORegistryEntry::initialize,
	//    _IORecursiveLockAlloc, _kernel_thread_start, _semaphore_create, PE_state.bootArgs, lock globals.
	for _, pc := range kb.strXrefs["IOServiceTerminateThread"] {
		svcInit := s.funcEntryOf(pc)
		if svcInit == 0 {
			continue
		}
		k.registerSymbol("__ZN9IOService10initializeEv", svcInit)
		for _, callPC := range kb.callers[svcInit] {
			ioStart := s.funcEntryOf(callPC)
			if ioStart == 0 {
				continue
			}
			k.ioStartIOKitAddr = ioStart
			bls := s.scanFuncBLs(ioStart, 48)
			for i, b := range bls {
				if b.dst == svcInit && i >= 2 {
					for j := i - 1; j >= 0 && j >= i-2; j-- {
						if s.u32(bls[j].pc+4) == 0xAA0003F3 { // mov x19, x0
							k.registerSymbol("__ZN15IORegistryEntry10initializeEv", bls[j].dst)
							break
						}
					}
					if k.symByName["__ZN15IORegistryEntry10initializeEv"] == 0 {
						k.registerSymbol("__ZN15IORegistryEntry10initializeEv", bls[i-1].dst)
					}
				}
			}
			mtxAlloc := k.symByName["_lck_mtx_alloc_init"]
			seenMtx := 0
			initLockStoreAfter := func(callPC uint64) {
				if k.checkingShapes {
					return
				}
				var lregs [32]uint64
				for off := uint64(4); off <= 24; off += 4 {
					p := callPC + off
					w := s.u32(p)
					if rd, page, ok := decodeADRP(p, w); ok {
						lregs[rd] = page
					} else if w&0xFFC0001F == 0xF9000000 { // STR X0, [Xn, #imm*8]
						rn := (w >> 5) & 0x1F
						if lregs[rn] != 0 {
							addr := lregs[rn] + uint64((w>>10)&0xFFF)*8
							if s.mapped8(addr) && k.u64(addr) == 0 {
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

		// Zero-page PE_state.bootArgs so native PE_parse_boot_argn runs safely.
		var regs [32]uint64
		var lastLDR [32]uint64
		for i := range 256 {
			cur := svcInit + uint64(i*4)
			w := s.u32(cur)
			if i > 0 && isPrologueStart(w) {
				break
			}
			rd, page, loaded := w&31, uint64(0), uint64(0) // what rd is after, of a page or of a load from where
			switch {
			case w&0x9F000000 == 0x90000000:
				_, page, _ = decodeADRP(cur, w)
			case w&0xFFC00000 == 0xF9400000:
				_, rn, off, _ := decodeLDRU64(w)
				if regs[rn] != 0 {
					loaded = regs[rn] + off
				}
			case w&0xFFFFFC1F == 0x9101B000: // ADD X0, Xn, #0x6c (CommandLine)
				rn := (w >> 5) & 0x1F
				if !k.checkingShapes {
					if ptrAddr := lastLDR[rn]; ptrAddr != 0 && s.mapped8(ptrAddr) && k.u64(ptrAddr) == 0 {
						k.write(ptrAddr, le64(k.mallocZero(pageSize)))
					}
				}
			case w&0xFF800000 == 0x91000000:
				_, rn, imm, _ := decodeADDImm(w)
				if regs[rn] != 0 {
					page = regs[rn] + imm
				}
			}
			m := addressWrites(w)
			forget(&regs, m, 0)
			forget(&lastLDR, m, 0)
			if page != 0 {
				regs[rd] = page
			}
			if loaded != 0 {
				lastLDR[rd] = loaded
			}
		}

		// kernel_thread_start before "IOServiceTerminateThread"
		for off := uint64(4); off <= 0x40; off += 4 {
			if w := s.u32(pc - off); w>>26 == 0x25 {
				_, _, dst := decodeBranch(pc-off, w)
				sets := s.u32(pc-off-4) == 0x12800002 || s.u32(pc-off-8) == 0x12800002 || s.u32(pc-off-12) == 0x12800002
				keeps := false
				for p := dst; p < dst+48 && s.u32(p)&0x7C000000 != 0x14000000; p += 4 {
					keeps = keeps || s.u32(p)&0xFFFFFFE0 == 0xAA0203E0
				}
				switch {
				case s.u32(dst) == 0xAA0203E3 && s.u32(dst+4) == 0x12800002 && s.u32(dst+8)&0xFC000000 == 0x14000000:
					k.registerSymbol("_kernel_thread_start", dst)
				case sets:
					k.registerSymbol("_kernel_thread_start_priority_internal", dst)
				case keeps:
					k.registerSymbol("_kernel_thread_start", dst)
				}
				if termThread := s.addressIn(16, pc-off); termThread != 0 && s.inKernelText(termThread) {
					for _, tb := range s.scanFuncBLs(termThread, 240) {
						if !s.inKernelText(tb.dst) {
							continue
						}
						for j := range 16 {
							p := tb.dst + uint64(j*4)
							if !s.mapped4(p + 4) {
								break
							}
							if s.u32(p) == 0xAA0103F3 && s.u32(p+4) == 0x7101003F {
								k.registerSymbol("_lck_mtx_sleep", tb.dst)
								break
							}
						}
						if k.symByName["_lck_mtx_sleep"] != 0 {
							break
						}
					}
				}
				break
			}
		}
		for _, b := range s.scanFuncBLs(svcInit, 1600) {
			if b.pc >= svcInit+8 && s.u32(b.pc-8) == 0x52800002 && (s.u32(b.pc-4) == 0x52800003 || s.u32(b.pc-4) == 0xD2800003) {
				k.registerSymbol("_semaphore_create", b.dst)
				break
			}
		}
		break
	}

	// 5. _gIODTPlane, IORegistryEntry::makePlane, IORegistryEntry::attachToParent from "IODeviceTree".
	for _, pc := range kb.strXrefs["IODeviceTree"] {
		var makePlane, dtPlaneOff uint64
		var regs [32]uint64
		for j := uint64(1); j <= 12; j++ {
			cur := pc + j*4
			w := s.u32(cur)
			forget(&regs, addressWrites(w), 0)
			if w>>26 == 0x25 && makePlane == 0 {
				_, _, makePlane = decodeBranch(cur, w)
			} else if makePlane != 0 && w&0x9F000000 == 0x90000000 {
				rd, page, _ := decodeADRP(cur, w)
				regs[rd] = page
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
		if dtPlane := k.symByName["_gIODTPlane"]; dtPlane != 0 {
			if regCls := s.classes["IORegistryEntry"]; regCls != nil && regCls.classVT != 0 {
				voffFromLDR := func(at uint64) uint64 {
					for m := uint64(1); m <= 12; m++ {
						mw := s.u32(at + m*4)
						if mw&0xFFE0001F == 0xD2800011 && s.u32(at+(m+1)*4) == 0x8B110210 {
							return uint64((mw >> 5) & 0xFFFF)
						}
					}
					return 0
				}
				for j := uint64(12); j <= 600; j++ {
					cur := pc + j*4
					w := s.u32(cur)
					if isPrologueStart(w) {
						break
					}
					if w&0xFFC0001F == 0xF9400002 && uint64((w>>10)&0xFFF)*8 == dtPlaneOff {
						if voff := voffFromLDR(cur); voff >= 0x80 && voff%8 == 0 {
							slot := voff/8 + 2
							k.registerSymbol("__ZN15IORegistryEntry14attachToParentEPS_PK15IORegistryPlane", k.u64(regCls.classVT+slot*8))
							break
						}
					}
				}
				if k.symByName["__ZN15IORegistryEntry14attachToParentEPS_PK15IORegistryPlane"] == 0 {
					code := kb.code
					var gRegs [32]uint64
					for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
						cur := kb.textStart + off
						w := le.Uint32(code[off:])
						if rd, page, ok := decodeADRP(cur, w); ok {
							gRegs[rd] = page
						} else if rt, rn, lo, ok := decodeLDRU64(w); ok && rt == 2 && gRegs[rn]+lo == dtPlane {
							if voff := voffFromLDR(cur); voff >= 0x80 && voff%8 == 0 {
								slot := voff/8 + 2
								k.registerSymbol("__ZN15IORegistryEntry14attachToParentEPS_PK15IORegistryPlane", k.u64(regCls.classVT+slot*8))
								break
							}
						}
					}
				}
			}
			break
		}
	}

	if fn := s.currentTask(kb); fn != 0 {
		k.registerSymbol("_current_task", fn)
	}
	if fn := s.currentProc(kb); fn != 0 {
		k.registerSymbol("_current_proc", fn)
	}
	if fn := smrHashInit(kb); fn != 0 {
		k.registerSymbol("_smr_hash_init", fn)
	}
	s.resolveROZoneCalls()

	// 6. gRegistryRoot global address from IORegistryEntry::initialize().
	if regInit := k.symByName["__ZN15IORegistryEntry10initializeEv"]; regInit != 0 {
		var regs [32]uint64
		for i := range 96 {
			pc := regInit + uint64(i*4)
			w := s.u32(pc)
			if isReturnInsn(w) {
				break
			}
			if rd, page, ok := decodeADRP(pc, w); ok {
				regs[rd] = page
			} else if w&0xFFC00000 == 0xF9000000 { // STR Xt, [Xn, #imm*8]
				rn := (w >> 5) & 0x1F
				off := uint64((w>>10)&0xFFF) * 8
				if regs[rn] != 0 {
					k.gRegistryRootAddr = regs[rn] + off
				}
			}
		}
	}
}

// resolveProcCalls finds proc_self, proc_uniqueid and proc_rele where a kext takes the calling process,
// asks for its unique id and lets it go, as AppleSEPKeyStore does for each client. The functions
// themselves say which they are: proc_self falls back to the same global (kernproc) as
// current_proc, and proc_uniqueid compares its argument with it.
func (s *strippedIdx) resolveProcCalls(b *strippedBundle) {
	kernproc := s.kernprocFallback(s.k.symByName["_current_proc"])
	if kernproc == 0 || s.k.symByName["_proc_uniqueid"] != 0 {
		return
	}
	for i := 0; i+28 <= len(b.code); i += 4 {
		// bl self; cbz x0; mov xN, x0; bl uniqueid; (keep it); mov x0, xN; bl rele
		keep := le.Uint32(b.code[i+8:])
		if le.Uint32(b.code[i+4:])&0xFF00001F != 0xB4000000 || keep&0xFFFFFFE0 != 0xAA0003E0 ||
			le.Uint32(b.code[i+20:]) != 0xAA0003E0|keep&0x1F<<16 {
			continue
		}
		self, id, rele := s.kernelCall(b, i), s.kernelCall(b, i+12), s.kernelCall(b, i+24)
		if self == 0 || id == 0 || rele == 0 {
			continue
		}
		if s.kernprocFallback(self) == kernproc && s.procUniqueIDKernproc(id) == kernproc {
			s.k.registerSymbol("_proc_self", self)
			s.k.registerSymbol("_proc_uniqueid", id)
			s.k.registerSymbol("_proc_rele", rele)
			return
		}
	}
}

// resolveProcCredential finds kauth_cred_proc_ref and kauth_cred_unref where a kext takes the
// credential of a process it has, keeps it on its stack, gives it back through there and lets
// the process go. Only AppleSEPKeyStore does, in the kernels of iOS 18.0 to 27.2.1.
func (s *strippedIdx) resolveProcCredential(b *strippedBundle) {
	rele := s.k.symByName["_proc_rele"]
	if rele == 0 || s.k.symByName["_kauth_cred_proc_ref"] != 0 {
		return
	}
	for i := 0; i+24 <= len(b.code); i += 4 {
		// bl proc_ref; str x0, [sp, #n]; add x0, sp, #n; bl unref; mov x0, xN; bl proc_rele
		_, base, at, keeps := decodeLDRU64(le.Uint32(b.code[i+4:]) | 1<<22)
		rd, rn, off, adds := decodeADDImm(le.Uint32(b.code[i+8:]))
		if !keeps || le.Uint32(b.code[i+4:])&0xFFC0001F != 0xF9000000 || base != 31 ||
			!adds || rd != 0 || rn != 31 || off != at || s.kernelCall(b, i+20) != rele {
			continue
		}
		if ref, unref := s.kernelCall(b, i), s.kernelCall(b, i+12); ref != 0 && unref != 0 {
			s.k.registerSymbol("_kauth_cred_proc_ref", ref)
			s.k.registerSymbol("_kauth_cred_unref", unref)
			return
		}
	}
}

// kernelCall is the kernel's function the instruction at i in the bundle's code calls, or 0.
func (s *strippedIdx) kernelCall(b *strippedBundle, i int) uint64 {
	isBL, _, dst := decodeBranch(b.textStart+uint64(i), le.Uint32(b.code[i:]))
	if !isBL {
		return 0
	}
	if dst = s.followStub(dst); !s.inKernelText(dst) {
		return 0
	}
	return dst
}

// loadsGlobal is the address an ADRP and LDR at pc load a 64-bit register from, and the register.
func (s *strippedIdx) loadsGlobal(pc uint64) (rt uint32, at uint64) {
	if !s.mapped4(pc) || !s.mapped4(pc+4) {
		return 0, 0
	}
	rd, page, ok := decodeADRP(pc, s.u32(pc))
	rt, rn, off, ldr := decodeLDRU64(s.u32(pc + 4))
	if !ok || !ldr || rn != rd {
		return 0, 0
	}
	return rt, page + off
}

// kernprocFallback is the global fn takes in place of a process the running thread does not have
// (kernproc, for current_proc and proc_self): after its first call, of current_thread_ro, it loads
// a field of what that returned and, where the field is null, the global.
func (s *strippedIdx) kernprocFallback(fn uint64) uint64 {
	calls := s.scanFuncBLs(fn, 8)
	if len(calls) == 0 || !s.mapped4(calls[0].pc+8) {
		return 0
	}
	pc := calls[0].pc + 8
	proc, ro, _, ok := decodeLDRU64(s.u32(pc - 4))
	if w := s.u32(pc); !ok || ro != 0 || w&0xFF00001F != 0xB4000000|proc { // cbz proc
		return 0
	}
	rt, at := s.loadsGlobal(uint64(int64(pc) + int64(int32(s.u32(pc))<<8>>13)*4))
	if rt != proc {
		return 0
	}
	return at
}

// procUniqueIDKernproc is the global fn compares its argument with before anything else, if fn is
// proc_uniqueid: for any other process, it returns the 64-bit field after the two pointers the
// process's read-only part begins with (struct proc_ro, xnu bsd/sys/proc_ro.h: pr_proc, pr_task,
// p_uniqueid).
func (s *strippedIdx) procUniqueIDKernproc(fn uint64) uint64 {
	var kernproc uint64
	ro := uint32(32)
	for pc := fn; pc < fn+64*4 && s.mapped4(pc); pc += 4 {
		w := s.u32(pc)
		if isReturnInsn(w) {
			return 0
		}
		if kernproc == 0 {
			rt, at := s.loadsGlobal(pc)
			if at == 0 {
				continue
			}
			if !s.mapped4(pc + 8) {
				return 0
			}
			if cmp := s.u32(pc + 8); cmp != 0xEB00001F|rt<<5 && cmp != 0xEB00001F|rt<<16 { // cmp with x0
				return 0
			}
			kernproc = at
			continue
		}
		rt, rn, off, ok := decodeLDRU64(w)
		switch {
		case !ok:
		case ro == 32 && rn == 0:
			ro = rt
		case ro != 32 && rn == ro && rt == 0:
			if off != 16 {
				return 0
			}
			return kernproc
		}
	}
	return 0
}

// smrHashInit is smr_hash_init(hash, size): the one function that starts by counting the bits of
// its second argument less one (subs x, x1, #1; clz x, x), for the power of two it makes of it.
func smrHashInit(kb *strippedBundle) uint64 {
	var found, fn uint64
	for i := 0; i+8 <= len(kb.code); i += 4 {
		w, pc := le.Uint32(kb.code[i:]), kb.textStart+uint64(i)
		if isPrologueStart(w) {
			fn = pc
		}
		rd := w & 0x1F
		if w&0xFFFFFFE0 != 0xF1000420 || le.Uint32(kb.code[i+4:])&0xFFFFFFE0 != 0xDAC01000|rd<<5 || fn == 0 || pc-fn > 40 {
			continue
		}
		if found != 0 {
			return 0
		}
		found = fn
	}
	return found
}

// currentProc is current_proc: the one function that does nothing but return the process it loads
// from current_thread_ro's result, or kernproc where that has none (see kernprocFallback).
func (s *strippedIdx) currentProc(kb *strippedBundle) uint64 {
	var found uint64
	for i := 0; i+32 <= len(kb.code); i += 4 {
		// pacibsp; stp; mov; bl; ldr x0, [x0, #n]; cbz x0; ldp; ret
		word := func(n int) uint32 { return le.Uint32(kb.code[i+n*4:]) }
		if !isPrologueStart(word(0)) || word(3)>>26 != 0x25 || word(4)&0xFFC003FF != 0xF9400000 ||
			word(5)&0xFF00001F != 0xB4000000 || !isReturnInsn(word(7)) {
			continue
		}
		fn := kb.textStart + uint64(i)
		if s.kernprocFallback(fn) == 0 {
			continue
		}
		if found != 0 {
			return 0
		}
		found = fn
	}
	return found
}

// currentTask is current_task: the one function that does nothing but go on with the running thread
// (tpidr_el1) to get_threadtask, which loads the thread's read-only part, checks that the
// part's first field names the thread, and returns another field of it.
func (s *strippedIdx) currentTask(kb *strippedBundle) uint64 {
	at := func(pc uint64) uint32 {
		if off := pc - kb.textStart; pc >= kb.textStart && off+4 <= uint64(len(kb.code)) {
			return le.Uint32(kb.code[off:])
		}
		return 0
	}
	var found uint64
	for pc := kb.textStart; pc+8 <= kb.textStart+uint64(len(kb.code)); pc += 4 {
		if at(pc) != 0xD538D080 { // mrs x0, tpidr_el1
			continue
		}
		_, b, to := decodeBranch(pc+4, at(pc+4))
		if !b {
			continue
		}
		part, owner, field := uint32(32), false, false
		for i := range uint64(48) {
			w := at(to + i*4)
			if w == 0 || isReturnInsn(w) {
				break
			}
			if w&0xFFC00000 != 0xF9400000 { // ldr x
				continue
			}
			rt, rn, off := w&0x1F, w>>5&0x1F, w>>10&0xFFF
			switch {
			case part == 32 && rn == 0:
				part = rt
			case part != 32 && rn == part && off == 0:
				owner = true
			case owner && rn == part && rt == 0:
				field = true
			}
		}
		if !field {
			continue
		}
		if found != 0 {
			return 0
		}
		found = pc
	}
	return found
}

func (s *strippedIdx) passesArg2Immediate(fn uint64, maxInsns int) bool {
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if !s.mapped4(pc) {
			break
		}
		w := s.u32(pc)
		if isReturnInsn(w) {
			break
		}
		if _, isB, dst := decodeBranch(pc, w); isB && (dst < fn || dst >= fn+uint64(maxInsns*4)) {
			break
		}
		if w&0x7F80001F == 0x52800002 { // movz w2/x2, #size
			return true
		}
	}
	return false
}

// ---- Stage 3: Allocators, Zones, kmem_*, Locks, CopyIO ----

// The check loads the element size from the zone (x0), indexes metadata
// by the page of the address (x1), then compares the owning zone to x0.
// Only the failure branch reaches the call after the return.
func (s *strippedIdx) framedZoneCheck(fn, call uint64) bool {
	if call <= fn+8 || call-fn > 0x200 || !isReturnInsn(s.u32(call-4)) {
		return false
	}
	var size, page, compare bool
	for pc := fn; pc < call-4; pc += 4 {
		w := s.u32(pc)
		switch {
		case w&0xffc003e0 == 0x79400000: // ldrh wN, [x0, #imm]
			size = true
		case w&0xffff03e0 == 0xd34e0020: // ubfx xN, x1, #PAGE_SHIFT, #width
			page = true
		case w&0xfffffc1f == 0xeb00001f: // cmp xN, x0
			compare = true
		case w&0xff00001f == 0x54000001 && pc+uint64(w>>5&0x7ffff)*4 == call:
			return size && page && compare
		}
	}
	return false
}

// In XNU before waitq_wakeup64_nthreads, thread_wakeup_prim branches
// on one_thread (w1) and tail calls two different waitq functions. Both
// pass the same event in x1 and WAITQ_WAKEUP_DEFAULT in w3. The zero
// branch is waitq_wakeup64_all.
func (s *strippedIdx) waitqWakeAll(call uint64) bool {
	if _, tail, _ := decodeBranch(call, s.u32(call)); !tail {
		return false
	}
	for pc := call - 4; pc >= s.kTextStart && pc+80 >= call; pc -= 4 {
		w := s.u32(pc)
		if w&0xff00001f != 0x34000001 {
			continue
		}
		all := pc + uint64(w>>5&0x7ffff)*4
		one := pc + 4
		if all <= one+8 || all >= call || call-all != all-4-one {
			continue
		}
		if _, tail, _ := decodeBranch(all-4, s.u32(all-4)); !tail {
			continue
		}
		if s.u32(one)&0xffe0ffff != 0xaa0003e1 || s.u32(one+4) != 0x52800003 {
			continue
		}
		if bytes.Equal(s.k.read(one, all-one-4), s.k.read(all, call-all)) {
			return true
		}
	}
	return false
}

func (s *strippedIdx) resolveAllocatorsAndLocks() {
	k := s.k
	kb := s.kernB

	// 1. zone_create_ext from __BOOTDATA.__init_entry_set.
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
		var lastLeafCount int
		for _, coldFn := range s.findStrFuncs(kb, needle.str) {
			if len(kb.callers[coldFn]) > 0 {
				var leaves []uint64
				for _, callerPC := range kb.callers[coldFn] {
					after := s.funcEntryOf(callerPC)
					// A framed zone_require can call zone_require_panic
					// directly after its successful return. Distinguish
					// zone_id_require_panic, which computes a zone from
					// its ID and unconditionally forwards to the panic.
					if needle.sym == "_zone_require" && after != 0 && s.framedZoneCheck(after, callerPC) {
						leaves = append(leaves, after)
						continue
					}
					if after == 0 || callerPC-after > 16 {
						// When LC_FUNCTION_STARTS does not split the trailing pacibsp cold stub into
						// its own entry, locate the pacibsp immediately after ret.
						after = 0
						for back := uint64(4); back <= 16 && callerPC-back >= s.kTextStart+4; back += 4 {
							if s.u32(callerPC-back) == 0xD503237F && isReturnInsn(s.u32(callerPC-back-4)) {
								after = callerPC - back
								break
							}
						}
						if after == 0 {
							continue
						}
					}
					for pc := after - 4; pc >= after-0x200 && pc >= s.kTextStart; pc -= 4 {
						w := s.u32(pc)
						var to uint64
						switch {
						case w&0xFF000010 == 0x54000000, w&0x7E000000 == 0x34000000:
							to = uint64(int64(pc) + int64(int32(w>>5&0x7FFFF)<<13>>13)*4)
						case w&0x7E000000 == 0x36000000:
							to = uint64(int64(pc) + int64(int32(w>>5&0x3FFF)<<18>>18)*4)
						case w&0xFC000000 == 0x14000000:
							to = uint64(int64(pc) + int64(int32(w&0x03ffffff)<<6>>6)*4)
						}
						if to != after {
							continue
						}
						fn := pc
						for ; fn > pc-64; fn -= 4 {
							b := s.u32(fn - 4)
							if isReturnInsn(b) || b&0x7C000000 == 0x14000000 || b&0xFFE0001F == 0xD4200000 || b == 0xD503237F {
								break
							}
						}
						if fn > pc-64 && s.u32(fn-4) != 0xD503237F && !slices.Contains(leaves, fn) {
							leaves = append(leaves, fn)
						}
					}
				}
				if len(leaves) == 1 {
					k.registerSymbol(needle.sym, leaves[0])
				} else {
					lastLeafCount = len(leaves)
				}
			} else {
				k.registerSymbol(needle.sym, coldFn)
			}
		}
		if k.symByName[needle.sym] == 0 && k.auditHits != nil {
			fmt.Fprintf(os.Stderr, "stripped resolver: %s not told: %d functions with no frame branch to what calls its panic\n", needle.sym, lastLeafCount)
		}
	}

	// 3. OSSerialize kmem_alloc_guard / kmem_realloc_guard / kmem_free_guard / _kernel_map.
	if serCls := s.classes["OSSerialize"]; serCls != nil && serCls.classVT != 0 {
		s.vtableSlots(serCls.classVT, 14, 36, func(_, fn uint64) bool {
			if !s.inKernelText(fn) {
				return true
			}
			var regs [32]uint64
			var saw4084 bool
			var globals [32]uint64
			for i := range 120 {
				pc := fn + uint64(i*4)
				if !s.mapped4(pc) {
					break
				}
				w := s.u32(pc)
				if isReturnInsn(w) {
					break
				}
				rd, page, global := w&31, uint64(0), uint64(0) // what rd is after: a page, or the value of a global from where
				if _, at, ok := decodeADRP(pc, w); ok {
					page = at
				} else if _, rn, off, ok := decodeLDRU64(w); ok {
					if regs[rn] != 0 {
						global = regs[rn] + off
					}
				} else if w&0xffe0ffe0 == 0xaa0003e0 { // mov xd, xn
					global = globals[w>>16&31]
				} else if w == 0x52881084 {
					saw4084 = true
				} else if isBL, _, dst := decodeBranch(pc, w); isBL {
					// OSSerialize passes kernel_map either directly or via a
					// saved register. Check the mask, flags and guard arguments
					// and the store of kmr_address, independent of flag values.
					if globals[0] != 0 && i >= 3 && s.u32(pc-12) == 0xd2800002 &&
						s.u32(pc-8)&0xffe0001f == 0x52800003 && s.u32(pc-4) == 0xd2800005 {
						for j := 1; j <= 6; j++ {
							at := pc + uint64(j*4)
							if !s.mapped4(at) || isReturnInsn(s.u32(at)) {
								break
							}
							if s.u32(at)&0xffc0001f == 0xf9000001 {
								k.patchAddr(dst, "_kmem_alloc_guard_stripped", kpiKmemAllocGuard)
								k.registerSymbol("_kernel_map", globals[0])
								break
							}
						}
					} else if saw4084 {
						k.patchAddr(dst, "_kmem_realloc_guard_stripped", kpiKmemReallocGuard)
						saw4084 = false
					}
				}
				m := addressWrites(w)
				forget(&regs, m, 0)
				forget(&globals, m, 0)
				if page != 0 {
					regs[rd] = page
				}
				if global != 0 {
					globals[rd] = global
				}
			}
			return true
		})
		if serFree := k.symByName["__ZN11OSSerialize4freeEv"]; serFree != 0 {
			var lastBL uint64
			for i := range 64 {
				pc := serFree + uint64(i*4)
				if !s.mapped4(pc) {
					break
				}
				w := s.u32(pc)
				if isReturnInsn(w) {
					break
				}
				if isBL, _, dst := decodeBranch(pc, w); isBL {
					lastBL = dst
				} else if w == 0xF9000A7F && lastBL != 0 { // str xzr, [x19, #0x10]
					k.patchAddr(lastBL, "_kmem_free_guard_stripped", kpiKmemFreeGuard)
					break
				}
			}
		}
	}

	// 4. Internal zalloc / kalloc / zfree helpers from OSMetaClass, OSSymbol, OSDictionary.
	if osSymFree := k.symByName["__ZN8OSSymbol4freeEv"]; osSymFree != 0 {
		if smr := s.tailBranchTarget(osSymFree, 64); smr != 0 {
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
		bls := s.scanFuncBLs(postMod, 160)
		for i, b := range bls {
			if b.dst == zfreeView && i > 0 {
				k.patchAddr(bls[i-1].dst, "_kfree_ext_stripped", kpiKfreeExt)
				break
			}
		}
	}
	if dictCls := s.classes["OSDictionary"]; dictCls != nil && dictCls.classVT != 0 {
		s.vtableSlots(dictCls.classVT, 14, 44, func(_, fn uint64) bool {
			if !s.inKernelText(fn) {
				return true
			}
			for i := range 96 {
				pc := fn + uint64(i*4)
				if !s.mapped4(pc) {
					break
				}
				w := s.u32(pc)
				if i > 0 && w == 0xD503245F { // next function's BTI C
					break
				}
				if isBL, _, dst := decodeBranch(pc, w); isBL {
					hasOrr0, hasX5, hasLslW1 := false, false, false
					for back := uint64(4); back <= 24 && pc >= fn+back; back += 4 {
						bw := s.u32(pc - back)
						if bw&0xFFFFFC1F == 0xB2400000 { // orr x0, xn, #1
							hasOrr0 = true
						}
						if bw&0x1F == 5 && (bw&0x7F800000 == 0x52800000 || bw == 0xD2800005) { // mov x5/w5, #0
							hasX5 = true
						}
						if bw == 0x531C6C21 { // lsl w1, w1, #4
							hasLslW1 = true
						}
					}
					if hasOrr0 && hasX5 {
						if k.traps[dst] == nil {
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

	// 5. gIOKitLockGroup + IOService::init + IORegistryEntry::init + IORegistryEntry::setProperty(const char*, OSObject*).
	if svcCls := s.classes["IOService"]; svcCls != nil && svcCls.classVT != 0 {
		s.vtableSlots(svcCls.classVT, 14, 40, func(slot, fn uint64) bool {
			if !s.inKernelText(fn) {
				return true
			}
			var regs [32]uint64
			var lastLDR uint64
			found := false
			for i := range 48 {
				pc := fn + uint64(i*4)
				if !s.mapped4(pc) {
					break
				}
				w := s.u32(pc)
				if i > 0 && isPrologueStart(w) {
					break
				}
				switch {
				case w&0x9F000000 == 0x90000000:
					rd, page, _ := decodeADRP(pc, w)
					regs[rd] = page
				case w&0xFFC00000 == 0xF9400000:
					_, rn, off, _ := decodeLDRU64(w)
					if regs[rn] != 0 {
						lastLDR = regs[rn] + off
					}
				case w&0xFFFFFFE0 == 0x52A44000: // MOV Wd, #0x22000000 (LCK_MTX_TYPE)
					if !k.checkingShapes && lastLDR != 0 && s.mapped8(lastLDR) && k.u64(lastLDR) == 0 {
						k.write(lastLDR, le64(k.mallocZero(64)))
					}
					k.registerSymbol("__ZN9IOService4initEP12OSDictionary", fn)
					if regCls := s.classes["IORegistryEntry"]; regCls != nil && regCls.classVT != 0 {
						if rfn, ok := s.vtableSlot(regCls.classVT, slot); ok {
							k.registerSymbol("__ZN15IORegistryEntry4initEP12OSDictionary", rfn)
						}
						// IORegistryEntry::setProperty(const char*, OSObject*) is 4 slots after init(OSDictionary*).
						if sp, ok := s.vtableSlot(regCls.classVT, slot+4); ok && s.inKernelText(sp) {
							k.registerSymbol("__ZN15IORegistryEntry11setPropertyEPKcP8OSObject", sp)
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

	// 6. thread->machine.CpuDatap via _ml_at_interrupt_context shape.
	s.initThreadCpuDataStripped()

	// 7. _wakeup_with_inheritor_internal & _waitq_wakeup64_all
	if svcCls := s.classes["IOService"]; svcCls != nil && svcCls.classVT != 0 {
		s.vtableSlots(svcCls.classVT, 40, 140, func(_, fn uint64) bool {
			if !s.inKernelText(fn) {
				return true
			}
			var found uint64
			for i := range 96 {
				pc := fn + uint64(i*4)
				if !s.mapped4(pc) {
					break
				}
				w := s.u32(pc)
				if i > 1 && isPrologueStart(w) {
					break
				}
				if w>>26 == 0x25 && i >= 3 && s.u32(pc-12) == 0x52800001 && s.u32(pc-8) == 0x52800022 && s.u32(pc-4) == 0x52800003 {
					_, _, found = decodeBranch(pc, w)
					k.patchAddr(found, "_wakeup_with_inheritor_stripped", kpiReturnNotWaiting)
					break
				}
			}
			return found == 0
		})
	}
	for _, panicFn := range s.findStrFuncs(kb, "Invalid waitq: %p") {
		seen := map[uint64]bool{}
		for _, callPC := range kb.callers[panicFn] {
			fn := s.funcEntryOf(callPC)
			if fn == 0 || seen[fn] {
				continue
			}
			seen[fn] = true
			for _, c := range kb.callers[fn] {
				if s.waitqWakeAll(c) {
					k.patchAddr(fn, "_waitq_wakeup64_all_stripped", kpiWaitqWakeAll)
					break
				}
				if c >= s.kTextStart+8 && s.u32(c-8) == 0x52800003 && s.u32(c-4) == 0x12800004 {
					k.patchAddr(fn, "_waitq_wakeup64_nthreads_stripped", kpiWaitqWakeupNThreads)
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
		if copyioFn := s.funcEntryOf(copyioLoop); copyioFn != 0 {
			for _, callPC := range kb.callers[copyioFn] {
				caller := s.funcEntryOf(callPC)
				if caller == 0 {
					continue
				}
				for back := uint64(4); back <= 24; back += 4 {
					w := s.u32(callPC - back)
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

	// 9. _lck_rw_lock_exclusive / _lck_rw_lock_shared / _lck_rw_done from com.apple.kernel alone.
	// Among functions referencing the non-sleepable RW lock panic string, the two high-fan-in
	// lock acquisitions are _lck_rw_lock_exclusive and _lck_rw_lock_shared. Callers of
	// _lck_rw_lock_exclusive release via assert(lck_rw_done(lck) == LCK_RW_TYPE_EXCLUSIVE (2)),
	// producing `BL _lck_rw_done; cmp w0, #2` (0x7100081F) in over a hundred call sites.
	if rwFuncs := s.findStrFuncs(kb, "Taking non-sleepable RW lock"); len(rwFuncs) >= 2 {
		type rwCand struct {
			fn      uint64
			callers int
		}
		cands := make([]rwCand, 0, len(rwFuncs))
		for _, fn := range rwFuncs {
			if n := len(kb.callers[fn]); n >= 100 {
				cands = append(cands, rwCand{fn, n})
			}
		}
		slices.SortFunc(cands, func(a, b rwCand) int { return b.callers - a.callers })
		if len(cands) >= 2 {
			top := cands[:2]
			var bestDone [2]uint64
			var bestDoneN [2]int
			for idx, c := range top {
				doneHits := map[uint64]int{}
				for _, cpc := range kb.callers[c.fn] {
					cf := s.funcEntryOf(cpc)
					if cf == 0 {
						continue
					}
					for pc := cpc + 4; pc < cf+0x400 && pc+8 <= s.kTextEnd; pc += 4 {
						w := s.u32(pc)
						if isPrologueStart(w) {
							break
						}
						if w>>26 == 0x25 && s.u32(pc+4) == 0x7100081F {
							_, _, dst := decodeBranch(pc, w)
							if s.inKernelText(dst) {
								doneHits[dst]++
							}
						}
					}
				}
				for dst, n := range doneHits {
					if n > bestDoneN[idx] || (n == bestDoneN[idx] && dst < bestDone[idx]) {
						bestDone[idx], bestDoneN[idx] = dst, n
					}
				}
			}
			if bestDoneN[0] != bestDoneN[1] && max(bestDoneN[0], bestDoneN[1]) >= 20 {
				exclIdx, sharedIdx := 0, 1
				if bestDoneN[1] > bestDoneN[0] {
					exclIdx, sharedIdx = 1, 0
				}
				k.registerSymbol("_lck_rw_lock_exclusive", top[exclIdx].fn)
				k.registerSymbol("_lck_rw_lock_shared", top[sharedIdx].fn)
				k.registerSymbol("_lck_rw_done", bestDone[exclIdx])
			}
		}
	}

	// 10. _sysctlbyname from com.apple.kernel alone.
	// userland_sysctl checks the write-kr-experiment-factors entitlement; _sysctlbyname is the
	// unique kernel function calling it twice (once to resolve the OID, once to perform it).
	for _, sysctlFn := range s.findStrFuncs(kb, "com.apple.private.write-kr-experiment-factors") {
		counts := map[uint64]int{}
		for _, cpc := range kb.callers[sysctlFn] {
			if cf := s.funcEntryOf(cpc); cf != 0 {
				counts[cf]++
			}
		}
		var matches []uint64
		for cf, n := range counts {
			if n == 2 {
				matches = append(matches, cf)
			}
		}
		if len(matches) == 1 {
			k.registerSymbol("_sysctlbyname", matches[0])
			break
		}
	}

	// 11. _host_get_special_port & _host_priv_self from com.apple.kernel (osfmk/kern/host.c).
	// host_get_special_port_from_user and host_get_special_port both guard `host == HOST_NULL`
	// and `which <= 0 || which > HOST_MAX_SPECIAL_PORT` returning KERN_INVALID_ARGUMENT (4),
	// followed shortly by host_get_io_main and _host_self/_host_priv_self
	// (`adrp x0, &realhost; add x0, x0, #off; ret`).
	isPrivSelf := func(fn uint64) bool {
		p := fn
		if !s.mapped4(p) || !s.mapped4(p+12) {
			return false
		}
		if s.u32(p) == 0xD503245F { // BTI C
			p += 4
			if !s.mapped4(p + 8) {
				return false
			}
		}
		w0, w1, w2 := s.u32(p), s.u32(p+4), s.u32(p+8)
		return w0&0x9F00001F == 0x90000000 && w1&0xFFC003FF == 0x91000000 && w2 == 0xD65F03C0
	}
	// Group matches by their trailing _host_priv_self anchor; require a single unique cluster
	// in the kernel so an unrelated match elsewhere cannot overwrite it. Within the cluster,
	// host_get_special_port_from_user precedes host_get_special_port, and if host_self and
	// host_priv_self are not ICF-merged, host_priv_self follows host_self.
	clusters := map[uint64]uint64{} // hostPrivSelf -> latest hostGetSpecialPort in cluster
	for idx, fn := range kb.funcs {
		if fn < s.kTextStart || fn >= s.kTextEnd-8 {
			continue
		}
		end := min(fn+80, s.kTextEnd-4)
		if idx+1 < len(kb.funcs) && kb.funcs[idx+1] < end {
			end = kb.funcs[idx+1]
		}
		hasMov4, hasCBZ, hasRangeCheck := false, false, false
		for pc := fn; pc+4 < end; pc += 4 {
			w, wNext := s.u32(pc), s.u32(pc+4)
			if w == 0x52800080 { // mov w0, #4 (KERN_INVALID_ARGUMENT)
				hasMov4 = true
			}
			if w&0xFF000000 == 0xB4000000 { // cbz Xn, ...
				hasCBZ = true
			}
			if w&0xFFC003E0 == 0x51000040 { // sub wD, w2, #imm12
				imm := (w >> 10) & 0xFFF
				rd := w & 0x1F
				if imm >= 20 && imm <= 64 && wNext == (0x3100001F|((imm-1)<<10)|(rd<<5)) { // cmn wD, #(imm-1)
					hasRangeCheck = true
				}
				if imm == 1 && wNext&0xFFC003FF == (0x7100001F|(rd<<5)) { // cmp wD, #M
					if m := (wNext >> 10) & 0xFFF; m >= 20 && m <= 64 {
						hasRangeCheck = true
					}
				}
			}
		}
		if hasMov4 && hasCBZ && hasRangeCheck {
			var lastPriv uint64
			for j := idx + 1; j < len(kb.funcs) && kb.funcs[j] <= fn+0x400; j++ {
				if isPrivSelf(kb.funcs[j]) {
					lastPriv = kb.funcs[j]
				}
			}
			if lastPriv != 0 {
				clusters[lastPriv] = fn
			}
		}
	}
	if len(clusters) == 1 {
		for priv, getSpec := range clusters {
			k.registerSymbol("_host_get_special_port", getSpec)
			k.registerSymbol("_host_priv_self", priv)
		}
	}
}

func (s *strippedIdx) initThreadCpuDataStripped() {
	if s.k.checkingShapes {
		return
	}
	k := s.k
	code := s.kernB.code
	for off := uint64(0); off+20 <= uint64(len(code)); off += 4 {
		w0 := le.Uint32(code[off:])
		if w0&0xFFFFFFE0 != 0xD538D080 { // MRS Xn, TPIDR_EL1
			continue
		}
		rn := w0 & 0x1F
		w1 := le.Uint32(code[off+4:])
		_, ldrRn, cpuOff, ok := decodeLDRU64(w1)
		if !ok || ldrRn != rn {
			continue
		}
		rm := w1 & 0x1F
		w2 := le.Uint32(code[off+8:])
		w3 := le.Uint32(code[off+12:])
		w4 := le.Uint32(code[off+16:])
		if _, r2, _, ok2 := decodeLDRU64(w2); ok2 && r2 == rm &&
			(w3 == 0xD65F03C0 || w4 == 0xD65F03C0 || (off+24 <= uint64(len(code)) && le.Uint32(code[off+20:]) == 0xD65F03C0)) {
			if cpuOff >= 0x100 && cpuOff < 0x800 {
				cpuData := k.mallocZero(pageSize)
				k.write(kextThreadAddr+cpuOff, le64(cpuData))
				return
			}
		}
	}
}

// initMACPolicies does what the kernel does at boot before any kext is started, mac_policy_init
// (security/mac_base.c): it gives the list of MAC policies its room. A kernel of iOS has that
// room in itself and never more, so a kext that registers a policy with a list not set up is
// told there is none left (ENOMEM), and AppleSEPKeyStore panics of it. (A kernel of macOS
// makes the list larger as it fills, the first time too.)
//
// It is found by what the kernel's bootstrap says before it, the string "mac_policy_init" it
// logs: what follows that log, to the next call, is mac_policy_init, a call of it or, where the
// compiler has put it in the bootstrap itself, its instructions, which store what the kernel
// has for them and call nothing. They are run as they are. Where neither is found nothing is
// done, and a kext that registers a policy says so itself.
func (s *strippedIdx) initMACPolicies() {
	k, kb := s.k, s.kernB
	if k.checkingShapes || len(kb.strXrefs["mac_policy_init"]) != 1 {
		return
	}
	said := kb.strXrefs["mac_policy_init"][0]
	// The log is the calls that the log after it makes too: the same ones, in the same order.
	next := uint64(0)
	for _, pcs := range kb.strXrefs {
		for _, pc := range pcs {
			if pc > said && pc-said <= 256*4 && (next == 0 || pc < next) {
				next = pc
			}
		}
	}
	if next == 0 {
		return
	}
	calls := func(from uint64, most int) (at, to []uint64) {
		for pc := from; pc < from+256*4 && len(at) < most && s.mapped4(pc); pc += 4 {
			if isBL, _, dst := decodeBranch(pc, s.u32(pc)); isBL {
				at, to = append(at, pc), append(to, dst)
			}
		}
		return
	}
	at, to := calls(said, 4)
	_, after := calls(next, 4)
	logged := 0
	for logged < len(to) && logged < len(after) && at[logged] < next && to[logged] == after[logged] {
		logged++
	}
	if logged == 0 {
		return
	}
	begin := at[logged-1] + 4
	if isBL, _, dst := decodeBranch(begin, s.u32(begin)); isBL {
		k.call(s.followStub(dst))
		return
	}
	end, stores := begin, 0
	for ; end < next && s.mapped4(end); end += 4 {
		w := s.u32(end)
		isBL, isB, _ := decodeBranch(end, w)
		if isBL {
			break
		}
		// Anything that leaves the line (B, B.cond, CBZ, TBZ, BR, RET) is not it.
		if isB || w&0xFF000010 == 0x54000000 || w&0x7E000000 == 0x34000000 || w&0x7E000000 == 0x36000000 || w&0xFE000000 == 0xD6000000 {
			return
		}
		if w&0x3B000000 == 0x39000000 && w&0x00400000 == 0 || w&0x3A000000 == 0x28000000 && w&0x00400000 == 0 {
			stores++ // STR of a register, or STP
		}
	}
	if end == next || stores == 0 {
		return
	}
	if k.callDepth == 0 {
		unlock := k.m.mcEnterKext()
		defer unlock()
	}
	if err := k.uc.start(begin, end, uint64(kextSpinLimit/time.Microsecond)); err != nil {
		stopf("kext host: the kernel's mac_policy_init at %#x: %v", begin, err)
	}
}

// ---- Stage 4a: Kernel-only IOKit, OS Containers, MemoryDescriptors, VM, Random ----

func (s *strippedIdx) resolveKernelIOKit() {
	k := s.k
	code := s.kernB.code

	// 1. IOService::{registerService, probe, start, newUserClient(5-arg & 4-arg)} from __ZTV9IOService.
	if svcCls := s.classes["IOService"]; svcCls != nil && svcCls.classVT != 0 {
		// IOService introduces its own virtual methods immediately after IORegistryEntry's vtable;
		// derive that boundary from vtableLen(IORegistryEntry) so all OS/SDK layouts match.
		regCls := s.classes["IORegistryEntry"]
		svcStart := uint64(40)
		if regCls != nil && regCls.classVT != 0 {
			if regLen := s.vtableLen(regCls.classVT); regLen > svcStart {
				svcStart = regLen
			}
		}

		// probe(IOService*, int*) returns `this` via an immediate `ret` (`0xD65F03C0`),
		// flanked by registerService(uint32_t) at slot-1 and start(IOService*) at slot+1.
		var probeMatches []uint64
		s.vtableSlots(svcCls.classVT, svcStart, 400, func(slot, fn uint64) bool {
			if !s.inKernelText(fn) || (s.u32(fn) != 0xD65F03C0 && !(s.u32(fn) == 0xD503245F && s.mapped4(fn+4) && s.u32(fn+4) == 0xD65F03C0)) {
				return true
			}
			regFn, okR := s.vtableSlot(svcCls.classVT, slot-1)
			stFn, okS := s.vtableSlot(svcCls.classVT, slot+1)
			if okR && okS && s.inKernelText(regFn) && s.inKernelText(stFn) {
				probeMatches = append(probeMatches, slot)
			}
			return true
		})
		if len(probeMatches) == 1 {
			pSlot := probeMatches[0]
			if fn, ok := s.vtableSlot(svcCls.classVT, pSlot); ok {
				k.registerSymbol("__ZN9IOService5probeEPS_Pi", fn)
			}
			if regFn, ok := s.vtableSlot(svcCls.classVT, pSlot-1); ok && s.inKernelText(regFn) {
				k.registerSymbol("__ZN9IOService15registerServiceEj", regFn)
			}
			if stFn, ok := s.vtableSlot(svcCls.classVT, pSlot+1); ok && s.inKernelText(stFn) {
				k.registerSymbol("__ZN9IOService5startEPS_", stFn)
			}
		}

		// newUserClient(4-arg) returns kIOReturnUnsupported (`mov w0, #0x2c7; movk w0, #0xe000, lsl #16; ret`);
		// newUserClient(5-arg) sits at slot-1 and dispatches through slot (vtable offset (slot-2)*8).
		var ucCandidates []uint64
		s.vtableSlots(svcCls.classVT, svcStart, 400, func(slot, fn uint64) bool {
			if !s.inKernelText(fn) {
				return true
			}
			p := fn
			if s.u32(p) == 0xD503245F { // BTI C
				p += 4
			}
			if s.mapped4(p+8) && s.u32(p) == 0x528058E0 && s.u32(p+4) == 0x72BC0000 && s.u32(p+8) == 0xD65F03C0 {
				ucCandidates = append(ucCandidates, slot)
			}
			return true
		})
		for _, slot := range ucCandidates {
			if fn5, ok := s.vtableSlot(svcCls.classVT, slot-1); ok && s.callsVOff(fn5, (slot-2)*8, 80) {
				if fn4, ok := s.vtableSlot(svcCls.classVT, slot); ok {
					k.registerSymbol("__ZN9IOService13newUserClientEP4taskPvjPP12IOUserClient", fn4)
					k.registerSymbol("__ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient", fn5)
				}
				break
			}
		}

		// attach(IOService*) & detach(IOService*): find attachToParent's logical slot offset in
		// __ZTV15IORegistryEntry and match the IOService slot invoking it via ldr [x16, #voff].
		if regCls != nil && regCls.classVT != 0 {
			if atpFn := k.symByName["__ZN15IORegistryEntry14attachToParentEPS_PK15IORegistryPlane"]; atpFn != 0 {
				var atpVOff uint64
				s.vtableSlots(regCls.classVT, 14, svcStart, func(slot, entry uint64) bool {
					if entry == atpFn && slot >= 2 {
						atpVOff = (slot - 2) * 8
						return false
					}
					return true
				})
				if atpVOff >= 0x80 && atpVOff%8 == 0 && atpVOff/8 < 0x1000 {
					s.vtableSlots(svcCls.classVT, svcStart, 400, func(slot, fn uint64) bool {
						if !s.callsVOff(fn, atpVOff, 260) {
							return true
						}
						k.registerSymbol("__ZN9IOService6attachEPS_", fn)
						if detFn, ok := s.vtableSlot(svcCls.classVT, slot+1); ok && s.inKernelText(detFn) {
							k.registerSymbol("__ZN9IOService6detachEPS_", detFn)
						}
						return false
					})
				}
			}
		}
	}

	// 2. IOService::getResourceService() via IOResources::gMetaClass store in IOService::initialize().
	if svcInit := k.symByName["__ZN9IOService10initializeEv"]; svcInit != 0 {
		if resCls := s.classes["IOResources"]; resCls != nil && resCls.metaAddr != 0 {
			var regs [32]uint64
			var sawResMeta bool
			var gResourcesAddr uint64
			for i := range 1200 {
				pc := svcInit + uint64(i*4)
				if !s.mapped4(pc) {
					break
				}
				w := s.u32(pc)
				if i > 0 && isPrologueStart(w) {
					break
				}
				if rd, page, ok := decodeADRP(pc, w); ok {
					regs[rd] = page
				} else if rd, rn, imm, ok := decodeADDImm(w); ok {
					a := regs[rn] + imm
					regs[rd] = a
					if a == resCls.metaAddr {
						sawResMeta = true
					}
				} else if sawResMeta && w&0xFFC00000 == 0xF9000000 { // STR Xt, [Xn, #imm*8]
					rn := (w >> 5) & 0x1F
					if regs[rn] != 0 {
						cand := regs[rn] + uint64((w>>10)&0xFFF)*8
						if cand > s.kTextEnd {
							gResourcesAddr = cand
							break
						}
					}
				}
			}
			if gResourcesAddr != 0 {
				for off := uint64(0); off+12 <= uint64(len(code)); off += 4 {
					pc := s.kTextStart + off
					w0, w1, w2 := le.Uint32(code[off:]), le.Uint32(code[off+4:]), le.Uint32(code[off+8:])
					rd0, page, ok := decodeADRP(pc, w0)
					if !ok {
						continue
					}
					rt1, rn1, loff, ok1 := decodeLDRU64(w1)
					if ok1 && rn1 == rd0 && rt1 == 0 && page+loff == gResourcesAddr && w2 == 0xD65F03C0 {
						k.registerSymbol("__ZN9IOService18getResourceServiceEv", pc)
						break
					}
				}
			}
		}
	}

	// 3. IOUserClient2022::dispatchExternalMethod in com.apple.kernel.
	if uc22 := s.classes["IOUserClient2022"]; uc22 != nil {
		for off := uint64(0); off+36 <= uint64(len(code)); off += 4 {
			if le.Uint32(code[off:]) == 0x52805840 && le.Uint32(code[off+4:]) == 0x72BC0000 {
				for j := uint64(2); j <= 10; j++ {
					if le.Uint32(code[off+j*4:]) == 0x8B080908 { // add x8, x8, x8, lsl #2
						s.dispatch2022 = s.funcEntryOf(s.kTextStart + off)
						break
					}
				}
				if s.dispatch2022 != 0 {
					break
				}
			}
		}
	}

	// 4. OSDictionary::withCapacity, OSData::{getLength, getBytesNoCopy}, OSString/OSBoolean/OSDictionary helpers.
	if dictCls := s.classes["OSDictionary"]; dictCls != nil && dictCls.classVT != 0 {
		if regInit := k.symByName["__ZN15IORegistryEntry10initializeEv"]; regInit != 0 {
			for _, b := range s.scanFuncBLs(regInit, 64) {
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
	if dataCls := s.classes["OSData"]; dataCls != nil && dataCls.classVT != 0 {
		s.vtableSlots(dataCls.classVT, 14, 40, func(_, fn uint64) bool {
			if !s.inKernelText(fn) || !s.mapped4(fn) || !s.mapped4(fn+4) {
				return true
			}
			w0, w1 := s.u32(fn), s.u32(fn+4)
			if w0 == 0xB9401000 && w1 == 0xD65F03C0 { // ldr w0, [x0, #0x10]; ret
				k.registerSymbol("__ZNK6OSData9getLengthEv", fn)
			}
			if (w0 == 0xB9401008 || w0 == 0xF9400C00) && k.symByName["__ZNK6OSData14getBytesNoCopyEv"] == 0 {
				for i := range 16 {
					pc := fn + uint64(i*4)
					if !s.mapped4(pc) {
						break
					}
					if s.u32(pc) == 0xD65F03C0 {
						k.registerSymbol("__ZNK6OSData14getBytesNoCopyEv", fn)
						break
					}
				}
			}
			return true
		})
	}
	s.resolveOSStringAndDictHelpers()

	// 5. Static factories in com.apple.kernel via gMetaClass xrefs, MD virtuals, VM copies, random, IOUserClient & IOWorkLoop helpers.
	s.resolveMetaFactories()
	s.resolveBufferMDBytes()
	s.resolveMDCopies()
	s.resolveVMCopies(code)
	s.resolveRandom()
	s.resolveUserClientHelpers()
	s.resolveWorkLoopGateMethods()
}

// resolveWorkLoopGateMethods resolves IOWorkLoop::{inGate, openGate, closeGate, tryCloseGate, init}
// and _IORecursiveLock{Unlock, Lock, TryLock} directly from __ZTV10IOWorkLoop in com.apple.kernel.
// IOWorkLoop::inGate is a short leaf loading [x0, #gateLockOff] -> [gateLock, #ownerOff] and
// comparing against TPIDR_EL1; openGate / closeGate / tryCloseGate are three consecutive virtual
// slots after inGate that each load [x0, #gateLockOff], and init() calls _IORecursiveLockAlloc.
func (s *strippedIdx) resolveWorkLoopGateMethods() {
	k := s.k
	wlCls := s.classes["IOWorkLoop"]
	if wlCls == nil || wlCls.classVT == 0 {
		return
	}
	recAlloc := k.symByName["_IORecursiveLockAlloc"]
	var inGateSlot, gateOff uint64
	s.vtableSlots(wlCls.classVT, 14, 100, func(slot, fn uint64) bool {
		if !s.inKernelText(fn) {
			return true
		}
		if recAlloc != 0 && k.symByName["__ZN10IOWorkLoop4initEv"] == 0 {
			for _, bl := range s.scanFuncBLs(fn, 48) {
				if bl.dst == recAlloc {
					k.registerSymbol("__ZN10IOWorkLoop4initEv", fn)
					break
				}
			}
		}
		if inGateSlot == 0 {
			p := fn
			if s.u32(p) == 0xD503245F { // BTI C
				p += 4
			}
			if !isPrologueStart(s.u32(p)) {
				var firstOff uint64
				var firstRd uint32 = 99
				hasChain, hasTPIDR, ended := false, false, false
				for i := range 10 {
					pc := p + uint64(i*4)
					if !s.mapped4(pc) {
						break
					}
					w := s.u32(pc)
					if w&0xFFC00000 == 0xF9400000 { // ldr Xt, [Xn, #off]
						rd, rn := w&0x1F, (w>>5)&0x1F
						off := uint64((w>>10)&0xFFF) * 8
						if rn == 0 && firstOff == 0 && off != 0 {
							firstOff, firstRd = off, rd
						} else if rn == firstRd && off != 0 {
							hasChain = true
						}
					} else if w&0xFFFFFFE0 == 0xD538D080 { // mrs Xt, TPIDR_EL1
						hasTPIDR = true
					} else if isReturnInsn(w) {
						ended = true
						break
					}
				}
				if ended && firstOff != 0 && hasChain && hasTPIDR {
					inGateSlot, gateOff = slot, firstOff
					k.registerSymbol("__ZNK10IOWorkLoop6inGateEv", fn)
				}
			}
		}
		return inGateSlot == 0 || (recAlloc != 0 && k.symByName["__ZN10IOWorkLoop4initEv"] == 0)
	})
	if inGateSlot == 0 || gateOff == 0 {
		return
	}
	loadsGate := func(fn uint64) bool {
		if !s.inKernelText(fn) {
			return false
		}
		for i := range 12 {
			pc := fn + uint64(i*4)
			if !s.mapped4(pc) {
				break
			}
			w := s.u32(pc)
			if i > 1 && isPrologueStart(w) {
				break
			}
			if w&0xFFC003E0 == 0xF9400000 && uint64((w>>10)&0xFFF)*8 == gateOff { // ldr Xt, [x0, #gateOff]
				return true
			}
			if isReturnInsn(w) {
				break
			}
		}
		return false
	}
	firstCallOrTail := func(fn uint64) uint64 {
		if bls := s.scanFuncBLs(fn, 16); len(bls) == 1 && s.inKernelText(bls[0].dst) {
			return bls[0].dst
		}
		if tail := s.tailBranchTarget(fn, 48); s.inKernelText(tail) {
			return tail
		}
		return 0
	}
	s.vtableSlots(wlCls.classVT, inGateSlot+1, inGateSlot+32, func(slot, fn uint64) bool {
		if !loadsGate(fn) {
			return true
		}
		fn1, ok1 := s.vtableSlot(wlCls.classVT, slot+1)
		fn2, ok2 := s.vtableSlot(wlCls.classVT, slot+2)
		if ok1 && ok2 && loadsGate(fn1) && loadsGate(fn2) {
			k.registerSymbol("__ZN10IOWorkLoop8openGateEv", fn)
			k.registerSymbol("__ZN10IOWorkLoop9closeGateEv", fn1)
			k.registerSymbol("__ZN10IOWorkLoop12tryCloseGateEv", fn2)
			if dst := firstCallOrTail(fn); dst != 0 {
				k.registerSymbol("_IORecursiveLockUnlock", dst)
			}
			if dst := firstCallOrTail(fn1); dst != 0 {
				k.registerSymbol("_IORecursiveLockLock", dst)
			}
			if dst := firstCallOrTail(fn2); dst != 0 {
				k.registerSymbol("_IORecursiveLockTryLock", dst)
			}
			return false
		}
		return true
	})
}

// resolveUserClientHelpers resolves IOUserClient::{clientHasPrivilege, copyClientEntitlement,
// copyPortNameForObjectInTask, copyObjectForPortNameInTask} and _get_bsdtask_info directly from
// com.apple.kernel around IOUserClient::MetaClass, without depending on IOSurface.
func (s *strippedIdx) resolveUserClientHelpers() {
	k := s.k
	kb := s.kernB

	// 1. Locate IOUserClient::MetaClass::MetaClass (references "IOUserClient" and calls OSMetaClassC2).
	metaCtor := k.symByName["__ZN11OSMetaClassC2EPKcPKS_j"]
	var ucMetaFn uint64
	for _, pc := range kb.strXrefs["IOUserClient"] {
		fn := s.funcEntryOf(pc)
		if fn == 0 {
			continue
		}
		if end := s.funcEnd(kb, fn); end <= fn || end-fn > 128 {
			continue
		}
		if metaCtor != 0 {
			callsCtor := false
			for _, bl := range s.scanFuncBLs(fn, 24) {
				if bl.dst == metaCtor {
					callsCtor = true
					break
				}
			}
			if !callsCtor {
				continue
			}
		}
		ucMetaFn = fn
	}
	if ucMetaFn != 0 {
		idx, ok := slices.BinarySearch(kb.funcs, ucMetaFn)
		if ok {
			// clientHasPrivilege sits shortly after IOUserClient::MetaClass, is ~1KB-2KB, and starts
			// with three consecutive strncmp calls against kIOClientPrivilege* strings.
			var privIdx int
			var privBLs []uint64
			for d := 1; d < 20 && idx+d+1 < len(kb.funcs); d++ {
				fn := kb.funcs[idx+d]
				end := kb.funcs[idx+d+1]
				if end-fn < 800 || end-fn > 2500 {
					continue
				}
				var bls []uint64
				for pc := fn; pc < end; pc += 4 {
					if isBL, _, dst := decodeBranch(pc, s.u32(pc)); isBL {
						bls = append(bls, dst)
					}
				}
				if len(bls) >= 10 && bls[0] == bls[1] && bls[1] == bls[2] {
					k.registerSymbol("__ZN12IOUserClient18clientHasPrivilegeEPvPKc", fn)
					privIdx = idx + d
					privBLs = bls
					break
				}
			}
			// copyClientEntitlement(task_t, const char*) follows right after clientHasPrivilege and
			// makes two BL calls (task check + _get_bsdtask_info), both of which clientHasPrivilege calls.
			if privIdx != 0 {
				for d := 1; d <= 5 && privIdx+d+1 < len(kb.funcs); d++ {
					fn := kb.funcs[privIdx+d]
					end := kb.funcs[privIdx+d+1]
					var b2 []uint64
					for pc := fn; pc < end; pc += 4 {
						if isBL, _, dst := decodeBranch(pc, s.u32(pc)); isBL {
							b2 = append(b2, dst)
						}
					}
					if len(b2) == 2 && b2[0] != b2[1] && slices.Contains(privBLs, b2[0]) && slices.Contains(privBLs, b2[1]) {
						k.registerSymbol("__ZN12IOUserClient21copyClientEntitlementEP4taskPKc", fn)
						k.registerSymbol("_get_bsdtask_info", b2[1])
						break
					}
				}
			}
		}
	}

	// 2. IOUserClient::copyPortNameForObjectInTask & copyObjectForPortNameInTask near copyClientEntitlement.
	anchor := k.symByName["__ZN12IOUserClient21copyClientEntitlementEP4taskPKc"]
	if anchor == 0 {
		anchor = ucMetaFn
	}
	var portNameFn, ikotUext uint64
	if anchor != 0 {
		lo := max(s.kTextStart, anchor-0x2000)
		hi := min(s.kTextEnd, anchor+0x4000)
		for p := lo; p+16 < hi; p += 4 {
			if s.u32(p) == 0xAA0203F3 && s.u32(p+4)&0xFFE0001F == 0x52800002 &&
				s.u32(p+8)>>26 == 0x25 && s.u32(p+12) == 0xB9000260 && s.u32(p+16) == 0x52800000 {
				if fn := s.funcEntryOf(p); fn != 0 {
					portNameFn = fn
					ikotUext = uint64((s.u32(p+4) >> 5) & 0xFFFF)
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
			if s.u32(q) == movW1Ikot && s.u32(q+4)>>26 == 0x25 {
				fn := s.funcEntryOf(q)
				if fn == 0 || seen[fn] {
					continue
				}
				seen[fn] = true
				hasVCall := false
				for i := range 48 {
					p := fn + uint64(i*4)
					if !s.mapped4(p) || (i > 0 && isPrologueStart(s.u32(p))) {
						break
					}
					w := s.u32(p)
					if w&0xFFFFF800 == 0xD73F0800 || w&0xFFFFFC1F == 0xD63F0000 { // BLRAA / BLR
						hasVCall = true
						break
					}
					if isReturnInsn(w) {
						break
					}
				}
				if hasVCall {
					if k.symByName["__ZN12IOUserClient27copyObjectForPortNameInTaskEP4taskjR11OSSharedPtrI8OSObjectE"] == 0 {
						k.registerSymbol("__ZN12IOUserClient27copyObjectForPortNameInTaskEP4taskjR11OSSharedPtrI8OSObjectE", fn)
					}
				} else if k.symByName["__ZN12IOUserClient27copyObjectForPortNameInTaskEP4taskjPP8OSObject"] == 0 {
					k.registerSymbol("__ZN12IOUserClient27copyObjectForPortNameInTaskEP4taskjPP8OSObject", fn)
				}
			}
		}
	}
}

func (s *strippedIdx) resolveVMCopies(code []byte) {
	k := s.k
	if k.symByName["_vm_map_copyout"] == 0 {
		var matches []uint64
		for off := uint64(0); off+28 <= uint64(len(code)); off += 4 {
			w0 := le.Uint32(code[off:])
			w2 := le.Uint32(code[off+8:])
			w3 := le.Uint32(code[off+12:])
			if w0 == 0xB4000082 && w2 == 0x52800024 && w3>>26 == 0x05 &&
				le.Uint32(code[off+16:]) == 0xF900003F &&
				le.Uint32(code[off+20:]) == 0x52800000 &&
				le.Uint32(code[off+24:]) == 0xD65F03C0 {
				matches = append(matches, s.kTextStart+off)
			}
		}
		if len(matches) == 1 {
			co := matches[0]
			k.registerSymbol("_vm_map_copyout", co)
			ci := co + 28
			if s.mapped4(ci+8) && s.u32(ci) == 0x7100007F && s.u32(ci+4) == 0x1A9F07E3 && s.u32(ci+8) == 0x14000001 {
				k.registerSymbol("_vm_map_copyin", ci)
			}
		}
	}
}

func (s *strippedIdx) resolveMetaFactories() {
	k := s.k
	want := map[uint64]string{}
	for _, name := range []string{"IOBufferMemoryDescriptor", "IOCommandGate", "OSNumber", "OSArray", "OSData", "OSDictionary"} {
		if cls := s.classes[name]; cls != nil && cls.metaAddr != 0 {
			want[cls.metaAddr] = name
		}
	}
	if len(want) == 0 {
		return
	}
	code := s.kernB.code
	xrefs := map[string][]uint64{}
	var regs [32]uint64
	for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
		w := le.Uint32(code[off:])
		pc := s.kTextStart + off
		if rd, page, ok := decodeADRP(pc, w); ok {
			regs[rd] = page
		} else if rd, rn, imm, ok := decodeADDImm(w); ok {
			addr := regs[rn] + imm
			regs[rd] = addr
			if name, found := want[addr]; found && rd == 0 {
				xrefs[name] = append(xrefs[name], pc)
			}
		}
	}

	// Libkern container factories: each saves its incoming arguments before loading Class::gMetaClass.
	savedArgs := func(fn, metaPC uint64) (s0, s1, hasVCall bool) {
		for p := fn; p < metaPC; p += 4 {
			w := s.u32(p)
			if w&0xFFE0FFE0 == 0xAA0003E0 {
				switch (w >> 16) & 0x1F {
				case 0:
					s0 = true
				case 1:
					s1 = true
				}
			}
		}
		for p := metaPC + 4; p < metaPC+48 && p < s.kTextEnd; p += 4 {
			w := s.u32(p)
			if w&0xFFFFFC1F == 0xD63F0000 || w&0xFFFFFC00 == 0xD73F0800 {
				hasVCall = true
				break
			}
		}
		return s0, s1, hasVCall
	}
	// Stripped libkern may inline OSDictionary::withCapacity in
	// IORegistryEntry::initialize. The standalone factory saves the
	// capacity from x0 and passes it as x1 to the second virtual call,
	// after allocating through the metaclass.
	if k.symByName["__ZN12OSDictionary12withCapacityEj"] == 0 {
		var factory uint64
		for _, pc := range xrefs["OSDictionary"] {
			fn := s.funcEntryOf(pc)
			if fn == 0 || pc-fn > 48 {
				continue
			}
			if s0, s1, vcall := savedArgs(fn, pc); !s0 || s1 || !vcall {
				continue
			}
			calls := 0
			init := s.argsAtCalls(fn, func(from *[32]int) string {
				calls++
				if calls == 2 && from[1] == 0 {
					return "init"
				}
				return ""
			})
			if init != "" {
				if factory != 0 {
					factory = 0
					break
				}
				factory = fn
			}
		}
		k.registerSymbol("__ZN12OSDictionary12withCapacityEj", factory)
	}
	if k.symByName["__ZN8OSNumber10withNumberEyj"] == 0 {
		for _, pc := range xrefs["OSNumber"] {
			fn := s.funcEntryOf(pc)
			if fn != 0 && pc-fn <= 40 {
				if s0, s1, vcall := savedArgs(fn, pc); s0 && s1 && vcall {
					k.registerSymbol("__ZN8OSNumber10withNumberEyj", fn)
					break
				}
			}
		}
	}
	if k.symByName["__ZN7OSArray12withCapacityEj"] == 0 {
		for _, pc := range xrefs["OSArray"] {
			fn := s.funcEntryOf(pc)
			if fn != 0 && pc-fn <= 32 {
				if s0, s1, vcall := savedArgs(fn, pc); s0 && !s1 && vcall {
					k.registerSymbol("__ZN7OSArray12withCapacityEj", fn)
					break
				}
			}
		}
	}
	if arrVT := k.symByName["__ZTV7OSArray"]; arrVT != 0 && k.symByName["__ZN7OSArray9setObjectEPK15OSMetaClassBase"] == 0 {
		s.vtableSlots(arrVT, 14, 70, func(_, fn uint64) bool {
			if !s.inKernelText(fn) || !s.mapped4(fn) || !s.mapped4(fn+4) {
				return true
			}
			// OSArray::setObject(obj) moves x1 -> x2, loads count (w1, [x0, #0x14]), and dispatches setObject(obj, count).
			if s.u32(fn) == 0xAA0103E2 && s.u32(fn+4) == 0xB9401401 {
				k.registerSymbol("__ZN7OSArray9setObjectEPK15OSMetaClassBase", fn)
				return false
			}
			return true
		})
	}
	if k.symByName["__ZN6OSData9withBytesEPKvj"] == 0 {
		for _, pc := range xrefs["OSData"] {
			fn := s.funcEntryOf(pc)
			if fn != 0 && pc-fn <= 40 {
				if s0, s1, vcall := savedArgs(fn, pc); s0 && s1 && vcall {
					k.registerSymbol("__ZN6OSData9withBytesEPKvj", fn)
					break
				}
			}
		}
	}

	var bmdInitPatched bool
	if bmdCls := s.classes["IOBufferMemoryDescriptor"]; bmdCls != nil && bmdCls.classVT != 0 {
		for _, pc := range xrefs["IOBufferMemoryDescriptor"] {
			fn := s.funcEntryOf(pc)
			var regs [32]uint64
			for j := uint64(1); j <= 36; j++ {
				cur := pc + j*4
				if !s.mapped4(cur) {
					break
				}
				w := s.u32(cur)
				if isReturnInsn(w) {
					break
				}
				if rd, page, ok := decodeADRP(cur, w); ok {
					regs[rd] = page
				}
				if w&0xFFC0001F == 0xF9400001 { // ldr x1, [xn, #imm] -> _kernel_task
					_, rn, off, _ := decodeLDRU64(w)
					if regs[rn] != 0 && k.symByName["_kernel_task"] == 0 {
						k.registerSymbol("_kernel_task", regs[rn]+off)
					}
				}
				if w&0xFFC0001F == 0xF9400004 { // ldr x4, [xn, #imm] -> _page_size
					_, rn, off, _ := decodeLDRU64(w)
					if regs[rn] != 0 && k.symByName["_page_size"] == 0 {
						k.registerSymbol("_page_size", regs[rn]+off)
					}
				}
				if !bmdInitPatched && w&0xFFE0001F == 0xD2800011 && s.u32(cur+4) == 0x8B110210 {
					voff := uint64((w >> 5) & 0xFFFF)
					if voff >= 0x80 && voff%8 == 0 {
						slot := voff/8 + 2
						initFn := k.u64(bmdCls.classVT + slot*8)
						if s.inKernelText(initFn) {
							k.patchAddr(initFn, "__ZN24IOBufferMemoryDescriptor23initTaskWithPhysicalMaskEP4taskjyy", kpiBufferMDInitTaskWithPhysicalMask)
							bmdInitPatched = true
						}
					}
				}
			}
			if fn != 0 && s.inKernelText(fn) {
				switch s.bufferFactoryKind(fn) {
				case "inTaskWithOptions":
					if k.symByName["__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm"] == 0 {
						k.registerSymbol("__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm", fn)
					}
				case "withBytes":
					if k.symByName["__ZN24IOBufferMemoryDescriptor9withBytesEPKvmjb"] == 0 {
						k.registerSymbol("__ZN24IOBufferMemoryDescriptor9withBytesEPKvmjb", fn)
					}
				case "withOptions":
					if k.symByName["__ZN24IOBufferMemoryDescriptor11withOptionsEjmm"] == 0 {
						k.registerSymbol("__ZN24IOBufferMemoryDescriptor11withOptionsEjmm", fn)
					}
				}
			}
		}
	}

	for _, pc := range xrefs["IOCommandGate"] {
		fn := s.funcEntryOf(pc)
		if fn == 0 || pc-fn > 40 {
			continue
		}
		savesX0, savesX1 := false, false
		for p := fn; p < pc; p += 4 {
			w := s.u32(p)
			if w&0xFFE0FFE0 == 0xAA0003E0 {
				switch (w >> 16) & 0x1F {
				case 0:
					savesX0 = true
				case 1:
					savesX1 = true
				}
			}
		}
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

func (s *strippedIdx) resolveOSStringAndDictHelpers() {
	k := s.k
	if strVT := k.symByName["__ZTV8OSString"]; strVT != 0 && k.symByName["__ZNK8OSString16getCStringNoCopyEv"] == 0 {
		s.vtableSlots(strVT, 14, 70, func(_, fn uint64) bool {
			if !s.inKernelText(fn) || !s.mapped4(fn) {
				return true
			}
			p := fn
			if s.u32(p) == 0xD503245F { // BTI C
				p += 4
			}
			w0 := s.u32(p)
			if w0 == 0xF8410C10 || w0 == 0xF9400800 || w0 == 0xF9400C00 {
				for i := range 16 {
					if s.mapped4(p+uint64(i*4)) && s.u32(p+uint64(i*4)) == 0xD65F03C0 {
						k.registerSymbol("__ZNK8OSString16getCStringNoCopyEv", fn)
						return false
					}
				}
			}
			return true
		})
	}

	if strMeta, ok := k.metaAlloc["OSString"]; ok && strMeta.metaAddr != 0 && k.symByName["__ZN8OSString11withCStringEPKc"] == 0 {
		code := s.kernB.code
		var regs [32]uint64
		var strFactories []uint64
		for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
			w := le.Uint32(code[off:])
			pc := s.kTextStart + off
			if rd, page, ok := decodeADRP(pc, w); ok {
				regs[rd] = page
			} else if rd, rn, imm, ok := decodeADDImm(w); ok {
				addr := regs[rn] + imm
				regs[rd] = addr
				if addr == strMeta.metaAddr && rd == 0 {
					fn := pc
					for step := 0; step < 12 && fn >= s.kTextStart+4; step++ {
						if isPrologueStart(s.u32(fn)) {
							if fn >= s.kTextStart+4 && s.u32(fn-4) == 0xD503245F {
								fn -= 4
							}
							break
						}
						fn -= 4
					}
					if !isPrologueStart(s.u32(fn)) && !(s.u32(fn) == 0xD503245F && isPrologueStart(s.u32(fn+4))) {
						continue
					}
					savesX0, savesX1 := false, false
					for p := fn; p < pc; p += 4 {
						pw := s.u32(p)
						if pw&0xFFE0FFE0 == 0xAA0003E0 {
							switch (pw >> 16) & 0x1F {
							case 0:
								savesX0 = true
							case 1:
								savesX1 = true
							}
						}
					}
					if savesX0 && !savesX1 {
						hasAllocVCall := false
						for p := pc + 4; p < pc+48 && p < s.kTextEnd; p += 4 {
							pw := s.u32(p)
							if pw&0xFFFFFC1F == 0xD63F0000 || pw&0xFFFFFC00 == 0xD73F0800 {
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

	if k.symByName["__ZN9OSBoolean11withBooleanEb"] == 0 {
		code := s.kernB.code
		for off := uint64(0); off+32 <= uint64(len(code)); off += 4 {
			w0, w1 := le.Uint32(code[off:]), le.Uint32(code[off+4:])
			w2, w3 := le.Uint32(code[off+8:]), le.Uint32(code[off+12:])
			w4, w5 := le.Uint32(code[off+16:]), le.Uint32(code[off+20:])
			w6, w7 := le.Uint32(code[off+24:]), le.Uint32(code[off+28:])
			if w0&0x9F000000 == 0x90000000 && w1&0xFFC00000 == 0x91000000 &&
				w2&0x9F000000 == 0x90000000 && w3&0xFFC00000 == 0x91000000 &&
				w4 == 0x7100001F && w5&0xFFE0FC00 == 0x9A801000 &&
				w6&0xFFC0001F == 0xF9400000 && w7 == 0xD65F03C0 {
				fn := s.kTextStart + off
				if off >= 4 && le.Uint32(code[off-4:]) == 0xD503245F {
					fn -= 4
				}
				k.registerSymbol("__ZN9OSBoolean11withBooleanEb", fn)
				break
			}
		}
	}

	dictVT := k.symByName["__ZTV12OSDictionary"]
	if dictVT != 0 && k.symByName["__ZNK12OSDictionary8getCountEv"] == 0 {
		// OSCollection::getCount() and getCapacity() are consecutive vtable slots whose bodies
		// load consecutive 32-bit fields from `this`: `ldr w0, [x0, #off]; ret` and `#off+4`.
		ldrW0Ret := func(fn uint64) (uint64, bool) {
			if !s.inKernelText(fn) || !s.mapped4(fn) || !s.mapped4(fn+4) {
				return 0, false
			}
			p := fn
			if s.u32(p) == 0xD503245F { // BTI C
				p += 4
				if !s.mapped4(p + 4) {
					return 0, false
				}
			}
			w0, w1 := s.u32(p), s.u32(p+4)
			if w0&0xFFC003FF == 0xB9400000 && w1 == 0xD65F03C0 {
				return uint64((w0>>10)&0xFFF) * 4, true
			}
			return 0, false
		}
		var prevSlot, prevFn, prevOff uint64
		s.vtableSlots(dictVT, 14, 48, func(slot, fn uint64) bool {
			if off, ok := ldrW0Ret(fn); ok {
				if prevFn != 0 && slot == prevSlot+1 && off == prevOff+4 {
					k.registerSymbol("__ZNK12OSDictionary8getCountEv", prevFn)
					return false
				}
				prevSlot, prevFn, prevOff = slot, fn, off
			} else {
				prevFn = 0
			}
			return true
		})
	}
	symWithNoCopy := k.symByName["__ZN8OSSymbol17withCStringNoCopyEPKc"]
	if dictVT != 0 && symWithNoCopy != 0 {
		var lastSetObj, lastGetObj uint64
		s.vtableSlots(dictVT, 14, 100, func(_, fn uint64) bool {
			if !s.inKernelText(fn) {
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
				pw := s.u32(p)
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
		if !s.inKernelText(fn) || slices.Contains(wholes, fn) || slices.Contains(rangeds, fn) {
			return true
		}
		if inherited, ok := s.vtableSlot(gmd.classVT, slot); gmd.classVT != 0 && ok && inherited == fn {
			return true
		}
		masks, physical, takesRange := false, false, false
		for i := uint64(0); i < 32; i++ {
			if !s.mapped4(fn + i*4) {
				break
			}
			w := s.u32(fn + i*4)
			if isReturnInsn(w) || (isPrologueStart(w) && i > 1) {
				break
			}
			switch {
			case w&0xFFFFFC00 == 0x121C0C00 && w&0x1F == (w>>5)&0x1F: // and wN, wN, #0xf0
				masks = true
			case w&0xFFFFFC1F == 0x7100801F: // cmp wN, #0x20
				physical = masks
			case w&0x1F000000 == 0x0B000000 && ((w>>5)&0x1F == 1 || (w>>16)&0x1F == 1):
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

func (s *strippedIdx) resolveMDCopies() {
	k := s.k
	gmd, ok := k.metaAlloc["IOGeneralMemoryDescriptor"]
	if !ok || gmd.classVT == 0 {
		return
	}
	const readSym, writeSym = "__ZN18IOMemoryDescriptor9readBytesEyPvy", "__ZN18IOMemoryDescriptor10writeBytesEyPKvy"
	const movW3Read, movW3Write = 0x52800CC3, 0x52800EA3
	var reads, writes, methods []uint64
	s.vtableSlots(gmd.classVT, 2, 256, func(_, fn uint64) bool {
		if !s.inKernelText(fn) || fn+8 > s.kTextEnd {
			return true
		}
		if w := s.u32(fn + 4); s.u32(fn) == 0xD503245F && w>>26 == 0x05 {
			fn += 4 + uint64(int64(int32(w<<6)>>6)*4)
		}
		if s.inKernelText(fn) && !slices.Contains(methods, fn) {
			methods = append(methods, fn)
		}
		return true
	})
	slices.Sort(methods)
	for _, fn := range methods {
		asksRead, asksWrite := false, false
		end := min(s.funcEnd(s.kernB, fn), fn+0x800, s.kTextEnd-8)
		if i, _ := slices.BinarySearch(methods, fn+1); i < len(methods) {
			end = min(end, methods[i])
		}
		for i := uint64(0); fn+i*4 < end; i++ {
			w := s.u32(fn + i*4)
			if w != movW3Read && w != movW3Write {
				continue
			}
			if s.u32(fn+i*4+4)>>26 != 0x25 && s.u32(fn+i*4+8)>>26 != 0x25 {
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
	if len(reads) == 1 && k.symByName[readSym] == 0 {
		k.registerSymbol(readSym, reads[0])
	}
	if len(writes) == 1 && k.symByName[writeSym] == 0 {
		k.registerSymbol(writeSym, writes[0])
	}
}

func (s *strippedIdx) resolveRandom() {
	k := s.k
	if k.symByName["_random"] != 0 {
		return
	}
	var found []uint64
	code := s.kernB.code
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
			if w == 0xD65F03C0 || w == 0xD65F0FFF {
				break
			}
			if w == 0xD503237F { // pacibsp
				if tpidr {
					found = append(found, s.kTextStart+uint64(off-back))
				}
				break
			}
		}
	}
	if len(found) == 1 {
		k.registerSymbol("_random", found[0])
	}
}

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

// ---- Generic Bundle GOT, IOUserClient, and Caller Resolvers ----

func (s *strippedIdx) resolveGOTTargets(targets []uint64) {
	k := s.k
	if len(targets) == 0 {
		return
	}

	// _mach_msg_rpc_from_kernel_proper & _mach_msg_destroy_from_kernel_proper via
	// "mach_msg_rpc_from_kernel" panic string in com.apple.kernel.
	if k.symByName["_mach_msg_rpc_from_kernel_proper"] == 0 {
		var rpcBody uint64
		for _, fn := range s.findStrFuncs(s.kernB, "mach_msg_rpc_from_kernel") {
			rpcBody = fn
			break
		}
		if rpcBody != 0 {
			for _, dst := range targets {
				for j := uint64(0); j < 8 && dst+j*4+4 <= s.kTextEnd; j++ {
					w := s.u32(dst + j*4)
					if _, isB, t := decodeBranch(dst+j*4, w); isB && (t == rpcBody || t == rpcBody+4) {
						k.registerSymbol("_mach_msg_rpc_from_kernel_proper", dst)
						break
					}
				}
				if k.symByName["_mach_msg_rpc_from_kernel_proper"] != 0 {
					break
				}
			}
		}
	}
	if rpcProper := k.symByName["_mach_msg_rpc_from_kernel_proper"]; rpcProper != 0 && k.symByName["_mach_msg_destroy_from_kernel_proper"] == 0 {
		for _, dst := range targets {
			if dst > rpcProper && dst-rpcProper <= 0x200 && dst+8 <= s.kTextEnd {
				if isPrologueStart(s.u32(dst)) || (s.u32(dst) == 0xD503245F && isPrologueStart(s.u32(dst+4))) {
					k.registerSymbol("_mach_msg_destroy_from_kernel_proper", dst)
					break
				}
			}
		}
	}

	var hostPrivCandidates []uint64
	for _, dst := range targets {
		if !s.mapped4(dst) {
			continue
		}
		p := dst
		if s.u32(p) == 0xD503245F { // BTI C
			p += 4
		}
		if !s.mapped4(p) || !s.mapped4(p+24) {
			continue
		}
		w0, w1, w2, w3 := s.u32(p), s.u32(p+4), s.u32(p+8), s.u32(p+12)
		if w0 == 0xB4000082 && w2 == 0x52800024 && w3>>26 == 0x05 &&
			s.u32(p+16) == 0xF900003F && s.u32(p+20) == 0x52800000 && s.u32(p+24) == 0xD65F03C0 {
			k.registerSymbol("_vm_map_copyout", dst)
			continue
		}
		if w0 == 0x7100007F && w1 == 0x1A9F07E3 && w2 == 0x14000001 {
			k.registerSymbol("_vm_map_copyin", dst)
			continue
		}
		if w0&0xFFFFFFE0 == 0xD538D080 {
			var hasTimebase, hasMul bool
			for i := uint64(1); i < 24 && s.mapped4(p+i*4); i++ {
				wi := s.u32(p + i*4)
				if isReturnInsn(wi) {
					break
				}
				if wi&0xFFFFFFE0 == 0xD53CFAC0 {
					hasTimebase = true
				}
				if wi&0x7F000000 == 0x1B000000 || wi&0xFFE0FC00 == 0x9AC00800 { // MUL / UDIV
					hasMul = true
				}
			}
			if hasTimebase {
				if hasMul {
					k.registerSymbol("_microuptime", dst)
				} else if k.symByName["_mach_absolute_time"] == 0 {
					k.registerSymbol("_mach_absolute_time", dst)
				}
			}
			continue
		}
		if k.traps[dst] == nil && k.symByName["_clock_interval_to_deadline"] == 0 {
			hasTimebase, hasMul := false, false
			for i := uint64(0); i < 24 && s.mapped4(p+i*4); i++ {
				wi := s.u32(p + i*4)
				if isReturnInsn(wi) {
					break
				}
				if wi&0xFFFFFFE0 == 0xD53CFAC0 {
					hasTimebase = true
				}
				if wi&0x7F000000 == 0x1B000000 {
					hasMul = true
				}
			}
			if hasTimebase && hasMul {
				k.registerSymbol("_clock_interval_to_deadline", dst)
				continue
			}
		}
		if k.traps[dst] == nil && w0&0x9F000000 == 0x90000000 && w1&0xFFC0001F == 0xF9400001 && ((w1>>5)&0x1F) == (w0&0x1F) && w2>>26 == 0x05 {
			switch {
			case k.symByName["_IOLockFree"] == 0:
				k.registerSymbol("_IOLockFree", dst)
			case k.symByName["_IORWLockFree"] == 0:
				k.registerSymbol("_IORWLockFree", dst)
			default:
				k.patchAddr(dst, "_IOLockFree_got", kpiLockFree)
			}
			continue
		}
		if k.traps[dst] == nil && w0&0x9F00001F == 0x90000000 && w1&0xFFC003FF == 0x91000000 && w2 == 0xD65F03C0 {
			hostPrivCandidates = append(hostPrivCandidates, dst)
			continue
		}
		if k.symByName["_read_random"] == 0 {
			hasTPIDR, has256 := false, false
			for i := uint64(0); i < 40 && s.mapped4(p+i*4); i++ {
				wi := s.u32(p + i*4)
				if isReturnInsn(wi) {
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
	if len(hostPrivCandidates) == 1 && k.symByName["_host_priv_self"] == 0 {
		k.registerSymbol("_host_priv_self", hostPrivCandidates[0])
	}

	if gmdMeta, ok := k.metaAlloc["IOGeneralMemoryDescriptor"]; ok && gmdMeta.metaAddr != 0 && k.symByName["__ZN18IOMemoryDescriptor16withAddressRangeEyyjP4task"] == 0 {
		for _, dst := range targets {
			var regs [32]uint64
			takesMeta, rangeOnStack, rangeArg, oneRange, noOffset := false, false, false, false, false
			for i := uint64(0); i < 64 && s.mapped4(dst+i*4); i++ {
				pc := dst + i*4
				w := s.u32(pc)
				if isReturnInsn(w) {
					break
				}
				if rd, page, ok := decodeADRP(pc, w); ok {
					regs[rd] = page
				} else if rd, rn, imm, ok := decodeADDImm(w); ok {
					regs[rd] = regs[rn] + imm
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
				if w&0xFFFFFC1F == 0xD73F0810 && rangeArg {
					break
				}
			}
			if takesMeta && rangeOnStack && rangeArg && oneRange && noOffset {
				k.registerSymbol("__ZN18IOMemoryDescriptor16withAddressRangeEyyjP4task", dst)
				break
			}
		}
	}

	if bmdMeta, ok := k.metaAlloc["IOBufferMemoryDescriptor"]; ok && bmdMeta.metaAddr != 0 {
		for _, dst := range targets {
			var regs [32]uint64
			for i := uint64(0); i < 32 && s.mapped4(dst+i*4); i++ {
				pc := dst + i*4
				w := s.u32(pc)
				if isReturnInsn(w) {
					break
				}
				if rd, page, ok := decodeADRP(pc, w); ok {
					regs[rd] = page
				} else if rd, rn, imm, ok := decodeADDImm(w); ok {
					a := regs[rn] + imm
					regs[rd] = a
					if a == bmdMeta.metaAddr {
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

func (s *strippedIdx) isClassSubclassOf(className, baseName string) bool {
	cur := s.classes[className]
	for range 32 {
		if cur == nil {
			return false
		}
		if cur.name == baseName {
			return true
		}
		if cur.superMeta == 0 {
			return false
		}
		var parent *strippedClass
		for _, c := range s.classes {
			if c.metaAddr == cur.superMeta {
				parent = c
				break
			}
		}
		cur = parent
	}
	return false
}

// resolveBundleIOUserClients locates abstract __ZTV12IOUserClient and its core methods
// whenever any concrete IOUserClient subclass loads in b.
func (s *strippedIdx) resolveBundleIOUserClients(b *strippedBundle, classes []*strippedClass) {
	k := s.k
	svcVT := k.symByName["__ZTV9IOService"]
	var svcEndSlot uint64
	if svcVT != 0 {
		svcEndSlot = s.vtableLen(svcVT)
	}

	concreteVTs := map[uint64]bool{}
	for _, c := range s.classes {
		if c.classVT != 0 {
			concreteVTs[c.classVT] = true
		}
	}

	for _, cls := range classes {
		if cls.classVT == 0 || !s.isClassSubclassOf(cls.name, "IOUserClient") {
			continue
		}

		// Scan subclass vtable for IOUserClient::getTargetAndTrapForIndex (or a subclass override).
		var trapSlot uint64
		s.vtableSlots(cls.classVT, 14, 400, func(slot, fn uint64) bool {
			hasStrX0, indexed := false, false
			var stride, index [32]bool
			index[2] = true
			for j := range 24 {
				pc := fn + uint64(j*4)
				if !s.mapped4(pc) {
					break
				}
				w := s.u32(pc)
				if isReturnInsn(w) {
					break
				}
				if w == 0xF9000020 {
					hasStrX0 = true
				}
				// An IOExternalTrap is three words. The index can be
				// tripled for a scaled load, or multiplied directly by
				// the 24-byte stride in a multiply-add.
				switch {
				case w == 0x8B090529: // add x9, x9, x9, lsl #1
					indexed = true
				case w&0xffffffe0 == 0x2a0203e0: // mov wN, w2
					index[w&31] = true
				case w&0x7fffffe0 == 0x52800300: // mov wN/xN, #24
					stride[w&31] = true
				case w&0xffe08000 == 0x9ba00000: // umaddl xd, wn, wm, xa
					n, m := w>>5&31, w>>16&31
					indexed = indexed || index[n] && stride[m] || index[m] && stride[n]
				}
			}
			if hasStrX0 && indexed {
				trapSlot = slot
				if s.inKernelText(fn) && k.symByName["__ZN12IOUserClient24getTargetAndTrapForIndexEPP9IOServicej"] == 0 {
					k.registerSymbol("__ZN12IOUserClient24getTargetAndTrapForIndexEPP9IOServicej", fn)
				}
				s.extractCopyoutFromTrapTable(b, fn)
				return false
			}
			return true
		})

		// Locate abstract __ZTV12IOUserClient in com.apple.kernel's __DATA_CONST.__const:
		// among non-concrete vtables sharing IOUserClient's inherited kernel-text slots between
		// registerNotificationPort (svcEndSlot+1) and getTargetAndTrapForIndex (trapSlot),
		// IOUserClient is the shortest base table even when a subclass overrides trapFn.
		if k.symByName["__ZTV12IOUserClient"] == 0 && svcEndSlot >= 100 && trapSlot > svcEndSlot {
			type slotMatch struct{ slot, fn uint64 }
			var inherited []slotMatch
			for sl := svcEndSlot + 1; sl <= trapSlot; sl++ {
				if fn, ok := s.vtableSlot(cls.classVT, sl); ok && s.inKernelText(fn) {
					inherited = append(inherited, slotMatch{sl, fn})
				}
			}
			regFn, okReg := s.vtableSlot(cls.classVT, svcEndSlot+1)
			if okReg && s.inKernelText(regFn) && len(inherited) >= 2 {
				var bestVT, bestLen uint64
				for _, sec := range s.kern.Sections {
					if sec.Seg != "__DATA_CONST" || sec.Name != "__const" {
						continue
					}
					base := k.toEL0(sec.Addr)
					end := base + sec.Size
					for va := base; va+(trapSlot+1)*8 <= end; va += 8 {
						if concreteVTs[va] || !s.mapped8(va) || k.u64(va) != 0 || k.u64(va+8) != 0 {
							continue
						}
						if k.u64(va+(svcEndSlot+1)*8) != regFn {
							continue
						}
						allMatch := true
						for _, m := range inherited {
							if k.u64(va+m.slot*8) != m.fn {
								allMatch = false
								break
							}
						}
						if !allMatch {
							continue
						}
						if n := s.vtableLen(va); n > trapSlot && (bestVT == 0 || n < bestLen) {
							bestVT, bestLen = va, n
						}
					}
				}
				if bestVT != 0 {
					k.registerSymbol("__ZTV12IOUserClient", bestVT)
					if extFn, ok := s.vtableSlot(bestVT, svcEndSlot); ok && s.inKernelText(extFn) {
						k.registerSymbol("__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv", extFn)
					}
					if baseTrap, ok := s.vtableSlot(bestVT, trapSlot); ok && s.inKernelText(baseTrap) {
						k.registerSymbol("__ZN12IOUserClient24getTargetAndTrapForIndexEPP9IOServicej", baseTrap)
					}
				}
			}
		}

		// If this is a direct (non-IOUserClient2022) subclass, its clientClose slot matches base IOUserClient's.
		if ucVT := k.symByName["__ZTV12IOUserClient"]; ucVT != 0 && k.symByName["__ZN12IOUserClient11clientCloseEv"] == 0 {
			s.vtableSlots(cls.classVT, svcEndSlot, 400, func(slot, _ uint64) bool {
				if baseFn, ok := s.vtableSlot(ucVT, slot); ok && s.inKernelText(baseFn) && s.mapped4(baseFn+8) &&
					s.u32(baseFn) == 0x528058E0 && s.u32(baseFn+4) == 0x72BC0000 && s.u32(baseFn+8) == 0xD65F03C0 {
					// Keep the first matching clientClose slot if we don't have a specific subclass override yet;
					// resolveIOSurfaceBundle overwrites with the exact slot from IOSurfaceRootUserClient::clientClose.
					k.registerSymbol("__ZN12IOUserClient11clientCloseEv", baseFn)
					return false
				}
				return true
			})
		}
	}

	// Ensure IOUserClient::externalMethod(6-arg) if __ZTV12IOUserClient is present.
	if ucVT := k.symByName["__ZTV12IOUserClient"]; ucVT != 0 && svcEndSlot >= 100 &&
		k.symByName["__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv"] == 0 {
		if extFn, ok := s.vtableSlot(ucVT, svcEndSlot); ok && s.inKernelText(extFn) {
			k.registerSymbol("__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv", extFn)
		}
	}
}

func (s *strippedIdx) extractCopyoutFromTrapTable(b *strippedBundle, fn uint64) {
	k := s.k
	if k.symByName["_copyout"] != 0 || b == nil {
		return
	}
	var tregs [32]uint64
	for j := range 36 {
		pc := fn + uint64(j*4)
		if !s.mapped4(pc) {
			break
		}
		w := s.u32(pc)
		if rd, page, ok := decodeADRP(pc, w); ok {
			tregs[rd] = page
		} else if rd, rn, imm, ok := decodeADDImm(w); ok {
			tbl := tregs[rn] + imm
			tregs[rd] = tbl
			if k.mapped[tbl/pageSize] == 0 {
				continue
			}
			for t := uint64(0); t < 12; t++ {
				entryAddr := tbl + t*24 + 8
				if !s.mapped8(entryAddr) {
					break
				}
				trapFn := k.u64(entryAddr)
				if trapFn < b.textStart || trapFn >= b.textEnd {
					continue
				}
				for _, lb := range s.scanFuncBLs(trapFn, 300) {
					if s.inKernelText(lb.dst) && lb.pc >= trapFn+4 && s.u32(lb.pc-4) == 0x52800082 {
						for c := range 32 {
							cp := lb.dst + uint64(c*4)
							if !s.mapped4(cp) {
								break
							}
							if s.u32(cp)&0xFFFFFFE0 == 0x52A08000 { // mov w?, #0x4000000
								k.registerSymbol("_copyout", lb.dst)
								return
							}
						}
					}
				}
			}
		}
	}
}

func (s *strippedIdx) resolveMetaFactoryCallers(b *strippedBundle) {
	k := s.k
	if k.symByName["__ZN11IOMemoryMap17getVirtualAddressEv"] == 0 {
		if wopt := k.symByName["__ZN24IOBufferMemoryDescriptor11withOptionsEjmm"]; wopt != 0 {
			for _, callPC := range b.callers[wopt] {
				s.resolveMDMethodsFromCaller(callPC)
				if k.symByName["__ZN11IOMemoryMap17getVirtualAddressEv"] != 0 {
					break
				}
			}
		}
	}
}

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
		if !s.mapped4(pc) {
			break
		}
		w := s.u32(pc)
		if isReturnInsn(w) {
			break
		}
		if w>>26 == 0x25 && s.u32(pc-4) == 0x52800083 && s.u32(pc-8) == 0x52800082 {
			_, _, rawDst := decodeBranch(pc, w)
			k.registerSymbol("__ZN25IOGeneralMemoryDescriptor12setOwnershipEP4taskij", s.followStub(rawDst))
		}
		if w&0xFFE00FFF == 0xF8400E08 { // ldr x8, [x16, #simm9]!
			simm := uint64((w >> 12) & 0x1FF)
			if simm < 0x40 || simm%8 != 0 {
				continue
			}
			slot := simm/8 + 2
			next1, next2 := s.u32(pc+4), s.u32(pc+8)
			if !gotPrepare && (next1 == 0x52800001 || next2 == 0x52800001) {
				gotPrepare = true
				k.registerSymbol("__ZN25IOGeneralMemoryDescriptor7prepareEj", k.u64(bmdCls.classVT+slot*8))
				k.registerSymbol("__ZN25IOGeneralMemoryDescriptor8completeEj", k.u64(bmdCls.classVT+(slot+1)*8))
				if gmdCls != nil && gmdCls.classVT != 0 {
					k.patchAddr(k.u64(gmdCls.classVT+slot*8), "__ZN25IOGeneralMemoryDescriptor7prepareEj_vt", kpiReturnZero)
					k.patchAddr(k.u64(gmdCls.classVT+(slot+1)*8), "__ZN25IOGeneralMemoryDescriptor8completeEj_vt", kpiReturnZero)
				}
			} else if gotPrepare && !gotMap && (next1 == 0x52800021 || next2 == 0x52800021) {
				gotMap = true
				mapFn := k.u64(bmdCls.classVT + slot*8)
				k.registerSymbol("__ZN18IOMemoryDescriptor3mapEj", mapFn)
				for m := range 32 {
					mp := mapFn + uint64(m*4)
					if !s.mapped4(mp) {
						break
					}
					mw := s.u32(mp)
					if isReturnInsn(mw) {
						break
					}
					if mw&0xFFE00FFF == 0xF8400E08 {
						if sm := uint64((mw >> 12) & 0x1FF); sm >= 0x40 && sm%8 == 0 {
							getLenFn := k.u64(bmdCls.classVT + (sm/8+2)*8)
							if s.inKernelText(getLenFn) && s.u32(getLenFn+8) == 0xD65F03C0 {
								k.registerSymbol("__ZN25IOGeneralMemoryDescriptor9getLengthEv", getLenFn)
							}
							break
						}
					}
				}
			} else if gotMap && mmCls != nil && mmCls.classVT != 0 && k.symByName["__ZN11IOMemoryMap17getVirtualAddressEv"] == 0 {
				k.registerSymbol("__ZN11IOMemoryMap17getVirtualAddressEv", k.u64(mmCls.classVT+slot*8))
				break
			}
		}
	}
}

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
			if !s.mapped4(pc) {
				return false
			}
			w := s.u32(pc)
			switch {
			case isReturnInsn(w):
				return false
			case w&0x9F000000 == 0x90000000:
				rd, page, _ := decodeADRP(pc, w)
				pages[rd] = page
			case w&0xFF800000 == 0x91000000:
				rd, rn, imm, _ := decodeADDImm(w)
				if from := pages[rn]; from != 0 {
					pages[rd] = from + imm
					if pages[rd] == cls.classVT+16 {
						return true
					}
				}
			case w>>26 == 0x05 || w>>26 == 0x25:
				_, isB, rawDst := decodeBranch(pc, w)
				dst := s.followStub(rawDst)
				if dst >= fn && dst < fn+400 {
					continue
				}
				if deeper > 0 && s.inKernelText(dst) && dst != cls.allocFn && stores(dst, deeper-1) {
					return true
				}
				if isB {
					return false
				}
			}
		}
		return false
	}
	var found []uint64
	for _, b := range s.scanFuncBLs(start, 500) {
		if s.inKernelText(b.dst) && !slices.Contains(found, b.dst) && stores(b.dst, 1) {
			found = append(found, b.dst)
		}
	}
	if len(found) == 1 {
		k.registerSymbol("__ZN10IOWorkLoop8workLoopEv", found[0])
	}
}

func (s *strippedIdx) clocksOf(fn uint64) {
	k := s.k
	if fn == 0 {
		return
	}
	var now, deadline []uint64
	for _, b := range s.scanFuncBLs(fn, 300) {
		if !s.inKernelText(b.dst) {
			continue
		}
		ticks, multiplies, reads, last, stores := false, false, false, uint32(0), false
		for at := b.dst; at < b.dst+48*4; at += 4 {
			if !s.mapped4(at) {
				break
			}
			w := s.u32(at)
			if w == 0xD65F03C0 {
				switch {
				case !ticks:
				case !multiplies && !reads && last&0xFFE0FC1F == 0x8B000000:
					now = append(now, b.dst)
				case multiplies && stores:
					deadline = append(deadline, b.dst)
				}
				break
			}
			switch {
			case w&0xFFE00000 == 0xD5200000 && (w == 0xD53BE040|w&0x1F || w&0xFFFFFFE0 == 0xD53CFAC0):
				ticks = true
			case w&0x7F000000 == 0x1B000000:
				multiplies = true
			case w&0x9F000000 == 0x90000000:
				reads = true
			case w&0xBFFFFC00 == 0xB9000000 && (w>>5)&0x1F == 2:
				stores = true
			case w&0xFC000000 == 0x14000000, w&0xFC000000 == 0x94000000:
				break
			}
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
	var checks, addsAt []uint64
	s.vtableSlots(gate, 2, 120, func(slot, fn uint64) bool {
		i, _ := s.vtableSlot(interrupt, slot)
		t, _ := s.vtableSlot(timer, slot)
		if s.inKernelText(fn) && s.u32(fn) == 0x52800000 && s.u32(fn+4) == 0xD65F03C0 &&
			s.inKernelText(i) && s.inKernelText(t) && i != fn && t != fn && i != t {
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
		if tell, _ := s.vtableSlot(table, checks[0]+1); !s.inKernelText(tell) {
			return
		}
	}
	if !s.inKernelText(removes) || !s.inKernelText(signals) || removes == adds || signals == removes {
		return
	}
	k.vtSlots = map[string]vtSlot{
		"__ZN13IOEventSource12checkForWorkEv":            {"__ZTV13IOEventSource", checks[0]},
		"__ZN13IOEventSource11setWorkLoopEP10IOWorkLoop": {"__ZTV13IOEventSource", checks[0] + 1},
	}
	k.registerSymbol("__ZN10IOWorkLoop17removeEventSourceEP13IOEventSource", removes)
	k.registerSymbol("__ZN10IOWorkLoop19signalWorkAvailableEv", signals)
}

func (s *strippedIdx) tellThreadCallAllocators() {
	k := s.k
	one, other := k.symByName["_thread_call_allocate"], k.symByName["_thread_call_allocate_with_priority"]
	if one == 0 || other == 0 {
		return
	}
	keepsThird := func(fn uint64) bool {
		for n := 0; n < 16; n, fn = n+1, fn+4 {
			switch w := s.u32(fn); {
			case w&0xFFFFFFE0 == 0xAA0203E0:
				return true
			case w&0xFC000000 == 0x14000000 && n < 3:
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

// ---- Stage 4b: Family & Kext-Specific Structural Anchors ----

// Some kernel builds inline both lck_mtx_alloc_init and lck_mtx_free
// into IOLockAlloc/Free. The latter destroys the lock, then tail-calls
// the typed free with the allocator's view and the saved lock pointer.
func (s *strippedIdx) resolveInlineLockFree(b *strippedBundle) {
	alloc := s.k.symByName["_IOLockAlloc"]
	if alloc == 0 {
		return
	}
	calls := s.scanFuncBLs(alloc, 20)
	if len(calls) == 0 {
		return
	}
	view := s.addressIn(0, calls[0].pc)
	if view == 0 {
		return
	}
	for _, fn := range b.gotTargets {
		if !s.inKernelText(fn) || !isPrologueStart(s.u32(fn)) {
			continue
		}
		var saved uint32
		var destroyed, passed bool
		for pc := fn; pc < fn+96 && s.mapped4(pc); pc += 4 {
			w := s.u32(pc)
			if isReturnInsn(w) || (pc > fn && isPrologueStart(w)) {
				break
			}
			if w&0xffffffe0 == 0xaa0003e0 && !destroyed {
				saved = w & 31
			}
			if destroyed && w == 0xaa0003e1|saved<<16 {
				passed = true
			}
			bl, tail, _ := decodeBranch(pc, w)
			if bl {
				destroyed = saved >= 19 && saved <= 28
			}
			if tail {
				if passed && s.addressIn(0, pc) == view {
					s.k.patchAddr(fn, "_IOLockFree_inline", kpiLockFree)
				}
				break
			}
		}
	}
}

func (s *strippedIdx) resolveIOSurfaceBundle(b *strippedBundle) {
	k := s.k
	svcCls := s.classes["IOService"]
	rootCls := s.classes["IOSurfaceRoot"]
	ucCls := s.classes["IOSurfaceRootUserClient"]

	// 1. IOSurfaceRoot::{init, start, newUserClient} & _sysctlbyname.
	var surfStart uint64
	for _, fn := range s.findStrFuncs(b, "non-coherent") {
		surfStart = fn
		k.registerSymbol("__ZN13IOSurfaceRoot5startEP9IOService", fn)
		break
	}
	if rootCls != nil && rootCls.classVT != 0 && svcCls != nil && svcCls.classVT != 0 {
		if fn := s.sameSlot(svcCls.classVT, k.symByName["__ZN9IOService4initEP12OSDictionary"], rootCls.classVT); fn != 0 {
			k.registerSymbol("__ZN13IOSurfaceRoot4initEP12OSDictionary", fn)
		}
		if k.symByName["__ZN9IOService5startEPS_"] == 0 {
			if fn := s.sameSlot(rootCls.classVT, surfStart, svcCls.classVT); fn != 0 {
				k.registerSymbol("__ZN9IOService5startEPS_", fn)
			}
		}
	}

	for _, pc := range b.strXrefs["hw.cachelinesize"] {
		for j := uint64(1); j <= 10; j++ {
			if w := s.u32(pc + j*4); w>>26 == 0x25 {
				_, _, rawDst := decodeBranch(pc+j*4, w)
				k.registerSymbol("_sysctlbyname", s.followStub(rawDst))
				break
			}
		}
		if k.symByName["_sysctlbyname"] != 0 {
			break
		}
	}

	// 2. IOSurfaceRootUserClient::externalMethod(uint32_t, ...) & clientClose().
	dispatch2022 := s.dispatch2022
	if ucCls != nil && ucCls.classVT != 0 {
		s.vtableSlots(ucCls.classVT, 14, 240, func(_, fn uint64) bool {
			if fn < b.textStart || fn >= b.textEnd {
				return true
			}
			if dispatch2022 != 0 && k.symByName["__ZN23IOSurfaceRootUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque"] == 0 {
				for j := range 24 {
					pc := fn + uint64(j*4)
					if !s.mapped4(pc) {
						break
					}
					w := s.u32(pc)
					if isBL, isB, dst := decodeBranch(pc, w); isBL || isB {
						if s.followStub(dst) == dispatch2022 {
							k.registerSymbol("__ZN23IOSurfaceRootUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque", fn)
							break
						}
					}
					if isReturnInsn(w) {
						break
					}
				}
			}
			if k.symByName["__ZN23IOSurfaceRootUserClient11clientCloseEv"] == 0 {
				hasLoadVT, hasArg1Zero, hasVCall, hasRetZero, hasBL, ended := false, false, false, false, false, false
				for j := range 24 {
					pc := fn + uint64(j*4)
					if !s.mapped4(pc) {
						break
					}
					w := s.u32(pc)
					if j > 1 && isPrologueStart(w) {
						break
					}
					if w>>26 == 0x25 {
						hasBL = true
						break
					}
					if w == 0xF9400010 {
						hasLoadVT = true
					}
					if w == 0x52800001 || w == 0x2A1F03E1 || w == 0xAA1F03E1 {
						hasArg1Zero = true
					}
					if w&0xFFFFFC00 == 0xD73F0800 || w&0xFFFFFC1F == 0xD63F0000 {
						hasVCall = true
					}
					if hasVCall && (w == 0x52800000 || w == 0x2A1F03E0) {
						hasRetZero = true
					}
					if isReturnInsn(w) {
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
	if ucCls != nil {
		if fn := s.sameSlot(ucCls.classVT, k.symByName["__ZN23IOSurfaceRootUserClient11clientCloseEv"], k.symByName["__ZTV12IOUserClient"]); fn != 0 {
			k.registerSymbol("__ZN12IOUserClient11clientCloseEv", fn)
		}
	}

	// 3. IOSurfaceRoot::newUserClient -> IOSurfaceRootUserClient::initWithTask, IOService::attach,
	//    _task_reference_external, IOUserClient::copyClientEntitlement, IOMemoryDescriptor::createMappingInTask.
	if rootCls != nil && rootCls.classVT != 0 && svcCls != nil && svcCls.classVT != 0 && ucCls != nil {
		s.vtableSlots(rootCls.classVT, 14, 400, func(slot, fn uint64) bool {
			baseFn, ok := s.vtableSlot(svcCls.classVT, slot)
			if !ok {
				baseFn = 0
			}
			if fn < b.textStart || fn >= b.textEnd || fn == baseFn {
				return true
			}
			var regs [32]uint64
			for j := range 48 {
				pc := fn + uint64(j*4)
				if !s.mapped4(pc) {
					break
				}
				w := s.u32(pc)
				if j > 1 && isPrologueStart(w) {
					break
				}
				switch {
				case w == 0xF900009F: // str xzr, [x4]
					k.registerSymbol("__ZN13IOSurfaceRoot13newUserClientEP4taskPvjPP12IOUserClient", fn)
				case w&0x9F000000 == 0x90000000:
					rd, page, _ := decodeADRP(pc, w)
					regs[rd] = page
				case w&0xFF800000 == 0x91000000:
					rd, rn, imm, _ := decodeADDImm(w)
					a := regs[rn] + imm
					regs[rd] = a
					if a == ucCls.metaAddr || (s.mapped8(a) && k.u64(a) == ucCls.metaAddr) {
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
	if newUC := k.symByName["__ZN13IOSurfaceRoot13newUserClientEP4taskPvjPP12IOUserClient"]; newUC != 0 && ucCls != nil && ucCls.classVT != 0 {
		var initTask uint64
		for j := range 80 {
			pc := newUC + uint64(j*4)
			if !s.mapped4(pc) {
				break
			}
			w := s.u32(pc)
			if j > 1 && isPrologueStart(w) {
				break
			}
			if w&0xFFE0001F == 0xD2800011 && s.u32(pc+4) == 0x8B110210 {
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
		if initTask >= b.textStart && initTask < b.textEnd {
			for _, bl := range s.scanFuncBLs(initTask, 200) {
				if s.inKernelText(bl.dst) {
					if k.symByName["_task_reference_external"] == 0 {
						k.registerSymbol("_task_reference_external", bl.dst)
					} else if bl.pc >= initTask+8 && s.u32(bl.pc-8) == 0xD2800004 && s.u32(bl.pc-4) == 0xD2800005 {
						k.registerSymbol("__ZN18IOMemoryDescriptor19createMappingInTaskEP4taskyjyy", bl.dst)
					} else if s.mapped4(bl.pc+12) && s.u32(bl.pc+12) == 0x52800020 {
						tail := s.tailBranchTarget(bl.dst, 8)
						k.patchAddr(bl.dst, "_IORWLockAlloc_stripped", kpiLockAlloc)
						if s.inKernelText(tail) {
							k.patchAddr(tail, "_lck_rw_alloc_init_stripped", kpiLockAlloc)
						}
					} else if bl.pc >= initTask+4 && s.u32(bl.pc-4) == 0x52800222 {
						k.patchAddr(bl.dst, "_os_log_internal_stripped", kpiOSLogStripped)
					}
				} else if bl.dst >= b.textStart && bl.dst < b.textEnd && k.symByName["__ZN12IOUserClient21copyClientEntitlementEP4taskPKc"] == 0 {
					for _, hb := range s.scanFuncBLs(bl.dst, 24) {
						if s.inKernelText(hb.dst) {
							k.registerSymbol("__ZN12IOUserClient21copyClientEntitlementEP4taskPKc", hb.dst)
							break
						}
					}
				}
			}
		}
		if taskRef := k.symByName["_task_reference_external"]; taskRef != 0 && s.freeSlot != 0 {
			if ucFree := k.u64(ucCls.classVT + s.freeSlot*8); ucFree >= b.textStart && ucFree < b.textEnd {
				for _, bl := range s.scanFuncBLs(ucFree, 128) {
					diff := int64(bl.dst) - int64(taskRef)
					if bl.dst != taskRef && diff > -0x400 && diff < 0x400 {
						k.registerSymbol("_task_deallocate_external", bl.dst)
						break
					}
				}
			}
		}
	}

	// 4. Log function and IOMemoryDescriptor::setContext from IOSurface warning xref.
	var allocFailStrs []string
	for str := range b.strXrefs {
		if strings.Contains(str, "IOSurface warning: buffer allocation failed.") {
			allocFailStrs = append(allocFailStrs, str)
		}
	}
	slices.Sort(allocFailStrs)
	for _, str := range allocFailStrs {
		for _, pc := range b.strXrefs[str] {
			var seenLog bool
			for j := uint64(1); j <= 20; j++ {
				cur := pc + j*4
				if w := s.u32(cur); w>>26 == 0x25 {
					_, _, rawDst := decodeBranch(cur, w)
					dst := s.followStub(rawDst)
					if s.inKernelText(dst) {
						if !seenLog {
							seenLog = true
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

	// 6. _proc_self / _proc_pid / _proc_rele / _proc_selfname from IOSurface call sites.
	if sec := b.file.Section("__TEXT_EXEC", "__text"); sec != nil && sec.Size > 36 {
		code := s.kc[uint64(sec.Offset) : uint64(sec.Offset)+sec.Size]
		blAt := func(o uint64, w uint32) uint64 {
			_, _, raw := decodeBranch(b.textStart+o, w)
			return s.followStub(raw)
		}
		for off := uint64(0); off+36 <= uint64(len(code)); off += 4 {
			w0 := le.Uint32(code[off:])
			if w0 == 0x12800008 && k.symByName["_proc_self"] == 0 {
				w1, w2, w3 := le.Uint32(code[off+4:]), le.Uint32(code[off+8:]), le.Uint32(code[off+12:])
				w5, w6, w8 := le.Uint32(code[off+20:]), le.Uint32(code[off+24:]), le.Uint32(code[off+32:])
				if w1&0xFFC0001F == 0xB9000008 && w2>>26 == 0x25 && w3&0xFF00001F == 0xB4000000 &&
					w5>>26 == 0x25 && (w6^w1) == 0x08 && w8>>26 == 0x25 {
					k.registerSymbol("_proc_self", blAt(off+8, w2))
					k.registerSymbol("_proc_pid", blAt(off+20, w5))
					k.registerSymbol("_proc_rele", blAt(off+32, w8))
				}
			} else if w0 == 0x52800801 && k.symByName["_proc_selfname"] == 0 {
				if w1 := le.Uint32(code[off+4:]); w1>>26 == 0x25 {
					if dst := blAt(off+4, w1); s.inKernelText(dst) {
						for c := range 24 {
							if s.u32(dst+uint64(c*4))&0xFFFFFC1F == 0x7100841F {
								k.registerSymbol("_proc_selfname", dst)
								break
							}
						}
					}
				}
			}
		}
	}

	// 7. IOSurfaceRoot::init -> _IOLockAlloc, _sysctl_register_oid, _lck_rw_*, _mach_continuous_time.
	if surfInit := k.symByName["__ZN13IOSurfaceRoot4initEP12OSDictionary"]; surfInit != 0 {
		bls := s.scanFuncBLs(surfInit, 128)
		counts := map[uint64]int{}
		for _, bl := range bls {
			if s.inKernelText(bl.dst) {
				counts[bl.dst]++
			}
		}
		for i, bl := range bls {
			if !s.inKernelText(bl.dst) {
				continue
			}
			if counts[bl.dst] >= 3 && k.symByName["_IOLockAlloc"] == 0 {
				k.registerSymbol("_IOLockAlloc", bl.dst)
			}
			if i+1 < len(bls) && bls[i+1].dst == bl.dst && bl.dst != k.symByName["_IOLockAlloc"] && k.symByName["_sysctl_register_oid"] == 0 {
				k.registerSymbol("_sysctl_register_oid", bl.dst)
				sbls := s.scanFuncBLs(bl.dst, 96)
				for j, sb := range sbls {
					if s.u32(sb.pc+4) == 0x7100081F {
						k.registerSymbol("_lck_rw_done", sb.dst)
						if j >= 2 {
							k.registerSymbol("_lck_rw_lock_exclusive", sbls[j-2].dst)
						}
						break
					}
				}
			}
		}
		for _, fn := range s.findStrFuncs(s.kernB, "Taking non-sleepable RW lock") {
			if fn != k.symByName["_lck_rw_lock_exclusive"] && k.symByName["_lck_rw_lock_shared"] == 0 {
				k.registerSymbol("_lck_rw_lock_shared", fn)
			}
		}
		for i := len(bls) - 1; i >= 0; i-- {
			dst := bls[i].dst
			if s.inKernelText(dst) {
				for j := range 12 {
					if s.u32(dst+uint64(j*4))&0xFFFFFFE0 == 0xD53CFAC0 {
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

	s.resolveInlineLockFree(b)

	// 8. IOSurfaceRoot::start -> IOService::registerService, thread_call_*, IOWorkLoop, eventSourceMethods.
	if surfStart != 0 && svcCls != nil && svcCls.classVT != 0 {
		svcVSet := map[uint64]bool{}
		s.vtableSlots(svcCls.classVT, 14, 400, func(_, fn uint64) bool {
			if s.inKernelText(fn) {
				svcVSet[fn] = true
			}
			return true
		})
		s.workLoopFactory(surfStart)
		sbls := s.scanFuncBLs(surfStart, 500)
		for i, bl := range sbls {
			if bl.dst == k.symByName["__ZN9IOService5startEPS_"] {
				continue
			}
			if svcVSet[bl.dst] && k.symByName["__ZN9IOService15registerServiceEj"] == 0 {
				prev, prev2 := s.u32(bl.pc-4), s.u32(bl.pc-8)
				if prev == 0x52800001 || prev2 == 0x52800001 || prev == 0xAA1F03E1 || prev2 == 0xAA1F03E1 || prev == 0x2A1F03E1 || prev2 == 0x2A1F03E1 {
					k.registerSymbol("__ZN9IOService15registerServiceEj", bl.dst)
				}
			}
			if bl.pc >= surfStart+16 && s.u32(bl.pc-16) == 0xDAC10230 && s.u32(bl.pc-12) == 0xAA1003E0 {
				if k.symByName["_thread_call_allocate"] == 0 {
					k.registerSymbol("_thread_call_allocate", bl.dst)
				} else if bl.dst != k.symByName["_thread_call_allocate"] && k.symByName["_thread_call_allocate_with_priority"] == 0 {
					k.registerSymbol("_thread_call_allocate_with_priority", bl.dst)
				}
				if i+1 < len(sbls) && sbls[i+1].pc-bl.pc <= 12 && k.symByName["_thread_call_enter"] == 0 {
					k.registerSymbol("_thread_call_enter", sbls[i+1].dst)
				}
				s.clocksOf(s.addressIn(16, bl.pc-16))
			}
			if bl.dst == k.symByName["__ZN13IOCommandGate11commandGateEP8OSObjectPFiS1_PvS2_S2_S2_E"] && k.symByName["__ZN10IOWorkLoop14addEventSourceEP13IOEventSource"] == 0 {
				if wlCls := s.classes["IOWorkLoop"]; wlCls != nil && wlCls.classVT != 0 {
					var prevOff uint64
					for j := uint64(1); j <= 80; j++ {
						w := s.u32(bl.pc + j*4)
						far := w&0xFFE0001F == 0xD2800011 && s.u32(bl.pc+j*4+4) == 0x8B110210
						if w&0xFFE00FFF == 0xF8400E08 || far {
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
		s.tellThreadCallAllocators()
		s.eventSourceMethods()
	}
}

// resolveGetPlatform finds IOService::getPlatform, which a kext calls to ask the platform expert
// for its "SecureRoot": of what the function that names it calls, the one that is only a load of
// a global (adrp x, page; ldr x0, [x, #off]; ret).
func (s *strippedIdx) resolveGetPlatform(b *strippedBundle) {
	if s.k.symByName["__ZN9IOService11getPlatformEv"] != 0 {
		return
	}
	var found []uint64
	for _, pc := range b.strXrefs["SecureRoot"] {
		for _, call := range s.scanFuncBLs(s.funcEntryOf(pc), 64) {
			if !s.inKernelText(call.dst) {
				continue
			}
			at := s.k.afterBTI(call.dst)
			if !s.mapped4(at) || !s.mapped4(at+8) {
				continue
			}
			rd, _, adrp := decodeADRP(at, s.u32(at))
			if adrp && s.u32(at+4)&0xFFC003FF == 0xF9400000|rd<<5 && s.u32(at+8) == 0xD65F03C0 && !slices.Contains(found, call.dst) {
				found = append(found, call.dst)
			}
		}
	}
	if len(found) == 1 {
		s.k.registerSymbol("__ZN9IOService11getPlatformEv", found[0])
	}
}

// resolveAMFIBundle finds what the host calls and answers to have AMFI's entitlements in a
// credential's label (kext_cred.go). getOSEntitlements(ucred) and OSEntitlements::withEntitlements
// are the functions that print what went wrong in them. The first calls amfi_cslot_get, which
// goes on to mac_label_get with AMFI's slot.
func (s *strippedIdx) resolveAMFIBundle(b *strippedBundle) {
	if fns := s.findStrFuncs(b, "AMFI: unable to validate entitlements: %u"); len(fns) == 1 {
		s.k.registerSymbol(amfiWithEntitlements, fns[0])
	}
	if fns := s.findStrFuncs(b, "%s called with NULL cred"); len(fns) == 1 {
		s.k.registerSymbol("__Z17getOSEntitlementsP5ucred", fns[0])
		for _, call := range s.scanFuncBLs(fns[0], 24) {
			at := s.k.afterBTI(call.dst)
			if !s.mapped4(at) || !s.mapped4(at+8) {
				continue
			}
			rd, page, adrp := decodeADRP(at, s.u32(at))
			load := s.u32(at + 4)
			_, tail, get := decodeBranch(at+8, s.u32(at+8))
			if get = s.followStub(get); !adrp || !tail || load&0xFFC003FF != 0xB9400001|rd<<5 || !s.inKernelText(get) { // ldr w1
				continue
			}
			s.k.registerSymbol("_amfi_mac_slot", page+uint64(load>>10&0xFFF)*4)
			s.k.registerSymbol("_mac_label_get", get)
		}
	}
}

// resolveROZoneCalls finds the calls that make, free and write elements of the read-only zones,
// and mac_label_set, which writes one. zalloc_ro and zfree_ro are the two functions that take
// the zone of their first argument from the zones' array (umaddl x, w0, #size, array) and go on
// to another with it: zalloc_ro has it in x0 and loads its second argument beside it, zfree_ro
// first clears the element (zalloc_ro_clear). mac_label_set looks for a value of -1 first
// (cmn x2, #1) and writes with zalloc_ro_mut, 8 bytes.
func (s *strippedIdx) resolveROZoneCalls() {
	found := map[string][]uint64{}
	for _, fn := range s.kernB.funcs {
		base := s.k.afterBTI(fn)
		for i := uint64(4); i <= 56 && s.mapped4(base+i+8); i += 4 {
			w := s.u32(base + i)
			if isPrologueStart(w) || isReturnInsn(w) {
				break
			}
			if i == 16 && w == 0xB100045F { // cmn x2, #1
				for _, call := range s.scanFuncBLs(fn, 24) {
					if s.u32(call.pc-4) == 0x52800104 { // mov w4, #8
						found["_mac_label_set"] = append(found["_mac_label_set"], fn)
						found["_zalloc_ro_mut"] = append(found["_zalloc_ro_mut"], s.followStub(call.dst))
					}
				}
				break
			}
			if w&0xFFE083E0 != 0x9BA00000 { // umaddl x, w0, w, x
				continue
			}
			rd := w & 0x1F
			if s.u32(base+i+4)&0xFFFFFFE0 != 0xF9400400|rd<<5 { // ldr x, [x, #8]
				break
			}
			if bl, _, _ := decodeBranch(base+i+8, s.u32(base+i+8)); rd == 0 && bl {
				found["_zalloc_ro"] = append(found["_zalloc_ro"], fn)
			} else if calls := s.scanFuncBLs(fn, 30); rd != 0 && len(calls) > 0 {
				found["_zfree_ro"] = append(found["_zfree_ro"], fn)
				found["_zalloc_ro_clear"] = append(found["_zalloc_ro_clear"], s.followStub(calls[0].dst))
			}
			break
		}
	}
	for name, fns := range found {
		if len(fns) == 1 {
			s.k.registerSymbol(name, fns[0])
		} else if s.k.auditHits != nil {
			fmt.Fprintf(os.Stderr, "stripped resolver: %s not told: %#x\n", name, fns)
		}
	}
}

func (s *strippedIdx) resolveCryptoBundle(b *strippedBundle) {
	k := s.k
	aesCls := s.classes["IOAESAccelerator"]
	if aesCls == nil || aesCls.classVT == 0 {
		return
	}
	var performQuantum uint64
	for str, pcs := range b.strXrefs {
		if strings.Contains(str, "subclass is required to implement performAESQuantum") && len(pcs) > 0 {
			performQuantum = s.funcEntryOf(pcs[0])
			break
		}
	}
	var aesStartSlot uint64
	if cryptoBase := s.classes["IOCryptoAccelerator"]; cryptoBase != nil && cryptoBase.classVT != 0 {
		s.vtableSlots(cryptoBase.classVT, 14, 400, func(slot, _ uint64) bool {
			aesStartSlot = slot + 1
			return true
		})
	}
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
		if ptrFn, ok := s.vtableSlot(aesCls.classVT, performSlot); ok && ptrFn >= b.textStart && ptrFn < b.textEnd {
			k.registerSymbol("__ZN16IOAESAccelerator10performAESEPvS0_P4taskyP7IOAESIV14IOAESOperationP12IOAESKeyDataPFvS0_iES0_", ptrFn)
		}
		if iomdFn, ok := s.vtableSlot(aesCls.classVT, performSlot+1); ok && iomdFn >= b.textStart && iomdFn < b.textEnd {
			k.registerSymbol("__ZN16IOAESAccelerator10performAESEP18IOMemoryDescriptorS1_yP7IOAESIV14IOAESOperationP12IOAESKeyDatayyPFvPviES7_", iomdFn)
		}
	}
}

func (s *strippedIdx) resolveFairPlayBundle(b *strippedBundle) error {
	k := s.k
	fpCls := s.classes["com_apple_driver_FairPlayIOKit"]
	svcVT := k.symByName["__ZTV9IOService"]
	if fpCls != nil {
		if fn := s.sameSlot(svcVT, k.symByName["__ZN9IOService4initEP12OSDictionary"], fpCls.classVT); fn != 0 {
			k.registerSymbol("__ZN30com_apple_driver_FairPlayIOKit4initEP12OSDictionary", fn)
		}
		if fn := s.sameSlot(svcVT, k.symByName["__ZN9IOService5startEPS_"], fpCls.classVT); fn != 0 {
			k.registerSymbol("__ZN30com_apple_driver_FairPlayIOKit5startEP9IOService", fn)
		}
	}

	if pcs := b.strXrefs["IOAESAccelerator"]; len(pcs) > 0 {
		var bls []uint64
		for _, bl := range s.scanFuncBLs(pcs[0]+4, 30) {
			if s.inKernelText(bl.dst) {
				bls = append(bls, bl.dst)
			}
		}
		if len(bls) >= 2 {
			k.registerSymbol("__ZN9IOService15serviceMatchingEPKcP12OSDictionary", bls[0])
			k.registerSymbol("__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec", bls[1])
		}
	}

	for str, pcs := range b.strXrefs {
		if strings.Contains(str, "[com_apple_driver_FairPlayIOKit::generateSeed] IOService::serviceMatching returned NULL") && len(pcs) > 0 {
			for j := uint64(1); j <= 10; j++ {
				cur := pcs[0] + j*4
				if cur+4 > b.textEnd {
					break
				}
				if w := s.u32(cur); w>>26 == 0x25 {
					_, _, raw := decodeBranch(cur, w)
					if dst := s.followStub(raw); s.inKernelText(dst) {
						k.registerSymbol("_IOLog", dst)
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
	for _, req := range []string{
		"__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec",
		"_mach_msg_rpc_from_kernel_proper",
	} {
		if k.symByName[req] == 0 {
			return fmt.Errorf("missing required FairPlay KPI symbol %s", req)
		}
	}
	return nil
}
