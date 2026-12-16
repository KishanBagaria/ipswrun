package emulator

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/blacktop/go-macho"
)

// The Trusted Execution Monitor (TXM) decides a device's code-signing policy at boot, from the
// device tree and the boot arguments, and the kernel reads the policy where TXM says it is. The
// restore image has it, as the boot loader is given it, and the host runs it as it is, beside the
// kernel in the kext host's address space. What is beneath it, the page table monitor (SPTM), is
// the host's: TXM asks it for pages of its own types and leaves through it (svc, with the call in
// x16), and is handed by it what it starts from (txmArgs). The kernel's side is the kernel's own
// too (code_signing_init), from its call into TXM (txm_enter) down.
//
// limit(diverge): Pages TXM retypes are recorded and not protected: the kernel and TXM share one address space, and nothing stops one from writing the other's.
// limit(diverge): TXM is told of no trust cache and no boot manifest, which the boot loader hands over in /chosen: the kernel's count of static trust caches is 0.

// TXM is in the trampolines' span (kextTrampBase to kextSharedBase), of which they take 8 pages:
// the spans above it, the kexts' shared memory and the devices' window, are wholly theirs.
const (
	txmImageBase  uint64 = 0x0000_0048_0000_0000
	txmArenaBase  uint64 = 0x0000_0049_0000_0000 // the stacks, tables and boot memory SPTM gives it
	txmArenaSize  uint64 = 4 << 20
	sptmImageBase uint64 = 0x0000_004A_0000_0000 // read and not run
	// txmUnset is not mapped: a field of txmArgs whose meaning is not known points there, at
	// 64 KiB for each byte of its offset, so that a TXM that uses it stops the run by it.
	txmUnset uint64 = 0x0000_004F_0000_0000

	txmThreadStacks = 64 // more than the CPUs of any kernel, which takes one for each
)

// The calls TXM makes of SPTM: of SPTM's own table for TXM, and the ways out of TXM, which iOS 27
// and macOS 27 number in x16's top byte and the releases before them as tables of their own.
const (
	sptmFixupsComplete = 1<<32 | 1
	sptmRegisterTable  = 1<<32 | 2 // x0 the table, x1 its entry, x2 the domains that may call it, a bit each
	sptmRetype         = 1<<32 | 3 // x0 the page, x1 the type it has, x2 the type it is to have

	sptmReturn    = 1 << 56 // to the kernel
	sptmPanic     = 2 << 56 // x0 the message
	sptmReturnOld = 0xfd << 32
	sptmPanicOld  = 0xfe << 32

	sptmDomainXNU = 1
)

// SPTM's debug header (sptm/debug_header.h), by which the kernel finds the images beside it to
// name in a panic: a list of addresses, the kernels of iOS 18.0 to 27.2.1 and macOS 27.2.1
// reading SPTM's and TXM's here.
const (
	debugHeaderSPTM = 0x10
	debugHeaderTXM  = 0x20
)

type txmHost struct {
	lo, hi uint64 // its image
	entry  uint64 // what the kernel's calls enter, as TXM registers it
	stacks uint64 // the list of thread stacks, one address each
	frames uint64 // SPTM's record of each page of the arena, 16 bytes each, its type the third
}

func (t *txmHost) contains(pc uint64) bool { return t != nil && pc >= t.lo && pc < t.hi }

// startCodeSigning is what the kernel does of code signing as it starts: code_signing_init, which
// asks TXM for the policy, and code_signing_configuration. Where TXM cannot be had the kernel is
// left without a policy, and k.txmErr is why.
func (k *kextHost) startCodeSigning(kern *macho.File) {
	if k.m == nil || !kernelUsesSPTM(kern) {
		return
	}
	defer func() {
		if k.txmErr != nil {
			k.patchAddr(k.codeSigningConfiguration(kern), "_code_signing_configuration", kpiTXMConfiguration)
		}
	}()
	if k.m.cfg.TXM == nil || k.m.device() == nil {
		k.txmErr = errors.New("the machine has no TXM or no device tree")
		return
	}
	raw, err := away(k.m.clock, k.m.cfg.TXM)
	if err != nil {
		k.txmErr = fmt.Errorf("the restore image's TXM: %w", err)
		return
	}
	at, err := k.findTXMCalls(kern)
	if err != nil {
		k.txmErr = err
		return
	}
	if err := k.loadTXM(raw); err != nil {
		k.txmErr = err
		return
	}
	if k.txm.entry == 0 {
		stopKind(StopUnimplemented, "kext host: TXM started and registered no table of calls for the kernel")
	}
	// What SPTM hands the kernel (sptm_bootstrap_args_xnu_t), of which only the list of TXM's
	// stacks is made.
	args := k.mallocZero(pageSize)
	k.write(args, unsetFields(pageSize, txmUnset, 8<<16))
	k.write(args+at.stacksOff, le64(k.txm.stacks))
	if off, ok := k.sptmArgsField(kern, "txm.no.binname.in.macho", at.args); ok {
		k.write(args+off, le64(k.debugHeader()))
	}
	// What a Mac's power management publishes hibernation by: the first byte of SPTM's record of it.
	// limit(unmeasured): every Mac with SPTM is taken to hibernate, as a Mac15,9 does on 27.3.
	if off, ok := k.sptmArgsField(kern, "Hibernation", at.args); !k.isIOS && ok {
		record := k.mallocZero(pageSize)
		k.write(record, unsetFields(pageSize, txmUnset+off<<16, 8))
		k.write(record, le64(1))
		k.write(args+off, le64(record))
	}
	k.write(at.args, le64(args))
	k.patchAddr(at.physical, "_sptm_papt_to_phys", kpiTXMPhysical)
	k.patchAddr(at.enter, "_txm_enter", kpiTXMEnter)
	k.call(at.init)
	config := k.mallocZero(4)
	k.call(at.configuration, 0, config)
	k.codeSigningConfig = k.u32(config)
	k.free(config)
}

// unsetFields is size bytes of fields whose meaning is not known, each pointing at txmUnset: the
// first at base, and each next step further.
func unsetFields(size, base, step uint64) []byte {
	words := make([]uint64, size/8)
	for i := range words {
		words[i] = base + uint64(i)*step
	}
	return le64(words...)
}

// sptmArgsField is where SPTMArgs has the field that the kernel's function naming str loads
// through it (adrp; ldr x, [SPTMArgs]; ldr x, [x, #off]), if there is one such function and field.
func (k *kextHost) sptmArgsField(kern *macho.File, str string, argsAt uint64) (uint64, bool) {
	var fields []uint64
	for _, fn := range k.functionsNaming(kern, str, 8) {
		code := k.body(fn)
		for i := 0; i+2 < len(code); i++ {
			rd, page, adrp := decodeADRP(fn+uint64(i*4), code[i])
			args, rn, off, loads := decodeLDRU64(code[i+1])
			if !adrp || !loads || rn != rd || page+off != argsAt {
				continue
			}
			if _, from, field, ok := decodeLDRU64(code[i+2]); ok && from == args && !slices.Contains(fields, field) {
				fields = append(fields, field)
			}
		}
	}
	if len(fields) != 1 {
		return 0, false
	}
	return fields[0], true
}

// debugHeader is SPTM's debug header, of the two images the host has: TXM, and SPTM itself, which
// is mapped to be read and is not run. An SPTM that cannot be read is left out of it, and k.sptmErr
// is why: the kernel reads it only to name SPTM in a panic, and stops the run where it does.
func (k *kextHost) debugHeader() uint64 {
	header := k.mallocZero(debugHeaderTXM + 8)
	k.write(header+debugHeaderSPTM, le64(txmUnset))
	k.write(header+debugHeaderTXM, le64(k.txm.lo))
	if k.m.cfg.SPTM == nil {
		return header
	}
	if raw, err := away(k.m.clock, k.m.cfg.SPTM); err != nil {
		k.sptmErr = fmt.Errorf("the restore image's SPTM: %w", err)
	} else if image, err := readFirmware("SPTM", raw); err != nil {
		k.sptmErr = err
	} else {
		k.mapFirmware(image, sptmImageBase)
		k.write(header+debugHeaderSPTM, le64(sptmImageBase))
	}
	return header
}

// firmwareImage is a Mach-O image the boot loader loads beside the kernel.
type firmwareImage struct {
	*macho.File
	raw  []byte
	base uint64 // the address it is linked at
	segs []*macho.Segment
}

func readFirmware(name string, raw []byte) (*firmwareImage, error) {
	f, err := macho.NewFile(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("the restore image's %s: %w", name, err)
	}
	text := f.Segment("__TEXT")
	if text == nil {
		return nil, fmt.Errorf("the restore image's %s has no __TEXT", name)
	}
	image := &firmwareImage{File: f, raw: raw, base: text.Addr}
	for _, s := range f.Segments() {
		if s.Memsz == 0 || s.Name == "__LINKEDIT" {
			continue
		}
		if s.Addr%pageSize != 0 || s.Addr < text.Addr || s.Filesz > s.Memsz || s.Offset+s.Filesz > uint64(len(raw)) {
			return nil, fmt.Errorf("the restore image's %s has a segment %s that is not whole", name, s.Name)
		}
		image.segs = append(image.segs, s)
	}
	return image, nil
}

// mapFirmware maps an image's segments from base up, and is where they end.
func (k *kextHost) mapFirmware(image *firmwareImage, base uint64) (end uint64) {
	for _, s := range image.segs {
		at, size, prot := s.Addr-image.base+base, align(s.Memsz, pageSize), uint32(3)
		if s.Prot&4 != 0 {
			prot = protAll
		}
		k.mapZero(at, size, prot)
		k.write(at, image.raw[s.Offset:s.Offset+s.Filesz])
		end = max(end, at+size)
	}
	return end
}

// txmCalls is where the kernel has its side of TXM, none of which it exports.
type txmCalls struct {
	init          uint64 // code_signing_init
	configuration uint64 // code_signing_configuration
	enter         uint64 // txm_enter(selector, registers)
	physical      uint64 // the page table monitor's library's: the physical address of a mapped one
	args          uint64 // the global SPTMArgs
	stacksOff     uint64 // where SPTMArgs has the list of TXM's thread stacks
}

// body is the instructions of the function at fn, to the next function's first.
func (k *kextHost) body(fn uint64) []uint32 {
	var out []uint32
	for pc := fn; len(out) < 2048 && k.mapped[pc/pageSize] != 0; pc += 4 {
		w := k.origWord(pc)
		if pc != fn && isPrologueStart(w) {
			break
		}
		out = append(out, w)
	}
	return out
}

// findTXMCalls finds them by what they do. txm_kernel_call is the one function that says TXM gave
// it too many words back; txm_enter is what it calls with the selector its first argument starts
// with and registers on its stack. code_signing_init is the function that calls it and looks at
// each thread stack's last KiB (txm_kernel_call's stack is PAGE_SIZE - 1024); it loads the stacks
// through SPTMArgs, and asks for the physical address of each.
func (k *kextHost) findTXMCalls(kern *macho.File) (txmCalls, error) {
	var at txmCalls
	var kernelCall uint64
	for _, s := range []string{
		"received excessive return words from TXM: selector: %u | %llu @%s:%d",
		"received excessive return words from TXM: selector: %u | %llu",
	} {
		if fns := k.functionsNaming(kern, s, 2); len(fns) == 1 {
			kernelCall = fns[0]
			break
		}
	}
	if kernelCall == 0 {
		return at, errors.New("txm_kernel_call was not found in the kernel")
	}
	code := k.body(kernelCall)
	for i := 2; i < len(code); i++ {
		if bl, _, dst := decodeBranch(kernelCall+uint64(i*4), code[i]); bl && addX1SP(code[i-1]) && code[i-2]&0xFFFFFC1F == 0xB9400000 { // ldr w0, [xn]
			if at.enter != 0 && at.enter != dst {
				return at, errors.New("txm_kernel_call calls more than one function as it would txm_enter")
			}
			at.enter = dst
		}
	}
	if at.enter == 0 {
		return at, errors.New("txm_enter was not found in txm_kernel_call")
	}

	text := kern.Section("__TEXT_EXEC", "__text")
	base := k.toEL0(text.Addr)
	all := k.read(base, text.Size)
	fn, looks, calls := uint64(0), false, false
	for off := uint64(0); off+4 <= text.Size; off += 4 {
		w := le.Uint32(all[off:])
		bl, _, dst := decodeBranch(base+off, w)
		switch {
		case isPrologueStart(w):
			fn, looks, calls = base+off, false, false
		case w&0xFFFFFFE0 == 0x52878000: // mov wn, #0x3c00
			looks = true
		case bl && dst == kernelCall:
			calls = true
		}
		if fn != 0 && looks && calls && at.init != fn {
			if at.init != 0 {
				return at, errors.New("more than one function of the kernel looks like code_signing_init")
			}
			at.init = fn
		}
	}
	if at.init == 0 {
		return at, errors.New("code_signing_init was not found in the kernel")
	}
	at.findSPTMArgs(k.body(at.init))
	if at.args == 0 || at.physical == 0 {
		return at, errors.New("what code_signing_init reads of SPTMArgs was not found")
	}
	if at.configuration = k.codeSigningConfiguration(kern); at.configuration == 0 {
		return at, errors.New("code_signing_configuration was not found in the kernel")
	}
	return at, nil
}

func addX1SP(w uint32) bool { return w&0xFFC003FF == 0x910003E1 } // add x1, sp, #n

// findSPTMArgs finds, in code_signing_init's code, the global SPTMArgs and where it has the list of
// TXM's thread stacks (adrp xp; ldr xa, [xp, #SPTMArgs]; ldr xl, [xa, #stacks]; and ldr xs, [xl],
// or ldr xs, [xl, xi, lsl #3] in a kernel for too many CPUs to have the loop unrolled), and what
// it asks for each stack's physical address (mov x0, xn and add x1, sp, #n, then bl).
func (at *txmCalls) findSPTMArgs(code []uint32) {
	movX0 := func(w uint32) bool { return w&0xFFE0FFFF == 0xAA0003E0 } // mov x0, xn
	var page [32]uint64
	for i, w := range code {
		pc := at.init + uint64(i*4)
		if rd, p, ok := decodeADRP(pc, w); ok {
			page[rd] = p
			continue
		}
		if at.args == 0 && i+2 < len(code) {
			ra, rp, off, ok := decodeLDRU64(w)
			rl, rn, list, ok2 := decodeLDRU64(code[i+1])
			_, rm, first, ok3 := decodeLDRU64(code[i+2])
			if code[i+2]&0xFFE0FC00 == 0xF8607800 { // ldr xt, [xn, xm, lsl #3]
				rm, first, ok3 = code[i+2]>>5&0x1F, 0, true
			}
			if ok && ok2 && ok3 && page[rp] != 0 && rn == ra && rm == rl && first == 0 {
				at.args, at.stacksOff = page[rp]+off, list
			}
		}
		if bl, _, dst := decodeBranch(pc, w); bl && i >= 2 && at.physical == 0 {
			if a, b := code[i-1], code[i-2]; addX1SP(a) && movX0(b) || addX1SP(b) && movX0(a) {
				at.physical = dst
			}
		}
		if w&0x1F < 31 {
			page[w&0x1F] = 0 // the destination no longer holds a page
		}
	}
}

// codeSigningConfiguration is code_signing_configuration, by name or as the function that sets
// the flag (with a store-release) disable_code_signing_feature panics without.
func (k *kextHost) codeSigningConfiguration(kern *macho.File) uint64 {
	if fn := k.symByName["_code_signing_configuration"]; fn != 0 {
		return fn
	}
	var flag uint64
	for _, s := range []string{
		"attempted to disable code signing feature without init: %u @%s:%d",
		"attempted to disable code signing feature without init: %u",
	} {
		for _, fn := range k.functionsNaming(kern, s, 2) {
			for i, code := 0, k.body(fn); i+2 < len(code) && i < 16 && flag == 0; i++ {
				rd, page, ok := decodeADRP(fn+uint64(i*4), code[i])
				ad, an, imm, ok2 := decodeADDImm(code[i+1])
				// ldaprb or ldarb of it
				if l := code[i+2]; ok && ok2 && an == rd && l>>5&0x1F == ad && (l&0xFFFFFC00 == 0x38BFC000 || l&0xFFFFFC00 == 0x08DFFC00) {
					flag = page + imm
				}
			}
		}
	}
	text := kern.Section("__TEXT_EXEC", "__text")
	if flag == 0 || text == nil {
		return 0
	}
	base := k.toEL0(text.Addr)
	code := k.read(base, text.Size)
	at := func(off uint64) uint32 { return le.Uint32(code[off:]) }
	for off := uint64(4); off+8 <= text.Size; off += 4 {
		rd, page, ok := decodeADRP(base+off, at(off))
		ad, an, imm, ok2 := decodeADDImm(at(off + 4))
		if !ok || !ok2 || an != rd || page+imm != flag {
			continue
		}
		sets := false
		for i := off + 8; i+4 <= text.Size && i < off+8+128*4 && at(i) != 0xD503237F && at(i) != 0xD65F03C0; i += 4 {
			sets = sets || at(i)&0xFFFFFFE0 == 0x089FFC00|ad<<5 // stlrb wn, [xd]
		}
		for back := uint64(4); sets && back <= 8*4 && back <= off; back += 4 {
			if w := at(off - back); w == 0xD503245F || w == 0xD503237F { // bti c, pacibsp
				return base + off - back
			}
		}
	}
	return 0
}

// loadTXM maps TXM, which moves its own pointers to where it is, and starts it as SPTM does.
func (k *kextHost) loadTXM(raw []byte) error {
	f, err := readFirmware("TXM", raw)
	if err != nil {
		return err
	}
	t := &txmHost{lo: txmImageBase}
	start := uint64(0)
	for _, l := range f.Loads {
		if u, ok := l.(*macho.UnixThread); ok && len(u.Threads) > 0 && len(u.Threads[0].Data) >= 33*8 {
			start = le.Uint64(u.Threads[0].Data[32*8:]) - f.base + txmImageBase
		}
	}
	if start == 0 {
		return errors.New("the restore image's TXM says nowhere to start")
	}
	stackType, ok := txmStackType(raw, f.File)
	if !ok {
		return errors.New("what type of page the restore image's TXM takes as a thread stack was not found in it")
	}
	// What SPTM starts TXM with: the TXMs of iOS 18.0, 18.6, 26.0 and 27.2.1 and macOS 27.2.1
	// read the same of it.
	pfr0, ok0 := k.uc.idRegister(4, 0)
	pfr1, ok1 := k.uc.idRegister(4, 1)
	if !ok0 || !ok1 {
		return errors.New("the CPU's ID_AA64PFR0_EL1 and ID_AA64PFR1_EL1, which TXM is given, are not known")
	}
	// Nothing is mapped until all that could keep TXM from starting is known not to.
	t.hi = k.mapFirmware(f, txmImageBase)
	k.mapZero(txmArenaBase, txmArenaSize, 3)
	next := txmArenaBase
	take := func(n uint64) uint64 {
		at := next
		if next += align(n, pageSize); next > txmArenaBase+txmArenaSize {
			stopf("kext host: what TXM starts from needs more than %d bytes", txmArenaSize)
		}
		return at
	}
	tree := k.m.device().flatten()
	stack, dt, args := take(pageSize), take(uint64(len(tree))), take(pageSize)
	t.frames = take(16 * txmArenaSize / pageSize)
	k.write(dt, tree)
	ranges, bootArgs := args+pageSize/4, args+pageSize/2
	t.stacks = args + pageSize*3/4
	for i := range uint64(txmThreadStacks) {
		at := take(pageSize)
		k.write(t.stacks+i*8, le64(at))
		k.write(t.frame(at)+2, []byte{stackType})
	}
	k.write(args, unsetFields(0x200, txmUnset, 8<<16))
	k.write(args, le64(stack))                                       // the boot stack
	k.write(args+0x08, le32(txmThreadStacks, k.maxASIDs()))          // how many thread stacks, and address spaces
	k.write(args+0x10, le64(dt, uint64(len(tree))))                  // the device tree
	k.write(args+0x20, le64(pfr0, pfr1))                             // the CPU's features
	k.write(args+0x30, le64(next))                                   // boot memory, taken from here up
	k.write(args+0x40, le64(t.stacks))                               // the thread stacks
	k.write(args+0x58, le64(bootArgs))                               // the boot arguments, none
	lib := args + 0x68                                               // for the library TXM calls SPTM with:
	k.write(lib, le32(2))                                            // the version, 2 having none of the later fields
	k.write(lib+0x08, le64(ranges, ranges+16))                       // how many ranges of memory, and each
	k.write(lib+0x18, le64(txmArenaBase, txmArenaBase+txmArenaSize)) // the physical pages with a record
	k.write(lib+0x28, le64(txmArenaBase, txmArenaBase+txmArenaSize)) // where they are mapped, the same
	k.write(lib+0x40, le64(t.frames))                                // the records
	k.write(lib+0x60, le32(0))                                       // how many ranges of device registers
	k.write(ranges, le32(1))
	k.write(ranges+16, le64(txmArenaBase, txmArenaBase, txmArenaSize/pageSize))
	k.txm = t
	k.call(start, args)
	return nil
}

// txmStackType is the type SPTM has given TXM's thread stacks before it starts, a number that
// changes from release to release: what TXM checks each for (mov w1, #type; bl) once it has
// loaded, from what it starts from, the list of them and how many there are.
func txmStackType(raw []byte, f *macho.File) (byte, bool) {
	var types []uint32
	for _, s := range f.Segments() {
		if s.Prot&4 == 0 || s.Offset+s.Filesz > uint64(len(raw)) {
			continue
		}
		code := raw[s.Offset : s.Offset+s.Filesz]
		at := func(i int) uint32 { return le.Uint32(code[i*4:]) }
		for i := 0; i+1 < len(code)/4; i++ {
			list, count := at(i), at(i+1)
			if list&0xFFFFFC00 != 0xF9402000 || count&0xFFFFFC00 != 0xB9400800 || list>>5&0x1F != count>>5&0x1F { // ldr x, [xn, #0x40]; ldr w, [xn, #8]
				continue
			}
			for j := i + 2; j+1 < len(code)/4 && j < i+50; j++ {
				if at(j)&0xFFE0001F == 0x52800001 && at(j+1)>>26 == 0x25 {
					types = append(types, at(j)>>5&0xFFFF)
					break
				}
			}
		}
	}
	if len(types) != 1 || types[0] == 0 || types[0] > 0xFF {
		return 0, false
	}
	return byte(types[0]), true
}

// frame is where SPTM's record of a page is.
func (t *txmHost) frame(addr uint64) uint64 {
	if addr < txmArenaBase || addr >= txmArenaBase+txmArenaSize || addr%pageSize != 0 {
		stopf("kext host: TXM speaks of the page %#x, which it was not given", addr)
	}
	return t.frames + (addr-txmArenaBase)/pageSize*16
}

// maxASIDs is the device tree's pmap-max-asids, which SPTM sizes its tables by, or what SPTM and
// the kernel take where the tree does not say (MAX_ASIDS; read in the SPTMs of 27.2.1).
func (k *kextHost) maxASIDs() uint32 {
	for _, c := range k.m.device().children {
		if v, ok := property(c.properties, "pmap-max-asids"); ok && c.name == "defaults" && len(v) >= 4 {
			return le.Uint32(v)
		}
	}
	return 1 << 11
}

// txmCall answers TXM's svc: done is that TXM has left for the kernel. A call not known stops
// the run.
func (k *kextHost) txmCall(imm uint32) (done bool) {
	call := k.uc.reg(xrID(16))
	switch {
	case imm == 0x25 || imm == 0x26: // interrupts taken again, and not: none come while TXM runs
		return false
	case imm != 0:
	case call == sptmReturn || call == sptmReturnOld:
		return true
	case call == sptmPanic || call == sptmPanicOld:
		stopf("the Trusted Execution Monitor gives up: %s\n%s", k.cstr(k.x(0)), k.txmBacktrace())
	case call == sptmFixupsComplete:
		k.setX(0, 0)
		return false
	case call == sptmRegisterTable:
		if k.x(2)>>sptmDomainXNU&1 != 0 {
			if k.txm.entry != 0 {
				stopKind(StopUnimplemented, "kext host: TXM registers a second table of calls for the kernel")
			}
			k.txm.entry = k.x(1)
		}
		k.setX(0, 0)
		return false
	case call == sptmRetype:
		record := k.txm.frame(k.x(0)) + 2
		if was := uint64(k.read(record, 1)[0]); was != k.x(1) {
			stopf("kext host: TXM makes the page %#x of type %#x one of %#x, and it is of %#x", k.x(0), k.x(1), k.x(2), was)
		}
		k.write(record, []byte{byte(k.x(2))})
		k.setX(0, 0)
		return false
	}
	stopKind(StopUnimplemented, "kext host: TXM's call %#x (svc %#x) of the page table monitor, with %#x, %#x, %#x, %#x\n%s", call, imm, k.x(0), k.x(1), k.x(2), k.x(3), k.txmBacktrace())
	return false
}

// gEnter is genter #0, by which the kernel calls SPTM with the call's number in x16.
const gEnter = 0x00201420

// sptmCall answers the kernel's call of SPTM. The numbers are each release's own, so a call is
// known by what makes it: ml_parse_cpu_topology makes one, sptm_register_cpu, for each processor,
// of which SPTM keeps a record of its own that nothing but SPTM reads.
func (k *kextHost) sptmCall() {
	if k.registersCPUs {
		k.setX(0, 0)
		return
	}
	stopKind(StopUnimplemented, "kext host: the kernel's call %#x of the page table monitor, with %#x, %#x, %#x, %#x\n%s", k.uc.reg(xrID(16)), k.x(0), k.x(1), k.x(2), k.x(3), k.backtrace())
}

// txmBacktrace is where in TXM's image the code running is, and what called it.
func (k *kextHost) txmBacktrace() string {
	out := fmt.Sprintf("    at TXM+%#x", k.lr()-txmImageBase)
	for fp, n := k.uc.reg(regX29), 0; fp >= txmArenaBase && fp < txmArenaBase+txmArenaSize-16 && n < 32; fp, n = k.u64(fp), n+1 {
		out += fmt.Sprintf(" < +%#x", k.u64(fp+8)-txmImageBase)
	}
	return out
}

// kpiTXMEnter is txm_enter(selector, registers): SPTM's switch to TXM, which runs on the thread
// stack in x0 and leaves what it returns there.
func kpiTXMEnter(k *kextHost) {
	if k.txm == nil || k.txm.entry == 0 {
		stopKind(StopUnimplemented, "kext host: the kernel calls TXM, which has not started\n%s", k.backtrace())
	}
	selector, regs := k.x(0), k.read(k.x(1), 8*8)
	saved := k.saveRegs()
	defer k.restoreRegs(saved)
	for i := range 8 {
		k.setX(i, le.Uint64(regs[i*8:]))
	}
	k.uc.setReg(xrID(16), selector&0xFFFFFFFF)
	k.uc.setReg(xrID(18), 0)
	k.uc.setReg(regX29, 0)
	k.runFrom(k.txm.entry)
}

// kpiTXMPhysical is the page table monitor's library's: where in physical memory a mapped page
// is, which for TXM's is where it is mapped.
func kpiTXMPhysical(k *kextHost) {
	if a := k.x(0); a < txmArenaBase || a >= txmArenaBase+txmArenaSize {
		stopKind(StopUnimplemented, "kext host: the kernel asks for the physical address of %#x, which is no page of TXM's\n%s", a, k.backtrace())
	}
	k.write(k.x(1), le64(k.x(0)))
	k.setX(0, 0)
}

// snapTXM is a saved txmHost; its memory is saved with the rest of the kext host's.
type snapTXM struct{ Lo, Hi, Entry, Stacks, Frames uint64 }

func (t *txmHost) snap() *snapTXM {
	if t == nil {
		return nil
	}
	return &snapTXM{t.lo, t.hi, t.entry, t.stacks, t.frames}
}

func (s *snapTXM) host() *txmHost {
	if s == nil {
		return nil
	}
	return &txmHost{s.Lo, s.Hi, s.Entry, s.Stacks, s.Frames}
}
