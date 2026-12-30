package emulator

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// arm64 register ids (uc_arm64_reg) and the CPU model (uc_cpu_arm64).
const (
	regX29       = 1
	regLR        = 2
	regNZCV      = 3
	regSP        = 4
	regX0        = 199
	regPC        = 260
	regCPACREL1  = 261
	regTPIDRRO   = 263
	regCPReg     = 290
	regV0        = 228 // the first of the 32 vector registers, 16 bytes each
	regFPCR      = 291
	regFPSR      = 292
	cpuModelMax  = 3
	unicornMajor = 2
	unicornMinor = 1
)

// Other constants of unicorn.h.
const (
	archARM64     = 2
	modeARM       = 0
	protAll       = 7
	ctlCPUModel   = 7 | 1<<26 // UC_CTL_CPU_MODEL with one argument
	ctlTBFlush    = 10        // UC_CTL_TB_FLUSH, with none
	ctlTLBFlush   = 11        // UC_CTL_TLB_FLUSH, with none
	ctlWrite      = 1 << 30
	ctlRead       = 2 << 30
	hookInterrupt = 1 << 0
	hookCode      = 1 << 2
	hookUnmapped  = 1<<4 | 1<<5 | 1<<6 // read, write, fetch
	hookProtected = 1<<7 | 1<<8 | 1<<9 // likewise, of memory mapped without the permission
	hookInvalid   = 1 << 14
)

// The part of libunicorn 2.1's C API the emulator uses, bound at run time so that the library can
// be fetched and verified first (see artifact.go). Every call but version and strerror returns a
// uc_err. uc_ctl is variadic, and how it is called depends on the host (see ucCtl); uc_hook_add
// is variadic too, but only past the arguments used here.
var api struct {
	version  func(major, minor *uint32) uint32
	strerror func(code int32) string
	open     func(arch, mode int32, uc *uintptr) int32
	close    func(uc uintptr) int32
	regRead  func(uc uintptr, id int32, value unsafe.Pointer) int32
	regWrite func(uc uintptr, id int32, value unsafe.Pointer) int32
	memMap   func(uc uintptr, address, size uint64, protection uint32) int32
	memPtr   func(uc uintptr, address, size uint64, protection uint32, memory unsafe.Pointer) int32
	memUnmap func(uc uintptr, address, size uint64) int32
	memProt  func(uc uintptr, address, size uint64, protection uint32) int32
	memRead  func(uc uintptr, address uint64, bytes unsafe.Pointer, size uint64) int32
	memWrite func(uc uintptr, address uint64, bytes unsafe.Pointer, size uint64) int32
	emuStart func(uc uintptr, begin, until, timeoutMicros, count uint64) int32
	emuStop  func(uc uintptr) int32
	hookDel  func(uc, hook uintptr) int32
	hookAdd  func(uc uintptr, hook *uintptr, kind int32, callback, user uintptr, begin, end uint64) int32

	// A context is a copy of the CPU's registers: what a thread that is not running keeps.
	contextAlloc    func(uc uintptr, context *uintptr) int32
	contextSave     func(uc, context uintptr) int32
	contextRestore  func(uc, context uintptr) int32
	contextRegRead  func(context uintptr, id int32, value unsafe.Pointer) int32
	contextRegWrite func(context uintptr, id int32, value unsafe.Pointer) int32
	contextFree     func(context uintptr) int32

	// C entry points of the hook callbacks; user is a key of targets.
	onInterrupt, onUnmapped, onProtected, onInvalid, onCache uintptr
}

// symbol is a C function to bind: its library, its name and a pointer to the Go func variable.
type symbol struct {
	library  uintptr
	name     string
	function any
}

var loadOnce struct {
	sync.Mutex
	path string
}

// loadUnicorn binds the C API to the library at path, once per process.
func loadUnicorn(path string) error {
	loadOnce.Lock()
	defer loadOnce.Unlock()
	if loadOnce.path != "" {
		if loadOnce.path != path {
			return fmt.Errorf("unicorn already loaded from %s", loadOnce.path)
		}
		return nil
	}
	library, err := purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return fmt.Errorf("load unicorn: %w", err)
	}
	for _, symbol := range append([]symbol{
		{library, "uc_version", &api.version}, {library, "uc_strerror", &api.strerror},
		{library, "uc_open", &api.open}, {library, "uc_close", &api.close},
		{library, "uc_ctl", &ucCtl.set}, {library, "uc_ctl", &ucCtl.get},
		{library, "uc_reg_read", &api.regRead}, {library, "uc_reg_write", &api.regWrite},
		{library, "uc_mem_map", &api.memMap}, {library, "uc_mem_unmap", &api.memUnmap},
		{library, "uc_mem_map_ptr", &api.memPtr}, {library, "uc_mem_protect", &api.memProt},
		{library, "uc_mem_read", &api.memRead}, {library, "uc_mem_write", &api.memWrite},
		{library, "uc_emu_start", &api.emuStart}, {library, "uc_emu_stop", &api.emuStop},
		{library, "uc_hook_add", &api.hookAdd}, {library, "uc_hook_del", &api.hookDel},
		{library, "uc_context_alloc", &api.contextAlloc}, {library, "uc_context_save", &api.contextSave},
		{library, "uc_context_restore", &api.contextRestore}, {library, "uc_context_reg_read", &api.contextRegRead},
		{library, "uc_context_reg_write", &api.contextRegWrite}, {library, "uc_context_free", &api.contextFree},
	}, hostSymbols()...) {
		address, err := purego.Dlsym(symbol.library, symbol.name)
		if err != nil {
			return fmt.Errorf("load unicorn: %s has no %s", path, symbol.name)
		}
		purego.RegisterFunc(symbol.function, address)
	}
	var major, minor uint32
	if api.version(&major, &minor); major != unicornMajor || minor != unicornMinor {
		return fmt.Errorf("load unicorn: %s is version %d.%d, not %d.%d", path, major, minor, unicornMajor, unicornMinor)
	}
	// Callbacks are never released, so they are made once and shared by every engine.
	api.onInterrupt = purego.NewCallback(func(_ uintptr, number uint32, user uintptr) {
		hooksFor(user).interrupt(number)
	})
	api.onUnmapped = purego.NewCallback(func(_ uintptr, kind int32, address uint64, size int32, _ int64, user uintptr) uintptr {
		// UC_MEM_READ_UNMAPPED, WRITE_UNMAPPED, FETCH_UNMAPPED.
		abort := [...]memoryAbort{abortRead, abortWrite, abortFetch}[kind-19]
		return truth(hooksFor(user).unmapped(address, int(size), abort|fscTranslation))
	})
	api.onProtected = purego.NewCallback(func(_ uintptr, kind int32, address uint64, size int32, _ int64, user uintptr) uintptr {
		// UC_MEM_WRITE_PROT, READ_PROT, FETCH_PROT.
		abort := [...]memoryAbort{abortWrite, abortRead, abortFetch}[kind-22]
		return truth(hooksFor(user).protected(address, int(size), abort|fscPermission))
	})
	api.onInvalid = purego.NewCallback(func(_, user uintptr) uintptr {
		return truth(hooksFor(user).invalid())
	})
	api.onCache = purego.NewCallback(func(_ uintptr, pc uint64, _ uint32, user uintptr) {
		hooksFor(user).(*Process).unicornCache(pc)
	})
	loadOnce.path = path
	return nil
}

func truth(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

// hooks receives the engine's callbacks, on the goroutine that called start.
type hooks interface {
	interrupt(number uint32)
	unmapped(address uint64, size int, abort memoryAbort) bool
	protected(address uint64, size int, abort memoryAbort) bool
	invalid() bool
}

// targets maps the user value Unicorn hands a callback to the hooks of its engine.
var targets struct {
	sync.Mutex
	last  uintptr
	hooks map[uintptr]hooks
}

func hooksFor(id uintptr) hooks {
	targets.Lock()
	defer targets.Unlock()
	return targets.hooks[id]
}

// unicornEngine is one Unicorn arm64 instance.
type unicornEngine struct {
	uc, id           uintptr
	retrySharedWrite bool
	proc             *Process
	cacheHooks       map[uint64]uintptr
}

type ucError int32

func (e ucError) Error() string { return api.strerror(int32(e)) }

func check(err int32) error {
	if err != 0 {
		return ucError(err)
	}
	return nil
}

// must is for calls whose failure means the emulator itself is wrong, not the guest.
// must stops the run on an engine error; what says of which call, formatted only then.
func must(err int32, what string, args ...any) {
	if err != 0 {
		panic(stop{message: fmt.Sprintf("unicorn %s: %v", fmt.Sprintf(what, args...), ucError(err))})
	}
}

func newUnicornEngine(h hooks) (*unicornEngine, error) {
	e := &unicornEngine{}
	e.proc, _ = h.(*Process)
	if err := check(api.open(archARM64, modeARM, &e.uc)); err != nil {
		return nil, fmt.Errorf("unicorn open: %w", err)
	}
	targets.Lock()
	if targets.hooks == nil {
		targets.hooks = map[uintptr]hooks{}
	}
	targets.last++
	e.id = targets.last
	targets.hooks[e.id] = h
	targets.Unlock()
	if err := e.setup(); err != nil {
		e.close()
		return nil, fmt.Errorf("unicorn setup: %w", err)
	}
	return e, nil
}

func (e *unicornEngine) nativeMMU() bool { return false }

func (e *unicornEngine) setup() error {
	// The model has to be chosen before anything else touches the engine. Reading it back is what
	// shows the variadic call above really delivered it; a default core lacks what dyld needs.
	model := int32(-1)
	if err := errors.Join(check(ctlSet(e.uc, ctlCPUModel|ctlWrite, cpuModelMax)),
		check(ctlGet(e.uc, ctlCPUModel|ctlRead, &model))); err != nil {
		return err
	}
	if model != cpuModelMax {
		return fmt.Errorf("CPU model is %d, not %d", model, cpuModelMax)
	}
	var hook uintptr
	return errors.Join(check(api.hookAdd(e.uc, &hook, hookInterrupt, api.onInterrupt, e.id, 1, 0)),
		check(api.hookAdd(e.uc, &hook, hookUnmapped, api.onUnmapped, e.id, 1, 0)),
		check(api.hookAdd(e.uc, &hook, hookProtected, api.onProtected, e.id, 1, 0)),
		check(api.hookAdd(e.uc, &hook, hookInvalid, api.onInvalid, e.id, 1, 0)))
}

func (e *unicornEngine) close() {
	if e.uc != 0 {
		api.close(e.uc)
		targets.Lock()
		delete(targets.hooks, e.id)
		targets.Unlock()
		e.uc = 0
	}
}

func (e *unicornEngine) reg(id int) uint64 {
	var v uint64
	must(api.regRead(e.uc, int32(id), unsafe.Pointer(&v)), "reg_read")
	return v
}

func (e *unicornEngine) setReg(id int, v uint64) {
	must(api.regWrite(e.uc, int32(id), unsafe.Pointer(&v)), "reg_write")
}

// regBytes reads a register that is wider than a word, and setRegBytes writes one.
func (e *unicornEngine) regBytes(id int, v []byte) {
	must(api.regRead(e.uc, int32(id), unsafe.Pointer(&v[0])), "reg_read")
}

func (e *unicornEngine) setRegBytes(id int, v []byte) {
	must(api.regWrite(e.uc, int32(id), unsafe.Pointer(&v[0])), "reg_write")
}

func (e *unicornEngine) newContext() uintptr {
	var context uintptr
	must(api.contextAlloc(e.uc, &context), "context_alloc")
	return context
}

func (e *unicornEngine) save(context uintptr) { must(api.contextSave(e.uc, context), "context_save") }
func (e *unicornEngine) restore(context uintptr) {
	must(api.contextRestore(e.uc, context), "context_restore")
}
func (e *unicornEngine) freeContext(context uintptr) { api.contextFree(context) }

func (e *unicornEngine) contextReg(context uintptr, id int) uint64 {
	var v uint64
	must(api.contextRegRead(context, int32(id), unsafe.Pointer(&v)), "context_reg_read")
	return v
}

func (e *unicornEngine) setContextReg(context uintptr, id int, v uint64) {
	must(api.contextRegWrite(context, int32(id), unsafe.Pointer(&v)), "context_reg_write")
}

func (e *unicornEngine) contextRegBytes(context uintptr, id int, v []byte) {
	must(api.contextRegRead(context, int32(id), unsafe.Pointer(&v[0])), "context_reg_read")
}

func (e *unicornEngine) setContextRegBytes(context uintptr, id int, v []byte) {
	must(api.contextRegWrite(context, int32(id), unsafe.Pointer(&v[0])), "context_reg_write")
}

func (e *unicornEngine) setCPReg(crn, crm, op0, op1, op2 uint32, v uint64) {
	// uc_arm64_cp_reg
	reg := struct {
		crn, crm, op0, op1, op2 uint32
		_                       uint32
		val                     uint64
	}{crn: crn, crm: crm, op0: op0, op1: op1, op2: op2, val: v}
	must(api.regWrite(e.uc, regCPReg, unsafe.Pointer(&reg)), "reg_write")
}

func (e *unicornEngine) idRegister(crm, op2 uint32) (uint64, bool) {
	reg := struct {
		crn, crm, op0, op1, op2 uint32
		_                       uint32
		val                     uint64
	}{crm: crm, op0: 3, op2: op2}
	if api.regRead(e.uc, regCPReg, unsafe.Pointer(&reg)) != 0 {
		return 0, false
	}
	return reg.val, true
}

func (e *unicornEngine) memMap(addr, size uint64, prot uint32) {
	must(api.memMap(e.uc, addr, size, pageAccess(prot)), "mem_map %#x+%#x", addr, size)
}

// memMapHost maps host memory, which every engine that maps it then shares. Its length is a
// whole number of pages.
func (e *unicornEngine) memMapHost(addr uint64, backing []byte, off, size uint64, prot uint32) {
	memory := backing[off : off+size]
	must(api.memPtr(e.uc, addr, uint64(len(memory)), pageAccess(prot), unsafe.Pointer(&memory[0])), "mem_map_ptr %#x+%#x", addr, len(memory))
	if e.proc != nil && prot&protExec != 0 {
		e.watchCacheOps(addr, memory)
	}
}

func (e *unicornEngine) memProtect(addr, size uint64, prot uint32) {
	must(api.memProt(e.uc, addr, size, pageAccess(prot)), "mem_protect %#x+%#x", addr, size)
	if e.proc != nil && prot&protExec != 0 {
		for end := addr + size; addr < end; addr += pageSize {
			page, err := e.memRead(addr, pageSize)
			if err != nil {
				stopf("unicorn: reading executable page at %#x: %v", addr, err)
			}
			e.watchCacheOps(addr, page)
		}
	}
}

// forgetTranslations has the engine look every address up again: it remembers what an address
// may be touched for from the last time it was, and a page that may no longer be read would go
// on being read.
func (e *unicornEngine) forgetTranslations() {
	must(ctlSet(e.uc, ctlTLBFlush|ctlWrite, 0), "tlb_flush")
}

// forgetCode has the engine translate all code again: what it translated before it was asked
// to count instructions does not count them, and would run on past the count.
func (e *unicornEngine) forgetCode() {
	must(ctlSet(e.uc, ctlTBFlush|ctlWrite, 0), "tb_flush")
}

func (e *unicornEngine) memUnmap(addr, size uint64) {
	must(api.memUnmap(e.uc, addr, size), "mem_unmap %#x+%#x", addr, size)
	for pc, hook := range e.cacheHooks {
		if pc >= addr && pc < addr+size {
			must(api.hookDel(e.uc, hook), "hook_del at %#x", pc)
			delete(e.cacheHooks, pc)
		}
	}
}

func (e *unicornEngine) memRead(addr uint64, n int) ([]byte, error) {
	out := make([]byte, n)
	return out, e.memReadInto(addr, out)
}

func (e *unicornEngine) memReadInto(addr uint64, out []byte) error {
	if len(out) == 0 {
		return nil
	}
	return check(api.memRead(e.uc, addr, unsafe.Pointer(&out[0]), uint64(len(out))))
}

// memMapData is a map and a write: one CPU runs nothing between them.
func (e *unicornEngine) memMapData(addr, size uint64, data []byte, prot uint32) {
	e.memMap(addr, size, prot)
	if len(data) > 0 {
		e.memWrite(addr, data[:min(uint64(len(data)), size)])
	}
}

func (e *unicornEngine) memWrite(addr uint64, data []byte) {
	if len(data) > 0 {
		must(api.memWrite(e.uc, addr, unsafe.Pointer(&data[0]), uint64(len(data))), "mem_write %#x+%#x", addr, len(data))
		if e.proc != nil && len(data) >= 4 {
			if r := e.proc.findRegion(addr); r != nil && r.prot()&protExec != 0 {
				e.watchCacheOps(addr, data)
			}
		}
	}
}

// start runs from begin until something stops the engine: until is reached, stop is called, the
// CPU faults (the only case that is an error), or timeoutMicros of the host's time pass, if that
// is not zero. After a stop that no hook asked for (the timeout's, or one from another goroutine)
// the engine's state is not reliable and it must not be started again.
func (e *unicornEngine) start(begin, until, timeoutMicros uint64) error {
	return e.run(begin, until, timeoutMicros, 0)
}

func (e *unicornEngine) run(begin, until, timeoutMicros, count uint64) error {
	const writeProtected = 12 // UC_ERR_WRITE_PROT
	e.retrySharedWrite = false
	status := api.emuStart(e.uc, begin, until, timeoutMicros, count)
	if status == writeProtected && e.retrySharedWrite {
		return nil // Process.protected handled this fault and requested a retry.
	}
	return check(status)
}

func (e *unicornEngine) stop() { api.emuStop(e.uc) }

// startFor is start for so many instructions at most.
func (e *unicornEngine) startFor(begin, count uint64) error {
	return e.run(begin, 0, 0, count)
}

// Unicorn treats cache maintenance as a no-op and faults DC ZVA at
// the end of the block. A bounded hook checks the specified address
// before the operation, without counting every guest instruction.
func cacheMaintenance(insn uint32) bool {
	switch insn &^ 31 {
	case 0xd50b7420, 0xd50b7520, // DC ZVA, IC IVAU
		0xd50b7a20, 0xd50b7b20, 0xd50b7c20, 0xd50b7d20, 0xd50b7e20: // DC CVAC, CVAU, CVAP, CVADP, CIVAC
		return true
	}
	return false
}

// limit(diverge): Unicorn can miss cache maintenance in code modified in place while executable.
func (e *unicornEngine) watchCacheOps(addr uint64, data []byte) {
	for i := int(-addr & 3); i+4 <= len(data); i += 4 {
		if data[i+3] != 0xd5 || !cacheMaintenance(le.Uint32(data[i:])) {
			continue
		}
		pc := addr + uint64(i)
		if e.cacheHooks[pc] != 0 {
			continue
		}
		var hook uintptr
		must(api.hookAdd(e.uc, &hook, hookCode, api.onCache, e.id, pc, pc), "cache hook at %#x", pc)
		if e.cacheHooks == nil {
			e.cacheHooks = map[uint64]uintptr{}
		}
		e.cacheHooks[pc] = hook
	}
}

func (p *Process) unicornCache(pc uint64) {
	defer p.hookGuard(nil)
	insn := p.u32(pc)
	if !cacheMaintenance(insn) {
		return // the code was replaced
	}
	var addr uint64
	if rt := insn & 31; rt != 31 {
		addr = p.xr(rt)
	}
	abort := abortWrite | 1<<8 // WnR and CM
	if insn&^31 == 0xd50b7420 {
		abort = abortWrite // DC ZVA requires a writable page
	}
	va := addr & tbiMask
	if !p.isMapped(va) {
		if !p.unmapped(addr, 1, abort|fscTranslation) {
			p.uc.stop()
		}
	} else if r := p.findRegion(va); r != nil && pageAccess(r.accessProt(va))&abort.access() == 0 {
		p.protected(addr, 1, abort|fscPermission)
		p.uc.stop()
	}
}
