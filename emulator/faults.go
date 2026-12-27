package emulator

// ARM64 ESR_EL1 as exposed by XNU in ARM_EXCEPTION_STATE64(_V2) and
// ucontext. The exception class distinguishes fetch and data aborts,
// IL is set for A64, and WnR distinguishes stores from loads.
type memoryAbort uint64

const (
	abortFetch memoryAbort = 0x82000000
	abortRead  memoryAbort = 0x92000000
	abortWrite memoryAbort = abortRead | 1<<6

	fscTranslation = 4  // plus the translation-table level
	fscPermission  = 15 // L3
	esrUndefined   = 0x02000000
	esrBreakpoint  = 0xf2000000 // plus the BRK immediate
)

func (a memoryAbort) access() uint32 {
	if a>>26&63 == 0x20 {
		return protExec
	}
	// inspect_data_abort in XNU treats cache maintenance (CM)
	// as a read except on permission faults, despite WnR being set.
	if a&(1<<6) != 0 && (a&(1<<8) == 0 || a&0x3c == 0x0c) {
		return protWrite
	}
	return protRead
}

// Unicorn uses identity-mapped blocks and KVM can use a different
// granule. Recover the Darwin walk from the same 16 KiB tables that
// task_info accounts for. The commpage is in a shared leaf.
func (a memoryAbort) syndrome(p *Process, addr uint64) uint64 {
	if a&63 != fscTranslation {
		return uint64(a)
	}
	leaf := (addr & tbiMask) / pageSize / tableEntries
	dir := leaf / tableEntries
	switch {
	case p.leafPages[leaf] != 0, leaf == commPage/pageSize/tableEntries, leaf == commPageRO/pageSize/tableEntries:
		return uint64(a) | 3
	case dir < uint64(len(p.dirs))*64 && p.dirs[dir/64]&(1<<(dir%64)) != 0:
		return uint64(a) | 2
	default:
		return uint64(a) | 1
	}
}

// sleh.c preserves FAR for memory aborts but clears it on traps.
// The old exception flavor and the signal frame have a 32-bit ESR
// followed by a zero exception number. V2 uses the full 64-bit ESR.
func (s pendingSignal) exceptionState(v2 bool) []byte {
	var far uint64
	if s.sig == sigSegv || s.sig == sigBus {
		far = s.addr
	}
	esr := s.esr
	if !v2 {
		esr = uint64(uint32(esr))
	}
	return le64(far, esr)
}

// The A64 UDF encoding is permanently undefined. Other instructions
// the engine doesn't recognize can still be extensions it lacks.
func (p *Process) instructionFault(pc uint64, insn uint32) {
	switch {
	case breakpoint(insn):
		p.guestFault = &pendingSignal{sig: sigTrap, code: codeBreakpoint, addr: pc, fault: true, esr: esrBreakpoint | uint64(insn>>5&0xffff)}
	case insn <= 0xffff: // UDF #imm16
		p.guestFault = &pendingSignal{sig: sigIll, code: codeIllTrap, addr: pc, fault: true, esr: esrUndefined}
	case insn == 0xe7ffdefe || insn == 0xe7ffdeff: // IS_ARM_GDB_TRAP in arm/trap_internal.h
		p.guestFault = &pendingSignal{sig: sigTrap, code: codeBreakpoint, addr: pc, fault: true, esr: esrUndefined}
	}
}

// Unicorn passes the translated address to a memory hook, after TBI.
// Recover the effective address of a faulting load/store from the
// stopped registers. Keep the hook's address unless the two agree.
// limit(diverge): Unicorn can omit the top byte on addressing modes not decoded here.
func (p *Process) unicornFAR(pc, addr uint64) uint64 {
	if !p.isMapped(pc) || addr&^tbiMask != 0 {
		return addr
	}
	w := p.u32(pc)
	rn, rm, ok := decodeLoadStoreBaseRegs(w)
	if !ok {
		return addr
	}
	var base uint64
	if rn == 31 {
		base = p.uc.reg(regSP)
	} else {
		base = p.xr(uint32(rn))
	}
	scale := w >> 30
	if w>>26&1 != 0 && w>>23&1 != 0 {
		scale = 4 // single SIMD Q
	}
	var offset uint64
	width := uint64(1) << scale
	switch {
	case w&0x3b000000 == 0x39000000: // unsigned immediate
		offset = uint64(w>>10&0xfff) << scale
	case w&0x3b200000 == 0x38000000: // unscaled, pre- or post-indexed
		if w>>10&3 != 1 {
			offset = uint64(int32(w<<11) >> 23)
		}
	case rm >= 0: // register offset
		if rm != 31 {
			offset = p.xr(uint32(rm))
		}
		switch w >> 13 & 7 {
		case 2: // UXTW
			offset = uint64(uint32(offset))
		case 6: // SXTW
			offset = uint64(int32(offset))
		case 3, 7: // LSL, SXTX
		default:
			return addr
		}
		if w>>12&1 != 0 {
			offset <<= scale
		}
	case w&0x3a000000 == 0x28000000: // pair
		scale = 2 + (w >> 31)
		if w>>26&1 != 0 {
			scale = 2 + (w >> 30)
		}
		width = 2 << scale
		if w>>23&3 != 1 {
			offset = uint64(int32(w<<10)>>25) << scale
		}
	case w&0x3f000000 == 0x08000000, w&0x3f200c00 == 0x38200000: // exclusive or atomic
	default:
		return addr
	}
	// FAR can be in the middle of a load/store spanning two pages,
	// or on the second register of a pair.
	effective := base + offset
	if delta := addr - (effective & tbiMask); delta < width {
		return effective + delta
	}
	return addr
}
