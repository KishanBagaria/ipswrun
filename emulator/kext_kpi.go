package emulator

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"math/bits"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/blacktop/go-macho"
)

// Symbol-based KPI boundary for running Apple's shipped kexts on top of com.apple.kernel's
// own libkern/IOKit C++ runtime.
//
// Only the low-level kernel KPIs below libkern/IOKit (heap allocation, locks, VM/memory
// descriptors, task/proc/copyio, Mach port object bridge, logging/boot-args, and
// IOService::registerService) are patched to trap into Go. Every libkern/IOKit C++ container
// and base class (OSObject, OSDictionary, OSArray, OSData, OSNumber, OSString, OSSymbol,
// IOService, IOUserClient, IOUserClient2022) runs as shipped ARM64 code.

// Public ABI constants from <IOKit/IOUserClient.h> and <IOKit/IOMemoryDescriptor.h>.
const (
	ioExternalMethodArgsVersion = 2
	ioExternalMethodArgsSize    = 0xF8

	ioDirectionMask     = 0x00000003
	ioMemoryAutoPrepare = 0x00000008 // kIOMemoryAutoPrepare (IOMemoryDescriptor.h)
	ioMapAnywhere       = 0x00000001
	ioMapReadOnly       = 0x00001000 // kIOMapReadOnly (IOMapTypes.h); 0x100 to 0xf00 say how it is cached
)

// afterBTI is where fn's own code begins: after its bti c, which the kernels of a Mac from the
// M2 on and those of iOS begin a function with, if it has one.
func (k *kextHost) afterBTI(fn uint64) uint64 {
	if k.mapped[fn/pageSize] != 0 && k.mapped[(fn+3)/pageSize] != 0 && k.origWord(fn) == 0xD503245F {
		return fn + 4
	}
	return fn
}

// firstBranchTarget scans up to maxInsns instructions starting at fn for the first direct
// ARM64 B or BL target (ignoring branches back into the same function within ±0x100 bytes).
func (k *kextHost) firstBranchTarget(fn uint64, maxInsns int) uint64 {
	if fn == 0 {
		return 0
	}
	fn = k.afterBTI(fn)
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if _, ok := k.mapped[pc/pageSize]; !ok {
			return 0
		}
		w := k.origWord(pc)
		op := w >> 26
		if op == 0x25 || op == 0x05 { // BL or B
			imm := int32(w&0x03ffffff) << 6 >> 6
			dst := uint64(int64(pc) + int64(imm)*4)
			if dst < fn || dst >= fn+uint64(maxInsns*4) {
				return dst
			}
		}
	}
	return 0
}

func (k *kextHost) patchAddr(addr uint64, name string, handler kextKPIHandler) {
	if addr == 0 || k.checkingShapes {
		return
	}
	if _, mapped := k.mapped[addr/pageSize]; !mapped {
		k.unanswered = append(k.unanswered, fmt.Sprintf("%s is at %#x, which is not loaded", name, addr-k.slide))
		return
	}
	if was := k.traps[addr]; was != nil {
		if was.name != name && reflect.ValueOf(was.handler).Pointer() != reflect.ValueOf(handler).Pointer() {
			k.unanswered = append(k.unanswered, fmt.Sprintf("%s is where %s is, and is answered as that and not as itself", name, was.name))
		}
		return
	}
	orig := k.u32(addr)
	k.uc.memWrite(addr, le32(arm64BRK(kextKPIImm)))
	k.traps[addr] = &kextTrap{name: name, handler: handler, orig: orig}
}

// installKPITraps resolves low-level kernel KPI symbols by name and patches their entry points
// to trap into Go.
func (k *kextHost) installKPITraps() error {
	// Discover internal (non-exported) allocator targets from their exported KPI wrappers
	// BEFORE patching the wrappers themselves.
	kallocWrapper := k.symByName["_IOMallocData_external"]
	if kallocWrapper == 0 {
		kallocWrapper = k.symByName["_IOMalloc"]
	}
	kfreeWrapper := k.symByName["_IOFreeData"]
	if kfreeWrapper == 0 {
		kfreeWrapper = k.symByName["_IOFree"]
	}
	internalKallocExt := k.firstBranchTarget(kallocWrapper, 24)
	internalKfreeExt := k.firstBranchTarget(kfreeWrapper, 24)
	internalKreallocExt := k.firstBranchTarget(k.symByName["_krealloc_data"], 16)
	internalKallocType := k.firstBranchTarget(k.symByName["_IOMallocTypeImpl"], 16)
	internalKfreeType := k.firstBranchTarget(k.symByName["_IOFreeTypeImpl"], 16)
	internalZallocExt := k.firstBranchTarget(k.symByName["_zalloc_flags"], 12)
	internalZoneCreate := k.firstBranchTarget(k.symByName["_zone_create"], 12)
	internalZfreeExt := k.tailBranchTarget(k.symByName["_zfree"], 32)
	// OSSymbol::free() tail-calls zfree_smr (a direct `B` after `autibsp`/`ldp`).
	internalZfreeSMR := k.tailBranchTarget(k.symByName["__ZN8OSSymbol4freeEv"], 64)
	// OSMetaClass::preModLoad's first unexported BL (past the inline mutex fast-path) calls
	// internal kalloc_type_impl / zalloc_view on macOS 15+/iOS 18+ (on macOS 11 it calls internalKallocExt).
	var internalPreModAlloc uint64
	if preMod := k.symByName["__ZN11OSMetaClass10preModLoadEPKc"]; preMod != 0 {
		for i := range 32 {
			pc := preMod + uint64(i*4)
			w := k.origWord(pc)
			if w>>26 == 0x25 {
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := uint64(int64(pc) + int64(imm)*4)
				if k.symByAddr[dst] == "" {
					if dst != internalKallocExt {
						internalPreModAlloc = dst
					}
					break
				}
			}
		}
	}

	// OSMetaClass::postModLoad frees sStalled via internal zfree_view right after calling internalKfreeExt.
	var internalPostModFree uint64
	if postMod := k.symByName["__ZN11OSMetaClass11postModLoadEPv"]; postMod != 0 && internalKfreeExt != 0 {
		seenKfree := false
		for i := range 96 {
			pc := postMod + uint64(i*4)
			w := k.origWord(pc)
			if w>>26 == 0x25 {
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := uint64(int64(pc) + int64(imm)*4)
				if dst == internalKfreeExt {
					seenKfree = true
				} else if seenKfree && k.symByAddr[dst] == "" {
					internalPostModFree = dst
					break
				}
			}
		}
	}

	// Record internalZoneCreate on k so bootKernel can run __BOOTDATA __init_entry_set zone_create_startup entries.
	if internalZoneCreate != 0 {
		k.internalZoneCreate = internalZoneCreate
	}
	// Populate gIOKitLockGroup (the global pointer loaded by IOLockAlloc's ADRP+LDR) BEFORE
	// patching IOLockAlloc, so internal IOKit lock initializers see a valid lck_grp_t.
	if ioLockAlloc := k.afterBTI(k.symByName["_IOLockAlloc"]); ioLockAlloc != 0 {
		w0 := k.origWord(ioLockAlloc)
		w1 := k.origWord(ioLockAlloc + 4)
		if w0&0x9F000000 == 0x90000000 && w1&0xFFC00000 == 0xF9400000 { // ADRP + LDR X, [X, #imm*8]
			immlo := uint64((w0 >> 29) & 3)
			immhi := uint64((w0 >> 5) & 0x7FFFF)
			imm := int64((immhi<<2)|immlo) << 43 >> 43
			page := (ioLockAlloc &^ 0xFFF) + uint64(imm<<12)
			off := uint64((w1>>10)&0xFFF) * 8
			grpPtrAddr := page + off
			if _, ok := k.mapped[grpPtrAddr/pageSize]; ok && k.u64(grpPtrAddr) == 0 {
				k.write(grpPtrAddr, le64(k.mallocZero(64)))
			}
		}
	}

	// ---- 1. Heap / Zone Allocation ----
	k.patchAny([]string{"_OSMalloc_Tagalloc", "_OSMalloc_Tagalloc_external"}, kpiOSMallocTagalloc)
	k.patchAny([]string{"_OSMalloc_Tagfree", "_OSMalloc_Tagfree_external"}, kpiOSMallocTagfree)
	k.patchAny([]string{"_OSMalloc", "_OSMalloc_external"}, kpiOSMalloc)
	k.patchAny([]string{"_OSMalloc_nowait", "_OSMalloc_noblock", "_OSMalloc_nowait_external", "_OSMalloc_noblock_external"}, kpiOSMallocNowait)
	k.patchAny([]string{"_OSFree", "_OSFree_external"}, kpiOSFree)
	k.patchAddr(internalKallocExt, "_kalloc_ext_internal", kpiKallocExt)
	k.patchAddr(internalKfreeExt, "_kfree_ext_internal", kpiKfreeExt)
	k.patchAddr(internalKreallocExt, "_krealloc_ext_internal", kpiKreallocExt)
	k.patchAddr(internalKallocType, "_kalloc_type_impl_internal", kpiKallocTypeImpl)
	k.patchAddr(internalKfreeType, "_kfree_type_impl_internal", kpiKfreeTypeImpl)
	k.patchAddr(internalZallocExt, "_zalloc_ext_internal", kpiZallocExt)
	k.patchAddr(internalZoneCreate, "_zone_create_ext_internal", kpiZoneCreate)
	k.patchAddr(internalZfreeExt, "_zfree_ext_internal", kpiZfreeExt)
	k.patchAddr(internalZfreeSMR, "_zfree_smr_internal", kpiZfree)
	if k.setupROZones(); k.ro != nil {
		k.patchSymbol("_zalloc_ro", kpiZallocRO)
		k.patchSymbol("_zfree_ro", kpiZfreeRO)
		k.patchSymbol("_zalloc_ro_mut", kpiZallocROMut)
		k.patchSymbol("_zalloc_ro_mut_atomic", kpiZallocROMutAtomic)
		k.patchSymbol("_zalloc_ro_clear", kpiZallocROClear)
	} else {
		k.patchAny([]string{"_zfree_ro"}, kpiZfree)
		k.patchAny([]string{"_zalloc_ro"}, kpiZallocFlags)
	}
	if internalPreModAlloc != 0 && internalPreModAlloc != internalKallocExt {
		k.patchAddr(internalPreModAlloc, "_zalloc_view_internal", kpiKallocTypeImpl)
	}
	if internalPostModFree != 0 && internalPostModFree != internalKfreeExt {
		k.patchAddr(internalPostModFree, "_zfree_view_internal", kpiZfree)
	}
	// Discover kmem_alloc_guard / kmem_realloc_guard / kmem_free_guard (macOS 15+/iOS 18+,
	// where _kmem_alloc follows its 2nd BL with `str x1, [Xn]` to store kmr_address) or
	// macOS 11's kernel_memory_allocate / kmem_alloc_flags (out-pointer in x1, size in x2).
	type blSite struct {
		pc  uint64
		dst uint64
	}
	blSites := func(fn uint64, maxInsns int) []blSite {
		if fn == 0 {
			return nil
		}
		var out []blSite
		for i := range maxInsns {
			pc := fn + uint64(i*4)
			if _, ok := k.mapped[pc/pageSize]; !ok {
				break
			}
			w := k.origWord(pc)
			if w == 0xD65F03C0 || w == 0xD65F0FFF { // RET / RETAB
				break
			}
			if w>>26 == 0x25 { // BL
				imm := int32(w&0x03ffffff) << 6 >> 6
				out = append(out, blSite{pc: pc, dst: uint64(int64(pc) + int64(imm)*4)})
			}
		}
		return out
	}
	blList := func(fn uint64, maxInsns int) []uint64 {
		sites := blSites(fn, maxInsns)
		out := make([]uint64, len(sites))
		for i, s := range sites {
			out[i] = s.dst
		}
		return out
	}
	var vmTagBT uint64
	if sites := blSites(k.symByName["_kmem_alloc"], 32); len(sites) >= 2 && k.symByAddr[sites[1].dst] == "" {
		nextInsn := k.origWord(sites[1].pc + 4)
		if nextInsn&0xFFC0001F == 0xF9000001 { // STR X1, [Xn, #imm] -> returns {kr, addr} in {x0, x1}
			vmTagBT = sites[0].dst
			k.patchAddr(sites[1].dst, "_kmem_alloc_guard_internal", kpiKmemAllocGuard)
		} else {
			// macOS 11 ABI: kernel_memory_allocate(map, &addr, size, ...)
			k.patchAddr(sites[1].dst, "_kernel_memory_allocate_internal", kpiKmemAlloc)
			// Also patch kmem_alloc_flags called by OSSerialize::ensureCapacity on macOS 11.
			if ebls := blList(k.symByName["__ZN11OSSerialize14ensureCapacityEj"], 40); len(ebls) > 0 && k.symByAddr[ebls[0]] == "" {
				k.patchAddr(ebls[0], "_kmem_alloc_flags_internal", kpiKmemAlloc)
			}
		}
	}
	afterTag := func(fn uint64, maxInsns int) uint64 {
		if vmTagBT == 0 {
			return 0
		}
		bls := blList(fn, maxInsns)
		for i, dst := range bls {
			if dst == vmTagBT && i+1 < len(bls) && k.symByAddr[bls[i+1]] == "" {
				return bls[i+1]
			}
		}
		return 0
	}
	if fn := afterTag(k.symByName["__ZN11OSSerialize14ensureCapacityEj"], 64); fn != 0 {
		k.patchAddr(fn, "_kmem_realloc_guard_internal", kpiKmemReallocGuard)
	}
	if fn := afterTag(k.symByName["__ZN11OSSerialize4freeEv"], 64); fn != 0 {
		k.patchAddr(fn, "_kmem_free_guard_internal", kpiKmemFreeGuard)
	}
	k.patchAny([]string{"_kmem_alloc", "_kmem_alloc_kobject", "_kmem_alloc_pageable", "_kmem_alloc_external"}, kpiKmemAlloc)
	k.patchAny([]string{"_kmem_free", "_kmem_free_external"}, kpiKmemFreeGuard)

	k.patchSymbol("_zone_require", kpiZoneRequire)
	k.patchSymbol("_zone_require_ro", kpiLockNoop)
	k.patchAny([]string{"_IOMalloc", "_IOMalloc_external", "_IOMallocData", "_IOMallocData_external", "_kern_os_malloc"}, kpiMalloc)
	k.patchAny([]string{"_IOMallocZero", "_IOMallocZero_external", "_IOMallocZeroData", "_IOMallocZeroData_external"}, kpiMallocZero)
	k.patchAny([]string{"_IOMallocAligned", "_IOMallocContiguous"}, kpiMallocAligned)
	k.patchAny([]string{"_IOMallocTypeImpl"}, kpiMallocTypeImpl)
	k.patchAny([]string{"_IOMallocTypeVarImpl", "_IOMallocZeroTypeVarImpl"}, kpiMallocTypeVarImpl)
	k.patchAny([]string{"_OSObject_typed_operator_new"}, kpiOSObjectTypedNew)
	k.patchAny([]string{"__ZN8OSObjectnwEm"}, kpiMallocZero)
	k.patchAny([]string{"_IOFree", "_IOFree_external", "_IOFreeAligned", "_IOFreeData", "_IOFreeData_external", "_IOFreeContiguous", "_kern_os_free"}, kpiFree)
	k.patchAny([]string{"_IOFreeTypeImpl", "_IOFreeTypeVarImpl", "_OSObject_typed_operator_delete", "_kern_os_zfree"}, kpiFreeSecondArg)
	k.patchAny([]string{"__ZN8OSObjectdlEPvm"}, kpiFree)
	k.patchAny([]string{"_kalloc", "_kalloc_data", "_kalloc_shared_data", "_kalloc_data_external", "_kalloc_external"}, kpiKallocData)
	k.patchAny([]string{"_kalloc_ext"}, kpiKallocExt)
	k.patchAny([]string{"_kalloc_type_impl", "_kalloc_type_impl_external"}, kpiKallocTypeImpl)
	k.patchAny([]string{"_kalloc_type_var_impl", "_kalloc_type_var_impl_external"}, kpiKallocTypeVarImpl)
	k.patchAny([]string{"_kfree", "_kfree_data", "_kfree_shared_data", "_kfree_data_external", "_kfree_external", "_kfree_data_addr"}, kpiKfreeData)
	k.patchAny([]string{"_kfree_ext"}, kpiKfreeExt)
	k.patchAny([]string{"_kfree_type_impl", "_kfree_type_impl_external", "_kfree_type_var_impl", "_kfree_type_var_impl_external"}, kpiKfreeTypeImpl)
	k.patchAny([]string{"_zalloc_flags", "_zalloc_internal"}, kpiZallocFlags)
	k.patchSymbol("_zalloc_ext", kpiZallocExt)
	// zalloc_permanent's body (_zalloc_permanent(zone, size, mask)), which has no name the kernel
	// exports: what kdp_register_callout and cpu_event_register_callback call first, as their
	// source does (zalloc_permanent_type), when both call the same.
	if a, b := k.firstBL(k.symByName["_kdp_register_callout"], 32), k.firstBL(k.symByName["_cpu_event_register_callback"], 32); a != 0 && a == b {
		k.patchAddr(a, "_zalloc_permanent", kpiZallocPermanent)
	}
	k.patchAny([]string{"_zfree_ext", "_zfree_id", "_zfree"}, kpiZfree)
	k.patchAny([]string{"_zone_create", "_zone_create_ext"}, kpiZoneCreate)
	k.patchAny([]string{"_OSAddAtomic", "_OSAddAtomicLong"}, kpiOSAddAtomic)
	k.patchAny([]string{"_OSAddAtomic64"}, kpiOSAddAtomic64)
	k.patchAny([]string{"_OSIncrementAtomic", "_OSIncrementAtomicLong"}, kpiOSIncrementAtomic)
	k.patchAny([]string{"_OSDecrementAtomic", "_OSDecrementAtomicLong"}, kpiOSDecrementAtomic)

	// Discover internal lck_grp_init called by _lck_grp_alloc_init (macOS 11 calls it directly
	// from IORegistryEntry::initialize, where lck_grp_queue was not bootstrapped).
	if bls := blList(k.symByName["_lck_grp_alloc_init"], 24); len(bls) >= 2 && k.symByAddr[bls[1]] == "" {
		k.patchAddr(bls[1], "_lck_grp_init_internal", kpiLockNoop)
	}

	// ---- 2. Locks (single-threaded cooperative kext execution) ----
	k.patchAny([]string{
		"_IOLockAlloc", "_IORecursiveLockAlloc", "_IORWLockAlloc", "_IOSimpleLockAlloc",
		"_lck_mtx_alloc_init", "_lck_rw_alloc_init", "_lck_spin_alloc_init",
		"_lck_grp_alloc_init", "_lck_grp_attr_alloc_init", "_lck_attr_alloc_init",
	}, kpiLockAlloc)
	k.patchAny([]string{
		"_IOLockFree", "_IORecursiveLockFree", "_IORWLockFree", "_IOSimpleLockFree",
		"_lck_mtx_free", "_lck_rw_free", "_lck_spin_free",
		"_lck_grp_free", "_lck_grp_attr_free", "_lck_attr_free",
	}, kpiLockFree)
	k.patchAny([]string{
		"_IOLockLock", "_IOLockUnlock",
		"_IOSimpleLockLockDisableInterrupt", "_IOSimpleLockUnlockEnableInterrupt",
		"_lck_mtx_init", "_lck_mtx_destroy", "_lck_mtx_lock", "_lck_mtx_lock_spin",
		"_lck_mtx_unlock", "_lck_mtx_convert_spin", "_lck_mtx_assert",
		"_lck_rw_init", "_lck_rw_assert",
		"_lck_spin_destroy",
		"_lck_grp_init", "_lck_grp_attr_setdefault", "_lck_attr_setdefault",
		"_lck_ticket_init", "_lck_ticket_lock", "_lck_ticket_unlock",
		"_usimple_lock", "_usimple_unlock",
	}, kpiLockNoop)
	k.patchSymbol("_IORecursiveLockLock", kpiRecLockLock)
	k.patchSymbol("_IORecursiveLockUnlock", kpiRecLockUnlock)
	k.patchSymbol("_IORecursiveLockTryLock", kpiRecLockTryLock)
	k.patchSymbol("_IORecursiveLockHaveLock", kpiRecLockHaveLock)
	// LTO inlines IORecursiveLockUnlock and the fast path of lck_mtx_unlock into
	// IOWorkLoop::openGate, bypassing _IORecursiveLockUnlock so waiters parked in
	// IORecursiveLockLock would never be woken.
	if gateOff, _, ok := k.workLoopFields(); ok {
		k.wlGateLockOff = gateOff
		k.patchSymbol("__ZN10IOWorkLoop8openGateEv", kpiWorkLoopOpenGate)
	}
	k.patchSymbol("_lck_rw_destroy", kpiLckRWDestroy)
	// IORWLockRead and its kin are the lck_rw functions by other names where the kernelcache has
	// them at one address, and functions that go on to them where it does not.
	k.patchAny([]string{"_lck_rw_lock_shared", "_IORWLockRead"}, kpiLckRWLockShared)
	k.patchSymbol("_lck_rw_lock_exclusive_to_shared", kpiLckRWLockExclusiveToShared)
	k.patchAny([]string{"_lck_rw_lock", "_lck_rw_lock_exclusive", "_IORWLockWrite"}, kpiLckRWLockExclusive)
	// On macOS 12, LTO-specialized callers of lck_rw_lock(lock, LCK_RW_TYPE_SHARED/EXCLUSIVE)
	// branch straight into the inner type targets inside _lck_rw_lock, bypassing its entry.
	if rwFn := k.afterBTI(k.symByName["_lck_rw_lock"]); rwFn != 0 {
		w0, w1, w2, w3, w4, w5 := k.origWord(rwFn), k.origWord(rwFn+4), k.origWord(rwFn+8), k.origWord(rwFn+12), k.origWord(rwFn+16), k.origWord(rwFn+20)
		if w0 == 0x7100083F && w1&0xFF00001F == 0x54000000 && w2 == 0x7100043F && w3&0xFF00001F == 0x54000001 && w4>>26 == 0x05 && w5>>26 == 0x05 {
			bTarget := func(pc uint64, w uint32) uint64 {
				return uint64(int64(pc) + int64(int32(w&0x03ffffff)<<6>>6)*4)
			}
			if st := bTarget(rwFn+16, w4); k.symByAddr[st] == "" {
				k.patchAddr(st, "_lck_rw_lock_shared_internal", kpiLckRWLockShared)
			}
			if et := bTarget(rwFn+20, w5); k.symByAddr[et] == "" {
				k.patchAddr(et, "_lck_rw_lock_exclusive_internal", kpiLckRWLockExclusive)
			}
		}
	}
	k.patchAny([]string{"_lck_rw_try_lock_shared", "_IORWLockTryRead"}, kpiLckRWTryLockShared)
	k.patchAny([]string{"_lck_rw_try_lock_exclusive", "_IORWLockTryWrite"}, kpiLckRWTryLockExclusive)
	k.patchSymbol("_lck_rw_lock_shared_to_exclusive", kpiLckRWLockSharedToExclusive)
	k.patchSymbol("_lck_rw_unlock_shared", kpiLckRWUnlockShared)
	k.patchSymbol("_lck_rw_unlock_exclusive", kpiLckRWUnlockExclusive)
	k.patchAny([]string{"_lck_rw_done", "_IORWLockUnlock"}, kpiLckRWDone)
	k.patchAny([]string{"_IOLockTryLock", "_lck_mtx_try_lock"}, kpiReturnOne)
	// Where lck_spin_lock goes straight on to a function without a name (macOS 11 and 12), the
	// kernel's own code calls that one, and lets the lock go by lck_spin_unlock
	// (IOWorkLoop::runEventSources) or in its own code (signalWorkAvailable), so the kernel's
	// spin locks are left to it: nothing else runs while one is held. A spin lock made there is
	// made free, as the kernel's lck_spin_init makes it.
	spinInit := []string{"_lck_spin_init", "_usimple_lock_init"}
	if inner := k.tailBranchTarget(k.symByName["_lck_spin_lock"], 1); inner == 0 || k.symByAddr[inner] != "" {
		k.patchAny([]string{"_lck_spin_lock", "_lck_spin_unlock", "_IOSimpleLock", "_IOSimpleLockLock", "_IOSimpleLockUnlock"}, kpiLockNoop)
		k.patchAny([]string{"_IOSimpleLockTryLock"}, kpiReturnOne)
		k.patchAny(spinInit, kpiLockNoop)
	} else {
		k.patchAny(spinInit, kpiLckSpinInit)
	}
	// thread_wakeup_prim is waitq_wakeup64_nthreads(the event's global wait queue, event,
	// result, flags, 1 or -1 for all), which the kernel's own code calls where it inlines a
	// wakeup (IORecursiveLockWakeup in IOService's notification handlers).
	if wqWake := k.firstBL(k.symByName["_thread_wakeup_prim"], 48); wqWake != 0 {
		k.patchAddr(wqWake, "_waitq_wakeup64_nthreads", kpiWaitqWakeupNThreads)
	}
	if semSig := k.firstBL(k.symByName["_semaphore_signal"], 16); semSig != 0 {
		k.patchAddr(semSig, "_semaphore_signal_internal", kpiSemaphoreSignal)
	}
	// semaphore_wait is semaphore_wait_internal(semaphore, NULL, 0, SEMAPHORE_OPTION_NONE, NULL),
	// which the kernel's own code (PassthruInterruptController::waitForChildController) calls.
	if semWait := k.tailBranchTarget(k.symByName["_semaphore_wait"], 8); semWait != 0 {
		k.patchAddr(semWait, "_semaphore_wait_internal", kpiSemaphoreWaitInternal)
	}
	k.patchSymbol("_IOLockWakeup", kpiIOLockWakeup)
	k.patchSymbol("_thread_wakeup_prim", kpiThreadWakeupPrim)
	k.patchSymbol("_thread_wakeup_thread", kpiThreadWakeupThread)
	if wuInt := k.firstBranchTarget(k.symByName["_wakeup_one_with_inheritor"], 8); wuInt != 0 {
		k.patchAddr(wuInt, "_wakeup_with_inheritor_internal", kpiReturnNotWaiting)
	}
	k.patchAny([]string{"_wakeup_one_with_inheritor", "_wakeup_all_with_inheritor"}, kpiReturnNotWaiting)
	// Blocking sleep/wait primitives cannot be silently faked as awakened under single-threaded
	// cooperative kext execution; stop explicitly with StopUnimplemented if ever called.
	k.patchSymbol("_IOLockSleep", kpiIOLockSleep)
	k.answersSleep = k.patchSymbol("_lck_mtx_sleep", kpiLckMtxSleep)
	k.answersSleep = k.patchSymbol("_assert_wait", kpiAssertWait) && k.answersSleep
	// thread_block and thread_block_parameter are thread_block_reason(continuation, parameter,
	// AST_NONE), which the kernel's own code calls where it inlines them: that is answered.
	if reason := k.firstBranchTarget(k.symByName["_thread_block_parameter"], 4); reason != 0 {
		k.patchAddr(reason, "_thread_block_reason", kpiThreadBlockParameter)
	} else {
		k.patchSymbol("_thread_block", kpiThreadBlock)
		k.patchSymbol("_thread_block_parameter", kpiThreadBlockParameter)
	}
	k.patchAny([]string{"__ZN12IOUserClient19setAsyncReference64EPyP8ipc_portyyP4task"}, kpiSetAsyncReference64Task)
	k.patchAny([]string{"_IOLockSleepDeadline"}, nil)
	k.patchAny([]string{"_assert_wait_deadline"}, kpiAssertWaitDeadline)

	// ---- 3. IOMemoryDescriptor / IOBufferMemoryDescriptor / IOMemoryMap ----
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm"}, kpiBufferMDInTaskWithOptions)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor11withOptionsEjmm"}, kpiBufferMDWithOptions)
	// A subclass's own allocation (IOGPUBufferMemoryDescriptor) initialises itself here.
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor20initWithPhysicalMaskEP4taskjyyy"}, kpiBufferMDInitTaskWithPhysicalMask)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor12withCapacityEmjb"}, kpiBufferMDWithCapacity)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor9withBytesEPKvmjb"}, kpiBufferMDWithBytes)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor14getBytesNoCopyEv"}, kpiBufferMDGetBytesNoCopy)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor14getBytesNoCopyEmm"}, kpiBufferMDGetBytesNoCopyRange)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor11getCapacityEv", "__ZNK24IOBufferMemoryDescriptor11getCapacityEv"}, kpiBufferMDGetCapacity)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor9setLengthEm"}, kpiBufferMDSetLength)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor11appendBytesEPKvm"}, kpiBufferMDAppendBytes)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor4freeEv"}, kpiMemDescFree)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor16withAddressRangeEyyjP4task"}, kpiMDWithAddressRange)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor11withAddressEPvyj"}, kpiMDWithAddress)
	k.patchSymbol("__ZN18IOMemoryDescriptor11withOptionsEPvjjP4taskjP8IOMapper", kpiMDWithOptions)
	k.patchAny([]string{"__ZN21IOSubMemoryDescriptor12withSubRangeEP18IOMemoryDescriptoryyj"}, kpiSubMDWithSubRange)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor19createMappingInTaskEP4taskyjyy"}, kpiMDCreateMappingInTask)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor3mapEj"}, kpiMDMap)
	k.patchSymbol("__ZN18IOMemoryDescriptor19withPhysicalAddressEyyj", kpiMDWithPhysicalAddress)
	k.patchSymbol("_pmap_find_phys", kpiPmapFindPhys)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor12setOwnershipEP4taskij", "__ZN25IOGeneralMemoryDescriptor12setOwnershipEP4taskij"}, kpiMDSetOwnership)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor13getPageCountsEPyS0_S0_"}, kpiMDGetPageCounts)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor15getDescriptorIDEv"}, kpiMDGetID)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor15getDMAMapLengthEPy"}, kpiMDGetDMAMapLength)
	k.patchAny([]string{"__ZNK25IOGeneralMemoryDescriptor19dmaCommandOperationEjPvj"}, kpiMDDMACommandOperation)
	k.patchAny([]string{"__ZN25IOGeneralMemoryDescriptor18getPhysicalSegmentEyPyj"}, kpiMDGetPhysicalSegment)
	k.patchAny([]string{"__ZN21IOSubMemoryDescriptor18getPhysicalSegmentEyPyj"}, kpiMDGetPhysicalSegment)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor10setContextEP8OSObject"}, kpiReturnZero)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor26ktraceEmitPhysicalSegmentsEv"}, kpiReturnZero)
	k.patchAny([]string{"__ZN25IOGeneralMemoryDescriptor7prepareEj", "__ZN18IOMemoryDescriptor7prepareEj", "__ZN21IOSubMemoryDescriptor7prepareEj"}, kpiReturnZero)
	k.patchAny([]string{"__ZN25IOGeneralMemoryDescriptor8completeEj", "__ZN18IOMemoryDescriptor8completeEj", "__ZN21IOSubMemoryDescriptor8completeEj"}, kpiReturnZero)
	k.patchAny([]string{"__ZN25IOGeneralMemoryDescriptor9readBytesEyPvy", "__ZN18IOMemoryDescriptor9readBytesEyPvy", "__ZN25IOGeneralMemoryDescriptor9readBytesEmPvm", "__ZN18IOMemoryDescriptor9readBytesEmPvm"}, kpiMDReadBytes)
	k.patchAny([]string{"__ZN25IOGeneralMemoryDescriptor10writeBytesEyPKvy", "__ZN18IOMemoryDescriptor10writeBytesEyPKvy", "__ZN25IOGeneralMemoryDescriptor10writeBytesEmPKvm", "__ZN18IOMemoryDescriptor10writeBytesEmPKvm"}, kpiMDWriteBytes)
	k.patchAny([]string{"__ZNK25IOGeneralMemoryDescriptor9getLengthEv", "__ZNK18IOMemoryDescriptor9getLengthEv", "__ZN25IOGeneralMemoryDescriptor9getLengthEv", "__ZN18IOMemoryDescriptor9getLengthEv"}, kpiMDGetLength)
	k.patchAny([]string{"__ZNK25IOGeneralMemoryDescriptor12getDirectionEv", "__ZNK18IOMemoryDescriptor12getDirectionEv", "__ZN25IOGeneralMemoryDescriptor12getDirectionEv", "__ZN18IOMemoryDescriptor12getDirectionEv"}, kpiMDGetDirection)
	k.patchAny([]string{"__ZN25IOGeneralMemoryDescriptor4freeEv", "__ZN18IOMemoryDescriptor4freeEv", "__ZN21IOSubMemoryDescriptor4freeEv"}, kpiMemDescFree)
	k.patchAny([]string{"__ZN11IOMemoryMap10getAddressEv", "__ZN11IOMemoryMap17getVirtualAddressEv"}, kpiMemMapGetAddress)
	k.patchAny([]string{"__ZN11IOMemoryMap9getLengthEv"}, kpiMemMapGetLength)
	k.patchAny([]string{"__ZN11IOMemoryMap18getPhysicalAddressEv"}, kpiMemMapGetPhysicalAddress)
	k.patchAny([]string{"__ZN11IOMemoryMap5unmapEv"}, kpiMemMapUnmap)
	if !k.patchSymbol("__ZN11IOMemoryMap4freeEv", kpiMemMapFree) {
		// On macOS 15+, IOMemoryMap::free() is not exported as a symbol, only in its vtable.
		// Locate its exact vtable slot dynamically from __ZTV8OSObject vs __ZN8OSObject4freeEv.
		if freeFn := k.vtableMethod("__ZTV11IOMemoryMap", "__ZTV8OSObject", "__ZN8OSObject4freeEv"); freeFn != 0 {
			k.patchAddr(freeFn, "__ZN11IOMemoryMap4freeEv_vtable", kpiMemMapFree)
		}
	}
	// On macOS 15+, IOMemoryMap overrides OSObject::taggedRelease(const void*) to lock fMemory;
	// since our IOMemoryMap instances are host-backed, delegate to OSObject::taggedRelease directly.
	if osTR := k.symByName["__ZNK8OSObject13taggedReleaseEPKv"]; osTR != 0 {
		if mmTR := k.vtableMethod("__ZTV11IOMemoryMap", "__ZTV8OSObject", "__ZNK8OSObject13taggedReleaseEPKv"); mmTR != 0 && mmTR != osTR {
			k.patchAddr(mmTR, "__ZNK11IOMemoryMap13taggedReleaseEPKv_vtable", kpiMemMapTaggedRelease)
		}
	}

	// ---- 4. Task / Proc / CopyIO / Mach Port Bridge ----
	// Discover current_task_ro() from IOService::start (first BL before mac_iokit_check_start_service).
	if startFn := k.symByName["__ZN9IOService5startEPS_"]; startFn != 0 {
		if taskROFn := k.firstBranchTarget(startFn, 16); taskROFn != 0 && taskROFn != k.symByName["_mac_iokit_check_start_service"] && k.traps[taskROFn] == nil {
			k.taskROBuf = k.mallocZero(256)
			k.patchAddr(taskROFn, "_current_task_ro_internal", kpiCurrentTaskRO)
		}
	}
	k.patchAny([]string{"_current_task"}, kpiCurrentTask)
	k.hookPerfControl()
	k.hookKernelFacts()
	k.patchAny([]string{"_current_thread"}, kpiCurrentThread)
	k.patchAny([]string{"_thread_set_allocation_name"}, kpiThreadSetAllocationName)
	// The kernel's random numbers, which it draws from corecrypto's generator once that kext has
	// started and from the CPU's own source of entropy, are the host's.
	k.installPRNG()
	k.patchAny([]string{"_read_random"}, kpiReadRandom)
	k.patchAny([]string{"_random"}, kpiRandom)
	k.patchAny([]string{"_get_bsdtask_info"}, kpiGetBSDTaskInfo)
	k.patchAny([]string{"_get_task_map", "_get_task_map_reference"}, kpiGetTaskMap)
	k.patchAny([]string{"_vm_map_deallocate"}, kpiLockNoop)
	k.patchAny([]string{"_vm_map_page_size"}, kpiVMMapPageSize)
	k.patchAny([]string{"_current_proc"}, kpiCurrentProc)
	k.patchAny([]string{"_proc_self"}, kpiProcSelf)
	k.patchAny([]string{"_proc_pid"}, kpiProcPID)
	k.patchAny([]string{"_proc_pidversion"}, kpiProcPIDVersion)
	k.patchAny([]string{"_proc_selfpid"}, kpiProcSelfPID)
	k.patchAny([]string{"_proc_name", "_proc_best_name"}, kpiProcName)
	k.patchAny([]string{"_proc_selfname"}, kpiProcSelfName)
	k.patchAny([]string{"_proc_uniqueid"}, kpiProcUniqueID)
	k.patchAny([]string{"_cs_identity_get"}, kpiCSIdentityGet)
	k.patchAny([]string{"_cs_get_cdhash"}, kpiCSGetCDHash)
	k.patchAny([]string{"_proc_getcdhash"}, kpiProcGetCDHash)
	k.patchAny([]string{"_mach_vm_wire_level_monitor"}, kpiWireLevelMonitor)
	k.patchAny([]string{"_mach_vm_region"}, kpiMachVMRegion)
	k.patchAny([]string{"_proc_rele"}, kpiReturnZero)
	k.installCredKPIs()
	k.patchAny([]string{"_task_reference", "_task_reference_external"}, kpiTaskReference)
	k.patchAny([]string{"_task_deallocate", "_task_deallocate_external"}, kpiTaskDeallocate)
	k.patchAny([]string{"_task_id_token_port_name_to_task", "_task_id_token_port_name_to_task_external"}, kpiTaskOfTokenPort)
	k.patchAny([]string{"_copyin"}, kpiCopyin)
	k.patchAny([]string{"_copyout"}, kpiCopyout)
	k.patchAny([]string{"_vm_kernel_addrhide"}, kpiIdentityArg0)
	k.patchSymbol("_IOTaskHasEntitlement", kpiTaskHasEntitlement)
	k.patchAny([]string{"__ZN12IOUserClient21copyClientEntitlementEP4taskPKc"}, kpiCopyClientEntitlement)
	k.patchAny([]string{"__ZN12IOUserClient27copyPortNameForObjectInTaskEP4taskP8OSObjectPj"}, kpiCopyPortNameForObjectInTask)
	if fn, _ := k.makeSendRight(); fn != 0 {
		k.patchAddr(fn, "_iokit_make_send_right", kpiIOKitMakeSendRight)
	}
	k.patchAny([]string{
		"__ZN12IOUserClient27copyObjectForPortNameInTaskEP4taskjR11OSSharedPtrI8OSObjectE",
		"__ZN12IOUserClient27copyObjectForPortNameInTaskEP4taskjPP8OSObject",
	}, kpiCopyObjectForPortNameInTask)
	k.patchAny([]string{"__ZN12IOUserClient20exportObjectToClientEP4taskP8OSObjectPS3_"}, kpiExportObjectToClient)

	// ---- 5. IOKit Registry / Service / WorkLoop / Time / Logging / RPC ----
	k.patchAny([]string{"__ZN9IOService15registerServiceEj"}, kpiRegisterService)
	// limit(unmeasured): XNU terminatePhase1 copies termination notifiers for each inactive victim. Kernels without these symbols cannot report service removal to launchd.
	if k.symByName["_gIOTerminatedNotification"] != 0 {
		k.patchSymbol("__ZN9IOService13copyNotifiersEPK8OSSymboljj", kpiCopyNotifiers)
	}
	if !k.isIOS {
		if !k.patchSymbol("__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec", kpiWaitForService) {
			return fmt.Errorf("missing required KPI symbol __ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec")
		}
	} else {
		k.patchAny([]string{"__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec"}, kpiWaitForService)
	}
	k.patchAny([]string{"__ZN9IOService17addNeededResourceEPKc"}, kpiLockNoop)
	if err := k.installRPCKPITraps(); err != nil {
		return err
	}
	if !k.bootsIOKit() {
		k.patchAny([]string{"__ZN9IOService6PMinitEv", "__ZN9IOService6PMstopEv", "__ZN9IOService10joinPMtreeEPS_"}, kpiLockNoop)
	}
	// A kernel with names runs its own work loops, event sources and command gates, on threads
	// of the host's. limit(diverge): in one without, the calls a work loop's thread waits and is woken by are not found, and the host's stand-ins run a source's check in the calling thread. No iOS kernel tried has the sources' methods found either: a source is never run, and a command gate is not told its work loop, so its actions answer kIOReturnNotReady.
	if k.isIOS {
		k.patchAny([]string{"__ZN10IOWorkLoop8workLoopEv"}, kpiWorkLoopAlloc)
		k.patchAny([]string{"__ZN10IOWorkLoop14addEventSourceEP13IOEventSource", "__ZN10IOWorkLoop17removeEventSourceEP13IOEventSource"}, kpiWorkLoopEventSource)
		k.patchAny([]string{"__ZN10IOWorkLoop19signalWorkAvailableEv"}, kpiWorkLoopSignal)
		k.patchAny([]string{"__ZN13IOCommandGate11commandGateEP8OSObjectPFiS1_PvS2_S2_S2_E"}, kpiCommandGateAlloc)
		k.patchAny([]string{"__ZN13IOCommandGate4initEP8OSObjectPFiS1_PvS2_S2_S2_E"}, kpiCommandGateInit)
		k.patchAny([]string{"__ZN13IOCommandGate9runActionEPFiP8OSObjectPvS2_S2_S2_ES2_S2_S2_S2_"}, kpiCommandGateRunAction)
		k.patchAny([]string{"__ZN13IOCommandGate10runCommandEPvS0_S0_S0_"}, kpiCommandGateRunCommand)
	}
	if !k.bootsIOKit() {
		if fn := k.symByName["__ZNK11IOResources11getWorkLoopEv"]; fn != 0 {
			k.patchAddr(fn, "__ZNK11IOResources11getWorkLoopEv", kpiIOResourcesGetWorkLoop)
		}
		k.patchSymbol("__ZN9IOService15getPMRootDomainEv", kpiGetPMRootDomain)
		k.patchSymbol("__ZN9IOService11getPlatformEv", kpiGetPlatform)
		k.patchSymbol("_registerSleepWakeInterest", kpiRegisterSleepWakeInterest)
		k.patchSymbol("_registerPrioritySleepWakeInterest", kpiRegisterPrioritySleepWakeInterest)
	}
	k.patchAny([]string{"_mach_absolute_time", "_mach_continuous_time"}, kpiMachAbsoluteTime)
	k.patchAny([]string{"_clock_interval_to_deadline"}, kpiClockIntervalToDeadline)
	k.patchAny([]string{"_clock_get_uptime"}, kpiClockGetUptime)
	k.patchAny([]string{"_absolutetime_to_nanoseconds"}, kpiAbsolutetimeToNanoseconds)
	k.patchAny([]string{"_nanoseconds_to_absolutetime"}, kpiNanosecondsToAbsolutetime)
	k.patchAny([]string{"_nanotime_to_absolutetime"}, kpiNanotimeToAbsolutetime)
	k.patchAny([]string{"_clock_interval_to_absolutetime_interval"}, kpiClockIntervalToAbsolutetimeInterval)
	k.patchAny([]string{"_clock_absolutetime_interval_to_deadline"}, kpiClockAbsolutetimeIntervalToDeadline)
	k.patchAny([]string{"_absolutetime_to_microtime"}, kpiAbsolutetimeToMicrotime)
	k.patchAny([]string{"_clock_get_system_microtime"}, kpiClockGetSystemMicrotime)
	k.patchAny([]string{"_clock_get_system_nanotime"}, kpiClockGetSystemNanotime)
	k.patchAny([]string{"_clock_get_calendar_microtime"}, kpiClockGetCalendarMicrotime)
	k.patchAny([]string{"_microuptime"}, kpiMicroUptime)
	k.patchAny([]string{"_IOSleep"}, kpiIOSleep)
	k.patchAny([]string{"_IODelay"}, kpiLockNoop)
	k.patchAny([]string{"_OSSynchronizeIO", "_IOFlushProcessorCache"}, kpiLockNoop)
	if bootArgFn := k.symByName["_PE_parse_boot_argn"]; bootArgFn != 0 {
		for i := range 16 {
			pc := bootArgFn + uint64(i*4)
			w := k.origWord(pc)
			if w>>26 == 0x05 { // B PE_parse_boot_argn_internal (often immediately adjacent)
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := uint64(int64(pc) + int64(imm)*4)
				k.patchAddr(dst, "_PE_parse_boot_argn_internal", kpiReturnZero)
				break
			}
		}
	}
	k.patchAny([]string{"_PE_parse_boot_argn", "_PE_parse_boot_arg_str", "_PE_parse_boot_arg_uint64", "_PE_parse_boot_arg_int"}, kpiReturnZero)
	k.patchAny([]string{"_PE_i_can_has_debugger"}, kpiReturnZero)
	k.patchAny([]string{"_sysctl_register_oid", "_sysctl_unregister_oid"}, kpiLockNoop)
	k.patchAny([]string{"_sysctlbyname"}, kpiSysctlByName)
	k.patchSymbol("_IOSurface_warning_log", kpiLogNoop)
	k.patchAny([]string{"_IOLog", "_IOLogv", "_kprintf", "_printf", "__os_log_internal", "_kernel_debug", "_kernel_debug_filtered", "_kernel_debug_string"}, kpiLogNoop)
	k.patchAny([]string{"_kdebug_debugid_explicitly_enabled"}, kpiReturnZero)
	k.patchAny([]string{"__ZN12IOUserClient18clientHasPrivilegeEPvPKc"}, kpiClientHasPrivilege)
	k.patchAny([]string{"_thread_call_allocate", "_thread_call_allocate_with_priority", "_thread_call_allocate_with_options"}, kpiThreadCallAlloc)
	if k.threadCallsIdle = k.isIOS && (k.symByName["_mach_absolute_time"] == 0 || k.symByName["_clock_interval_to_deadline"] == 0); k.threadCallsIdle {
		// A kernelcache with no symbols in which the kernel's words for the time were not found:
		// run, IOSurface's thread call asks the kernelcache's own for it and enters itself
		// without end. It is taken and never run, which limits.md says.
		k.patchAny([]string{"_thread_call_free"}, kpiReturnOne)
		k.patchAny([]string{"_thread_call_enter", "_thread_call_enter1", "_thread_call_enter_delayed", "_thread_call_cancel", "_thread_call_cancel_wait"}, kpiReturnZero)
	} else {
		k.patchAny([]string{"_thread_call_free"}, kpiThreadCallFree)
		k.patchAny([]string{"_thread_call_enter", "_thread_call_enter1"}, kpiThreadCallEnter)
		k.patchAny([]string{"_thread_call_cancel", "_thread_call_cancel_wait"}, kpiThreadCallCancel)
		k.patchAny([]string{"_thread_call_enter_delayed"}, kpiThreadCallLater)
		// thread_call_enter_delayed and its kin (enter1_delayed, _with_leeway, which the kernel's
		// IOTimerEventSource calls and does not export) are thread_call_enter_delayed_internal.
		if internal := k.firstBranchTarget(k.symByName["_thread_call_enter_delayed"], 20); internal != 0 {
			k.patchAddr(internal, "_thread_call_enter_delayed_internal", kpiThreadCallLaterInternal)
		}
	}
	k.patchAny([]string{"_semaphore_create"}, kpiSemaphoreCreate)
	k.patchAny([]string{"_semaphore_destroy"}, kpiSemaphoreDestroy)
	k.patchAny([]string{"_semaphore_signal"}, kpiSemaphoreSignal)
	k.patchAny([]string{"_semaphore_signal_all"}, kpiSemaphoreSignalAll)
	k.patchAny([]string{"_semaphore_wait"}, kpiSemaphoreWait)
	k.patchAny([]string{"_semaphore_timedwait"}, kpiSemaphoreTimedWait)
	// kernel_thread_start is three instructions that go on to the one that takes four, which
	// is answered too: a caller may have been built to call it.
	if kts := k.symByName["_kernel_thread_start"]; kts != 0 {
		if ktsPrio := k.firstBranchTarget(kts, 3); ktsPrio != 0 {
			k.patchAddr(ktsPrio, "_kernel_thread_start_priority_internal", kpiKernelThreadStartPriority)
		}
	}
	k.patchSymbol("_kernel_thread_start_priority_internal", kpiKernelThreadStartPriority)
	k.patchSymbol("_kernel_thread_start", kpiKernelThreadStart)
	k.patchSymbol("_thread_terminate", kpiThreadTerminate)
	k.patchSymbol("_kernel_thread_start_priority", kpiKernelThreadStartPriority)
	k.patchAny([]string{"_thread_deallocate", "_thread_reference"}, kpiLockNoop)
	k.patchAny([]string{"_panic", "___stack_chk_fail", "___cxa_pure_virtual"}, kpiPanic)

	// Initialize synthetic thread->machine.CpuDatap dynamically by reading the LDR offset
	// right after `mrs x?, TPIDR_EL1` in _ml_at_interrupt_context (no hardcoded struct offset).
	if fn := k.symByName["_ml_at_interrupt_context"]; fn != 0 {
		for i := range 12 {
			pc := fn + uint64(i*4)
			w := k.origWord(pc)
			if w&0xFFFFFFE0 == 0xD538D080 { // MRS Xn, TPIDR_EL1
				rn := w & 0x1F
				next := k.origWord(pc + 4)
				if next&0xFFC00000 == 0xF9400000 && (next>>5)&0x1F == rn { // LDR Xt, [Xn, #imm12*8]
					off := uint64((next>>10)&0xFFF) * 8
					if k.u64(kextThreadAddr+off) == 0 {
						cpuData := k.mallocZero(pageSize)
						k.write(kextThreadAddr+off, le64(cpuData))
					}
					break
				}
			}
		}
	}

	if off := k.recountOffset(); off != 0 && k.u64(kextThreadAddr+off) == 0 {
		k.giveThreadRecount(kextThreadAddr)
	}

	// Initialize well-known kernel global variables if mapped.
	if addr, ok := k.symByName["_kernel_task"]; ok {
		k.write(addr, le64(kextTaskAddr))
	}
	if addr := k.symByName["_kernproc"]; addr != 0 && k.u64(addr) == 0 {
		k.write(addr, le64(k.mallocZero(0x40)))
	}
	if addr, ok := k.symByName["_kernel_map"]; ok && k.u64(addr) == 0 {
		k.write(addr, le64(k.mallocZero(256)))
	}
	if addr, ok := k.symByName["_page_size"]; ok {
		k.write(addr, le64(pageSize))
	}
	if addr, ok := k.symByName["_PAGE_SHIFT_CONST"]; ok {
		k.write(addr, le32(14))
	}
	if addr, ok := k.symByName["_page_shift"]; ok {
		k.write(addr, le32(14))
	}
	if addr, ok := k.symByName["_vm_kernel_page_size"]; ok {
		k.write(addr, le64(pageSize))
	}
	if addr, ok := k.symByName["_vm_kernel_page_shift"]; ok {
		k.write(addr, le32(14))
	}
	if addr, ok := k.symByName["_vm_kernel_page_mask"]; ok {
		k.write(addr, le64(pageSize-1))
	}
	if addr, ok := k.symByName["___stack_chk_guard"]; ok {
		k.write(addr, le64(0x5a17c0de5a17c000))
	}
	return nil
}

func (k *kextHost) patchAny(names []string, handler kextKPIHandler) {
	for _, n := range names {
		k.patchSymbol(n, handler)
	}
}

// ---- Booting libkern/IOKit ----

// initLibkernLocks runs the lock-initialization prefix of OSlibkernInit (every
// `bl lck_mtx_alloc_init` + store into sAllClassesLock/loadLock/sKextLock) without running
// into early-boot kernel_kmod_info / bootArgs pointers that only exist after mach_init.
func (k *kextHost) initLibkernLocks() {
	fn := k.symByName["_OSlibkernInit"]
	lckAlloc := k.symByName["_lck_mtx_alloc_init"]
	if fn == 0 || lckAlloc == 0 {
		return
	}
	var lastCall uint64
	for i := range 64 {
		pc := fn + uint64(i*4)
		w := k.u32(pc)
		if w>>26 == 0x25 { // BL
			imm := int32(w&0x03ffffff) << 6 >> 6
			dst := uint64(int64(pc) + int64(imm)*4)
			if dst == lckAlloc {
				lastCall = pc
			}
		}
	}
	if lastCall == 0 {
		return
	}
	// Find the store instruction (`str x0, [...]`) right after the last lck_mtx_alloc_init call.
	stopPC := lastCall + 12
	for off := uint64(4); off <= 24; off += 4 {
		w := k.u32(lastCall + off)
		if w&0xFFC0001F == 0xF9000000 { // STR X0, [Xn, #imm]
			stopPC = lastCall + off + 4
			break
		}
	}
	// Temporarily place a return trap at stopPC, run OSlibkernInit up to stopPC, then restore.
	saved := k.u32(stopPC)
	k.uc.memWrite(stopPC, le32(arm64BRK(kextKPIImm)))
	k.traps[stopPC] = &kextTrap{name: "_OSlibkernInit_locks_done", handler: func(k *kextHost) {
		k.earlyReturn = true
		k.setX(0, 0)
	}}
	k.call(fn)
	delete(k.traps, stopPC)
	k.uc.memWrite(stopPC, le32(saved))
}

// initStartupZones runs every zone_create_startup entry in com.apple.kernel's
// __BOOTDATA,__init_entry_set (detected structurally as any startup initializer that calls
// zone_create_ext), populating all static ZONE_DEFINE / ZONE_DEFINE_TYPE globals (such as
// OSSymbol's zone) without hardcoding any offsets.
func (k *kextHost) initStartupZones(kern *macho.File) {
	if k.internalZoneCreate == 0 {
		return
	}
	sec := kern.Section("__BOOTDATA", "__init_entry_set")
	if sec == nil {
		return
	}
	base := k.toEL0(sec.Addr)
	isZoneStartup := map[uint64]bool{}
	isZoneViewStartup := map[uint64]bool{}
	for off := uint64(0); off+24 <= sec.Size; off += 24 {
		subsys := k.u32(base + off)
		fn := k.u64(base + off + 8)
		arg := k.u64(base + off + 16)
		if fn == 0 || arg == 0 {
			continue
		}
		yes, seen := isZoneStartup[fn]
		if !seen {
			yes = k.firstBranchTarget(fn, 20) == k.internalZoneCreate
			isZoneStartup[fn] = yes
		}
		if yes {
			k.call(fn, arg)
			continue
		}
		// macOS 11/12 ZONE_VIEW_DEFINE entries (STARTUP_SUB_KALLOC == 8):
		// struct zone_view_startup_spec { struct zone_view *zv_view; kalloc_heap_t zv_heap; vm_size_t zv_size; }
		// Initialize zv_view->zv_zone to a synthetic zone carrying zv_size so zalloc_ext sees its exact size.
		if subsys == 8 {
			isZV, zvSeen := isZoneViewStartup[fn]
			if !zvSeen {
				// Detect zone_view_startup_init structurally: loads [x0, #0] and [x0, #0x10].
				hasLoad0, hasLoad10 := false, false
				for i := range 24 {
					pc := fn + uint64(i*4)
					if _, ok := k.mapped[pc/pageSize]; !ok {
						break
					}
					w := k.u32(pc)
					if w&0xFFFFFFE0 == 0xF9400000 { // LDR Xt, [X0, #0]
						hasLoad0 = true
					}
					if w&0xFFFFFFE0 == 0xF9400800 { // LDR Xt, [X0, #0x10]
						hasLoad10 = true
					}
				}
				isZV = hasLoad0 && hasLoad10
				isZoneViewStartup[fn] = isZV
			}
			if isZV && k.mapped[arg/pageSize] != 0 && k.mapped[(arg+23)/pageSize] != 0 {
				zvView := k.u64(arg)
				zvSize := k.u64(arg + 16)
				if zvView >= kextImageBase && zvSize > 0 && zvSize <= 1<<20 &&
					k.mapped[zvView/pageSize] != 0 && k.mapped[(zvView+7)/pageSize] != 0 && k.u64(zvView) == 0 {
					z := k.mallocZero(0x40)
					k.write(z, le64(z))
					k.zoneSizes[z] = zvSize
					k.write(zvView, le64(z))
				}
			}
		}
	}
}

// findPreIOServiceInit scans com.apple.kernel's __TEXT_EXEC.__text for the IOStartIOKit
// sequence `bl IORegistryEntry::initialize; ...; bl <pre>; bl IOService::initialize` and
// returns <pre> if present.
func (k *kextHost) findPreIOServiceInit(kern *macho.File) uint64 {
	regInit := k.symByName["__ZN15IORegistryEntry10initializeEv"]
	svcInit := k.symByName["__ZN9IOService10initializeEv"]
	if regInit == 0 || svcInit == 0 {
		return 0
	}
	sec := kern.Section("__TEXT_EXEC", "__text")
	if sec == nil {
		return 0
	}
	base := k.toEL0(sec.Addr)
	code := k.read(base, sec.Size)
	for off := uint64(0); off+16 <= sec.Size; off += 4 {
		w := le.Uint32(code[off:])
		if w>>26 != 0x25 { // BL
			continue
		}
		imm := int32(w&0x03ffffff) << 6 >> 6
		if uint64(int64(base+off)+int64(imm)*4) != regInit {
			continue
		}
		// Look ahead up to 6 instructions for BL svcInit, recording any intervening BL.
		var intervening uint64
		for j := uint64(1); j <= 6 && off+j*4+4 <= sec.Size; j++ {
			w2 := le.Uint32(code[off+j*4:])
			if w2>>26 != 0x25 {
				continue
			}
			imm2 := int32(w2&0x03ffffff) << 6 >> 6
			dst := uint64(int64(base+off+j*4) + int64(imm2)*4)
			if dst == svcInit {
				return intervening
			}
			intervening = dst
		}
	}
	return 0
}

func (k *kextHost) bootKernel(kern *macho.File) error {
	k.booting = true
	defer func() { k.booting = false }()

	preModLoad := k.symByName["__ZN11OSMetaClass10preModLoadEPKc"]
	postModLoad := k.symByName["__ZN11OSMetaClass11postModLoadEPv"]

	// Initialize static ZONE_DEFINE globals (OSSymbol, etc.) and OSMetaClass mutex globals.
	k.initStartupZones(kern)
	k.initKallocTypeViews(kern)
	k.initStartupHashes(kern)
	k.initMIG(kern)
	k.initLibkernLocks()
	if k.stripped != nil {
		k.stripped.initMACPolicies()
	}
	k.startCodeSigning(kern)

	loadModule := func(sub *macho.File, name string, afterInit func()) error {
		k.inited[name] = true
		var handle uint64
		if preModLoad != 0 {
			cs := k.allocCString(name)
			handle = k.call(preModLoad, cs)
			k.free(cs)
		}
		if err := k.runModInit(sub, name); err != nil {
			return err
		}
		if afterInit != nil {
			afterInit()
		}
		if postModLoad != 0 && handle != 0 {
			k.call(postModLoad, handle)
		}
		return nil
	}

	// Discover zone_enable_smr (called by OSSymbol's __mod_init_func right after OSMetaClass::OSMetaClass)
	// and dynamically derive struct smr::smr_pcpu offset from kernel references to OSSymbol's smr global.
	if osSymInit := k.findModInitForClass(kern, "OSSymbol"); osSymInit != 0 {
		metaCtor := k.symByName["__ZN11OSMetaClassC2EPKcPKS_j"]
		var regs [32]uint64
		for i := range 40 {
			pc := osSymInit + uint64(i*4)
			if _, ok := k.mapped[pc/pageSize]; !ok {
				break
			}
			w := k.origWord(pc)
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
			case w>>26 == 0x25: // BL
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := uint64(int64(pc) + int64(imm)*4)
				if dst != metaCtor && dst != k.symByName["__ZN11OSMetaClassC2EPKcPKS_jPP4zoneS1_19zone_create_flags_t"] {
					if regs[1] != 0 && k.smrPCPUOff == 0 {
						k.discoverSMRPCPUOff(kern, regs[1])
					}
					k.patchAddr(dst, "_zone_enable_smr_internal", kpiZoneEnableSMR)
				}
			}
		}
	}

	// Discover OSKext::lookupKextWithIdentifier called by OSMetaClass::postModLoad right
	// after OSSymbol::withCStringNoCopy, and return a synthetic OSKext stub so postModLoad
	// registers all classes into sAllClassesDict without needing full OSKext boot machinery.
	if postModLoad != 0 {
		symNoCopy := k.symByName["__ZN8OSSymbol17withCStringNoCopyEPKc"]
		seenSym := false
		for i := range 256 {
			pc := postModLoad + uint64(i*4)
			w := k.origWord(pc)
			if w>>26 == 0x25 { // BL
				imm := int32(w&0x03ffffff) << 6 >> 6
				dst := uint64(int64(pc) + int64(imm)*4)
				if dst == symNoCopy {
					seenSym = true
				} else if seenSym {
					// Allocate a synthetic OSKext object with a uniform vtable returning 0
					// (kOSReturnSuccess) for addClass/release without hardcoding any vtable slot.
					retZeroStub := k.allocStub("_OSKext_stub_method", kpiReturnZero)
					vtable := k.malloc(256 * 8)
					vbuf := make([]byte, 256*8)
					for slot := range 256 {
						le.PutUint64(vbuf[slot*8:], retZeroStub)
					}
					k.write(vtable, vbuf)
					k.fakeKext = k.mallocZero(64)
					k.write(k.fakeKext, le64(vtable))
					k.patchAddr(dst, "_OSKext_lookupKextWithIdentifier_internal", kpiLookupFakeKext)
					break
				}
			}
		}
	}

	// 1. Run com.apple.kernel static C++ constructors (__DATA_CONST,__mod_init_func) and core
	//    libkern/IOKit class initializers in XNU boot order (IOStartIOKit.cpp).
	if err := loadModule(kern, "__kernel__", func() {
		for _, name := range []string{
			"__ZN9OSBoolean10initializeEv",
			"__ZN8OSSymbol10initializeEv",
		} {
			if fn, ok := k.symByName[name]; ok {
				k.call(fn)
			}
		}
	}); err != nil {
		return err
	}
	// iokit_post_constructor_init, whole, where it is found and the kernel boots IOKit itself;
	// otherwise the parts of it the host knows by name, and IOPlatformActionsInitialize, which it
	// calls (the queues IOService::terminate takes a service's platform actions off): after
	// them, once the registry's initialize has made OSSymbol's pool ready for the symbols it makes.
	postInit, regInitAt := uint64(0), uint64(0)
	if !k.isIOS {
		postInit, regInitAt = k.findPostConstructorInit(kern)
	}
	if k.bootsIOKit() {
		k.handOverDeviceTree(kern)
	}
	if postInit != 0 && k.bootsIOKit() {
		k.call(postInit)
	}
	actionsInit := uint64(0)
	if postInit != 0 && !k.bootsIOKit() {
		actionsInit = k.platformActionsInit(postInit, regInitAt)
		postInit = 0
	}
	registryRoot := uint64(0)
	for _, name := range []string{
		"__ZN15IORegistryEntry10initializeEv",
		"__ZN9IOService10initializeEv",
		"__ZN12IOUserClient10initializeEv",
	} {
		if postInit != 0 {
			break
		}
		if name == "__ZN9IOService10initializeEv" {
			// On macOS 15+/iOS 18+, IOStartIOKit runs an internal IOKit init between
			// IORegistryEntry::initialize and IOService::initialize (setting up the lock
			// used by IOService::initialize's tail call). Discover and run it structurally.
			if pre := k.findPreIOServiceInit(kern); pre != 0 {
				k.call(pre)
			}
		}
		if name == "__ZN12IOUserClient10initializeEv" {
			// OSKext::initialize, which iokit_post_constructor_init runs between them.
			if k.bootsIOKit() {
				if fn := k.findOSKextInitialize(kern); fn != 0 {
					k.call(fn)
				}
			} else if k.symByName["_registerPrioritySleepWakeInterest"] != 0 || k.symByName["_registerSleepWakeInterest"] != 0 {
				if fn := k.findOSKextInitialize(kern); fn != 0 {
					k.initKextCollections(fn)
				}
			}
		}
		var initRet uint64
		if fn, ok := k.symByName[name]; ok {
			initRet = k.call(fn)
		}
		if name == "__ZN15IORegistryEntry10initializeEv" {
			registryRoot = initRet
		}
	}
	if actionsInit != 0 {
		k.call(actionsInit)
	}
	if !k.bootsIOKit() {
		if base := k.loadDeviceTree(false); base != 0 {
			if k.call(k.symByName["__Z17IODeviceTreeAllocPv"], base) == 0 {
				stopKind(StopUnimplemented, "kext host: IODeviceTreeAlloc failed to build the firmware tree")
			}
		} else {
			k.makeDTPlane(registryRoot)
		}
	}

	// InitIOKit: interruptAccountingInit (which has no name the kernel exports: the function
	// that reads the interrupt_accounting boot argument), the list of interrupt event sources'
	// statistics and its lock, then the device tree, and the platform expert's device made of it.
	if k.bootsIOKit() {
		fn := k.functionNaming(kern, "interrupt_accounting")
		if fn == 0 {
			stopKind(StopUnimplemented, "kext host: InitIOKit's interruptAccountingInit, which reads the interrupt_accounting boot argument, was not found in the kernel")
		}
		k.call(fn)
	}
	if k.bootsIOKit() && !k.makeRootNub() {
		stopKind(StopUnimplemented, "kext host: the kernel builds its device tree with IODeviceTreeAlloc, and where it keeps the tree (SecureDTInit's globals) or IOPlatformExpertDevice::init was not found in it")
	}
	if k.rootNub != 0 {
		k.attachDevices()
		k.startIOKitMatching(kern)
	}
	k.initLockdownMode(kern)
	k.inited["com.apple.kernel"] = true
	return nil
}

// initLockdownMode runs lockdown_mode_init, the STARTUP function that reads from NVRAM whether
// the device is in Lockdown Mode (it names the variable): get_lockdown_mode_state, which AMFI
// asks as it starts, waits until it has (xnu bsd/kern/lockdown_mode.c).
func (k *kextHost) initLockdownMode(kern *macho.File) {
	sec := kern.Section("__BOOTDATA", "__init_entry_set")
	if sec == nil {
		return
	}
	names := k.functionsNaming(kern, "40A0DDD2-77F8-4392-B4A3-1E7304206516:ldm", 8)
	base := k.toEL0(sec.Addr)
	for off := uint64(0); off+24 <= sec.Size; off += 24 {
		fn := k.u64(base + off + 8)
		if slices.Contains(names, fn) || slices.Contains(names, fn+4) { // after its bti c
			k.call(fn, k.u64(base+off+16))
			return
		}
	}
}

// initMIG runs mig_init, the STARTUP function that makes the kernel's table of its own Mach
// routines and counts them (mach_kobj_count), which mac_policy_register checks a policy's view of
// them against: a policy registered without it panics, "invalid # of mach kobject routines from
// xnu" (xprotectd's start loads one). It is found by what it prints (xnu
// osfmk/kern/ipc_kobject.c).
func (k *kextHost) initMIG(kern *macho.File) {
	sec := kern.Section("__BOOTDATA", "__init_entry_set")
	if sec == nil {
		return
	}
	names := k.functionsNaming(kern, "mig_table_max_displ = %d mach_kobj_count = %d\n", 1)
	base := k.toEL0(sec.Addr)
	for off := uint64(0); off+24 <= sec.Size; off += 24 {
		// The entry is of mig_init itself, at its bti c where it has one, which its name is
		// found after: the function before it may end right there and have an entry too.
		if fn := k.u64(base + off + 8); slices.Contains(names, k.afterBTI(fn)) {
			k.call(fn, k.u64(base+off+16))
			return
		}
	}
}

// findModInitForClass scans sub's __DATA_CONST,__mod_init_func for the constructor that
// references the exact C string className (via ADRP+ADD into __cstring).
func (k *kextHost) findModInitForClass(sub *macho.File, className string) uint64 {
	sec := sub.Section("__DATA_CONST", "__mod_init_func")
	if sec == nil {
		return 0
	}
	base := k.toEL0(sec.Addr)
	count := sec.Size / 8
	for i := range count {
		fn := k.u64(base + i*8)
		if fn == 0 {
			continue
		}
		// Decode ADRP+ADD pairs in the first 24 instructions to find string arguments.
		var regs [32]uint64
		for j := range 24 {
			pc := fn + uint64(j*4)
			if _, ok := k.mapped[pc/pageSize]; !ok {
				break
			}
			w := k.u32(pc)
			rd := w & 0x1F
			if w&0x9F000000 == 0x90000000 { // ADRP
				immlo := uint64((w >> 29) & 3)
				immhi := uint64((w >> 5) & 0x7FFFF)
				imm := int64((immhi<<2)|immlo) << 43 >> 43
				regs[rd] = (pc &^ 0xFFF) + uint64(imm<<12)
			} else if w&0xFFC00000 == 0x91000000 { // ADD imm12
				rn := (w >> 5) & 0x1F
				imm12 := uint64((w >> 10) & 0xFFF)
				addr := regs[rn] + imm12
				regs[rd] = addr
				if _, ok := k.mapped[addr/pageSize]; ok && k.cstr(addr) == className {
					return fn
				}
			}
		}
	}
	return 0
}

func (k *kextHost) runModInit(sub *macho.File, label string) error {
	sec := sub.Section("__DATA_CONST", "__mod_init_func")
	if sec == nil {
		return nil
	}
	base := k.toEL0(sec.Addr)
	count := sec.Size / 8
	for i := range count {
		fn := k.u64(base + i*8)
		if fn == 0 {
			continue
		}
		k.call(fn)
	}
	return nil
}

// ---- High-level IOKit bridge into live kext IOService / IOUserClient instances ----

func (k *kextHost) metaName(meta uint64) string {
	if meta == 0 {
		return ""
	}
	if mc := k.metaByAddr[meta]; mc != nil && mc.name != "" {
		return mc.name
	}
	if getName := k.symByName["__ZNK11OSMetaClass12getClassNameEv"]; getName != 0 {
		if cs := k.call(getName, meta); cs != 0 {
			return k.cstr(cs)
		}
	}
	return ""
}

func (k *kextHost) superMeta(meta uint64) uint64 {
	if meta == 0 {
		return 0
	}
	if mc := k.metaByAddr[meta]; mc != nil && mc.superAddr != 0 {
		return mc.superAddr
	}
	if getSuper := k.symByName["__ZNK11OSMetaClass13getSuperClassEv"]; getSuper != 0 {
		return k.call(getSuper, meta)
	}
	return 0
}

func (k *kextHost) metaClassNamed(className string) uint64 {
	if mc := k.metaClasses[className]; mc != nil && mc.metaAddr != 0 {
		return mc.metaAddr
	}
	if ma, ok := k.metaAlloc[className]; ok && ma.metaAddr != 0 {
		return ma.metaAddr
	}
	getMeta := k.symByName["__ZN11OSMetaClass20getMetaClassWithNameEPK8OSSymbol"]
	symNoCopy := k.symByName["__ZN8OSSymbol17withCStringNoCopyEPKc"]
	if getMeta == 0 || symNoCopy == 0 {
		return 0
	}
	cs := k.allocCString(className)
	sym := k.call(symNoCopy, cs)
	if sym == 0 {
		k.free(cs)
		return 0
	}
	meta := k.call(getMeta, sym)
	k.releaseOSObject(sym)
	k.free(cs)
	return meta
}

func (k *kextHost) superClassOf(className string) string {
	meta := k.metaClassNamed(className)
	if meta == 0 {
		return ""
	}
	return k.metaName(k.superMeta(meta))
}

func (k *kextHost) isSubclassOf(obj uint64, className string) bool {
	if obj == 0 {
		return false
	}
	getMeta := k.virtualMethod(obj, "__ZTV8OSObject", "__ZNK8OSObject12getMetaClassEv")
	if getMeta == 0 {
		return false
	}
	meta := k.call(getMeta, obj)
	for range 32 {
		if meta == 0 {
			return false
		}
		if k.metaName(meta) == className {
			return true
		}
		meta = k.superMeta(meta)
	}
	return false
}

// objectClassName returns the OSMetaClass name of a live kext OSObject*, or "" if unavailable.
func (k *kextHost) objectClassName(obj uint64) string {
	if k == nil || obj == 0 {
		return ""
	}
	getMeta := k.virtualMethod(obj, "__ZTV8OSObject", "__ZNK8OSObject12getMetaClassEv")
	if getMeta == 0 {
		return ""
	}
	return k.metaName(k.call(getMeta, obj))
}

// locationInPlane is is_io_registry_entry_get_location_in_plane: the entry's own location
// (IORegistryEntry::getLocation) in the plane named, or in none for no name, or
// kIOReturnNotFound where it has none. Of an entry that is no kext's, or of a kernel whose
// getPlane or getLocation is not among its symbols, it is not answered.
func (s kextService) locationInPlane(p *Process, planeName string) (migReply, bool) {
	if s.k == nil || s.obj == 0 {
		return migReply{}, false
	}
	getPlane := s.k.symByName["__ZN15IORegistryEntry8getPlaneEPKc"]
	getLocation := s.k.virtualMethod(s.obj, "__ZTV15IORegistryEntry", "__ZNK15IORegistryEntry11getLocationEPK15IORegistryPlane")
	if getPlane == 0 || getLocation == 0 {
		return migReply{}, false
	}
	defer s.k.callingAs(p)()
	plane := uint64(0)
	if planeName != "" {
		cs := s.k.allocCString(planeName)
		plane = s.k.call(getPlane, cs)
		s.k.free(cs)
	}
	at := s.k.call(getLocation, s.obj, plane)
	if at == 0 {
		return migCode(ioReturnNotFound), true
	}
	return migName(s.k.cstr(at)), true
}

// objectEntryName returns the IORegistryEntry name of a live IOService/IORegistryEntry*, or "".
func (k *kextHost) objectEntryName(obj uint64) string {
	if k == nil || obj == 0 {
		return ""
	}
	getName := k.virtualMethod(obj, "__ZTV15IORegistryEntry", "__ZNK15IORegistryEntry7getNameEPK15IORegistryPlane")
	if getName == 0 {
		return ""
	}
	if cs := k.call(getName, obj, 0); cs != 0 {
		return k.cstr(cs)
	}
	return ""
}

// vtableSlotCount returns the number of slots (including metadata words 0..1) in a vtable,
// stopping at the first null word (end of table / next table's offset-to-top).
func (k *kextHost) vtableSlotCount(baseVtableSym string) uint64 {
	vt := k.symByName[baseVtableSym]
	if vt == 0 {
		return 0
	}
	for slot := uint64(2); ; slot++ {
		addr := vt + slot*8
		if _, ok := k.mapped[addr/pageSize]; !ok || k.mapped[(addr+7)/pageSize] == 0 {
			return 0
		}
		if k.u64(addr) == 0 {
			return slot
		}
	}
}

// userClient2022ExtMethod checks whether client is an IOUserClient2022 subclass and resolves its
// 3-arg externalMethod(uint32_t, IOExternalMethodArgumentsOpaque*) virtual entry point.
func (k *kextHost) userClient2022ExtMethod(client uint64) (uint64, bool) {
	is2022 := k.isSubclassOf(client, "IOUserClient2022")
	if !is2022 {
		uc22Compat := k.symByName["__ZN16IOUserClient202214externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv"]
		if uc22Compat != 0 {
			if slotFn := k.virtualMethod(client, "__ZTV12IOUserClient", "__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv"); slotFn == uc22Compat {
				is2022 = true
			}
		}
	}
	if !is2022 {
		return 0, false
	}
	if fn := k.virtualMethod(client, "__ZTV16IOUserClient2022", "__ZN16IOUserClient202214externalMethodEjP31IOExternalMethodArgumentsOpaque"); fn != 0 {
		return fn, true
	}
	// On macOS 13+, IOUserClient2022 introduces pure-virtual externalMethod(uint32_t, IOExternalMethodArgumentsOpaque*)
	// at the slot immediately following IOUserClient's vtable end.
	if ucSlots := k.vtableSlotCount("__ZTV12IOUserClient"); ucSlots != 0 && k.mapped[client/pageSize] != 0 && k.mapped[(client+7)/pageSize] != 0 {
		if vptr := k.u64(client); vptr >= 16 {
			addr := vptr - 16 + ucSlots*8
			if k.mapped[addr/pageSize] != 0 && k.mapped[(addr+7)/pageSize] != 0 {
				if fn := k.u64(addr); fn != 0 {
					return fn, true
				}
			}
		}
	}
	return 0, true
}

// openService opens a new IOUserClient on serviceObj for guest process p.
func (k *kextHost) openService(p *Process, serviceObj uint64, kind uint32) (uint64, uint32) {
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()

	task := k.taskFor(p)
	outPtr := k.mallocZero(8)
	defer k.free(outPtr)

	newUC5 := k.virtualMethod(serviceObj, "__ZTV9IOService", "__ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient")
	newUC4 := k.virtualMethod(serviceObj, "__ZTV9IOService", "__ZN9IOService13newUserClientEP4taskPvjPP12IOUserClient")
	baseUC5 := k.symByName["__ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient"]
	baseUC4 := k.symByName["__ZN9IOService13newUserClientEP4taskPvjPP12IOUserClient"]

	var ret uint32
	switch {
	case newUC5 != 0 && newUC5 != baseUC5:
		ret = uint32(k.call(newUC5, serviceObj, task, task, uint64(kind), 0, outPtr))
	case newUC4 != 0 && newUC4 != baseUC4:
		ret = uint32(k.call(newUC4, serviceObj, task, task, uint64(kind), outPtr))
	case newUC5 != 0:
		ret = uint32(k.call(newUC5, serviceObj, task, task, uint64(kind), 0, outPtr))
	case baseUC5 != 0:
		ret = uint32(k.call(baseUC5, serviceObj, task, task, uint64(kind), 0, outPtr))
	case newUC4 != 0:
		ret = uint32(k.call(newUC4, serviceObj, task, task, uint64(kind), outPtr))
	case baseUC4 != 0:
		ret = uint32(k.call(baseUC4, serviceObj, task, task, uint64(kind), outPtr))
	default:
		stopf("kext host: missing IOService::newUserClient symbol")
	}
	if ret != 0 {
		return 0, ret
	}
	client := k.u64(outPtr)
	if client == 0 {
		return 0, ioReturnNoResources
	}
	return client, 0
}

// callUserClient invokes externalMethod on a live IOUserClient* for guest process p.
func (k *kextHost) callUserClient(p *Process, client uint64, call Call) Result {
	res, _ := k.callUserClientExt(p, client, call, false, nil)
	return res
}

// ioAsync is what an asynchronous call (io_connect_async_method) gives a driver beyond a method's
// arguments: the port to wake when the work is done, none if the caller named none, and the
// caller's reference to send back with it.
type ioAsync struct {
	wake *port
	ref  []uint64
}

func (k *kextHost) callUserClientExt(p *Process, client uint64, call Call, varOutput bool, async *ioAsync) (Result, []byte) {
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()

	argsAddr := k.mallocZero(ioExternalMethodArgsSize)
	defer k.free(argsAddr)

	var scalarInAddr, structInAddr, scalarOutAddr, structOutAddr, varOutPtrAddr uint64
	if len(call.Scalars) > 0 {
		scalarInAddr = k.malloc(uint64(len(call.Scalars) * 8))
		defer k.free(scalarInAddr)
		k.write(scalarInAddr, le64(call.Scalars...))
	}
	if len(call.Input) > 0 {
		structInAddr = k.malloc(uint64(len(call.Input)))
		defer k.free(structInAddr)
		k.write(structInAddr, call.Input)
	}
	if call.MaxScalars > 0 {
		scalarOutAddr = k.mallocZero(uint64(call.MaxScalars * 8))
		defer k.free(scalarOutAddr)
	}
	if call.MaxOutput > 0 {
		structOutAddr = k.mallocZero(uint64(call.MaxOutput))
		defer k.free(structOutAddr)
	}
	if varOutput {
		varOutPtrAddr = k.mallocZero(8)
		defer k.free(varOutPtrAddr)
	}

	// Populate struct IOExternalMethodArguments (Kernel.framework/IOKit/IOUserClient.h).
	k.write(argsAddr+0x00, le32(ioExternalMethodArgsVersion))
	k.write(argsAddr+0x04, le32(call.Selector))
	k.write(argsAddr+0x20, le64(scalarInAddr))
	k.write(argsAddr+0x28, le32(uint32(len(call.Scalars))))
	k.write(argsAddr+0x30, le64(structInAddr))
	k.write(argsAddr+0x38, le32(uint32(len(call.Input))))
	k.write(argsAddr+0x48, le64(scalarOutAddr))
	k.write(argsAddr+0x50, le32(uint32(call.MaxScalars)))
	k.write(argsAddr+0x58, le64(structOutAddr))
	k.write(argsAddr+0x60, le32(uint32(call.MaxOutput)))
	if varOutPtrAddr != 0 {
		k.write(argsAddr+0x78, le64(varOutPtrAddr))
	}
	// An asynchronous call's reference is the kernel's own io_async_ref64_t: the caller's words,
	// the first of them replaced by the wake port, as the kernel's port marked as a 64-bit
	// task's (kIOUCAsync64Flag), which every task here is (is_io_connect_async_method). The
	// right made for the kernel is the driver's when the method succeeds; when it fails the
	// request is destroyed, and the right with it.
	var wakeIPC uint64
	if async != nil {
		if async.wake != nil {
			if wakeIPC = k.sendRightFor(async.wake); wakeIPC != 0 {
				async.wake.made++
			}
		}
		const async64 = 1
		ref := make([]uint64, ioAsyncRefMax)
		copy(ref, async.ref)
		ref[0] = wakeIPC | async64
		refAddr := k.mallocZero(ioAsyncRefMax * 8)
		defer k.free(refAddr)
		k.write(refAddr, le64(ref...))
		k.write(argsAddr+0x08, le64(wakeIPC, refAddr))
		k.write(argsAddr+0x18, le32(uint32(len(async.ref))))
	}

	// Dispatch via the client's real externalMethod: IOUserClient2022 opaque-args signature for
	// IOUserClient2022 subclasses (macOS 13+/iOS 16+), or virtual IOUserClient::externalMethod for
	// classic IOUserClient subclasses.
	var code uint32
	if ext2022, is2022 := k.userClient2022ExtMethod(client); is2022 {
		if ext2022 == 0 {
			stopf("kext host: missing IOUserClient2022::externalMethod symbol")
		}
		code = uint32(k.call(ext2022, client, uint64(call.Selector), argsAddr))
	} else {
		extMethod := k.virtualMethod(client, "__ZTV12IOUserClient", "__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv")
		if extMethod == 0 {
			extMethod = k.symByName["__ZN12IOUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv"]
		}
		if extMethod == 0 {
			stopf("kext host: missing IOUserClient::externalMethod symbol")
		}
		code = uint32(k.call(extMethod, client, uint64(call.Selector), argsAddr, 0, 0, 0))
	}
	if code != 0 {
		if wakeIPC != 0 {
			k.releaseSendRight(wakeIPC)
		}
		return Result{Code: code}, nil
	}

	outScalarCount := k.u32(argsAddr + 0x50)
	outStructSize := k.u32(argsAddr + 0x60)
	if int(outScalarCount) > call.MaxScalars || int(outStructSize) > call.MaxOutput {
		stopf("kext method %d wrote %d scalars and %d bytes, exceeding caller buffers (%d and %d)",
			call.Selector, outScalarCount, outStructSize, call.MaxScalars, call.MaxOutput)
	}
	var res Result
	if outScalarCount > 0 && scalarOutAddr != 0 {
		raw := k.read(scalarOutAddr, uint64(outScalarCount)*8)
		res.Scalars = make([]uint64, outScalarCount)
		for i := range int(outScalarCount) {
			res.Scalars[i] = le.Uint64(raw[i*8:])
		}
	}
	var varBytes []byte
	if varOutPtrAddr != 0 {
		if varObj := k.u64(varOutPtrAddr); varObj != 0 {
			switch {
			case k.memDescs[varObj] != nil:
				md := k.memDescs[varObj]
				if md.shared != nil && md.size > 0 {
					dataLen := uint64(len(md.shared.data))
					if md.subOffset <= dataLen && md.size <= dataLen-md.subOffset {
						varBytes = append([]byte(nil), md.shared.data[md.subOffset:md.subOffset+md.size]...)
					}
				} else if md.kextAddr != 0 && md.size > 0 {
					varBytes = k.read(md.kextAddr, md.size)
				}
			case k.objectClassName(varObj) == "OSSerialize":
				if serText, serLen := k.symByName["__ZNK11OSSerialize4textEv"], k.symByName["__ZNK11OSSerialize9getLengthEv"]; serText != 0 && serLen != 0 {
					if n := k.call(serLen, varObj); n > 0 {
						if ptr := k.call(serText, varObj); ptr != 0 {
							varBytes = k.read(ptr, n)
						}
					}
				}
			default:
				if getBytes, getLen := k.symByName["__ZNK6OSData14getBytesNoCopyEv"], k.symByName["__ZNK6OSData9getLengthEv"]; getBytes != 0 && getLen != 0 {
					if n := k.call(getLen, varObj); n > 0 {
						if ptr := k.call(getBytes, varObj); ptr != 0 {
							varBytes = k.read(ptr, n)
						}
					}
				}
			}
			k.releaseOSObject(varObj)
		}
	}
	if len(varBytes) == 0 && outStructSize > 0 && structOutAddr != 0 {
		res.Output = k.read(structOutAddr, uint64(outStructSize))
	}
	return res, varBytes
}

func (k *kextHost) closeUserClient(p *Process, client uint64) {
	if k == nil || k.uc == nil || client == 0 {
		return
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	fn := k.virtualMethod(client, "__ZTV12IOUserClient", "__ZN12IOUserClient11clientCloseEv")
	if fn == 0 {
		fn = k.symByName["__ZN12IOUserClient11clientCloseEv"]
	}
	if fn != 0 {
		k.call(fn, client)
	}
	k.releaseOSObject(client)
}

func (k *kextHost) releaseOSObject(obj uint64) {
	if k == nil || k.uc == nil || obj == 0 {
		return
	}
	if fn, ok := k.symByName["__ZNK8OSObject7releaseEv"]; ok {
		k.call(fn, obj)
	}
}

func (k *kextHost) retainOSObject(obj uint64) {
	if k == nil || k.uc == nil || obj == 0 {
		return
	}
	if fn, ok := k.symByName["__ZNK8OSObject6retainEv"]; ok {
		k.call(fn, obj)
	}
}

// ---- KPI Handler Implementations ----

func kpiReturnZero(k *kextHost) { k.setX(0, 0) }

func kpiMemMapTaggedRelease(k *kextHost) {
	if osTR := k.symByName["__ZNK8OSObject13taggedReleaseEPKv"]; osTR != 0 {
		k.setX(0, k.call(osTR, k.x(0), k.x(1)))
	}
}

func kpiCurrentTaskRO(k *kextHost) {
	p := k.currentProcess()
	k.write(k.taskROBuf, le64(k.taskFor(p), k.bsdProcFor(p)))
	k.setX(0, k.taskROBuf)
}

func kpiLookupFakeKext(k *kextHost) { k.setX(0, k.fakeKext) }

func kpiOSLogStripped(k *kextHost) {
	if k.auditHits != nil {
		fmt.Fprintf(os.Stderr, "  kext os_log: %q\n", k.cstr(k.x(3)))
	}
	k.setX(0, 0)
}
func kpiReturnOne(k *kextHost)        { k.setX(0, 1) }
func kpiReturnNotWaiting(k *kextHost) { k.setX(0, kernNotWaiting) } // KERN_NOT_WAITING
func kpiReturnMinusOne(k *kextHost)   { k.setX(0, ^uint64(0)) }
func kpiLockNoop(k *kextHost)         { k.setX(0, 0) }
func kpiIdentityArg0(k *kextHost)     { /* x0 already set */ }

func kpiMalloc(k *kextHost)     { k.setX(0, k.malloc(k.x(0))) }
func kpiMallocZero(k *kextHost) { k.setX(0, k.mallocZero(k.x(0))) }

func kpiMallocAligned(k *kextHost) {
	// IOMallocAligned(vm_size_t size, vm_size_t alignment)
	k.setX(0, k.mallocAlignedZero(k.x(0), k.x(1)))
}

func kallocSignature(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// discoverKallocTypeSizeOff dynamically derives the byte offset of kt_size inside
// struct kalloc_type_view from the binary's own __DATA_CONST,__kalloc_type entries
// (where each entry carries a "site." name pointer and a digit-only kt_signature string whose
// length * 8 equals kt_size in bytes).
func (k *kextHost) discoverKallocTypeSizeOff(subs ...*macho.File) {
	for _, sub := range subs {
		if sub == nil {
			continue
		}
		sec := sub.Section("__DATA_CONST", "__kalloc_type")
		if sec == nil || sec.Size < 0x80 {
			continue
		}
		base := k.toEL0(sec.Addr)
		// Locate first two "site." pointers to derive the exact struct stride.
		var siteOffs []uint64
		for off := uint64(0); off+8 <= min(sec.Size, 0x200); off += 8 {
			if _, ok := k.mapped[(base+off)/pageSize]; !ok {
				break
			}
			ptr := k.u64(base + off)
			if ptr >= kextImageBase {
				if _, ok := k.mapped[ptr/pageSize]; ok && strings.HasPrefix(k.cstr(ptr), "site.") {
					siteOffs = append(siteOffs, off)
					if len(siteOffs) == 2 {
						break
					}
				}
			}
		}
		if len(siteOffs) < 2 {
			continue
		}
		stride := siteOffs[1] - siteOffs[0]
		if stride < 0x20 || stride > 0x100 || stride%8 != 0 {
			continue
		}
		// Find the kt_signature pointer field and vote on the 4-byte kt_size offset across entries.
		votes := map[uint64]int{}
		maxEntries := min(sec.Size/stride, 32)
		for idx := range maxEntries {
			entry := base + idx*stride
			if _, ok := k.mapped[entry/pageSize]; !ok || k.mapped[(entry+stride-1)/pageSize] == 0 {
				break
			}
			var sigLen uint64
			var sigOff uint64
			for f := uint64(0); f+8 <= stride; f += 8 {
				ptr := k.u64(entry + f)
				if ptr >= kextImageBase {
					if _, ok := k.mapped[ptr/pageSize]; ok {
						if s := k.cstr(ptr); kallocSignature(s) {
							sigLen = uint64(len(s))
							sigOff = f
							break
						}
					}
				}
			}
			if sigLen == 0 {
				continue
			}
			want := sigLen * 8
			for f := sigOff + 8; f+4 <= stride; f += 4 {
				if uint64(k.u32(entry+f))&0xFFFFFF == want {
					votes[f]++
				}
			}
		}
		var bestOff uint64
		bestVotes := 0
		for off, v := range votes {
			if v > bestVotes || (v == bestVotes && off < bestOff) {
				bestVotes = v
				bestOff = off
			}
		}
		if bestOff != 0 && bestVotes >= 2 {
			k.ktSizeOff = bestOff
			k.ktStride = stride
			return
		}
	}
}

// XNU kalloc_type_assign_zone_fixed puts views of the same size class,
// signature and type name together. Keep other views separate, even when
// they have the same size. Unidentified views keep their own zone.
// limit(source-only): Typed zone sharing follows XNU for identical types. Placement of different types across randomized buckets is not modeled or measured.
type kallocTypeKey struct {
	name, signature string
	size            uint64
}

func (k *kextHost) fixedTypeZone(view, size uint64, zones map[kallocTypeKey]uint64) uint64 {
	key := kallocTypeKey{size: size}
	for f := uint64(0); f+8 <= k.ktSizeOff; f += 8 {
		ptr := k.u64(view + f)
		if ptr < kextImageBase || !k.mappedRange(ptr, 1) {
			continue
		}
		s := k.cstr(ptr)
		switch {
		case strings.HasPrefix(s, "site."):
			key.name = s
		case kallocSignature(s) && uint64(len(s))*8 == size:
			key.signature = s
		}
	}
	if z := zones[key]; z != 0 {
		return z
	}
	z := k.mallocZero(0x40)
	k.write(z, le64(z))
	k.zoneSizes[z] = size
	if key.name != "" && key.signature != "" {
		zones[key] = z
	}
	return z
}

// initKallocTypeViews gives each of the kernel's own kalloc_type views (its
// __DATA_CONST,__kalloc_type entries, each beginning with its zone view, whose first field is
// the zone) a zone of the view's size, as kalloc_type_view_init does at boot: the kernel inlines
// kalloc_type as zalloc_ext on the view's zone.
func (k *kextHost) initKallocTypeViews(kern *macho.File) {
	sec := kern.Section("__DATA_CONST", "__kalloc_type")
	if sec == nil || k.ktStride == 0 || k.ktSizeOff == 0 {
		return
	}
	zones := make(map[kallocTypeKey]uint64)
	base := k.toEL0(sec.Addr)
	for off := uint64(0); off+k.ktStride <= sec.Size; off += k.ktStride {
		view := base + off
		size := uint64(k.u32(view+k.ktSizeOff)) & 0xFFFFFF
		if size == 0 || k.u64(view) != 0 {
			continue
		}
		k.write(view, le64(k.fixedTypeZone(view, size, zones)))
		// Its zone_view's zv_stats, the zone's statistics, per CPU (kalloc_type_assign_zone_fixed),
		// which an allocation inlined from the view reads: the kexts run on one CPU, whose
		// statistics are the first page. The kernel has no early zone here, so the view allocates
		// from its assigned zone from the first (zs_alloc_not_early, struct zone_stats in
		// osfmk/kern/zalloc_internal.h, set for every CPU as kalloc_type_assign_zone_fixed does
		// when there is no early zone).
		if k.u64(view+8) == 0 {
			const zsAllocNotEarly = 0x1c
			stats := k.mallocZero(pageSize)
			k.write(stats+zsAllocNotEarly, le32(1))
			k.write(view+8, le64(stats))
		}
	}
}

// discoverSMRPCPUOff dynamically derives the byte offset of smr_pcpu inside struct smr by
// scanning com.apple.kernel's __text for 64-bit loads referencing [smrAddr + off].
func (k *kextHost) discoverSMRPCPUOff(kern *macho.File, smrAddr uint64) {
	sec := kern.Section("__TEXT_EXEC", "__text")
	if sec == nil || sec.Size == 0 {
		return
	}
	base := k.toEL0(sec.Addr)
	code := k.read(base, sec.Size)
	var regs [32]uint64
	hits := map[uint64]int{}
	for off := uint64(0); off+4 <= uint64(len(code)); off += 4 {
		w := le.Uint32(code[off:])
		pc := base + off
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
		case w&0xFFC00000 == 0xF9400000: // LDR Xt, [Xn, #uimm*8]
			rn := (w >> 5) & 0x1F
			a := regs[rn] + uint64((w>>10)&0xFFF)*8
			if a > smrAddr && a < smrAddr+0x40 && (a-smrAddr)%8 == 0 {
				hits[a-smrAddr]++
			}
		}
	}
	var bestOff uint64
	bestHits := 0
	for off, n := range hits {
		if n > bestHits || (n == bestHits && off < bestOff) {
			bestHits = n
			bestOff = off
		}
	}
	if bestOff != 0 {
		k.smrPCPUOff = bestOff
	}
}

// A fixed-size kalloc_type_view starts with a zone_view. XNU's
// kalloc_type_impl_internal allocates from its zv_zone after early boot.
func (k *kextHost) allocationZone(view uint64) uint64 {
	if k.zoneSizes[view] != 0 {
		return view
	}
	if view != 0 && k.mappedRange(view, 8) {
		if zone := k.u64(view); k.zoneSizes[zone] != 0 {
			return zone
		}
	}
	return 0
}

// kallocTypeSize resolves the allocation byte size for a synthetic zone_t, zone_view, or
// kalloc_type_view without hardcoded struct offsets or guessed fallback sizes.
func (k *kextHost) kallocTypeSize(view uint64, caller string) uint64 {
	if view == 0 {
		stopf("kext %s: NULL zone/kalloc_type_view pointer\n%s", caller, k.backtrace())
	}
	if zone := k.allocationZone(view); zone != 0 {
		return k.zoneSizes[zone]
	}
	if k.ktSizeOff != 0 {
		addr := view + k.ktSizeOff
		if _, ok := k.mapped[addr/pageSize]; ok && k.mapped[(addr+3)/pageSize] != 0 {
			if sz := uint64(k.u32(addr)) & 0xFFFFFF; sz > 0 {
				return sz
			}
		}
	}
	stopf("kext %s: cannot determine allocation size for %#x\n%s", caller, view, k.backtrace())
	return 0
}

func kpiMallocTypeImpl(k *kextHost) {
	size := k.kallocTypeSize(k.x(0), "IOMallocTypeImpl")
	k.setX(0, k.mallocZero(size))
}

func kpiMallocTypeVarImpl(k *kextHost) {
	size := k.x(1)
	k.setX(0, k.mallocZero(size))
}

func kpiOSObjectTypedNew(k *kextHost) {
	size := k.x(1)
	k.setX(0, k.mallocZero(size))
}

func kpiFree(k *kextHost) {
	k.free(k.x(0))
	k.setX(0, 0)
}

func kpiFreeSecondArg(k *kextHost) {
	// IOFreeTypeImpl(ktv, addr) / OSObject_typed_operator_delete(ktv, addr, size)
	k.free(k.x(1))
	k.setX(0, 0)
}

func kpiKallocData(k *kextHost) {
	// kalloc(size) / kalloc_data(size, flags) -> { addr (x0), size (x1) }
	size := k.x(0)
	addr := k.mallocZero(size)
	k.setX(0, addr)
	k.setX(1, align(size, 16))
}

func kpiKallocExt(k *kextHost) {
	// kalloc_ext(kheap, req_size, flags, site) -> struct kalloc_result { void *addr; vm_size_t size; } (x0, x1)
	size := k.x(1)
	addr := k.mallocZero(size)
	k.setX(0, addr)
	k.setX(1, align(size, 16))
}

func kpiKallocTypeImpl(k *kextHost) {
	view := k.x(0)
	if zone := k.allocationZone(view); zone != 0 {
		k.setX(0, k.zoneAlloc(zone, "kalloc_type_impl"))
		return
	}
	// Unassigned views have a size but no owning zone.
	k.setX(0, k.mallocZero(k.kallocTypeSize(view, "kalloc_type_impl")))
}

func kpiKallocTypeVarImpl(k *kextHost) {
	size := k.x(1)
	addr := k.mallocZero(size)
	k.setX(0, addr)
	k.setX(1, align(size, 16))
}

func kpiKfreeData(k *kextHost) {
	// kfree(addr, size) / kfree_data(addr, size) / kfree_data_addr(addr)
	k.free(k.x(0))
	k.setX(0, 0)
}

func kpiKfreeExt(k *kextHost) {
	// kfree_ext(kheap, addr, size)
	k.free(k.x(1))
	k.setX(0, 0)
}

func kpiKreallocExt(k *kextHost) {
	// krealloc_ext(kheap, old_addr, old_size, new_size, flags, site) -> struct kalloc_result { addr, size }
	oldAddr, oldSize, newSize := k.x(1), k.x(2), k.x(3)
	if newSize == 0 {
		if oldAddr != 0 {
			k.free(oldAddr)
		}
		k.setX(0, 0)
		k.setX(1, 0)
		return
	}
	newAddr := k.mallocZero(newSize)
	if oldAddr != 0 && oldSize > 0 {
		n := min(oldSize, newSize)
		k.write(newAddr, k.read(oldAddr, n))
		k.free(oldAddr)
	}
	k.setX(0, newAddr)
	k.setX(1, align(newSize, 16))
}

func kpiKfreeTypeImpl(k *kextHost) {
	k.free(k.x(1))
	k.setX(0, 0)
}

func (k *kextHost) zoneAlloc(zone uint64, caller string) uint64 {
	addr := k.mallocZero(k.kallocTypeSize(zone, caller))
	if k.zoneOwners == nil {
		k.zoneOwners = make(map[uint64]uint64)
	}
	k.zoneOwners[addr] = zone
	return addr
}

func kpiZoneRequire(k *kextHost) {
	zone, addr := k.x(0), k.x(1)
	if owner := k.zoneOwners[addr]; owner == 0 || owner != zone {
		stopf("kext zone_require: address %#x belongs to zone %#x, expected %#x\n%s", addr, owner, zone, k.backtrace())
	}
}

func kpiZallocFlags(k *kextHost) {
	k.setX(0, k.zoneAlloc(k.x(0), "zalloc_flags"))
}

// kpiZallocPermanent is _zalloc_permanent(zone, size, mask): memory, zeroed, aligned to mask+1,
// that is never freed.
func kpiZallocPermanent(k *kextHost) {
	size, mask := k.x(1), k.x(2)
	size = (size + mask) &^ mask
	p := k.mallocZero(size + mask)
	k.setX(0, (p+mask)&^mask)
}

func kpiZallocExt(k *kextHost) {
	// zalloc_ext(zone_t z, zone_stats_t stats, zalloc_flags_t flags)
	k.setX(0, k.zoneAlloc(k.x(0), "zalloc_ext"))
}

// firstBL scans up to maxInsns starting at fn for the first BL instruction and returns its target.
func (k *kextHost) firstBL(fn uint64, maxInsns int) uint64 {
	if fn == 0 {
		return 0
	}
	fn = k.afterBTI(fn)
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if _, ok := k.mapped[pc/pageSize]; !ok {
			return 0
		}
		w := k.origWord(pc)
		if w>>26 == 0x25 { // BL
			imm := int32(w&0x03ffffff) << 6 >> 6
			return uint64(int64(pc) + int64(imm)*4)
		}
	}
	return 0
}

// tailBranchTarget scans up to maxInsns starting at fn for an unconditional B targeting
// outside [fn, fn+maxInsns*4) (i.e. a tail call to an internal function).
func (k *kextHost) tailBranchTarget(fn uint64, maxInsns int) uint64 {
	if fn == 0 {
		return 0
	}
	fn = k.afterBTI(fn)
	span := uint64(maxInsns * 4)
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if _, ok := k.mapped[pc/pageSize]; !ok {
			return 0
		}
		w := k.origWord(pc)
		if w>>26 == 0x05 { // B
			imm := int32(w&0x03ffffff) << 6 >> 6
			dst := uint64(int64(pc) + int64(imm)*4)
			if dst < fn || dst >= fn+span {
				return dst
			}
		}
	}
	return 0
}

func kpiZfree(k *kextHost) {
	k.free(k.x(1))
	k.setX(0, 0)
}

func kpiZfreeExt(k *kextHost) {
	// zfree_ext(zone_t z, zone_stats_t stats, void *addr, uint64_t elem_size)
	k.free(k.x(2))
	k.setX(0, 0)
}

func kpiKmemAlloc(k *kextHost) {
	// kmem_alloc(vm_map_t map, vm_offset_t *addrp, vm_size_t size, vm_tag_t tag) -> kern_return_t
	addrp, size := k.x(1), k.x(2)
	ptr := k.mallocZero(size)
	if addrp != 0 {
		k.write(addrp, le64(ptr))
	}
	k.setX(0, 0)
}

func kpiKmemAllocGuard(k *kextHost) {
	// kmem_alloc_guard(vm_map_t map, vm_size_t size, vm_offset_t mask, kma_flags_t flags, kmem_guard_t guard)
	// -> struct kmem_return { kern_return_t kmr_return (x0); vm_address_t kmr_address (x1); }
	k.setX(1, k.kmemAlloc(k.x(1)))
	k.setX(0, 0)
}

func kpiKmemReallocGuard(k *kextHost) {
	// kmem_realloc_guard(vm_map_t map, vm_address_t oldaddr, vm_size_t oldsize, vm_size_t newsize, ...)
	// -> struct kmem_return { kern_return_t (x0); vm_address_t (x1); }
	oldAddr, oldSize, newSize := k.x(1), k.x(2), k.x(3)
	newAddr := k.kmemAlloc(newSize)
	if oldAddr != 0 && oldSize > 0 {
		n := min(oldSize, newSize)
		k.write(newAddr, k.read(oldAddr, n))
		k.kmemFree(oldAddr)
	}
	k.setX(0, 0)
	k.setX(1, newAddr)
}

func kpiKmemFreeGuard(k *kextHost) {
	// kmem_free(vm_map_t map, vm_offset_t addr, vm_size_t size)
	k.kmemFree(k.x(1))
	k.setX(0, 0)
}

// kmemAlloc is memory of the kernel's map, zeroed: whole pages of its own where a page or more
// is asked for, as kmem gives, which a driver may then map into a task (a queue it shares
// with a program is made so: IOSharedDataQueue); less than a page is of the heap.
//
// limit(divergence): kernel memory a kext asks kmem for less than a page of is of the kext heap, not pages of its own, and cannot be mapped into a task
func (k *kextHost) kmemAlloc(size uint64) uint64 {
	if size < pageSize || size > 1<<30 {
		return k.mallocZero(size)
	}
	s := k.m.newShared(size)
	if s == nil {
		stopKind(StopUnimplemented, "kext kmem_alloc of %#x bytes: the host has no memory for it\n%s", size, k.backtrace())
	}
	return k.mapSharedInKext(s)
}

func (k *kextHost) kmemFree(addr uint64) {
	if s, sm := k.sharedAt(addr, 1); s != nil && sm.addr == addr {
		k.unmapSharedInKext(s)
		return
	}
	k.free(addr)
}

// sharedAt is the shared memory a kext has mapped over a whole range of its addresses, if one
// is.
func (k *kextHost) sharedAt(addr, length uint64) (*sharedMemory, *kextSharedMap) {
	if addr < kextSharedBase || addr >= kextMMIOBase {
		return nil, nil
	}
	for s, sm := range k.sharedMaps {
		if addr >= sm.addr && length <= sm.size && addr-sm.addr <= sm.size-length {
			return s, sm
		}
	}
	return nil, nil
}

func kpiZoneCreate(k *kextHost) {
	// zone_create / zone_create_ext(name, elem_size, flags, ...) -> synthetic zone struct:
	// [0] = self (so `ldp x0, x1, [z]` in XNU's zalloc_flags inline wrapper yields x0 = z).
	elemSize := k.x(1)
	if zid := uint16(k.x(3)); k.x(2)&zcReadOnly != 0 && zid != 0xFFFF {
		k.createdROZone(zid, elemSize)
	}
	z := k.mallocZero(0x40)
	k.write(z, le64(z))
	k.zoneSizes[z] = elemSize
	k.setX(0, z)
}

func kpiZoneEnableSMR(k *kextHost) {
	// zone_enable_smr(zone_t z, struct smr *smr, zone_smr_free_cb_t cb)
	// Initialize smr per-CPU pointer using the dynamically discovered smr_pcpu offset so
	// inline smr_enter()/smr_leave() in OSSymbol work natively.
	if smr := k.x(1); smr != 0 {
		if k.smrPCPUOff == 0 {
			stopf("kext zone_enable_smr: smr_pcpu offset was not discovered\n%s", k.backtrace())
		}
		pcpu := k.mallocZero(pageSize)
		k.write(smr+k.smrPCPUOff, le64(pcpu))
	}
	k.setX(0, 0)
}

func kpiOSAddAtomic(k *kextHost) {
	delta := int32(k.x(0))
	addr := k.x(1)
	old := int32(k.u32(addr))
	k.write(addr, le32(uint32(old+delta)))
	k.setX(0, uint64(int64(old)))
}

func kpiOSAddAtomic64(k *kextHost) {
	delta := int64(k.x(0))
	addr := k.x(1)
	old := int64(k.u64(addr))
	k.write(addr, le64(uint64(old+delta)))
	k.setX(0, uint64(old))
}

func kpiOSIncrementAtomic(k *kextHost) {
	addr := k.x(0)
	old := int32(k.u32(addr))
	k.write(addr, le32(uint32(old+1)))
	k.setX(0, uint64(int64(old)))
}

func kpiOSDecrementAtomic(k *kextHost) {
	addr := k.x(0)
	old := int32(k.u32(addr))
	k.write(addr, le32(uint32(old-1)))
	k.setX(0, uint64(int64(old)))
}

// vtableMethod finds the slot index of baseMethodSym inside baseVtableSym and returns
// the corresponding method address in derivedVtableSym (zero hardcoded vtable offsets).
func (k *kextHost) vtableMethod(derivedVtableSym, baseVtableSym, baseMethodSym string) uint64 {
	derivedVT := k.symByName[derivedVtableSym]
	return k.vtableMethodAt(derivedVT, baseVtableSym, baseMethodSym)
}

func (k *kextHost) vtableMethodAt(derivedVT uint64, baseVtableSym, baseMethodSym string) uint64 {
	if at, told := k.vtSlots[baseMethodSym]; told && at.table == baseVtableSym && derivedVT != 0 {
		if da := derivedVT + at.slot*8; k.mapped[da/pageSize] != 0 && k.mapped[(da+7)/pageSize] != 0 {
			return k.u64(da)
		}
		return 0
	}
	baseVT := k.symByName[baseVtableSym]
	baseMethod := k.symByName[baseMethodSym]
	if derivedVT == 0 || baseVT == 0 || baseMethod == 0 {
		return 0
	}
	// The table ends where its entries do (two zero words: the next table's offset-to-top and
	// RTTI); IOService's own run past 256 slots, so the end is the bound, not a count.
	for slot := uint64(2); ; slot++ {
		ba := baseVT + slot*8
		if _, ok := k.mapped[ba/pageSize]; !ok || k.mapped[(ba+7)/pageSize] == 0 {
			return 0
		}
		bv := k.u64(ba)
		if bv == 0 {
			if _, ok := k.mapped[(ba+8)/pageSize]; !ok || k.mapped[(ba+15)/pageSize] == 0 || k.u64(ba+8) == 0 {
				return 0
			}
		}
		if bv == baseMethod {
			da := derivedVT + slot*8
			if _, ok := k.mapped[da/pageSize]; !ok || k.mapped[(da+7)/pageSize] == 0 {
				return 0
			}
			return k.u64(da)
		}
	}
}

// virtualMethod dispatches a virtual method on a live C++ object obj via its runtime vtable.
func (k *kextHost) virtualMethod(obj uint64, baseVtableSym, baseMethodSym string) uint64 {
	if obj == 0 || k.mapped[obj/pageSize] == 0 || k.mapped[(obj+7)/pageSize] == 0 {
		return 0
	}
	vptr := k.u64(obj)
	if vptr < 16 {
		return 0
	}
	return k.vtableMethodAt(vptr-16, baseVtableSym, baseMethodSym)
}

func kpiLockAlloc(k *kextHost) {
	k.setX(0, k.mallocZero(64))
}

// kpiLckSpinInit is lck_spin_init(lock, group, attributes) and usimple_lock_init(lock, tag) where
// the kernel takes its spin locks itself: the lock's hw_lock, its first word, is cleared
// (hw_lock_init), and its type is left, which only a DEVELOPMENT kernel checks.
// limit(unmeasured): a spin lock's word is the first of it, and its type unchecked, on macOS 11 and 12 as xnu's source for arm has them.
func kpiLckSpinInit(k *kextHost) {
	k.write(k.x(0), le64(0))
	k.setX(0, 0)
}

func kpiLockFree(k *kextHost) {
	lock := k.x(0)
	delete(k.rwLocks, lock)
	delete(k.recLocks, lock)
	k.free(lock)
	k.setX(0, 0)
}

func kpiLckRWDestroy(k *kextHost) {
	delete(k.rwLocks, k.x(0))
	k.setX(0, 0)
}

// An IORecursiveLock is a mutex, the thread that holds it and how many times over: where the
// kernel keeps the thread and the count (recLockFields), the host keeps them too, as the kernel
// reads them itself where it inlines IORecursiveLockHaveLock (IOWorkLoop::inGate) and
// IORecursiveLockSleep lets go of and takes again the lock. Elsewhere it keeps the count.

// kpiRecLockLock is IORecursiveLockLock: a lock another thread holds is waited for, as its
// mutex is (lck_mtx_lock), until that thread lets it go; a kernel thread is parked and calls
// again once woken, other code waits in place.
func kpiRecLockLock(k *kextHost) {
	lock := k.x(0)
	for k.recLockHeldByAnother(lock) {
		if k.parks() {
			t := k.thread
			t.regs = k.saveRegs()
			t.regs.pc = k.trapPC
			t.again = lock
			t.event, t.sleeping = lock, true
			k.parking = true
			return
		}
		k.waitInPlace(lock, "IORecursiveLockLock")
	}
	k.takeRecLock(lock)
	k.setX(0, 0)
}

// kpiRecLockTryLock is IORecursiveLockTryLock: false, without waiting, when another thread
// holds the lock.
func kpiRecLockTryLock(k *kextHost) {
	if k.recLockHeldByAnother(k.x(0)) {
		k.setX(0, 0)
		return
	}
	k.takeRecLock(k.x(0))
	k.setX(0, 1)
}

// recLockHeldByAnother says whether a thread other than the running one holds the lock, where
// the kernel keeps which thread does.
func (k *kextHost) recLockHeldByAnother(lock uint64) bool {
	owner, _, ok := k.recLockFields()
	if !ok {
		return false
	}
	held := k.u64(lock + owner)
	return held != 0 && held != k.currentThread()
}

func (k *kextHost) takeRecLock(lock uint64) {
	k.recLocks[lock]++
	if owner, count, ok := k.recLockFields(); ok {
		n := uint32(1)
		if k.u64(lock+owner) == k.currentThread() {
			n = k.u32(lock+count) + 1
		}
		k.write(lock+owner, le64(k.currentThread()))
		k.write(lock+count, le32(n))
	}
}

func kpiWorkLoopOpenGate(k *kextHost) {
	k.unlockRecLock(k.u64(k.x(0) + k.wlGateLockOff))
	k.setX(0, 0)
}

func kpiRecLockUnlock(k *kextHost) {
	k.unlockRecLock(k.x(0))
	k.setX(0, 0)
}

func (k *kextHost) unlockRecLock(lock uint64) {
	if n := k.recLocks[lock]; n > 1 {
		k.recLocks[lock] = n - 1
	} else {
		delete(k.recLocks, lock)
	}
	if owner, count, ok := k.recLockFields(); ok {
		if n := k.u32(lock + count); n > 1 {
			k.write(lock+count, le32(n-1))
		} else {
			k.write(lock+owner, le64(0))
			k.write(lock+count, le32(0))
			delete(k.recLocks, lock)
			k.wakeKernelThreads(lock, false, 0) // those waiting for it take it in turn
		}
	}
}

func kpiRecLockHaveLock(k *kextHost) {
	lock := k.x(0)
	if owner, _, ok := k.recLockFields(); ok {
		k.setX(0, uint64(truth(k.u64(lock+owner) == k.currentThread())))
		return
	}
	k.setX(0, uint64(truth(k.recLocks[lock] > 0)))
}

// recLockFields is where an IORecursiveLock keeps the thread that holds it, as
// IORecursiveLockHaveLock reads it (mrs current_thread, then ldr x, [x0, #owner]), and its count,
// as IORecursiveLockLock reads it (ldr w, [x0, #count], or of the register it has moved x0 to).
func (k *kextHost) recLockFields() (owner, count uint64, ok bool) {
	if k.recLockAt != nil {
		return k.recLockAt[0], k.recLockAt[1], k.recLockAt[0] != 0
	}
	k.recLockAt = &[2]uint64{}
	scan := func(sym string, want uint32) uint64 {
		fn, lock := k.symByName[sym], uint32(0) // the register the lock is in
		for i := 0; fn != 0 && i < 24; i++ {
			w := k.origWord(fn + uint64(i*4))
			if w&0xFFC00000 == want && w>>5&0x1F == lock { // ldr x|w, [lock, #imm]
				return uint64(w>>10&0xFFF) << (w >> 30)
			}
			if w&0xFFFFFFE0 == 0xAA0003E0 { // mov xd, x0
				lock = w & 0x1F
			}
			if w == 0xD65F03C0 || w == 0xD65F0FFF {
				break
			}
		}
		return 0
	}
	o, c := scan("_IORecursiveLockHaveLock", 0xF9400000), scan("_IORecursiveLockLock", 0xB9400000)
	if o != 0 && c != 0 && o+8 <= 64 && c+4 <= 64 { // within what kpiLockAlloc gives
		*k.recLockAt = [2]uint64{o, c}
	}
	return k.recLockAt[0], k.recLockAt[1], k.recLockAt[0] != 0
}

const (
	lckRWTypeShared    = 1
	lckRWTypeExclusive = 2
)

func kpiLckRWLockShared(k *kextHost) {
	lock := k.x(0)
	st := k.rwLocks[lock]
	st.readers++
	st.exclusive = false
	k.rwLocks[lock] = st
	k.setX(0, 0)
}

func kpiLckRWLockExclusiveToShared(k *kextHost) {
	k.rwLocks[k.x(0)] = kextRWLock{readers: 1}
	k.setX(0, 0)
}

func kpiLckRWLockExclusive(k *kextHost) {
	k.rwLocks[k.x(0)] = kextRWLock{exclusive: true}
	k.setX(0, 0)
}

func kpiLckRWTryLockShared(k *kextHost) {
	lock := k.x(0)
	st := k.rwLocks[lock]
	if st.exclusive {
		k.setX(0, 0)
		return
	}
	st.readers++
	k.rwLocks[lock] = st
	k.setX(0, 1)
}

func kpiLckRWTryLockExclusive(k *kextHost) {
	lock := k.x(0)
	st := k.rwLocks[lock]
	if st.exclusive || st.readers > 0 {
		k.setX(0, 0)
		return
	}
	k.rwLocks[lock] = kextRWLock{exclusive: true}
	k.setX(0, 1)
}

func kpiLckRWLockSharedToExclusive(k *kextHost) {
	lock := k.x(0)
	st := k.rwLocks[lock]
	if st.exclusive || st.readers > 1 {
		// XNU unlocks the caller's shared hold and returns FALSE if another reader holds the lock.
		if st.readers > 1 {
			st.readers--
			k.rwLocks[lock] = st
		}
		k.setX(0, 0)
		return
	}
	k.rwLocks[lock] = kextRWLock{exclusive: true}
	k.setX(0, 1)
}

func kpiLckRWUnlockShared(k *kextHost) {
	lock := k.x(0)
	if st := k.rwLocks[lock]; st.readers > 1 {
		st.readers--
		k.rwLocks[lock] = st
	} else {
		delete(k.rwLocks, lock)
	}
	k.setX(0, 0)
}

func kpiLckRWUnlockExclusive(k *kextHost) {
	delete(k.rwLocks, k.x(0))
	k.setX(0, 0)
}

func kpiLckRWDone(k *kextHost) {
	lock := k.x(0)
	st, ok := k.rwLocks[lock]
	if ok && st.exclusive {
		delete(k.rwLocks, lock)
		k.setX(0, lckRWTypeExclusive)
		return
	}
	if ok && st.readers > 0 {
		if st.readers > 1 {
			st.readers--
			k.rwLocks[lock] = st
		} else {
			delete(k.rwLocks, lock)
		}
		k.setX(0, lckRWTypeShared)
		return
	}
	k.setX(0, lckRWTypeExclusive)
}

// ---- IOMemoryDescriptor / IOBufferMemoryDescriptor / IOMemoryMap ----

// allocClass allocates an instance of an OSMetaClass-registered C++ class, using
// OSMetaClass::allocClassWithName when symbolicated or the class's MetaClass::alloc() directly.
func (k *kextHost) allocClass(className string) uint64 {
	if fn := k.symByName["__ZN11OSMetaClass18allocClassWithNameEPKc"]; fn != 0 {
		cs := k.allocCString(className)
		obj := k.call(fn, cs)
		k.free(cs)
		return obj
	}
	if ma, ok := k.metaAlloc[className]; ok && ma.allocFn != 0 {
		return k.call(ma.allocFn, ma.metaAddr)
	}
	return 0
}

func (k *kextHost) newOSDictionary(capacity uint64) uint64 {
	if fn := k.symByName["__ZN12OSDictionary12withCapacityEj"]; fn != 0 {
		return k.call(fn, capacity)
	}
	if initFn := k.symByName["__ZN12OSDictionary16initWithCapacityEj"]; initFn != 0 {
		obj := k.allocClass("OSDictionary")
		if obj != 0 && k.call(initFn, obj, capacity) != 0 {
			return obj
		}
	}
	return 0
}

const kextMaxBufferMDSize = 1 << 30 // 1 GiB cap matching sharedMemory.resize

func (k *kextHost) allocBufferMD(inTask uint64, options uint32, capacity, alignment uint64) uint64 {
	if capacity > kextMaxBufferMDSize {
		return 0
	}
	obj := k.allocClass("IOBufferMemoryDescriptor")
	if obj == 0 {
		return 0
	}
	if fn, ok := k.symByName["__ZN8OSObject4initEv"]; ok {
		k.call(fn, obj)
	}
	allocSize := align(max(capacity, pageSize), pageSize)
	s := k.m.newShared(allocSize)
	if s == nil {
		k.releaseOSObject(obj)
		return 0
	}
	s.retain()
	kextAddr := k.mapSharedInKext(s)
	k.memDescs[obj] = &kextMemDesc{
		shared:    s,
		kextAddr:  kextAddr,
		size:      capacity,
		capacity:  allocSize,
		options:   options,
		ownerTask: inTask,
	}
	return obj
}

func kpiBufferMDInTaskWithOptions(k *kextHost) {
	// inTaskWithOptions(task_t inTask, IOOptionBits options, vm_size_t capacity, vm_offset_t alignment)
	obj := k.allocBufferMD(k.x(0), uint32(k.x(1)), k.x(2), k.x(3))
	k.setX(0, obj)
}

func kpiBufferMDInitTaskWithPhysicalMask(k *kextHost) {
	// IOBufferMemoryDescriptor::initTaskWithPhysicalMask(this, inTask, options, capacity, alignment, physicalMask) -> bool
	obj := k.x(0)
	inTask := k.x(1)
	options := uint32(k.x(2))
	capacity := k.x(3)
	if obj == 0 || capacity > kextMaxBufferMDSize {
		k.setX(0, 0)
		return
	}
	if fn, ok := k.symByName["__ZN8OSObject4initEv"]; ok {
		k.call(fn, obj)
	}
	allocSize := align(max(capacity, pageSize), pageSize)
	s := k.m.newShared(allocSize)
	if s == nil {
		k.setX(0, 0)
		return
	}
	s.retain()
	kextAddr := k.mapSharedInKext(s)
	k.memDescs[obj] = &kextMemDesc{
		shared:    s,
		kextAddr:  kextAddr,
		size:      capacity,
		capacity:  allocSize,
		options:   options,
		ownerTask: inTask,
	}
	k.setX(0, 1)
}

func kpiBufferMDWithOptions(k *kextHost) {
	// withOptions(IOOptionBits options, vm_size_t capacity, vm_offset_t alignment)
	obj := k.allocBufferMD(kextTaskAddr, uint32(k.x(0)), k.x(1), k.x(2))
	k.setX(0, obj)
}

func kpiBufferMDWithBytes(k *kextHost) {
	// IOBufferMemoryDescriptor::withBytes(const void *bytes, vm_size_t withLength, IODirection withDirection, bool withContiguousMemory)
	bytesAddr, length, direction := k.x(0), k.x(1), uint32(k.x(2))
	if bytesAddr == 0 && length > 0 {
		k.setX(0, 0)
		return
	}
	obj := k.allocBufferMD(kextTaskAddr, direction, length, pageSize)
	if obj != 0 && length > 0 {
		k.writeMemDesc(k.memDescs[obj], 0, k.read(bytesAddr, length))
	}
	k.setX(0, obj)
}

func (k *kextHost) readMemDesc(md *kextMemDesc, offset, length uint64) ([]byte, bool) {
	if md == nil || offset > md.capacity || length > md.capacity-offset {
		return nil, false
	}
	if md.shared != nil {
		dataLen := uint64(len(md.shared.data))
		if md.subOffset > dataLen || offset > dataLen-md.subOffset || length > dataLen-md.subOffset-offset {
			return nil, false
		}
		out := make([]byte, length)
		copy(out, md.shared.data[md.subOffset+offset:md.subOffset+offset+length])
		return out, true
	}
	if md.kextAddr != 0 {
		return k.read(md.kextAddr+offset, length), true
	}
	if md.userProc != nil && md.userAddr != 0 {
		return guardedGuestRead(md.userProc, md.userAddr+offset, length)
	}
	return nil, false
}

func (k *kextHost) writeMemDesc(md *kextMemDesc, offset uint64, data []byte) bool {
	length := uint64(len(data))
	if md == nil || offset > md.capacity || length > md.capacity-offset {
		return false
	}
	if md.shared != nil {
		dataLen := uint64(len(md.shared.data))
		if md.subOffset > dataLen || offset > dataLen-md.subOffset || length > dataLen-md.subOffset-offset {
			return false
		}
		copy(md.shared.data[md.subOffset+offset:], data)
		return true
	}
	if md.kextAddr != 0 {
		k.write(md.kextAddr+offset, data)
		return true
	}
	if md.userProc != nil && md.userAddr != 0 {
		return guardedGuestWrite(md.userProc, md.userAddr+offset, data)
	}
	return false
}

func kpiBufferMDWithCapacity(k *kextHost) {
	// withCapacity(vm_size_t capacity, IODirection withDirection, bool withContiguousMemory)
	obj := k.allocBufferMD(kextTaskAddr, uint32(k.x(1)), k.x(0), pageSize)
	k.setX(0, obj)
}

func kpiBufferMDGetBytesNoCopy(k *kextHost) {
	if md := k.memDescs[k.x(0)]; md != nil {
		k.setX(0, md.kextAddr)
		return
	}
	k.setX(0, 0)
}

func kpiBufferMDGetBytesNoCopyRange(k *kextHost) {
	md := k.memDescs[k.x(0)]
	start, length := k.x(1), k.x(2)
	if md != nil && md.kextAddr != 0 && start <= md.capacity && length <= md.capacity-start {
		k.setX(0, md.kextAddr+start)
		return
	}
	k.setX(0, 0)
}

func kpiBufferMDGetCapacity(k *kextHost) {
	if md := k.memDescs[k.x(0)]; md != nil {
		k.setX(0, md.capacity)
		return
	}
	k.setX(0, 0)
}

func kpiBufferMDSetLength(k *kextHost) {
	if md := k.memDescs[k.x(0)]; md != nil && k.x(1) <= md.capacity {
		md.size = k.x(1)
	}
	k.setX(0, 0)
}

func kpiBufferMDAppendBytes(k *kextHost) {
	md := k.memDescs[k.x(0)]
	src, length := k.x(1), k.x(2)
	if md == nil || md.shared == nil || md.size > md.capacity || length > md.capacity-md.size {
		k.setX(0, 0)
		return
	}
	dataLen := uint64(len(md.shared.data))
	if md.subOffset > dataLen || md.size > dataLen-md.subOffset || length > dataLen-md.subOffset-md.size {
		k.setX(0, 0)
		return
	}
	if length > 0 {
		data := k.read(src, length)
		copy(md.shared.data[md.subOffset+md.size:], data)
		md.size += length
	}
	k.setX(0, 1)
}

// kpiMDWithAddress is IOMemoryDescriptor::withAddress(void *address, IOByteCount length,
// IODirection direction), which is withAddressRange(address, length, direction |
// kIOMemoryAutoPrepare, kernel_task) (IOMemoryDescriptor.cpp); a kernel inlines that call, so it
// is answered as itself.
func kpiMDWithAddress(k *kextHost) {
	k.mdWithAddressRange(k.x(0), k.x(1), uint32(k.x(2))|ioMemoryAutoPrepare, kextTaskAddr)
}

// kpiMDWithOptions is IOMemoryDescriptor::withOptions(buffers, count, offset, task, options,
// mapper): of one range of a task's memory, given as a range (kIOMemoryTypeVirtual or
// kIOMemoryTypeVirtual64) or as a uio of one (kIOMemoryTypeUIO, as a disk's driver makes one of
// the memory of a read or write of its raw node: dkreadwrite), with no offset and the system's
// mapper, it is withAddressRange of that range; of any other, the kernel's own makes it.
func kpiMDWithOptions(k *kextHost) {
	const typeMask, typeVirtual, typeUIO, typeVirtual64 = 0xF0, 0x10, 0x50, 0x60
	buffers, count, offset, task, options, mapper := k.x(0), k.x(1)&0xFFFFFFFF, k.x(2)&0xFFFFFFFF, k.x(3), uint32(k.x(4)), k.x(5)
	kind := options & typeMask
	if (kind != typeVirtual && kind != typeVirtual64 && kind != typeUIO) || count != 1 || offset != 0 || mapper != 0 || task == 0 || buffers == 0 {
		k.passThrough = true
		return
	}
	var addr, length uint64
	if kind != typeUIO {
		addr, length = k.u64(buffers), k.u64(buffers+8)
	} else {
		iovcnt, getiov := k.symByName["_uio_iovcnt"], k.symByName["_uio_getiov"]
		if iovcnt == 0 || getiov == 0 || k.call(iovcnt, buffers)&0xFFFFFFFF != 1 {
			k.passThrough = true
			return
		}
		out := k.mallocZero(16)
		defer k.free(out)
		if k.call(getiov, buffers, 0, out, out+8)&0xFFFFFFFF != 0 {
			k.passThrough = true
			return
		}
		addr, length = k.u64(out), k.u64(out+8)
	}
	k.mdWithAddressRange(addr, length, options&^typeMask, task)
}

func kpiMDWithAddressRange(k *kextHost) {
	// withAddressRange(mach_vm_address_t address, mach_vm_size_t withLength, IOOptionBits withOptions, task_t withTask)
	k.mdWithAddressRange(k.x(0), k.x(1), uint32(k.x(2)), k.x(3))
}

func (k *kextHost) mdWithAddressRange(addr, length uint64, options uint32, task uint64) {
	obj := k.allocClass("IOGeneralMemoryDescriptor")
	if obj == 0 {
		k.setX(0, 0)
		return
	}
	if fn, ok := k.symByName["__ZN8OSObject4initEv"]; ok {
		k.call(fn, obj)
	}
	proc := k.procForTask(task)
	md := &kextMemDesc{
		size:      length,
		capacity:  length,
		options:   options,
		ownerTask: task,
		userProc:  proc,
		userAddr:  addr,
	}
	if proc == nil {
		// Kernel address range; with no task, a physical one (kIOMemoryTypePhysical64), as
		// IODeviceMemory gives a device's registers: those are where the devices' are mapped,
		// the host's memory where it is (see kext_mmio.go).
		md.kextAddr = addr
		if task == 0 && k.deviceAt(addr, length) != nil {
			md.kextAddr = kextMMIOBase + addr
		} else if s, sm := k.sharedAt(addr, length); s != nil && length > 0 {
			// Pages of the kernel's own (see kmemAlloc), which a task can be given too.
			s.retain()
			md.shared = s
			md.subOffset = addr - sm.addr
			k.mapSharedInKext(s)
		}
	} else if length == 0 {
		// A range of no bytes, which initWithOptions takes: a descriptor with nothing to map.
	} else if sp := proc.share(addr, length); sp != nil {
		sp.of.retain()
		md.shared = sp.of
		md.subOffset = sp.off + (addr & (pageSize - 1))
		md.kextAddr = k.mapSharedInKext(sp.of) + md.subOffset
	} else {
		// Memory that is shared in part already, as the buffers a program gives the GPU one
		// after another out of the same pages are.
		md.pieces = k.sharePieces(proc, addr, length)
	}
	k.memDescs[obj] = md
	k.setX(0, obj)
}

func kpiSubMDWithSubRange(k *kextHost) {
	// IOSubMemoryDescriptor::withSubRange(IOMemoryDescriptor *of, mach_vm_size_t offset, mach_vm_size_t length, IOOptionBits options)
	parentObj, offset, length, options := k.x(0), k.x(1), k.x(2), uint32(k.x(3))
	parent := k.memDescs[parentObj]
	if parent == nil || offset > parent.size || length > parent.size-offset || offset > ^uint64(0)-parent.subOffset {
		k.setX(0, 0)
		return
	}
	if parent.userProc != nil && offset > ^uint64(0)-parent.userAddr {
		k.setX(0, 0)
		return
	}
	obj := k.allocClass("IOSubMemoryDescriptor")
	if obj == 0 {
		k.setX(0, 0)
		return
	}
	if fn, ok := k.symByName["__ZN8OSObject4initEv"]; ok {
		k.call(fn, obj)
	}
	if parent.shared != nil {
		parent.shared.retain()
		k.mapSharedInKext(parent.shared)
	}
	var kextAddr uint64
	if parent.kextAddr != 0 {
		kextAddr = parent.kextAddr + offset
	}
	var userAddr uint64
	if parent.userProc != nil {
		userAddr = parent.userAddr + offset
	}
	k.memDescs[obj] = &kextMemDesc{
		shared:    parent.shared,
		kextAddr:  kextAddr,
		size:      length,
		capacity:  length,
		options:   options,
		ownerTask: parent.ownerTask,
		subParent: parent,
		subOffset: parent.subOffset + offset,
		userProc:  parent.userProc,
		userAddr:  userAddr,
	}
	k.setX(0, obj)
}

func kpiMDCreateMappingInTask(k *kextHost) {
	// IOMemoryDescriptor::createMappingInTask(this, task_t intoTask, mach_vm_address_t atAddress,
	//                                         IOOptionBits options, mach_vm_size_t offset, mach_vm_size_t length)
	thisObj := k.x(0)
	intoTask := k.x(1)
	atAddress := k.x(2)
	options := uint32(k.x(3))
	offset := k.x(4)
	length := k.x(5)

	md := k.memDescs[thisObj]
	if md == nil {
		stopf("kext host: createMappingInTask called on unknown IOMemoryDescriptor %#x\n%s", thisObj, k.backtrace())
	}
	if offset > md.size {
		k.setX(0, 0)
		return
	}
	if length == 0 {
		if offset == md.size {
			k.setX(0, 0)
			return
		}
		length = md.size - offset
	} else if length > md.size-offset {
		k.setX(0, 0)
		return
	}
	if offset > ^uint64(0)-md.subOffset {
		k.setX(0, 0)
		return
	}
	totalOff := md.subOffset + offset

	proc := k.procForTask(intoTask)
	var pageOff, inPage, spanLen uint64
	if proc != nil {
		// Never expose kext EL0 addresses to a userland guest process when no shared backing exists.
		if md.shared == nil {
			k.setX(0, 0)
			return
		}
		pageOff = totalOff &^ (pageSize - 1)
		inPage = totalOff & (pageSize - 1)
		if inPage > ^uint64(0)-length {
			k.setX(0, 0)
			return
		}
		spanLen = align(inPage+length, pageSize)
		if spanLen < inPage+length || !md.shared.window(pageOff, spanLen) {
			k.setX(0, 0)
			return
		}
	} else {
		if intoTask != 0 && intoTask != kextTaskAddr {
			k.setX(0, 0)
			return
		}
		if md.kextAddr == 0 {
			k.setX(0, 0)
			return
		}
	}

	mapObj := k.allocClass("IOMemoryMap")
	if mapObj == 0 {
		k.setX(0, 0)
		return
	}
	if fn, ok := k.symByName["__ZN8OSObject4initEv"]; ok {
		k.call(fn, mapObj)
	}

	mm := &kextMemMap{
		desc:     md,
		descObj:  thisObj,
		task:     intoTask,
		kextAddr: md.kextAddr + offset,
		offset:   totalOff,
		length:   length,
	}

	if proc != nil {
		// Map the EXACT SAME host *sharedMemory pages into the guest process!
		mm.proc = proc
		var deny uint32
		if options&ioMapReadOnly != 0 {
			deny = denied(1) // read-only
		} else {
			deny = denied(3) // read-write
		}
		fixed := options&ioMapAnywhere == 0 && atAddress != 0
		guestBase, ok := proc.alloc(spanLen, allocation{
			addr:   atAddress,
			fixed:  fixed,
			kind:   sharedRegion,
			shared: md.shared,
			off:    pageOff,
			name:   "IOSurface",
			deny:   deny,
		})
		if !ok {
			k.releaseOSObject(mapObj)
			k.setX(0, 0)
			return
		}
		// limit(unmeasured): IOKit accounting follows vm_map_enter for internal descriptors. Tagged device objects with a separate owner are not distinguished.
		proc.findRegion(guestBase).ioKit = true
		proc.footprint.addIOKit(spanLen)
		mm.guestAddr = guestBase + inPage
	} else {
		// Kernel task mapping.
		mm.guestAddr = mm.kextAddr
	}
	// Retain the underlying IOMemoryDescriptor for the lifetime of this IOMemoryMap (released in kpiMemMapFree).
	k.retainOSObject(thisObj)
	k.memMaps[mapObj] = mm
	k.setX(0, mapObj)
}

func kpiMDMap(k *kextHost) {
	// IOMemoryDescriptor::map(this, IOOptionBits options) -> createMappingInTask(kernel_task, 0, options|kIOMapAnywhere, 0, 0)
	thisObj := k.x(0)
	options := k.x(1)
	k.setX(0, thisObj)
	k.setX(1, kextTaskAddr)
	k.setX(2, 0)
	k.setX(3, options|ioMapAnywhere)
	k.setX(4, 0)
	k.setX(5, 0)
	kpiMDCreateMappingInTask(k)
}

func kpiMDGetLength(k *kextHost) {
	if md := k.memDescs[k.x(0)]; md != nil {
		k.setX(0, md.size)
		return
	}
	k.setX(0, 0)
}

func kpiMDGetDirection(k *kextHost) {
	if md := k.memDescs[k.x(0)]; md != nil {
		k.setX(0, uint64(md.options&ioDirectionMask))
		return
	}
	k.setX(0, 0)
}

// kpiMDDMACommandOperation is IOGeneralMemoryDescriptor::dmaCommandOperation(op, data, size),
// which IODMACommand asks a descriptor of what it covers (IOMemoryDescriptor.h,
// IOMemoryDescriptor.cpp): its characteristics (IOMDDMACharacteristics: length, ranges, pages,
// page alignment, highest page, direction, prepared), that a command uses it or no longer does,
// and its segments in turn (IOMDDMAWalkSegmentArgs, the offset in, the address and length out,
// then the walk's own state: the offset of the range found, the offset after it and its index).
// A descriptor the host made is one range of the host's memory, which is physical, wired as long
// as it is there; with no system mapper (a DART), its addresses are the device's.
func kpiMDDMACommandOperation(k *kextHost) {
	const (
		opMask          = 0xff000000
		walkSegments    = 0x01000000
		characteristics = 0x02000000
		dmaActive       = 0x03000000
		ioReturnOverrun = 0xe00002e8
		ioReturnBadArg  = 0xe00002c2
		ioReturnUnder   = 0xe00002e7
	)
	md, op, data, size := k.memDescs[k.x(0)], uint32(k.x(1)), k.x(2), k.x(3)
	if md == nil {
		k.passThrough = true
		return
	}
	phys := md.kextAddr
	if phys >= kextMMIOBase {
		phys -= kextMMIOBase
	}
	if phys == 0 && md.pieces != nil {
		k.dmaOfPieces(md, op, data, size)
		return
	}
	if phys == 0 {
		what := "not mapped"
		if md.userProc != nil {
			what = fmt.Sprintf("%#x bytes at %#x of %s:", md.size, md.userAddr, md.userProc.name)
			for at := md.userAddr &^ (pageSize - 1); at < md.userAddr+max(md.size, 1); {
				r := md.userProc.findRegion(at)
				if r == nil {
					what += fmt.Sprintf(" nothing at %#x", at)
					break
				}
				what += fmt.Sprintf(" %#x-%#x kind %d %s", r.start, r.end, r.kind, r.name)
				at = r.end
			}
		}
		stopKind(StopUnimplemented, "kext a DMA command over memory that is not the kernel's (a program's, %s)\n%s", what, k.backtrace())
	}
	switch op & opMask {
	case characteristics:
		if size < 32 {
			k.setX(0, ioReturnUnder)
			return
		}
		first, last := phys/pageSize, (phys+max(md.size, 1)-1)/pageSize
		b := make([]byte, 32)
		le.PutUint64(b, md.size)
		le.PutUint32(b[8:], 1)
		le.PutUint32(b[12:], uint32(last-first+1))
		le.PutUint32(b[16:], uint32(phys&(pageSize-1))|^uint32(pageSize-1))
		le.PutUint32(b[20:], uint32(last))
		le.PutUint32(b[24:], md.options&ioDirectionMask)
		b[28] = 1
		k.write(data, b)
	case dmaActive:
	case walkSegments:
		if size < 64 {
			k.setX(0, ioReturnUnder)
			return
		}
		off := k.u64(data)
		if off >= md.size {
			k.setX(0, map[bool]uint64{true: ioReturnOverrun, false: 0xe00002bd}[off == md.size]) // kIOReturnInternalError
			return
		}
		k.write(data+8, le64(phys+off, md.size-off))
		k.write(data+40, le64(0, off+md.size-off, 0))
	default:
		k.setX(0, ioReturnBadArg)
		return
	}
	k.setX(0, 0)
}

// dmaOfPieces is dmaCommandOperation of a descriptor whose memory is in several runs: its
// characteristics are of them all (one range, as the program gave it, of so many pages, the
// highest of them), and a walk gives the run an offset is in, from that offset to the run's end.
func (k *kextHost) dmaOfPieces(md *kextMemDesc, op uint32, data, size uint64) {
	const (
		opMask          = 0xff000000
		walkSegments    = 0x01000000
		characteristics = 0x02000000
		dmaActive       = 0x03000000
		ioReturnOverrun = 0xe00002e8
		ioReturnBadArg  = 0xe00002c2
		ioReturnUnder   = 0xe00002e7
	)
	k.setX(0, 0)
	switch op & opMask {
	case characteristics:
		if size < 32 {
			k.setX(0, ioReturnUnder)
			return
		}
		var pages, highest uint64
		for _, piece := range md.pieces {
			first, last := piece.kextAddr/pageSize, (piece.kextAddr+piece.size-1)/pageSize
			pages, highest = pages+last-first+1, max(highest, last)
		}
		b := make([]byte, 32)
		le.PutUint64(b, md.size)
		le.PutUint32(b[8:], 1)
		le.PutUint32(b[12:], uint32(pages))
		le.PutUint32(b[16:], uint32(md.pieces[0].kextAddr&(pageSize-1))|^uint32(pageSize-1))
		le.PutUint32(b[20:], uint32(highest))
		le.PutUint32(b[24:], md.options&ioDirectionMask)
		b[28] = 1
		k.write(data, b)
	case dmaActive:
	case walkSegments:
		if size < 64 {
			k.setX(0, ioReturnUnder)
			return
		}
		off := k.u64(data)
		if off >= md.size {
			k.setX(0, map[bool]uint64{true: ioReturnOverrun, false: 0xe00002bd}[off == md.size]) // kIOReturnInternalError
			return
		}
		piece, _ := md.pieceAt(off)
		k.write(data+8, le64(piece.kextAddr+off-piece.off, piece.off+piece.size-off))
		k.write(data+40, le64(0, md.size, 0))
	default:
		k.setX(0, ioReturnBadArg)
	}
}

// kpiMDGetPhysicalSegment is getPhysicalSegment(offset, &length, options) of a descriptor the
// host keeps: its memory is one run, at the physical address it is at (as the DMA commands
// over it have it), or with _kIOMemorySourceSegment the kernel's address of it; past its end
// there is none (IOMemoryDescriptor.cpp). The host's memory has no system mapper in front of it.
func kpiMDGetPhysicalSegment(k *kextHost) {
	const sourceSegment = 0x2000 // _kIOMemorySourceSegment
	md, off, lenOut, options := k.memDescs[k.x(0)], k.x(1), k.x(2), uint32(k.x(3))
	if md == nil {
		k.passThrough = true
		return
	}
	if lenOut != 0 {
		k.write(lenOut, le64(0))
	}
	if off >= md.size {
		k.setX(0, 0)
		return
	}
	at := md.kextAddr
	if piece, i := md.pieceAt(off); at == 0 && i >= 0 {
		// A program's memory in several runs: the run the offset is in, to its end.
		if lenOut != 0 {
			k.write(lenOut, le64(piece.off+piece.size-off))
		}
		k.setX(0, piece.kextAddr+off-piece.off)
		return
	}
	if at == 0 {
		stopKind(StopUnimplemented, "kext a physical segment of memory that is not the kernel's (a program's, not mapped)\n%s", k.backtrace())
	}
	if at >= kextMMIOBase && options&sourceSegment == 0 {
		at -= kextMMIOBase
	}
	if lenOut != 0 {
		k.write(lenOut, le64(md.size-off))
	}
	k.setX(0, at+off)
}

func kpiMDGetPageCounts(k *kextHost) {
	md := k.memDescs[k.x(0)]
	resPtr, dirtyPtr := k.x(1), k.x(2)
	var pages uint64
	if md != nil {
		pages = align(md.size, pageSize) / pageSize
	}
	if resPtr != 0 {
		k.write(resPtr, le64(pages))
	}
	if dirtyPtr != 0 {
		k.write(dirtyPtr, le64(pages))
	}
	k.setX(0, 0)
}

func kpiMDGetID(k *kextHost) {
	k.setX(0, k.x(0))
}

// kpiMDGetDMAMapLength is getDMAMapLength(&offset) of a descriptor the host keeps: the length
// of the whole pages its one run of memory lies in, and how far into the first of them it
// starts; of one with no memory, its length and none (IOMemoryDescriptor.cpp).
func kpiMDGetDMAMapLength(k *kextHost) {
	md := k.memDescs[k.x(0)]
	if md == nil {
		k.setX(0, 0)
		return
	}
	at := md.kextAddr
	if md.userProc != nil {
		at = md.userAddr
	}
	into, length := at&(pageSize-1), md.size
	if md.size == 0 || at == 0 {
		into = 0
	} else {
		length = align(into+md.size, pageSize)
	}
	if out := k.x(1); out != 0 {
		k.write(out, le64(into))
	}
	k.setX(0, length)
}

func kpiMDReadBytes(k *kextHost) {
	// readBytes(this, IOByteCount offset, void *bytes, IOByteCount withLength) -> IOByteCount
	md := k.memDescs[k.x(0)]
	offset, dst, length := k.x(1), k.x(2), k.x(3)
	if md == nil || offset >= md.size || length == 0 {
		k.setX(0, 0)
		return
	}
	n := min(length, md.size-offset)
	if md.shared != nil {
		dataLen := uint64(len(md.shared.data))
		if md.subOffset > dataLen || offset > dataLen-md.subOffset || n > dataLen-md.subOffset-offset {
			k.setX(0, 0)
			return
		}
		off := md.subOffset + offset
		k.write(dst, md.shared.data[off:off+n])
	} else if md.userProc != nil {
		if offset > ^uint64(0)-md.userAddr {
			k.setX(0, 0)
			return
		}
		data, ok := guardedGuestRead(md.userProc, md.userAddr+offset, n)
		if !ok {
			k.setX(0, 0)
			return
		}
		k.write(dst, data)
	} else if md.kextAddr != 0 {
		k.write(dst, k.read(md.kextAddr+offset, n))
	} else {
		k.setX(0, 0)
		return
	}
	k.setX(0, n)
}

func kpiMDWriteBytes(k *kextHost) {
	// writeBytes(this, IOByteCount offset, const void *bytes, IOByteCount withLength) -> IOByteCount
	md := k.memDescs[k.x(0)]
	offset, src, length := k.x(1), k.x(2), k.x(3)
	if md == nil || offset >= md.size || length == 0 {
		k.setX(0, 0)
		return
	}
	n := min(length, md.size-offset)
	// No bytes zero the range (bzero_phys), as the kernel's writeBytes does.
	data := make([]byte, n)
	if src != 0 {
		data = k.read(src, n)
	}
	if md.shared != nil {
		dataLen := uint64(len(md.shared.data))
		if md.subOffset > dataLen || offset > dataLen-md.subOffset || n > dataLen-md.subOffset-offset {
			k.setX(0, 0)
			return
		}
		off := md.subOffset + offset
		copy(md.shared.data[off:off+n], data)
	} else if md.userProc != nil {
		if offset > ^uint64(0)-md.userAddr || !guardedGuestWrite(md.userProc, md.userAddr+offset, data) {
			k.setX(0, 0)
			return
		}
	} else if md.kextAddr != 0 {
		k.write(md.kextAddr+offset, data)
	} else {
		k.setX(0, 0)
		return
	}
	k.setX(0, n)
}

func kpiMemDescFree(k *kextHost) {
	obj := k.x(0)
	if md := k.memDescs[obj]; md != nil {
		delete(k.memDescs, obj)
		if md.shared != nil {
			k.unmapSharedInKext(md.shared)
			md.shared.release()
		}
		k.dropPieces(md.pieces)
		if p := k.procForTask(md.ownerTask); p != nil && p.exited {
			k.tryReleaseTask(p)
		}
	}
	if fn, ok := k.symByName["__ZN8OSObject4freeEv"]; ok {
		k.call(fn, obj)
	}
	k.setX(0, 0)
}

func kpiMemMapGetAddress(k *kextHost) {
	if mm := k.memMaps[k.x(0)]; mm != nil {
		k.setX(0, mm.guestAddr)
		return
	}
	k.setX(0, 0)
}

func kpiMemMapGetLength(k *kextHost) {
	if mm := k.memMaps[k.x(0)]; mm != nil {
		k.setX(0, mm.length)
		return
	}
	k.setX(0, 0)
}

// kpiMemMapGetPhysicalAddress is IOMemoryMap::getPhysicalAddress: the host's memory is at its
// physical address, and a device's registers, mapped in the devices' window, are at theirs.
func kpiMemMapGetPhysicalAddress(k *kextHost) {
	if mm := k.memMaps[k.x(0)]; mm != nil {
		at := mm.kextAddr
		if at >= kextMMIOBase && k.deviceAt(at-kextMMIOBase, 1) != nil {
			at -= kextMMIOBase
		}
		k.setX(0, at)
		return
	}
	k.setX(0, 0)
}

func kpiMemMapUnmap(k *kextHost) {
	if mm := k.memMaps[k.x(0)]; mm != nil && mm.proc != nil && mm.guestAddr != 0 {
		if !mm.proc.exited && mm.proc.uc != nil {
			start := mm.guestAddr &^ (pageSize - 1)
			end := align(mm.guestAddr+mm.length, pageSize)
			mm.proc.unmap(start, end)
		}
		mm.guestAddr = 0
	}
	k.setX(0, 0)
}

func kpiMemMapFree(k *kextHost) {
	obj := k.x(0)
	if mm := k.memMaps[obj]; mm != nil {
		if mm.proc != nil && mm.guestAddr != 0 {
			if !mm.proc.exited && mm.proc.uc != nil {
				start := mm.guestAddr &^ (pageSize - 1)
				end := align(mm.guestAddr+mm.length, pageSize)
				mm.proc.unmap(start, end)
			}
			mm.guestAddr = 0
		}
		delete(k.memMaps, obj)
		if mm.descObj != 0 {
			k.releaseOSObject(mm.descObj)
		}
		if mm.proc != nil && mm.proc.exited {
			k.tryReleaseTask(mm.proc)
		}
	}
	if fn, ok := k.symByName["__ZN8OSObject4freeEv"]; ok {
		k.call(fn, obj)
	}
	k.setX(0, 0)
}

// ---- Task / Proc / CopyIO / Mach Port Bridge ----

func kpiTaskReference(k *kextHost) {
	t := k.x(0)
	if _, ok := k.taskToProc[t]; ok {
		k.taskRefs[t]++
	}
	k.setX(0, 0)
}

func kpiTaskDeallocate(k *kextHost) {
	t := k.x(0)
	if p, ok := k.taskToProc[t]; ok {
		if k.taskRefs[t] > 0 {
			k.taskRefs[t]--
		}
		if k.taskRefs[t] <= 0 && p.exited {
			k.tryReleaseTask(p)
		}
	}
	k.setX(0, 0)
}

// kpiTaskOfTokenPort is task_id_token_port_name_to_task(name, &task): the task a token of a
// task's identity stands for, by the current process's name for the token (see taskToken), with
// a reference for the caller, as IOSurface asks whose memory a surface is to count as. A name of
// nothing and one with no right to send are no token, as any other port is (xnu's
// port_name_to_task_id_token). Nowhere to put the task is not looked at there, and the kernel
// would fault.
func kpiTaskOfTokenPort(k *kextHost) {
	const kernNotFound = 56
	var token taskToken
	is := false
	if p := k.currentProcess(); p != nil {
		if r := p.names[uint32(k.x(0))]; r != nil && r.sends != 0 && r.port != nil && !r.port.dead {
			token, is = r.port.object.(taskToken)
		}
	}
	switch {
	case !is:
		k.setX(0, kernInvalidArg)
	case token.of.exited:
		k.setX(0, kernNotFound)
	case k.x(1) == 0:
		stopKind(StopUnimplemented, "kext task_id_token_port_name_to_task with nowhere to put the task\n%s", k.backtrace())
	default:
		task := k.taskFor(token.of)
		k.taskRefs[task]++
		k.write(k.x(1), le64(task))
		k.setX(0, 0)
	}
}

// kpiMDSetOwnership is IOMemoryDescriptor::setOwnership(task, ledger tag, flags), which asks
// what mach_memory_entry_ownership does (tests/kernel/mach/surfaceowner.c). No task leaves the
// owner as it is; the kernel's task is another than the caller's, with no entitlement to accept.
// A kext that says it asks for itself (VM_LEDGER_FLAG_FROM_KERNEL) needs no entitlement of the
// process it runs for.
// limit(source-only): the flag VM_LEDGER_FLAG_FROM_KERNEL of IOMemoryDescriptor::setOwnership has it look at no entitlement
// limit(source-only): memory given to the kernel's task by IOMemoryDescriptor::setOwnership needs the entitlement com.apple.private.memory.ownership_transfer
// limit(diverge): memory a kext allocated (an IOSurface's) that is given to another task, or another ledger tag, is not counted as that task's: its memory ledgers stay as they were
func kpiMDSetOwnership(k *kextHost) {
	task, tag, flags := k.x(1), uint32(k.x(2)), uint32(k.x(3))
	owner := k.procForTask(task)
	if owner == nil && task != 0 && task != kextTaskAddr {
		stopKind(StopUnimplemented, "kext IOMemoryDescriptor::setOwnership to %#x, which is no task\n%s", task, k.backtrace())
	}
	const fromKernel = 4
	var allowed bool
	switch p := k.currentProcess(); {
	case p == nil || flags&fromKernel != 0:
		allowed = true
	case task == kextTaskAddr:
		allowed = p.hasBoolEntitlement("com.apple.private.memory.ownership_transfer")
	default:
		allowed = p.mayGiveMemory(owner, tag, flags)
	}
	switch {
	case flags&^(3|fromKernel) != 0:
		k.setX(0, kernInvalidArg)
	case !allowed:
		k.setX(0, kernNoAccess)
	case tag > ledgerNeural && tag != ^uint32(0):
		k.setX(0, kernInvalidArg)
	default:
		k.setX(0, 0)
	}
}

func kpiCurrentTask(k *kextHost) {
	k.setX(0, k.taskFor(k.currentProcess()))
}

func kpiCurrentThread(k *kextHost) {
	k.setX(0, k.currentThread())
}

func kpiGetBSDTaskInfo(k *kextHost) {
	if k.x(0) == kextTaskAddr {
		k.setX(0, k.kernelProc())
		return
	}
	p := k.procForTask(k.x(0))
	if p == nil {
		k.setX(0, 0)
		return
	}
	k.amfiFor(p)
	k.setX(0, k.bsdProcFor(p))
}

func kpiGetTaskMap(k *kextHost) {
	// Return the task pointer itself as its vm_map_t token.
	k.setX(0, k.x(0))
}

func kpiVMMapPageSize(k *kextHost) {
	k.setX(0, pageSize)
}

func (k *kextHost) kernelProc() uint64 {
	if addr := k.symByName["_kernproc"]; addr != 0 {
		return k.u64(addr)
	}
	return 0
}

// processArg recognizes the kernel's own proc as well as guest procs.
// A nil Process means kernproc, never an unknown or missing argument.
func (k *kextHost) processArg(call string) *Process {
	at := k.x(0)
	p := k.bsdToProc[at]
	if p == nil && (at == 0 || at != k.kernelProc()) {
		stopKind(StopUnimplemented, "kext %s for an unknown process (%#x)\n%s", call, at, k.backtrace())
	}
	return p
}

func (k *kextHost) currentProcess() *Process {
	if k.thread != nil {
		return nil
	}
	return k.caller
}

// current_proc never returns NULL (bsd/kern/bsd_stubs.c). A separate
// kernel thread has no user process and uses kernproc.
func kpiCurrentProc(k *kextHost) {
	if p := k.currentProcess(); p != nil {
		k.setX(0, k.bsdProcFor(p))
		return
	}
	if proc := k.kernelProc(); proc != 0 {
		k.setX(0, proc)
		return
	}
	stopKind(StopUnimplemented, "current_proc without a kernel process")
}

func kpiProcSelf(k *kextHost) {
	kpiCurrentProc(k)
}

func kpiProcPID(k *kextHost) {
	if k.x(0) == 0 {
		k.setX(0, uint64(^uint32(0))) // proc_pid(PROC_NULL) returns -1
		return
	}
	if p := k.processArg("proc_pid"); p != nil {
		k.setX(0, uint64(p.pid))
		return
	}
	k.setX(0, 0)
}

// proc_pidversion returns p_idversion (bsd/kern/kern_proc.c), the
// version in the audit token. It changes on exec even if the PID is kept.
func kpiProcPIDVersion(k *kextHost) {
	if p := k.processArg("proc_pidversion"); p != nil {
		k.setX(0, uint64(p.version))
		return
	}
	k.setX(0, 0) // PID 0 has version zero (tests/kernel/proc/unique.c).
}

func kpiProcSelfPID(k *kextHost) {
	if p := k.currentProcess(); p != nil {
		k.setX(0, uint64(p.pid))
		return
	}
	k.setX(0, 0)
}

func kpiProcName(k *kextHost) {
	// proc_name(int pid, char *buf, int size)
	pid := uint32(k.x(0))
	buf, size := k.x(1), int(k.x(2))
	name := "kernel_task"
	if p := k.m.process(pid); p != nil {
		name = p.name
	}
	if size > 0 && buf != 0 {
		out := []byte(name)
		if len(out) >= size {
			out = out[:size-1]
		}
		k.write(buf, append(out, 0))
	}
	k.setX(0, 0)
}

func kpiProcSelfName(k *kextHost) {
	buf, size := k.x(0), int(k.x(1))
	name := "kernel_task"
	if p := k.currentProcess(); p != nil {
		name = p.name
	}
	if size > 0 && buf != 0 {
		out := []byte(name)
		if len(out) >= size {
			out = out[:size-1]
		}
		k.write(buf, append(out, 0))
	}
	k.setX(0, 0)
}

func kpiProcUniqueID(k *kextHost) {
	if p := k.processArg("proc_uniqueid"); p != nil {
		k.setX(0, p.unique)
		return
	}
	k.setX(0, 0)
}

// cs_identity_get returns the signing identifier in the executable's
// code directory, or NULL without a signed executable (kern_cs.c).
func kpiCSIdentityGet(k *kextHost) {
	p := k.processArg("cs_identity_get")
	if p == nil || !p.signed || p.identity == "" {
		k.setX(0, 0)
		return
	}
	if k.csIdentities == nil {
		k.csIdentities = map[string]uint64{}
	}
	if k.csIdentities[p.identity] == 0 {
		k.csIdentities[p.identity] = k.allocCString(p.identity)
	}
	k.setX(0, k.csIdentities[p.identity])
}

// kpiCSGetCDHash is cs_get_cdhash(proc): the code directory hash of the signature of the
// process's executable (its code signing blob's csb_cdhash, the one csops says), which stays as
// long as the blob does, or none if it is not signed (kern_cs.c).
func kpiCSGetCDHash(k *kextHost) {
	p := k.processArg("cs_get_cdhash")
	if p == nil || !p.signed || p.cdhash == "" {
		k.setX(0, 0)
		return
	}
	if at, ok := k.cdhashes[p.cdhash]; ok {
		k.setX(0, at)
		return
	}
	hash, err := hex.DecodeString(p.cdhash)
	if err != nil {
		stopKind(StopUnimplemented, "kext cs_get_cdhash: %s's code directory hash %q", p.name, p.cdhash)
	}
	at := k.malloc(uint64(len(hash)))
	k.write(at, hash)
	if k.cdhashes == nil {
		k.cdhashes = map[string]uint64{}
	}
	k.cdhashes[p.cdhash] = at
	k.setX(0, at)
}

const copyIOMaxSize = 0x4000000 // XNU COPYIO_MAX_SIZE (64 MiB)

// guardedGuestRead reads guest memory, converting Process.read's fault panic into ok=false so
// kernel copyin/readBytes can return EFAULT/0 to the kext without unwinding k.call.
func guardedGuestRead(p *Process, addr, n uint64) (data []byte, ok bool) {
	if p == nil || p.exited || p.uc == nil {
		return nil, false
	}
	prev := p.checkProt
	p.checkProt = true
	defer func() {
		p.checkProt = prev
		if r := recover(); r != nil {
			if _, isFault := r.(fault); !isFault {
				panic(r)
			}
			data, ok = nil, false
		}
	}()
	return p.read(addr, n), true
}

// guardedGuestWrite writes guest memory, converting Process.write's fault panic into false.
func guardedGuestWrite(p *Process, addr uint64, data []byte) (ok bool) {
	if p == nil || p.exited || p.uc == nil {
		return false
	}
	prev := p.checkProt
	p.checkProt = true
	defer func() {
		p.checkProt = prev
		if r := recover(); r != nil {
			if _, isFault := r.(fault); !isFault {
				panic(r)
			}
			ok = false
		}
	}()
	p.write(addr, data)
	return true
}

func kpiCopyin(k *kextHost) {
	// copyin(user_addr_t uaddr, void *kaddr, size_t len) -> int
	uaddr, kaddr, length := k.x(0), k.x(1), k.x(2)
	if length == 0 {
		k.setX(0, 0)
		return
	}
	p := k.currentProcess()
	if p == nil || length > copyIOMaxSize || uaddr > ^uint64(0)-length {
		k.setX(0, eFAULT)
		return
	}
	data, ok := guardedGuestRead(p, uaddr, length)
	if !ok {
		k.setX(0, eFAULT)
		return
	}
	k.write(kaddr, data)
	k.setX(0, 0)
}

func kpiCopyout(k *kextHost) {
	// copyout(const void *kaddr, user_addr_t uaddr, size_t len) -> int
	kaddr, uaddr, length := k.x(0), k.x(1), k.x(2)
	if length == 0 {
		k.setX(0, 0)
		return
	}
	p := k.currentProcess()
	if p == nil || length > copyIOMaxSize || uaddr > ^uint64(0)-length {
		k.setX(0, eFAULT)
		return
	}
	data := k.read(kaddr, length)
	if !guardedGuestWrite(p, uaddr, data) {
		k.setX(0, eFAULT)
		return
	}
	k.setX(0, 0)
}

func (k *kextHost) goToOSObject(v any) uint64 {
	switch val := v.(type) {
	case bool:
		if fn := k.symByName["__ZN9OSBoolean11withBooleanEb"]; fn != 0 {
			var b uint64
			if val {
				b = 1
			}
			return k.call(fn, b)
		}
	case string:
		if fn := k.symByName["__ZN8OSString11withCStringEPKc"]; fn != 0 {
			cs := k.allocCString(val)
			obj := k.call(fn, cs)
			k.free(cs)
			return obj
		}
	case int64:
		if fn := k.symByName["__ZN8OSNumber10withNumberEyj"]; fn != 0 {
			return k.call(fn, uint64(val), 64)
		}
	case uint64:
		if fn := k.symByName["__ZN8OSNumber10withNumberEyj"]; fn != 0 {
			return k.call(fn, val, 64)
		}
	case uint32:
		if fn := k.symByName["__ZN8OSNumber10withNumberEyj"]; fn != 0 {
			return k.call(fn, uint64(val), 32)
		}
	case map[string]any:
		entries := make(derDict, 0, len(val))
		for _, key := range slices.Sorted(maps.Keys(val)) {
			entries = append(entries, derKV{key: key, val: val[key]})
		}
		return k.goToOSObject(entries)
	case []byte:
		if fn := k.symByName["__ZN6OSData9withBytesEPKvj"]; fn != 0 {
			var buf uint64
			if len(val) > 0 {
				buf = k.malloc(uint64(len(val)))
				k.write(buf, val)
				defer k.free(buf)
			}
			return k.call(fn, buf, uint64(len(val)))
		}
	case []any:
		arrFn := k.symByName["__ZN7OSArray12withCapacityEj"]
		setFn := k.symByName["__ZN7OSArray9setObjectEPK15OSMetaClassBase"]
		if arrFn != 0 && setFn != 0 {
			arr := k.call(arrFn, uint64(max(len(val), 1)))
			if arr == 0 {
				return 0
			}
			for _, elem := range val {
				e := k.goToOSObject(elem)
				if e == 0 {
					k.releaseOSObject(arr)
					return 0
				}
				ok := k.call(setFn, arr, e)
				k.releaseOSObject(e)
				if ok == 0 {
					k.releaseOSObject(arr)
					return 0
				}
			}
			return arr
		}
	case derDict:
		setFn := k.symByName["__ZN12OSDictionary9setObjectEPKcPK15OSMetaClassBase"]
		if setFn != 0 {
			dict := k.newOSDictionary(uint64(max(len(val), 1)))
			if dict == 0 {
				return 0
			}
			for _, entry := range val {
				e := k.goToOSObject(entry.val)
				if e == 0 {
					k.releaseOSObject(dict)
					return 0
				}
				ks := k.allocCString(entry.key)
				ok := k.call(setFn, dict, ks, e)
				k.free(ks)
				k.releaseOSObject(e)
				if ok == 0 {
					k.releaseOSObject(dict)
					return 0
				}
			}
			return dict
		}
	}
	return 0
}

// kpiClientHasPrivilege is IOUserClient::clientHasPrivilege(securityToken, privilegeName) for
// the administrator's privilege ("root") and local-user privilege ("local"): the token is a
// task, "root" checks that its user is 0, and "local" checks CopyConsoleUser(uid) against the
// registry root's IOConsoleUsers (which has no logged-in console users, so it returns
// kIOReturnNotPrivileged, per iokit/Kernel/IOUserClient.cpp). Other privileges stop the run.
func kpiClientHasPrivilege(k *kextHost) {
	privilege := k.cstr(k.x(1))
	if privilege == "root" && k.x(0) == kextTaskAddr {
		// The kernel's own task, whose security token is the kernel's (KERNEL_SECURITY_TOKEN),
		// user 0.
		k.setX(0, 0)
		return
	}
	proc := k.procForTask(k.x(0))
	if proc == nil {
		stopKind(StopUnimplemented, "kext IOUserClient::clientHasPrivilege(%#x, %q)\n%s", k.x(0), privilege, k.backtrace())
	}
	switch privilege {
	case "root":
		if proc.uid != 0 {
			k.setX(0, ioReturnNotPrivileged)
			return
		}
		k.setX(0, 0)
	case "local":
		// limit(diverge): IOUserClient::clientHasPrivilege("local") always returns kIOReturnNotPrivileged because IOConsoleUsers is never populated on the registry root.
		k.setX(0, ioReturnNotPrivileged)
	default:
		stopKind(StopUnimplemented, "kext IOUserClient::clientHasPrivilege(%#x, %q)\n%s", k.x(0), privilege, k.backtrace())
	}
}

// IOTaskHasEntitlement (iokit/bsddev/IOKitBSDInit.cpp) asks AMFI for
// a Boolean on the specified task. Only a null task means the caller.
// A string or array under the same key does not grant this check.
func kpiTaskHasEntitlement(k *kextHost) {
	task, key := k.x(0), k.x(1)
	p := k.procForTask(task)
	if task == 0 {
		p = k.currentProcess()
	}
	if p == nil || key == 0 {
		k.setX(0, 0)
		return
	}
	ents, ok := p.parsedEntitlements()
	if !ok {
		stopKind(StopUnimplemented, "kext IOTaskHasEntitlement: unreadable entitlements of %s", p.name)
	}
	value, _ := ents.get(k.cstr(key))
	granted, _ := value.(bool)
	k.setX(0, uint64(truth(granted)))
}

func kpiCopyClientEntitlement(k *kextHost) {
	// IOUserClient::copyClientEntitlement(task_t task, const char *entitlement) -> OSObject*
	proc := k.procForTask(k.x(0))
	key := k.cstr(k.x(1))
	if proc != nil && key != "" {
		if ents := proc.targetEntitlements(); ents != nil {
			if val, present := ents.get(key); present {
				if obj := k.goToOSObject(val); obj != 0 {
					k.setX(0, obj)
					return
				}
				stopKind(StopUnimplemented, "kext IOUserClient::copyClientEntitlement for held entitlement %q", key)
			}
		} else if strings.Contains(proc.entitlements, "<key>"+key+"</key>") {
			stopKind(StopUnimplemented, "kext IOUserClient::copyClientEntitlement for held entitlement %q", key)
		}
	}
	k.setX(0, 0)
}

func kpiCopyPortNameForObjectInTask(k *kextHost) {
	// IOUserClient::copyPortNameForObjectInTask(task_t task, OSObject *object, mach_port_name_t *port_name) -> IOReturn
	task, obj, outPortName := k.x(0), k.x(1), k.x(2)
	proc := k.procForTask(task)
	if proc == nil || obj == 0 || outPortName == 0 {
		k.setX(0, ioReturnBadArgument)
		return
	}
	k.write(outPortName, le32(k.identSendRight(proc, obj)))
	k.setX(0, 0)
}

// identSendRight gives proc a send right to the port that stands for a kernel object (an
// IKOT_IOKIT_IDENT port, which no request is made of): the same port for the object each time,
// which holds a reference to it until the last right to it goes.
func (k *kextHost) identSendRight(proc *Process, obj uint64) uint32 {
	key := (&kextObjPort{objAddr: obj, ident: true}).key()
	q := k.objPorts[key]
	if q == nil || q.dead {
		// Retain the OSObject on behalf of the Mach port right.
		k.retainOSObject(obj)
		q = &port{m: k.m, object: &kextObjPort{k: k, objAddr: obj, ident: true}}
		k.objPorts[key] = q
	}
	return proc.sendRight(q)
}

// makeSendRight is where iokit_make_send_right(task, object, kind) is, which has no name the
// kernel exports, and the kind of its ident ports: the call IOUserClient::copyPortNameForObjectInTask
// makes, and the kind it gives it (iokit/Kernel/IOUserClient.cpp).
func (k *kextHost) makeSendRight() (fn uint64, ident uint32) {
	copyName := k.afterBTI(k.symByName["__ZN12IOUserClient27copyPortNameForObjectInTaskEP4taskP8OSObjectPj"])
	if copyName == 0 {
		return 0, 0
	}
	found := false
	for i := range 12 {
		w := k.origWord(copyName + uint64(i*4))
		if w&0xFFE0001F == 0x52800002 { // mov w2, #imm
			ident, found = w>>5&0xFFFF, true
		}
		if w>>26 == 0x25 { // bl
			if !found {
				return 0, 0
			}
			return uint64(int64(copyName) + int64(i*4) + int64(int32(w<<6)>>4)), ident
		}
	}
	return 0, 0
}

// kpiIOKitMakeSendRight is iokit_make_send_right(task, object, kind): a send right in the task
// to the port that stands for a kernel object, by its name there; none for no object. The kernel
// makes one so to hand a dext's check-in token to kernelmanagerd (OSKext::patchDextLaunchRequests).
// Ports of other kinds (a service's, a connection's) are made here as the requests that give
// them out are answered, and one made by the kernel itself stops.
func kpiIOKitMakeSendRight(k *kextHost) {
	task, obj, kind := k.x(0), k.x(1), uint32(k.x(2))
	if obj == 0 {
		k.setX(0, 0)
		return
	}
	if _, ident := k.makeSendRight(); kind != ident {
		stopKind(StopUnimplemented, "kext iokit_make_send_right of a %s for a port of kind %d, which is not an object's ident port\n%s", k.objectClassName(obj), kind, k.backtrace())
	}
	proc := k.procForTask(task)
	if proc == nil {
		stopKind(StopUnimplemented, "kext iokit_make_send_right of a %s into a task that is no process's\n%s", k.objectClassName(obj), k.backtrace())
	}
	k.setX(0, uint64(k.identSendRight(proc, obj)))
}

func kpiCopyObjectForPortNameInTask(k *kextHost) {
	// IOUserClient::copyObjectForPortNameInTask(task_t task, mach_port_name_t port_name, OSSharedPtr<OSObject> &object) -> IOReturn
	// Note: OSSharedPtr<OSObject> is a single pointer wrapper (OSObject *ptr).
	task, portName, outObjPtr := k.x(0), uint32(k.x(1)), k.x(2)
	proc := k.procForTask(task)
	if proc == nil || outObjPtr == 0 {
		k.setX(0, ioReturnBadArgument)
		return
	}
	r := proc.names[portName]
	if r == nil || r.port == nil || r.port.dead {
		k.setX(0, ioReturnNotFound)
		return
	}
	kop, ok := r.port.object.(*kextObjPort)
	if !ok || kop.objAddr == 0 {
		k.setX(0, ioReturnNotFound)
		return
	}
	k.retainOSObject(kop.objAddr)
	k.write(outObjPtr, le64(kop.objAddr))
	k.setX(0, 0)
}

func kpiExportObjectToClient(k *kextHost) {
	// IOUserClient::exportObjectToClient(this, task_t task, OSObject *obj, io_object_t *clientObj)
	task, obj, outPtr := k.x(1), k.x(2), k.x(3)
	proc := k.procForTask(task)
	if proc == nil || obj == 0 || outPtr == 0 {
		k.setX(0, ioReturnBadArgument)
		return
	}
	q := k.objPorts[obj]
	if q == nil || q.dead {
		k.retainOSObject(obj)
		q = &port{m: k.m, object: &kextObjPort{k: k, objAddr: obj}}
		k.objPorts[obj] = q
	}
	name := proc.sendRight(q)
	k.write(outPtr, le32(name))
	k.setX(0, 0)
}

// ---- Registry / WorkLoop / CommandGate / Time / Logging ----

// Observe the notification for each service, including children terminated
// by a provider. Keep the original kernel notification delivery intact.
func kpiCopyNotifiers(k *kextHost) {
	obj, kind := k.x(0), k.x(1)
	if kind != 0 && k.registered[obj] && kind == k.u64(k.symByName["_gIOTerminatedNotification"]) {
		delete(k.registered, obj)
		if k.m != nil {
			k.m.serviceEvent(k, obj, false, true)
		}
	}
	k.passThrough = true
}

// kpiRegisterService notes the service IOService::registerService(this, options) registers,
// and lets the kernel's own run.
func kpiRegisterService(k *kextHost) {
	thisObj := k.x(0)
	first := !k.registered[thisObj]
	if thisObj != 0 {
		k.registered[thisObj] = true
		if name := k.objectClassName(thisObj); name != "" {
			k.services[name] = thisObj
		}
		if entryName := k.objectEntryName(thisObj); entryName != "" {
			k.serviceNames[entryName] = thisObj
		}
		if k.objectClassName(thisObj) == "AppleNVMeEAN" {
			k.formatEAN(thisObj)
			k.restoreKeys()
		}
	}
	if thisObj != 0 && k.busCatalogued {
		k.catalogueDriversOf(thisObj)
	}
	if thisObj != 0 && k.m != nil {
		k.m.serviceEvent(k, thisObj, first, false)
	}
	// The kernel's own registerService runs on: the service is registered, and matched.
	k.passThrough = true
}

// formatEAN is what a restore does to the machine's EAN (the area of its storage that
// AppleNVMeEAN keeps images in), which nothing on the installed system does: formats it, through
// the driver's user client, whose format is the driver's eanFormat. A machine the host makes has
// not been restored, so one whose EAN is not formatted when its driver registers (isEanFormatted)
// is formatted then, by the driver's own code. The images a restore then writes (its AP ticket)
// are not known, and are left out.
func (k *kextHost) formatEAN(ean uint64) {
	isFormatted, format := k.symByName["__ZN12AppleNVMeEAN14isEanFormattedEv"], k.symByName["__ZN12AppleNVMeEAN9eanFormatEv"]
	if isFormatted == 0 || format == 0 {
		stopKind(StopUnimplemented, "kext host: AppleNVMeEAN registers, and its isEanFormatted or eanFormat, which a restore formats its storage with, is not among the kernel's")
	}
	saved := k.saveRegs()
	defer k.restoreRegs(saved)
	if k.call(isFormatted, ean)&0xff != 0 {
		return
	}
	if ret := uint32(k.call(format, ean)); ret != 0 {
		stopKind(StopUnimplemented, "kext host: AppleNVMeEAN's eanFormat, as a restore formats the machine's EAN, returned %#x", ret)
	}
	k.keysPending = true
}

// restoreKeys is what a restore then has the keystore do, once there is one: make the
// machine's keys anew (its D key, M key and the rest it keeps in the xART of the EAN just
// formatted), as the keystore's user client does for a process entitled to obliterate the D key
// (com.apple.keystore.obliterate-d-key, which the release's mobile_obliterator has), by the
// keystore's own set_env with its reset. Without them the keystore can wrap no key to a class,
// and Apple's APFS driver panics on the first unlock record it is asked to add.
//
// limit(unmeasured): that a restore has the keystore make its keys by the user client's call to obliterate the D key is taken from the keystore's code and mobile_obliterator's entitlement; a restore was not watched.
func (k *kextHost) restoreKeys() {
	keyStore := k.drivers["AppleKeyStore"]
	if !k.keysPending || keyStore == 0 {
		return
	}
	k.keysPending = false
	setEnv := k.symByName["__ZN13AppleKeyStore7set_envEb"]
	if setEnv == 0 {
		stopKind(StopUnimplemented, "kext host: AppleKeyStore's set_env, by which a restore has the keystore make the machine's keys, is not among the kernel's")
	}
	saved := k.saveRegs()
	defer k.restoreRegs(saved)
	k.call(setEnv, keyStore, 1)
}

func kpiWaitForService(k *kextHost) {
	// IOService::waitForService(LIBKERN_CONSUMED OSDictionary *matching, mach_timespec_t *timeout) -> IOService* (not retained)
	if k.bootsIOKit() {
		// On machines that boot the real kernel IOKit (e.g. VirtualMac2,1, which runs real
		// AppleS8000AESAccelerator and IOCatalogue matching), let XNU's own waitForService run
		// unmodified without consuming matching.
		k.passThrough = true
		return
	}
	matching := k.x(0)
	if matching == 0 {
		stopKind(StopUnimplemented, "kext IOService::waitForService: NULL matching dictionary")
	}
	getCount := k.symByName["__ZNK12OSDictionary8getCountEv"]
	if getCount == 0 {
		k.releaseOSObject(matching)
		stopKind(StopUnimplemented, "kext IOService::waitForService: OSDictionary::getCount not found")
	}
	if n := uint32(k.call(getCount, matching)); n != 1 {
		k.releaseOSObject(matching)
		stopKind(StopUnimplemented, "kext IOService::waitForService: unsupported matching dictionary with %d entries", n)
	}
	var found uint64
	var searched string
	getObj := k.symByName["__ZNK12OSDictionary9getObjectEPKc"]
	getCStr := k.symByName["__ZNK8OSString16getCStringNoCopyEv"]
	if getObj != 0 && getCStr != 0 {
		for _, propKey := range []string{"IOProviderClass", "IONameMatch"} {
			ks := k.allocCString(propKey)
			valObj := k.call(getObj, matching, ks)
			k.free(ks)
			if valObj != 0 {
				if cs := k.call(getCStr, valObj); cs != 0 {
					name := k.cstr(cs)
					searched = name
					if svc, _ := k.findMatchingService(name); svc != 0 {
						found = svc
						break
					}
					if name == "IOAESAccelerator" {
						found = k.ensureIOAESAccelerator()
						break
					}
					if k.m != nil {
						k.m.startDriverOf(k.caller, name)
						if svc, _ := k.findMatchingService(name); svc != 0 {
							found = svc
							break
						}
					}
				}
			}
		}
	}
	if found == 0 {
		k.releaseOSObject(matching)
		if searched == "" {
			stopKind(StopUnimplemented, "kext IOService::waitForService: unsupported matching dictionary")
		}
		stopKind(StopUnimplemented, "kext IOService::waitForService: no service matched %q", searched)
	}
	k.releaseOSObject(matching)
	k.setX(0, found)
}

// workLoopFields discovers IOWorkLoop::{gateLock, reserved} offsets dynamically from
// IOWorkLoop::closeGate() (first load from `this` is gateLock, second distinct load from
// `this` is ExpansionData *reserved; zero hardcoded struct offsets).
func (k *kextHost) workLoopFields() (gateLockOff, reservedOff uint64, ok bool) {
	fn := k.symByName["__ZN10IOWorkLoop9closeGateEv"]
	if fn == 0 {
		return 0, 0, false
	}
	thisMask := uint32(1 << 0) // x0 initially holds `this`
	for i := range 48 {
		w := k.origWord(fn + uint64(i*4))
		if i > 1 && isPrologueStart(w) {
			break
		}
		if w&0xFFE0FFE0 == 0xAA0003E0 { // mov xd, xm
			rd, rm := w&0x1F, (w>>16)&0x1F
			if thisMask&(1<<rm) != 0 {
				thisMask |= 1 << rd
			} else {
				thisMask &^= 1 << rd
			}
			continue
		}
		if w&0xFFC00000 == 0xF9400000 { // ldr Xt, [Xn, #imm12*8]
			rd, rn := w&0x1F, (w>>5)&0x1F
			off := uint64((w>>10)&0xFFF) * 8
			if thisMask&(1<<rn) != 0 && off != 0 {
				if gateLockOff == 0 {
					gateLockOff = off
				} else if off != gateLockOff {
					reservedOff = off
					return gateLockOff, reservedOff, true
				}
			}
			thisMask &^= 1 << rd
		}
		if isReturnInsn(w) {
			break
		}
	}
	return gateLockOff, reservedOff, gateLockOff != 0
}

// workLoopReservedSize reads sizeof(IOWorkLoop::ExpansionData) dynamically from
// IOWorkLoop::init()'s kalloc_type_view or bzero argument when available.
func (k *kextHost) workLoopReservedSize() uint64 {
	fn := k.symByName["__ZN10IOWorkLoop4initEv"]
	if fn == 0 {
		return 0
	}
	kallocType := k.symByName["_kalloc_type_impl_external"]
	ioMallocType := k.symByName["_IOMallocTypeImpl"]
	bzero := k.symByName["_bzero"]
	var regs [32]uint64
	for i := range 32 {
		pc := fn + uint64(i*4)
		w := k.origWord(pc)
		if i > 1 && isPrologueStart(w) {
			break
		}
		if rd, page, ok := decodeADRP(pc, w); ok {
			regs[rd] = page
		} else if rd, rn, imm, ok := decodeADDImm(w); ok {
			regs[rd] = regs[rn] + imm
		} else if w&0xFFE00000 == 0x52800000 { // movz wD, #imm16
			regs[w&0x1F] = uint64((w >> 5) & 0xFFFF)
		} else if isBL, _, dst := decodeBranch(pc, w); isBL {
			if ((kallocType != 0 && dst == kallocType) || (ioMallocType != 0 && dst == ioMallocType)) && regs[0] != 0 {
				if sz := k.kallocTypeSize(regs[0], "IOWorkLoop::init"); sz > 0 && sz <= pageSize {
					return sz
				}
			}
			if bzero != 0 && dst == bzero && regs[1] > 0 && regs[1] <= pageSize {
				return regs[1]
			}
		}
		if isReturnInsn(w) {
			break
		}
	}
	return 0
}

func kpiWorkLoopAlloc(k *kextHost) {
	obj := k.allocClass("IOWorkLoop")
	if obj == 0 {
		stopKind(StopUnimplemented, "kext IOWorkLoop::workLoop: allocClass(IOWorkLoop) returned NULL")
	}
	if fn, ok := k.symByName["__ZN8OSObject4initEv"]; ok {
		k.call(fn, obj)
	}
	gateOff, resOff, ok := k.workLoopFields()
	if !ok {
		stopKind(StopUnimplemented, "kext IOWorkLoop::workLoop: cannot determine IOWorkLoop::gateLock offset")
	}
	allocLock := k.symByName["_IORecursiveLockAlloc"]
	if allocLock == 0 {
		stopKind(StopUnimplemented, "kext IOWorkLoop::workLoop: _IORecursiveLockAlloc not found")
	}
	lock := k.call(allocLock)
	if lock == 0 {
		stopKind(StopUnimplemented, "kext IOWorkLoop::workLoop: _IORecursiveLockAlloc returned NULL")
	}
	k.write(obj+gateOff, le64(lock))
	if resOff != 0 {
		resSize := k.workLoopReservedSize()
		if resSize == 0 {
			stopKind(StopUnimplemented, "kext IOWorkLoop::workLoop: cannot determine IOWorkLoop::ExpansionData size")
		}
		k.write(obj+resOff, le64(k.mallocZero(resSize)))
	}
	k.setX(0, obj)
}

type kextCmdGate struct {
	owner  uint64
	action uint64
	loop   uint64 // the work loop it was added to
}

func kpiCommandGateAlloc(k *kextHost) {
	// IOCommandGate::commandGate(OSObject *owner, Action action)
	owner, action := k.x(0), k.x(1)
	obj := k.allocClass("IOCommandGate")
	if obj != 0 {
		if fn, ok := k.symByName["__ZN8OSObject4initEv"]; ok {
			k.call(fn, obj)
		}
	} else {
		obj = k.mallocZero(128)
	}
	k.cmdGates[obj] = kextCmdGate{owner: owner, action: action}
	k.setX(0, obj)
}

// kpiCommandGateInit is IOCommandGate::init(owner, action), for a gate made other than by
// commandGate (IOCommandPool's, made inline): the gate is taken as commandGate's is.
func kpiCommandGateInit(k *kextHost) {
	gate := k.x(0)
	k.cmdGates[gate] = kextCmdGate{owner: k.x(1), action: k.x(2)}
	if fn, ok := k.symByName["__ZN8OSObject4initEv"]; ok {
		k.call(fn, gate)
	}
	k.setX(0, 1)
}

func kpiCommandGateRunAction(k *kextHost) {
	// IOCommandGate::runAction(this, Action action, void *arg0, void *arg1, void *arg2, void *arg3)
	k.runGated(k.cmdGates[k.x(0)], k.x(1), k.x(2), k.x(3), k.x(4), k.x(5))
}

// runGated runs an action with the gate of the work loop closed, which the action may ask
// (IOWorkLoop::inGate), and opens it after.
func (k *kextHost) runGated(gate kextCmdGate, action uint64, args ...uint64) {
	closes, opens := k.symByName["__ZN10IOWorkLoop9closeGateEv"], k.symByName["__ZN10IOWorkLoop8openGateEv"]
	switch {
	case action == 0:
		k.setX(0, ioReturnBadArgument)
		return
	case gate.loop == 0:
		k.setX(0, ioReturnNotReady)
		return
	case closes == 0 || opens == 0:
		stopKind(StopUnimplemented, "kext host: IOWorkLoop's closeGate and openGate were not found in a kernel without names")
	}
	k.call(closes, gate.loop)
	ret := k.call(action, append([]uint64{gate.owner}, args...)...)
	k.call(opens, gate.loop)
	k.setX(0, ret)
}

func kpiCommandGateRunCommand(k *kextHost) {
	// IOCommandGate::runCommand(this, void *arg0, void *arg1, void *arg2, void *arg3)
	gate := k.cmdGates[k.x(0)]
	k.runGated(gate, gate.action, k.x(1), k.x(2), k.x(3), k.x(4))
}

func kpiMachAbsoluteTime(k *kextHost) {
	k.setX(0, k.m.clock.ticks())
}

func kpiClockIntervalToDeadline(k *kextHost) {
	// clock_interval_to_deadline(uint32_t interval, uint32_t scale_factor, uint64_t *result)
	interval := uint64(uint32(k.x(0)))
	scale := uint64(uint32(k.x(1)))
	outPtr := k.x(2)
	now := k.m.clock.ticks()
	ns := interval * scale
	delta := (ns/125)*3 + (ns%125)*3/125
	if outPtr != 0 {
		k.write(outPtr, le64(now+delta))
	}
	k.setX(0, 0)
}

func kpiClockGetUptime(k *kextHost) {
	now := k.m.clock.ticks()
	if out := k.x(0); out != 0 {
		k.write(out, le64(now))
	}
	k.setX(0, 0)
}

func kpiClockGetCalendarMicrotime(k *kextHost) {
	// clock_get_calendar_microtime(clock_sec_t *secs, clock_usec_t *microsecs):
	// on LP64, clock_sec_t is unsigned long (8 bytes) and clock_usec_t is unsigned int (4 bytes).
	now := k.m.clock.wall()
	if secPtr := k.x(0); secPtr != 0 {
		k.write(secPtr, le64(uint64(now.Unix())))
	}
	if usecPtr := k.x(1); usecPtr != 0 {
		k.write(usecPtr, le32(uint32(now.Nanosecond()/1000)))
	}
	k.setX(0, 0)
}

func kpiMicroUptime(k *kextHost) {
	if tvPtr := k.x(0); tvPtr != 0 {
		d := k.m.clock.now().Sub(k.m.clock.boot)
		if d < 0 {
			d = 0
		}
		k.write(tvPtr, le64(uint64(d/time.Second)))
		k.write(tvPtr+8, le32(uint32((d%time.Second)/time.Microsecond)))
		k.write(tvPtr+12, le32(0))
	}
	k.setX(0, 0)
}

func kpiReadRandom(k *kextHost) {
	buf, n := k.x(0), uint64(uint32(k.x(1)))
	if buf != 0 && n > 0 {
		if n > 64<<20 {
			stopf("kext read_random size %d exceeds limit", n)
		}
		b := make([]byte, n)
		_, _ = rand.Read(b)
		k.write(buf, b)
	}
	k.setX(0, 0)
}

func kpiRandom(k *kextHost) {
	var b [4]byte
	_, _ = rand.Read(b[:])
	k.setX(0, uint64(le.Uint32(b[:])&0x7fffffff))
}

// kextThreadCall is a thread call (osfmk/kern/thread_call.c): a function the kernel runs on a
// thread of its own once it is entered, with what it was made with and what it was entered with.
type kextThreadCall struct {
	fn, param0, param1 uint64
	pending            bool
	due                time.Time // when it is to be run, if it was entered for later
}

func kpiThreadCallAlloc(k *kextHost) {
	// thread_call_allocate(func, param0), and with a priority and options, which say on which
	// of the kernel's threads it runs: here there is one.
	fn, param0 := k.x(0), k.x(1)
	call := k.mallocZero(64)
	if !k.threadCallsIdle {
		k.threadCalls[call] = &kextThreadCall{fn: fn, param0: param0}
	}
	k.setX(0, call)
}

func (k *kextHost) threadCall(what string) *kextThreadCall {
	tc := k.threadCalls[k.x(0)]
	if tc == nil && !k.threadCallsIdle {
		tc = k.adoptThreadCall(k.x(0))
	}
	if tc == nil {
		stopKind(StopUnimplemented, "kext %s of a thread call the host did not make (%#x)\n%s", what, k.x(0), k.backtrace())
	}
	return tc
}

// adoptThreadCall takes as the host's a thread call the kernel made itself, where it inlines
// thread_call_allocate (IOService::PMinit's): its function and first parameter are where
// thread_call_allocate_with_options puts them, the function signed or not.
func (k *kextHost) adoptThreadCall(call uint64) *kextThreadCall {
	off := k.threadCallFuncOffset()
	if off == 0 || !k.mappedRange(call+off, 16) {
		return nil
	}
	fn := k.u64(call+off) & (1<<40 - 1) // a signature is above the address
	if !k.mappedRange(fn, 4) {
		return nil
	}
	tc := &kextThreadCall{fn: fn, param0: k.u64(call + off + 8)}
	k.threadCalls[call] = tc
	return tc
}

// threadCallFuncOffset is where a thread call keeps its function, followed by its first
// parameter: where thread_call_allocate_with_options stores its first two arguments together
// (mov xf, x0; mov xp, x1; then stp xf, xp, [x0, #off] in what zalloc gave it).
func (k *kextHost) threadCallFuncOffset() uint64 {
	fn := k.symByName["_thread_call_allocate_with_options"]
	if fn == 0 {
		return 0
	}
	f, p := uint32(32), uint32(32)
	for i := range 40 {
		w := k.origWord(fn + uint64(i*4))
		switch {
		case w&0xFFFFFFE0 == 0xAA0003E0: // mov xd, x0
			f = w & 0x1F
		case w&0xFFFFFFE0 == 0xAA0103E0: // mov xd, x1
			p = w & 0x1F
		case w&0xFFC003E0 == 0xA9000000 && w&0x1F == f && w>>10&0x1F == p: // stp xf, xp, [x0, #off]
			return uint64(int64(int32(w>>15&0x7F)<<25>>25) * 8)
		case w == 0xD65F0FFF || w == 0xD65F03C0: // ret
			return 0
		}
	}
	return 0
}

// kpiThreadCallEnter is thread_call_enter and thread_call_enter1(call, param1): the call is to
// be run, and whether it already was to be is said.
func kpiThreadCallEnter(k *kextHost) {
	tc := k.threadCall("thread_call_enter")
	was := tc.pending || !tc.due.IsZero()
	tc.due = time.Time{}
	tc.param1 = 0
	if k.traps[k.trapPC].name == "_thread_call_enter1" {
		tc.param1 = k.x(1)
	}
	if !tc.pending {
		tc.pending = true
		k.threadCallQueue = append(k.threadCallQueue, k.x(0))
	}
	k.setX(0, uint64(truth(was)))
}

// kpiThreadCallCancel is thread_call_cancel and thread_call_cancel_wait: a call that was to be
// run is not, and whether there was one is said. None is ever running while another call is.
func kpiThreadCallCancel(k *kextHost) {
	tc := k.threadCall("thread_call_cancel")
	was := tc.pending || !tc.due.IsZero()
	tc.pending, tc.due = false, time.Time{}
	k.setX(0, uint64(truth(was)))
}

// kpiThreadCallFree is thread_call_free: a call that is to be run is not freed.
func kpiThreadCallFree(k *kextHost) {
	call := k.x(0)
	if tc := k.threadCall("thread_call_free"); tc.pending || !tc.due.IsZero() {
		k.setX(0, 0)
		return
	}
	delete(k.threadCalls, call)
	k.setX(0, 1)
}

// kpiThreadCallLater is thread_call_enter_delayed(call, deadline): the call is to be run once
// Mach time has reached the deadline, a later one taking the place of the one it had, and
// whether it already was to be run is said. The machine runs it between two turns of its
// threads (runTimers).
func kpiThreadCallLater(k *kextHost) {
	tc := k.threadCall("thread_call_enter_delayed")
	was := tc.pending || !tc.due.IsZero()
	tc.pending, tc.param1 = false, 0
	tc.due = k.m.clock.tickTime(k.x(1))
	if k.m.multiCore() {
		k.m.mcUpdateWakeLocked(tc.due)
	}
	k.setX(0, uint64(truth(was)))
}

// kpiThreadCallLaterInternal is thread_call_enter_delayed_internal(call, alt_func, alt_param0,
// param1, deadline, leeway, flags): the call is to be run with param1 once the deadline is past.
// The leeway lets it run later, and the host runs it as soon as it can.
func kpiThreadCallLaterInternal(k *kextHost) {
	if k.x(0) == 0 {
		stopKind(StopUnimplemented, "kext thread_call_func_delayed of %s: a function, not a thread call, to run later\n%s", k.describeAddr(k.x(1)), k.backtrace())
	}
	tc := k.threadCall("thread_call_enter_delayed")
	was := tc.pending || !tc.due.IsZero()
	tc.pending, tc.param1 = false, k.x(3)
	tc.due = k.m.clock.tickTime(k.x(4))
	if k.m.multiCore() {
		k.m.mcUpdateWakeLocked(tc.due)
	}
	k.setX(0, uint64(truth(was)))
}

func (k *kextHost) nextTimer() (next time.Time) {
	for _, tc := range k.threadCalls {
		next = earlier(next, tc.due)
	}
	for _, t := range k.kernelThreads {
		if t.sleeping || t.asserted != 0 {
			next = earlier(next, t.deadline)
		}
	}
	for _, w := range k.quietWaits {
		next = earlier(next, w.deadline)
	}
	if k.pcie != nil && k.pcie.sound != nil {
		next = earlier(next, k.pcie.sound.nextTimer())
	}
	return next
}

// runTimers runs the thread calls whose time has come, the earliest first, and says when the
// next is due.
func (k *kextHost) runTimers(now time.Time) time.Time {
	for {
		var first uint64
		for addr, tc := range k.threadCalls {
			if tc.due.IsZero() || tc.due.After(now) {
				continue
			}
			if at := k.threadCalls[first]; first == 0 || tc.due.Before(at.due) || tc.due.Equal(at.due) && addr < first {
				first = addr
			}
		}
		if first == 0 {
			break
		}
		tc := k.threadCalls[first]
		tc.due = time.Time{}
		prev := k.caller
		k.caller = nil
		k.call(tc.fn, tc.param0, tc.param1)
		k.caller = prev
	}
	if k.pcie != nil && k.pcie.sound != nil {
		k.pcie.sound.run(now)
	}
	k.endTimedWaits(now)
	if k.callDepth == 0 {
		k.runWoken()
	}
	k.endQuietWaits(now)
	// Read after what ran, which may have set timers of its own and ended waits.
	return k.nextTimer()
}

// runWoken runs the threads whose waits ended, and a service they leave quiet answers its
// waiters before those whose time is up now are told it is; as any call into the kernel, on one
// processor at a time, which a stop lets go of.
func (k *kextHost) runWoken() {
	defer k.m.mcEnterKext()()
	defer k.callingAs(nil)()
	for {
		for k.runPending() {
		}
		if !k.answerQuietWaits() {
			return
		}
	}
}

// kpiWorkLoopEventSource is IOWorkLoop::addEventSource and removeEventSource. A command gate's
// action is run when the gate is asked to, and the work loop has nothing more to do with it.
// Any other source is told its work loop, as the kernel's does, and when it says it has work
// (signalWorkAvailable) the kernel's own checkForWork of it is run once the caller has
// returned, where the kernel's work loop has a thread for it.
func kpiWorkLoopEventSource(k *kextHost) {
	loop, source, what := k.x(0), k.x(1), k.traps[k.trapPC].name
	adds := what == "__ZN10IOWorkLoop14addEventSourceEP13IOEventSource"
	if gate, ok := k.cmdGates[source]; ok {
		gate.loop = 0
		if adds {
			gate.loop = loop
		}
		k.cmdGates[source] = gate
		k.setX(0, 0)
		return
	}
	check := k.virtualMethod(source, "__ZTV13IOEventSource", "__ZN13IOEventSource12checkForWorkEv")
	tell := k.virtualMethod(source, "__ZTV13IOEventSource", "__ZN13IOEventSource11setWorkLoopEP10IOWorkLoop")
	if check == 0 || tell == 0 || k.traps[k.symByName["__ZN10IOWorkLoop19signalWorkAvailableEv"]] == nil {
		// A kernelcache with no symbols in which the source's methods were not found (see
		// eventSourceMethods): it is taken and never run, which limits.md says.
		k.setX(0, 0)
		return
	}
	had := slices.Index(k.eventSources, source)
	switch {
	case adds && had < 0:
		k.eventSources = append(k.eventSources, source)
		k.call(tell, source, loop)
	case !adds && had >= 0:
		k.eventSources = slices.Delete(k.eventSources, had, had+1)
		k.call(tell, source, 0)
	}
	k.setX(0, 0)
}

func kpiWorkLoopSignal(k *kextHost) { k.workToDo = true }

func kpiSysctlByName(k *kextHost) {
	// sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) -> int (XNU errno)
	name := k.cstr(k.x(0))
	oldp, oldlenp, newp := k.x(1), k.x(2), k.x(3)
	if newp != 0 {
		k.setX(0, ePERM)
		return
	}
	var val uint64
	var found bool
	switch name {
	case "hw.cachelinesize":
		val, found = 128, true // Apple Silicon L1/L2 cache line size (matches emulator/bsd.go)
	case "hw.pagesize":
		val, found = pageSize, true
	case "hw.ncpu", "hw.logicalcpu", "hw.physicalcpu", "hw.activecpu":
		val, found = k.m.cpuCount(), true
	}
	if !found {
		k.setX(0, eNOENT)
		return
	}
	if oldlenp == 0 {
		k.setX(0, eINVAL)
		return
	}
	if oldp == 0 {
		k.write(oldlenp, le64(8))
		k.setX(0, 0)
		return
	}
	avail := k.u64(oldlenp)
	if avail == 4 {
		k.write(oldp, le32(uint32(val)))
		k.write(oldlenp, le64(4))
		k.setX(0, 0)
		return
	}
	if avail < 8 {
		k.write(oldlenp, le64(8))
		k.setX(0, eNOMEM)
		return
	}
	k.write(oldp, le64(val))
	k.write(oldlenp, le64(8))
	k.setX(0, 0)
}

func kpiSemaphoreCreate(k *kextHost) {
	// semaphore_create(task_t task, semaphore_t *new_semaphore, int policy, int value) -> kern_return_t
	sem := k.mallocZero(64)
	k.semaphores[sem] = int64(int32(k.x(3)))
	if out := k.x(1); out != 0 {
		k.write(out, le64(sem))
	}
	k.setX(0, 0)
}

func kpiSemaphoreDestroy(k *kextHost) {
	// semaphore_destroy(task_t task, semaphore_t semaphore) -> kern_return_t
	sem := k.x(1)
	delete(k.semaphores, sem)
	k.free(sem)
	k.setX(0, 0)
}

func kpiSemaphoreSignal(k *kextHost) {
	// semaphore_signal(semaphore_t semaphore) -> kern_return_t
	sem := k.x(0)
	if sem != 0 && k.wakeKernelThreads(sem, true, 0) == 0 {
		k.semaphores[sem]++
	}
	k.setX(0, 0)
}

func kpiSemaphoreSignalAll(k *kextHost) {
	// semaphore_signal_all(semaphore_t semaphore): every thread waiting is woken, and the count
	// left at zero.
	sem := k.x(0)
	k.wakeKernelThreads(sem, false, 0)
	if k.semaphores[sem] < 0 {
		k.semaphores[sem] = 0
	}
	k.setX(0, 0)
}

func kpiSemaphoreWait(k *kextHost) {
	// semaphore_wait(semaphore_t semaphore) -> kern_return_t
	sem := k.x(0)
	if k.semaphores[sem] > 0 {
		k.semaphores[sem]--
		k.setX(0, 0)
		return
	}
	// The running kernel thread waits until the semaphore is signalled (KERN_SUCCESS).
	k.sleepKernelThread(sem, "semaphore_wait")
}

// limit(source-only): waitq_wakeup64_all on the global event queues follows XNU's waitq.c. Its result has not been measured inside a live kernel.
func kpiWaitqWakeAll(k *kextHost) {
	if k.x(3)&0xffffffff != 0 || k.x(1) == 0 {
		stopKind(StopUnimplemented, "kext waitq_wakeup64_all event %#x, flags %#x\n%s", k.x(1), k.x(3), k.backtrace())
	}
	if k.wakeKernelThreads(k.x(1), false, k.x(2)&0xffffffff) != 0 {
		k.setX(0, 0)
	} else {
		k.setX(0, kernNotWaiting)
	}
}

// kpiWaitqWakeupNThreads is waitq_wakeup64_nthreads(waitq, event, result, flags, nthreads):
// how many threads waiting on the event it woke, one or all.
func kpiWaitqWakeupNThreads(k *kextHost) {
	n := int32(k.x(4))
	if n != 1 && n != -1 {
		stopKind(StopUnimplemented, "kext waitq_wakeup64_nthreads of %d threads\n%s", n, k.backtrace())
	}
	k.setX(0, k.wakeKernelThreads(k.x(1), n == 1, k.x(2)&0xffffffff))
}

func kpiSemaphoreWaitInternal(k *kextHost) {
	// semaphore_wait_internal(wait_semaphore, signal_semaphore, deadline, option, caller_cont)
	if k.x(1) != 0 || k.x(2) != 0 || k.x(3) != 0 || k.x(4) != 0 {
		stopKind(StopUnimplemented, "kext semaphore_wait_internal with a semaphore to signal (%#x), a deadline (%#x), options (%#x) or a continuation (%#x)\n%s", k.x(1), k.x(2), k.x(3), k.x(4), k.backtrace())
	}
	kpiSemaphoreWait(k)
}

func kpiSemaphoreTimedWait(k *kextHost) {
	// semaphore_timedwait(semaphore_t semaphore, mach_timespec_t { unsigned int tv_sec; clock_res_t tv_nsec }) -> kern_return_t
	const kernOperationTimedOut = 49
	sem := k.x(0)
	if k.semaphores[sem] > 0 {
		k.semaphores[sem]--
		k.setX(0, 0)
		return
	}
	// On ARM64, 8-byte struct mach_timespec_t is passed packed in x1 (low 32 = tv_sec, high 32 = tv_nsec).
	if k.x(1) == 0 {
		k.setX(0, kernOperationTimedOut)
		return
	}
	stopKind(StopUnimplemented, "kext blocking semaphore_timedwait on %#x (count=%d, timeout=%#x)\n%s", sem, k.semaphores[sem], k.x(1), k.backtrace())
}

func kpiKernelThreadStart(k *kextHost) {
	// kernel_thread_start(continuation, param, thread_t *new_thread) -> kern_return_t
	k.startKernelThread(k.x(0), k.x(1), k.x(2))
}

func kpiKernelThreadStartPriority(k *kextHost) {
	// kernel_thread_start_priority(continuation, param, priority, thread_t *new_thread) -> kern_return_t
	k.startKernelThread(k.x(0), k.x(1), k.x(3))
}

func kpiLogNoop(k *kextHost) {
	if kextLogs {
		k.sayLog()
	}
	k.setX(0, 0)
}

// kextLogs is whether what the kexts log (IOLog, kprintf, os_log) is said, for whoever works
// on the host: IPSWRUN_KEXT_LOG=1.
var kextLogs = os.Getenv("IPSWRUN_KEXT_LOG") != ""

// sayLog says a line a kext logs: the first of its arguments that is a format, and what the
// stack holds for it, where arm64 puts what comes after a format.
func (k *kextHost) sayLog() {
	for i := 0; i < 5; i++ {
		at := k.x(i)
		if _, ok := k.mapped[at/pageSize]; !ok || at < 0x1000 {
			continue
		}
		format := k.cstr(at)
		if len(format) < 2 || strings.IndexFunc(format, func(r rune) bool { return r < 9 || r > 126 }) >= 0 {
			continue
		}
		var args []string
		sp := k.uc.reg(regSP)
		for j, verbs := 0, strings.Count(format, "%"); j < verbs && j < 8; j++ {
			raw, err := k.uc.memRead(sp+uint64(8*j), 8)
			if err != nil {
				break
			}
			v := le.Uint64(raw)
			if _, ok := k.mapped[v/pageSize]; ok && v > 0x1000 {
				if text := k.cstr(v); len(text) > 0 && len(text) < 200 && strings.IndexFunc(text, func(r rune) bool { return r < 9 || r > 126 }) < 0 {
					args = append(args, fmt.Sprintf("%q", text))
					continue
				}
			}
			args = append(args, fmt.Sprintf("%#x", v))
		}
		fmt.Fprintf(os.Stderr, "  kext log: %q %s\n", format, strings.Join(args, " "))
		return
	}
}

func kpiPanic(k *kextHost) {
	msg := k.cstr(k.x(0))
	// A panic that is all one string to put in ("%s") has that string where arm64 puts what
	// comes after a format, on the stack: it is said too, when it can be read.
	said := ""
	if msg == "%s" {
		if at, err := k.uc.memRead(k.uc.reg(regSP), 8); err == nil {
			if text := k.cstr(le.Uint64(at)); text != "" {
				said = fmt.Sprintf(": %q", text)
			}
		}
	}
	// The call itself, not what follows it: panic does not return, so what follows can be the start
	// of the next function.
	if id := k.wantsECID(k.lr() - 4); id != "" {
		stopf("%s needs the device's own identity to start, and panics without its ECID (/chosen's unique-chip-id), which no restore image has: run with --identity, which makes one up (kext panic(%q)%s)\n%s",
			id, msg, said, k.backtrace())
	}
	stopf("kext panic(%q)%s at %s\n%s", msg, said, k.describeAddr(k.trapPC), k.backtrace())
}

// wantsECID is the bundle that addr is in the code of, when the machine has no ECID and the
// function at addr is one that asks for it by its property's name, or "". AppleMobileFileIntegrity
// makes the device's UDID of it as it starts, and panics where there is none.
func (k *kextHost) wantsECID(addr uint64) string {
	if c := &k.m.cfg; c.Identity != nil || c.Cache != nil && c.Cache.Platform.Embedded() {
		return "" // bootValues gave one
	}
	id := k.bundleAt(addr)
	if id == "" {
		return ""
	}
	sub, err := k.kcFile.GetFileSetFileByName(id)
	if err != nil || !k.namedAt(sub, addr, "unique-chip-id") {
		return ""
	}
	return id
}

// ---- kextDriver / kextUserClient adapters for emulator/iokit.go ----

type kextService struct {
	held  bool // this port or iterator entry retains obj, and releases it when it goes
	k     *kextHost
	class string
	obj   uint64
}

func (s kextService) released() {
	if s.held && !s.k.m.closing {
		s.k.releaseOSObject(s.obj)
	}
}

// found hands over a right to the service's port: one port for each service, the first of a
// class kept by the class's name and each other of that class by its object too (a container's
// volumes are all of one class).
func (s kextService) found(p *Process) migReply {
	// The port the service has already, by whichever name it was kept, before another is made.
	own := fmt.Sprintf("%s\x00%#x", s.class, s.obj)
	for _, key := range []string{s.class, own} {
		if q := s.k.servicePorts[key]; q != nil && !q.dead {
			if held, isService := q.object.(kextService); isService && held.obj == s.obj {
				if s.held {
					if held.held {
						s.released()
					} else {
						q.object = s
					}
				}
				return migPort(p.sendRight(q))
			}
		}
	}
	key := s.class
	if q := s.k.servicePorts[key]; q != nil && !q.dead {
		key = own // the class's name is another service's
	}
	// The port holds the object, as iokit_make_port_of_type's does in the kernel: whatever else
	// lets go of it, it is there for as long as a right to its port is.
	if !s.held {
		s.k.retainOSObject(s.obj)
		s.held = true
	}
	q := &port{m: p.m, object: s}
	s.k.servicePorts[key] = q
	return migPort(p.sendRight(q))
}

// pathInPlane is the entry's path in a plane as the kernel's registry gives it into a buffer of
// room bytes (IORegistryEntry::getPath), and whether it gave one; have is false where the
// kernel's own calls for it are not to be found.
func (s kextService) pathInPlane(p *Process, plane string, room int) (path string, ok, have bool) {
	k := s.k
	getPlane := k.symByName["__ZN15IORegistryEntry8getPlaneEPKc"]
	getPath := k.symByName["__ZNK15IORegistryEntry7getPathEPcPiPK15IORegistryPlane"]
	if getPlane == 0 || getPath == 0 || s.obj == 0 {
		return "", false, false
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	cs := k.allocCString(plane)
	planePtr := k.call(getPlane, cs)
	k.free(cs)
	buf := k.mallocZero(uint64(room) + 8)
	defer k.free(buf)
	length := buf + uint64(room)
	k.write(length, le32(uint32(room)))
	if k.call(getPath, s.obj, buf, length, planePtr)&0xff == 0 {
		return "", false, true
	}
	return k.cstr(buf), true, true
}

func (s kextService) request(p *Process, id uint32, body []byte) (migReply, bool) {
	r := ioReader{data: body, at: 32}
	switch id {
	case 2816: // io_service_close requires a connection, not a service
		return migCode(ioReturnBadArgument), true
	case 2800: // io_object_get_class
		return migName(s.class), true
	case 2832: // io_service_wait_quiet
		// The kernel waits until the service is not busy, or the time given is up
		// (IOService::waitQuietWithOptions): one that is not busy is quiet at once, one that is
		// is answered when it is not, and with no time to wait, kIOReturnTimeout. The time is
		// in nanoseconds, of the seconds and nanoseconds given as they are added in the kernel's
		// 64 bits: IOKitLib's IOServiceWaitQuiet without a time gives -1 nanoseconds, which is
		// all the time there is (is_io_service_wait_quiet, iokit/Kernel/IOUserClient.cpp).
		wait := uint64(r.u32())*1e9 + uint64(int64(int32(r.u32())))
		if r.failed || r.at != len(body) {
			return migCode(migBadArguments), true
		}
		if s.k == nil {
			return migReply{}, false
		}
		prev := s.k.caller
		s.k.caller = p
		defer func() { s.k.caller = prev }()
		// An entry that is no IOService is kIOReturnBadArgument (CHECK in
		// is_io_service_wait_quiet); one whose class cannot be read is not answered.
		if !s.k.isSubclassOf(s.obj, "IOService") {
			if s.k.isSubclassOf(s.obj, "OSObject") {
				return migCode(ioReturnBadArgument), true
			}
			return migReply{}, false
		}
		state, found := s.k.busyState(s.obj)
		if !found {
			return migReply{}, false
		}
		switch {
		case state == 0:
			return migCode(0), true
		case wait == 0:
			return migCode(ioReturnTimeout), true
		case wait != ^uint64(0) && wait >= 41e9:
			// A wait of 41 seconds or more that times out has the kernel look for what holds
			// the service busy, log it and have the power domain take a spin dump, and wait
			// again for as long as one of those says (waitQuietWithOptions).
			// limit(divergence): a program's wait of 41 seconds or more for a busy service to be quiet stops the run: what the kernel does when it times out (its log of what is busy, a spin dump and the timeout extended) is not done
			p.note("  IOKit wait for %s to be quiet for %dns, which is busy (%d)", s.class, wait, state)
			return migReply{}, false
		}
		p.note("  IOKit wait for %s to be quiet for %dns, which is busy (%d)", s.class, wait, state)
		var deadline time.Time
		if wait != ^uint64(0) {
			deadline = p.m.clock.now().Add(time.Duration(wait))
		}
		k := s.k
		return migReply{later: func(answer func(migReply)) {
			k.retainOSObject(s.obj)
			k.quietWaits = append(k.quietWaits, quietWait{obj: s.obj, deadline: deadline, answer: answer})
		}}, true
	case 2882: // io_service_match_property_table_bin
		data := r.bytes(int(r.u32()))
		if r.failed || len(data) > ioInbandMax || r.at != len(body) {
			return migCode(migBadArguments), true
		}
		return s.matchPropertyTable(p, data)
	case 2869: // io_service_add_interest_notification_64
		return s.addInterest(p, body)
	case 2801: // io_object_conforms_to
		class := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		conforms := class == s.class || findsEveryService(class) || (s.k != nil && s.k.isSubclassOf(s.obj, class))
		return migData(le32(uint32(truth(conforms)))), true
	case 2826: // io_registry_entry_get_path
		// Where the entry is in a plane, as the kernel's own registry says it
		// (IORegistryEntry::getPath): a path that does not fit an io_string_t, or a plane there
		// is none of, is kIOReturnBadArgument (is_io_registry_entry_get_path).
		plane := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		path, ok, have := s.pathInPlane(p, plane, ioStringMax)
		if !have {
			return migReply{}, false
		}
		if !ok {
			return migCode(ioReturnBadArgument), true
		}
		return migString(path), true
	case 2885: // io_registry_entry_get_path_ool
		// The same, for a path of any length: one that fits the 4096 bytes of the message comes
		// in it, with no memory beside it; a longer one, to 16384 bytes, in memory of its own;
		// none at all is kIOReturnError (is_io_registry_entry_get_path_ool).
		const inband, most = 4096, 16384
		plane := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		path, ok, have := s.pathInPlane(p, plane, inband)
		if !have {
			return migReply{}, false
		}
		if ok {
			return migMemory(nil, append(ioBoundedText(path, inband), le32(0)...)), true
		}
		if path, ok, _ = s.pathInPlane(p, plane, most); !ok {
			return migCode(ioReturnError), true
		}
		data := append([]byte(path), 0)
		return migMemory(data, append(ioText(""), le32(uint32(len(data)))...)), true
	case 2810: // io_registry_entry_get_name
		if name := s.k.objectEntryName(s.obj); name != "" {
			return migName(name), true
		}
		return migName(s.class), true
	case 2828: // io_registry_entry_set_properties
		data, ok, code := p.readSetProperties(body)
		if !ok {
			return migCode(code), true
		}
		if _, _, parsed := ioUnserialize(data); !parsed {
			return migData(le32(ioReturnBadArgument)), true
		}
		// A driver started from its personality takes them itself, with the kernel's own
		// reading of what was sent (is_io_registry_entry_set_properties).
		if s.k.drivers[s.class] == s.obj {
			code, ok := s.k.setProperties(p, s.obj, data)
			if !ok {
				return migReply{}, false
			}
			p.note("  IOKit kext properties set on %s: %#x", s.class, code)
			return migData(le32(code)), true
		}
		return migData(le32(ioReturnUnsupported)), true
	case 2829: // io_registry_entry_in_plane
		plane := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if s.k != nil && s.obj != 0 {
			if getPlane := s.k.symByName["__ZN15IORegistryEntry8getPlaneEPKc"]; getPlane != 0 {
				if inPlane := s.k.virtualMethod(s.obj, "__ZTV15IORegistryEntry", "__ZNK15IORegistryEntry7inPlaneEPK15IORegistryPlane"); inPlane != 0 {
					prev := s.k.caller
					s.k.caller = p
					defer func() { s.k.caller = prev }()
					var planePtr uint64
					if plane != "" {
						cs := s.k.allocCString(plane)
						planePtr = s.k.call(getPlane, cs)
						s.k.free(cs)
					}
					// inPlane(NULL) asks about membership in any plane,
					// including when getPlane did not recognize the name.
					return migData(le32(uint32(s.k.call(inPlane, s.obj, planePtr) & 1))), true
				}
			}
		}
		if s.class != "IOSurfaceRoot" && s.class != "com_apple_driver_FairPlayIOKit" {
			return migReply{}, false
		}
		switch plane {
		case dtPlane, powerPlane:
			return migData(le32(0)), true
		default:
			return migData(le32(1)), true
		}
	case 2813, 2814: // io_registry_entry_get_child_iterator, io_registry_entry_get_parent_iterator
		plane := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return s.linkIterator(p, plane, id == 2814)
	case 2833: // io_registry_entry_create_iterator
		plane := r.name()
		options := r.u32()
		if r.failed {
			return migCode(migBadArguments), true
		}
		getPlane := s.k.symByName["__ZN15IORegistryEntry8getPlaneEPKc"]
		iterateOver := s.k.symByName["__ZN18IORegistryIterator11iterateOverEP15IORegistryEntryPK15IORegistryPlanej"]
		if getPlane == 0 || iterateOver == 0 || s.obj == 0 {
			return migReply{}, false
		}
		prev := s.k.caller
		s.k.caller = p
		defer func() { s.k.caller = prev }()
		cs := s.k.allocCString(plane)
		planePtr := s.k.call(getPlane, cs)
		s.k.free(cs)
		if planePtr == 0 {
			return migCode(ioReturnBadArgument), true
		}
		iter := s.k.call(iterateOver, s.obj, planePtr, uint64(options))
		if iter == 0 {
			return migCode(ioReturnBadArgument), true
		}
		return p.migObject(&kextRegistryIterator{k: s.k, obj: iter}), true
	case 2830: // io_object_get_retain_count: IOService link (1) + Mach port (1) + in-flight MIG lookup (1) + iterators + open connections
		return migData(le32(uint32(3 + p.m.ioKextIterRefs[s.class] + p.m.ioKextConns[s.class]))), true
	case 2843: // io_registry_entry_get_name_in_plane
		_ = r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		if name := s.k.objectEntryName(s.obj); name != "" {
			return migName(name), true
		}
		return migName(s.class), true
	case 2854: // io_registry_entry_get_location_in_plane
		plane := r.name()
		if r.failed {
			return migCode(migBadArguments), true
		}
		return s.locationInPlane(p, plane)
	case 2856: // io_service_get_state
		return migServiceState(ioServiceStateReady), true
	case 2871: // io_registry_entry_get_registry_entry_id
		// The kernel's own number for the entry, which a driver is asked of by it
		// (IONetworkStack takes an interface by its IORegistryEntryID).
		// limit(divergence): the entries the host models are numbered apart from the kernel's, from the same first number, so one of each may have the same
		// Where the kernelcache has no symbols (iOS's) the function is not found, and the
		// service is numbered by the host, as the entries it models are.
		// limit(divergence): on a kernelcache without symbols a kext's service is numbered by the host, not the kernel, so a driver asked for it by its IORegistryEntryID would not find it
		get := s.k.symByName["__ZN15IORegistryEntry18getRegistryEntryIDEv"]
		if get == 0 {
			return migData(le64(p.m.kextRegistryID(s.class))), true
		}
		return migData(le64(s.k.call(get, s.obj))), true
	case 2862: // io_service_open_extended
		at, ok := descriptors(body, func(int, byte) {})
		r := ioReader{data: body, at: at + 8}
		kind := r.u32()
		if !ok || r.failed {
			return migCode(migBadArguments), true
		}
		client, code := s.k.openService(p, s.obj, kind)
		p.note("  IOKit kext open of %s, type %d: %#x (client %#x)", s.class, kind, code, client)
		var connection uint32
		if code == 0 {
			if p.m.ioKextConns == nil {
				p.m.ioKextConns = map[string]int{}
			}
			p.m.ioKextConns[s.class]++
			m := p.m
			class := s.class
			connection = p.kernelRight(&ioConnection{
				client:  &kextUserClient{k: s.k, proc: p, ptr: client, service: s.class},
				onClose: func() { m.ioKextConns[class]-- },
			})
		}
		return migPortData(connection, le32(code)), true
	case 2888: // io_registry_entry_get_properties_bin_buf
		// The entry serializes its properties into a binary serializer, as the kernel's routine
		// has it do (is_io_registry_entry_get_properties_bin_buf).
		// limit(diverge): the kernel's routine leaves out the properties the caller's sandbox
		// hides from it (its GetPropertiesEditor); every property is given here.
		buf, room := r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		binCap := s.k.binarySerializer()
		serText := s.k.symByName["__ZNK11OSSerialize4textEv"]
		serLen := s.k.symByName["__ZNK11OSSerialize9getLengthEv"]
		serFn := s.k.virtualMethod(s.obj, "__ZTV15IORegistryEntry", "__ZNK15IORegistryEntry19serializePropertiesEP11OSSerialize")
		if binCap == 0 || serText == 0 || serLen == 0 || serFn == 0 {
			return migReply{}, false
		}
		prev := s.k.caller
		s.k.caller = p
		defer func() { s.k.caller = prev }()
		ser := s.k.call(binCap, 4096, 0, 0)
		if ser == 0 {
			return migCode(ioReturnNoResources), true
		}
		defer s.k.releaseOSObject(ser)
		if s.k.call(serFn, s.obj, ser)&0xff == 0 {
			return migCode(ioReturnUnsupported), true
		}
		n := s.k.call(serLen, ser)
		txt := s.k.call(serText, ser)
		if n == 0 || txt == 0 {
			return migCode(ioReturnNoResources), true
		}
		data := s.k.read(txt, n)
		p.note("  IOKit kext properties of %s: %d bytes", s.class, len(data))
		return p.migSerialized(data, buf, room), true
	case 2889: // io_registry_entry_get_property_bin_buf
		plane, name := r.name(), r.name()
		options := r.u32()
		buf, room := r.u64(), r.u64()
		if r.failed {
			return migCode(migBadArguments), true
		}
		prev := s.k.caller
		s.k.caller = p
		defer func() { s.k.caller = prev }()
		obj, ok := s.copyRegistryProperty(plane, name, options)
		if !ok {
			return migReply{}, false
		}
		if obj == 0 {
			p.note("  IOKit kext property %s of %s: not found", name, s.class)
			return migCode(ioReturnNotFound), true
		}
		defer s.k.releaseOSObject(obj)
		binCap := s.k.binarySerializer()
		serText := s.k.symByName["__ZNK11OSSerialize4textEv"]
		serLen := s.k.symByName["__ZNK11OSSerialize9getLengthEv"]
		serFn := s.k.virtualMethod(obj, "__ZTV8OSObject", "__ZNK8OSObject9serializeEP11OSSerialize")
		if binCap == 0 || serText == 0 || serLen == 0 || serFn == 0 {
			return migReply{}, false
		}
		ser := s.k.call(binCap, 4096, 0, 0)
		if ser == 0 {
			return migCode(ioReturnNoResources), true
		}
		defer s.k.releaseOSObject(ser)
		if s.k.call(serFn, obj, ser) == 0 {
			return migCode(ioReturnNoResources), true
		}
		n := s.k.call(serLen, ser)
		txt := s.k.call(serText, ser)
		if n == 0 || txt == 0 {
			return migCode(ioReturnNoResources), true
		}
		data := s.k.read(txt, n)
		p.note("  IOKit kext property %s of %s: %d bytes", name, s.class, len(data))
		return p.migSerialized(data, buf, room), true
	}
	return migReply{}, false
}

type kextUserClient struct {
	k       *kextHost
	proc    *Process
	ptr     uint64
	maps    []uint64
	service string
}

// serviceOf is the service the user client says it is a client of, where that is one of the
// kexts' registered services.
func (c *kextUserClient) serviceOf(p *Process) (kextService, bool) {
	k := c.k
	get := k.virtualMethod(c.ptr, "__ZTV12IOUserClient", "__ZN12IOUserClient10getServiceEv")
	if get == 0 || k.callDepth != 0 {
		return kextService{}, false
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	obj := k.call(get, c.ptr)
	if obj == 0 || !k.registered[obj] {
		return kextService{}, false
	}
	return kextService{k: k, class: k.objectClassName(obj), obj: obj}, true
}

// setProperties is is_io_registry_entry_set_properties of the kexts' object: what was sent, read
// by the kernel's own OSUnserializeXML, given to the object's setProperties; false where the
// kernel has neither.
func (k *kextHost) setProperties(p *Process, obj uint64, data []byte) (uint32, bool) {
	unserialize := k.symByName["__Z16OSUnserializeXMLPKcmPP8OSString"]
	set := k.virtualMethod(obj, "__ZTV15IORegistryEntry", "__ZN15IORegistryEntry13setPropertiesEP8OSObject")
	if unserialize == 0 || set == 0 {
		return 0, false
	}
	prev := k.caller
	k.caller = p
	defer func() { k.caller = prev }()
	buf := k.malloc(uint64(len(data)))
	k.write(buf, data)
	props := k.call(unserialize, buf, uint64(len(data)), 0)
	k.free(buf)
	if props == 0 {
		return ioReturnBadArgument, true
	}
	defer k.releaseOSObject(props)
	return uint32(k.call(set, obj, props)), true
}

// SetProperties is is_io_connect_set_properties: the user client's own setProperties.
func (c *kextUserClient) SetProperties(p *Process, data []byte) (uint32, bool) {
	return c.k.setProperties(p, c.ptr, data)
}

func (c *kextUserClient) Call(call Call) Result {
	return c.CallFrom(c.proc, call)
}

func (c *kextUserClient) CallFrom(p *Process, call Call) Result {
	return c.k.callUserClient(p, c.ptr, call)
}

func (c *kextUserClient) CallVarOutput(p *Process, call Call) (Result, []byte) {
	return c.k.callUserClientExt(p, c.ptr, call, true, nil)
}

// CallAsync implements io_connect_async_method (MIG 2866) on a kext user client: the method,
// told where to send word that its work is done (see callUserClientExt).
func (c *kextUserClient) CallAsync(p *Process, call Call, wake *port, ref []uint64) Result {
	res, _ := c.k.callUserClientExt(p, c.ptr, call, false, &ioAsync{wake: wake, ref: ref})
	return res
}

func (c *kextUserClient) Close() {
	if c.k != nil && c.k.uc != nil {
		for _, mapObj := range c.maps {
			c.k.releaseOSObject(mapObj)
		}
	}
	c.maps = nil
	if c.k != nil && c.ptr != 0 {
		c.k.closeUserClient(c.proc, c.ptr)
	}
	c.ptr = 0
}

// machIOKitUserClientTrap implements Mach trap -100 (iokit_user_client_trap), used by
// IOConnectTrap0..6 (e.g. IOSurfaceLock / IOSurfaceUnlock fast path).
func machIOKitUserClientTrap(p *Process, a []uint64) int64 {
	r := p.names[uint32(a[0])]
	if r == nil || r.port == nil || r.port.dead {
		return int64(ioReturnBadArgument)
	}
	conn, ok := r.port.object.(*ioConnection)
	if !ok || conn == nil {
		return int64(ioReturnBadArgument)
	}
	trapper, ok := conn.client.(interface {
		Trap(p *Process, index uint32, args [6]uint64) uint32
	})
	if !ok {
		return int64(ioReturnUnsupported)
	}
	var trapArgs [6]uint64
	copy(trapArgs[:], a[2:])
	return int64(trapper.Trap(p, uint32(a[1]), trapArgs))
}

// Trap invokes an IOKit user-client external trap via IOUserClient::getTargetAndTrapForIndex.
func (c *kextUserClient) Trap(p *Process, index uint32, args [6]uint64) uint32 {
	prev := c.k.caller
	c.k.caller = p
	defer func() { c.k.caller = prev }()
	getTrap := c.k.virtualMethod(c.ptr, "__ZTV12IOUserClient", "__ZN12IOUserClient24getTargetAndTrapForIndexEPP9IOServicej")
	if getTrap == 0 {
		getTrap = c.k.symByName["__ZN12IOUserClient24getTargetAndTrapForIndexEPP9IOServicej"]
	}
	if getTrap == 0 {
		stopf("kext host: missing IOUserClient::getTargetAndTrapForIndex symbol")
	}
	targetPtr := c.k.mallocZero(8)
	defer c.k.free(targetPtr)
	trapAddr := c.k.call(getTrap, c.ptr, targetPtr, uint64(index))
	if trapAddr == 0 {
		return ioReturnBadArgument
	}
	target := c.k.u64(targetPtr)
	if target == 0 {
		target = c.k.u64(trapAddr)
	}
	// struct IOExternalTrap { IOService *object; IOTrap func; }
	// On ARM64 Itanium C++ ABI, pointer-to-member-function is { ptr_or_voff, this_adj }.
	ptrWord := c.k.u64(trapAddr + 8)
	adj := int64(c.k.u64(trapAddr + 16))
	target = uint64(int64(target) + adj)
	var fn uint64
	if ptrWord&1 != 0 {
		vtable := c.k.u64(target)
		fn = c.k.u64(vtable + (ptrWord - 1))
	} else {
		fn = ptrWord
	}
	if fn == 0 {
		return ioReturnBadArgument
	}
	return uint32(c.k.call(fn, target, args[0], args[1], args[2], args[3], args[4], args[5]))
}

// RegisterNotificationPort implements io_connect_set_notification_port_64 (MIG 2867) on a kext
// user client: its registerNotificationPort(port, type, reference), the port as the kernel's
// ipc_port, or none. The routine's port is a send right made for the kernel
// (mach_port_make_send_t, device.defs), which the user client keeps when it succeeds and gives
// up with releaseNotificationPort when another replaces it; when it fails the request is
// destroyed, and the right with it.
func (c *kextUserClient) RegisterNotificationPort(p *Process, q *port, typ uint32, ref uint64) uint32 {
	prev := c.k.caller
	c.k.caller = p
	defer func() { c.k.caller = prev }()
	fn := c.k.virtualMethod(c.ptr, "__ZTV12IOUserClient", "__ZN12IOUserClient24registerNotificationPortEP8ipc_portjy")
	if fn == 0 {
		stopKind(StopUnimplemented, "kext host: a notification port is set on a user client, and IOUserClient::registerNotificationPort is not among the kernel's")
	}
	ipc := c.k.sendRightFor(q)
	if ipc != 0 {
		q.made++
	}
	ret := uint32(c.k.call(fn, c.ptr, ipc, uint64(typ), ref))
	if ret != 0 && ipc != 0 {
		c.k.releaseSendRight(ipc)
	}
	return ret
}

// MapMemory implements io_connect_map_memory_into_task (MIG 2863) on a kext user client.
func (c *kextUserClient) MapMemory(p *Process, into *Process, memType uint32, address, size uint64, options uint32) (addr, mappedSize uint64, code uint32) {
	prev := c.k.caller
	c.k.caller = p
	defer func() { c.k.caller = prev }()
	fn := c.k.virtualMethod(c.ptr, "__ZTV12IOUserClient", "__ZN12IOUserClient19clientMemoryForTypeEjPjPP18IOMemoryDescriptor")
	if fn == 0 {
		return 0, 0, ioReturnUnsupported
	}
	optPtr := c.k.mallocZero(4)
	mdPtr := c.k.mallocZero(8)
	defer c.k.free(optPtr)
	defer c.k.free(mdPtr)
	c.k.write(optPtr, le32(options))
	ret := uint32(c.k.call(fn, c.ptr, uint64(memType), optPtr, mdPtr))
	if ret != 0 {
		return 0, 0, ret
	}
	mdObj := c.k.u64(mdPtr)
	if mdObj == 0 {
		return 0, 0, ioReturnNoResources
	}
	defer c.k.releaseOSObject(mdObj)
	createMap := c.k.symByName["__ZN18IOMemoryDescriptor19createMappingInTaskEP4taskyjyy"]
	if createMap == 0 {
		return 0, 0, ioReturnUnsupported
	}
	mapObj := c.k.call(createMap, mdObj, c.k.taskFor(into), address, uint64(c.k.u32(optPtr)), 0, 0)
	if mapObj == 0 {
		return 0, 0, ioReturnNoResources
	}
	mm := c.k.memMaps[mapObj]
	if mm == nil {
		c.k.releaseOSObject(mapObj)
		return 0, 0, ioReturnNoResources
	}
	c.maps = append(c.maps, mapObj)
	return mm.guestAddr, mm.length, 0
}

// callsWithin reports whether fn calls target, with a link or as its tail, before its first
// return, looking at no more than maxInsns instructions.
func (k *kextHost) callsWithin(fn, target uint64, maxInsns int) bool {
	if fn == 0 || target == 0 {
		return false
	}
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if _, ok := k.mapped[pc/pageSize]; !ok {
			return false
		}
		w := k.origWord(pc)
		if w == 0xd65f03c0 || w == 0xd65f0bff || w == 0xd65f0fff { // ret, retaa, retab
			return false
		}
		if op := w >> 26; op == 0x25 || op == 0x05 { // bl, b
			imm := int32(w&0x03ffffff) << 6 >> 6
			if uint64(int64(pc)+int64(imm)*4) == target {
				return true
			}
		}
	}
	return false
}

// initStartupHashes runs the kernel's boot-time STARTUP functions that make its SMR hash
// tables (smr_hash_init), such as the os_log cache that os_log_create looks names up in: a
// table that was never made has no buckets, and a lookup in it faults.
func (k *kextHost) initStartupHashes(kern *macho.File) {
	hashInit := k.symByName["_smr_hash_init"]
	sec := kern.Section("__BOOTDATA", "__init_entry_set")
	if hashInit == 0 || sec == nil {
		return
	}
	base := k.toEL0(sec.Addr)
	for off := uint64(0); off+24 <= sec.Size; off += 24 {
		fn, arg := k.u64(base+off+8), k.u64(base+off+16)
		if fn != 0 && k.callsWithin(fn, hashInit, 64) {
			k.call(fn, arg)
		}
	}
}

// installPRNG puts the host's random numbers in the kernel's table of its generator's functions
// (prng_funcs, which corecrypto fills as it starts, register_and_init_prng), where read_random
// and the kernel's copies of it inlined elsewhere (IOPMrootDomain's boot session UUID) call them:
// first one that refreshes the generator, taking its context, and then, a block at a time, one
// that fills a buffer (context, CPU, length, buffer). The slots are those read_random's own
// code calls through.
func (k *kextHost) installPRNG() {
	fn := k.symByName["_read_random"]
	if fn == 0 {
		return
	}
	var addr [32]uint64 // what each register holds of an address in the kernel's data
	var slot [32]uint64 // the slot a register was loaded from
	var slots []uint64
	for i := range 64 {
		pc := fn + uint64(i*4)
		if _, ok := k.mapped[pc/pageSize]; !ok {
			break
		}
		w := k.u32(pc)
		switch {
		case w == 0xd65f03c0 || w == 0xd65f0fff: // ret, retab
			i = 64
		case w&0x9F000000 == 0x90000000: // adrp
			imm := int64((w>>29&3)|(w>>5&0x7FFFF)<<2) << 43 >> 31
			addr[w&0x1F] = uint64(int64(pc&^0xFFF) + imm)
		case w&0xFFC00000 == 0x91000000: // add xd, xn, #imm
			if rn := w >> 5 & 0x1F; addr[rn] != 0 {
				addr[w&0x1F] = addr[rn] + uint64(w>>10&0xFFF)
			}
		case w&0xFFC00000 == 0xF9400000: // ldr xt, [xn, #imm]
			if rn := w >> 5 & 0x1F; addr[rn] != 0 {
				slot[w&0x1F] = addr[rn] + uint64(w>>10&0xFFF)*8
			}
		case w&0xFFC00000 == 0xF8400000 && w>>10&3 == 3: // ldr xt, [xn, #simm]!
			if rn := w >> 5 & 0x1F; addr[rn] != 0 {
				addr[rn] += uint64(int64(int32(w<<11) >> 23))
				slot[w&0x1F] = addr[rn]
			}
		case w&0xFFFFF800 == 0xD73F0800 || w&0xFFFFFC1F == 0xD63F0000: // blraa xn, xm; blr xn
			if at := slot[w>>5&0x1F]; at != 0 && !slices.Contains(slots, at) {
				slots = append(slots, at)
			}
		}
	}
	if len(slots) != 2 {
		return // read_random is not the shape these are found by: it is answered as it is (kpiReadRandom)
	}
	k.write(slots[0], le64(k.allocStub("_prng_refresh", kpiReturnZero)))
	k.write(slots[1], le64(k.allocStub("_prng_generate", kpiPRNGGenerate)))
}

// kpiPRNGGenerate is the generator's generate(context, cpu, length, buffer).
func kpiPRNGGenerate(k *kextHost) {
	if buf, n := k.x(3), k.x(2); buf != 0 && n > 0 {
		if n > 1<<20 {
			stopf("kext prng generate of %d bytes", n)
		}
		b := make([]byte, n)
		_, _ = rand.Read(b)
		k.write(buf, b)
	}
	k.setX(0, 0)
}

// IOPMrootDomain::registerInterest looks up the callback's OSKext by
// address. Run OSKext::initialize through allocation of the locks and
// collections it searches. Stop at the kextlog boot argument, before the
// kernel and monitor objects that require a boot environment (OSKext.cpp).
// limit(divergence): Without an IOKit boot, drivers loaded outside OSKext lack the optional UUID on their power notifiers.
func (k *kextHost) initKextCollections(fn uint64) {
	if !k.namesCString(fn, 2048, "kextlog") {
		return
	}
	found := false
	for addr, trap := range k.traps {
		arg := 0
		switch trap.name {
		case "_PE_parse_boot_argn_internal":
			arg = 1 // pexpert/gen/bootargs.c prepends the boot argument buffer
		case "_PE_parse_boot_argn":
		default:
			continue
		}
		if !k.callsWithin(fn, addr, 2048) {
			continue
		}
		found = true
		old := trap.handler
		defer func() { trap.handler = old }()
		trap.handler = func(k *kextHost) {
			if k.cstr(k.x(arg)) == "kextlog" {
				k.earlyReturn = true
				return
			}
			old(k)
		}
	}
	if found {
		k.call(fn)
	}
}

// findOSKextInitialize finds OSKext::initialize, which has no name in the kernelcache: one of
// the functions iokit_post_constructor_init calls after IOService::initialize (IOCatalogue's,
// IOStatistics', OSKext's, ...), the one that names com.apple.iokit.IOSurface, which it keeps
// as a symbol (gIOSurfaceIdentifier).
func (k *kextHost) findOSKextInitialize(kern *macho.File) uint64 {
	svcInit := k.symByName["__ZN9IOService10initializeEv"]
	regInit := k.symByName["__ZN15IORegistryEntry10initializeEv"]
	sec := kern.Section("__TEXT_EXEC", "__text")
	if svcInit == 0 || regInit == 0 || sec == nil {
		return 0
	}
	base := k.toEL0(sec.Addr)
	code := k.read(base, sec.Size)
	target := func(off uint64) uint64 {
		w := le.Uint32(code[off:])
		if w>>26 != 0x25 {
			return 0
		}
		return uint64(int64(base+off) + int64(int32(w&0x03ffffff)<<6>>6)*4)
	}
	for off := uint64(0); off+4 <= sec.Size; off += 4 {
		if target(off) != regInit {
			continue
		}
		after := false
		for j := uint64(1); j <= 24 && off+j*4+4 <= sec.Size; j++ {
			dst := target(off + j*4)
			switch {
			case dst == 0:
			case dst == svcInit:
				after = true
			case after && k.namesCString(dst, 2048, "com.apple.iokit.IOSurface"):
				return dst
			}
		}
	}
	return 0
}

// findPostConstructorInit finds iokit_post_constructor_init, which has no name the kernel
// exports: the function that calls IORegistryEntry::initialize and then IOService::initialize.
func (k *kextHost) findPostConstructorInit(kern *macho.File) (fn, regInitAt uint64) {
	svcInit := k.symByName["__ZN9IOService10initializeEv"]
	regInit := k.symByName["__ZN15IORegistryEntry10initializeEv"]
	sec := kern.Section("__TEXT_EXEC", "__text")
	if svcInit == 0 || regInit == 0 || sec == nil {
		return 0, 0
	}
	base := k.toEL0(sec.Addr)
	code := k.read(base, sec.Size)
	target := func(off uint64) uint64 {
		w := le.Uint32(code[off:])
		if w>>26 != 0x25 {
			return 0
		}
		return uint64(int64(base+off) + int64(int32(w&0x03ffffff)<<6>>6)*4)
	}
	for off := uint64(0); off+4 <= sec.Size; off += 4 {
		if target(off) != regInit {
			continue
		}
		for j := uint64(1); j <= 24 && off+j*4+4 <= sec.Size; j++ {
			if target(off+j*4) != svcInit {
				continue
			}
			for back := uint64(0); back <= 256*4 && back <= off; back += 4 {
				if le.Uint32(code[off-back:]) == 0xD503237F { // pacibsp: its start
					return base + off - back, base + off
				}
			}
			return 0, 0
		}
	}
	return 0, 0
}

// platformActionsInit is IOPlatformActionsInitialize: of what postInit calls before it reaches
// end, the function that names the sleep actions' key ("IOPlatformSleepAction").
func (k *kextHost) platformActionsInit(postInit, end uint64) uint64 {
	for pc := postInit; pc < end; pc += 4 {
		if w := k.u32(pc); w>>26 == 0x25 { // BL
			fn := uint64(int64(pc) + int64(int32(w&0x03ffffff)<<6>>6)*4)
			if k.namesCString(fn, 64, "IOPlatformSleepAction") {
				return fn
			}
		}
	}
	return 0
}

// namesCString reports whether fn makes the address of the C string s (adrp, add) before its
// first return, looking at no more than maxInsns instructions.
func (k *kextHost) namesCString(fn uint64, maxInsns int, s string) bool {
	var regs [32]uint64
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if _, ok := k.mapped[pc/pageSize]; !ok {
			return false
		}
		w := k.u32(pc)
		switch {
		case w == 0xd65f03c0 || w == 0xd65f0fff:
			return false
		case w&0x9F000000 == 0x90000000:
			imm := int64((w>>29&3)|(w>>5&0x7FFFF)<<2) << 43 >> 31
			regs[w&0x1F] = uint64(int64(pc&^0xFFF) + imm)
		case w&0xFFC00000 == 0x91000000:
			if rn := w >> 5 & 0x1F; regs[rn] != 0 {
				addr := regs[rn] + uint64(w>>10&0xFFF)
				if _, ok := k.mapped[addr/pageSize]; ok && k.cstr(addr) == s {
					return true
				}
			}
		}
	}
	return false
}

// makeDTPlane makes the device tree's plane and its root, as IODeviceTreeAlloc does, where the
// kernel does not build its device tree itself: the plane's root attached to the registry's root
// (registryRoot, IORegistryEntry::initialize's, where that is how it is known), so that
// IORegistryEntry::fromPath("/", gIODTPlane) finds it.
func (k *kextHost) makeDTPlane(registryRoot uint64) {
	if makePlane := k.symByName["__ZN15IORegistryEntry9makePlaneEPKc"]; makePlane != 0 {
		if dtPlaneVar := k.symByName["_gIODTPlane"]; dtPlaneVar != 0 && k.u64(dtPlaneVar) == 0 {
			dtName := k.allocCString("IODeviceTree")
			plane := k.call(makePlane, dtName)
			k.free(dtName)
			if plane != 0 {
				k.write(dtPlaneVar, le64(plane))
				regInit := k.symByName["__ZN15IORegistryEntry4initEP12OSDictionary"]
				getRoot := k.symByName["__ZN15IORegistryEntry15getRegistryRootEv"]
				attachParent := k.symByName["__ZN15IORegistryEntry14attachToParentEPS_PK15IORegistryPlane"]
				if regInit != 0 && attachParent != 0 && (getRoot != 0 || registryRoot != 0 || k.gRegistryRootAddr != 0) {
					if dtRoot := k.allocClass("IORegistryEntry"); dtRoot != 0 {
						props := k.newOSDictionary(4)
						k.call(regInit, dtRoot, props)
						k.releaseOSObject(props)
						var regRoot uint64
						if getRoot != 0 {
							regRoot = k.call(getRoot)
						} else if registryRoot != 0 {
							regRoot = registryRoot
						} else if k.gRegistryRootAddr != 0 {
							regRoot = k.u64(k.gRegistryRootAddr)
						}
						if regRoot != 0 {
							k.call(attachParent, dtRoot, regRoot, plane)
						}
					}
				}
			}
		}
	}
}

// binarySerializer is OSSerialize::binaryWithCapacity(capacity, editor, reference), by the
// names the releases give it.
func (k *kextHost) binarySerializer() uint64 {
	for _, name := range []string{
		"__ZN11OSSerialize18binaryWithCapacityEjPFPvjS0_jES0_",
		"__ZN11OSSerialize18binaryWithCapacityEjPvS0_",
		"__ZN11OSSerialize18binaryWithCapacityEjPFPK15OSMetaClassBasePvPS_P12OSCollectionPK8OSSymbolS2_ES3_",
	} {
		if at := k.symByName[name]; at != 0 {
			return at
		}
	}
	return 0
}

// kpiSetAsyncReference64Task is IOUserClient::setAsyncReference64(asyncRef, wakePort, callback,
// refcon, task): the reference is given the port (in the place of all but the low two bits of
// its first word), the callback and the refcon, and is marked as a 64-bit task's
// (kIOUCAsync64Flag), which the kernel reads from the task's map and every task here is.
func kpiSetAsyncReference64Task(k *kextHost) {
	ref, port, callback, refcon := k.x(0), k.x(1), k.x(2), k.x(3)
	const async0Flags, async64 = 3, 1
	first := le.Uint64(k.read(ref, 8))&async0Flags | port | async64
	k.write(ref, le64(first, callback, refcon))
}

// kpiProcGetCDHash is proc_getcdhash(proc, cdhash): the 20 bytes of the code directory hash of
// the process's executable are put where asked; EBADEXEC if it has no signature, as the
// kernel's has no blob for it then (ubc_cs_getcdhash).
func kpiProcGetCDHash(k *kextHost) {
	const eBadExec = 85
	p := k.processArg("proc_getcdhash")
	switch {
	case p == nil:
		k.setX(0, eINVAL) // kern_proc.c rejects kernproc
		return
	case !p.signed || p.cdhash == "":
		k.setX(0, eBadExec)
		return
	}
	hash, err := hex.DecodeString(p.cdhash)
	if err != nil || len(hash) < 20 {
		stopKind(StopUnimplemented, "kext proc_getcdhash: %s's code directory hash %q", p.name, p.cdhash)
	}
	k.write(k.x(1), hash[:20])
	k.setX(0, 0)
}

// kpiMachVMRegion is mach_vm_region(map, &address, &size, flavor, info, &count, &object_name)
// asked of a process's memory by a driver, which IOGPUFamily does of a buffer a program gives
// it to make a resource of: what the program itself is told (see migVMRegion), of the basic
// kind in 64 bits and the older kind answered as it; another kind, or the kernel's own
// memory, stops the run.
func kpiMachVMRegion(k *kextHost) {
	p := k.procForTask(k.x(0))
	flavor := uint32(k.x(3))
	if p == nil || flavor != 9 && flavor != 10 {
		stopKind(StopUnimplemented, "kext mach_vm_region of map %#x, flavor %d\n%s", k.x(0), flavor, k.backtrace())
	}
	if k.u32(k.x(5)) < 9 {
		k.setX(0, kernInvalidArg)
		return
	}
	at, info := p.regionBasicInfo(k.u64(k.x(1)))
	if at == nil {
		k.setX(0, kernInvalidAddress)
		return
	}
	k.write(k.x(1), le64(at.start))
	k.write(k.x(2), le64(at.end-at.start))
	k.write(k.x(4), info)
	k.write(k.x(5), le32(9))
	if k.x(6) != 0 { // the name of what it maps is no port, said where one is asked for (vm_map_region)
		k.write(k.x(6), le32(0))
	}
	k.setX(0, 0)
}

// kpiWireLevelMonitor is mach_vm_wire_level_monitor(pages): whether that many more pages may be
// wired, which a driver asks before it wires what a command of the GPU's names. They may while
// they and what is wired already (as host_statistics tells it) are no more than the limit on
// what all may wire, which the kernel makes of the memory there is (kmem_set_user_wire_limits):
// a share of it that grows with its size, and never less than all but 32 GiB of it. None or
// fewer is no argument (vm_pageout.c).
func kpiWireLevelMonitor(k *kextHost) {
	const kernInvalidArgument, kernResourceShortage = 4, 6
	pages := int64(k.x(0))
	if pages <= 0 {
		k.setX(0, kernInvalidArgument)
		return
	}
	if pages > int64(wireLimit(k.isIOS)/pageSize)-pagesWired {
		k.setX(0, kernResourceShortage)
		return
	}
	k.setX(0, 0)
}

// wireLimit is the kernel's vm_global_user_wire_limit for guestMemory: a percentage of it by
// the power of two it reaches, from 4 GiB up, those of a kernel that ends processes for
// memory (an iPhone's) higher at the small end, and what is left unwireable capped at 32 GiB
// (vm_kern.c). On a Mac of 128 GiB it is measured as that makes it: 116823110451.
func wireLimit(jetsam bool) uint64 {
	percents := [...]uint64{70, 73, 76, 79, 82, 85, 88, 91, 94, 97}
	if jetsam {
		percents = [...]uint64{80, 80, 80, 80, 82, 85, 88, 91, 94, 97}
	}
	memory := uint64(guestMemory)
	n := max(bits.Len64(memory)-1, 32) - 32
	limit := memory * percents[min(n, len(percents)-1)] / 100
	if memory-limit > 32<<30 {
		limit = memory - 32<<30
	}
	return limit
}

// The kernel's conversions between Mach time and seconds, which divide by the ticks of a second
// its clock found when it started (rtclock_sec_divisor) and are nothing without it: here a
// second is the 24 million ticks the machine's clock has (see clock.ticks), and each is as
// rtclock.c and clock.c have it, whole seconds first and then the rest.
const ticksPerSecond = 24_000_000

func ticksToNanoseconds(ticks uint64) uint64 {
	return ticks/ticksPerSecond*1e9 + ticks%ticksPerSecond*1e9/ticksPerSecond
}

func nanosecondsToTicks(ns uint64) uint64 {
	return ns/1e9*ticksPerSecond + ns%1e9*ticksPerSecond/1e9
}

// absolutetime_to_nanoseconds(abstime, *result)
func kpiAbsolutetimeToNanoseconds(k *kextHost) {
	k.write(k.x(1), le64(ticksToNanoseconds(k.x(0))))
}

// nanoseconds_to_absolutetime(nanoseconds, *result)
func kpiNanosecondsToAbsolutetime(k *kextHost) {
	k.write(k.x(1), le64(nanosecondsToTicks(k.x(0))))
}

// nanotime_to_absolutetime(secs, nanosecs, *result)
func kpiNanotimeToAbsolutetime(k *kextHost) {
	k.write(k.x(2), le64(k.x(0)*ticksPerSecond+uint64(uint32(k.x(1)))*ticksPerSecond/1e9))
}

// clock_interval_to_absolutetime_interval(interval, scale_factor, *result)
func kpiClockIntervalToAbsolutetimeInterval(k *kextHost) {
	k.write(k.x(2), le64(nanosecondsToTicks(uint64(uint32(k.x(0)))*uint64(uint32(k.x(1))))))
}

// clock_absolutetime_interval_to_deadline(abstime, *result): that long from now, or the last
// time there is if that is past it.
func kpiClockAbsolutetimeIntervalToDeadline(k *kextHost) {
	deadline, carry := bits.Add64(k.m.clock.ticks(), k.x(0), 0)
	if carry != 0 {
		deadline = ^uint64(0)
	}
	k.write(k.x(1), le64(deadline))
}

// absolutetime_to_microtime(abstime, *secs, *microsecs): the seconds are 64 bits, the rest 32.
func kpiAbsolutetimeToMicrotime(k *kextHost) {
	k.microtime(k.x(0), k.x(1), k.x(2), 1e6)
}

// clock_get_system_microtime(*secs, *microsecs): the time since the machine started.
func kpiClockGetSystemMicrotime(k *kextHost) {
	k.microtime(k.m.clock.ticks(), k.x(0), k.x(1), 1e6)
}

// clock_get_system_nanotime(*secs, *nanosecs)
func kpiClockGetSystemNanotime(k *kextHost) {
	k.microtime(k.m.clock.ticks(), k.x(0), k.x(1), 1e9)
}

func (k *kextHost) microtime(ticks, secs, rest, perSecond uint64) {
	k.write(secs, le64(ticks/ticksPerSecond))
	k.write(rest, le32(uint32(ticks%ticksPerSecond*perSecond/ticksPerSecond)))
}

// kpiThreadSetAllocationName is thread_set_allocation_name(name): whom the memory the thread
// allocates is counted for, which a driver sets around what it allocates for another and
// puts back after. The first set stays until it is cleared, and what was there is returned
// (thread.c). It is kept for a thread while it is set.
func kpiThreadSetAllocationName(k *kextHost) {
	thread, name := k.currentThread(), k.x(0)
	was := k.allocationNames[thread]
	switch {
	case name == 0:
		delete(k.allocationNames, thread)
	case was == 0:
		if k.allocationNames == nil {
			k.allocationNames = map[uint64]uint64{}
		}
		k.allocationNames[thread] = name
	}
	k.setX(0, was)
}
