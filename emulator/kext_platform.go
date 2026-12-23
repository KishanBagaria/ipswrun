package emulator

import (
	"bytes"
	"maps"
	"slices"
	"strings"

	"github.com/blacktop/go-macho"
)

// The device tree and the root of the service plane, as the kernel makes them at boot: the boot
// loader hands the kernel the device's tree (SecureDTInit), and StartIOKit makes the platform
// expert's device of it (IOPlatformExpertDevice::init, which builds the IODeviceTree plane with
// IODeviceTreeAlloc) and makes that device the root of the service plane (attach).

// secureDT is where the kernel keeps the device tree the boot loader handed it
// (pexpert/gen/device_tree.c: DTRootNode, DTSize, DTEnd and DTInitialized, which SecureDTInit
// sets and nothing else does).
type secureDT struct {
	root, size, end, initialized uint64
}

// dtGlobal is a global a function reads or writes by adrp and a load or store.
type dtGlobal struct {
	addr  uint64
	wide  bool // 64-bit
	store bool // a store of zero (str xzr/wzr)
}

// dtGlobals lists the globals fn loads, or stores zero to, before its first return.
func (k *kextHost) dtGlobals(fn uint64, maxInsns int) []dtGlobal {
	var page [32]uint64
	var out []dtGlobal
	for i := range maxInsns {
		pc := fn + uint64(i*4)
		if _, ok := k.mapped[pc/pageSize]; !ok {
			break
		}
		w := k.u32(pc)
		if w == 0xd65f03c0 || w == 0xd65f0bff || w == 0xd65f0fff {
			break
		}
		rn := w >> 5 & 0x1F
		switch {
		case w&0x9F000000 == 0x90000000: // adrp
			imm := int64((w>>29&3)|(w>>5&0x7FFFF)<<2) << 43 >> 31
			page[w&0x1F] = uint64(int64(pc&^0xFFF) + imm)
			continue
		case w&0xFFC00000 == 0xF9400000 && page[rn] != 0: // ldr x
			out = append(out, dtGlobal{addr: page[rn] + uint64(w>>10&0xFFF)*8, wide: true})
		case w&0xFFC00000 == 0xB9400000 && page[rn] != 0: // ldr w
			out = append(out, dtGlobal{addr: page[rn] + uint64(w>>10&0xFFF)*4})
		case w&0xFFC0001F == 0xF900001F && page[rn] != 0: // str xzr
			out = append(out, dtGlobal{addr: page[rn] + uint64(w>>10&0xFFF)*8, wide: true, store: true})
		case w&0xFFC0001F == 0xB900001F && page[rn] != 0: // str wzr
			out = append(out, dtGlobal{addr: page[rn] + uint64(w>>10&0xFFF)*4, store: true})
		}
		if w&0x1F < 31 {
			page[w&0x1F] = 0 // the destination no longer holds a page
		}
	}
	return out
}

// unnamedSecureDT is findSecureDT's for a kernel without names. IODeviceTreeAlloc is the function
// that makes the IODeviceTree plane and looks up /chosen/memory-map, with SecureDTLookupEntry,
// for its DeviceTree. The lookup asks whether there is a tree (DTInitialized, the first 32-bit
// global it reads), starts at the root when it is given no node (a csel of x0 and DTRootNode), and
// keeps within the tree (DTEnd, the one other global it reads by then).
func (k *kextHost) unnamedSecureDT(kern *macho.File) (dt secureDT, alloc uint64, ok bool) {
	planes, trees := k.functionsNaming(kern, "IODeviceTree", 8), k.functionsNaming(kern, "DeviceTree", 8)
	for _, fn := range k.functionsNaming(kern, "/chosen/memory-map", 8) {
		if slices.Contains(planes, fn) && slices.Contains(trees, fn) {
			if alloc != 0 {
				return secureDT{}, 0, false
			}
			alloc = fn
		}
	}
	if alloc == 0 {
		return secureDT{}, 0, false
	}
	var lookup, x1 uint64
	code := k.body(alloc)
	for i := 0; i+1 < len(code) && lookup == 0; i++ {
		pc := alloc + uint64(i*4)
		if rd, page, ok := decodeADRP(pc, code[i]); ok && rd == 1 {
			if ad, an, imm, ok := decodeADDImm(code[i+1]); ok && ad == 1 && an == 1 {
				x1 = page + imm
			}
		} else if bl, _, dst := decodeBranch(pc, code[i]); bl {
			if x1 != 0 && k.cstr(x1) == "/chosen/memory-map" {
				lookup = dst
			}
			x1 = 0
		}
	}
	if lookup == 0 {
		return secureDT{}, 0, false
	}
	dt, ok = secureDTLookup(lookup, k.body(lookup))
	return dt, alloc, ok
}

// secureDTLookup is what SecureDTLookupEntry's code, at lookup, reads of the device tree's globals.
func secureDTLookup(lookup uint64, code []uint32) (dt secureDT, ok bool) {
	var page, global [32]uint64
	for i, w := range code {
		pc := lookup + uint64(i*4)
		rt, rn := w&0x1F, w>>5&0x1F
		if rd, p, ok := decodeADRP(pc, w); ok {
			page[rd], global[rd] = p, 0
			continue
		}
		loaded := uint64(0)
		switch {
		case w&0xFFC00000 == 0xB9400000 && page[rn] != 0 && dt.initialized == 0: // ldr w
			dt.initialized = page[rn] + uint64(w>>10&0xFFF)*4
		case w&0xFFC00000 == 0xF9400000 && page[rn] != 0 && dt.initialized != 0: // ldr x
			_, _, off, _ := decodeLDRU64(w)
			loaded = page[rn] + off
			if dt.root != 0 && loaded != dt.root {
				dt.end = loaded
			}
		case w&0xFFE0FC00 == 0x9A800000 && w>>16&0x1F == 0 && global[rn] != 0 && dt.root == 0: // csel xd, xroot, x0, eq
			if w>>12&0xF != 0 {
				return secureDT{}, false
			}
			dt.root = global[rn]
		}
		if dt.end != 0 {
			return dt, true
		}
		if rt < 31 {
			page[rt], global[rt] = 0, loaded // the destination holds no page, and a global only as just loaded
		}
	}
	return secureDT{}, false
}

// findSecureDT finds the kernel's device-tree globals in its own functions: what
// SecureDTInitEntryIterator reads first (DTInitialized, 32-bit, then DTRootNode), the other
// 64-bit global SecureDTGetProperty bounds its walk by (DTEnd), and the 64-bit global
// IODeviceTreeAlloc's inlined SecureDTInit(NULL, 0) clears besides those two (DTSize).
func (k *kextHost) findSecureDT() (secureDT, bool) {
	iter, getProp, alloc := k.symByName["_SecureDTInitEntryIterator"], k.symByName["_SecureDTGetProperty"], k.symByName["__Z17IODeviceTreeAllocPv"]
	if iter == 0 || getProp == 0 || alloc == 0 {
		// A kernel with no names, where SecureDTInit(NULL, 0) is left out (below), needs no more.
		if k.stripped == nil || !kernelUsesSPTM(k.kernFile) {
			return secureDT{}, false
		}
		dt, alloc, ok := k.unnamedSecureDT(k.kernFile)
		if !ok {
			return secureDT{}, false
		}
		k.registerSymbol("__Z17IODeviceTreeAllocPv", alloc)
		// It makes gIODTResolvers with zalloc_permanent_type: zalloc_permanent(zone, size, 7).
		code := k.body(alloc)
		for i := 2; i < len(code); i++ {
			if bl, _, dst := decodeBranch(alloc+uint64(i*4), code[i]); bl && code[i-1] == 0x528000E2 && code[i-2]&0xFFE0001F == 0x52800001 {
				k.patchAddr(dst, "_zalloc_permanent", kpiZallocPermanent)
				break
			}
		}
		return dt, true
	}
	var dt secureDT
	for _, g := range k.dtGlobals(iter, 32) {
		switch {
		case !g.wide && dt.initialized == 0:
			dt.initialized = g.addr
		case g.wide && dt.initialized != 0 && dt.root == 0:
			dt.root = g.addr
		}
	}
	if lookup := k.symByName["_SecureDTLookupEntry"]; dt.root == 0 && lookup != 0 {
		// An iterator that reads the root past its first return (macOS 15.0): the lookup has it.
		if found, ok := secureDTLookup(lookup, k.body(lookup)); ok && found.initialized == dt.initialized {
			dt.root = found.root
		}
	}
	if dt.root == 0 {
		return secureDT{}, false
	}
	props := k.dtGlobals(getProp, 64)
	for _, g := range props {
		if g.wide && !g.store && g.addr != dt.root {
			dt.end = g.addr
			break
		}
	}
	// On CONFIG_SPTM, SecureDTIsLockedDown is always true. The tree
	// cannot be freed, so IODeviceTreeAlloc has no SecureDTInit(NULL, 0)
	// stores. SecureDTGetProperty takes its size from end - root. Verify
	// both bounds against a second traversal before supplying the tree.
	if kernelUsesSPTM(k.kernFile) {
		lookup := k.dtGlobals(k.symByName["_SecureDTLookupEntry"], 128)
		return dt, dt.end != 0 && dt.initialized != 0 &&
			slices.Contains(props, dtGlobal{addr: dt.root, wide: true}) &&
			slices.Contains(lookup, dtGlobal{addr: dt.initialized}) &&
			slices.Contains(lookup, dtGlobal{addr: dt.root, wide: true}) &&
			slices.Contains(lookup, dtGlobal{addr: dt.end, wide: true})
	}
	cleared := map[uint64]bool{}
	for _, g := range k.dtGlobals(alloc, 2048) {
		if g.store {
			cleared[g.addr] = true
		}
	}
	if dt.end == 0 || !cleared[dt.root] || !cleared[dt.end] || !cleared[dt.initialized] {
		return secureDT{}, false
	}
	for addr := range cleared {
		if addr != dt.root && addr != dt.end && addr != dt.initialized {
			if dt.size != 0 {
				return secureDT{}, false
			}
			dt.size = addr
		}
	}
	return dt, dt.size != 0
}

// platformDeviceInit is IOPlatformExpertDevice::init(void *dtRoot), which has no name the
// kernel exports: the method of IOPlatformExpertDevice's own table, past IOService's, that
// calls IODeviceTreeAlloc.
func (k *kextHost) platformDeviceInit() uint64 {
	vt, svcVT, alloc := k.symByName["__ZTV22IOPlatformExpertDevice"], k.symByName["__ZTV9IOService"], k.symByName["__Z17IODeviceTreeAllocPv"]
	if vt == 0 || svcVT == 0 || alloc == 0 {
		return 0
	}
	// IOService's table ends where its first slot that is not a function is.
	slots := uint64(0)
	for ; slots < 1024; slots++ {
		if f := k.u64(svcVT + 16 + slots*8); f == 0 || k.mapped[f/pageSize] == 0 {
			break
		}
	}
	for i := slots; i < slots+64; i++ {
		f := k.u64(vt + 16 + i*8)
		if f == 0 || k.mapped[f/pageSize] == 0 {
			break
		}
		if k.callsWithin(f, alloc, 64) {
			return f
		}
	}
	return 0
}

// The kernel retains references into the flattened tree. Until the
// platform expert can start, only publish firmware metadata. Hardware
// nodes can make clients wait for drivers that are not running.
// limit(diverge): Without platform matching the kext device tree contains only the root and its chosen, defaults, options and product subtrees.
func (k *kextHost) loadDeviceTree(full bool) uint64 {
	if k.m == nil {
		return 0
	}
	dt, ok := k.findSecureDT()
	if !ok || k.m.device() == nil {
		return 0
	}
	device := k.m.device()
	if !full {
		root := *device
		root.children = nil
		for _, child := range device.children {
			switch child.name {
			case "chosen", "defaults", "options", "product":
				root.children = append(root.children, child)
			}
		}
		device = &root
	}
	blob := device.flatten()
	base := k.mallocZero(uint64(len(blob)))
	k.write(base, blob)
	k.write(dt.root, le64(base))
	if dt.size != 0 {
		k.write(dt.size, le64(uint64(len(blob))))
	}
	k.write(dt.end, le64(base+uint64(len(blob))))
	k.write(dt.initialized, le32(1))
	return base
}

// handOverDeviceTree is what arm_init does with the device tree before the kernel's IOKit
// starts: the tree is handed to the kernel as the boot loader hands it (SecureDTInit), and
// ml_parse_cpu_topology makes the kernel's record of its processors of it, which IOKit's own
// start reads (macOS 15's IOCPUInitialize takes the boot processor's number from it). A device
// whose tree the kernel has no place for is left without, and makeRootNub says so.
func (k *kextHost) handOverDeviceTree(kern *macho.File) {
	if k.deviceTree = k.loadDeviceTree(true); k.deviceTree != 0 {
		k.parseCPUTopology(kern)
	}
}

// makeRootNub makes the root of the service plane as StartIOKit does on a device with a
// device tree: the platform expert's device made of the tree handed to the kernel
// (handOverDeviceTree) and attached as the root. It reports false, having changed nothing,
// when the kernel or the device does not have what that takes.
func (k *kextHost) makeRootNub() bool {
	init := k.platformDeviceInit()
	base := k.deviceTree
	if init == 0 || base == 0 {
		return false
	}
	dev := k.allocClass("IOPlatformExpertDevice")
	attach := k.virtualMethod(dev, "__ZTV9IOService", "__ZN9IOService6attachEPS_")
	if dev == 0 || attach == 0 {
		stopKind(StopUnimplemented, "kext host: the platform expert's device is to be made, and IOPlatformExpertDevice or its attach is not among the kernel's")
	}
	if k.call(init, dev, base)&0xff == 0 {
		stopKind(StopUnimplemented, "kext host: IOPlatformExpertDevice::init would not make the platform expert's device of the device tree")
	}
	if k.call(attach, dev, k.rootProvider(attach))&0xff == 0 {
		stopKind(StopUnimplemented, "kext host: the platform expert's device would not be made the root of the service plane")
	}
	k.rootNub = dev
	return true
}

// findStartIOKitMatching finds StartIOKitMatching, which has no name the kernel exports, and
// the global it keeps the root nub in (gRootNub): the function that gives the root nub its work
// loop (startIOServiceMatching, inlined) is the one that calls IOWorkLoop::workLoop with an
// object loaded from a global at hand, and stores what it returns in that object's field that
// IOPlatformExpertDevice::getWorkLoop reads.
func (k *kextHost) findStartIOKitMatching(kern *macho.File, dev uint64) (fn, rootNub uint64) {
	workLoop := k.symByName["__ZN10IOWorkLoop8workLoopEv"]
	resVT, resGet := k.symByName["__ZTV11IOResources"], k.symByName["__ZNK11IOResources11getWorkLoopEv"]
	sec := kern.Section("__TEXT_EXEC", "__text")
	if workLoop == 0 || resVT == 0 || resGet == 0 || sec == nil || dev == 0 {
		return 0, 0
	}
	// getWorkLoop's slot is where IOResources has its own.
	vptr := k.u64(dev)
	var get uint64
	for i := uint64(0); i < 1024; i++ {
		if k.u64(resVT+16+i*8) == resGet {
			get = k.u64(vptr + i*8)
			break
		}
	}
	if get == 0 {
		return 0, 0
	}
	field := ^uint64(0)
	for i := range 4 {
		w := k.u32(get + uint64(i*4))
		if w&0xFFFFF01F == 0xD503201F { // a hint: bti, pacibsp
			continue
		}
		if w&0xFFC003FF == 0xF9400000 { // ldr x0, [x0, #imm]
			field = uint64(w>>10&0xFFF) * 8
		}
		break
	}
	if field == ^uint64(0) {
		return 0, 0
	}
	base := k.toEL0(sec.Addr)
	code := k.read(base, sec.Size)
	at := func(off uint64) uint32 { return le.Uint32(code[off:]) }
	for off := uint64(16); off+8 <= sec.Size; off += 4 {
		w := at(off)
		if w>>26 != 0x25 || uint64(int64(base+off)+int64(int32(w&0x03ffffff)<<6>>6)*4) != workLoop {
			continue
		}
		// str x0, [xR, #field] after the call, and xR loaded from a global before it.
		st := at(off + 4)
		if st&0xFFC0001F != 0xF9000000 || uint64(st>>10&0xFFF)*8 != field {
			continue
		}
		r := st >> 5 & 0x1F
		var global uint64
		for back := uint64(1); back <= 4 && back*4 <= off; back++ {
			ld := at(off - back*4)
			if ld&0xFFC00000 != 0xF9400000 || ld&0x1F != r {
				continue
			}
			adrp := at(off - back*4 - 4)
			if adrp&0x9F000000 != 0x90000000 || adrp&0x1F != ld>>5&0x1F {
				break
			}
			pc := base + off - back*4 - 4
			page := uint64(int64(pc&^0xFFF) + int64((adrp>>29&3)|(adrp>>5&0x7FFFF)<<2)<<43>>31)
			global = page + uint64(ld>>10&0xFFF)*8
			break
		}
		if global == 0 {
			continue
		}
		for back := uint64(0); back <= 64*4 && back <= off; back += 4 {
			if at(off-back) == 0xD503237F { // pacibsp: the function's start
				return base + off - back, global
			}
		}
	}
	return 0, 0
}

// startIOKitMatching is StartIOKitMatching: the root nub is given its work loop and registered,
// and matching runs on it.
func (k *kextHost) startIOKitMatching(kern *macho.File) {
	fn, global := k.findStartIOKitMatching(kern, k.rootNub)
	if fn == 0 {
		stopKind(StopUnimplemented, "kext host: StartIOKitMatching, which registers the platform expert's device, was not found in the kernel")
	}
	k.hookKextLoading(kern)
	k.hookResourceMatching()
	k.hookServiceMatching()
	k.hookCPUEvents()
	k.addDriversFn = k.functionNaming(kern, "IOCatalogue::addDrivers() encountered non-dictionary; bailing.\n")
	k.handleRequestFn = k.functionNaming(kern, "Recieved kext request from user space with no predicate.")
	k.tokenCancelFn = k.checkInTokenCancel(kern)
	k.catalogPlatformExperts()
	k.write(global, le64(k.rootNub))
	k.call(fn)
	k.makePlatformInterruptController()
	k.vfsInit(kern)
	k.bsdInit()
	if k.pcie != nil {
		// The bus is there, as at boot: its host bridge's driver starts, as the kernel starts it,
		// and enumerates its functions, whose own drivers the kernel's matching starts.
		k.startDeviceDrivers("IOPCIBridge")
		k.catalogueBusDrivers("IOPCIDevice")
	}
	if k.m.restoreRoot == nil {
		k.secureBSDRoot(strings.TrimPrefix(volumes[len(volumes)-1].device, "/dev/"))
	} // bindRestoreRoot reports the selected medium after enumeration.
}

// vfsInit is bsd_init's vfsinit, the kernel's own: it numbers the vnode operations, which a
// filesystem's kext is registered by (vfs_fsadd, which panics at an operation with no number),
// and brings up each filesystem the kernel itself has, devfs among them, which the kernel's
// drivers make their device nodes in (devfs_make_node, which makes none before it). It has no
// name the kernel exports and is the one function that calls vfs_opv_init, which is the one
// function besides vfs_fsadd that names the table of the operations ("vfs_op_descs") when it
// says an operation is not in it.
func (k *kextHost) vfsInit(kern *macho.File) {
	var opvInit, init uint64
	for _, fn := range k.functionsNaming(kern, "vfs_op_descs", 3) {
		if fn == k.symByName["_vfs_fsadd"] {
			continue
		}
		if opvInit != 0 {
			stopKind(StopUnimplemented, "kext host: bsd_init's vfsinit is to run, and more than one function besides vfs_fsadd names the table of the vnode operations: which is vfs_opv_init is not known")
		}
		opvInit = fn
	}
	if opvInit != 0 {
		init = k.callerOf(kern, opvInit)
	}
	if init == 0 {
		stopKind(StopUnimplemented, "kext host: bsd_init's vfsinit (the one caller of vfs_opv_init, which names the table of the vnode operations) was not found in the kernel")
	}
	k.call(init)
}

// callerOf is the one function of the kernel's that calls fn (a BL to it), or 0 if none or
// more than one does.
func (k *kextHost) callerOf(kern *macho.File, fn uint64) uint64 {
	text := kern.Section("__TEXT_EXEC", "__text")
	if text == nil {
		return 0
	}
	base := k.toEL0(text.Addr)
	code := k.read(base, text.Size)
	caller := uint64(0)
	for off := uint64(0); off+4 <= text.Size; off += 4 {
		w := le.Uint32(code[off:])
		if w&0xFC000000 != 0x94000000 || base+off+uint64(int64(int32(w<<6))>>4) != fn {
			continue
		}
		start := uint64(0)
		for back := uint64(0); back <= 2048*4 && back <= off; back += 4 {
			if le.Uint32(code[off-back:]) == 0xD503237F {
				start = base + off - back
				break
			}
		}
		if start == 0 || caller != 0 && caller != start {
			return 0
		}
		caller = start
	}
	return caller
}

// bsdInit is bsd_init's IOKitBSDInit, once BSD is up: the IOBSD resource published, which
// drivers that use BSD's services wait for.
func (k *kextHost) bsdInit() {
	publish := k.symByName["__ZN9IOService15publishResourceEPKcP8OSObject"]
	if publish == 0 {
		stopKind(StopUnimplemented, "kext host: IOKitBSDInit publishes the IOBSD resource, and IOService::publishResource is not among the kernel's")
	}
	key := k.allocCString("IOBSD")
	k.call(publish, key, 0)
	k.free(key)
}

// parseCPUTopology is arm_init's ml_parse_cpu_topology, which has no name the kernel exports
// (the function that reads a CPU's cpu-uttdbg-reg): the kernel's record of its processors,
// clusters and the boot processor (topology_info, which ml_get_topology_info and the like give
// out), made of the device tree's /cpus as the boot loader hands it over.
func (k *kextHost) parseCPUTopology(kern *macho.File) {
	fn := k.functionNaming(kern, "cpu-uttdbg-reg")
	if fn == 0 {
		stopKind(StopUnimplemented, "kext host: ml_parse_cpu_topology, which reads the device tree's processors, was not found in the kernel")
	}
	k.registersCPUs = true
	k.call(fn)
	k.registersCPUs = false
}

// secureBSDRoot is bsd_init's IOSecureBSDRoot(rootdevice), once the root is mounted: the
// platform expert is told the root device's name (callPlatformFunction("SecureRootName")),
// which says whether the root is secure (a RAM disk, on an Apple silicon platform) and lets what
// waits for the secure root (AppleKeyStore, callPlatformFunction("SecureRoot")) go on. It is
// made on a thread of its own, as bsd_init makes it on the boot thread, which waits there for
// the first that waited to have been told (its SecureRootCallBack).
func (k *kextHost) secureBSDRoot(rootName string) {
	pe := k.call(k.symByName["__ZN9IOService11getPlatformEv"])
	if pe == 0 {
		stopKind(StopUnimplemented, "kext host: bsd_init tells the platform expert the root device's name, and no platform expert started")
	}
	fn := k.virtualMethod(pe, "__ZTV9IOService", "__ZN9IOService20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_")
	withCString := k.symByName["__ZN8OSSymbol11withCStringEPKc"]
	if fn == 0 || withCString == 0 {
		stopKind(StopUnimplemented, "kext host: bsd_init tells the platform expert the root device's name, and IOService::callPlatformFunction or OSSymbol::withCString was not found")
	}
	what := k.allocCString("SecureRootName")
	sym := k.call(withCString, what)
	k.free(what)
	k.startKernelCall(fn, pe, sym, 0, k.allocCString(rootName), 0, 0, 0)
}

// functionNaming finds the kernel's function that makes the address of the C string s (adrp,
// add), such as a message only it logs: its start, the pacibsp before that, or 0.
func (k *kextHost) functionNaming(kern *macho.File, s string) uint64 {
	if fns := k.functionsNaming(kern, s, 1); len(fns) > 0 {
		return fns[0]
	}
	return 0
}

// functionsNaming finds the kernel's functions that make the address of the C string s, the
// first most of them in the order they are in.
func (k *kextHost) functionsNaming(kern *macho.File, s string, most int) []uint64 {
	return k.functionsReferencing(kern, k.cStringAddr(kern, s), most)
}

// cStringAddr is where the kernel's C string s is, or 0.
func (k *kextHost) cStringAddr(kern *macho.File, s string) uint64 {
	var str uint64
	want := append([]byte(s), 0)
	for _, sec := range kern.Sections {
		if sec.Name != "__cstring" && sec.Name != "__const" {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		for i := 0; ; {
			j := bytes.Index(data[i:], want)
			if j < 0 {
				break
			}
			if at := i + j; at == 0 || data[at-1] == 0 {
				str = k.toEL0(sec.Addr + uint64(at))
				break
			}
			i += j + 1
		}
		if str != 0 {
			break
		}
	}
	return str
}

// functionsReferencing finds the kernel's functions that make the address addr (adrp, add): the
// first most of them in the order they are in, each by its start, the pacibsp before that.
func (k *kextHost) functionsReferencing(kern *macho.File, str uint64, most int) []uint64 {
	text := kern.Section("__TEXT_EXEC", "__text")
	if str == 0 || text == nil {
		return nil
	}
	var fns []uint64
	base := k.toEL0(text.Addr)
	code := k.read(base, text.Size)
	for off := uint64(0); off+8 <= text.Size; off += 4 {
		adrp := le.Uint32(code[off:])
		if adrp&0x9F000000 != 0x90000000 {
			continue
		}
		page := uint64(int64((base+off)&^0xFFF) + int64((adrp>>29&3)|(adrp>>5&0x7FFFF)<<2)<<43>>31)
		if page != str&^0xFFF {
			continue
		}
		add := le.Uint32(code[off+4:])
		if add&0xFFC00000 != 0x91000000 || add>>5&0x1F != adrp&0x1F || page+uint64(add>>10&0xFFF) != str {
			continue
		}
		for back := uint64(0); back <= 2048*4 && back <= off; back += 4 {
			if le.Uint32(code[off-back:]) == 0xD503237F {
				if fn := base + off - back; !slices.Contains(fns, fn) {
					fns = append(fns, fn)
				}
				break
			}
		}
		if len(fns) >= most {
			break
		}
	}
	return fns
}

// namedAt is whether the function that addr is in, of kern's or a kext's, makes the address of the
// C string s, as functionsNaming finds them.
func (k *kextHost) namedAt(kern *macho.File, addr uint64, s string) bool {
	fns := k.functionsNaming(kern, s, 8)
	for at := addr &^ 3; len(fns) > 0 && at+2048*4 >= addr && k.mapped[at/pageSize] != 0; at -= 4 {
		if k.u32(at) == 0xD503237F { // pacibsp: the function's start
			return slices.Contains(fns, at)
		}
	}
	return false
}

// catalogPlatformExperts puts in the kernel's catalogue what OSKext sends it of the
// kernelcache's personalities at boot for the platform expert's device: those the kernel
// itself matches to the root nub (IOService::passiveMatch), with the bundle each is of, which
// the host loads for it as the kernel would when it matched them (IOCatalogue::addDrivers).
func (k *kextHost) catalogPlatformExperts() {
	info := k.m.bundleInfo()
	if info == nil || k.rootNub == 0 {
		return
	}
	passive := k.symByName["__ZN9IOService12passiveMatchEP12OSDictionaryb"]
	k.loadExternalComponents(info)
	if passive == 0 {
		stopKind(StopUnimplemented, "kext host: the kernelcache's personalities are to be put in the kernel's catalogue, and IOService::passiveMatch was not found")
	}
	var matched []any
	for _, pers := range info.byProvider[deviceClass] {
		table := catalogueTable(pers)
		dict := k.goToOSObject(table)
		if dict == 0 {
			stopKind(StopUnimplemented, "kext host: the personality %s of %s is not made into the kernel's objects", pers.name, pers.bundle)
		}
		ok := k.call(passive, k.rootNub, dict, 0)&0xff != 0
		k.releaseOSObject(dict)
		if !ok {
			continue
		}
		if err := k.loadBundle(pers.bundle, 0); err != nil {
			stopKind(StopUnimplemented, "kext host: loading %s, whose %s matches the platform expert's device: %v", pers.bundle, pers.name, err)
		}
		matched = append(matched, table)
	}
	if len(matched) > 0 {
		k.addDrivers(matched, false)
	}
}

// loadExternalComponents loads the kernel's external components, the parts of it that are kexts
// (its cryptography, which the platform expert makes the device's UUID with, its compression and
// the like), as the kernel does before any other (KLDBootstrap::loadKernelExternalComponents).
func (k *kextHost) loadExternalComponents(info *kernelBundles) {
	for _, id := range slices.Sorted(maps.Keys(info.kmodInfo)) {
		if !strings.HasPrefix(id, "com.apple.kec.") {
			continue
		}
		if err := k.loadBundle(id, 0); err != nil {
			stopKind(StopUnimplemented, "kext host: loading %s, which the kernel starts with: %v", id, err)
		}
	}
}

// hookKextLoading answers the kernel's kext loader, OSKext::loadKextWithIdentifier(identifier,
// &kextRef, ...), which has no name the kernel exports (the function that logs that a kext was
// not found and its load queued to user space): a bundle of the kernelcache is loaded by the
// host, which maps and links the kernelcache's bundles, and is loaded; the kernel holds no
// record of it to give back (kextRef is left empty), which only its unloading uses. Any other
// identifier goes to the kernel's own, which queues the request to user space.
func (k *kextHost) hookKextLoading(kern *macho.File) {
	fn := k.functionNaming(kern, "Kext %s not found; queued load request to user space.")
	if fn == 0 {
		stopKind(StopUnimplemented, "kext host: OSKext::loadKextWithIdentifier, which loads the kexts matching asks for, was not found in the kernel")
	}
	k.patchAddr(fn, "OSKext::loadKextWithIdentifier", kpiOSKextLoadKextWithIdentifier)
}

func kpiOSKextLoadKextWithIdentifier(k *kextHost) {
	getCStr := k.symByName["__ZNK8OSString16getCStringNoCopyEv"]
	id := ""
	if str := k.x(0); str != 0 && getCStr != 0 {
		saved := k.saveRegs()
		id = k.cstr(k.call(getCStr, str))
		k.restoreRegs(saved)
	}
	if _, known := k.libraries[id]; !known {
		k.passThrough = true
		return
	}
	if ref := k.x(1); ref != 0 {
		k.write(ref, le64(0))
	}
	if err := k.loadBundle(id, 0); err != nil {
		stopKind(StopUnimplemented, "kext host: loading %s, which the kernel asks for: %v", id, err)
	}
	k.setX(0, 0) // kOSReturnSuccess
}

// canBootIOKit says whether IOKit can be brought up as the kernel's StartIOKit does: the device
// tree the boot loader hands over, the platform expert matched on its root and started, and with
// it the kernel's own power management. It can, for a kernel that has names and builds its device
// tree with IODeviceTreeAlloc, on a device modelled whole (modelsDevices), or on another that has
// an identity, which a platform expert and AppleMobileFileIntegrity start from, and whose AMFI
// makes the entitlements the kernel then asks of as the host does (labelEntitlements).
// limit(diverge): IOKit is brought up by stand-ins, with no platform expert, on a real device run without --identity, in a kernel whose read-only zones or whose AMFI's OSEntitlements::withEntitlements are not found (macOS before 15.6), and in one without names (iOS).
func (k *kextHost) canBootIOKit() bool {
	if k.m == nil || k.m.device() == nil || k.stripped != nil || k.symByName["__Z17IODeviceTreeAllocPv"] == 0 {
		return false
	}
	return k.m.modelsDevices() || k.m.cfg.Identity != nil && k.findROZones() != nil && k.bundleNames(amfiBundle, amfiWithEntitlements)
}

// bundleNames says whether a bundle of the kernelcache, loaded or not, has a symbol of the name.
func (k *kextHost) bundleNames(bundle, name string) bool {
	sub, err := k.kcFile.GetFileSetFileByName(bundle)
	if err != nil || sub.Symtab == nil {
		return false
	}
	return slices.ContainsFunc(sub.Symtab.Syms, func(sym macho.Symbol) bool { return sym.Name == name && sym.Value != 0 })
}

// bootsIOKit says whether IOKit is brought up so (canBootIOKit), as was decided when the host started.
func (k *kextHost) bootsIOKit() bool { return k.iokitBoots }
