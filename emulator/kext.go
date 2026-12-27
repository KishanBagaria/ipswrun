package emulator

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/pkg/fixupchains"
)

// Kext host: runs Apple's shipped kernel extensions directly from the release's MH_FILESET
// kernelcache inside a dedicated EL0 address space on the machine's CPU backend (Hypervisor.framework, KVM, or Unicorn).
//
// com.apple.kernel and each kext loaded after it are mapped at a fixed EL0 TTBR0 base with all
// LC_DYLD_CHAINED_FIXUPS rebased and PAC-stripped, preserving every PC-relative offset between
// them. Apple's own libkern/IOKit C++ runtime (OSObject, OSMetaClass, OSDictionary, OSArray,
// OSData, OSNumber, OSString, OSSymbol, OSSet, IORegistryEntry, IOService, IOUserClient) executes
// unmodified; only the low-level kernel/KPI boundary beneath it traps into Go via BRK patches.

const (
	// Kext EL0 address space layout (all inside 44-bit TTBR0 for vmEngine and Unicorn).
	kextImageBase  uint64 = 0x0000_0010_0000_0000 // rebased kernelcache __TEXT start
	kextStackSize  uint64 = 1 << 20               // 1 MiB kext call stack
	kextStackTop   uint64 = 0x0000_0020_0000_0000
	kextStackBase  uint64 = kextStackTop - kextStackSize
	kextHeapBase   uint64 = 0x0000_0030_0000_0000
	kextTrampBase  uint64 = 0x0000_0040_0000_0000
	kextSharedBase uint64 = 0x0000_0050_0000_0000
	kextPageTables uint64 = 0x0000_0F00_0000_0000 // Unicorn EL1 identity page tables

	// Reserved BRK immediates for the kext engine (distinct from vm.go's 0x7ffc..0x7ffe).
	kextReturnImm uint16 = 0x7ff0
	kextKPIImm    uint16 = 0x7ff1

	kextReturnPC uint64 = kextTrampBase // single BRK #kextReturnImm sentinel
	// Synthetic kernel globals housed in the trampoline page(s).
	kextThreadAddr   uint64 = kextTrampBase + 0x1000 // synthetic current_thread() struct (4 KiB)
	kextTaskAddr     uint64 = kextTrampBase + 0x2000 // synthetic kernel_task struct (4 KiB)
	kextHostPrivAddr uint64 = kextTrampBase + 0x3000 // synthetic host_priv_self() struct (4 KiB)
	kextStubStart    uint64 = kextTrampBase + 0x4000 // dynamically allocated Go-backed trampoline stubs (64 KiB)
)

type kextTrapKind uint8

const (
	kextTrapNone kextTrapKind = iota
	kextTrapReturn
	kextTrapKPI
	kextTrapInsn
	kextTrapFault
	kextTrapSPTM // the kernel's genter, answered as TXM's svc is
	kextTrapTXM  // TXM's svc, answered once the engine has stopped: the answer may stop the run, which must not unwind through Unicorn
)

type kextKPIHandler func(k *kextHost)

type kextTrap struct {
	name    string
	handler kextKPIHandler // nil means explicitly recognized but unimplemented -> stop and name symbol
	orig    uint32         // the instruction the trap took the place of
}

// kextHost is a single Machine's lazily initialized EL0 kext execution environment.
type kextHost struct {
	m      *Machine
	uc     engine
	kcBase uint64 // original kernelcache __TEXT vmaddr
	slide  uint64 // kextImageBase - kcBase (wrapped uint64 arithmetic: el0 = orig + slide)
	isIOS  bool   // true when kernelcache symbols are stripped (iOS/tvOS/visionOS)
	// vtSlots is where in a class's vtable a method is, by the method's name, for a kernelcache
	// with no symbols in which the class's own vtable is not found (an abstract class's).
	vtSlots map[string]vtSlot
	// threadCallsIdle is that thread calls are taken and never run (see installKPITraps).
	threadCallsIdle bool
	libraries       map[string][]string // the bundles each bundle says it needs
	inited          map[string]bool     // bundles whose load-time functions were run by loadBundle
	categories      map[string]bool     // match categories of IOResources a started driver has taken
	drivers         map[string]uint64   // drivers started from their personalities, by class
	registered      map[uint64]bool     // services that have registered themselves
	booting         bool                // true while bootKernel is initializing libkern/IOKit
	checkingShapes  bool                // true during checkShapes shadow resolution (leaves k.traps untouched)
	trace           bool

	// Mapped EL0 pages (by VPN = addr / pageSize).
	mapped map[uint64]uint32 // vpn -> prot

	// Symbol maps (EL0 addresses).
	symByName map[string]uint64
	symByAddr map[uint64]string
	symSorted []uint64 // sorted symbol EL0 addresses for nearest-symbol backtraces

	// KPI trap table (EL0 PC -> trap descriptor).
	traps              map[uint64]*kextTrap
	nextStub           uint64
	internalZoneCreate uint64

	// Heap allocator state.
	heapNext   uint64
	heapMapped uint64
	allocs     map[uint64]uint64 // addr -> usable size
	freeLists  map[uint64][]uint64

	// Shared memory mappings into kext address space (for IOBufferMemoryDescriptor).
	sharedNext uint64
	// Active guest process making the current IOKit call (for current_task / copyin / copyout).
	caller *Process

	// Synthetic task pointers <-> *Process (and kernel_task).
	procToTask map[*Process]uint64
	taskToProc map[uint64]*Process
	taskRefs   map[uint64]int

	// Synthetic BSD proc pointers <-> *Process.
	procToBSD    map[*Process]uint64
	bsdToProc    map[uint64]*Process
	csIdentities map[string]uint64 // signing identifiers returned by cs_identity_get
	cdhashes     map[string]uint64 // the code directory hashes cs_get_cdhash gave, by hash

	// Kext-managed shared memory buffers and IOMemoryDescriptor / IOMemoryMap records.
	memDescs   map[uint64]*kextMemDesc // IOMemoryDescriptor* -> backing info
	memMaps    map[uint64]*kextMemMap  // IOMemoryMap* -> mapping info
	sharedMaps map[*sharedMemory]*kextSharedMap

	// Mach port <-> OSObject* bridge for IOSurfaceCreateMachPort / IOSurfaceLookupFromMachPort.
	objPorts map[uint64]*port // OSObject* -> port (with object: *kextObjPort); its ident port at OSObject*|1 (kextObjPort.key)

	// Registered IOService* instances captured by IOService::registerService.
	services     map[string]uint64 // class name -> IOService* (e.g. "IOSurfaceRoot")
	serviceNames map[string]uint64 // runtime entry name -> IOService* (e.g. "IOCoreSurfaceRoot")

	// Live OSMetaClass registrations captured from OSMetaClass::OSMetaClass or __mod_init_func.
	metaClasses       map[string]*kextMetaClass
	metaByAddr        map[uint64]*kextMetaClass
	metaAlloc         map[string]kextMetaAlloc // className -> {gMetaClass, MetaClass::alloc}
	gRegistryRootAddr uint64                   // EL0 address of IORegistryEntry gRegistryRoot global (stripped iOS)
	ioStartIOKitAddr  uint64                   // EL0 address of IOStartIOKit (stripped iOS)

	// Dynamically discovered allocator/SMR metadata (zero hardcoded struct offsets).
	zoneOwners map[uint64]uint64 // live element address to zone
	zoneSizes  map[uint64]uint64 // synthetic zone_t* -> element size
	ktSizeOff  uint64            // offset of kt_size inside struct kalloc_type_view
	ktStride   uint64            // size of struct kalloc_type_view, as __kalloc_type lays them out
	smrPCPUOff uint64            // offset of smr_pcpu inside struct smr

	// Retained kernelcache image for lazily loading additional kexts.
	kc          []byte
	kcFile      *macho.File
	kernFile    *macho.File
	loadedKexts map[string]bool
	loadedOrder []string
	loadedFiles map[string]*macho.File
	stripped    *strippedIdx

	// Active IOService Mach service ports.
	servicePorts map[string]*port
	// Synthetic kernel ipc_port_t <-> *port bridge for mach_msg_rpc_from_kernel_proper.
	ipcPorts  map[uint64]*port
	ipcSends  map[uint64]uint64 // copied send rights held by kernel clients, by ipc_port_t
	portToIPC map[*port]uint64
	// Kernel vm_map_copy_t buffers for OOL Mach IPC between kexts and userland daemons.
	vmCopies          map[uint64][]byte
	ipcKernelMapAddr  uint64
	rwLocks           map[uint64]kextRWLock      // lck_rw_t* -> {readers, exclusive}
	recLocks          map[uint64]int             // IORecursiveLock* -> recursive hold depth
	recLockAt         *[2]uint64                 // where an IORecursiveLock keeps its holder and count (recLockFields)
	wlGateLockOff     uint64                     // IOWorkLoop::gateLock offset (workLoopFields)
	semaphores        map[uint64]int64           // semaphore_t -> current count
	cmdGates          map[uint64]kextCmdGate     // IOCommandGate* -> {owner, action}
	threadCalls       map[uint64]*kextThreadCall // thread_call_t -> what it runs
	threadCallQueue   []uint64                   // those entered and not yet run, in order
	callDepth         int
	kernelThreads     []*kextKernelThread     // threads kexts started once the kernel was up (kext_threads.go)
	inPlace           []kextInPlaceFrame      // waits of code that cannot be parked, innermost last (kext_threads.go)
	runnableThreads   []*kextKernelThread     // those of them that are to run, in order
	thread            *kextKernelThread       // the one running, if one is
	parking           bool                    // the running thread has gone to sleep
	rootDomain        uint64                  // the root power domain, once a kext has asked for it (resources.go)
	resourcesWorkLoop uint64                  // shared IOWorkLoop for IOResources::getWorkLoop when !bootsIOKit()
	rootNub           uint64                  // the platform expert's device, the root of the service plane (kext_platform.go)
	ro                *kextROZones            // the kernel's read-only zones (kext_zones.go)
	devices           []kextDeviceRange       // devices whose registers kexts map (kext_mmio.go)
	creds             map[uint64]*kextCred    // the credentials kexts hold (kext_cred.go)
	vnodes            map[uint64]*kextVnode   // the device nodes kexts hold vnodes of (kext_vnodes.go)
	mbufs             map[uint64]*kextMbuf    // the packet buffers made for kexts (kext_mbuf.go)
	mbufNext          uint64                  // the number of the last made
	mbufMLen          uint64                  // the kernel's MLEN, as mbuf_get_mlen says
	mbufMHLen         uint64                  // its MHLEN, as mbuf_get_mhlen says
	mbufMinCl         uint64                  // its MINCLSIZE, as mbuf_get_minclsize says
	ifnets            map[uint64]*kextIfnet   // the network interfaces made for kexts (kext_ifnet.go)
	ifnetNames        map[*kextIfnet]uint64   // where each one's name is
	ifnetStarts       []uint64                // those whose drivers asked to be told to start
	ifmas             map[uint64]*cardGroup   // the multicast groups the drivers were listed (kext_ifnet.go)
	devfsNodes        []*devfsNode            // the nodes the kernel's drivers made in its devfs (kext_devfs.go)
	devfsMakings      map[uint64]devfsMaking  // devfs_make_node calls not yet returned, by their stack
	devfsMade         uint64                  // where devfs_make_node returns to (kpiDevfsMadeNode)
	charToBlock       map[uint32]uint32       // the block device of a character device's major, as cdevsw_add_with_bdev set it (the kernel's chrtoblktab)
	cdevAddings       map[uint64]cdevAdding   // cdevsw_add_with_bdev calls not yet returned, by their stack
	cdevAdded         uint64                  // where cdevsw_add_with_bdev returns to (kpiCdevswAddedWithBdev)
	contexts          map[uint64]*kextContext // the file contexts kexts hold (kext_vnodes.go)
	contextNext       uint64
	kernelCtx         uint64              // vfs_context_kernel, the kernel's own
	bufs              map[uint64]*kextBuf // the buffers kexts hold (kext_bufs.go)
	bufNext           uint64
	kernelCred        uint64                       // kernproc retains its initial credential
	procCred          map[*Process]uint64          // each process's own credential (p_ucred), holding one reference
	labels            map[uint64]map[uint32]uint64 // their MAC labels, by slot
	interests         map[uint64]*kextInterest     // programs' interests in kexts' services, by notifier (kext_interest.go)
	matchHandler      uint64
	interestHandler   uint64   // the handler they are registered with
	txm               *txmHost // the release's Trusted Execution Monitor, once loaded (txm.go)
	txmErr            error    // why there is none, on a kernel that has one
	sptmErr           error    // why SPTM's image is not in its debug header, where TXM started
	codeSigningConfig uint32   // the policy the kernel made of what TXM said
	amfiAsked         bool     // AMFI was loaded and started for the kernel's own asking (see amfiFor)
	credLabelAt       uint64   // where in a credential its label is, as AMFI reads it
	credLabelRead     bool
	iokitBoots        bool     // what canBootIOKit said as the host started
	eventSources      []uint64 // the sources added to a work loop that it has to run
	workToDo          bool     // a source has said it has work (IOWorkLoop::signalWorkAvailable)

	// Trap handoff state between engine hooks and k.call loop.
	trapKind          kextTrapKind
	trapPC            uint64
	trapNextPC        uint64
	trapErr           string
	earlyReturn       bool
	passThrough       bool                 // the trapped function runs on after the handler (kextTrap.orig is a hint)
	resumeAt          uint64               // where the code runs on after the handler, if not at its link register (a stub that sees a call return: kpiDevfsMadeNode)
	dtPers            []dtPersonality      // personalities that name device tree nodes (kext_matching.go)
	lookedFor         map[string]bool      // classes and interrupt controllers whose drivers were catalogued
	catalogued        map[string]bool      // personalities put in the catalogue, by bundle and name
	addDriversFn      uint64               // IOCatalogue::addDrivers
	supers            map[string][2]string // each class's superclass, and the bundle that has it
	platformIC        uint64               // the platform's interrupt controller (kext_interrupts.go)
	externalInterrupt uint64               // its externalInterrupt, which takes the processor's interrupt
	gfx               gfxHost              // the host's graphics devices, once a kext has touched one (avp_gfx.go)
	gfxMemory         []byte               // the guest's physical memory as the host's graphics devices see it, from kextSharedBase on
	allocationNames   map[uint64]uint64    // by kernel thread, whom its allocations are counted for while a kext has said (thread_set_allocation_name)
	gfxRaised         atomic.Uint32        // the graphics devices whose interrupt the host has raised and the machine has not taken
	gic               *avpGIC              // the device's interrupt controller, where it is modelled (avp_gic.go)
	pcie              *pcieHost            // the device's PCIe, where it is modelled (avp_pcie.go), whose drivers start at boot
	irqMasked         bool                 // in an interrupt's handler (kext_interrupts.go)
	cpuCallbacks      []kextCPUCallback    // cpu_event_register_callback's (kext_interrupts.go)
	registersCPUs     bool                 // ml_parse_cpu_topology runs (sptmCall)
	deviceTree        uint64               // the device tree handed to the kernel as it boots IOKit (handOverDeviceTree)
	recountAt         uint64               // where a thread keeps its recount track (recountOffset), once found
	recountFound      bool
	tpidrro           uint64 // TPIDRRO_EL0 as the kernel last set it
	perfController    bool   // a kext has registered a performance controller
	busCatalogued     bool   // a bus's drivers are in the catalogue, and so are each registered service's (kext_matching.go)
	commpagePriv      uint64 // the kernel's own copy of the page of the machine's facts, once asked for
	answersSleep      bool   // the kernel's lck_mtx_sleep and assert_wait were found and are answered (kext_threads.go)
	sp                uint64
	taskROBuf         uint64
	fakeKext          uint64
	handleRequestFn   uint64         // the kernel's OSKext::handleRequest, once found (handleKextRequest)
	tokenCancelFn     uint64         // the kernel's IOUserServerCheckInToken::cancel, once found (checkInTokenCancel)
	quietWaits        []quietWait    // programs' waits for services to be quiet (answerQuietWaits)
	auditHits         map[string]int // populated only when IPSWRUN_KEXT_AUDIT=1
	keysPending       bool           // the EAN was formatted, and the keystore is to make the machine's keys (restoreKeys)
	unanswered        []string       // what was to be answered and is not, or not as asked, for the audit (see patchSymbol and patchAddr)
	notFound          []string       // names of kernel functions the host answers that a kernelcache with no symbols was not found to have (one may be there by another name, or run as the kernelcache has it)
}

type kextMetaClass struct {
	name      string
	metaAddr  uint64
	superAddr uint64
	size      uint32
}

type kextMetaAlloc struct {
	metaAddr uint64
	allocFn  uint64
	classVT  uint64
}

type kextMemDesc struct {
	shared    *sharedMemory
	kextAddr  uint64 // address in kext EL0 space
	size      uint64
	capacity  uint64
	options   uint32
	ownerTask uint64
	subParent *kextMemDesc
	subOffset uint64
	// Guest userland address if created via withAddressRange in a user task.
	userProc *Process
	userAddr uint64
	// A program's memory that is in several shared memories, in order, where no one has it
	// all (see mdWithAddressRange): shared and kextAddr are then not set.
	pieces []mdPiece
}

// mdPiece is a run of a descriptor's bytes that one shared memory has: where it begins in the
// descriptor, how long it is, and where the kexts have it.
type mdPiece struct {
	off, size uint64
	shared    *sharedMemory
	kextAddr  uint64
}

// limit(divergence): a descriptor of a program's memory that is in several shared memories is walked (DMA, physical segments), read and written, and cannot be mapped into a task or snapshotted
// sharePieces makes a stretch of a program's memory, part of which is shared already, memory
// the kexts have, run by run: what is shared stays whose it is, and what is between is shared
// anew. Nil for a stretch that is not all memory the program has, or that is of the shared cache.
func (k *kextHost) sharePieces(p *Process, addr, length uint64) []mdPiece {
	var pieces []mdPiece
	for at, end := addr, addr+length; at < end; {
		r := p.findRegion(at)
		if r == nil || r.kind == cacheRegion {
			k.dropPieces(pieces)
			return nil
		}
		to := min(r.end, end)
		if r.kind != sharedRegion {
			for to < end {
				if next := p.findRegion(to); next == nil || next.kind == cacheRegion || next.kind == sharedRegion {
					break
				} else {
					to = min(next.end, end)
				}
			}
		}
		sp := p.share(at, to-at)
		if sp == nil {
			k.dropPieces(pieces)
			return nil
		}
		sp.of.retain()
		pieces = append(pieces, mdPiece{off: at - addr, size: to - at, shared: sp.of, kextAddr: k.mapSharedInKext(sp.of) + sp.off + at&(pageSize-1)})
		at = to
	}
	return pieces
}

func (k *kextHost) dropPieces(pieces []mdPiece) {
	for _, piece := range pieces {
		k.unmapSharedInKext(piece.shared)
		piece.shared.release()
	}
}

// pieceAt is the run of a descriptor in pieces that has the byte at an offset, and which it is.
func (md *kextMemDesc) pieceAt(off uint64) (mdPiece, int) {
	for i, piece := range md.pieces {
		if off < piece.off+piece.size {
			return piece, i
		}
	}
	return mdPiece{}, -1
}

type kextRWLock struct {
	readers   int
	exclusive bool
}

type kextSharedMap struct {
	addr uint64
	size uint64
	refs int
}

type kextMemMap struct {
	desc      *kextMemDesc
	descObj   uint64
	task      uint64
	proc      *Process
	guestAddr uint64
	kextAddr  uint64
	offset    uint64
	length    uint64
}

// kextObjPort wraps a live kext OSObject* (such as IOSurfaceSendRight) as a Mach port object
// so it can be transferred across processes via mach_msg and looked up via
// IOUserClient::copyObjectForPortNameInTask.
type kextObjPort struct {
	k       *kextHost
	objAddr uint64
	ident   bool // an ident port (IKOT_IOKIT_IDENT), as copyPortNameForObjectInTask and iokit_make_send_right make
}

// key is where objPorts has the port: an object's ident port is not its object port, as the
// kernel's are not (IKOT_IOKIT_IDENT and IKOT_IOKIT_OBJECT), and is kept apart from it at the
// object's address with its low bit set, which no object's has.
func (o *kextObjPort) key() uint64 {
	if o.ident {
		return o.objAddr | 1
	}
	return o.objAddr
}

func (o *kextObjPort) request(*Process, uint32, []byte) (migReply, bool) {
	return migReply{}, false
}

func (o *kextObjPort) released() {
	// Release the kext OSObject reference once the last send right disappears, after what the
	// kernel does when an ident port has no more senders (iokit_ident_no_senders).
	if o.k != nil && o.k.uc != nil && o.objAddr != 0 {
		delete(o.k.objPorts, o.key())
		if o.ident {
			o.k.identNoSenders(o.objAddr)
		}
		o.k.releaseOSObject(o.objAddr)
		o.objAddr = 0
	}
}

// decodeLoadStoreBaseRegs extracts the base register Rn (and optional index register Rm for
// register-offset accesses) from an ARM64 load/store instruction so high-byte TTBR1 tag stripping
// only touches the register actually dereferenced by the faulting instruction.
func decodeLoadStoreBaseRegs(insn uint32) (rn, rm int, ok bool) {
	// ARM64 Loads and Stores group: op0 bit 27 == 1, bit 25 == 0, excluding Load literal (xx011x00).
	if insn&0x0A000000 != 0x08000000 || insn&0x3B000000 == 0x18000000 {
		return 0, -1, false
	}
	rn = int((insn >> 5) & 0x1F)
	rm = -1
	if insn&0x3B200C00 == 0x38200800 { // register-offset single load/store: LDR/STR [Xn, Xm]
		rm = int((insn >> 16) & 0x1F)
	}
	return rn, rm, true
}

func (k *kextHost) stripTaggedBaseReg(pc uint64, wantTop uint64, hasWantTop bool, clean uint64) bool {
	if _, ok := k.mapped[pc/pageSize]; !ok {
		return false
	}
	rn, rm, ok := decodeLoadStoreBaseRegs(k.u32(pc))
	if !ok {
		return false
	}
	tryStrip := func(reg int) bool {
		if reg < 0 || reg >= 29 {
			return false
		}
		v := k.uc.reg(regX0 + reg)
		top := v >> 48
		if top != 0xff && top != 0xffff && top != 0xfffe {
			return false
		}
		if hasWantTop && top != wantTop {
			return false
		}
		lo := v & 0x0000_FFFF_FFFF_FFFF
		if hasWantTop && (lo > clean || clean-lo > 0x10000) {
			return false
		}
		if _, mapped := k.mapped[lo/pageSize]; !mapped {
			return false
		}
		k.uc.setReg(regX0+reg, lo)
		return true
	}
	if tryStrip(rn) {
		return true
	}
	if rm >= 0 && tryStrip(rm) {
		return true
	}
	return false
}

type kextHooks struct{ k *kextHost }

func (h kextHooks) interrupt(number uint32) {
	k := h.k
	pc := k.uc.reg(regPC)
	switch number {
	case 7: // BRK
		if pc == kextReturnPC {
			k.trapKind = kextTrapReturn
			k.trapPC = pc
			k.uc.stop()
			return
		}
		if _, ok := k.traps[pc]; ok {
			k.trapKind = kextTrapKPI
			k.trapPC = pc
			k.uc.stop()
			return
		}
		insn := k.u32(pc)
		k.trapKind = kextTrapFault
		k.trapPC = pc
		k.trapErr = fmt.Sprintf("kext BRK %#x (imm=%#x) at %s", insn, (insn>>5)&0xFFFF, k.describeAddr(pc))
		k.uc.stop()
	case 1: // trapped EL1 system instruction / UNDEF
		if k.u32(pc) == gEnter {
			k.trapKind, k.trapPC, k.trapNextPC = kextTrapSPTM, pc, pc+4
			k.uc.stop()
			return
		}
		if k.emulateSysInsn(pc) {
			k.trapKind = kextTrapInsn
			k.trapPC = pc
			k.trapNextPC = pc + 4
			k.uc.stop()
			return
		}
		insn := k.u32(pc)
		k.trapKind = kextTrapFault
		k.trapPC = pc
		k.trapErr = fmt.Sprintf("kext trapped/undefined instruction %#08x at %s", insn, k.describeAddr(pc))
		k.uc.stop()
	case 2: // SVC
		// The call is the instruction before, on a CPU that has gone past it when it says so.
		if at := pc - 4; k.txm.contains(at) && k.u32(at)&0xFFE0001F == 0xD4000001 {
			k.trapKind, k.trapPC, k.trapNextPC = kextTrapTXM, at, pc
			k.uc.stop()
			return
		}
		k.trapKind, k.trapPC = kextTrapFault, pc
		k.trapErr = fmt.Sprintf("kext SVC at %s", k.describeAddr(pc))
		k.uc.stop()
	case 4: // EXCP_DATA_ABORT (Unicorn MMU translation/address-size fault, e.g. smr_hash 0x00ff_xxxx)
		if k.stripTaggedBaseReg(pc, 0, false, 0) {
			k.trapKind = kextTrapInsn
			k.trapPC = pc
			k.trapNextPC = pc
			k.uc.stop()
			return
		}
		k.trapKind = kextTrapFault
		k.trapPC = pc
		k.trapErr = fmt.Sprintf("kext data abort at %s", k.describeAddr(pc))
		k.uc.stop()
	default:
		k.trapKind = kextTrapFault
		k.trapPC = pc
		k.trapErr = fmt.Sprintf("kext unexpected interrupt %#x at %s", number, k.describeAddr(pc))
		k.uc.stop()
	}
}

func (h kextHooks) unmapped(address uint64, size int, abort memoryAbort) bool {
	k := h.k
	pc := k.uc.reg(regPC)
	// XNU's smr_hash / packed-pointer macros unpack TTBR1 kernel pointers with
	// `orr reg, reg, #0xff000000000000` (setting bits 55:48 = 0xff). Under EL0 TTBR0,
	// if the low 48-bit address is mapped in the kext address space, strip the canonical
	// high-byte mask from the faulting instruction's base register and retry natively.
	if top := address >> 48; top == 0xff || top == 0xffff || top == 0xfffe {
		clean := address & 0x0000_FFFF_FFFF_FFFF
		if _, ok := k.mapped[clean/pageSize]; ok {
			if k.stripTaggedBaseReg(pc, top, true, clean) {
				k.trapKind = kextTrapInsn
				k.trapPC = pc
				k.trapNextPC = pc // re-execute the same instruction with clean EL0 base register
				k.uc.stop()
				return true
			}
		}
	}
	if k.emulateMMIO(pc, address) {
		return true
	}
	k.trapKind = kextTrapFault
	k.trapPC = pc
	k.trapErr = fmt.Sprintf("kext unmapped memory access at %#x (size %d) from %s", address, size, k.describeAddr(pc))
	k.uc.stop()
	return false
}

func (h kextHooks) protected(address uint64, size int, abort memoryAbort) bool {
	k := h.k
	pc := k.uc.reg(regPC)
	k.trapKind = kextTrapFault
	k.trapPC = pc
	k.trapErr = fmt.Sprintf("kext protected memory access (ESR %#x) at %#x (size %d) from %s", abort, address, size, k.describeAddr(pc))
	k.uc.stop()
	return false
}

func (h kextHooks) invalid() bool {
	k := h.k
	pc := k.uc.reg(regPC)
	if k.emulateSysInsn(pc) {
		k.trapKind = kextTrapInsn
		k.trapPC = pc
		k.trapNextPC = pc + 4
		k.uc.stop()
		return true
	}
	insn := k.u32(pc)
	k.trapKind = kextTrapFault
	k.trapPC = pc
	k.trapErr = fmt.Sprintf("kext invalid instruction %#08x at %s", insn, k.describeAddr(pc))
	k.uc.stop()
	return false
}

// emulateSysInsn handles EL1 system register reads/writes executed by shipped XNU kernel code
// running in EL0. Unknown instructions return false so execution stops cleanly.
func (k *kextHost) emulateSysInsn(pc uint64) bool {
	raw, err := k.uc.memRead(pc, 4)
	if err != nil {
		return false
	}
	insn := le.Uint32(raw)
	rt := insn & 0x1F
	xreg := func(n uint32) uint64 { // 31 is the zero register
		if n == 31 {
			return 0
		}
		return k.uc.reg(xrID(n))
	}
	setRt := func(v uint64) {
		if rt != 31 {
			k.uc.setReg(xrID(rt), v)
		}
	}
	// HVC #0: a call of the hypervisor (avp_psci.go).
	if insn == 0xD4000002 {
		return k.hvc()
	}
	if v, ok := csscInsn(insn, xreg); ok {
		setRt(v)
		return true
	}
	// The GIC's CPU interface (MRS/MSR S3_0_C4_C6_0 and S3_0_C12_C8..C12_*).
	if k.gic != nil && insn&0xFFD80000 == 0xD5180000 && k.gic.sysReg(insn, func() uint64 { return xreg(rt) }, setRt) {
		return true
	}
	switch {
	// MRS Xt, TPIDR_EL1 (current_thread())
	case insn&0xFFFFFFE0 == 0xD538D080:
		setRt(k.currentThread())
		return true
	// MRS Xt, TPIDR_EL0
	case insn&0xFFFFFFE0 == 0xD53BD040:
		setRt(0)
		return true
	// MRS Xt, TPIDRRO_EL0 / MSR TPIDRRO_EL0, Xt: what the kernel keeps there for user space
	// (ml_parse_cpu_topology clears it on the boot processor), which code at EL0 cannot write.
	case insn&0xFFFFFFE0 == 0xD53BD060:
		setRt(k.tpidrro)
		return true
	case insn&0xFFFFFFE0 == 0xD51BD060:
		k.tpidrro = xreg(rt)
		return true
	// MRS Xt, DAIF (debug exceptions masked in kernel mode: D=1<<9; and A, I and F too while an
	// interrupt is taken)
	case insn&0xFFFFFFE0 == 0xD53B4220:
		if k.irqMasked {
			setRt(0x3c0)
		} else {
			setRt(0x200)
		}
		return true
	// MSR DAIF, Xt
	case insn&0xFFFFFFE0 == 0xD51B4220:
		return true
	// MSR DAIFSet, #imm / MSR DAIFClr, #imm
	case insn&0xFFFFF0DF == 0xD50340DF:
		return true
	// FEAT_MTE, which the kernel of a Mac with an M5 is compiled to use and the chip it runs on
	// here may lack. Its memory is what the architecture calls untagged: a tag loaded is 0, and
	// no access is checked, so that whether checks are overridden (TCO) changes nothing.
	// limit(divergence): the kernel's memory has no tags on a Mac whose chip has them
	// MSR TCO, #imm
	case insn&0xFFFFF0FF == 0xD503409F:
		return true
	// LDG Xt, [Xn, #imm]: the tag is put in bits 56 to 59 of Xt, whose others stay
	case insn&0xFFE00C00 == 0xD9600000:
		if rt != 31 {
			setRt(k.uc.reg(xrID(rt)) &^ (0xF << 56))
		}
		return true
	// MRS Xt, MPIDR_EL1
	case insn&0xFFFFFFE0 == 0xD53800A0:
		setRt(0)
		return true
	// MRS Xt, CURRENTG (S3_6_C15_C8_0): whether a guarded level runs, which is SPTM's
	case insn&0xFFFFFFE0 == 0xD53EF800:
		setRt(0)
		return true
	// MRS Xt, CurrentEL
	case insn&0xFFFFFFE0 == 0xD5384240:
		setRt(1 << 2)
		return true
	// MRS Xt, SPSel
	case insn&0xFFFFFFE0 == 0xD5384200:
		setRt(1)
		return true
	// MRS Xt, PAN / MSR PAN, #imm / MSR PAN, Xt
	case insn&0xFFFFFFE0 == 0xD5384260:
		setRt(0)
		return true
	case insn&0xFFFFF0FF == 0xD500409F, insn&0xFFFFFFE0 == 0xD5184260:
		return true
	// MRS Xt, CNTPCT_EL0 / CNTVCT_EL0 / Apple Silicon fast timebase (S3_4_C15_C10_6)
	case insn&0xFFFFFFE0 == 0xD53BE020, insn&0xFFFFFFE0 == 0xD53BE040, insn&0xFFFFFFE0 == 0xD53CFAC0:
		setRt(k.m.clock.ticks())
		return true
	// MRS Xt, CNTFRQ_EL0
	case insn&0xFFFFFFE0 == 0xD53BE000:
		setRt(24_000_000)
		return true
	// MRS Xt, DCZID_EL0
	case insn&0xFFFFFFE0 == 0xD53B00E0:
		setRt(4) // 64-byte DC ZVA block size
		return true
	// MRS Xt, CTR_EL0
	case insn&0xFFFFFFE0 == 0xD53B0020:
		setRt(0x8444C004) // 64-byte cache line
		return true
	// MRS Xt, an ID register (op0 3, op1 0, CRn 0, CRm 1-7: ID_AA64ISAR0_EL1 and the rest):
	// what the CPU the kexts run on says it has, as a kernel reads it of its own.
	case insn&0xFFFFF000 == 0xD5380000 && insn>>8&0xF != 0:
		v, ok := k.uc.idRegister(insn>>8&0xF, insn>>5&7)
		if !ok {
			return false
		}
		setRt(v)
		return true
	// Apple TPRO_EL0 (S3_6_C15_C1_5) read/write — treat as unlocked RW
	case insn&0xFFFFFFE0 == 0xD53EF1A0:
		setRt(0)
		return true
	case insn&0xFFFFFFE0 == 0xD51EF1A0:
		return true
	}
	return false
}

// kextHost returns the machine's lazily initialized kext host, loading the release's kernelcache
// on first use. Returns nil if no kernelcache is configured or the kernelcache is not MH_FILESET.
func (m *Machine) ensureKext(p *Process) *kextHost {
	if m.kext != nil {
		return m.kext
	}
	kc, err := m.readKernelCache()
	if err != nil {
		stopf("kext host: cannot read kernelcache: %v", err)
	}
	if len(kc) == 0 {
		return nil
	}
	k, err := newKextHost(m, kc)
	if err != nil {
		stopf("kext host: %v", err)
	}
	m.kext = k
	for _, o := range m.ioWatches {
		k.installMatch(o)
	}
	if p != nil {
		p.note("  kext host initialized (%s, %d symbols, %d KPI hooks)", k.modeName(), len(k.symByName), len(k.traps))
		if k.txm != nil {
			p.note("  TXM started; the kernel's code signing policy is %#x", k.codeSigningConfig)
			if k.sptmErr != nil {
				p.note("  SPTM's image is not mapped for the kernel to name: %v", k.sptmErr)
			}
		} else if k.txmErr != nil {
			p.note("  no code signing policy: %v", k.txmErr)
		}
	}
	return k
}

func (m *Machine) readKernelCache() ([]byte, error) {
	if m.cfg.KernelCache != nil {
		return away(m.clock, m.cfg.KernelCache)
	}
	if m.cfg.KernelReading != nil {
		var raw []byte
		_, err := away(m.clock, func() ([]byte, error) {
			return m.cfg.KernelReading("kext raw probe", func(kc []byte) ([]byte, error) {
				raw = kc
				return []byte{1}, nil
			})
		})
		if err != nil {
			return nil, err
		}
		return raw, nil
	}
	return nil, nil
}

func (k *kextHost) modeName() string {
	if k.isIOS {
		return "stripped MH_FILESET"
	}
	return "symbolicated MH_FILESET"
}

func newKextHost(m *Machine, kc []byte) (*kextHost, error) {
	f, err := macho.NewFile(bytes.NewReader(kc))
	if err != nil {
		return nil, fmt.Errorf("parse kernelcache: %w", err)
	}
	if f.FileHeader.Type != 0xc { // MH_FILESET
		return nil, fmt.Errorf("kernelcache type %v is not MH_FILESET (pre-fileset kernelcaches are deferred)", f.FileHeader.Type)
	}
	topText := f.Segment("__TEXT")
	if topText == nil {
		return nil, errors.New("MH_FILESET kernelcache missing __TEXT segment")
	}
	kernFile, err := f.GetFileSetFileByName("com.apple.kernel")
	if err != nil {
		return nil, fmt.Errorf("fileset entry com.apple.kernel: %w", err)
	}

	k := &kextHost{
		m:            m,
		kc:           kc,
		kcFile:       f,
		kernFile:     kernFile,
		loadedKexts:  map[string]bool{"com.apple.kernel": true},
		loadedOrder:  []string{"com.apple.kernel"},
		loadedFiles:  map[string]*macho.File{"com.apple.kernel": kernFile},
		kcBase:       topText.Addr,
		slide:        kextImageBase - topText.Addr,
		trace:        m.cfg.Trace,
		mapped:       map[uint64]uint32{},
		symByName:    map[string]uint64{},
		symByAddr:    map[uint64]string{},
		traps:        map[uint64]*kextTrap{},
		nextStub:     kextStubStart,
		heapNext:     kextHeapBase,
		heapMapped:   kextHeapBase,
		allocs:       map[uint64]uint64{},
		freeLists:    map[uint64][]uint64{},
		sharedNext:   kextSharedBase,
		procToTask:   map[*Process]uint64{},
		taskToProc:   map[uint64]*Process{},
		taskRefs:     map[uint64]int{},
		procToBSD:    map[*Process]uint64{},
		bsdToProc:    map[uint64]*Process{},
		memDescs:     map[uint64]*kextMemDesc{},
		memMaps:      map[uint64]*kextMemMap{},
		sharedMaps:   map[*sharedMemory]*kextSharedMap{},
		objPorts:     map[uint64]*port{},
		services:     map[string]uint64{},
		serviceNames: map[string]uint64{},
		inited:       map[string]bool{},
		categories:   map[string]bool{},
		drivers:      map[string]uint64{},
		registered:   map[uint64]bool{},
		servicePorts: map[string]*port{},
		ipcPorts:     map[uint64]*port{},
		portToIPC:    map[*port]uint64{},
		vmCopies:     map[uint64][]byte{},
		metaClasses:  map[string]*kextMetaClass{},
		metaByAddr:   map[uint64]*kextMetaClass{},
		metaAlloc:    map[string]kextMetaAlloc{},
		zoneSizes:    map[uint64]uint64{},
		rwLocks:      map[uint64]kextRWLock{},
		recLocks:     map[uint64]int{},
		semaphores:   map[uint64]int64{},
		cmdGates:     map[uint64]kextCmdGate{},
		threadCalls:  map[uint64]*kextThreadCall{},
		sp:           kextStackTop - 0x100,
	}
	if os.Getenv("IPSWRUN_KEXT_AUDIT") != "" {
		k.auditHits = map[string]int{}
	}

	uc, err := newEngine(m.backend, kextHooks{k})
	if err != nil {
		return nil, fmt.Errorf("create kext CPU engine: %w", err)
	}
	k.uc = uc
	if err := k.setupEngine(); err != nil {
		k.close()
		return nil, err
	}

	// Map com.apple.kernel pages into EL0 TTBR0 and rebase fixups. Additional bundles load on demand.
	if err := k.mapFilesetEntries(kc, f, true, kernFile); err != nil {
		k.close()
		return nil, err
	}

	// Derive struct kalloc_type_view::kt_size offset dynamically from __DATA_CONST,__kalloc_type.
	k.discoverKallocTypeSizeOff(kernFile)

	// Load symbols from __LINKEDIT (macOS) or perform structural discovery (stripped iOS).
	k.loadSymbols(kernFile)
	if len(k.symByName) == 0 {
		k.isIOS = true
		k.stripped = newStrippedIdx(k, kc, f, kernFile)
		if err := k.stripped.resolveKernel(); err != nil {
			k.close()
			return nil, err
		}
	}

	k.iokitBoots = k.canBootIOKit()

	// Install KPI traps at resolved kernel entry points.
	if err := k.installKPITraps(); err != nil {
		k.close()
		return nil, err
	}

	// Initialize core libkern / IOKit runtime.
	if err := k.bootKernel(kernFile); err != nil {
		k.close()
		return nil, err
	}
	return k, nil
}

// retainKernelCache has the kernelcache at hand (kc, kcFile), which a host restored from a
// snapshot reads again when it first needs it.
func (k *kextHost) retainKernelCache() error {
	if len(k.kc) == 0 && k.m != nil {
		kc, err := k.m.readKernelCache()
		if err != nil {
			return fmt.Errorf("read kernelcache: %w", err)
		}
		k.kc, k.kcFile = kc, nil
	}
	if len(k.kc) == 0 {
		return errors.New("no retained kernelcache")
	}
	if k.kcFile == nil {
		f, err := macho.NewFile(bytes.NewReader(k.kc))
		if err != nil {
			return fmt.Errorf("parse kernelcache: %w", err)
		}
		k.kcFile = f
	}
	return nil
}

// bundleAt is the loaded bundle, or the kernel, whose code has addr, or "".
func (k *kextHost) bundleAt(addr uint64) string {
	if k.retainKernelCache() != nil {
		return ""
	}
	for _, id := range k.loadedOrder {
		sub, err := k.kcFile.GetFileSetFileByName(id)
		if err != nil {
			continue
		}
		if text := sub.Section("__TEXT_EXEC", "__text"); text != nil && addr-k.toEL0(text.Addr) < text.Size {
			return id
		}
	}
	return ""
}

// loadAdditionalKext maps and symbol/structurally indexes another fileset entry from the retained kernelcache.
func (k *kextHost) loadAdditionalKext(bundleID string) (*macho.File, error) {
	if err := k.retainKernelCache(); err != nil {
		return nil, fmt.Errorf("load %s: %w", bundleID, err)
	}
	sub, err := k.kcFile.GetFileSetFileByName(bundleID)
	if err != nil {
		return nil, fmt.Errorf("fileset entry %s: %w", bundleID, err)
	}
	if err := k.mapFilesetEntries(k.kc, k.kcFile, false, sub); err != nil {
		return nil, fmt.Errorf("map %s: %w", bundleID, err)
	}
	if k.ktSizeOff == 0 {
		k.discoverKallocTypeSizeOff(sub)
	}
	k.loadSymbols(sub)
	k.loadedKexts[bundleID] = true
	k.loadedOrder = append(k.loadedOrder, bundleID)
	k.loadedFiles[bundleID] = sub
	if k.isIOS && k.stripped != nil {
		if err := k.stripped.resolveBundle(bundleID, sub); err != nil {
			return nil, fmt.Errorf("stripped resolution for %s: %w", bundleID, err)
		}
		if err := k.installKPITraps(); err != nil {
			return nil, err
		}
	}
	return sub, nil
}

func (k *kextHost) setupEngine() error {
	// Enable FP/SIMD.
	k.uc.setReg(regCPACREL1, 3<<20)
	if !k.uc.nativeMMU() {
		if err := k.setupUnicornMMU(); err != nil {
			return err
		}
	}
	// Map kext stack (1 MiB, RW).
	k.mapZero(kextStackBase, kextStackSize, 3)
	// Map trampoline + synthetic kernel structures (128 KiB, RWX).
	k.mapZero(kextTrampBase, 8*pageSize, protAll)
	// Write return sentinel BRK #kextReturnImm at kextReturnPC.
	k.uc.memWrite(kextReturnPC, le32(arm64BRK(kextReturnImm)))
	// Initialize stack pointer.
	k.uc.setReg(regSP, k.sp)
	return nil
}

// setupUnicornMMU configures Unicorn with identity 1 GiB block mappings and PAC keys off so
// arm64e instructions (PACIBSP, AUTIBSP, BLRAA, BRAA, RETAB, XPACI) execute identically to
// Hypervisor.framework / KVM.
func (k *kextHost) setupUnicornMMU() error {
	const l0 = kextPageTables
	const n = vaLimit >> 39
	size := align(uint64(n+2)*4096, pageSize)
	k.uc.memMap(l0, size, protAll)
	top := make([]uint64, n)
	for i := range top {
		top[i] = (l0 + uint64(i+1)*4096) | 3
		blocks := make([]uint64, 512)
		for j := range blocks {
			blocks[j] = (uint64(i)*512+uint64(j))<<30 | 1<<10 | 3<<8 | 1
		}
		k.uc.memWrite(l0+uint64(i+1)*4096, le64(blocks...))
	}
	k.uc.memWrite(l0, le64(top...))
	k.uc.setCPReg(1, 1, 3, 6, 0, 1|1<<10|3<<16) // SCR_EL3: NS, RW, API, APK
	k.uc.setCPReg(1, 1, 3, 4, 0, 1<<31|3<<40)   // HCR_EL2: RW, API, APK
	stub := l0 + size - 4096
	values := []uint64{
		0xFF, // MAIR_EL1
		l0,   // TTBR0_EL1
		16 | 1<<8 | 1<<10 | 3<<12 | 1<<23 | 4<<32 | 1<<37, // TCR_EL1: 48-bit VA, 44-bit PA, 4K, TBI0
		0xC50838 | 1,   // SCTLR_EL1: MMU on, pointer-auth keys off
		kextThreadAddr, // TPIDR_EL1: synthetic kernel thread_t
		0x200,          // DAIF: D=1 (debug exceptions masked in kernel mode)
	}
	code := []uint32{
		0xD518A200, // msr MAIR_EL1, x0
		0xD5182001, // msr TTBR0_EL1, x1
		0xD5182042, // msr TCR_EL1, x2
		0xD5033FDF, // isb
		0xD5181003, // msr SCTLR_EL1, x3
		0xD518D084, // msr TPIDR_EL1, x4
		0xD51B4225, // msr DAIF, x5
		0xD5033FDF, // isb
	}
	k.uc.memWrite(stub, le32(code...))
	for i, v := range values {
		k.uc.setReg(regX0+i, v)
	}
	if err := k.uc.start(stub, stub+4*uint64(len(code)), 0); err != nil {
		return fmt.Errorf("kext Unicorn MMU setup: %w", err)
	}
	for i := range values {
		k.uc.setReg(regX0+i, 0)
	}
	return nil
}

func (k *kextHost) mapZero(addr, size uint64, prot uint32) {
	k.uc.memMap(addr, size, prot)
	for a := addr; a < addr+size; a += pageSize {
		k.mapped[a/pageSize] = prot
	}
}

func (k *kextHost) toEL0(origVA uint64) uint64 { return origVA + k.slide }

// mapFilesetEntries maps all unmapped pages belonging to subs (and top-level __TEXT when
// includeTopText is true) into the kext EL0 address space, and applies LC_DYLD_CHAINED_FIXUPS
// strictly on newly mapped pages so already-patched BRK hooks and live globals are untouched.
func (k *kextHost) mapFilesetEntries(kc []byte, top *macho.File, includeTopText bool, subs ...*macho.File) error {
	type topSeg struct {
		addr, memsz, off, filesz uint64
		prot                     uint32
	}
	var topSegs []topSeg
	for _, s := range top.Segments() {
		if s.Name == "__LINKEDIT" || s.Memsz == 0 {
			continue
		}
		prot := uint32(3) // RW
		if s.Prot&4 != 0 {
			prot = protAll // RWX
		}
		topSegs = append(topSegs, topSeg{s.Addr, s.Memsz, s.Offset, s.Filesz, prot})
	}
	findTop := func(origVA uint64) *topSeg {
		for i := range topSegs {
			s := &topSegs[i]
			if origVA >= s.addr && origVA < s.addr+s.memsz {
				return s
			}
		}
		return nil
	}

	// Collect all needed 16 KiB pages (keyed by EL0 VPN) with their combined protection.
	need := map[uint64]uint32{}
	addRange := func(origStart, memsz uint64, prot uint32) {
		if memsz == 0 {
			return
		}
		start := origStart &^ (pageSize - 1)
		end := align(origStart+memsz, pageSize)
		for orig := start; orig < end; orig += pageSize {
			el0 := k.toEL0(orig)
			vpn := el0 / pageSize
			if _, already := k.mapped[vpn]; already {
				continue
			}
			need[vpn] |= prot
		}
	}

	// Top-level Mach-O header (__TEXT).
	if includeTopText {
		if s := top.Segment("__TEXT"); s != nil {
			addRange(s.Addr, s.Memsz, 3)
		}
	}
	// All segments of the requested fileset entries.
	for _, sub := range subs {
		for _, s := range sub.Segments() {
			if s.Memsz == 0 || s.Name == "__LINKEDIT" || s.Name == "__LINKINFO" || s.Name == "__PAGEZERO" {
				continue
			}
			prot := uint32(3)
			if s.Prot&4 != 0 || strings.Contains(s.Name, "TEXT") || s.Name == "__KLD" || s.Name == "__LAST" {
				prot = protAll
			}
			addRange(s.Addr, s.Memsz, prot)
		}
	}
	// The headers say where their segments are, as the kernel has them say once it is slid
	// (kernel_collection_adjust_mh_addrs: iBoot leaves them as linked). One may be on a page a
	// neighbour had mapped before.
	slideHeaders := func() {
		if includeTopText {
			if s := top.Segment("__TEXT"); s != nil {
				k.slideHeader(k.toEL0(s.Addr))
			}
		}
		for _, sub := range subs {
			if s := sub.Segment("__TEXT"); s != nil {
				k.slideHeader(k.toEL0(s.Addr))
			}
		}
	}
	if len(need) == 0 {
		slideHeaders()
		return nil
	}

	// Map contiguous page runs and populate from kc.
	vpns := make([]uint64, 0, len(need))
	for vpn := range need {
		vpns = append(vpns, vpn)
	}
	slices.Sort(vpns)

	pageBuf := make([]byte, pageSize)
	for i := 0; i < len(vpns); {
		prot := need[vpns[i]]
		j := i + 1
		for j < len(vpns) && vpns[j] == vpns[j-1]+1 && need[vpns[j]] == prot {
			j++
		}
		runAddr := vpns[i] * pageSize
		runSize := uint64(j-i) * pageSize
		k.mapZero(runAddr, runSize, prot)
		for m := i; m < j; m++ {
			el0 := vpns[m] * pageSize
			orig := el0 - k.slide
			ts := findTop(orig)
			if ts == nil {
				continue
			}
			delta := orig - ts.addr
			if delta >= ts.filesz {
				continue // zero-filled BSS tail
			}
			fileOff := ts.off + delta
			avail := min(pageSize, ts.filesz-delta)
			if fileOff+avail > uint64(len(kc)) {
				avail = uint64(len(kc)) - fileOff
			}
			if avail == pageSize {
				k.uc.memWrite(el0, kc[fileOff:fileOff+pageSize])
			} else if avail > 0 {
				clear(pageBuf)
				copy(pageBuf, kc[fileOff:fileOff+avail])
				k.uc.memWrite(el0, pageBuf)
			}
		}
		i = j
	}

	// Apply LC_DYLD_CHAINED_FIXUPS on every newly mapped page: rebase into EL0 and strip PAC.
	cf, err := top.DyldChainedFixups()
	if err != nil {
		return fmt.Errorf("parse chained fixups: %w", err)
	}
	if cf == nil {
		return errors.New("MH_FILESET kernelcache missing LC_DYLD_CHAINED_FIXUPS")
	}
	// Map file offset -> origVA via top-level segments.
	fileOffToOrigVA := func(fileOff uint64) (uint64, bool) {
		for i := range topSegs {
			s := &topSegs[i]
			if fileOff >= s.off && fileOff < s.off+s.filesz {
				return s.addr + (fileOff - s.off), true
			}
		}
		return 0, false
	}

	var word [8]byte
	for _, st := range cf.Starts {
		if st.PageStarts == nil || st.PageCount == 0 {
			continue
		}
		walkChain := func(pageFileOff uint64, startOff uint16) error {
			off := pageFileOff + uint64(startOff)
			for {
				if off+8 > uint64(len(kc)) {
					return fmt.Errorf("chained fixup offset %#x out of bounds", off)
				}
				raw := binary.LittleEndian.Uint64(kc[off:])
				var target, next uint64
				switch st.PointerFormat {
				case fixupchains.DYLD_CHAINED_PTR_64_KERNEL_CACHE:
					target = raw & 0x3fffffff
					next = (raw >> 51) & 0xfff
				case fixupchains.DYLD_CHAINED_PTR_ARM64E_KERNEL:
					if raw>>63 != 0 {
						target = raw & 0x3fffffff
					} else {
						target = raw & 0x7ffffffffff
					}
					next = (raw >> 51) & 0x7ff
				default:
					return fmt.Errorf("unsupported kernelcache chained pointer format %v", st.PointerFormat)
				}
				origVA, ok := fileOffToOrigVA(off)
				if ok {
					el0 := k.toEL0(origVA)
					le.PutUint64(word[:], kextImageBase+target)
					// A pointer may be half on one page and half on the next (macOS 27.3), each
					// mapped in its own time.
					here := min(8, pageSize-el0%pageSize)
					if _, newly := need[el0/pageSize]; newly {
						k.uc.memWrite(el0, word[:here])
					}
					if _, newly := need[el0/pageSize+1]; newly && here < 8 {
						k.uc.memWrite(el0+here, word[here:])
					}
				}
				if next == 0 {
					return nil
				}
				off += next * 4
			}
		}
		pageLimit := min(int(st.PageCount), len(st.PageStarts))
		for pageIdx := 0; pageIdx < pageLimit; pageIdx++ {
			pageStart := st.PageStarts[pageIdx]
			if pageStart == fixupchains.DYLD_CHAINED_PTR_START_NONE {
				continue
			}
			pageFileOff := st.SegmentOffset + uint64(pageIdx)*uint64(st.PageSize)
			origPage, ok := fileOffToOrigVA(pageFileOff)
			if !ok {
				continue
			}
			vpn := k.toEL0(origPage) / pageSize
			_, newly := need[vpn]
			if _, after := need[vpn+1]; !newly && !after {
				continue // page already mapped or belongs to an unmapped kext, and so is what its last pointer may run on to
			}
			if pageStart&fixupchains.DYLD_CHAINED_PTR_START_MULTI != 0 {
				overflowIdx := int(pageStart &^ fixupchains.DYLD_CHAINED_PTR_START_MULTI)
				for {
					if overflowIdx < 0 || overflowIdx >= len(st.PageStarts) {
						return fmt.Errorf("chained fixup overflow index %d out of bounds (len=%d)", overflowIdx, len(st.PageStarts))
					}
					entry := st.PageStarts[overflowIdx]
					chainEnd := entry&fixupchains.DYLD_CHAINED_PTR_START_LAST != 0
					startOff := uint16(entry &^ fixupchains.DYLD_CHAINED_PTR_START_LAST)
					if err := walkChain(pageFileOff, startOff); err != nil {
						return err
					}
					if chainEnd {
						break
					}
					overflowIdx++
				}
				continue
			}
			if err := walkChain(pageFileOff, uint16(pageStart)); err != nil {
				return err
			}
		}
	}
	slideHeaders()
	return nil
}

// slideHeader adds the host's slide to the addresses a mapped Mach-O header's load commands
// give: each segment's and section's, and a fileset's entries' (the symbol table, in
// __LINKEDIT, is not mapped). One whose __TEXT, which begins with it, is where it is has been
// slid already.
func (k *kextHost) slideHeader(mh uint64) {
	const (
		lcSegment64    = 0x19
		lcFilesetEntry = 0x80000035
	)
	ncmds := k.u32(mh + 0x10)
	lc := mh + 0x20
	for range ncmds {
		cmd, size := k.u32(lc), uint64(k.u32(lc+4))
		switch cmd {
		case lcSegment64:
			if k.u64(lc+0x18) == mh {
				return
			}
			k.write(lc+0x18, le64(k.u64(lc+0x18)+k.slide))
			for i := range uint64(k.u32(lc + 0x40)) {
				sec := lc + 0x48 + i*0x50
				k.write(sec+0x20, le64(k.u64(sec+0x20)+k.slide))
			}
		case lcFilesetEntry:
			k.write(lc+8, le64(k.u64(lc+8)+k.slide))
		}
		if size < 8 {
			return
		}
		lc += size
	}
}

// loadSymbols indexes all defined symbols from the given fileset entries in EL0 coordinates.
func (k *kextHost) loadSymbols(subs ...*macho.File) {
	addSym := func(name string, origVA uint64) {
		if origVA == 0 || name == "" {
			return
		}
		el0 := k.toEL0(origVA)
		if _, exists := k.symByName[name]; !exists {
			k.symByName[name] = el0
		}
		if _, exists := k.symByAddr[el0]; !exists {
			k.symByAddr[el0] = name
			k.symSorted = append(k.symSorted, el0)
		}
	}
	for _, sub := range subs {
		if sub.Symtab == nil {
			continue
		}
		for _, s := range sub.Symtab.Syms {
			if s.Value != 0 && s.Sect != 0 {
				addSym(s.Name, s.Value)
			}
		}
	}
	slices.Sort(k.symSorted)
}

// checkShapes is a measurement, asked for by IPSWRUN_KEXT_SHAPES: on a kernelcache that has
// symbols it finds the kernel's functions by their shape across all loaded bundles, as is done
// on a stripped kernelcache, and says of each name whether the symbols have it where found.
func (k *kextHost) checkShapes() error {
	real, realAt, savedSorted := k.symByName, k.symByAddr, k.symSorted
	savedVTSlots, savedMeta := k.vtSlots, k.metaAlloc
	savedClasses, savedByAddr := k.metaClasses, k.metaByAddr
	savedZoneCreate, savedRootAddr, savedIOStart := k.internalZoneCreate, k.gRegistryRootAddr, k.ioStartIOKitAddr
	k.symByName, k.symByAddr, k.symSorted = map[string]uint64{}, map[uint64]string{}, nil
	k.vtSlots = nil
	k.metaAlloc = map[string]kextMetaAlloc{}
	k.metaClasses = map[string]*kextMetaClass{}
	k.metaByAddr = map[uint64]*kextMetaClass{}
	k.checkingShapes = true
	defer func() {
		k.checkingShapes = false
		k.symByName, k.symByAddr, k.symSorted = real, realAt, savedSorted
		k.vtSlots, k.metaAlloc = savedVTSlots, savedMeta
		k.metaClasses, k.metaByAddr = savedClasses, savedByAddr
		k.internalZoneCreate, k.gRegistryRootAddr, k.ioStartIOKitAddr = savedZoneCreate, savedRootAddr, savedIOStart
	}()

	idx := newStrippedIdx(k, k.kc, k.kcFile, k.kernFile)
	if err := idx.resolveKernel(); err != nil {
		return fmt.Errorf("kext shapes: %w", err)
	}
	for _, id := range k.loadedOrder {
		if id == "com.apple.kernel" {
			continue
		}
		if sub := k.loadedFiles[id]; sub != nil {
			if err := idx.resolveBundle(id, sub); err != nil {
				return fmt.Errorf("kext shapes (%s): %w", id, err)
			}
		}
	}
	if at := real[os.Getenv("IPSWRUN_KEXT_DUMP")]; at != 0 {
		line := fmt.Sprintf("DUMP %#x:", at-k.slide)
		for pc := at; pc < at+480; pc += 4 {
			line += fmt.Sprintf(" %08x", k.origWord(pc))
		}
		fmt.Fprintln(os.Stderr, line)
	}
	return k.shapesAgainst(real, realAt)
}

// shapesAgainst says of each name found by shape whether the symbols have it there.
func (k *kextHost) shapesAgainst(real map[string]uint64, realAt map[uint64]string) error {
	same, unknown := 0, 0
	var wrong []string
	for _, name := range slices.Sorted(maps.Keys(k.symByName)) {
		found := k.symByName[name]
		switch at, has := real[name]; {
		case !has:
			unknown++
			fmt.Fprintf(os.Stderr, "  not a symbol: %s, found at %#x, where the symbols have %q\n", name, found-k.slide, realAt[found])
		case at == found, found == at+4 && k.traps[at] != nil: // or one instruction on, where the check is made after the host has put its own at the first
			same++
		default:
			wrong = append(wrong, fmt.Sprintf("  WRONG: %s found at %#x, where the symbols have %q; it is at %#x", name, found-k.slide, realAt[found], at-k.slide))
			if os.Getenv("IPSWRUN_KEXT_SHAPES") == "2" {
				for _, where := range []uint64{found, at} {
					line := fmt.Sprintf("  DEBUG %#x:", where-k.slide)
					for pc := where; pc < where+64; pc += 4 {
						line += fmt.Sprintf(" %08x", k.u32(pc))
					}
					wrong = append(wrong, line)
				}
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(k.vtSlots)) {
		at := k.vtSlots[name]
		switch table, method := real[at.table], real[name]; {
		case table == 0 || method == 0:
			unknown++
			fmt.Fprintf(os.Stderr, "  not a symbol: %s or %s, found at slot %d\n", at.table, name, at.slot)
		case k.u64(table+at.slot*8) == method:
			same++
		default:
			wrong = append(wrong, fmt.Sprintf("  WRONG: %s found at slot %d of %s, which has %q there", name, at.slot, at.table, realAt[k.u64(table+at.slot*8)]))
		}
	}
	for _, line := range wrong {
		fmt.Fprintln(os.Stderr, line)
	}
	return fmt.Errorf("kext shapes: %d found where the symbols have them, %d elsewhere, %d by names the symbols do not have", same, len(wrong), unknown)
}

func (k *kextHost) registerSymbol(name string, el0 uint64) {
	if el0 == 0 || name == "" {
		return
	}
	k.symByName[name] = el0
	if _, exists := k.symByAddr[el0]; !exists {
		k.symByAddr[el0] = name
		k.symSorted = append(k.symSorted, el0)
		slices.Sort(k.symSorted)
	}
}

func (k *kextHost) describeAddr(addr uint64) string {
	if name, ok := k.symByAddr[addr]; ok {
		return fmt.Sprintf("%#x (%s)", addr, name)
	}
	if len(k.symSorted) > 0 {
		idx, _ := slices.BinarySearch(k.symSorted, addr)
		if idx > 0 {
			base := k.symSorted[idx-1]
			if addr-base < 0x10000 {
				return fmt.Sprintf("%#x (%s+%#x)", addr, k.symByAddr[base], addr-base)
			}
		}
	}
	return fmt.Sprintf("%#x (orig %#x)", addr, addr-k.slide)
}

// allocStub creates a 4-byte BRK trampoline in the kext stub area bound to handler.
func (k *kextHost) allocStub(name string, handler kextKPIHandler) uint64 {
	addr := k.nextStub
	k.nextStub += 4
	if k.nextStub >= kextTrampBase+8*pageSize {
		stopf("kext host: trampoline stub table exhausted")
	}
	k.uc.memWrite(addr, le32(arm64BRK(kextKPIImm)))
	k.traps[addr] = &kextTrap{name: name, handler: handler}
	k.symByAddr[addr] = name
	return addr
}

// patchSymbol patches the first instruction of a resolved kernel symbol with BRK #kextKPIImm.
func (k *kextHost) patchSymbol(name string, handler kextKPIHandler) bool {
	addr, ok := k.symByName[name]
	if !ok {
		// A kernelcache with symbols that has no such name has no such function. One without
		// may have it all the same, where its shape was not known.
		if k.isIOS && !slices.Contains(k.notFound, name) {
			k.notFound = append(k.notFound, name)
		}
		return false
	}
	if k.checkingShapes {
		return true
	}
	if len(k.notFound) > 0 {
		k.notFound = slices.DeleteFunc(k.notFound, func(s string) bool { return s == name })
	}
	if _, mapped := k.mapped[addr/pageSize]; !mapped {
		k.unanswered = append(k.unanswered, fmt.Sprintf("%s is at %#x, which is not loaded", name, addr-k.slide))
		return false
	}
	if was := k.traps[addr]; was != nil {
		if was.name != name && reflect.ValueOf(was.handler).Pointer() != reflect.ValueOf(handler).Pointer() {
			k.unanswered = append(k.unanswered, fmt.Sprintf("%s is where %s is, and is answered as itself and not as that", name, was.name))
		}
		return true
	}
	orig := k.u32(addr)
	k.uc.memWrite(addr, le32(arm64BRK(kextKPIImm)))
	k.traps[addr] = &kextTrap{name: name, handler: handler, orig: orig}
	return true
}

// ---- kext memory & register helpers ----

func (k *kextHost) x(i int) uint64       { return k.uc.reg(regX0 + i) }
func (k *kextHost) setX(i int, v uint64) { k.uc.setReg(regX0+i, v) }
func (k *kextHost) lr() uint64           { return k.uc.reg(regLR) }
func (k *kextHost) u32(addr uint64) uint32 {
	b, err := k.uc.memRead(addr, 4)
	if err != nil {
		stopf("kext read u32 at %#x: %v", addr, err)
	}
	return le.Uint32(b)
}
func (k *kextHost) u64(addr uint64) uint64 {
	b, err := k.uc.memRead(addr, 8)
	if err != nil {
		stopf("kext read u64 at %#x: %v", addr, err)
	}
	return le.Uint64(b)
}
func (k *kextHost) read(addr, n uint64) []byte {
	if n == 0 {
		return nil
	}
	b, err := k.uc.memRead(addr, int(n))
	if err != nil {
		stopf("kext read %#x+%#x: %v\n%s", addr, n, err, k.backtrace())
	}
	return b
}
func (k *kextHost) write(addr uint64, data []byte) {
	if len(data) == 0 {
		return
	}
	k.uc.memWrite(addr, data)
}
func (k *kextHost) cstr(addr uint64) string {
	if addr == 0 {
		return ""
	}
	var out []byte
	for len(out) < 4096 {
		b, err := k.uc.memRead(addr+uint64(len(out)), 1)
		if err != nil || b[0] == 0 {
			break
		}
		out = append(out, b[0])
	}
	return string(out)
}

func (k *kextHost) backtrace() string {
	var lines []string
	pc := k.uc.reg(regPC)
	lr := k.uc.reg(regLR)
	lines = append(lines, "    pc: "+k.describeAddr(pc))
	lines = append(lines, "    lr: "+k.describeAddr(lr))
	fp := k.uc.reg(regX29)
	lo, hi := uint64(kextStackBase), uint64(kextStackTop)
	if t := k.thread; t != nil && fp >= t.stack && fp < t.stack+kextThreadStackSize {
		lo, hi = t.stack, t.stack+kextThreadStackSize
	}
	for i, ret := range k.frames(fp, lo, hi, 16) {
		lines = append(lines, fmt.Sprintf("    #%d: %s", i, k.describeAddr(ret)))
	}
	return strings.Join(lines, "\n")
}

// frames are the return addresses of a frame-pointer walk from fp on the stack [lo, hi), up to
// limit of them, as far as where the outermost function returns to the host.
func (k *kextHost) frames(fp, lo, hi uint64, limit int) []uint64 {
	var out []uint64
	for len(out) < limit && fp != 0 && fp >= lo && fp+16 <= hi {
		frame, err := k.uc.memRead(fp, 16)
		if err != nil {
			break
		}
		ret := le.Uint64(frame[8:]) & 0xFFFFFFFFFFFF
		if ret == 0 || ret == kextReturnPC {
			break
		}
		out = append(out, ret)
		next := le.Uint64(frame)
		if next <= fp {
			break
		}
		fp = next
	}
	return out
}

// kextSavedRegs preserves CPU register state (including FP/SIMD) across reentrant k.call invocations.
type kextSavedRegs struct {
	x    [31]uint64
	v    [32][16]byte
	sp   uint64
	pc   uint64
	nzcv uint64
	fpcr uint64
	fpsr uint64
}

func (k *kextHost) saveRegs() kextSavedRegs {
	var s kextSavedRegs
	for i := range 29 {
		s.x[i] = k.uc.reg(regX0 + i)
	}
	s.x[29] = k.uc.reg(regX29)
	s.x[30] = k.uc.reg(regLR)
	for i := range 32 {
		k.uc.regBytes(regV0+i, s.v[i][:])
	}
	s.sp = k.uc.reg(regSP)
	s.pc = k.uc.reg(regPC)
	s.nzcv = k.uc.reg(regNZCV)
	s.fpcr = k.uc.reg(regFPCR)
	s.fpsr = k.uc.reg(regFPSR)
	return s
}

func (k *kextHost) restoreRegs(s kextSavedRegs) {
	for i := range 29 {
		k.uc.setReg(regX0+i, s.x[i])
	}
	k.uc.setReg(regX29, s.x[29])
	k.uc.setReg(regLR, s.x[30])
	for i := range 32 {
		k.uc.setRegBytes(regV0+i, s.v[i][:])
	}
	k.uc.setReg(regSP, s.sp)
	k.uc.setReg(regPC, s.pc)
	k.uc.setReg(regNZCV, s.nzcv)
	k.uc.setReg(regFPCR, s.fpcr)
	k.uc.setReg(regFPSR, s.fpsr)
}

// call invokes a C/C++ function inside the kext EL0 address space, handling KPI traps and
// trapped system instructions in a flat non-recursive loop (safe for reentrant Go <-> kext calls).
//
// A thread call entered meanwhile is run when the outermost call has returned, as the
// kernel's own thread would run it once the caller lets go of the processor.
func (k *kextHost) call(fn uint64, args ...uint64) uint64 {
	if k.callDepth == 0 {
		unlock := k.m.mcEnterKext()
		defer unlock()
	}
	said := func() uint64 {
		depth := k.callDepth
		k.callDepth = depth + 1
		defer func() { // also when the call stops the run, so that a wait under it is not left waiting
			k.callDepth = depth
			if k.m.kextRPCWaits > 0 && k.m.schedCond != nil {
				k.m.schedCond.Broadcast() // a wait under this call may go on (mcWaitKextReply)
			}
		}()
		return k.callNow(fn, args...)
	}()
	for k.callDepth == 0 {
		for k.runPending() {
		}
		if !k.answerQuietWaits() {
			break
		}
	}
	return said
}

// callingAs makes p the program the kernel's code runs for, until what it returns is called.
func (k *kextHost) callingAs(p *Process) (restore func()) {
	prev := k.caller
	k.caller = p
	return func() { k.caller = prev }
}

// runPending runs what is to run once the code running now lets go of the processor: the
// thread calls entered, the work the event sources have, and the kernel threads that are to run;
// it says whether anything ran.
func (k *kextHost) runPending() bool {
	// Deferred work runs on kernel threads even when a user call queued it.
	caller := k.caller
	k.caller = nil
	defer func() { k.caller = caller }()
	ran := k.runThreadCalls()
	for k.workToDo {
		k.workToDo = false
		k.callDepth++
		for _, source := range slices.Clone(k.eventSources) {
			check := k.virtualMethod(source, "__ZTV13IOEventSource", "__ZN13IOEventSource12checkForWorkEv")
			for turns := 0; slices.Contains(k.eventSources, source) && k.callNow(check, source)&0xff != 0; turns++ {
				if turns == 1000 {
					stopf("kext host: an event source has had work a thousand times over")
				}
			}
		}
		k.callDepth--
		ran = true
	}
	if k.takeInterrupt() {
		ran = true
	}
	if k.runIfnetStarts() {
		ran = true
	}
	return k.runKernelThreads() || ran
}

// runThreadCalls runs the thread calls entered, in order, and says whether any ran.
func (k *kextHost) runThreadCalls() bool {
	ran := false
	for n := 0; len(k.threadCallQueue) > 0; n++ {
		if n == 1000 {
			stopf("kext host: a thousand thread calls were run after one call, each entered by the last (the last runs %s)", k.describeAddr(k.threadCalls[k.threadCallQueue[0]].fn))
		}
		addr := k.threadCallQueue[0]
		k.threadCallQueue = k.threadCallQueue[1:]
		tc := k.threadCalls[addr]
		if tc == nil || !tc.pending {
			continue
		}
		tc.pending = false
		k.callDepth++
		k.callNow(tc.fn, tc.param0, tc.param1)
		k.callDepth--
		ran = true
	}
	return ran
}

func (k *kextHost) callNow(fn uint64, args ...uint64) uint64 {
	if fn == 0 {
		stopf("kext host: attempted to call NULL function pointer")
	}
	saved := k.saveRegs()
	defer k.restoreRegs(saved)

	if k.ro != nil && k.thread == nil {
		if tro := k.u64(kextThreadAddr + k.ro.threadOff); tro != 0 {
			at := tro + k.ro.taskOff
			prev := k.u64(at)
			k.write(at, le64(k.taskFor(k.caller)))
			defer k.write(at, le64(prev))
		}
	}

	// Align stack below current SP so nested calls never overlap caller frames.
	sp := saved.sp
	if sp == 0 {
		sp = k.sp
	} else if base, top := k.stackBounds(); sp > top || sp < base+0x4000 {
		stopf("kext stack overflow (sp=%#x, stack=[%#x..%#x])", sp, base, top)
	}
	sp = (sp - 0x20) &^ 0xF
	k.uc.setReg(regSP, sp)
	k.uc.setReg(regX29, 0)
	k.uc.setReg(regLR, kextReturnPC)
	for i := range 8 {
		var v uint64
		if i < len(args) {
			v = args[i]
		}
		k.uc.setReg(regX0+i, v)
	}

	return k.runFrom(fn)
}

// stackBounds is the stack the code that runs now is on: the host's, or a kernel thread's.
func (k *kextHost) stackBounds() (base, top uint64) {
	if t := k.thread; t != nil {
		return t.stack, t.stack + kextThreadStackSize
	}
	return kextStackBase, kextStackTop
}

// runFrom runs kext code from pc, its registers as they are, until it returns to the host, or
// until the kernel thread it is sleeps.
// kextSpinLimit is how long kernel code may run without a call into the host before the host
// stops it and names where it is: real kernel code that spins that long waits on something the
// host does not do.
const kextSpinLimit = 60 * time.Second

func (k *kextHost) runFrom(pc uint64) uint64 {
	for {
		k.trapKind = kextTrapNone
		k.trapErr = ""
		began := time.Now()
		err := k.uc.start(pc, 0, uint64(kextSpinLimit/time.Microsecond))
		switch k.trapKind {
		case kextTrapReturn:
			return k.uc.reg(regX0)
		case kextTrapInsn:
			pc = k.trapNextPC
			continue
		case kextTrapSPTM:
			k.sptmCall()
			pc = k.trapNextPC
			continue
		case kextTrapTXM:
			if k.txmCall(k.u32(k.trapPC) >> 5 & 0xFFFF) {
				return k.uc.reg(regX0)
			}
			pc = k.trapNextPC
			continue
		case kextTrapKPI:
			trapPC := k.trapPC
			trap := k.traps[trapPC]
			if trap == nil || trap.handler == nil {
				name := k.describeAddr(k.trapPC)
				if trap != nil {
					name = trap.name
				}
				stopKind(StopUnimplemented, "kext unimplemented KPI %s\n%s", name, k.backtrace())
			}
			lr := k.uc.reg(regLR)
			if k.auditHits != nil {
				k.auditHits[trap.name]++
			}
			k.earlyReturn = false
			trap.handler(k)
			if k.parking {
				return 0
			}
			if k.earlyReturn {
				k.earlyReturn = false
				return k.uc.reg(regX0)
			}
			if at := k.resumeAt; at != 0 {
				k.resumeAt = 0
				pc = at
				continue
			}
			if k.passThrough {
				// The function itself runs on, past the hint its first instruction was.
				k.passThrough = false
				if trap.orig&0xFFFFF01F != 0xD503201F {
					stopKind(StopUnimplemented, "kext host: %s is to run on after the host's part, and its first instruction %#08x is not a hint", trap.name, trap.orig)
				}
				pc = trapPC + 4
				continue
			}
			pc = lr
			continue
		case kextTrapFault:
			stopf("%s\n%s", k.trapErr, k.backtrace())
		default:
			if err == nil && time.Since(began) >= kextSpinLimit {
				stopf("kext code ran %v without returning or calling the kernel, at %s\n%s", kextSpinLimit, k.describeAddr(k.uc.reg(regPC)), k.backtrace())
			}
			if err != nil {
				stopf("kext execution error at %s: %v\n%s", k.describeAddr(k.uc.reg(regPC)), err, k.backtrace())
			}
			stopf("kext execution stopped unexpectedly at %s\n%s", k.describeAddr(k.uc.reg(regPC)), k.backtrace())
		}
	}
}

func (k *kextHost) close() {
	if k.pcie != nil && k.pcie.disk != nil {
		if k.pcie.disk.store.file != nil {
			k.pcie.disk.store.file.Close()
			k.pcie.disk.store.file = nil
		}
		k.pcie.disk.store.writes.close()
	}
	if k.auditHits != nil {
		names := make([]string, 0, len(k.auditHits))
		for n := range k.auditHits {
			names = append(names, n)
		}
		slices.Sort(names)
		fmt.Fprintf(os.Stderr, "kext audit: %d distinct KPI hooks hit:\n", len(names))
		for _, n := range names {
			fmt.Fprintf(os.Stderr, "  %6d %s\n", k.auditHits[n], n)
		}
		slices.Sort(k.notFound)
		fmt.Fprintf(os.Stderr, "kext audit: %d names of kernel functions the host answers were not found (one may be found by another name; one that is not runs as the kernelcache has it):\n", len(k.notFound))
		for _, n := range k.notFound {
			fmt.Fprintf(os.Stderr, "         %s\n", n)
		}
		fmt.Fprintf(os.Stderr, "kext audit: %d kernel functions the host was to answer and does not, or not as asked:\n", len(k.unanswered))
		for _, n := range k.unanswered {
			fmt.Fprintf(os.Stderr, "         %s\n", n)
		}
	}
	if k.uc != nil {
		k.uc.close()
		k.uc = nil
	}
	for s := range k.sharedMaps {
		s.release()
	}
	k.sharedMaps = nil
	k.procToTask = nil
	k.taskToProc = nil
	k.taskRefs = nil
	k.procToBSD = nil
	k.bsdToProc = nil
	k.kc = nil
	k.kcFile = nil
}

// ---- Heap allocator for kext memory ----

func (k *kextHost) malloc(size uint64) uint64 {
	if size == 0 {
		size = 16
	}
	size = align(size, 16)
	// Reuse freed block of matching power-of-two/exact bucket if available. The kernel's zones
	// zero what is freed and check it is still zero when it is handed out again (zalloc.c's
	// zone zeroing), and what kmem gives is fresh pages, so every allocation starts zeroed, as
	// a reused block does here.
	if list := k.freeLists[size]; len(list) > 0 {
		addr := list[len(list)-1]
		k.freeLists[size] = list[:len(list)-1]
		k.allocs[addr] = size
		k.write(addr, make([]byte, size))
		return addr
	}
	// Ensure heap is mapped up to heapNext + size.
	end := k.heapNext + size
	if end > k.heapMapped {
		grow := align(end-k.heapMapped, 16*pageSize)
		k.mapZero(k.heapMapped, grow, 3)
		k.heapMapped += grow
	}
	addr := k.heapNext
	k.heapNext = end
	k.allocs[addr] = size
	return addr
}

func (k *kextHost) mallocZero(size uint64) uint64 {
	return k.malloc(size)
}

// mallocAlignedZero allocates a zeroed kext heap block whose returned address is aligned to at
// least alignment bytes (rounded up to a power of two >= 16). Returns 0 on invalid/excessive sizes.
func (k *kextHost) mallocAlignedZero(size, alignment uint64) uint64 {
	if size > 1<<30 || alignment > 1<<24 {
		return 0
	}
	if alignment <= 16 {
		return k.mallocZero(size)
	}
	// Normalize alignment to a power of two.
	a := uint64(16)
	for a < alignment {
		a <<= 1
	}
	if size == 0 {
		size = 16
	}
	allocSize := align(size, 16)
	addr := align(k.heapNext, a)
	if addr < k.heapNext || allocSize > ^uint64(0)-addr {
		return 0
	}
	end := addr + allocSize
	if end > k.heapMapped {
		grow := align(end-k.heapMapped, 16*pageSize)
		k.mapZero(k.heapMapped, grow, 3)
		k.heapMapped += grow
	}
	k.heapNext = end
	k.allocs[addr] = allocSize
	k.write(addr, make([]byte, allocSize))
	return addr
}

func (k *kextHost) free(addr uint64) {
	if addr == 0 {
		return
	}
	size, ok := k.allocs[addr]
	if !ok {
		return
	}
	delete(k.allocs, addr)
	delete(k.zoneOwners, addr)
	k.freeLists[size] = append(k.freeLists[size], addr)
}

func (k *kextHost) allocCString(s string) uint64 {
	b := str(s)
	addr := k.malloc(uint64(len(b)))
	k.write(addr, b)
	return addr
}

// mapSharedInKext maps a host *sharedMemory into the kext EL0 address space (zero-copy!)
// and increments its kext mapping reference count.
func (k *kextHost) mapSharedInKext(s *sharedMemory) uint64 {
	if sm, ok := k.sharedMaps[s]; ok {
		sm.refs++
		return sm.addr
	}
	size := uint64(len(s.data))
	addr := s.home // where the host's graphics devices have it, if they were shown it (see gfxAdopt)
	if addr == 0 {
		addr = k.sharedNext
		k.sharedNext = align(addr+size+pageSize, pageSize) // 1 guard page between buffers
	}
	s.retain()
	k.gfxAdopt(s, addr)
	k.uc.memMapHost(addr, s.data, 0, size, 3)
	for a := addr; a < addr+size; a += pageSize {
		k.mapped[a/pageSize] = 3
	}
	k.sharedMaps[s] = &kextSharedMap{addr: addr, size: size, refs: 1}
	return addr
}

// unmapSharedInKext decrements the kext mapping reference count for s, unmapping it from the kext
// CPU engine and releasing its sharedMemory reference when the count reaches zero.
func (k *kextHost) unmapSharedInKext(s *sharedMemory) {
	sm := k.sharedMaps[s]
	if sm == nil {
		return
	}
	sm.refs--
	if sm.refs > 0 {
		return
	}
	delete(k.sharedMaps, s)
	if k.uc != nil && sm.size > 0 {
		k.uc.memUnmap(sm.addr, sm.size)
		for a := sm.addr; a < sm.addr+sm.size; a += pageSize {
			delete(k.mapped, a/pageSize)
		}
	}
	s.release()
}

// taskFor returns the synthetic kernel task_t pointer representing a guest Process.
func (k *kextHost) taskFor(p *Process) uint64 {
	if p == nil {
		return kextTaskAddr
	}
	if t, ok := k.procToTask[p]; ok {
		return t
	}
	t := k.mallocZero(0x40)
	k.procToTask[p] = t
	k.taskToProc[t] = p
	return t
}

func (k *kextHost) procForTask(task uint64) *Process {
	if task == 0 || task == kextTaskAddr {
		return nil
	}
	return k.taskToProc[task]
}

// bsdProcFor returns the synthetic kernel proc_t pointer representing a guest Process.
func (k *kextHost) bsdProcFor(p *Process) uint64 {
	if p == nil {
		return k.kernelProc()
	}
	if b, ok := k.procToBSD[p]; ok {
		return b
	}
	b := k.mallocZero(0x40)
	k.procToBSD[p] = b
	k.bsdToProc[b] = p
	return b
}

// releaseProcess drops kext task/proc table entries for an exited process once no kext
// references remain, preventing unbounded growth and *Process retention.
func (k *kextHost) releaseProcess(p *Process) {
	if k == nil || p == nil {
		return
	}
	for at, c := range k.contexts {
		if c.p == p && !c.made { // one a kext made is its own to give back (vfs_context_rele), whenever
			delete(k.contexts, at)
		}
	}
	if at, ok := k.procCred[p]; ok {
		delete(k.procCred, p)
		if k.uc != nil {
			k.unrefCred(at)
		}
	}
	if b, ok := k.procToBSD[p]; ok {
		delete(k.procToBSD, p)
		delete(k.bsdToProc, b)
		if k.uc != nil {
			k.free(b)
		}
	}
	k.tryReleaseTask(p)
}

func (k *kextHost) tryReleaseTask(p *Process) {
	t, ok := k.procToTask[p]
	if !ok {
		return
	}
	if k.taskRefs[t] > 0 {
		return
	}
	for _, md := range k.memDescs {
		if md.ownerTask == t || md.userProc == p {
			return
		}
	}
	for _, mm := range k.memMaps {
		if mm.task == t || mm.proc == p {
			return
		}
	}
	delete(k.procToTask, p)
	delete(k.taskToProc, t)
	delete(k.taskRefs, t)
	if k.uc != nil {
		k.free(t)
	}
}

// vtSlot is a slot of a class's vtable, counted from the vtable's symbol.
type vtSlot struct {
	table string
	slot  uint64
}

// arm64BRK is the instruction that stops with a number (brk #imm), which the kext host and the
// engines that run a guest on the processor itself put where they are to be asked.
func arm64BRK(imm uint16) uint32 { return 0xD4200000 | uint32(imm)<<5 }
