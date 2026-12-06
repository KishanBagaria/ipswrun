package emulator

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"time"

	"github.com/blacktop/go-macho"
)

// FairPlayIOKit & IOCryptoAcceleratorFamily support for the EL0 kext host.
//
// Runs Apple's shipped com.apple.driver.FairPlayIOKit and com.apple.iokit.IOCryptoAcceleratorFamily
// directly from the release's MH_FILESET kernelcache. Only the hardware AES engine boundary
// (IOAESAccelerator::performAES) and kernel-to-userland Mach RPC (host_get_special_port /
// mach_msg_rpc_from_kernel_proper to fairplayd's com.apple.unfreed port) are implemented in Go.

// isFairPlayMatch reports whether an IOKit matching dictionary asks for FairPlayIOKit.
func isFairPlayMatch(d map[string]any) bool {
	if len(d) != 1 {
		return false
	}
	for _, key := range []string{"IOProviderClass", "IONameMatch"} {
		if v, ok := d[key].(string); ok && v == "com_apple_driver_FairPlayIOKit" {
			return true
		}
	}
	return false
}

// hostSpecialPort returns the Mach port registered for a launchd HostSpecialPort number,
// resolved dynamically from the build's launchd plists (Config.HostSpecialPort).
func (m *Machine) hostSpecialPort(p *Process, which uint32) *port {
	if m.cfg.HostSpecialPort == nil {
		return nil
	}
	name, err := away(m.clock, func() (string, error) { return m.cfg.HostSpecialPort(which) })
	if err != nil {
		stopf("resolving HostSpecialPort %d: %v", which, err)
	}
	if name == "" {
		return nil
	}
	if m.services[name] == nil {
		m.onDemand(p, name, false)
	}
	s := m.services[name]
	if s == nil {
		return nil
	}
	if s.port == nil {
		s.port = &port{m: m}
	}
	return s.port
}

// runUntilPortReply runs other processes on the machine's scheduler while caller is blocked inside
// a synchronous kext->userland Mach RPC, returning once a reply message arrives on replyPort.
func (m *Machine) runUntilPortReply(caller *Process, replyPort *port) (machMessage, bool) {
	savedRunning := m.running
	wasStepping := m.stepping
	m.stepping = false
	var wasActive, wasKernel bool
	if caller != nil {
		caller.inKextRPC = true
		wasActive = !caller.usage.since.IsZero()
		wasKernel = caller.usage.kernel
		if wasActive {
			caller.usage.stop(m.clock)
		}
	}
	replyPort.onPost = func() {
		if m.running != nil {
			m.running.yield = true
		}
	}
	defer func() {
		replyPort.onPost = nil
		if caller != nil {
			if wasActive {
				caller.usage.since, caller.usage.kernel = m.clock.now(), wasKernel
			}
			caller.inKextRPC = false
		}
		m.running = savedRunning
		m.stepping = wasStepping
	}()

	for len(replyPort.queue) == 0 && !replyPort.dead {
		if !m.schedule() {
			stopf("deadlock: waiting for kext Mach RPC reply")
		}
		if len(replyPort.queue) > 0 || replyPort.dead {
			break
		}
		p := m.running
		if t := p.current; t.leaving != nil && t.state == runnable {
			p.exitCode, p.exited = *t.leaving, true
		} else if !p.step() {
			// Settling deadline expired after the main guest exited; terminate cleanly.
			stopKind(StopTimeout, "settling expired while waiting for kext Mach RPC reply")
		}
		if p.exited {
			how := fmt.Sprintf("with status %d", p.exitCode)
			if p.endSignal != 0 {
				how = fmt.Sprintf("by signal %d", p.endSignal)
			}
			m.exit(p, how)
		}
	}
	if len(replyPort.queue) == 0 {
		return machMessage{}, false
	}
	msg := replyPort.queue[0]
	replyPort.queue = replyPort.queue[1:]
	replyPort.taken(msg)
	return msg, true
}

// loadAdditionalKext maps and symbol-indexes another fileset entry from the retained kernelcache.
func (k *kextHost) loadAdditionalKext(bundleID string) (*macho.File, error) {
	if k.kcFile == nil || len(k.kc) == 0 {
		return nil, fmt.Errorf("kernelcache not retained for %s", bundleID)
	}
	sub, err := k.kcFile.GetFileSetFileByName(bundleID)
	if err != nil {
		return nil, fmt.Errorf("fileset entry %s: %w", bundleID, err)
	}
	if !k.loadedKexts[bundleID] {
		if err := k.mapFilesetEntries(k.kc, k.kcFile, false, sub); err != nil {
			return nil, fmt.Errorf("map %s: %w", bundleID, err)
		}
		k.loadSymbols(sub)
		k.loadedKexts[bundleID] = true
	}
	return sub, nil
}

// ensureFairPlay lazily loads and boots com.apple.iokit.IOCryptoAcceleratorFamily and
// com.apple.driver.FairPlayIOKit, returning the live com_apple_driver_FairPlayIOKit IOService*.
func (k *kextHost) ensureFairPlay() uint64 {
	if k.fairplayRoot != 0 {
		return k.fairplayRoot
	}
	if err := k.bootFairPlay(); err != nil {
		stopf("kext host: boot FairPlayIOKit: %v", err)
	}
	return k.fairplayRoot
}

func (k *kextHost) installFairPlayKPITraps() error {
	requirePatch := func(name string, handler kextKPIHandler) error {
		if !k.patchSymbol(name, handler) {
			return fmt.Errorf("missing required FairPlay KPI symbol %s", name)
		}
		return nil
	}

	// IOService::waitForService and IOBufferMemoryDescriptor::withBytes.
	if err := requirePatch("__ZN9IOService14waitForServiceEP12OSDictionaryP13mach_timespec", kpiWaitForService); err != nil {
		return err
	}
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor9withBytesEPKvmjb"}, kpiBufferMDWithBytes)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm"}, kpiBufferMDInTaskWithOptions)
	// IOMemoryDescriptor::withAddressRange, readBytes and writeBytes and
	// IOBufferMemoryDescriptor::getBytesNoCopy, of a stripped kernel found only with FairPlay's calls (resolveFairPlayGotTargets), after the
	// general KPIs were patched.
	k.patchAny([]string{"__ZN18IOMemoryDescriptor16withAddressRangeEyyjP4task"}, kpiMDWithAddressRange)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor14getBytesNoCopyEv"}, kpiBufferMDGetBytesNoCopy)
	k.patchAny([]string{"__ZN24IOBufferMemoryDescriptor14getBytesNoCopyEmm"}, kpiBufferMDGetBytesNoCopyRange)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor9readBytesEyPvy"}, kpiMDReadBytes)
	k.patchAny([]string{"__ZN18IOMemoryDescriptor10writeBytesEyPKvy"}, kpiMDWriteBytes)

	// Hardware AES engine boundary on IOAESAccelerator (resolved by symbol, zero hardcoded vtable offsets).
	if err := requirePatch(
		"__ZN16IOAESAccelerator10performAESEP18IOMemoryDescriptorS1_yP7IOAESIV14IOAESOperationP12IOAESKeyDatayyPFvPviES7_",
		kpiIOAESPerformIOMD,
	); err != nil {
		return err
	}
	if err := requirePatch(
		"__ZN16IOAESAccelerator10performAESEPvS0_P4taskyP7IOAESIV14IOAESOperationP12IOAESKeyDataPFvS0_iES0_",
		kpiIOAESPerformPtr,
	); err != nil {
		return err
	}

	// Random, time, logging, memory, and lock KPIs used by FairPlayIOKit / IOCryptoAcceleratorFamily.
	k.patchAny([]string{"_read_random"}, kpiReadRandom)
	k.patchAny([]string{"_random"}, kpiRandom)
	k.patchAny([]string{"_clock_get_calendar_microtime"}, kpiClockGetCalendarMicrotime)
	k.patchAny([]string{"_clock_interval_to_deadline"}, kpiClockIntervalToDeadline)
	k.patchAny([]string{"_microuptime"}, kpiMicroUptime)
	k.patchAny([]string{"_IOLog", "_IOLogv"}, kpiLogNoop)
	k.patchAny([]string{"_IOMallocData_external"}, kpiMalloc)
	k.patchAny([]string{"_IOFreeData"}, kpiFree)
	k.patchAny([]string{"_IOLockFree", "_IORWLockFree"}, kpiLockFree)
	k.patchAny([]string{"_kmem_alloc_external"}, kpiKmemAlloc)
	k.patchAny([]string{"_kmem_free_external"}, kpiKmemFreeGuard)
	if k.threadCallsIdle { // see installKPITraps
		k.patchAny([]string{"_thread_call_enter_delayed", "_thread_call_cancel_wait"}, kpiReturnZero)
		k.patchAny([]string{"_thread_call_free"}, kpiReturnOne)
	}
	k.patchAny([]string{"_thread_deallocate"}, kpiLockNoop)

	// Kernel-to-userland Mach RPC KPIs (FairPlayIOKit <-> fairplayd).
	if !k.isIOS {
		if err := requirePatch("_host_priv_self", kpiHostPrivSelf); err != nil {
			return err
		}
		if err := requirePatch("_host_get_special_port", kpiHostGetSpecialPort); err != nil {
			return err
		}
	} else {
		k.patchAny([]string{"_host_priv_self"}, kpiHostPrivSelf)
		k.patchAny([]string{"_host_get_special_port"}, kpiHostGetSpecialPort)
	}
	k.patchAny([]string{"_ipc_port_release_send"}, kpiLockNoop)
	if err := requirePatch("_mach_msg_rpc_from_kernel_proper", kpiMachMsgRPCFromKernelProper); err != nil {
		return err
	}
	k.patchAny([]string{"_mach_msg_destroy_from_kernel_proper"}, kpiMachMsgDestroyFromKernelProper)

	// Kernel VM copy helpers used for OOL descriptors or user buffers.
	k.patchAny([]string{"_vm_map_copyin"}, kpiVMMapCopyin)
	k.patchAny([]string{"_vm_map_copyout"}, kpiVMMapCopyout)
	k.patchAny([]string{"_vm_map_copy_discard"}, kpiVMMapCopyDiscard)
	k.patchAny([]string{"_vm_deallocate"}, kpiVMDeallocate)

	// Standard NDR_record and ipc_kernel_map globals.
	if addr, ok := k.symByName["_NDR_record"]; ok {
		k.write(addr, []byte{0, 0, 0, 0, 1, 0, 0, 0})
	}
	if addr, ok := k.symByName["_ipc_kernel_map"]; ok {
		if cur := k.u64(addr); cur == 0 {
			k.ipcKernelMapAddr = k.mallocZero(256)
			k.write(addr, le64(k.ipcKernelMapAddr))
		} else {
			k.ipcKernelMapAddr = cur
		}
	}
	return nil
}

func (k *kextHost) bootFairPlay() error {
	cryptoFile, err := k.loadAdditionalKext("com.apple.iokit.IOCryptoAcceleratorFamily")
	if err != nil {
		return err
	}
	fpFile, err := k.loadAdditionalKext("com.apple.driver.FairPlayIOKit")
	if err != nil {
		return err
	}

	if k.isIOS {
		if err := k.resolveStrippedFairPlay(cryptoFile, fpFile); err != nil {
			return err
		}
	}
	if os.Getenv("IPSWRUN_KEXT_SHAPES") == "fairplay" && !k.isIOS { // see checkShapes
		kern, err := k.kcFile.GetFileSetFileByName("com.apple.kernel")
		if err != nil {
			return err
		}
		iosurf, err := k.kcFile.GetFileSetFileByName("com.apple.iokit.IOSurface")
		if err != nil {
			return err
		}
		real, realAt := k.symByName, k.symByAddr
		k.symByName, k.symByAddr, k.symSorted = map[string]uint64{}, map[uint64]string{}, nil
		if err := k.resolveStrippedSymbols(k.kc, k.kcFile, kern, iosurf); err != nil {
			return fmt.Errorf("kext shapes: %w", err)
		}
		if err := k.resolveStrippedFairPlay(cryptoFile, fpFile); err != nil {
			return fmt.Errorf("kext shapes: %w", err)
		}
		return k.shapesAgainst(real, realAt)
	}

	if err := k.installFairPlayKPITraps(); err != nil {
		return err
	}

	k.booting = true
	defer func() { k.booting = false }()

	preModLoad := k.symByName["__ZN11OSMetaClass10preModLoadEPKc"]
	postModLoad := k.symByName["__ZN11OSMetaClass11postModLoadEPv"]
	loadModule := func(sub *macho.File, name string) error {
		if k.inited[name] {
			return nil
		}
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
		if postModLoad != 0 && handle != 0 {
			k.call(postModLoad, handle)
		}
		return nil
	}

	// 1. Register IOCryptoAcceleratorFamily classes and instantiate IOAESAccelerator.
	if err := loadModule(cryptoFile, "com.apple.iokit.IOCryptoAcceleratorFamily"); err != nil {
		return err
	}
	aesObj := k.allocClass("IOAESAccelerator")
	if aesObj == 0 {
		return fmt.Errorf("allocClass(IOAESAccelerator) returned NULL")
	}
	aesProps := k.newOSDictionary(4)
	if fn, ok := k.symByName["__ZN9IOService4initEP12OSDictionary"]; ok {
		k.call(fn, aesObj, aesProps)
	}
	k.releaseOSObject(aesProps)
	k.services["IOAESAccelerator"] = aesObj

	// 2. Register FairPlayIOKit classes (com_apple_driver_FairPlayIOKit::start invokes LSKDKext_start).
	if err := loadModule(fpFile, "com.apple.driver.FairPlayIOKit"); err != nil {
		return err
	}

	// 3. Instantiate provider (IOResources stand-in) and com_apple_driver_FairPlayIOKit with its
	//    IOKitPersonalities dictionary (IOUserClientClass = com_apple_driver_FairPlayIOKitUserClient).
	providerProps := k.newOSDictionary(4)
	provider := k.allocClass("IOService")
	if provider == 0 {
		return fmt.Errorf("allocClass(IOService) returned NULL")
	}
	if fn, ok := k.symByName["__ZN9IOService4initEP12OSDictionary"]; ok {
		k.call(fn, provider, providerProps)
	}
	k.releaseOSObject(providerProps)

	fpProps := k.newOSDictionary(8)
	k.setOSDictString(fpProps, "IOClass", "com_apple_driver_FairPlayIOKit")
	k.setOSDictString(fpProps, "IOMatchCategory", "FairPlayIOKit")
	k.setOSDictString(fpProps, "IOProviderClass", "IOResources")
	k.setOSDictString(fpProps, "IOUserClientClass", "com_apple_driver_FairPlayIOKitUserClient")

	fpObj := k.allocClass("com_apple_driver_FairPlayIOKit")
	if fpObj == 0 {
		return fmt.Errorf("allocClass(com_apple_driver_FairPlayIOKit) returned NULL")
	}
	if fn, ok := k.symByName["__ZN30com_apple_driver_FairPlayIOKit4initEP12OSDictionary"]; ok {
		if k.call(fn, fpObj, fpProps) == 0 {
			return fmt.Errorf("com_apple_driver_FairPlayIOKit::init returned false")
		}
	}
	k.releaseOSObject(fpProps)

	if fn, ok := k.symByName["__ZN9IOService6attachEPS_"]; ok {
		k.call(fn, fpObj, provider)
	}
	startFn, ok := k.symByName["__ZN30com_apple_driver_FairPlayIOKit5startEP9IOService"]
	if !ok {
		return fmt.Errorf("missing com_apple_driver_FairPlayIOKit::start symbol")
	}
	if k.call(startFn, fpObj, provider) == 0 {
		return fmt.Errorf("com_apple_driver_FairPlayIOKit::start returned false")
	}
	k.fairplayRoot = fpObj
	k.services["com_apple_driver_FairPlayIOKit"] = fpObj
	return nil
}

func (k *kextHost) setOSDictString(dict uint64, key, val string) {
	setObj := k.symByName["__ZN12OSDictionary9setObjectEPKcPK15OSMetaClassBase"]
	if dict == 0 || setObj == 0 {
		return
	}
	kStr := k.allocCString(key)
	defer k.free(kStr)
	var osStr uint64
	if strWithCStr := k.symByName["__ZN8OSString11withCStringEPKc"]; strWithCStr != 0 {
		vStr := k.allocCString(val)
		defer k.free(vStr)
		osStr = k.call(strWithCStr, vStr)
	} else if symWithNoCopy := k.symByName["__ZN8OSSymbol17withCStringNoCopyEPKc"]; symWithNoCopy != 0 {
		// OSSymbol inherits directly from OSString; keep the backing C string allocated for NoCopy.
		vStr := k.allocCString(val)
		osStr = k.call(symWithNoCopy, vStr)
	}
	if osStr == 0 {
		return
	}
	k.call(setObj, dict, kStr, osStr)
	k.releaseOSObject(osStr)
}

// ---- FairPlayIOKit & IOAESAccelerator KPI implementations ----

func kpiWaitForService(k *kextHost) {
	// IOService::waitForService(LIBKERN_CONSUMED OSDictionary *matching, mach_timespec_t *timeout) -> IOService* (not retained)
	matching, timeout := k.x(0), k.x(1)
	var found uint64
	var searched string
	if matching != 0 {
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
						if svc := k.services[name]; svc != 0 {
							found = svc
							break
						}
					}
				}
			}
		}
		k.releaseOSObject(matching)
	}
	if found == 0 && timeout == 0 {
		stopKind(StopUnimplemented, "kext IOService::waitForService: no service matched %q", searched)
	}
	k.setX(0, found)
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
		md := k.memDescs[obj]
		data := k.read(bytesAddr, length)
		if md.shared != nil {
			copy(md.shared.data[md.subOffset:], data)
		} else if md.kextAddr != 0 {
			k.write(md.kextAddr, data)
		}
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

func ioAESExecute(src, iv []byte, op uint32, keyData []byte) (dst, nextIV []byte, err error) {
	if len(src) == 0 || len(src)%aes.BlockSize != 0 || len(iv) != aes.BlockSize || len(keyData) < 40 {
		return nil, nil, fmt.Errorf("invalid IOAES parameters (src=%d iv=%d keyData=%d)", len(src), len(iv), len(keyData))
	}
	handle := le.Uint32(keyData[36:40])
	keyBits := le.Uint32(keyData[32:36])
	var rawKey []byte
	switch handle {
	case 0x899, 0x89a, 0x89b, 0x89c: // Apple Silicon hardware UID/derived AES key slots (per-device deterministic keys)
		keyBytes := 16
		switch keyBits {
		case 0, 128:
			keyBytes = 16
		case 256:
			keyBytes = 32
		default:
			return nil, nil, fmt.Errorf("unsupported hardware IOAES key length %d bits for handle %#x", keyBits, handle)
		}
		h := sha256.New()
		h.Write(hostUUID[:])
		h.Write(le32(handle))
		sum := h.Sum(nil)
		rawKey = sum[:keyBytes]
	case 0:
		keyBytes := int(keyBits / 8)
		if keyBytes != 16 && keyBytes != 24 && keyBytes != 32 {
			return nil, nil, fmt.Errorf("unsupported software IOAES key length %d bits", keyBits)
		}
		rawKey = keyData[:keyBytes]
	default:
		return nil, nil, fmt.Errorf("unsupported IOAES hardware key handle %#x", handle)
	}
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return nil, nil, err
	}
	dst = make([]byte, len(src))
	switch op {
	case 0: // kIOAESEncrypt
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(dst, src)
		nextIV = append([]byte(nil), dst[len(dst)-aes.BlockSize:]...)
	case 1: // kIOAESDecrypt
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(dst, src)
		nextIV = append([]byte(nil), src[len(src)-aes.BlockSize:]...)
	default:
		return nil, nil, fmt.Errorf("unsupported IOAES operation %d", op)
	}
	return dst, nextIV, nil
}

func kpiIOAESPerformIOMD(k *kextHost) {
	// IOAESAccelerator::performAES(this, IOMemoryDescriptor *src, IOMemoryDescriptor *dst,
	//   uint64_t len, IOAESIV *iv, IOAESOperation op, IOAESKeyData *keyData,
	//   uint64_t srcOffset, uint64_t dstOffset, IOAESCompletion cb, void *cbCtx) -> IOReturn
	srcMD := k.memDescs[k.x(1)]
	dstMD := k.memDescs[k.x(2)]
	length := k.x(3)
	ivAddr := k.x(4)
	op := uint32(k.x(5))
	keyAddr := k.x(6)
	srcOff := k.x(7)
	sp := k.uc.reg(regSP)
	dstOff := k.u64(sp)
	cb := k.u64(sp + 8)
	cbCtx := k.u64(sp + 16)

	if srcMD == nil || dstMD == nil || length == 0 || length > 64<<20 || length%aes.BlockSize != 0 || ivAddr == 0 || keyAddr == 0 {
		k.setX(0, ioReturnBadArgument)
		return
	}
	src, ok := k.readMemDesc(srcMD, srcOff, length)
	if !ok {
		k.setX(0, ioReturnBadArgument)
		return
	}
	iv := k.read(ivAddr, aes.BlockSize)
	keyData := k.read(keyAddr, 40)
	dst, nextIV, err := ioAESExecute(src, iv, op, keyData)
	if err != nil {
		stopKind(StopUnimplemented, "kext IOAESAccelerator::performAES: %v\n%s", err, k.backtrace())
	}
	if !k.writeMemDesc(dstMD, dstOff, dst) {
		k.setX(0, ioReturnBadArgument)
		return
	}
	k.write(ivAddr, nextIV)
	if cb != 0 {
		k.call(cb, cbCtx, 0)
	}
	k.setX(0, 0)
}

func kpiIOAESPerformPtr(k *kextHost) {
	// IOAESAccelerator::performAES(this, void *src, void *dst, task_t task, uint64_t len,
	//   IOAESIV *iv, IOAESOperation op, IOAESKeyData *keyData, IOAESCompletion cb, void *cbCtx)
	srcAddr, dstAddr, task, length := k.x(1), k.x(2), k.x(3), k.x(4)
	ivAddr, op, keyAddr := k.x(5), uint32(k.x(6)), k.x(7)
	sp := k.uc.reg(regSP)
	cb, cbCtx := k.u64(sp), k.u64(sp+8)

	if srcAddr == 0 || dstAddr == 0 || length == 0 || length > 64<<20 || length%aes.BlockSize != 0 || ivAddr == 0 || keyAddr == 0 {
		k.setX(0, ioReturnBadArgument)
		return
	}
	var proc *Process
	if task != 0 && task != kextTaskAddr {
		proc = k.procForTask(task)
		if proc == nil {
			k.setX(0, ioReturnBadArgument)
			return
		}
	}
	var src []byte
	if proc != nil {
		var ok bool
		src, ok = guardedGuestRead(proc, srcAddr, length)
		if !ok {
			k.setX(0, ioReturnBadArgument)
			return
		}
	} else {
		src = k.read(srcAddr, length)
	}
	iv := k.read(ivAddr, aes.BlockSize)
	keyData := k.read(keyAddr, 40)
	dst, nextIV, err := ioAESExecute(src, iv, op, keyData)
	if err != nil {
		stopKind(StopUnimplemented, "kext IOAESAccelerator::performAES(ptr): %v\n%s", err, k.backtrace())
	}
	if proc != nil {
		if !guardedGuestWrite(proc, dstAddr, dst) {
			k.setX(0, ioReturnBadArgument)
			return
		}
	} else {
		k.write(dstAddr, dst)
	}
	k.write(ivAddr, nextIV)
	if cb != 0 {
		k.call(cb, cbCtx, 0)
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

func kpiClockGetCalendarMicrotime(k *kextHost) {
	// clock_get_calendar_microtime(clock_sec_t *secs, clock_usec_t *microsecs):
	// on LP64, clock_sec_t is unsigned long (8 bytes) and clock_usec_t is unsigned int (4 bytes).
	now := k.m.clock.now()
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

// ---- Kernel <-> userland Mach RPC (FairPlayIOKit <-> fairplayd) ----

func (k *kextHost) ipcPortFor(q *port) uint64 {
	if q == nil || q.dead {
		return 0
	}
	if addr, ok := k.portToIPC[q]; ok {
		return addr
	}
	// Synthetic ipc_port_t stubs are never freed/reused so stale pointers held by kexts
	// always resolve to a dead *port (-> MACH_SEND_INVALID_DEST) rather than aliasing a new port.
	addr := k.mallocZero(64)
	k.ipcPorts[addr] = q
	k.portToIPC[q] = addr
	return addr
}

func kpiHostPrivSelf(k *kextHost) {
	k.setX(0, kextHostPrivAddr)
}

func kpiHostGetSpecialPort(k *kextHost) {
	// host_get_special_port(host_priv_t host, int node, int which, ipc_port_t *port) -> kern_return_t
	// Per XNU osfmk/kern/host.c: reject NULL/non-host_priv, HOST_SECURITY_PORT (3), <= 0, or > HOST_MAX_SPECIAL_PORT (36).
	host := k.x(0)
	which := int32(k.x(2))
	outPort := k.x(3)
	if host != kextHostPrivAddr || which <= 0 || which == 3 || which > 36 {
		k.setX(0, kernInvalidArg)
		return
	}
	q := k.m.hostSpecialPort(k.caller, uint32(which))
	if outPort != 0 {
		k.write(outPort, le64(k.ipcPortFor(q)))
	}
	k.setX(0, 0)
}

func (k *kextHost) isKernelVMMap(vmMap uint64) bool {
	return vmMap == 0 || vmMap == kextTaskAddr || (k.ipcKernelMapAddr != 0 && vmMap == k.ipcKernelMapAddr)
}

func kpiVMMapCopyin(k *kextHost) {
	// vm_map_copyin(vm_map_t src_map, vm_map_address_t src_addr, vm_map_size_t len, boolean_t src_destroy, vm_map_copy_t *copy_result)
	srcMap, srcAddr, length, outPtr := k.x(0), k.x(1), k.x(2), k.x(4)
	if length > 64<<20 {
		k.setX(0, kernInvalidArg)
		return
	}
	var data []byte
	if length > 0 {
		if k.isKernelVMMap(srcMap) {
			data = k.read(srcAddr, length)
		} else if proc := k.procForTask(srcMap); proc != nil {
			var ok bool
			data, ok = guardedGuestRead(proc, srcAddr, length)
			if !ok {
				k.setX(0, kernInvalidAddress)
				return
			}
		} else {
			stopKind(StopUnimplemented, "kext vm_map_copyin: unrecognized vm_map_t %#x", srcMap)
		}
	}
	handle := k.mallocZero(32)
	k.vmCopies[handle] = append([]byte(nil), data...)
	if outPtr != 0 {
		k.write(outPtr, le64(handle))
	}
	k.setX(0, 0)
}

func kpiVMMapCopyout(k *kextHost) {
	// vm_map_copyout(vm_map_t dst_map, vm_map_address_t *dst_addr, vm_map_copy_t copy)
	dstMap, outAddr, handle := k.x(0), k.x(1), k.x(2)
	if !k.isKernelVMMap(dstMap) {
		stopKind(StopUnimplemented, "kext vm_map_copyout: non-kernel dst_map %#x", dstMap)
	}
	data, ok := k.vmCopies[handle]
	if !ok {
		k.setX(0, kernInvalidArg)
		return
	}
	delete(k.vmCopies, handle)
	k.free(handle)
	buf := k.malloc(uint64(max(len(data), 16)))
	if len(data) > 0 {
		k.write(buf, data)
	}
	if outAddr != 0 {
		k.write(outAddr, le64(buf))
	}
	k.setX(0, 0)
}

func kpiVMMapCopyDiscard(k *kextHost) {
	handle := k.x(0)
	if _, ok := k.vmCopies[handle]; ok {
		delete(k.vmCopies, handle)
		k.free(handle)
	}
	k.setX(0, 0)
}

func kpiVMDeallocate(k *kextHost) {
	dstMap, addr := k.x(0), k.x(1)
	if !k.isKernelVMMap(dstMap) {
		stopKind(StopUnimplemented, "kext vm_deallocate: non-kernel vm_map_t %#x", dstMap)
	}
	if addr != 0 {
		_, inCopies := k.vmCopies[addr]
		_, inAllocs := k.allocs[addr]
		if !inCopies && !inAllocs {
			stopKind(StopUnimplemented, "kext vm_deallocate: unknown address %#x", addr)
		}
		delete(k.vmCopies, addr)
		if inAllocs {
			k.free(addr)
		}
	}
	k.setX(0, 0)
}

func kpiMachMsgDestroyFromKernelProper(k *kextHost) {
	// mach_msg_destroy_from_kernel_proper(mach_msg_header_t *msg): release any OOL buffers /
	// vm_map_copy_t handles carried in descriptors of an unconsumed 32-byte kernel message.
	msgAddr := k.x(0)
	if msgAddr != 0 {
		hdr := k.read(msgAddr, 32)
		bits := le.Uint32(hdr[0:4])
		size := uint64(le.Uint32(hdr[4:8]))
		if bits&bitsComplex != 0 && size >= 36 && size <= 1<<20 {
			body := k.read(msgAddr+32, size-32)
			descCount := int(le.Uint32(body[0:4]))
			at := 4
			for range descCount {
				if at+16 > len(body) {
					break
				}
				if body[at+11] == 1 { // MACH_MSG_OOL_DESCRIPTOR
					ptr := le.Uint64(body[at : at+8])
					delete(k.vmCopies, ptr)
					if _, ok := k.allocs[ptr]; ok {
						k.free(ptr)
					}
				}
				at += 16
			}
		}
	}
	k.setX(0, 0)
}

func kpiMachMsgRPCFromKernelProper(k *kextHost) {
	// mach_msg_rpc_from_kernel_proper(mach_msg_header_t *msg, mach_msg_size_t send_size, mach_msg_size_t rcv_size) -> mach_msg_return_t
	const (
		sendInvalidDest = 0x10000003
		sendInvalidData = 0x10000002
	)
	msgAddr := k.x(0)
	sendSize := uint64(uint32(k.x(1)))
	rcvSize := uint64(uint32(k.x(2)))
	if msgAddr == 0 || sendSize < 32 || sendSize > 1<<20 || rcvSize < 32 || rcvSize > 1<<20 {
		k.setX(0, sendInvalidData)
		return
	}

	// Read 32-byte kernel mach_msg_header_t.
	kHdr := k.read(msgAddr, 32)
	bits := le.Uint32(kHdr[0:4])
	remoteIPC := le.Uint64(kHdr[8:16])
	msgID := le.Uint32(kHdr[28:32])

	remotePort := k.ipcPorts[remoteIPC]
	if remotePort == nil || remotePort.dead {
		k.setX(0, sendInvalidDest)
		return
	}

	// Convert kernel message (32-byte header) to userland Mach message (24-byte header).
	kBody := k.read(msgAddr+32, sendSize-32)
	var uBody []byte
	var ools []outOfLine
	if bits&bitsComplex == 0 {
		uBody = kBody
	} else {
		if len(kBody) < 4 {
			k.setX(0, sendInvalidData)
			return
		}
		descCount := int(le.Uint32(kBody[0:4]))
		uBody = append(uBody, kBody[0:4]...)
		at := 4
		for range descCount {
			if at+12 > len(kBody) {
				k.setX(0, sendInvalidData)
				return
			}
			// Both kernel mach_msg_ool_descriptor_t and mach_msg_port_descriptor_t are 16 bytes on arm64:
			// OOL:  void *address (+0, 8), boolean_t deallocate (+8, 1), copy (+9, 1), pad1 (+10, 1), type (+11, 1), mach_msg_size_t size (+12, 4)
			// Port: ipc_port_t name (+0, 8), pad1 (+8, 4)? Wait: in kernel port desc is 16 bytes (name:8, pad1:4, pad2:2, disposition:1, type:1).
			// Check descriptor type byte at offset +11 (OOL) or +15 (kernel port).
			descType11 := kBody[at+11]
			if descType11 == 1 { // MACH_MSG_OOL_DESCRIPTOR (type=1 at offset +11, size=16)
				if at+16 > len(kBody) {
					k.setX(0, sendInvalidData)
					return
				}
				srcPtr := le.Uint64(kBody[at : at+8])
				dealloc := kBody[at+8]
				copyOpt := kBody[at+9]
				oolSize := le.Uint32(kBody[at+12 : at+16])
				var payload []byte
				if vmc, ok := k.vmCopies[srcPtr]; ok {
					payload = append([]byte(nil), vmc...)
					delete(k.vmCopies, srcPtr)
					k.free(srcPtr)
				} else if oolSize > 0 {
					stopKind(StopUnimplemented, "kext mach_msg_rpc_from_kernel_proper: OOL descriptor %#x (size %d) is not a vm_map_copy_t", srcPtr, oolSize)
				}
				if len(payload) > 0 {
					oolOff := 24 + len(uBody)
					ools = append(ools, outOfLine{at: oolOff, data: payload})
				}
				var desc [16]byte
				desc[8] = dealloc
				desc[9] = copyOpt
				desc[11] = 1
				le.PutUint32(desc[12:16], uint32(len(payload)))
				uBody = append(uBody, desc[:]...)
				at += 16
			} else {
				stopKind(StopUnimplemented, "kext mach_msg_rpc_from_kernel_proper: unsupported descriptor type (byte+11=%d) in msg id %d", descType11, msgID)
			}
		}
		uBody = append(uBody, kBody[at:]...)
	}

	// Build 24-byte userland header with remote/local swapped for receiver:
	// receiver sees msgh_remote_port = send-once reply port, msgh_local_port = its receive port.
	remoteDisp := bits & 0x1F
	uBits := (bits & bitsComplex) | arriving(moveSendOnce) | (arriving(remoteDisp) << 8)
	uSize := uint32(24 + len(uBody))
	uData := make([]byte, 0, uSize)
	uData = append(uData, le32(uBits, uSize, 0, 0, 0, msgID)...)
	uData = append(uData, uBody...)

	replyPort := &port{m: k.m}
	replyPort.onces = 1
	post(remotePort, machMessage{
		data:   uData,
		reply:  carried{port: replyPort, disposition: moveSendOnce},
		memory: ools,
	})

	replyMsg, ok := k.m.runUntilPortReply(k.caller, replyPort)
	if !ok || len(replyMsg.data) < 24 {
		k.setX(0, sendInvalidDest)
		return
	}

	// Convert 24-byte userland reply back into 32-byte kernel mach_msg_header_t at msgAddr.
	rBits := le.Uint32(replyMsg.data[0:4])
	rVoucher := le.Uint32(replyMsg.data[16:20])
	rID := le.Uint32(replyMsg.data[20:24])
	rBody := replyMsg.data[24:]

	// Validate total kernel reply size BEFORE allocating any reply OOL buffers.
	// Userland and kernel OOL descriptors are both 16 bytes, so len(kReplyBody) == len(rBody).
	totalKernelSize := uint64(32 + len(rBody))
	if totalKernelSize > rcvSize {
		k.setX(0, rcvTooLarge)
		return
	}

	var kReplyBody []byte
	var allocatedReplyBufs []uint64
	rollbackReplyBufs := func() {
		for _, buf := range allocatedReplyBufs {
			delete(k.vmCopies, buf)
			k.free(buf)
		}
	}
	if rBits&bitsComplex == 0 {
		kReplyBody = rBody
	} else {
		if len(rBody) < 4 {
			k.setX(0, sendInvalidData)
			return
		}
		descCount := int(le.Uint32(rBody[0:4]))
		kReplyBody = append(kReplyBody, rBody[0:4]...)
		at := 4
		for range descCount {
			if at+12 > len(rBody) {
				rollbackReplyBufs()
				k.setX(0, sendInvalidData)
				return
			}
			descType := rBody[at+11]
			if descType == 1 { // MACH_MSG_OOL_DESCRIPTOR (16 bytes)
				if at+16 > len(rBody) {
					rollbackReplyBufs()
					k.setX(0, sendInvalidData)
					return
				}
				var payload []byte
				for _, mem := range replyMsg.memory {
					if mem.at == 24+at {
						payload = mem.data
						break
					}
				}
				var buf uint64
				if len(payload) > 0 {
					buf = k.malloc(uint64(max(len(payload), 16)))
					k.write(buf, payload)
					k.vmCopies[buf] = append([]byte(nil), payload...)
					allocatedReplyBufs = append(allocatedReplyBufs, buf)
				}
				var desc [16]byte
				le.PutUint64(desc[0:8], buf)
				desc[8] = rBody[at+8]
				desc[9] = rBody[at+9]
				desc[11] = 1
				le.PutUint32(desc[12:16], uint32(len(payload)))
				kReplyBody = append(kReplyBody, desc[:]...)
				at += 16
			} else {
				rollbackReplyBufs()
				stopKind(StopUnimplemented, "kext mach_msg_rpc_from_kernel_proper: unsupported reply descriptor type %d in msg id %d", descType, rID)
			}
		}
		kReplyBody = append(kReplyBody, rBody[at:]...)
	}

	kReplyHdr := make([]byte, 32)
	le.PutUint32(kReplyHdr[0:4], rBits)
	le.PutUint32(kReplyHdr[4:8], uint32(totalKernelSize))
	le.PutUint64(kReplyHdr[8:16], 0)
	le.PutUint64(kReplyHdr[16:24], 0)
	le.PutUint32(kReplyHdr[24:28], rVoucher)
	le.PutUint32(kReplyHdr[28:32], rID)

	k.write(msgAddr, kReplyHdr)
	if len(kReplyBody) > 0 {
		k.write(msgAddr+32, kReplyBody)
	}
	k.setX(0, 0)
}
