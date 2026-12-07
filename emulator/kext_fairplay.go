package emulator

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"fmt"
)

// Hardware UID AES engine boundary (IOAESAccelerator in IOCryptoAcceleratorFamily).
//
// On real Apple Silicon hardware, AppleS8000AESAccelerator and similar MMIO drivers inherit from
// IOAESAccelerator and provide device-derived UID keys. Without that peripheral, load
// com.apple.iokit.IOCryptoAcceleratorFamily, instantiate IOAESAccelerator, and handle its two
// performAES entry points in Go.

func (k *kextHost) installAESKPITraps() error {
	for _, sym := range []struct {
		name    string
		handler kextKPIHandler
	}{
		{"__ZN16IOAESAccelerator10performAESEP18IOMemoryDescriptorS1_yP7IOAESIV14IOAESOperationP12IOAESKeyDatayyPFvPviES7_", kpiIOAESPerformIOMD},
		{"__ZN16IOAESAccelerator10performAESEPvS0_P4taskyP7IOAESIV14IOAESOperationP12IOAESKeyDataPFvS0_iES0_", kpiIOAESPerformPtr},
	} {
		if !k.patchSymbol(sym.name, sym.handler) {
			return fmt.Errorf("missing IOAESAccelerator KPI symbol %s", sym.name)
		}
	}
	return nil
}

// ensureIOAESAccelerator lazily loads IOCryptoAcceleratorFamily and registers an IOAESAccelerator
// instance for kexts waiting on IOAESAccelerator (e.g. FairPlayIOKit).
func (k *kextHost) ensureIOAESAccelerator() uint64 {
	if svc := k.services["IOAESAccelerator"]; svc != 0 {
		return svc
	}
	if err := k.loadBundle("com.apple.iokit.IOCryptoAcceleratorFamily", 0); err != nil {
		stopf("kext host: load IOCryptoAcceleratorFamily: %v", err)
	}
	if err := k.installAESKPITraps(); err != nil {
		stopf("kext host: %v", err)
	}
	aesObj := k.allocClass("IOAESAccelerator")
	if aesObj == 0 {
		stopf("kext host: allocClass(IOAESAccelerator) returned NULL")
	}
	aesProps := k.newOSDictionary(4)
	if init := k.virtualMethod(aesObj, "__ZTV9IOService", "__ZN9IOService4initEP12OSDictionary"); init != 0 {
		k.call(init, aesObj, aesProps)
	} else if init := k.symByName["__ZN9IOService4initEP12OSDictionary"]; init != 0 {
		k.call(init, aesObj, aesProps)
	}
	k.releaseOSObject(aesProps)
	k.services["IOAESAccelerator"] = aesObj
	k.drivers["IOAESAccelerator"] = aesObj
	k.registered[aesObj] = true
	return aesObj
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
		// limit(diverge): IOAESAccelerator::performAES derives synthetic per-machine UID keys from hostUUID because silicon fuse keys are inaccessible.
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
