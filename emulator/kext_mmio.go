package emulator

import "fmt"

// Devices a kext reaches through physical memory: their registers (an IOMemoryDescriptor of a
// physical range, mapped), and the memory they read and write themselves (DMA). The host's
// memory is its own physical memory: a kext's address is the physical address of what it holds
// (pmap_find_phys). A device's registers are mapped at kextMMIOBase plus their physical address,
// where nothing is mapped: each load or store a kext makes there is the device's to answer.

// kextMMIOBase is where device registers are mapped in the kexts' address space.
const kextMMIOBase uint64 = 0x0000_0060_0000_0000

// kextDevice is a device's registers.
type kextDevice interface {
	read(off uint64, size int) uint64
	write(off uint64, size int, v uint64)
}

// kextDeviceRange is where a device's registers are in physical memory.
type kextDeviceRange struct {
	name       string
	base, size uint64
	dev        kextDevice
}

// deviceAt is the device whose registers hold [phys, phys+n).
func (k *kextHost) deviceAt(phys, n uint64) *kextDeviceRange {
	for i := range k.devices {
		d := &k.devices[i]
		if phys >= d.base && phys+n <= d.base+d.size {
			return d
		}
	}
	return nil
}

// emulateMMIO answers the load or store at pc to address in the devices' window, and says
// whether it did: a load or store of one register (an unsigned or unscaled immediate offset, or a
// register offset, of 1, 2, 4 or 8 bytes), the register given what the device answers or what
// it holds given to the device.
func (k *kextHost) emulateMMIO(pc, address uint64) bool {
	if address < kextMMIOBase {
		return false
	}
	w := k.u32(pc)
	size := 1 << (w >> 30)
	opc := w >> 22 & 3
	switch {
	case w&0x3F000000 == 0x39000000: // ldr/str (unsigned immediate)
	case w&0x3F200C00 == 0x38000000: // ldur/stur
	case w&0x3F200C00 == 0x38200800: // ldr/str (register offset)
	default:
		return false
	}
	phys := address - kextMMIOBase
	d := k.deviceAt(phys, uint64(size))
	if d == nil {
		return false
	}
	rt := w & 0x1F
	if opc == 0 {
		var v uint64
		if rt != 31 {
			v = k.uc.reg(xrID(rt))
		}
		if size < 8 {
			v &= 1<<(8*size) - 1
		}
		d.dev.write(phys-d.base, size, v)
	} else {
		v := d.dev.read(phys-d.base, size)
		if opc >= 2 && size < 8 { // sign-extended, to 64 bits (opc 2) or 32 (opc 3)
			shift := 64 - 8*size
			v = uint64(int64(v<<shift) >> shift)
			if opc == 3 {
				v &= 0xFFFFFFFF
			}
		}
		if rt != 31 {
			k.uc.setReg(xrID(rt), v)
		}
	}
	k.trapKind = kextTrapInsn
	k.trapPC = pc
	k.trapNextPC = pc + 4
	k.uc.stop()
	return true
}

// kpiMDWithPhysicalAddress is IOMemoryDescriptor::withPhysicalAddress(address, length,
// direction): a descriptor of a device's registers, mapped in the devices' window, or of the
// host's own memory.
func kpiMDWithPhysicalAddress(k *kextHost) {
	phys, length, dir := k.x(0), k.x(1), uint32(k.x(2))
	var at uint64
	switch {
	case k.deviceAt(phys, length) != nil:
		at = kextMMIOBase + phys
	case k.mappedRange(phys, length):
		at = phys
	default:
		stopKind(StopUnimplemented, "kext IOMemoryDescriptor::withPhysicalAddress(%#x, %#x): no device or memory there\n%s", phys, length, k.backtrace())
	}
	obj := k.allocClass("IOGeneralMemoryDescriptor")
	if obj == 0 {
		k.setX(0, 0)
		return
	}
	if fn, ok := k.symByName["__ZN8OSObject4initEv"]; ok {
		k.call(fn, obj)
	}
	k.memDescs[obj] = &kextMemDesc{kextAddr: at, size: length, capacity: length, options: dir, ownerTask: kextTaskAddr}
	k.setX(0, obj)
}

// kpiPmapFindPhys is pmap_find_phys(pmap, va): the physical page of what the kernel's address
// space holds at va, or none.
func kpiPmapFindPhys(k *kextHost) {
	va := k.x(1)
	switch {
	case va >= kextMMIOBase && k.deviceAt(va-kextMMIOBase, 1) != nil:
		k.setX(0, (va-kextMMIOBase)/pageSize)
	case k.mappedRange(va, 1):
		k.setX(0, va/pageSize)
	default:
		k.setX(0, 0)
	}
}

// mappedRange says whether the kexts' address space holds [at, at+n).
func (k *kextHost) mappedRange(at, n uint64) bool {
	if n == 0 || at+n < at {
		return false
	}
	for p := at / pageSize; p <= (at+n-1)/pageSize; p++ {
		if _, ok := k.mapped[p]; !ok {
			return false
		}
	}
	return true
}

// dmaRead and dmaWrite are a device's reads and writes of physical memory, the host's own.
func (k *kextHost) dmaRead(phys, n uint64) ([]byte, error) {
	if !k.mappedRange(phys, n) {
		return nil, fmt.Errorf("no memory at %#x+%#x", phys, n)
	}
	return k.read(phys, n), nil
}

func (k *kextHost) dmaWrite(phys uint64, b []byte) error {
	if !k.mappedRange(phys, uint64(len(b))) {
		return fmt.Errorf("no memory at %#x+%#x", phys, len(b))
	}
	k.write(phys, b)
	return nil
}
