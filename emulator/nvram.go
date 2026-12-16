package emulator

import (
	"bytes"
	"encoding/binary"
	"hash/adler32"
)

// The NVRAM's store as the boot loader keeps it and hands it to the kernel: banks of the same
// size, each in the CHRP format (xnu's IONVRAMCHRPHandler) of partitions, the first Apple's
// header ("nvram": its checksum and generation), then the variables' (common, system). The
// boot loader says in /chosen how big a bank is, how many there are and which is in use, and
// hands over the bank in use (nvram-proxy-data), which the kernel reads its variables from
// and takes away from /chosen. The layout is the boot loader's own, which no device tree says.

// nvramLayout is a device's store: its banks, the one in use, and each bank's partitions.
type nvramLayout struct {
	size, count, current uint32
	partitions           []nvramPartition
	utilRegion           uint32 // the region of the device's storage the banks are in (avp.go)
}

// nvramPartition is a CHRP partition: its signature, name and whole length with its header.
type nvramPartition struct {
	sig  byte
	name string
	size uint32
}

// bootNVRAM is the layout measured on each device. A virtual machine's (macOS 27.2 in
// Virtualization.framework, its auxiliary storage read): two banks of 512 KiB, the first in use
// in a store new enough to have been written twice, each Apple's header, 384 KiB of common
// variables and 128 KiB of system ones, in the storage's second region.
var bootNVRAM = map[string]nvramLayout{
	"VirtualMac2,1": {size: 0x80000, count: 2, current: 0, utilRegion: 2, partitions: []nvramPartition{
		{sig: 0x5a, name: "nvram", size: 0x20},
		{sig: 0x71, name: "common", size: 0x5ffe0},
		{sig: 0x70, name: "system", size: 0x20000},
	}},
	"Mac15,9": flashNVRAM,
}

// flashNVRAM is the layout of a device that keeps its store in flash of its own, measured on a
// Mac15,9 (macOS 27.3), whose /chosen has nvram-raw besides: the kernel writes the banks itself.
// limit(diverge): the NVRAM of a device other than VirtualMac2,1 is empty when its kernel starts, and what the kernel writes there is not kept.
var flashNVRAM = nvramLayout{size: 0x10000, count: 16}

// freshFlashBank is such a bank as it is with no variables, in the format that followed CHRP's
// (xnu's IONVRAMV3Handler): the store's header and erased flash. The sizes of the system's
// variables and of the common ones are those asahi-nvram reads in Macs' stores.
// limit(unmeasured): the sizes of the two kinds of variables in a Mac's flash NVRAM are another project's reading of it.
func (nv nvramLayout) freshFlashBank() []byte {
	const generation, system, common = 1, 0x4000, 0xC000
	header := le32(0x4E565633, nv.size, generation, 0x00015AFE, system, common) // "3VVN"; state, flags, version 1
	return append(header, bytes.Repeat([]byte{0xFF}, int(nv.size)-len(header))...)
}

// nvramBanks is the device's NVRAM layout, if it is known.
func (m *Machine) nvramBanks() (nvramLayout, bool) {
	nv, ok := bootNVRAM[m.cfg.OS["model"]]
	return nv, ok
}

// handNVRAM puts in /chosen which bank of the device's store is in use, and, for the kernel
// alone, that bank: the one of the newest generation of those that are banks.
func (m *Machine) handNVRAM(device *ioEntry) {
	nv, ok := m.nvramBanks()
	chosen := device.child("chosen")
	if chosen == nil {
		return
	}
	if !ok {
		// limit(unmeasured): the kernel of a device whose NVRAM is not known is told it is as a Mac15,9's, which it does not start without; a guest is not.
		nv = flashNVRAM
		setProperty(&chosen.loaded, "nvram-bank-size", le32(nv.size))
		setProperty(&chosen.loaded, "nvram-bank-count", le32(nv.count))
	}
	if len(nv.partitions) == 0 {
		chosen.setBootProperty("nvram-current-bank", le32(nv.current), ok)
		chosen.setBootProperty("nvram-raw", le32(1), ok)
		setProperty(&chosen.loaded, "nvram-proxy-data", nv.freshFlashBank())
		return
	}
	store, err := m.utilStorage(device)
	if err != nil {
		stopf("the NVRAM the boot loader hands the kernel: %v", err)
	}
	var regionAt uint64
	for _, r := range utilRegions(device) {
		if r.id == nv.utilRegion {
			regionAt = uint64(r.offset)
		}
	}
	current, bank, newest := -1, []byte(nil), uint32(0)
	for i := range nv.count {
		b := make([]byte, nv.size)
		if err := store.readAt(b, regionAt+uint64(i)*uint64(nv.size)); err != nil {
			stopf("the NVRAM the boot loader hands the kernel: %v", err)
		}
		if gen, ok := nvramBankGeneration(b); ok && (current < 0 || gen > newest) {
			current, bank, newest = int(i), b, gen
		}
	}
	if current < 0 {
		stopf("the NVRAM the boot loader hands the kernel: no bank of the device's store is one")
	}
	which := ioProperty{name: "nvram-current-bank", value: le32(uint32(current))}
	chosen.properties = append(chosen.properties, which)
	chosen.loaded = append(chosen.loaded, which, ioProperty{name: "nvram-proxy-data", value: bank})
}

// setProperty gives the one of some properties that has a name a value, or adds it.
func setProperty(properties *[]ioProperty, name string, value []byte) {
	for i := range *properties {
		if (*properties)[i].name == name {
			(*properties)[i].value = value
			return
		}
	}
	*properties = append(*properties, ioProperty{name: name, value: value})
}

// setBootProperty gives e a property as the boot loader does: the kernel is told it, and a guest
// sees it only where it was measured.
func (e *ioEntry) setBootProperty(name string, value []byte, measured bool) {
	setProperty(&e.loaded, name, value)
	if measured {
		setProperty(&e.properties, name, value)
	}
}

// nvramBankGeneration is a bank's generation, if it begins with Apple's header, whole.
func nvramBankGeneration(b []byte) (uint32, bool) {
	if len(b) < 32 || string(b[4:9]) != "nvram" || chrpChecksum(b[:16]) != b[1] {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b[20:]), true
}

// freshBank is a bank with the layout's partitions and no variables. Its generation, which the
// kernel counts on from as it writes and the guest does not see, is the first: what a new
// store's is was not measured.
func (nv nvramLayout) freshBank() []byte {
	bank := make([]byte, nv.size)
	at := 0
	for _, p := range nv.partitions {
		h := bank[at : at+16]
		h[0] = p.sig
		binary.LittleEndian.PutUint16(h[2:], uint16(p.size/16))
		copy(h[4:16], p.name)
		h[1] = chrpChecksum(h)
		at += int(p.size)
	}
	// Apple's header: the adler32 of the bank from the generation on, which follows it.
	binary.LittleEndian.PutUint32(bank[20:], 1)
	binary.LittleEndian.PutUint32(bank[16:], adler32.Checksum(bank[20:]))
	return bank
}

// chrpChecksum is a CHRP header's checksum: its signature, length and name summed, the carries
// folded back in.
func chrpChecksum(h []byte) byte {
	sum := uint16(h[0])
	for _, b := range h[2:16] {
		sum += uint16(b)
	}
	for sum > 0xff {
		sum = sum&0xff + sum>>8
	}
	return byte(sum)
}
