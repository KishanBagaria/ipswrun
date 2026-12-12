package emulator

import "encoding/binary"

// The OSMalloc KPI can inline the kernel's heap lookup, bypassing
// kalloc_ext. Keep the opaque tag in the kext heap so it survives a
// snapshot along with the allocations that retain it. See XNU
// libkern/libkern/OSMalloc.h and bsd/kern/kern_malloc.c.
type osMallocTag struct {
	Links             [2]uint64
	Refs, State, Attr uint32
	Name              [64]byte
}

const (
	osmtValid    = 0xDEAB0000
	osmtReleased = 1
	osmtPageable = 1
)

func (tag *osMallocTag) store(k *kextHost, addr uint64) {
	data := make([]byte, binary.Size(*tag))
	if _, err := binary.Encode(data, le, tag); err != nil {
		panic(err)
	}
	k.write(addr, data)
}

func (k *kextHost) osMallocTag(addr uint64) osMallocTag {
	var tag osMallocTag
	size := uint64(binary.Size(tag))
	if k.allocs[addr] < size {
		stopf("kext OSMalloc: invalid tag %#x", addr)
	}
	if _, err := binary.Decode(k.read(addr, size), le, &tag); err != nil || tag.State&^osmtReleased != osmtValid || tag.Refs == 0 {
		stopf("kext OSMalloc: invalid tag state at %#x", addr)
	}
	return tag
}

func kpiOSMallocTagalloc(k *kextHost) {
	tag := osMallocTag{Refs: 1, State: osmtValid, Attr: uint32(k.x(1)) & osmtPageable}
	copy(tag.Name[:len(tag.Name)-1], k.cstr(k.x(0)))
	addr := k.mallocZero(uint64(binary.Size(tag)))
	tag.store(k, addr)
	k.setX(0, addr)
}

func (tag *osMallocTag) release(k *kextHost, addr uint64) {
	tag.Refs--
	if tag.Refs == 0 {
		if tag.State&osmtReleased == 0 {
			stopf("kext OSMalloc: unbalanced release of %#x", addr)
		}
		k.free(addr)
		return
	}
	tag.store(k, addr)
}

func kpiOSMallocTagfree(k *kextHost) {
	addr := k.x(0)
	tag := k.osMallocTag(addr)
	if tag.State&osmtReleased != 0 {
		stopf("kext OSMalloc_Tagfree: tag %#x already released", addr)
	}
	tag.State |= osmtReleased
	tag.release(k, addr)
}

func (tag osMallocTag) alignment(size uint64) uint64 {
	if tag.Attr&osmtPageable != 0 && size >= pageSize {
		return pageSize
	}
	return 16
}

// limit(source-only): OSMalloc tag lifetimes and nonblocking refusal follow XNU. Page-sized pageable allocations use aligned resident kext heap storage.
func (k *kextHost) osMalloc(nowait bool) {
	size, addr := uint64(uint32(k.x(0))), k.x(1)
	tag := k.osMallocTag(addr)
	pageable := tag.Attr&osmtPageable != 0
	if pageable && nowait {
		k.setX(0, 0)
		return
	}
	alignment := tag.alignment(size)
	data := k.mallocAlignedZero(align(size, alignment), alignment)
	if data != 0 {
		tag.Refs++
		tag.store(k, addr)
	}
	k.setX(0, data)
}

func kpiOSMalloc(k *kextHost)       { k.osMalloc(false) }
func kpiOSMallocNowait(k *kextHost) { k.osMalloc(true) }

func kpiOSFree(k *kextHost) {
	data, size, addr := k.x(0), uint64(uint32(k.x(1))), k.x(2)
	tag := k.osMallocTag(addr)
	if k.allocs[data] != align(max(size, 1), tag.alignment(size)) {
		stopf("kext OSFree: invalid allocation %#x size %d", data, size)
	}
	k.free(data)
	tag.release(k, addr)
}
