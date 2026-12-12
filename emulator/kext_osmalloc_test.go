package emulator

import (
	"strings"
	"testing"
)

func TestKextOSMalloc(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		name := k.allocCString(strings.Repeat("a", 80))
		for _, attr := range []uint64{0, osmtPageable} {
			k.setX(0, name)
			k.setX(1, attr)
			kpiOSMallocTagalloc(k)
			addr := k.x(0)
			tag := k.osMallocTag(addr)
			if tag.Refs != 1 || tag.Attr != uint32(attr) || tag.Name[62] != 'a' || tag.Name[63] != 0 {
				t.Errorf("new tag %+v", tag)
			}
			alloc := func(size uint64, fn kextKPIHandler) uint64 {
				k.setX(0, size)
				k.setX(1, addr)
				fn(k)
				return k.x(0)
			}
			free := func(data, size uint64) {
				k.setX(0, data)
				k.setX(1, size)
				k.setX(2, addr)
				kpiOSFree(k)
				if k.allocs[data] != 0 {
					t.Error("allocation remains live")
				}
			}
			small := alloc(17, kpiOSMallocNowait)
			if attr == osmtPageable {
				if small != 0 || k.osMallocTag(addr).Refs != 1 {
					t.Error("nonblocking pageable request retained a tag")
				}
				small = alloc(17, kpiOSMalloc)
			}
			if k.allocs[small] != 32 {
				t.Errorf("small size %d", k.allocs[small])
			}
			large := alloc(pageSize+1, kpiOSMalloc)
			if large == 0 || k.osMallocTag(addr).Refs != 3 {
				t.Error("missing allocation or reference")
			}
			if attr == osmtPageable && (large%pageSize != 0 || k.allocs[large] != 2*pageSize) {
				t.Error("pageable allocation not rounded to pages")
			}
			free(small, 17)
			k.setX(0, addr)
			kpiOSMallocTagfree(k)
			if tag := k.osMallocTag(addr); tag.Refs != 1 || tag.State != osmtValid|osmtReleased {
				t.Errorf("released tag %+v", tag)
			}
			free(large, pageSize+1)
			if k.allocs[addr] != 0 {
				t.Error("tag survived final free")
			}
		}
	})
}
