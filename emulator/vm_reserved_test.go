package emulator

import (
	"bytes"
	"testing"
)

// Only exercise map bookkeeping. No CPU, host pages or guest program.
// The measurements in testdata/vm-reservations.txt must not be repeated
// natively. These page numbers are keys in a Go map, never pointers.
func reservationMap() *Process {
	p := &Process{mapped: map[uint64]pageSource{
		commPage / pageSize:   untrackedPage,
		commPageRO / pageSize: untrackedPage,
	}}
	p.reserveVM()
	return p
}

func TestVMReservationInfo(t *testing.T) {
	p := reservationMap()
	check := func(addr, base, size, offset uint64) {
		t.Helper()
		r, basic := p.regionBasicInfo(addr)
		if r == nil || r.kind != reservedRegion || r.start != base || r.end-base != size {
			t.Fatalf("region at %#x = %+v, want %#x+%#x", addr, r, base, size)
		}
		if !bytes.Equal(basic, append(append(le32(0, 0, 1, 0, 0), le64(offset)...), le32(0, 0)...)) {
			t.Errorf("basic info at %#x = %x", addr, basic)
		}
		if got := p.regionTopInfo(r); !bytes.Equal(got, le32(0, 0, 0, 0, 3)) {
			t.Errorf("top info at %#x = %x", addr, got)
		}
		request := make([]byte, 48)
		le.PutUint64(request[32:], addr)
		le.PutUint32(request[40:], 4)
		le.PutUint32(request[44:], 21)
		reply := migVMRegionRecurse(p, request).body
		if len(reply) != 36+84 || le.Uint64(reply[12:]) != base || le.Uint64(reply[20:]) != size || le.Uint32(reply[28:]) != 0 {
			t.Fatalf("recurse at %#x = %x", addr, reply)
		}
		info := reply[36:]
		if le.Uint64(info[12:]) != offset || le.Uint32(info[20:]) != 31 || le.Uint32(info[24:]) != 0 ||
			le.Uint32(info[40:]) != 0 || info[47] != 3 {
			t.Errorf("recursive info at %#x = %x", addr, info)
		}
	}
	check(commPage, 0xfc0000000, 0x40000000, 0)
	check(gpuStart, 0x1000000000, 0x6000000000, 0)
	// Clipping an interior page once must preserve both boundaries.
	p.unmap(gpuStart+pageSize, gpuStart+2*pageSize)
	check(gpuStart+pageSize, gpuStart+pageSize, pageSize, pageSize)
	check(gpuStart+2*pageSize, gpuStart+2*pageSize, gpuEnd-gpuStart-2*pageSize, 2*pageSize)
	p.unmap(commPage, commPage+pageSize)
	check(commPage, commPage, pageSize, 1073725440)
	p.unmap(commPageNest, gpuEnd)
	if len(p.regions) != 5 || len(p.mapped) != 2 || !p.isMapped(commPage) || !p.isMapped(commPageRO) {
		t.Fatal("unmap changed a permanent guard or its nested pages")
	}
}

func TestVMReservationAccess(t *testing.T) {
	p := reservationMap()
	for _, addr := range []uint64{commPageNest, commPageRO, commPageRO + pageSize, commPage, gpuStart, gpuEnd - pageSize} {
		data := addr == commPageRO || addr == commPage
		if p.readableAll(addr, pageSize) != data || p.may(addr, pageSize, protRead) != data ||
			p.may(addr, 1, protWrite) || p.may(addr, 1, protExec) || p.mincorePage(addr, nil) != 0x80 {
			t.Errorf("wrong access or residency at %#x", addr)
		}
		if p.readableAll(addr+pageSize-1, 2) || p.may(addr+pageSize-1, 2, protRead) {
			t.Errorf("read crossed a guard at %#x", addr)
		}
		if p.vmProtect(addr, pageSize, false, 0) != 0 || p.vmProtect(addr, pageSize, true, protRead) != kernProtFailure {
			t.Errorf("unexpected current or maximum protection at %#x", addr)
		}
		for _, prot := range []uint32{protRead, protWrite, protExec, vmProtCopy | protRead} {
			if p.vmProtect(addr, pageSize, false, prot) != kernProtFailure {
				t.Errorf("granted protection %d at %#x", prot, addr)
			}
		}
		if p.share(addr, pageSize) != nil || p.materialize(addr) {
			t.Fatalf("created backing for a guard at %#x", addr)
		}
	}
	if len(p.regions) != 2 || !p.readableAll(commPage, pageSize) {
		t.Fatal("protection checks changed the map")
	}
}

func TestVMReservationAllocation(t *testing.T) {
	p := reservationMap()
	before := commPageNest - uint64(pageSize)
	neighbor := p.addRegion(&region{start: before, end: commPageNest})
	for _, tc := range []struct{ addr, size uint64 }{
		{before, pageSize + 1}, {commPageNest, pageSize}, {commPage, pageSize},
		{gpuStart, 0}, {gpuStart | 0xab<<56, pageSize}, {gpuEnd - pageSize, 2 * pageSize},
	} {
		for _, flags := range []uint64{0, 0x4000} {
			if _, ok := p.vmMap(tc.addr, tc.size, 0, flags, allocation{}); ok {
				t.Fatalf("fixed allocation replaced a guard at %#x", tc.addr)
			}
			want := uint32(kernNoSpace)
			if flags != 0 {
				want = kernProtFailure
			}
			if got := vmMapError(tc.addr, tc.size, flags); got != want {
				t.Errorf("fixed allocation at %#x with flags %#x returned %d, want %d", tc.addr, flags, got, want)
			}
		}
	}
	if p.findRegion(before) != neighbor || len(p.regions) != 3 {
		t.Fatal("failed overwrite changed an adjacent mapping")
	}
	p.brk = commPageNest
	if addr, ok := p.alloc(pageSize, allocation{}); !ok || addr < gpuEnd {
		t.Fatalf("allocation did not skip both guards, got %#x, %v", addr, ok)
	}
	if fixedInReservation(before, pageSize) || fixedInReservation(gpuEnd, pageSize) {
		t.Fatal("the boundaries excluded adjacent mappings")
	}
}

func TestVMReservationInheritance(t *testing.T) {
	parent, child := reservationMap(), reservationMap()
	parent.unmap(gpuStart+pageSize, gpuStart+2*pageSize)
	child.inheritVMReservations(parent)
	if len(child.regions) != 4 || len(child.mapped) != 2 {
		t.Fatal("lost guard splits or nested pages")
	}
	for i, r := range child.regions {
		src := parent.regions[i]
		if r == src || r.start != src.start || r.end != src.end || r.into != src.into || r.kind != reservedRegion {
			t.Fatalf("child guard %d does not independently preserve the parent range", i)
		}
	}
	child.unmap(commPage, gpuStart)
	if parent.findRegion(commPage).start != commPageNest {
		t.Fatal("child changed parent map")
	}
}

func TestVMReservationRestore(t *testing.T) {
	// Old snapshots omit both guards, but may still carry the two pages.
	var p Process
	old := []snapPageRef{{VPN: commPage / pageSize}, {VPN: commPageRO / pageSize}}
	if err := p.restoreVMReservations(old); err != nil || len(p.regions) != 2 {
		t.Fatalf("legacy restore failed, %v", err)
	}
	p.unmap(commPage, gpuStart+pageSize)
	if err := p.restoreVMReservations(nil); err != nil || len(p.regions) != 4 {
		t.Fatalf("split guards did not survive restore, %v", err)
	}
	for name, damage := range map[string]func(*Process){
		"old mapping": func(p *Process) { p.regions = []*region{{start: gpuStart, end: gpuStart + pageSize}} },
		"missing":     func(p *Process) { p.regions = p.regions[:1] },
		"gap":         func(p *Process) { p.regions[0].end -= pageSize },
		"overlap":     func(p *Process) { p.regions[0].end += pageSize },
		"offset":      func(p *Process) { p.regions[1].into = pageSize },
		"writable":    func(p *Process) { p.regions[1].readOnly = false },
		"backed":      func(p *Process) { p.regions[0].data = []byte{1} },
	} {
		q := reservationMap()
		damage(q)
		if q.restoreVMReservations(nil) == nil {
			t.Errorf("accepted invalid snapshot (%s)", name)
		}
	}
	if p.restoreVMReservations([]snapPageRef{{VPN: gpuStart / pageSize}}) == nil {
		t.Fatal("accepted a resident page inside the GPU reservation")
	}
}

// Survey recording only needs a caller address. All memory operations
// through this test double would panic.
type reservationCaller struct{ engine }

func (reservationCaller) reg(int) uint64 { return 0 }

func TestVMReservationUnsupported(t *testing.T) {
	p := reservationMap()
	p.uc, p.survey = reservationCaller{}, true
	src := uint64(gpuStart + pageSize)
	if p.mapSharedRegion([]sharedRegionEntry{{addr: src, size: pageSize}}) != -eNOSYS ||
		sysMinherit(p, []uint64{src, pageSize, inheritShare}) != -eNOSYS ||
		p.memLock(src, pageSize, true) != -eNOSYS {
		t.Fatal("survey accepted an unsupported operation")
	}
	body := make([]byte, 92)
	le.PutUint64(body[56:], pageSize)
	le.PutUint32(body[72:], 1)
	le.PutUint64(body[76:], src)
	le.PutUint32(body[84:], 1)
	if got := migVMRemap(p, body); le.Uint32(got.body[8:]) != kernInvalidArg {
		t.Fatal("survey copied a guard")
	}
	if len(p.missing) != 4 || len(p.regions) != 2 || len(p.mapped) != 2 {
		t.Fatal("survey lost an unsupported call or modified the map")
	}
}

func TestVMReservationBatch(t *testing.T) {
	p := reservationMap()
	p.uc, p.survey = reservationCaller{}, true
	original := p.addRegion(&region{start: exeBase, end: exeBase + pageSize})
	first := sharedRegionEntry{addr: exeBase, size: pageSize}
	for _, tc := range []struct {
		addr uint64
		want int64
	}{
		{gpuStart, -eNOSYS},
		{commPageNest - 1, -eNOSYS},
		{vaLimit, -eINVAL},
	} {
		second := sharedRegionEntry{addr: tc.addr, size: pageSize}
		if got := p.mapSharedRegion([]sharedRegionEntry{first, second}); got != tc.want {
			t.Errorf("batch ending at %#x returned %d, want %d", tc.addr, got, tc.want)
		}
		if p.findRegion(exeBase) != original || p.slideSet || p.slide != 0 || len(p.regions) != 3 {
			t.Fatal("rejected batch partially installed its first entry")
		}
	}
	second := sharedRegionEntry{addr: exeBase + pageSize, size: pageSize}
	if got := p.mapSharedRegion([]sharedRegionEntry{first, second}); got != 0 ||
		p.findRegion(exeBase) == original || p.findRegion(second.addr) == nil {
		t.Fatal("valid batch did not install both entries")
	}
}

func TestVMReservationMmapErrors(t *testing.T) {
	p := reservationMap()
	const fixed, anon = 0x10, 0x1000
	for _, tc := range []struct {
		flags, fd uint64
		want      int64
	}{
		{fixed | anon, 99, -eINVAL},
		{fixed, 99, -eBADF},
		{fixed | anon, ^uint64(0), -eACCES},
	} {
		if got := sysMmap(p, []uint64{gpuStart, pageSize, protRead, tc.flags, tc.fd, 0}); got != tc.want {
			t.Errorf("flags %#x descriptor %#x returned %d, want %d", tc.flags, tc.fd, got, tc.want)
		}
	}
	s := &sharedMemory{data: make([]byte, pageSize)}
	if p.mapShared(s, gpuStart, pageSize, 1, true, 0) != -eINVAL ||
		p.mapShared(s, gpuStart, pageSize, 0, true, 0) != -eACCES {
		t.Fatal("shared memory must validate the window before the destination")
	}
	if len(p.regions) != 2 || p.findRegion(gpuStart).kind != reservedRegion {
		t.Fatal("failed allocation changed the map")
	}
}
