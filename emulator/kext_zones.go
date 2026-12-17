package emulator

import "fmt"

// The kernel's read-only zones (xnu's zalloc.c, ZC_READONLY): what a thread, a process and a
// credential keep that only the kernel's protected layer (the PPL) may write. Their elements
// live in a range of their own, each page of it one zone's, which the kernel checks before it
// trusts one (zone_require_ro: in the range, a whole number of elements from the page's end,
// and the page's metadata naming the zone), and they are written through calls to the
// protected layer (zalloc_ro_mut and its kin). The host is that layer here: it keeps the
// range, the pages' metadata and the zones' sizes in the kernel's own globals, and makes the
// writes.

// kextROZones is where the kernel keeps what zone_require_ro checks, and the host's range.
type kextROZones struct {
	rangeAt   uint64 // zone_info's read-only range: its first address and the one past it
	paramsAt  uint64 // zone_ro_size_params: per zone, its alignment magic and element size
	metaAt    uint64 // zone_info's page metadata base: 16 bytes a page, the zone in the first 10 bits
	threadOff uint64 // where a thread keeps its read-only part (t_tro)
	taskOff   uint64 // where that part keeps the thread's task (tro_task)
	threadZID uint16 // the read-only zone of threads' parts
	// tag is what the kernel sets of an address before it looks for it in the range: the bits of
	// a memory tag, on a chip that has them, which are set in a kernel's address and are not in
	// one of the host's.
	tag uint64

	start, end, next uint64 // the range, and its first page not yet given to a zone
	meta             uint64 // the pages' metadata
	sizes            map[uint16]uint64
	pages            map[uint16]*kextROPage
	free             map[uint16][]uint64
}

// kextROPage is the page a zone takes elements from: the next is n elements back from its end.
type kextROPage struct{ base, n uint64 }

// kextROSpan is the read-only range the host keeps.
const kextROSpan = 8 << 20

// zcReadOnly is zone_create's ZC_READONLY.
const zcReadOnly = 0x00800000

// findROZones reads, in current_thread_ro (the first call of current_proc), what it checks a
// thread's read-only part against: the thread's field, the range (ldp), the zone's alignment
// magic (a 32-bit load), the page metadata base (a 64-bit load), each from a global made by
// adrp, or adrp and add, and at an offset from it (zone_info's fields are one global on macOS
// 15, and globals of their own on macOS 26), and the zone the metadata must name (cmp w, #zone).
func (k *kextHost) findROZones() *kextROZones {
	fn := k.firstBL(k.symByName["_current_proc"], 8)
	if fn == 0 {
		return nil
	}
	ro := &kextROZones{sizes: map[uint16]uint64{}, pages: map[uint16]*kextROPage{}, free: map[uint16][]uint64{}}
	var at [32]uint64 // what a register holds that adrp, and an add to it, made: a global's address
	var magicAt uint64
	tpidr := uint32(32)
	for i := range 40 {
		w := k.origWord(fn + uint64(i*4))
		rd, rn := w&0x1F, w>>5&0x1F
		made := uint64(0)
		switch {
		case w&0xFFFFFFE0 == 0xD538D080: // mrs xd, tpidr_el1
			tpidr = rd
		case w&0xFFC00000 == 0xF9400000 && rn == tpidr && ro.threadOff == 0: // ldr x, [thread, #off]
			ro.threadOff = uint64(w>>10&0xFFF) * 8
		case w&0x9F000000 == 0x90000000: // adrp
			made = uint64(int64(fn+uint64(i*4))&^0xFFF + int64((w>>29&3)|(w>>5&0x7FFFF)<<2)<<43>>31)
		case w&0xFFC00000 == 0x91000000 && at[rn] != 0: // add x, x, #imm
			made = at[rn] + uint64(w>>10&0xFFF)
		case w&0xFFFFFC00 == 0xB2480C00 && ro.rangeAt == 0: // orr x, x, #0xf00000000000000
			ro.tag = 0xF << 56
		case w&0xFFC00000 == 0xA9400000 && at[rn] != 0 && ro.rangeAt == 0: // ldp x, x, [global, #off]
			ro.rangeAt = at[rn] + uint64(int64(w>>15&0x7F)<<57>>57*8)
		case w&0xFFC00000 == 0xB9400000 && at[rn] != 0: // ldr w, [global, #off]
			magicAt = at[rn] + uint64(w>>10&0xFFF)*4
		case w&0xFFC00000 == 0xF9400000 && at[rn] != 0: // ldr x, [global, #off]
			ro.metaAt = at[rn] + uint64(w>>10&0xFFF)*8
		case w&0xFFC0001F == 0x7100001F && ro.metaAt != 0: // cmp w, #zone
			ro.threadZID = uint16(w >> 10 & 0xFFF)
		}
		m := addressWrites(w)
		forget(&at, m, 0)
		if w&0xFFFFFFE0 != 0xD538D080 && m>>tpidr&1 != 0 {
			tpidr = 32 // the thread is no longer in it
		}
		if made != 0 && rd < 31 {
			at[rd] = made
		}
		if ro.threadZID != 0 {
			break
		}
	}
	if ro.threadOff == 0 || ro.rangeAt == 0 || magicAt == 0 || ro.metaAt == 0 || ro.threadZID == 0 {
		return nil
	}
	ro.paramsAt = magicAt - uint64(ro.threadZID)*8
	ro.taskOff = k.troTaskOffset(ro.threadOff)
	if ro.taskOff == 0 {
		return nil
	}
	return ro
}

// troTaskOffset is where a thread's read-only part keeps its task: what get_threadtask, which
// current_task goes on to, returns of the part it loads from the thread (ldr xt, [thread,
// #t_tro], then ldr x0, [xt, #off]).
func (k *kextHost) troTaskOffset(threadOff uint64) uint64 {
	fn := k.firstBranchTarget(k.symByName["_current_task"], 4)
	if fn == 0 {
		return 0
	}
	tro := uint32(32)
	for i := range 40 {
		w := k.origWord(fn + uint64(i*4))
		switch {
		case w&0xFFC003E0 == 0xF9400000 && uint64(w>>10&0xFFF)*8 == threadOff: // ldr xt, [x0, #t_tro]
			tro = w & 0x1F
		case w&0xFFC0001F == 0xF9400000 && w>>5&0x1F == tro: // ldr x0, [xt, #off]
			return uint64(w>>10&0xFFF) * 8
		}
	}
	return 0
}

// setupROZones makes the read-only range and puts it, and its pages' metadata, where the
// kernel looks for them, once: a kernel without names has its calls installed again as each
// bundle names more of them.
func (k *kextHost) setupROZones() {
	if k.ro != nil {
		return
	}
	ro := k.findROZones()
	if ro == nil {
		return
	}
	base := k.mallocZero(kextROSpan + pageSize)
	ro.start = (base + pageSize - 1) &^ (pageSize - 1)
	ro.end = ro.start + kextROSpan
	ro.next = ro.start
	ro.meta = k.mallocZero(kextROSpan / pageSize * 16)
	k.write(ro.rangeAt, le64(ro.start|ro.tag, ro.end|ro.tag))
	// The metadata of the page at a is at base + (a >> 14) * 16 (zone_meta_from_addr).
	k.write(ro.metaAt, le64(ro.meta-ro.start/pageSize*16))
	k.ro = ro
}

// createdROZone is zone_create_ext making a read-only zone of an ID: its element size, and the
// alignment magic zone_require_ro checks an element's place against (Z_MAGIC_ALIGNED).
func (k *kextHost) createdROZone(zid uint16, size uint64) {
	if k.ro == nil || size == 0 {
		return
	}
	k.ro.sizes[zid] = size
	k.write(k.ro.paramsAt+uint64(zid)*8, le32(^uint32(0)/uint32(size)+1, uint32(size)))
	if zid == k.ro.threadZID {
		// The host's own thread has its read-only part as soon as there are such parts, as
		// the kernel's first thread is given one when the zone is made (thread_bootstrap).
		if err := k.giveThreadRO(kextThreadAddr); err != nil {
			stopKind(StopUnimplemented, "kext the host's thread: %v\n%s", err, k.backtrace())
		}
	}
}

// allocRO is an element of a read-only zone, zeroed.
func (k *kextHost) allocRO(zid uint16) uint64 {
	ro := k.ro
	size := ro.sizes[zid]
	if size == 0 || size > pageSize {
		stopKind(StopUnimplemented, "kext an element of read-only zone %d, which the kernel did not make\n%s", zid, k.backtrace())
	}
	if f := ro.free[zid]; len(f) > 0 {
		elem := f[len(f)-1]
		ro.free[zid] = f[:len(f)-1]
		k.write(elem, make([]byte, size))
		return elem
	}
	p := ro.pages[zid]
	if p == nil || (p.n+1)*size > pageSize {
		if ro.next >= ro.end {
			stopKind(StopUnimplemented, "kext the read-only zones' %d MiB are used up\n%s", kextROSpan>>20, k.backtrace())
		}
		p = &kextROPage{base: ro.next}
		ro.next += pageSize
		ro.pages[zid] = p
		k.write(ro.meta+(p.base-ro.start)/pageSize*16, le16(zid))
	}
	p.n++
	return p.base + pageSize - p.n*size
}

// roElement stops unless elem is an element of the read-only zone zid, as the protected layer
// does before it writes one.
func (k *kextHost) roElement(zid uint16, elem, offset, n uint64, what string) {
	ro := k.ro
	size := ro.sizes[zid]
	if elem < ro.start || elem >= ro.next || size == 0 || (pageSize-elem%pageSize)%size != 0 ||
		uint16(k.u32(ro.meta+(elem-ro.start)/pageSize*16))&0x3FF != zid || offset+n > size {
		stopKind(StopUnimplemented, "kext %s of %#x+%#x (%d bytes), not within an element of read-only zone %d\n%s", what, elem, offset, n, zid, k.backtrace())
	}
}

// kpiZallocRO is zalloc_ro(zone, flags).
func kpiZallocRO(k *kextHost) { k.setX(0, k.allocRO(uint16(k.x(0)))) }

// kpiZfreeRO is zfree_ro(zone, element).
func kpiZfreeRO(k *kextHost) {
	zid, elem := uint16(k.x(0)), k.x(1)
	if elem == 0 {
		return
	}
	k.roElement(zid, elem, 0, 0, "zfree_ro")
	k.ro.free[zid] = append(k.ro.free[zid], elem)
}

// kpiZallocROMut is zalloc_ro_mut(zone, element, offset, data, size).
func kpiZallocROMut(k *kextHost) {
	zid, elem, off, src, n := uint16(k.x(0)), k.x(1), k.x(2), k.x(3), k.x(4)
	k.roElement(zid, elem, off, n, "zalloc_ro_mut")
	k.write(elem+off, k.read(src, n))
}

// kpiZallocROClear is zalloc_ro_clear(zone, element, offset, size).
func kpiZallocROClear(k *kextHost) {
	zid, elem, off, n := uint16(k.x(0)), k.x(1), k.x(2), k.x(3)
	k.roElement(zid, elem, off, n, "zalloc_ro_clear")
	k.write(elem+off, make([]byte, n))
}

// kpiZallocROMutAtomic is zalloc_ro_mut_atomic(zone, element, offset, op, value): op's low
// bits the width in bytes, the rest or, xor, and, add or exchange; the old value is returned.
func kpiZallocROMutAtomic(k *kextHost) {
	zid, elem, off, op, v := uint16(k.x(0)), k.x(1), k.x(2), uint32(k.x(3)), k.x(4)
	width := uint64(op & 0xF)
	if width != 1 && width != 2 && width != 4 && width != 8 {
		stopKind(StopUnimplemented, "kext zalloc_ro_mut_atomic op %#x\n%s", op, k.backtrace())
	}
	k.roElement(zid, elem, off, width, "zalloc_ro_mut_atomic")
	raw := k.read(elem+off, width)
	var old uint64
	for i := range width {
		old |= uint64(raw[i]) << (8 * i)
	}
	var now uint64
	switch op &^ 0xF {
	case 0x10:
		now = old | v
	case 0x20:
		now = old ^ v
	case 0x30:
		now = old & v
	case 0x40:
		now = old + v
	case 0x50:
		now = v
	default:
		stopKind(StopUnimplemented, "kext zalloc_ro_mut_atomic op %#x\n%s", op, k.backtrace())
	}
	out := make([]byte, width)
	for i := range width {
		out[i] = byte(now >> (8 * i))
	}
	k.write(elem+off, out)
	k.setX(0, old)
}

// giveThreadRO gives a kernel thread its read-only part, as thread_create does: its owner, and
// the kernel task. Raw process and credential fields remain empty. Their
// KPIs resolve the calling thread's process and credentials separately.
func (k *kextHost) giveThreadRO(thread uint64) error {
	if k.ro == nil {
		return nil
	}
	if k.ro.sizes[k.ro.threadZID] < k.ro.taskOff+8 {
		return fmt.Errorf("the threads' read-only zone %d was not made", k.ro.threadZID)
	}
	tro := k.allocRO(k.ro.threadZID)
	k.write(tro, le64(thread))
	k.write(tro+k.ro.taskOff, le64(kextTaskAddr))
	k.write(thread+k.ro.threadOff, le64(tro))
	return nil
}
