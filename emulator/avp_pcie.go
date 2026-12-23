package emulator

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"syscall"
)

// The virtual platform's PCIe (pcie,vmapple1), as Virtualization's VM service emulates it
// (macOS 27.2, read from its code, and its functions' identities and resources measured with
// ioreg in a VM): a host bridge whose configuration space is reached through ECAM (bus in bits
// 20-27 of the offset, device 15-19, function 12-14; an absent function reads all ones and
// ignores writes), the functions' BARs assigned by the guest (the host assigns none) and
// mapped where the command register enables memory and the address is in the bus's memory
// window, and their MSI-X messages delivered to the GIC's MSI frame (hv_gic_send_msi).
//
// Of the VM's functions only those the host models are present: the host bridge (0:0:0) and
// the auxiliary storage's virtio block device (0:8:0), on which the device's own storage
// (AppleVirtIOUtilStorageDevice: the NVRAM, the effaceable storage) lives.

// avpPCIe is where each device's PCIe is: its ECAM, its 32-bit memory window, and the
// auxiliary storage's device number on bus 0, and its disk's (a VirtualMac2,1's disk is the
// function at 0:7:0, as measured on macOS 27.2).
type avpPCIeLayout struct {
	ecam, ecamSize, mem32, mem32Size uint64
	auxDevice, diskDevice, hidDevice int
	soundDevice                      int
}

var avpPCIeAt = map[string]avpPCIeLayout{
	"VirtualMac2,1": {ecam: 0x40000000, ecamSize: 0x10000000, mem32: 0x50000000, mem32Size: 0x1ffe0000, auxDevice: 8, diskDevice: 7, hidDevice: 0x12, soundDevice: 0xb},
}

// The host bridge's identity (measured: pci106b,1a05, class 060000, revision 0, no
// capabilities); it has a type 0 header, as IOPCIFamily makes it a device and not a bridge.
const (
	pciAppleVendor      = 0x106b
	pciHostBridgeDevice = 0x1a05
)

type pcieHost struct {
	k      *kextHost
	layout avpPCIeLayout
	funcs  map[uint64]*pciFunction // bus 0's, by device<<3 | function
	disk   *virtioBlock            // the machine's disk, where the run was given one
	hid    *virtioHID              // its keyboard and trackpad (avp_hid.go)
	net    *virtioNet              // its network card (avp_net.go), where the run has --network
	sound  *virtioSound            // its sound device (avp_sound.go)
}

func newPCIeHost(k *kextHost, layout avpPCIeLayout) *pcieHost {
	return &pcieHost{k: k, layout: layout, funcs: map[uint64]*pciFunction{}}
}

func (h *pcieHost) stop(format string, args ...any) {
	stopKind(StopUnimplemented, "kext the virtual platform's PCIe: "+format+"\n%s", append(args, h.k.backtrace())...)
}

// pcieECAM is the configuration space's window.
type pcieECAM struct{ h *pcieHost }

func (e pcieECAM) function(off uint64) *pciFunction {
	if off>>20&0xff != 0 {
		return nil // no bridges: bus 0 only
	}
	return e.h.funcs[off>>12&0xff]
}

func (e pcieECAM) read(off uint64, size int) uint64 {
	if size > 4 {
		e.h.stop("a read of %d bytes of configuration space at %#x", size, off)
	}
	f := e.function(off)
	if f == nil {
		return 1<<(8*size) - 1
	}
	var b [8]byte
	copy(b[:size], f.cfg[off&0xfff:])
	return binary.LittleEndian.Uint64(b[:])
}

func (e pcieECAM) write(off uint64, size int, v uint64) {
	if size > 4 {
		e.h.stop("a write of %d bytes of configuration space at %#x", size, off)
	}
	if f := e.function(off); f != nil {
		f.configWrite(off&0xfff, size, uint32(v))
	}
}

// pciBAR is a base address register: its kind (none, 32-bit or 64-bit memory, the upper half
// of a 64-bit one), its size, and the region it is, once mapped.
type pciBAR struct {
	kind   int
	size   uint64
	dev    kextDevice
	mapped uint64 // where it is mapped, or 0
}

const (
	barNone = iota
	barMem32
	barMem64
	barMem64High
)

// pciFunction is a function: its configuration space's image, its BARs and its MSI-X.
type pciFunction struct {
	h    *pcieHost
	name string
	cfg  [4096]byte
	bars [6]pciBAR
	msix *pciMSIX
}

func (f *pciFunction) cfg16(off int) uint16 { return binary.LittleEndian.Uint16(f.cfg[off:]) }
func (f *pciFunction) cfg32(off int) uint32 { return binary.LittleEndian.Uint32(f.cfg[off:]) }

func (f *pciFunction) set16(off int, v uint16) { binary.LittleEndian.PutUint16(f.cfg[off:], v) }
func (f *pciFunction) set32(off int, v uint32) { binary.LittleEndian.PutUint32(f.cfg[off:], v) }

// newPCIFunction is a function of these identities and class, with a type 0 header.
func (h *pcieHost) newPCIFunction(name string, device int, vendor, id uint16, revision uint8, class uint32) *pciFunction {
	f := &pciFunction{h: h, name: name}
	f.set16(0, vendor)
	f.set16(2, id)
	f.cfg[8] = revision
	f.cfg[9], f.cfg[0xa], f.cfg[0xb] = byte(class), byte(class>>8), byte(class>>16)
	h.funcs[uint64(device)<<3] = f
	return f
}

// addBAR gives the function a BAR of that kind and size, the image holding its type bits.
func (f *pciFunction) addBAR(i, kind int, size uint64, dev kextDevice) {
	f.bars[i] = pciBAR{kind: kind, size: size, dev: dev}
	switch kind {
	case barMem64:
		f.set32(0x10+4*i, 4)
		f.bars[i+1] = pciBAR{kind: barMem64High, size: size}
	case barMem32:
		f.set32(0x10+4*i, 0)
	}
}

// configWrite is a write of the configuration space (PciDevice's): the MSI-X capability's
// window, then the header, register by register, a write the host does not handle being fatal
// to the VM, which is a stop here.
func (f *pciFunction) configWrite(off uint64, size int, v uint32) {
	if m := f.msix; m != nil && off >= m.cap && off < m.cap+12 {
		switch rel := off - m.cap; {
		case rel == 0 && size == 4:
			m.control(uint16(v >> 16))
		case rel == 2 && size == 2:
			m.control(uint16(v))
		default:
			f.h.stop("%s: a write of %d bytes of %#x to its MSI-X capability at %#x", f.name, size, v, off)
		}
		return
	}
	switch {
	case off == 4 && (size == 2 || size == 4):
		before := f.cfg16(4)
		f.set16(4, uint16(v))
		if (before^uint16(v))&2 != 0 {
			f.mapBARs()
		}
	case off == 6 && size == 2, off == 8, off == 9, off == 0x28, off == 0x2c, off == 0x2e, off == 0x34, off == 0x38, off >= 0x3d && off <= 0x3f:
	case off == 0xc && size == 1, off == 0xd && size == 1:
		f.cfg[off] = byte(v)
	case off == 0xc:
		f.set16(0xc, uint16(v))
	case off >= 0x10 && off <= 0x24 && off&3 == 0 && size == 4:
		f.barWrite(int(off-0x10)/4, v)
	case off == 0x30 && size == 4:
		// no expansion ROM: its register reads 0
	case off == 0x3c:
		f.cfg[0x3c] = byte(v)
	default:
		f.h.stop("%s: a write of %d bytes of %#x to its configuration register %#x", f.name, size, v, off)
	}
}

// barWrite stores what the guest writes to a BAR, as its size and kind allow.
func (f *pciFunction) barWrite(i int, v uint32) {
	b := &f.bars[i]
	var stored uint32
	switch b.kind {
	case barMem32:
		stored = v & uint32(-b.size) &^ 0xf
	case barMem64:
		stored = v&uint32(-b.size)&^0xf | 4
	case barMem64High:
		stored = v & uint32(-f.bars[i-1].size>>32)
	}
	f.set32(0x10+4*i, stored)
	f.mapBARs()
}

// barAddress is where a BAR is programmed to be.
func (f *pciFunction) barAddress(i int) uint64 {
	a := uint64(f.cfg32(0x10+4*i) &^ 0xf)
	if f.bars[i].kind == barMem64 {
		a |= uint64(f.cfg32(0x14+4*i)) << 32
	}
	return a
}

// mapBARs maps the BARs where they are programmed while the command register enables memory,
// those inside the bus's memory window (any other is not mapped, which only the host's log
// says).
func (f *pciFunction) mapBARs() {
	enabled := f.cfg16(4)&2 != 0
	for i := range f.bars {
		b := &f.bars[i]
		if b.dev == nil {
			continue
		}
		b.mapped = 0
		at := f.barAddress(i)
		l := f.h.layout
		if enabled && at >= l.mem32 && at+b.size <= l.mem32+l.mem32Size {
			b.mapped = at
		}
	}
}

// pcieMemory is the bus's memory window, where the functions' BARs are mapped.
type pcieMemory struct{ h *pcieHost }

func (m pcieMemory) bar(off uint64, size int) (*pciBAR, uint64) {
	phys := m.h.layout.mem32 + off
	for _, f := range m.h.funcs {
		for i := range f.bars {
			b := &f.bars[i]
			if b.mapped != 0 && phys >= b.mapped && phys+uint64(size) <= b.mapped+b.size {
				return b, phys - b.mapped
			}
		}
	}
	m.h.stop("an access of %d bytes at %#x, where no BAR is mapped", size, phys)
	return nil, 0
}

func (m pcieMemory) read(off uint64, size int) uint64 {
	b, rel := m.bar(off, size)
	return b.dev.read(rel, size)
}

func (m pcieMemory) write(off uint64, size int, v uint64) {
	b, rel := m.bar(off, size)
	b.dev.write(rel, size, v)
}

// pciMSIX is a function's MSI-X: its capability and its table of vectors (address, data,
// vector control, its bit 0 masking the vector), in a BAR with the pending bits after it.
type pciMSIX struct {
	f       *pciFunction
	cap     uint64
	vectors int
	table   []byte
	pba     uint64 // the pending bits' offset in the BAR
}

func (f *pciFunction) addMSIX(cap uint64, vectors int, bar int, pba uint64) *pciMSIX {
	m := &pciMSIX{f: f, cap: cap, vectors: vectors, table: make([]byte, 16*vectors), pba: pba}
	for v := range vectors {
		binary.LittleEndian.PutUint32(m.table[16*v+12:], 1)
	}
	f.cfg[cap] = 0x11
	f.set16(int(cap)+2, uint16(vectors-1))
	f.set32(int(cap)+4, uint32(bar))
	f.set32(int(cap)+8, uint32(pba)|uint32(bar))
	f.msix = m
	return m
}

// control stores Message Control's Function Mask (14) and Enable (15).
func (m *pciMSIX) control(v uint16) {
	c := m.f.cfg16(int(m.cap)+2)&^0xc000 | v&0xc000
	m.f.set16(int(m.cap)+2, c)
}

func (m *pciMSIX) enabled() bool { return m.f.cfg16(int(m.cap)+2)&0x8000 != 0 }

// send is vector v's message, unless the function or the vector is masked.
func (m *pciMSIX) send(v int) {
	if m.f.cfg16(int(m.cap)+2)&0x4000 != 0 || v < 0 || v >= m.vectors {
		return
	}
	e := m.table[16*v:]
	if binary.LittleEndian.Uint32(e[12:])&1 != 0 {
		return
	}
	m.f.h.k.gic.message(binary.LittleEndian.Uint64(e), binary.LittleEndian.Uint32(e[8:]))
}

// pciMSIXBar is the BAR of the table and the pending bits; no message is left pending.
type pciMSIXBar struct{ m *pciMSIX }

func (b pciMSIXBar) read(off uint64, size int) uint64 {
	m := b.m
	switch {
	case off+uint64(size) <= uint64(len(m.table)) && off%uint64(size) == 0 && (size == 4 || size == 8):
		var v [8]byte
		copy(v[:], m.table[off:off+uint64(size)])
		return binary.LittleEndian.Uint64(v[:])
	case off >= m.pba && off+uint64(size) <= m.pba+8:
		return 0
	}
	m.f.h.stop("%s: a read of %d bytes of its MSI-X table at %#x", m.f.name, size, off)
	return 0
}

func (b pciMSIXBar) write(off uint64, size int, v uint64) {
	m := b.m
	if off+uint64(size) > uint64(len(m.table)) || off%uint64(size) != 0 || (size != 4 && size != 8) {
		m.f.h.stop("%s: a write of %d bytes of %#x to its MSI-X table at %#x", m.f.name, size, v, off)
	}
	var raw [8]byte
	binary.LittleEndian.PutUint64(raw[:], v)
	copy(m.table[off:], raw[:size])
}

// The GIC's MSI frame (hv_gic's, measured): TYPER (8) 0x82000100, its 256 shared interrupts
// from 512, and SETSPI_NSR (0x40), a write of which makes that interrupt pending, as an edge.
const (
	gicMSITyper    = 0x82000100
	gicMSIFirst    = 0x200
	gicMSICount    = 0x100
	gicMSISetSPI   = 0x40
	gicMSIFrameLen = 0x10000
)

type gicMSIFrame struct {
	g    *avpGIC
	base uint64
}

func (d gicMSIFrame) read(off uint64, size int) uint64 {
	if off == 8 && size == 4 {
		return gicMSITyper
	}
	d.g.unhandled("its MSI frame", "read", off, size)
	return 0
}

func (d gicMSIFrame) write(off uint64, size int, v uint64) {
	if off != gicMSISetSPI || size != 4 {
		d.g.unhandled("its MSI frame", "write", off, size)
	}
	d.g.message(d.base+off, uint32(v))
}

// message is a message signalled to the MSI frame (hv_gic_send_msi): data the interrupt made
// pending, the address the frame's SETSPI_NSR.
func (g *avpGIC) message(addr uint64, data uint32) {
	if addr != g.msiFrame+gicMSISetSPI || data < gicMSIFirst || data >= gicMSIFirst+gicMSICount {
		stopKind(StopUnimplemented, "kext the virtual platform's GIC: a message of %#x to %#x, which is not its MSI frame's or of an interrupt it has\n%s", data, addr, g.k.backtrace())
	}
	g.lines[data].latched = true
	g.k.interruptsChanged()
}

// The virtio-pci transport of a modern virtio device (Virtualization's VirtioDevice): in BAR0,
// the common configuration at 0, the ISR at 0x1000, the notifications at 0x4000 (4 bytes a
// queue) and the device's configuration at 0x8000; MSI-X with a vector a queue and one for
// the configuration, the table at BAR2's 0 and the pending bits after it.
const (
	virtioCommonLen    = 0x38
	virtioISROff       = 0x1000
	virtioNotifyOff    = 0x4000
	virtioDeviceOff    = 0x8000
	virtioNoVector     = 0xffff
	virtioQueueSize    = 0x100
	virtioAcknowledge  = 1
	virtioDriverOK     = 4
	virtioFeaturesOK   = 8
	virtioNeedsReset   = 0x40
	virtioFeatVersion1 = 1 << 32
)

type virtqueue struct {
	enabled              bool
	size                 uint16
	vector               uint16
	desc, driver, device uint64
	lastAvail            uint16
	usedIdx              uint16
}

func (q *virtqueue) reset() { *q = virtqueue{size: virtioQueueSize, vector: virtioNoVector} }

// virtioPCI is a virtio device's transport and its block device (the only kind modelled).
type virtioPCI struct {
	f                           *pciFunction
	msix                        *pciMSIX
	deviceFeatures              uint64
	driverFeatures              uint64
	deviceFeatureSel, driverSel uint32
	configVector                uint16
	status                      uint8
	isr                         uint8
	queueSel                    uint16
	queues                      []virtqueue
	config                      []byte
	blk                         *virtioBlock
	hid                         *virtioHID
	net                         *virtioNet
	sound                       *virtioSound
}

// newVirtioPCI makes the function a virtio device of that type (the PCI IDs 0x1af4 and
// 0x40 + type, which the device may override), with that many queues, and capabilities of its own
// after the transport's.
func (h *pcieHost) newVirtioPCI(name string, device int, typ uint16, class uint32, nq int, barSize uint64, own ...[]byte) *virtioPCI {
	f := h.newPCIFunction(name, device, 0x1af4, 0x1040+typ, 1, class)
	f.set16(0x2c, 0x1af4)
	f.set16(0x2e, 0x40+typ)
	f.set16(6, 0x10)
	f.cfg[0x34] = 0x40
	f.cfg[0x3d] = 1
	v := &virtioPCI{f: f, configVector: virtioNoVector, queues: make([]virtqueue, nq)}
	for i := range v.queues {
		v.queues[i].reset()
	}
	// The capabilities: common, ISR, notifications (a multiplier of 4) and the device's own.
	caps := []struct {
		at, next, length byte
		typ              byte
		off, size        uint32
		extra            []byte
	}{
		{0x40, 0x50, 0x10, 1, 0, virtioCommonLen, nil},
		{0x50, 0x60, 0x10, 3, virtioISROff, 1, nil},
		{0x60, 0x74, 0x14, 2, virtioNotifyOff, 4 * uint32(nq), []byte{4, 0, 0, 0}},
		{0x74, 0x84, 0x10, 4, virtioDeviceOff, 0x40, nil},
	}
	if barSize <= virtioDeviceOff {
		// A device with no configuration of its own has no capability for one.
		caps = caps[:3]
		caps[2].next = 0x84
	}
	for _, c := range caps {
		f.cfg[c.at], f.cfg[c.at+1], f.cfg[c.at+2], f.cfg[c.at+3] = 9, c.next, c.length, c.typ
		f.set32(int(c.at)+8, c.off)
		f.set32(int(c.at)+12, c.size)
		copy(f.cfg[c.at+16:], c.extra)
	}
	at := 0x84
	for _, c := range own {
		copy(f.cfg[at:], c)
		next := (at + len(c) + 3) &^ 3
		f.cfg[at+1] = byte(next)
		at = next
	}
	f.addBAR(0, barMem64, barSize, v)
	// The pending bits follow the table, and the BAR is the power of two that holds both, 64
	// bytes or more (as measured of devices with three and five vectors, macOS 27.3).
	pba := 16 * uint64(nq+1)
	bar := uint64(0x40)
	for bar < pba+8 {
		bar *= 2
	}
	v.msix = f.addMSIX(uint64(at), nq+1, 2, pba)
	f.addBAR(2, barMem32, bar, pciMSIXBar{v.msix})
	return v
}

// setConfig gives the device its configuration, whose length its capability says.
func (v *virtioPCI) setConfig(config []byte) {
	v.config = config
	v.f.set32(0x74+12, uint32(len(config)))
}

func (v *virtioPCI) stop(format string, args ...any) {
	v.f.h.stop(v.f.name+": "+format, args...)
}

// read is a read of BAR0.
func (v *virtioPCI) read(off uint64, size int) uint64 {
	switch off >> 12 {
	case 0:
		if off+uint64(size) >= virtioCommonLen+1 {
			return 0 // past the common configuration: logged, and read as 0
		}
		var b [8]byte
		for i := range size {
			b[i] = v.commonByte(off + uint64(i))
		}
		return binary.LittleEndian.Uint64(b[:])
	case virtioISROff >> 12:
		isr := v.isr
		v.isr = 0
		return uint64(isr)
	case virtioNotifyOff >> 12:
		return 0
	case virtioDeviceOff >> 12:
		rel := off - virtioDeviceOff
		if rel+uint64(size) > uint64(len(v.config)) {
			v.stop("a read of %d bytes of its configuration at %#x, past its end", size, rel)
		}
		var b [8]byte
		copy(b[:size], v.config[rel:])
		return binary.LittleEndian.Uint64(b[:])
	}
	return 0 // an unexpected offset: logged, and read as 0
}

// write is a write of BAR0.
func (v *virtioPCI) write(off uint64, size int, val uint64) {
	switch off >> 12 {
	case 0:
		if off+uint64(size) >= virtioCommonLen+1 || size == 0 {
			return
		}
		v.commonWrite(off, size, val)
	case virtioISROff >> 12:
	case virtioNotifyOff >> 12:
		rel := off - virtioNotifyOff
		if v.status&virtioDriverOK == 0 || rel&3 != 0 || size != 2 || rel>>2 != val || val >= uint64(len(v.queues)) {
			return
		}
		v.notify(int(val))
	case virtioDeviceOff >> 12:
		rel := off - virtioDeviceOff
		if rel >= uint64(len(v.config)) {
			return
		}
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], val)
		if rel+uint64(size) > uint64(len(v.config)) || string(v.config[rel:rel+uint64(size)]) != string(b[:size]) {
			v.stop("a write of %d bytes of %#x to its configuration at %#x, which would change it", size, val, rel)
		}
	}
}

// The common configuration's registers: offset, size.
var virtioCommonRegs = []struct{ off, size uint64 }{
	{0x00, 4}, {0x04, 4}, {0x08, 4}, {0x0c, 4}, {0x10, 2}, {0x12, 2}, {0x14, 1}, {0x15, 1},
	{0x16, 2}, {0x18, 2}, {0x1a, 2}, {0x1c, 2}, {0x1e, 2},
	{0x20, 4}, {0x24, 4}, {0x28, 4}, {0x2c, 4}, {0x30, 4}, {0x34, 4},
}

func (v *virtioPCI) commonByte(off uint64) byte {
	for _, r := range virtioCommonRegs {
		if off >= r.off && off < r.off+r.size {
			return byte(v.commonRead(r.off) >> (8 * (off - r.off)))
		}
	}
	return 0
}

// queue is the selected queue, or a stop where none is.
func (v *virtioPCI) queue() *virtqueue {
	if int(v.queueSel) >= len(v.queues) {
		v.stop("queue %d, which it does not have, is selected and used", v.queueSel)
	}
	return &v.queues[v.queueSel]
}

func (v *virtioPCI) commonRead(reg uint64) uint64 {
	half := func(x uint64, sel uint32) uint64 {
		if sel > 1 {
			return 0
		}
		return x >> (32 * sel) & 0xffffffff
	}
	selected := int(v.queueSel) < len(v.queues)
	switch reg {
	case 0x00:
		return uint64(v.deviceFeatureSel)
	case 0x04:
		return half(v.deviceFeatures, v.deviceFeatureSel)
	case 0x08:
		return uint64(v.driverSel)
	case 0x0c:
		return half(v.driverFeatures, v.driverSel)
	case 0x10:
		return uint64(v.configVector)
	case 0x12:
		return uint64(len(v.queues))
	case 0x14:
		return uint64(v.status)
	case 0x15:
		return 0
	case 0x16:
		return uint64(v.queueSel)
	case 0x18:
		if !selected {
			return 0
		}
		return uint64(v.queues[v.queueSel].size)
	case 0x1e:
		if !selected {
			return 0
		}
		return uint64(v.queueSel)
	}
	q := v.queue()
	switch reg {
	case 0x1a:
		return uint64(q.vector)
	case 0x1c:
		if q.enabled {
			return 1
		}
		return 0
	case 0x20, 0x28, 0x30:
		return [...]uint64{q.desc, q.driver, q.device}[(reg-0x20)/8] & 0xffffffff
	case 0x24, 0x2c, 0x34:
		return [...]uint64{q.desc, q.driver, q.device}[(reg-0x24)/8] >> 32
	}
	return 0
}

// commonWrite writes each register the access touches: what it holds, with the bytes written.
func (v *virtioPCI) commonWrite(off uint64, size int, val uint64) {
	end := off + uint64(size)
	for _, r := range virtioCommonRegs {
		if r.off+r.size <= off || r.off >= end {
			continue
		}
		cur := v.commonRead(r.off)
		for i := uint64(0); i < r.size; i++ {
			if at := r.off + i; at >= off && at < end {
				cur = cur&^(0xff<<(8*i)) | (val>>(8*(at-off))&0xff)<<(8*i)
			}
		}
		v.commonSet(r.off, cur)
	}
}

func (v *virtioPCI) vector(x uint64) uint16 {
	if x == virtioNoVector || x >= uint64(v.msix.vectors) {
		return virtioNoVector
	}
	return uint16(x)
}

func (v *virtioPCI) commonSet(reg, x uint64) {
	switch reg {
	case 0x00:
		v.deviceFeatureSel = uint32(x)
	case 0x08:
		v.driverSel = uint32(x)
	case 0x0c:
		if v.status&virtioFeaturesOK == 0 && v.driverSel <= 1 {
			sh := 32 * v.driverSel
			v.driverFeatures = v.driverFeatures&^(0xffffffff<<sh) | x<<sh
		}
	case 0x10:
		v.configVector = v.vector(x)
	case 0x14:
		v.setStatus(uint8(x))
	case 0x16:
		v.queueSel = uint16(x)
	case 0x04, 0x12, 0x15, 0x18, 0x1e:
	case 0x1a:
		v.queue().vector = v.vector(x)
	case 0x1c:
		if q := v.queue(); x != 0 && !q.enabled && v.status&virtioDriverOK == 0 {
			q.enabled = true
		}
	case 0x20, 0x24, 0x28, 0x2c, 0x30, 0x34:
		q := v.queue()
		if q.enabled {
			return
		}
		p := [...]*uint64{&q.desc, &q.driver, &q.device}[(reg-0x20)/8]
		if (reg-0x20)%8 == 0 {
			*p = *p&^0xffffffff | x&0xffffffff
		} else {
			*p = *p&0xffffffff | x<<32
		}
	}
}

// setStatus is device_status's write: 0 resets the device (at once here; it is done when the
// status reads 0, which the guest waits for); setting FEATURES_OK checks the features the
// driver took (a subset of the device's, VERSION_1 among them), the write dropped if not.
func (v *virtioPCI) setStatus(s uint8) {
	switch {
	case s == 0:
		v.status, v.isr = 0, 0
		for i := range v.queues {
			v.queues[i].reset()
		}
		if v.blk != nil {
			v.blk.fill()
		}
		if v.hid != nil {
			v.hid.reset()
		}
		if v.net != nil {
			v.net.fill()
		}
		if v.sound != nil {
			v.sound.reset()
		}
		return
	case s&virtioFeaturesOK != 0 && v.status&virtioFeaturesOK == 0:
		if v.driverFeatures&^v.deviceFeatures != 0 || v.driverFeatures&virtioFeatVersion1 == 0 {
			return
		}
	}
	v.status = s
	if v.hid != nil {
		v.hid.statusSet()
	}
}

// interrupt is the queue's interrupt, or the configuration's (q < 0): its MSI-X vector's
// message. The function's legacy interrupt (INTx), which the guest takes only without MSI-X,
// is not modelled.
func (v *virtioPCI) interrupt(q int) {
	if !v.msix.enabled() {
		v.stop("an interrupt is to be raised, and MSI-X is not enabled (its legacy interrupt is not modelled)")
	}
	vec := v.configVector
	if q >= 0 {
		vec = v.queues[q].vector
	}
	if vec != virtioNoVector {
		v.msix.send(int(vec))
	}
}

// needsReset is the device's answer to a request it cannot carry out: DEVICE_NEEDS_RESET and
// the configuration's interrupt.
func (v *virtioPCI) needsReset() {
	v.status |= virtioNeedsReset
	v.interrupt(-1)
}

// A descriptor's flags: another follows, the device writes it, it is a table of descriptors.
const (
	vringNext     = 1
	vringWrite    = 2
	vringIndirect = 4

	virtioFeatIndirect = 1 << 28
	virtioFeatEventIdx = 1 << 29
)

type vringBuf struct {
	addr  uint64
	len   uint32
	write bool
}

// chain is the descriptor chain from head, indirect tables followed; nil if it is malformed.
func (v *virtioPCI) chain(q *virtqueue, head uint16) []vringBuf {
	k := v.f.h.k
	var out []vringBuf
	table, size, i := q.desc, uint64(q.size), uint64(head)
	indirect := false
	for steps := 0; ; steps++ {
		if i >= size || steps > 4*int(q.size) {
			return nil
		}
		raw, err := k.dmaRead(table+16*i, 16)
		if err != nil {
			return nil
		}
		addr, n := binary.LittleEndian.Uint64(raw), binary.LittleEndian.Uint32(raw[8:])
		flags, next := binary.LittleEndian.Uint16(raw[12:]), binary.LittleEndian.Uint16(raw[14:])
		if flags&vringIndirect != 0 {
			if indirect || v.driverFeatures&virtioFeatIndirect == 0 || n%16 != 0 || n == 0 {
				return nil
			}
			table, size, i, indirect = addr, uint64(n/16), 0, true
			continue
		}
		out = append(out, vringBuf{addr, n, flags&vringWrite != 0})
		if flags&vringNext == 0 {
			return out
		}
		i = uint64(next)
	}
}

// take is the next chain the driver made available on the queue: its head and its buffers.
// ok is false when there is none; the buffers are nil when the queue cannot be read or the
// chain is malformed, for which the device needs a reset.
func (v *virtioPCI) take(q *virtqueue) (head uint16, bufs []vringBuf, ok bool) {
	k := v.f.h.k
	size := uint64(q.size)
	raw, err := k.dmaRead(q.driver, 4)
	if err != nil {
		return 0, nil, true
	}
	if q.lastAvail == binary.LittleEndian.Uint16(raw[2:]) {
		return 0, nil, false
	}
	hr, err := k.dmaRead(q.driver+4+2*(uint64(q.lastAvail)%size), 2)
	if err != nil {
		return 0, nil, true
	}
	head = binary.LittleEndian.Uint16(hr)
	q.lastAvail++
	return head, v.chain(q, head), true
}

// put gives the chain back to the driver as used, with that many bytes written to it.
func (v *virtioPCI) put(q *virtqueue, head uint16, written uint32) bool {
	k := v.f.h.k
	var used [8]byte
	binary.LittleEndian.PutUint32(used[:], uint32(head))
	binary.LittleEndian.PutUint32(used[4:], written)
	if k.dmaWrite(q.device+4+8*(uint64(q.usedIdx)%uint64(q.size)), used[:]) != nil {
		return false
	}
	q.usedIdx++
	var idx [2]byte
	binary.LittleEndian.PutUint16(idx[:], q.usedIdx)
	return k.dmaWrite(q.device+2, idx[:]) == nil
}

// signal raises the queue's interrupt for what was used since old, as the driver asked (its
// used_event, with EVENT_IDX).
func (v *virtioPCI) signal(qi int, old uint16) {
	k := v.f.h.k
	q := &v.queues[qi]
	if q.usedIdx == old {
		return
	}
	size := uint64(q.size)
	raw, err := k.dmaRead(q.driver, 4)
	if err != nil {
		return
	}
	if v.driverFeatures&virtioFeatEventIdx != 0 {
		var ae [2]byte
		binary.LittleEndian.PutUint16(ae[:], q.lastAvail)
		k.dmaWrite(q.device+4+8*size, ae[:])
		ue, err := k.dmaRead(q.driver+4+2*size, 2)
		if err != nil {
			return
		}
		event := binary.LittleEndian.Uint16(ue)
		if q.usedIdx-event-1 >= q.usedIdx-old { // vring_need_event
			return
		}
	} else if binary.LittleEndian.Uint16(raw)&1 != 0 { // VRING_AVAIL_F_NO_INTERRUPT
		return
	}
	v.interrupt(qi)
}

// notify carries out what the driver made available on the queue, each request in turn, and
// raises the queue's interrupt.
func (v *virtioPCI) notify(qi int) {
	q := &v.queues[qi]
	if !q.enabled {
		return
	}
	if v.hid != nil {
		v.hid.notified(qi)
		return
	}
	if v.net != nil {
		v.net.notified(qi)
		return
	}
	if v.sound != nil {
		v.sound.notified(qi)
		return
	}
	old := q.usedIdx
	for {
		head, bufs, ok := v.take(q)
		if !ok {
			break
		}
		if bufs == nil {
			v.needsReset()
			return
		}
		written, ok := v.blk.request(bufs)
		if !ok || !v.put(q, head, written) {
			v.needsReset()
			return
		}
	}
	v.signal(qi, old)
}

// The block device (Virtualization's VirtioBlockDeviceBase, as its AVP block device makes it
// for the auxiliary storage, storage role 2): 512-byte sectors, one queue of 256, and its
// configuration (capacity, seg_max 254, blk_size 512, one queue, and the role at 0x3c).
const (
	virtioBlkType        = 2
	virtioBlkSector      = 512
	virtioBlkSegMax      = 1 << 2
	virtioBlkRO          = 1 << 5
	virtioBlkBlkSize     = 1 << 6
	virtioBlkFlush       = 1 << 9
	virtioBlkDiscard     = 1 << 13
	virtioBlkWriteZeroes = 1 << 14
	virtioRingPacked     = 1 << 34
	virtioBlkRoleAux     = 2
	virtioBlkRoleDisk    = 1 // the Mac's own disk: its driver's AvpVirtioBlockDeviceRole, as measured on macOS 27.2
)

type virtioBlock struct {
	v       *virtioPCI
	store   *utilStore
	sectors uint64
	punch   bool // the store's file punches holes (DISCARD and WRITE_ZEROES)
	role    uint32
}

// newAuxStorage is the auxiliary storage's device on the bus.
func (h *pcieHost) newAuxStorage(store *utilStore) *virtioBlock {
	return h.newBlock("auxiliary storage", h.layout.auxDevice, virtioBlkRoleAux, store)
}

func (h *pcieHost) newBlock(name string, device int, role uint32, store *utilStore) *virtioBlock {
	v := h.newVirtioPCI(name, device, virtioBlkType, 0x018000, 1, 0x10000)
	v.f.set16(0, pciAppleVendor)
	v.f.set16(2, 0x1a00)
	b := &virtioBlock{v: v, store: store, sectors: store.size / virtioBlkSector, role: role}
	v.blk = b
	v.deviceFeatures = virtioBlkSegMax | virtioBlkBlkSize | virtioFeatIndirect | virtioFeatEventIdx | virtioFeatVersion1 | virtioRingPacked
	v.deviceFeatures |= virtioBlkFlush
	b.punch = store.file != nil && hostPunchHole(store.file, 0, 0) == nil
	if b.punch {
		v.deviceFeatures |= virtioBlkDiscard | virtioBlkWriteZeroes
	}
	v.config = make([]byte, 0x40)
	b.fill()
	return b
}

// newRestoreDisk is the machine's disk on the bus, over the restore image's system disk, which
// is written as a Mac's own disk is, its writes kept apart from the image (diskWrites). The run
// owns the image. Fetch sectors lazily and exclude any host download or decompression from
// guest time.
func (h *pcieHost) newRestoreDisk(src *io.SectionReader) *virtioBlock {
	store := &utilStore{size: uint64(src.Size())}
	store.restore = func(p []byte, at int64) (int, error) {
		return away(h.k.m.clock, func() (int, error) { return src.ReadAt(p, at) })
	}
	writes, err := openDiskWrites(h.k.m.cfg.Data, h.k.m.cfg.DataBase, store.size)
	if err != nil {
		stopf("the machine's disk: %v", err)
	}
	store.writes = writes
	return h.newBlock("disk", h.layout.diskDevice, virtioBlkRoleDisk, store)
}

// newDisk is the machine's disk on the bus, over an image the run was given (Config.Disk): the
// same device as the auxiliary storage's, in the disk's role. What the guests write to it is
// written to the image.
func (h *pcieHost) newDisk(path string) *virtioBlock {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		stopf("the machine's disk: %v", err)
	}
	attached := false
	defer func() {
		if !attached {
			f.Close()
		}
	}()
	// The image is one machine's at a time: two would each write it as if the other did not.
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		stopf("the machine's disk: %s is another run's (%v)", path, err)
	}
	st, err := f.Stat()
	if err != nil {
		stopf("the machine's disk: %v", err)
	}
	if st.Size() == 0 || st.Size()%virtioBlkSector != 0 {
		stopf("the machine's disk: %s is %d bytes, which is not a whole number of %d-byte sectors", path, st.Size(), virtioBlkSector)
	}
	store := &utilStore{file: f, size: uint64(st.Size())}
	disk := h.newBlock("disk", h.layout.diskDevice, virtioBlkRoleDisk, store)
	attached = true
	return disk
}

// fill is the device's configuration, as a reset makes it.
func (b *virtioBlock) fill() {
	c := b.v.config
	clear(c)
	binary.LittleEndian.PutUint64(c[0:], b.sectors)
	binary.LittleEndian.PutUint32(c[0xc:], virtioQueueSize-2)
	binary.LittleEndian.PutUint32(c[0x14:], virtioBlkSector)
	binary.LittleEndian.PutUint16(c[0x22:], 1)
	if b.punch {
		binary.LittleEndian.PutUint32(c[0x24:], uint32(b.sectors))
		binary.LittleEndian.PutUint32(c[0x28:], 1)
		binary.LittleEndian.PutUint32(c[0x2c:], 1)
		binary.LittleEndian.PutUint32(c[0x30:], uint32(b.sectors))
		binary.LittleEndian.PutUint32(c[0x34:], 1)
		c[0x38] = 1
	}
	binary.LittleEndian.PutUint32(c[0x3c:], b.role)
}

// request carries out one request: a 16-byte header (type, reserved, sector) the driver
// wrote, the data, and the status byte the device writes last. It gives back how much the
// device wrote, and false where the request is not one a device can carry out, which needs
// a reset.
func (b *virtioBlock) request(bufs []vringBuf) (uint32, bool) {
	k := b.v.f.h.k
	if len(bufs) < 2 || bufs[0].write || bufs[0].len < 16 {
		return 0, false
	}
	last := bufs[len(bufs)-1]
	if !last.write || last.len < 1 {
		return 0, false
	}
	hdr, err := k.dmaRead(bufs[0].addr, 16)
	if err != nil {
		return 0, false
	}
	typ, sector := binary.LittleEndian.Uint32(hdr), binary.LittleEndian.Uint64(hdr[8:])
	data := bufs[1 : len(bufs)-1]
	statusAt := last.addr + uint64(last.len) - 1
	if last.len > 1 {
		data = append(data, vringBuf{last.addr, last.len - 1, true})
	}
	negotiated := func(f uint64) bool { return b.v.driverFeatures&f != 0 }
	status, written := byte(0), uint32(1)
	switch typ {
	case 0, 1: // IN, OUT
		// Guard the byte offset before multiplying.
		if sector >= b.sectors {
			status = 1 // IOERR
			break
		}
		at := sector * virtioBlkSector
		remaining := b.store.size - at
		for _, d := range data {
			if uint64(d.len) > remaining {
				status = 1
				break
			}
			remaining -= uint64(d.len)
		}
		if status != 0 {
			break
		}
		for _, d := range data {
			// The device reads what it writes out from a buffer the driver marked as one it
			// may also write: the driver marks a buffer of both directions so (AppleVirtIO's
			// transactions), and Virtualization writes out from it (the EANs of its machines
			// hold what their drivers wrote so). Whether it reads into one it may not write is
			// not known.
			if typ == 0 && !d.write {
				b.v.stop("a read into a buffer the driver did not mark as one the device may write, whose answer is not known")
			}
			if typ == 0 {
				buf := make([]byte, d.len)
				err = b.store.readAt(buf, at)
				if err == nil {
					err = k.dmaWrite(d.addr, buf)
					written += d.len
				}
			} else {
				var buf []byte
				if buf, err = k.dmaRead(d.addr, uint64(d.len)); err == nil {
					err = b.store.writeAt(buf, at)
				}
			}
			if err != nil {
				status = 1
				break
			}
			at += uint64(d.len)
		}
	case 4, 0x10000: // FLUSH, and a barrier (Apple's, what DKIOCSYNCHRONIZE with its barrier sends)
		// limit(unmeasured): a barrier, which the disk's driver sends where a Mac's virtual disk says it has them (IOStorageFeatures Barrier, measured on macOS 27.2), is carried out as a flush, which keeps it in order with the requests before it; what Virtualization does with one was not measured.
		if !negotiated(virtioBlkFlush) || typ == 0x10000 && len(data) != 0 {
			return 0, false
		}
		if b.store.sync() != nil {
			status = 1
		}
	case 0xb, 0xd: // DISCARD, WRITE_ZEROES: holes punched in the store's file
		if !b.punch || !negotiated(map[uint32]uint64{0xb: virtioBlkDiscard, 0xd: virtioBlkWriteZeroes}[typ]) {
			return 0, false
		}
		for _, d := range data {
			raw, err := k.dmaRead(d.addr, uint64(d.len))
			if err != nil || d.write || len(raw)%16 != 0 {
				return 0, false
			}
			for i := 0; i < len(raw) && status == 0; i += 16 {
				first, n := binary.LittleEndian.Uint64(raw[i:]), uint64(binary.LittleEndian.Uint32(raw[i+8:]))
				if first+n > b.sectors || first+n < first {
					status = 1
				} else if err := hostPunchHole(b.store.file, int64(b.store.head+first*virtioBlkSector), int64(n*virtioBlkSector)); err != nil {
					status = 1
					if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) {
						status = 2
					}
				}
			}
		}
	case 8, 0x100, 0x101:
		b.v.stop("a request of type %#x (GET_ID or an extended one), whose answer for the auxiliary storage is not known", typ)
	default:
		if typ&0x10000 != 0 {
			b.v.stop("a request of type %#x, with the barrier flag, whose answer is not known", typ)
		}
		status = 2 // UNSUPP
	}
	if err := k.dmaWrite(statusAt, []byte{status}); err != nil {
		return 0, false
	}
	return written, true
}

// attachPCIe gives the kexts the bus, its MSI frame, and the auxiliary storage on it.
func (k *kextHost) attachPCIe(model string, store *utilStore) {
	layout, ok := avpPCIeAt[model]
	if !ok || k.gic == nil {
		return
	}
	h := newPCIeHost(k, layout)
	h.newPCIFunction("host bridge", 0, pciAppleVendor, pciHostBridgeDevice, 0, 0x060000)
	h.newAuxStorage(store)
	if src := k.m.cfg.RestoreDisk; src != nil {
		h.disk = h.newRestoreDisk(src)
	} else if path := k.m.cfg.Disk; path != "" {
		h.disk = h.newDisk(path)
	}
	h.hid = h.newHIDBridge()
	h.sound = h.newSoundDevice()
	if k.m.cfg.Network {
		// The VM's network card, of the address kept with the machine's identity, or one made
		// up for the run, as Virtualization makes one for a configuration that names none.
		mac := newLocalMAC()
		if id := k.m.cfg.Identity; id != nil && id.CardMAC != nil {
			mac = id.CardMAC
		}
		h.net = h.newNetworkCard(mac)
	}
	k.pcie = h
	k.devices = append(k.devices,
		kextDeviceRange{name: "PCIe configuration space", base: layout.ecam, size: layout.ecamSize, dev: pcieECAM{h}},
		kextDeviceRange{name: "PCIe memory", base: layout.mem32, size: layout.mem32Size, dev: pcieMemory{h}},
		kextDeviceRange{name: "GIC MSI frame", base: k.gic.msiFrame, size: gicMSIFrameLen, dev: gicMSIFrame{k.gic, k.gic.msiFrame}})
}
