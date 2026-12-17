package emulator

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The machine's clocks of the day: the virtual platform's own (avp,rtc), which
// AppleVirtualPlatformRTC drives, and an ARM PL031 (ARM,pl031), which ApplePL031RTC drives. Each
// is where the device tree's node for it says, and each tells the time of day the guests are
// told (clock.wall), so that what the drivers read agrees with gettimeofday, over a snapshot too.
//
// What each register does is Virtualization's (macOS 27.2), read from its VM service's
// VzCore::Hardware::AvpRtc and Pl031Rtc (and, for the PL031, ARM's PrimeCell RTC reference,
// DDI 0224); which registers the drivers use was read from them (macOS 27.2.1). A register the
// drivers were not seen to use stops the run, named.
//
// limit(divergence): the virtual platform's clock raises no interrupt: Virtualization's raises its status bits when the host sleeps or wakes, which this host is not seen to do
// limit(unmeasured): what the virtual platform's clock's control register reads, zero here, was not found in the host, which keeps what it was given at its start and takes no write, nor read of a virtual Mac
// limit(unmeasured): a VirtualMac2,1's tree here has an ARM,pl031 node, which a virtual Mac's (macOS 27.2, made by tart) does not; whether Virtualization leaves it in for some configuration was not found

// avpRTC is the virtual platform's clock: 64-bit registers, read and written whole.
type avpRTC struct {
	k    *kextHost
	mask uint64 // the interrupts it may raise (bits 0-2)
}

const (
	avpRTCTime    = 0x00 // the time of day, in microseconds since 1970, and the host's offset to it
	avpRTCZero    = 0x08 // reads as zero, and takes nothing
	avpRTCLoad    = 0x10 // what the host's offset was last set by
	avpRTCControl = 0x18 // reads as what the host was given at its start (zero); the host takes no write
	avpRTCMask    = 0x20 // the interrupts it may raise
	avpRTCStatus  = 0x28 // those it has raised
	avpRTCMasked  = 0x30 // those it has raised and may
	avpRTCClear   = 0x38 // a write clears those of its bits that are raised
	avpRTCVersion = 0x40 // 0xf001
)

func (d *avpRTC) unhandled(what string, off uint64, size int) {
	stopKind(StopUnimplemented, "kext the virtual platform's clock: a %s of %d bytes of register %#x, which the host does not handle\n%s", what, size, off, d.k.backtrace())
}

func (d *avpRTC) read(off uint64, size int) uint64 {
	if size != 8 {
		d.unhandled("read", off, size)
	}
	switch off {
	case avpRTCTime:
		return uint64(d.k.m.clock.wall().UnixMicro())
	case avpRTCZero, avpRTCLoad, avpRTCControl, avpRTCStatus, avpRTCMasked:
		// Nothing loads the host's offset (see write), and the status is never raised.
		return 0
	case avpRTCMask:
		return d.mask
	case avpRTCVersion:
		return 0xf001
	}
	d.unhandled("read", off, size)
	return 0
}

func (d *avpRTC) write(off uint64, size int, v uint64) {
	if size != 8 {
		d.unhandled("write", off, size)
	}
	switch off {
	case avpRTCZero, avpRTCControl, avpRTCClear:
		// The host takes nothing at the first two, and nothing is raised to be cleared.
	case avpRTCMask:
		d.mask = v & 7
	default:
		// A load moves the host's offset, and with it the time the clock tells away from the
		// machine's, which nothing here sets (settimeofday): the drivers were not seen to load it.
		d.unhandled("write", off, size)
	}
}

// pl031 is an ARM PrimeCell RTC: 32-bit registers.
type pl031 struct {
	k         *kextHost
	control   uint32 // RTCCR: bit 0 starts it
	interrupt uint32 // RTCIMSC: bit 0 lets it raise its interrupt
}

const (
	pl031Data      = 0x000 // RTCDR: the time of day in seconds, the host's offset added
	pl031Load      = 0x008 // RTCLR: what the host's offset was last set by
	pl031Control   = 0x00c // RTCCR
	pl031Interrupt = 0x010 // RTCIMSC
)

func (d *pl031) unhandled(what string, off uint64, size int) {
	stopKind(StopUnimplemented, "kext the PL031 clock: a %s of %d bytes of register %#x, which the host does not handle\n%s", what, size, off, d.k.backtrace())
}

func (d *pl031) read(off uint64, size int) uint64 {
	if size != 4 {
		d.unhandled("read", off, size)
	}
	switch off {
	case pl031Data:
		return uint64(uint32(d.k.m.clock.wall().Unix()))
	case pl031Load:
		return 0 // nothing loads it (see write)
	case pl031Control:
		return uint64(d.control)
	case pl031Interrupt:
		return uint64(d.interrupt)
	}
	d.unhandled("read", off, size)
	return 0
}

func (d *pl031) write(off uint64, size int, v uint64) {
	if size != 4 {
		d.unhandled("write", off, size)
	}
	switch off {
	case pl031Control:
		d.control = uint32(v)
	case pl031Interrupt:
		d.interrupt = uint32(v) & 1
	default:
		// A load (setGMTTimeOfDay) sets the clock's time away from the machine's, which nothing
		// here sets (settimeofday).
		d.unhandled("write", off, size)
	}
}

// attachRTCs gives the kexts the clocks the device tree has, where it has them.
func (k *kextHost) attachRTCs() {
	device := k.m.device()
	if device == nil {
		return
	}
	for _, c := range []struct {
		compatible, name string
		dev              func() kextDevice
	}{
		{"avp,rtc", "the virtual platform's clock", func() kextDevice { return &avpRTC{k: k} }},
		{"ARM,pl031", "the PL031 clock", func() kextDevice { return &pl031{k: k} }},
	} {
		for _, node := range dtCompatible(device, c.compatible) {
			base, size, err := dtRegister(node, 0)
			if err != nil {
				stopKind(StopUnimplemented, "kext %s: %v", c.name, err)
			}
			k.devices = append(k.devices, kextDeviceRange{name: c.name, base: base, size: size, dev: c.dev()})
		}
	}
}

// dtCompatible is the nodes under e whose compatible names c.
func dtCompatible(e *ioEntry, c string) []*ioEntry {
	var found []*ioEntry
	for _, child := range e.children {
		if raw, ok := property(child.loaded, "compatible"); ok && slices.Contains(strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00"), c) {
			found = append(found, child)
		}
		found = append(found, dtCompatible(child, c)...)
	}
	return found
}

// dtCells is how many cells the addresses and sizes of a node's children take: its
// #address-cells and #size-cells, 2 and 1 where it has none (xnu's IODTGetCellCounts).
func dtCells(e *ioEntry) (addr, size int) {
	addr, size = 2, 1
	if raw, ok := property(e.loaded, "#address-cells"); ok && len(raw) >= 4 {
		addr = int(le.Uint32(raw))
	}
	if raw, ok := property(e.loaded, "#size-cells"); ok && len(raw) >= 4 {
		size = int(le.Uint32(raw))
	}
	return addr, size
}

// dtCellsValue is the number cells hold, of one or two cells, as xnu's CellsValue reads it on
// arm64: the last cell the high half.
func dtCellsValue(cells []byte) (uint64, error) {
	switch len(cells) {
	case 4:
		return uint64(le.Uint32(cells)), nil
	case 8:
		return uint64(le.Uint32(cells[4:]))<<32 | uint64(le.Uint32(cells)), nil
	}
	return 0, fmt.Errorf("a number of %d cells", len(cells)/4)
}

// dtRegister is the physical range of a node's i-th reg entry, as xnu's IODTResolveAddressCell
// finds it: its address in the cells its parent says, moved by the ranges of each ancestor from
// its parent up until one has none. A range is taken that holds the whole entry.
func dtRegister(node *ioEntry, i int) (base, size uint64, err error) {
	parent := node.parent
	if parent == nil {
		return 0, 0, fmt.Errorf("%s has no parent to say its reg's cells", node.name)
	}
	ac, sc := dtCells(parent)
	reg, _ := property(node.loaded, "reg")
	entry := (ac + sc) * 4
	if len(reg) < entry*(i+1) {
		return 0, 0, fmt.Errorf("%s has no reg entry %d", node.name, i)
	}
	cells := reg[entry*i : entry*(i+1)]
	if base, err = dtCellsValue(cells[:ac*4]); err == nil {
		size, err = dtCellsValue(cells[ac*4:])
	}
	if err != nil {
		return 0, 0, fmt.Errorf("%s's reg: %v", node.name, err)
	}
	for at := parent; at.parent != nil && !at.parent.root; at = at.parent {
		ranges, ok := property(at.loaded, "ranges")
		if !ok {
			return base, size, nil
		}
		pac, psc := dtCells(at.parent)
		// Empty ranges are the same addresses as its parent's.
		if len(ranges) != 0 {
			if pac != ac {
				return 0, 0, fmt.Errorf("%s's ranges map %d cells to %d", at.name, ac, pac)
			}
			one := (ac + pac + sc) * 4
			found := false
			for r := 0; r+one <= len(ranges); r += one {
				child, err1 := dtCellsValue(ranges[r : r+ac*4])
				to, err2 := dtCellsValue(ranges[r+ac*4 : r+(ac+pac)*4])
				n, err3 := dtCellsValue(ranges[r+(ac+pac)*4 : r+one])
				if err1 != nil || err2 != nil || err3 != nil {
					return 0, 0, fmt.Errorf("%s's ranges: %v", at.name, errors.Join(err1, err2, err3))
				}
				if base >= child && base-child < n && size <= n-(base-child) {
					base, found = base-child+to, true
					break
				}
			}
			if !found {
				return 0, 0, fmt.Errorf("%s's ranges hold none of %s's reg at %#x", at.name, node.name, base)
			}
		}
		ac, sc = pac, psc
	}
	return base, size, nil
}
