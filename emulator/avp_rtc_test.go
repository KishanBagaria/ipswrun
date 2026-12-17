package emulator

import (
	"fmt"
	"testing"
	"time"
)

// The clocks are where the device tree says, through arm-io's ranges, and tell the machine's
// time of day.
// clockTree is a device tree with the two clocks under arm-io, whose ranges move them up
// 0x10000000: the virtual platform's at 0x30240000 and the PL031 at 0x20050000.
func clockTree() (root, device, rtc *ioEntry) {
	cells := func(n uint32) ioProperty { return ioProperty{value: le32(n)} }
	named := func(p ioProperty, name string) ioProperty { p.name = name; return p }
	root = &ioEntry{name: "Root", root: true}
	device = &ioEntry{name: "device-tree", parent: root, loaded: []ioProperty{named(cells(2), "#address-cells"), named(cells(2), "#size-cells")}}
	io := &ioEntry{name: "arm-io", parent: device, loaded: []ioProperty{
		named(cells(2), "#address-cells"), named(cells(2), "#size-cells"),
		{name: "ranges", value: le64(0, 0x10000000, 0x70000000)},
	}}
	rtc = &ioEntry{name: "avp-rtc", parent: io, loaded: []ioProperty{
		{name: "compatible", value: []byte("avp,rtc\x00")},
		{name: "reg", value: le64(0x20240000, 0x1000)},
	}}
	pl := &ioEntry{name: "pl031-rtc", parent: io, loaded: []ioProperty{
		{name: "compatible", value: []byte("ARM,pl031\x00")},
		{name: "reg", value: le64(0x10050000, 0x1000)},
	}}
	root.children, device.children, io.children = []*ioEntry{device}, []*ioEntry{io}, []*ioEntry{rtc, pl}
	return root, device, rtc
}

// clockAt is where the device tree puts the clock of a compatible name.
func clockAt(device *ioEntry, compatible string) (uint64, error) {
	found := dtCompatible(device, compatible)
	if len(found) != 1 {
		return 0, fmt.Errorf("%s: %d nodes", compatible, len(found))
	}
	base, size, err := dtRegister(found[0], 0)
	if err == nil && size != 0x1000 {
		err = fmt.Errorf("%s is %#x long", compatible, size)
	}
	return base, err
}

func TestRTCs(t *testing.T) {
	_, device, rtc := clockTree()
	for _, c := range []struct {
		compatible string
		base       uint64
	}{{"avp,rtc", 0x30240000}, {"ARM,pl031", 0x20050000}} {
		if base, err := clockAt(device, c.compatible); err != nil || base != c.base {
			t.Errorf("%s at %#x: %v", c.compatible, base, err)
		}
	}
	rtc.loaded[1].value = le64(0x80000000, 0x1000)
	if _, _, err := dtRegister(rtc, 0); err == nil {
		t.Error("a reg outside arm-io's ranges was taken")
	}

	c := &clock{boot: time.Now().Add(-time.Hour)}
	c.lost = 24 * time.Hour // the time of day moved on, as the host being away moves it
	k := &kextHost{m: &Machine{clock: c}}
	avp, arm := &avpRTC{k: k}, &pl031{k: k}
	before := c.wall()
	us, s := avp.read(avpRTCTime, 8), arm.read(pl031Data, 4)
	after := c.wall()
	if us < uint64(before.UnixMicro()) || us > uint64(after.UnixMicro()) {
		t.Errorf("the virtual platform's clock says %d µs, the machine's %d", us, before.UnixMicro())
	}
	if s < uint64(before.Unix()) || s > uint64(after.Unix()) {
		t.Errorf("the PL031 says %d s, the machine's %d", s, before.Unix())
	}
	if avp.read(avpRTCVersion, 8) != 0xf001 {
		t.Error("version")
	}
	avp.write(avpRTCMask, 8, 0xff)
	arm.write(pl031Control, 4, 1)
	arm.write(pl031Interrupt, 4, 3)
	if avp.read(avpRTCMask, 8) != 7 || arm.read(pl031Control, 4) != 1 || arm.read(pl031Interrupt, 4) != 1 {
		t.Error("the registers the drivers set do not read back as the hosts keep them")
	}
}
