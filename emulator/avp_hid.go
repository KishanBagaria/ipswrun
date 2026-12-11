package emulator

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// A virtual Mac's keyboard and trackpad (Virtualization's AvpHidBridgeDevice): a virtio device
// (pci106b,1a04 at 0:18:0, as measured on macOS 27.2) that AppleVirtualPlatformHIDBridge
// drives. Its queue 0 carries the device's events, each into a buffer the driver posted, and
// its queue 1 the driver's commands.
//
// An event is the service's index, the event's kind and its body. A service's attachment
// (kind 1) is its vendor and product (16 bits each), its usage page and usage (32 bits each)
// and its properties, serialized as IOCFSerialize serializes them; an event of the service's
// (kind 2) is an IOHIDEvent's bytes (IOHIDEventCreateData), which the guest's
// AppleVirtualPlatformHIDBridge daemon hands to the HID event system. This is read from the
// driver's code (macOS 27.2) and from the device's in Virtualization (macOS 27.2).
//
// limit(unmeasured): the features the device offers and where its capabilities lie in its
// BAR are not measured; it offers what the storage devices' transport does, and has no
// configuration of its own, as its driver reads none.
const (
	avpHIDDevice   = 0x1a04
	avpHIDEvents   = 0 // the queue of the device's events
	avpHIDCommands = 1 // the queue of the driver's commands

	avpHIDAttached = 1 // an event: the service is there
	avpHIDEvent    = 2 // an event: an IOHIDEvent of the service's

	avpHIDSetProperties = 1 // a command: the service's properties are set
	avpHIDCopyEvent     = 2 // a command: the service's event matching a description

	avpHIDKeyboard = 0 // the keyboard's index among the services
	avpHIDTrackpad = 1 // the trackpad's
)

type virtioHID struct {
	v        *virtioPCI
	attached bool     // the services' attachments were queued, since the driver said it was ready
	pending  [][]byte // events the driver has posted no buffer for yet
}

// avpHIDService is a service as its attachment describes it.
type avpHIDService struct {
	vendor, product  uint16
	usagePage, usage uint32
	properties       string // IOCFSerialize's XML
}

// The services of a Mac's keyboard and trackpad (Virtualization's AvpHidKeyboard and
// AvpHidTrackpad, read from its code and seen in the guest's registry, macOS 27.2).
//
// limit(diverge): the properties are serialized in this order and without the ID attributes
// IOCFSerialize gives repeated objects; the dictionary the driver reads is the same.
var avpHIDServices = []avpHIDService{
	avpHIDKeyboard: {0x5ac, 1, 1, 6, "<dict>" +
		"<key>Manufacturer</key><string>Apple Inc.</string>" +
		"<key>Product</key><string>Virtual Keyboard</string>" +
		`<key>HIDKeyboardSupportedModifiers</key><integer size="32">0x19e20ff</integer>` +
		"<key>SupportsGlobeKey</key><true/>" +
		"</dict>"},
	avpHIDTrackpad: {0x5ac, 2, 1, 2, "<dict>" +
		"<key>Manufacturer</key><string>Apple Inc.</string>" +
		"<key>Product</key><string>Virtual Trackpad</string>" +
		`<key>HIDScrollResolution</key><integer size="32">0x1900000</integer>` +
		"<key>HIDSupportsScrollAcceleration</key><false/>" +
		"<key>DeviceUsagePairs</key><array>" +
		`<dict><key>DeviceUsagePage</key><integer size="32">0x1</integer><key>DeviceUsage</key><integer size="32">0x2</integer></dict>` +
		`<dict><key>DeviceUsagePage</key><integer size="32">0x1</integer><key>DeviceUsage</key><integer size="32">0x1</integer></dict>` +
		"</array>" +
		"</dict>"},
}

// newHIDBridge is the keyboard and trackpad's device on the bus.
func (h *pcieHost) newHIDBridge() *virtioHID {
	v := h.newVirtioPCI("keyboard and trackpad", h.layout.hidDevice, 0, 0, 2, 0x8000)
	v.f.set16(0, pciAppleVendor)
	v.f.set16(2, avpHIDDevice)
	v.f.set16(0x2c, pciAppleVendor)
	v.f.set16(0x2e, avpHIDDevice)
	v.deviceFeatures = virtioFeatIndirect | virtioFeatEventIdx | virtioFeatVersion1 | virtioRingPacked
	d := &virtioHID{v: v}
	v.hid = d
	return d
}

// reset is the device's reset: nothing is attached and nothing waits.
func (d *virtioHID) reset() { d.attached, d.pending = false, nil }

// statusSet is the driver's change of the device's status: once the driver is ready, the
// services are attached.
func (d *virtioHID) statusSet() {
	if d.v.status&virtioDriverOK == 0 || d.attached {
		return
	}
	d.attached = true
	for i, s := range avpHIDServices {
		d.pending = append(d.pending, s.attachment(i))
	}
	d.deliver()
}

// attachment is the event that the service is there, at that index.
func (s avpHIDService) attachment(index int) []byte {
	msg := []byte{byte(index), avpHIDAttached}
	msg = binary.LittleEndian.AppendUint16(msg, s.vendor)
	msg = binary.LittleEndian.AppendUint16(msg, s.product)
	msg = binary.LittleEndian.AppendUint32(msg, s.usagePage)
	msg = binary.LittleEndian.AppendUint32(msg, s.usage)
	return append(append(msg, s.properties...), 0)
}

// avpHIDPendingMost is how many events wait for the driver's buffers at most.
const avpHIDPendingMost = 4096

// send is an IOHIDEvent of the service's, for the guest.
func (d *virtioHID) send(service int, event []byte) {
	if !d.attached {
		return // no driver is there to take it, as on a Mac whose system has not started
	}
	if len(d.pending) >= avpHIDPendingMost {
		return // the driver is not taking them: what is done now is lost, as at a machine that is stuck
	}
	d.pending = append(d.pending, append([]byte{byte(service), avpHIDEvent}, event...))
	d.deliver()
}

// deliver writes the waiting events into the buffers the driver has posted, one each.
func (d *virtioHID) deliver() {
	v := d.v
	q := &v.queues[avpHIDEvents]
	if !q.enabled || v.status&virtioDriverOK == 0 {
		return
	}
	old := q.usedIdx
	for len(d.pending) != 0 {
		head, bufs, ok := v.take(q)
		if !ok {
			break
		}
		msg := d.pending[0]
		d.pending = d.pending[1:]
		rest := msg
		for _, b := range bufs {
			if !b.write {
				bufs = nil
				break
			}
			n := min(len(rest), int(b.len))
			if n != 0 && v.f.h.k.dmaWrite(b.addr, rest[:n]) != nil {
				bufs = nil
				break
			}
			rest = rest[n:]
		}
		if bufs == nil || len(rest) != 0 || !v.put(q, head, uint32(len(msg))) {
			v.needsReset()
			return
		}
	}
	v.signal(avpHIDEvents, old)
}

// notified is the driver's notification of a queue: buffers for events, or commands.
func (d *virtioHID) notified(qi int) {
	v := d.v
	if qi == avpHIDEvents {
		d.deliver()
		return
	}
	q := &v.queues[qi]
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
		written, ok := d.command(bufs)
		if !ok || !v.put(q, head, written) {
			v.needsReset()
			return
		}
	}
	v.signal(qi, old)
}

// command carries out a command of the driver's: the service's index, the command and its
// body, in what the driver wrote.
func (d *virtioHID) command(bufs []vringBuf) (uint32, bool) {
	k := d.v.f.h.k
	var in []byte
	for _, b := range bufs {
		if b.write {
			continue
		}
		raw, err := k.dmaRead(b.addr, uint64(b.len))
		if err != nil {
			return 0, false
		}
		in = append(in, raw...)
	}
	if len(in) < 2 || int(in[0]) >= len(avpHIDServices) {
		return 0, false
	}
	switch in[1] {
	case avpHIDSetProperties:
		// The guest's HID event system tells the service of properties (the LEDs, the keyboard's
		// layout): there is no keyboard of the host's to show them.
		// limit(diverge): the properties a guest sets on its keyboard or trackpad are not kept.
		return 0, true
	}
	d.v.stop("command %d for service %d (%s), which is not modelled", in[1], in[0], strings.ToValidUTF8(fmt.Sprintf("%.64q", in[2:]), "?"))
	return 0, false
}
