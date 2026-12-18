package emulator

import (
	"crypto/rand"
	"encoding/binary"
)

// A virtual Mac's network card (Virtualization's VirtioNetworkDevice): a virtio network device at 0:1:0 (pci1af4,1041,
// subsystem 1af4:0041, revision 1, class 020000, a 64 KiB BAR and an MSI-X BAR of 64 bytes with
// three vectors, as measured in a VM on macOS 27.2), which AppleVirtIOPCITransport and
// AppleVirtIONetwork drive. Its queue 0 carries what the network sends the machine, queue 1 what
// the machine sends, each frame after a virtio_net_hdr (12 bytes, VERSION_1's).
//
// What it offers and how it is configured is read from Virtualization's code (macOS 27.3): the
// transport's features (indirect descriptors, the event index, VERSION_1 and packed rings), its
// address (MAC), the link's state (STATUS) and the largest frame its network takes (MTU), with
// the offloads its network's side can do; two queues and no control queue; and a configuration
// of 17 bytes, the address, the link up, one pair of queues and the MTU, the speed and duplex
// left zero.
//
// No machine is given the card yet: with it, configd has IONetworkStack attach its interface
// (en0) through the KPI beneath the driver (kext_mbuf.go, kext_ifnet.go), and then configures
// en0 through the machine's own network layer, which has no interface but the loopback and the
// host's (interfaces.go; see limits.md).
//
// limit(unmeasured): the offloads Virtualization's network offers depend on what it is attached
// to, which was not read; none is offered, as this network's side does none (the measured VM's
// en0 says RXCSUM, TXCSUM, TSO4 and TSO6, which this one does not).
const (
	virtioNetType       = 1
	virtioNetDevice     = 1 // its device number on bus 0
	virtioNetRX         = 0
	virtioNetTX         = 1
	virtioNetFeatMTU    = 1 << 3
	virtioNetFeatMAC    = 1 << 5
	virtioNetFeatStatus = 1 << 16
	virtioNetHdrLen     = 12
	virtioNetMTU        = 1500 // the VM measured: its network's, given to the device
	virtioNetConfigLen  = 17
)

type virtioNet struct {
	v   *virtioPCI
	mac []byte
}

// newNetworkCard is the network card on the bus, of that address.
func (h *pcieHost) newNetworkCard(mac []byte) *virtioNet {
	v := h.newVirtioPCI("network card", virtioNetDevice, virtioNetType, 0x020000, 2, 0x10000)
	v.deviceFeatures = virtioNetFeatMAC | virtioNetFeatStatus | virtioNetFeatMTU | virtioFeatIndirect | virtioFeatEventIdx | virtioFeatVersion1 | virtioRingPacked
	n := &virtioNet{v: v, mac: mac}
	v.net = n
	v.config = make([]byte, virtioNetConfigLen)
	n.fill()
	return n
}

// fill is the device's configuration, as a reset makes it: the address, the link up, one pair
// of queues, the MTU.
func (n *virtioNet) fill() {
	c := n.v.config
	clear(c)
	copy(c, n.mac)
	binary.LittleEndian.PutUint16(c[6:], 1)
	binary.LittleEndian.PutUint16(c[8:], 1)
	binary.LittleEndian.PutUint16(c[10:], virtioNetMTU)
}

// notified is the driver's notification of a queue: buffers for frames to come (the network's
// side sends none yet), or frames to send.
func (n *virtioNet) notified(qi int) {
	if qi != virtioNetTX {
		return
	}
	v := n.v
	q := &v.queues[qi]
	if _, bufs, ok := v.take(q); ok {
		frame := n.frame(bufs)
		v.stop("the machine sends a frame of %d bytes (%x...), and the network's side of the wire is not modelled", len(frame), frame[:min(len(frame), 64)])
	}
}

// frame is what the driver gave to send: the frame after its virtio_net_hdr.
func (n *virtioNet) frame(bufs []vringBuf) []byte {
	var out []byte
	for _, b := range bufs {
		if b.write {
			continue
		}
		raw, err := n.v.f.h.k.dmaRead(b.addr, uint64(b.len))
		if err != nil {
			return nil
		}
		out = append(out, raw...)
	}
	if len(out) < virtioNetHdrLen {
		return nil
	}
	return out[virtioNetHdrLen:]
}

// newLocalMAC is an address made up as Virtualization makes one for a machine's card
// (VZMACAddress's randomLocallyAdministeredAddress): one host's, locally administered.
func newLocalMAC() []byte {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		stopf("the network card's address: %v", err)
	}
	b[0] = b[0]&^1 | 2
	return b
}
