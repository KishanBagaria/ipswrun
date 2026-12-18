package emulator

import (
	"fmt"
	"slices"
	"time"
)

// The kernel's network interfaces (ifnet_t), as a network driver sees them through the BSD KPI
// (kpi_interface.h): the driver allocates its interface with what it is (ifnet_allocate_extended),
// attaches it (ifnet_attach), says what it can do and how its link is, takes what is to be sent
// from the interface's queue when told to start (ifnet_start, ifnet_dequeue) and gives it what
// it receives (ifnet_input_extended). An interface is opaque to the driver, so one here is the
// host's: the network layer above it is the host's own (interfaces.go, sockets.go), not the
// kernel's, whose interfaces cannot be made here (dlil's zones, threads and class queues being
// the kernel's, which only a booted kernel has).
//
// An interface is an address nothing is mapped at, so a kernel function given one that is not
// answered here faults on it and is named. What each call does is xnu's (bsd/net/kpi_interface.c
// and dlil.c, a release behind).
//
// limit(divergence): an interface is numbered after the loopback, the interfaces a Mac's kernel makes of itself at start (gif0, stf0 and the like) not being there, where a virtual Mac's card is the interface 5
// limit(divergence): the kernel's netif and flowswitch (Skywalk) are not put on an interface, so ifconfig -v shows neither

const kextIfnetBase uint64 = 0x0000_0054_0000_0000

const (
	ifnetInitVersion = 2          // IFNET_INIT_CURRENT_VERSION
	ifnetInitLen     = 0x158      // sizeof(struct ifnet_init_eparams)
	ifnetInitLegacy  = 0x1        // IFNET_INIT_LEGACY
	ifnetInitPoll    = 0x2        // IFNET_INIT_INPUT_POLL
	ifnetInitNative  = 0x80000000 // IFNET_INIT_SKYWALK_NATIVE
	ifcapValid       = 0xffff     // IFCAP_VALID (IFCAP_RXCSUM .. IFCAP_LRO_NUM_SEG)
	ifefTXStart      = 0x00000080 // IFEF_TXSTART

	eJUSTRETURN = 0xFFFFFFFE // -2, as 32 bits

	iffUp        = 0x1
	iffBroadcast = 0x2
	iffRunning   = 0x40
	iffMulticast = 0x8000
)

type kextIfnet struct {
	name     string
	unit     uint32
	family   uint32
	subtype  uint32 // if_subfamily
	typ      uint8
	flags    uint16
	eflags   uint32
	mtu      uint32
	hdrlen   uint8
	addrlen  uint8
	lladdr   []byte
	softc    uint64
	start    uint64 // the driver's start, told there is something to send
	output   uint64 // a legacy driver's output, given each packet
	ioctl    uint64
	event    uint64
	detach   uint64
	broadcst []byte
	caps     uint32 // if_capabilities
	capsOn   uint32 // if_capenable
	offload  uint32 // if_hwassist
	baudrate uint64
	outBW    [2]uint64 // effective and most, of what it sends
	inBW     [2]uint64
	quality  int32
	wake     uint32
	rcvqMax  uint32
	sndq     []uint64 // what waits to be sent, packets' first mbufs
	dlt      uint32   // the link type bpf sees it as (bpfattach), 0 for none
	attached bool
	index    uint32 // if_index, once attached

	// What the network layer above it keeps (cardnet.go).
	metric    uint32          // if_metric
	protocols map[uint32]bool // the families attached to it (proto_plumb)
	promisc   int             // how many ask for promiscuous mode (bpf.go)
	// generation is if_generation, counted up as the kernel tells of a change to it
	// (dlil_post_complete_msg), which NECP gives its clients.
	generation uint32
	signatures map[byte][]byte // the network it is on by family, as root said (SIOCSIFNETSIGNATURE)
	in4        []cardAddr4     // its addresses of the Internet
	in6        []cardAddr6     // its addresses of the newer domain (cardnet6.go)
	addrSeq    int             // how many addresses it has been given, which orders them
	groups     []*cardGroup    // the multicast groups it listens to, the last joined first
	changed    time.Time       // when it last changed (if_lastchange), by the time of day
}

func (k *kextHost) ifnetAt(at uint64, call string) *kextIfnet {
	i := k.ifnets[at]
	if i == nil {
		stopKind(StopUnimplemented, "kext %s of %#x, which is not an interface the host made\n%s", call, at, k.backtrace())
	}
	return i
}

// kpiIfnetAllocateExtended is ifnet_allocate_extended(init, &ifp): an interface of what init
// says, checked as the kernel checks it.
func kpiIfnetAllocateExtended(k *kextHost) {
	p, out := k.x(0), k.x(1)
	in := k.read(p, ifnetInitLen)
	u32 := func(o int) uint32 { return le.Uint32(in[o:]) }
	u64 := func(o int) uint64 { return le.Uint64(in[o:]) }
	ver, n, flags := u32(0), u32(4), u32(8)
	name := ""
	if at := u64(0x20); at != 0 {
		name = k.cstr(at)
	}
	unit, family, typ := u32(0x28), u32(0x2c), u32(0x30)
	output, start, poll, pollCtl := u64(0x38), u64(0x48), u64(0x90), u64(0x98)
	einval := func() { k.setX(0, eINVAL) }
	switch {
	case ver != ifnetInitVersion || n < ifnetInitLen:
		einval()
		return
	case family == 0 || u64(0x20) == 0 || len(name) >= 16 || typ&0xFFFFFF00 != 0 || typ == 0:
		einval()
		return
	case le.Uint16(in[0x144:])&7 != 0: // tx_headroom
		einval()
		return
	case flags&ifnetInitNative != 0:
		stopKind(StopUnimplemented, "kext ifnet_allocate_extended of a native Skywalk interface (%s%d), which is not modelled\n%s", name, unit, k.backtrace())
	case flags&ifnetInitLegacy != 0 && (output == 0 || flags&ifnetInitPoll != 0):
		einval()
		return
	case flags&ifnetInitLegacy == 0 && (start == 0 || flags&ifnetInitPoll != 0 && (poll == 0 || pollCtl == 0)):
		einval()
		return
	case unit > 0x7FFF:
		einval()
		return
	}
	if flags&ifnetInitPoll != 0 {
		stopKind(StopUnimplemented, "kext ifnet_allocate_extended of an interface that is polled for what it receives (%s%d), which is not modelled\n%s", name, unit, k.backtrace())
	}
	i := &kextIfnet{name: name, unit: unit, family: family, typ: uint8(typ), subtype: u32(0x140),
		softc: u64(0x100), ioctl: u64(0x108), detach: u64(0x118), event: u64(0x120),
		outBW: [2]uint64{u64(0x60), u64(0x68)}, inBW: [2]uint64{u64(0xa8), u64(0xb0)}}
	if flags&ifnetInitLegacy != 0 {
		i.output = output
	} else {
		i.start = start
		i.eflags |= ifefTXStart
	}
	if b := u64(0x128); b != 0 {
		i.broadcst = k.read(b, uint64(u32(0x130)))
	}
	i.settleBandwidths()
	if k.ifnets == nil {
		k.ifnets = map[uint64]*kextIfnet{}
	}
	at := kextIfnetBase + uint64(len(k.ifnets)+1)<<12
	k.ifnets[at] = i
	k.write(out, le64(at))
	k.setX(0, 0)
}

// settleBandwidths is what the kernel makes of the bandwidths it is told: the most no less than
// the effective, an effective of none the most, one direction's none the other's, and the
// baud rate the larger most, in 32 bits.
func (i *kextIfnet) settleBandwidths() {
	for _, bw := range []*[2]uint64{&i.outBW, &i.inBW} {
		if bw[0] > bw[1] {
			bw[1] = bw[0]
		} else if bw[0] == 0 {
			bw[0] = bw[1]
		}
	}
	if i.outBW[1] == 0 {
		i.outBW = i.inBW
	} else if i.inBW[1] == 0 {
		i.inBW = i.outBW
	}
	if br := max(i.outBW[1], i.inBW[1]); br != 0 {
		i.baudrate = min(br, 0xFFFFFFFF)
	}
}

// kpiIfnetAttach is ifnet_attach(ifp, lladdr): the interface is the machine's, numbered after
// those it has, with its link-level address, and the event sockets are told (KEV_DL_IF_ATTACHED).
func kpiIfnetAttach(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_attach")
	if i.attached {
		k.setX(0, eEXIST)
		return
	}
	if sdl := k.x(1); sdl != 0 {
		h := k.read(sdl, 8) // sdl_len, family, index, type, nlen, alen, slen
		nlen, alen := uint64(h[5]), uint64(h[6])
		if alen != 0 {
			i.lladdr = k.read(sdl+8+nlen, alen)
			i.addrlen = uint8(alen)
		}
	}
	i.attached = true
	i.changed = k.m.clock.wall()
	k.m.lastIfIndex = max(k.m.lastIfIndex, 1) + 1
	i.index = k.m.lastIfIndex
	k.m.cardInterfaces = append(k.m.cardInterfaces, i)
	k.tellInterface(i, kevDLIfAttached)
	k.setX(0, 0)
}

const (
	kevNetworkClass   = 1 // KEV_NETWORK_CLASS
	kevDLSubclass     = 2 // KEV_DL_SUBCLASS
	kevDLLinkOff      = 12
	kevDLLinkOn       = 13
	kevDLIfAttached   = 9
	kevDLWakeChanged  = 17
	kevDLIfCapChanged = 19
)

// tellInterface is a data-link event of the interface (struct net_event_data of bsd/net/if_var.h:
// its family, unit and name) to the event sockets of every program.
func (k *kextHost) tellInterface(i *kextIfnet, code uint32) {
	if p := k.anyProcess(); p != nil {
		p.interfaceEvent(i, kevDLSubclass, code, i.netEventData())
	} else {
		i.generation++
	}
}

// netEventData is the interface as the kernel's events name it.
func (i *kextIfnet) netEventData() []byte {
	data := make([]byte, 24)
	le.PutUint32(data, i.family)
	le.PutUint32(data[4:], i.unit)
	copy(data[8:], i.name)
	return data
}

// anyProcess is a process to reach the machine's event sockets by, the caller where there is one.
func (k *kextHost) anyProcess() *Process {
	if k.caller != nil {
		return k.caller
	}
	if len(k.m.procs) > 0 {
		return k.m.procs[0]
	}
	return nil
}

func kpiIfnetName(k *kextHost)   { k.setX(0, k.ifnetString(k.ifnetAt(k.x(0), "ifnet_name"))) }
func kpiIfnetUnit(k *kextHost)   { k.setX(0, uint64(k.ifnetAt(k.x(0), "ifnet_unit").unit)) }
func kpiIfnetFamily(k *kextHost) { k.setX(0, uint64(k.ifnetAt(k.x(0), "ifnet_family").family)) }
func kpiIfnetFlags(k *kextHost)  { k.setX(0, uint64(k.ifnetAt(k.x(0), "ifnet_flags").flags)) }
func kpiIfnetEflags(k *kextHost) { k.setX(0, uint64(k.ifnetAt(k.x(0), "ifnet_eflags").eflags)) }
func kpiIfnetMTU(k *kextHost)    { k.setX(0, uint64(k.ifnetAt(k.x(0), "ifnet_mtu").mtu)) }
func kpiIfnetSoftc(k *kextHost)  { k.setX(0, k.ifnetAt(k.x(0), "ifnet_softc").softc) }
func kpiIfnetHdrlen(k *kextHost) { k.setX(0, uint64(k.ifnetAt(k.x(0), "ifnet_hdrlen").hdrlen)) }
func kpiIfnetAddrlen(k *kextHost) {
	k.setX(0, uint64(k.ifnetAt(k.x(0), "ifnet_addrlen").addrlen))
}

// ifnetString is where the interface's name is in the kernel's memory, made once.
func (k *kextHost) ifnetString(i *kextIfnet) uint64 {
	if k.ifnetNames == nil {
		k.ifnetNames = map[*kextIfnet]uint64{}
	}
	at := k.ifnetNames[i]
	if at == 0 {
		at = k.mallocZero(16)
		k.write(at, []byte(i.name))
		k.ifnetNames[i] = at
	}
	return at
}

// kpiIfnetSetFlags is ifnet_set_flags(ifp, flags, mask) (cardnet.go).
func kpiIfnetSetFlags(k *kextHost) {
	k.ifnetSetFlags(k.ifnetAt(k.x(0), "ifnet_set_flags"), uint16(k.x(1)), uint16(k.x(2)))
	k.setX(0, 0)
}

func kpiIfnetSetMTU(k *kextHost) {
	k.ifnetAt(k.x(0), "ifnet_set_mtu").mtu = uint32(k.x(1))
	k.setX(0, 0)
}

func kpiIfnetSetHdrlen(k *kextHost) {
	k.ifnetAt(k.x(0), "ifnet_set_hdrlen").hdrlen = uint8(k.x(1))
	k.setX(0, 0)
}

func kpiIfnetSetAddrlen(k *kextHost) {
	k.ifnetAt(k.x(0), "ifnet_set_addrlen").addrlen = uint8(k.x(1))
	k.setX(0, 0)
}

// kpiIfnetSetLladdr is ifnet_set_lladdr(ifp, addr, len): of an attached interface, of its
// length; EINVAL for no address or one of a length that is not the interface's.
func kpiIfnetSetLladdr(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_set_lladdr")
	addr, n := k.x(1), k.x(2)
	if addr == 0 && n != 0 || i.attached && n != uint64(i.addrlen) {
		k.setX(0, eINVAL)
		return
	}
	i.lladdr = k.read(addr, n)
	k.setX(0, 0)
}

func kpiIfnetSetBaudrate(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_set_baudrate")
	i.outBW = [2]uint64{k.x(1), k.x(1)}
	i.inBW = i.outBW
	i.baudrate = min(k.x(1), 0xFFFFFFFF)
	k.setX(0, 0)
}

// kpiIfnetSetBandwidths is ifnet_set_bandwidths(ifp, output, input): each struct if_bandwidths
// (effective, most) given.
func kpiIfnetSetBandwidths(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_set_bandwidths")
	if out := k.x(1); out != 0 {
		i.outBW = [2]uint64{k.u64(out), k.u64(out + 8)}
	}
	if in := k.x(2); in != 0 {
		i.inBW = [2]uint64{k.u64(in), k.u64(in + 8)}
	}
	i.settleBandwidths()
	k.setX(0, 0)
}

// kpiIfnetSetCapabilitiesSupported is ifnet_set_capabilities_supported(ifp, caps, mask).
func kpiIfnetSetCapabilitiesSupported(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_set_capabilities_supported")
	caps := uint32(k.x(1))&uint32(k.x(2)) | i.caps&^uint32(k.x(2))
	if caps&^ifcapValid != 0 {
		k.setX(0, eINVAL)
		return
	}
	i.caps = caps
	k.setX(0, 0)
}

// kpiIfnetSetCapabilitiesEnabled is ifnet_set_capabilities_enabled(ifp, caps, mask): only those
// it has, and the event sockets are told either way (KEV_DL_IFCAP_CHANGED).
func kpiIfnetSetCapabilitiesEnabled(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_set_capabilities_enabled")
	caps := uint32(k.x(1))&uint32(k.x(2)) | i.capsOn&^uint32(k.x(2))
	code := uint64(0)
	if caps&^ifcapValid != 0 || caps&^i.caps != 0 {
		code = eINVAL
	} else {
		i.capsOn = caps
	}
	k.tellInterface(i, kevDLIfCapChanged)
	k.setX(0, code)
}

// ifnetOffloadCaps are the offloads (IFNET_*) a driver may say an interface does, and the
// capability each gives it (IFCAP_*), as ifnet_set_offload_common has them: any checksum's is
// IFCAP_HWCSUM, and IFNET_IP_FRAGMENT, IFNET_IPV6_FRAGMENT and IFNET_MULTIPAGES give none.
var ifnetOffloadCaps = []struct{ offload, caps uint32 }{
	{0x00000001 | 0x00000002 | 0x00000004 | 0x00000008 | 0x00000020 | 0x00000040 | 0x00001000 | 0x00002000, 0x3},
	{0x00200000, 0x20},   // IFNET_TSO_IPV4
	{0x00400000, 0x40},   // IFNET_TSO_IPV6
	{0x10000000, 0x80},   // IFNET_LRO
	{0x40000000, 0x8000}, // IFNET_LRO_NUM_SEG
	{0x00020000, 0x4},    // IFNET_VLAN_MTU
	{0x00010000, 0x8},    // IFNET_VLAN_TAGGING
	{0x00800000, 0x200},  // IFNET_TX_STATUS
	{0x01000000, 0x800},  // IFNET_HW_TIMESTAMP
	{0x02000000, 0x1000}, // IFNET_SW_TIMESTAMP
	{0x00001000, 0x2000}, // IFNET_CSUM_PARTIAL
	{0x00002000, 0x4000}, // IFNET_CSUM_ZERO_INVERT
}

const ifnetOffloadMask = 0x000030ff | 0x00030000 | 0x03f00000 | 0x50000000 // offload_mask

// kpiIfnetSetOffload is ifnet_set_offload(ifp, offload): what it does for what it sends, and
// the capabilities that follow, which it then has and are on.
func kpiIfnetSetOffload(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_set_offload")
	off := uint32(k.x(1))
	i.offload = off & ifnetOffloadMask
	caps := uint32(0)
	for _, o := range ifnetOffloadCaps {
		if off&o.offload != 0 {
			caps |= o.caps
		}
	}
	if caps != 0 {
		i.caps = caps
		i.capsOn = caps
		k.tellInterface(i, kevDLIfCapChanged)
	}
	k.setX(0, 0)
}

func kpiIfnetSetLinkQuality(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_set_link_quality")
	q := int32(k.x(1))
	switch {
	case q < -2 || q > 100: // IFNET_LQM_MIN, IFNET_LQM_MAX
		k.setX(0, eINVAL)
	case !i.attached:
		k.setX(0, eNXIO)
	default:
		i.quality = q
		k.setX(0, 0)
	}
}

// kpiIfnetSetWakeFlags is ifnet_set_wake_flags(ifp, properties, mask): only
// IF_WAKE_ON_MAGIC_PACKET is one, and the event sockets are told (KEV_DL_WAKEFLAGS_CHANGED).
func kpiIfnetSetWakeFlags(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_set_wake_flags")
	props, mask := uint32(k.x(1)), uint32(k.x(2))
	if props&mask&^1 != 0 {
		k.setX(0, eINVAL)
		return
	}
	i.wake = props&mask&1 | i.wake&^(mask&1)
	k.tellInterface(i, kevDLWakeChanged)
	k.setX(0, 0)
}

func kpiIfnetGetWakeFlags(k *kextHost) {
	k.setX(0, uint64(k.ifnetAt(k.x(0), "ifnet_get_wake_flags").wake))
}

func kpiIfnetSetRcvqMaxlen(k *kextHost) {
	k.ifnetAt(k.x(0), "ifnet_set_rcvq_maxlen").rcvqMax = uint32(k.x(1))
	k.setX(0, 0)
}

// kpiIfnetSetPollParams is ifnet_set_poll_params: ENXIO of an interface not polled.
func kpiIfnetSetPollParams(k *kextHost) {
	k.ifnetAt(k.x(0), "ifnet_set_poll_params")
	k.setX(0, eNXIO)
}

// kpiBpfAttach is bpfattach(ifp, dlt, hdrlen): the link type bpf sees the interface as.
func kpiBpfAttach(k *kextHost) {
	k.ifnetAt(k.x(0), "bpfattach").dlt = uint32(k.x(1))
}

// kpiIfnetEnqueue is ifnet_enqueue(ifp, mbuf): a packet to be sent, the driver told to start
// (ifnet_enqueue_single, of an interface that does not enqueue many at once).
func kpiIfnetEnqueue(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_enqueue")
	if i.start == 0 {
		k.freeChain(k.x(1))
		k.setX(0, eNXIO)
		return
	}
	i.sndq = append(i.sndq, k.x(1))
	if !slices.Contains(k.ifnetStarts, k.x(0)) {
		k.ifnetStarts = append(k.ifnetStarts, k.x(0))
	}
	k.setX(0, 0)
}

// kpiIfnetDequeue is ifnet_dequeue(ifp, &mbuf): the next packet to be sent, EAGAIN with none.
func kpiIfnetDequeue(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_dequeue")
	if i.start == 0 {
		k.setX(0, eNXIO)
		return
	}
	if len(i.sndq) == 0 {
		k.write(k.x(1), le64(0))
		k.setX(0, eAGAIN)
		return
	}
	k.write(k.x(1), le64(i.sndq[0]))
	i.sndq = i.sndq[1:]
	k.setX(0, 0)
}

// kpiIfnetDequeueMulti is ifnet_dequeue_multi(ifp, limit, &head, &tail, &count, &length): as
// many as limit of the packets to be sent, linked as a list, how many and their bytes; EAGAIN
// with none.
func kpiIfnetDequeueMulti(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_dequeue_multi")
	limit, headp, tailp, cntp, lenp := k.x(1)&0xFFFFFFFF, k.x(2), k.x(3), k.x(4), k.x(5)
	switch {
	case headp == 0 || limit < 1:
		k.setX(0, eINVAL)
		return
	case i.start == 0:
		k.setX(0, eNXIO)
		return
	}
	n := min(uint64(len(i.sndq)), limit)
	took := i.sndq[:n]
	i.sndq = i.sndq[n:]
	var head, tail, bytes uint64
	for _, m := range took {
		if tail != 0 {
			k.mbufs[tail].nextpkt = m
		} else {
			head = m
		}
		tail = m
		k.mbufs[m].nextpkt = 0
		bytes += k.mbufs[m].pktLen
	}
	k.write(headp, le64(head))
	if tailp != 0 {
		k.write(tailp, le64(tail))
	}
	if cntp != 0 {
		k.write(cntp, le32(uint32(n)))
	}
	if lenp != 0 {
		k.write(lenp, le32(uint32(bytes)))
	}
	if n == 0 {
		k.setX(0, eAGAIN)
		return
	}
	k.setX(0, 0)
}

// kpiIfnetGetSndqLen is ifnet_get_sndq_len(ifp, &packets).
func kpiIfnetGetSndqLen(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_get_sndq_len")
	if k.x(1) == 0 {
		k.setX(0, eINVAL)
		return
	}
	k.write(k.x(1), le32(uint32(len(i.sndq))))
	k.setX(0, 0)
}

// kpiIfnetPurge is ifnet_purge(ifp): what waits to be sent is dropped.
func kpiIfnetPurge(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_purge")
	for _, m := range i.sndq {
		k.freeChain(m)
	}
	i.sndq = nil
}

// kpiIfnetStart is ifnet_start(ifp): the driver asks to be told to start, which it is once the
// call it asks in returns, as the kernel's starter thread tells it.
func kpiIfnetStart(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_start")
	if i.start != 0 && !slices.Contains(k.ifnetStarts, k.x(0)) {
		k.ifnetStarts = append(k.ifnetStarts, k.x(0))
	}
}

// kpiIfnetInputExtended is ifnet_input_extended(ifp, head, tail, stats): what the interface
// received, each packet its frame, for whoever on the machine listens on the interface.
func kpiIfnetInputExtended(k *kextHost) {
	at, head := k.x(0), k.x(1)
	i := k.ifnetAt(at, "ifnet_input_extended")
	if head == 0 {
		k.setX(0, eINVAL)
		return
	}
	for m := head; m != 0; {
		mb := k.mbufAt(m, "ifnet_input_extended")
		next := mb.nextpkt
		frame := k.mbufBytes(m)
		// The frame's header is where the driver said (mbuf_pkthdr_setheader), before its data
		// where the driver has taken it off, as Ethernet drivers do for ether_demux.
		if data := mb.buf + mb.off; mb.header != data {
			if mb.header == 0 || mb.header > data || data-mb.header != uint64(i.hdrlen) {
				stopKind(StopUnimplemented, "kext %s receives a packet whose frame header (%#x) is not the interface's header length before its data (%#x)", i, mb.header, data)
			}
			frame = append(k.read(mb.header, data-mb.header), frame...)
		}
		k.freeChain(m)
		k.m.received(i, frame)
		m = next
	}
	k.setX(0, 0)
}

// received is a frame the interface received: seen by bpf devices (bpf.go), then a network
// driver socket's whose spec takes its ether type (ndrv.go), or the machine's own (cardin.go).
func (m *Machine) received(i *kextIfnet, frame []byte) {
	m.bpfTap(i, frame, false)
	if len(frame) >= 14 && m.ndrvReceived(i, frame) || m.cardInput(i, frame) {
		return
	}
	stopKind(StopUnimplemented, "kext %s%d receives a frame of %d bytes (%x...), which nothing on the machine takes as modelled", i.name, i.unit, len(frame), frame[:min(len(frame), 32)])
}

// kpiIfnetStatIncrementOut is ifnet_stat_increment_out(ifp, packets, bytes, errors).
// limit(divergence): what an interface has sent and received is not counted
func kpiIfnetStatIncrementOut(k *kextHost) {
	k.ifnetAt(k.x(0), "ifnet_stat_increment_out")
	k.setX(0, 0)
}

// kpiIfnetGetMulticastList is ifnet_get_multicast_list(ifp, &list): the groups it listens to
// (cardnet6.go), those of the network and those of the link, as the kernel keeps them, a list
// ended by NULL. A group is an address nothing is mapped at, which ifmaddr_address reads.
func kpiIfnetGetMulticastList(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_get_multicast_list")
	if k.x(1) == 0 {
		k.setX(0, eINVAL)
		return
	}
	list := k.mallocZero(8 * uint64(len(i.groups)+1))
	for n, g := range i.groups {
		if g.handle == 0 {
			if k.ifmas == nil {
				k.ifmas = map[uint64]*cardGroup{}
			}
			g.handle = kextIfmaBase + uint64(len(k.ifmas)+1)<<8
			g.ifp = i
			k.ifmas[g.handle] = g
		}
		k.write(list+8*uint64(n), le64(g.handle))
	}
	k.write(k.x(1), le64(list))
	k.setX(0, 0)
}

func kpiIfnetFreeMulticastList(k *kextHost) {
	if list := k.x(0); list != 0 {
		k.free(list)
	}
}

const kextIfmaBase uint64 = 0x0000_0055_0000_0000

// kpiIfmaddrAddress is ifmaddr_address(ifma, out, size): the group's address, as much of it as
// fits (EMSGSIZE where it does not all).
func kpiIfmaddrAddress(k *kextHost) {
	g, out, size := k.ifmas[k.x(0)], k.x(1), k.x(2)&0xFFFFFFFF
	switch {
	case k.x(0) == 0 || out == 0:
		k.setX(0, eINVAL)
		return
	case g == nil:
		stopKind(StopUnimplemented, "kext ifmaddr_address of %#x, which is not a group the host made\n%s", k.x(0), k.backtrace())
	}
	sa := linkGroup(g.addr)
	if len(g.addr) == 16 {
		sa = sockaddrIn6([16]byte(g.addr), g.ifp.index)
	}
	k.write(out, sa[:min(uint64(len(sa)), size)])
	if uint64(len(sa)) > size {
		k.setX(0, eMSGSIZE)
		return
	}
	k.setX(0, 0)
}

// kpiIfnetIoctl is ifnet_ioctl(ifp, protocol, cmd, arg): the interface's driver's ioctl, there
// being no filters on it; EOPNOTSUPP of one not attached or whose driver has none, ENOTSUP
// said as EOPNOTSUPP, and EJUSTRETURN as done.
func kpiIfnetIoctl(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_ioctl")
	switch {
	case k.x(2) == 0:
		k.setX(0, eINVAL)
		return
	case !i.attached:
		k.setX(0, eOPNOTSUPP)
		return
	case k.x(1) != 0:
		stopKind(StopUnimplemented, "kext ifnet_ioctl %#x of %s for the protocol %d, whose ioctls are not modelled\n%s", k.x(2), i, k.x(1), k.backtrace())
	case i.ioctl == 0:
		k.setX(0, eOPNOTSUPP)
		return
	}
	code := k.call(i.ioctl, k.x(0), k.x(2), k.x(3)) & 0xFFFFFFFF
	switch code {
	case eNOTSUP:
		code = eOPNOTSUPP
	case eJUSTRETURN:
		code = 0
	}
	k.setX(0, code)
}

// kpiIfnetDetach is ifnet_detach(ifp), which is not modelled.
func kpiIfnetDetach(k *kextHost) {
	i := k.ifnetAt(k.x(0), "ifnet_detach")
	stopKind(StopUnimplemented, "kext ifnet_detach of %s%d, which is not modelled\n%s", i.name, i.unit, k.backtrace())
}

// runIfnetStarts tells the drivers that asked to be started (ifnet_start) to start, as the
// kernel's starter thread of each interface does, and says whether any was.
func (k *kextHost) runIfnetStarts() bool {
	ran := len(k.ifnetStarts) > 0
	for len(k.ifnetStarts) > 0 {
		at := k.ifnetStarts[0]
		k.ifnetStarts = k.ifnetStarts[1:]
		k.callDepth++
		k.callNow(k.ifnets[at].start, at)
		k.callDepth--
	}
	return ran
}

// hookIfnets answers the interface KPI.
func (k *kextHost) hookIfnets() {
	for name, h := range map[string]kextKPIHandler{
		"_ifnet_allocate_extended": kpiIfnetAllocateExtended, "_ifnet_attach": kpiIfnetAttach,
		"_ifnet_detach": kpiIfnetDetach, "_ifnet_ioctl": kpiIfnetIoctl, "_ifnet_name": kpiIfnetName, "_ifnet_unit": kpiIfnetUnit,
		"_ifnet_family": kpiIfnetFamily, "_ifnet_flags": kpiIfnetFlags, "_ifnet_eflags": kpiIfnetEflags,
		"_ifnet_mtu": kpiIfnetMTU, "_ifnet_softc": kpiIfnetSoftc, "_ifnet_hdrlen": kpiIfnetHdrlen,
		"_ifnet_addrlen": kpiIfnetAddrlen, "_ifnet_set_flags": kpiIfnetSetFlags,
		"_ifnet_set_mtu": kpiIfnetSetMTU, "_ifnet_set_hdrlen": kpiIfnetSetHdrlen,
		"_ifnet_set_addrlen": kpiIfnetSetAddrlen, "_ifnet_set_lladdr": kpiIfnetSetLladdr,
		"_ifnet_set_baudrate": kpiIfnetSetBaudrate, "_ifnet_set_bandwidths": kpiIfnetSetBandwidths,
		"_ifnet_set_capabilities_supported": kpiIfnetSetCapabilitiesSupported,
		"_ifnet_set_capabilities_enabled":   kpiIfnetSetCapabilitiesEnabled,
		"_ifnet_set_offload":                kpiIfnetSetOffload, "_ifnet_set_link_quality": kpiIfnetSetLinkQuality,
		"_ifnet_set_wake_flags": kpiIfnetSetWakeFlags, "_ifnet_get_wake_flags": kpiIfnetGetWakeFlags,
		"_ifnet_set_rcvq_maxlen": kpiIfnetSetRcvqMaxlen, "_ifnet_set_poll_params": kpiIfnetSetPollParams,
		"_bpfattach": kpiBpfAttach, "_ifnet_enqueue": kpiIfnetEnqueue, "_ifnet_dequeue": kpiIfnetDequeue,
		"_ifnet_dequeue_multi": kpiIfnetDequeueMulti,
		"_ifnet_get_sndq_len":  kpiIfnetGetSndqLen, "_ifnet_purge": kpiIfnetPurge, "_ifnet_start": kpiIfnetStart,
		"_ifnet_input_extended": kpiIfnetInputExtended, "_ifnet_stat_increment_out": kpiIfnetStatIncrementOut,
		"_ifnet_get_multicast_list": kpiIfnetGetMulticastList, "_ifnet_free_multicast_list": kpiIfnetFreeMulticastList,
		"_ifmaddr_address": kpiIfmaddrAddress,
	} {
		k.patchSymbol(name, h)
	}
}

func (i *kextIfnet) String() string { return fmt.Sprintf("%s%d", i.name, i.unit) }
