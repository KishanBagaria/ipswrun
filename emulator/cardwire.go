package emulator

// What the machine's own network layer sends by the card, and what the card gives it: a frame
// is put in an mbuf as the kernel's own output does (dlil_output: a packet whose header the
// driver takes from the interface's send queue when told to start), and what the driver hands
// up (ifnet_input) is the machine's to take. The card's other side is the wire, the network
// a VM's card is attached to (Virtualization's NAT: vmnet's shared network), as wire.go has it.

// cardSend puts the frame on the interface's send queue, seen first by the bpf devices that see
// what it sends, and tells the driver to start, as soon as no kernel code is running (at once,
// from a system call).
func (m *Machine) cardSend(i *kextIfnet, frame []byte) {
	k := m.kext
	if i.start == 0 {
		stopf("the network layer sends by %s, whose driver takes each packet by its output, which is not modelled", i)
	}
	m.bpfTap(i, frame, true)
	_, mhlen, _ := k.mbufSizes()
	at := k.newMbuf(mbufTypeData, true)
	if n := uint64(len(frame)); n > mhlen {
		size := uint64(mbufCluster)
		if n > mbufCluster {
			size = mbufBigCluster
		}
		if n > size {
			stopf("the network layer sends a frame of %d bytes by %s, larger than a cluster", n, i)
		}
		k.attachCluster(at, size)
	}
	mb := k.mbufs[at]
	k.write(mb.buf, frame)
	mb.len, mb.pktLen = uint64(len(frame)), uint64(len(frame))
	i.sndq = append(i.sndq, at)
	ifp := k.ifnetAddress(i)
	if !containsU64(k.ifnetStarts, ifp) {
		k.ifnetStarts = append(k.ifnetStarts, ifp)
	}
	if k.callDepth == 0 {
		k.runWoken()
	}
}
