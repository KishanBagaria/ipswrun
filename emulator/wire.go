package emulator

// The wire: the network a virtual Mac's card is attached to, as Virtualization's NAT attachment
// makes it (vmnet's shared network): the VM's host at 192.168.64.1, which is the network's
// router and name server and gives addresses by DHCP, and no other machine. What the machine
// sends to it is answered as that network answers; what is not modelled stops and names itself.

type wire struct {
	card *virtioNet
}

func newWire(card *virtioNet) *wire { return &wire{card: card} }

// fromMachine is a frame the machine sent.
func (w *wire) fromMachine(f []byte) {
	if len(f) < 14 {
		return // a runt, which the network drops
	}
	kind := uint16(f[12])<<8 | uint16(f[13])
	switch {
	case kind == 0x86dd && f[0] == 0x33 && f[1] == 0x33 && w.neighbourly6(f[14:]):
		// Neighbour discovery and multicast listener reports to a group of the link: no
		// other machine on it has the address solicited, and the host's side takes no
		// part in either for addresses not its own. A router solicitation is not answered.
		// limit(divergence): the VM host's network advertises a prefix of its own (fdb2:… on the VM measured, the host's, by router advertisement), which is not known here: no router advertisement is sent, so the machine has no address of the newer domain but its link-local one
		return
	}
	w.card.v.stop("the machine sends a frame (%x...) that the network's side does not take as modelled", f[:min(len(f), 64)])
}

// neighbourly6 says whether an IPv6 packet is a router or neighbour solicitation or a multicast
// listener report (straight after the header, or after a hop-by-hop header).
func (w *wire) neighbourly6(ip []byte) bool {
	if len(ip) < 40 || ip[0]>>4 != 6 {
		return false
	}
	next, rest := ip[6], ip[40:]
	if next == 0 && len(rest) >= 8 {
		n := 8 * (int(rest[1]) + 1)
		if n > len(rest) {
			return false
		}
		next, rest = rest[0], rest[n:]
	}
	return next == 58 && len(rest) > 0 && (rest[0] == 133 || rest[0] == 135 || rest[0] == 143)
}
