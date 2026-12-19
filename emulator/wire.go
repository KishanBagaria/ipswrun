package emulator

import (
	"os"
	"slices"
)

// The wire: the network a virtual Mac's card is attached to, as Virtualization's NAT attachment
// makes it (vmnet's shared network): the VM's host at 192.168.64.1, which is the network's
// router and name server and gives addresses by DHCP, and no other machine. What the machine
// sends to it is answered as that network answers; what is not modelled stops and names itself.

type wire struct {
	card    *virtioNet
	deliver func(frame []byte) // a frame to the machine, by the card
	host    []byte             // the host's address on the network (its bridge's), made up as Virtualization's is
	name    string             // the host's name, which its DHCP server gives as its own (sname)
	ipID    uint16             // the identification of the host's next IPv4 packet
	// The address the host's DHCP server has for the machine: none until it is first asked,
	// and whether it is the machine's now (leased) or only offered.
	lease  [4]byte
	leased bool
}

// The network as the VM measured has it (macOS 27.2, ipconfig getpacket en0 and a probe's DHCP
// discover and ARP request by bpf): the host at 192.168.64.1 of 192.168.64.0/24.
var (
	wireHost  = [4]byte{192, 168, 64, 1}
	wireMask  = [4]byte{255, 255, 255, 0}
	wireLease = uint32(3600)
)

func newWire(card *virtioNet) *wire {
	name, _ := os.Hostname()
	return &wire{card: card, deliver: card.deliver, host: newLocalMAC(), name: name}
}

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
	case kind == 0x86dd && f[0] == 0x33 && f[1] == 0x33 && len(f) >= 54 && f[14]>>4 == 6 && f[20] == 17 && f[38] == 0xff:
		// A datagram to a group of the link: no other machine is there to take it (but see
		// cardmcast.go of the host's own multicast DNS).
		return
	case kind == 0x0806 && len(f) >= 42:
		if w.arp(f) {
			return
		}
	case kind == 0x0800 && w.ip4(f):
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

// arp answers a request for the host's address, from the host, to the asker, as measured; a
// request for any other address has no answer, there being no other machine. A reply or a
// request of another kind is not modelled.
func (w *wire) arp(f []byte) bool {
	a := f[14:42]
	if [6]byte(a[:6]) != [6]byte{0, 1, 8, 0, 6, 4} || a[6] != 0 || a[7] != 1 {
		return false
	}
	if [4]byte(a[24:28]) != wireHost {
		return true
	}
	r := append(append(slices.Clone(a[8:14]), w.host...), 8, 6)
	r = append(r, 0, 1, 8, 0, 6, 4, 0, 2)
	r = append(append(r, w.host...), wireHost[:]...)
	r = append(r, a[8:18]...)
	w.deliver(r)
	return true
}

// ip4 takes an IPv4 packet: a request of the host's DHCP server.
func (w *wire) ip4(f []byte) bool {
	ip := f[14:]
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return false
	}
	hl := int(ip[0]&15) * 4
	total := int(be16(ip[2:]))
	if hl < 20 || total < hl+8 || total > len(ip) || be16(ip[6:])&0x3fff != 0 {
		return false
	}
	ip = ip[:total]
	if ip[9] != 17 { // UDP
		return false
	}
	u := ip[hl:]
	if ip[16] >= 224 && ip[16] <= 239 && f[0] == 0x01 && f[1] == 0x00 && f[2] == 0x5e {
		return true // to a group: no other machine is there to take it (see cardmcast.go)
	}
	if be16(u[2:]) == 67 && be16(u) == 68 && ([4]byte(ip[16:20]) == [4]byte{255, 255, 255, 255} || [4]byte(ip[16:20]) == wireHost) {
		return w.dhcp(f[6:12], ip, u[8:])
	}
	return false
}

// dhcp is the host's DHCP server (bootpd, as Internet Sharing runs it for vmnet's shared
// network): an offer of the machine's address to a discover, and an acknowledgement of a request
// for it, with the options the VM measured, in its order; a release lets it go. What it says
// to another request is not modelled.
//
// limit(unmeasured): the server's name (sname) is the host's (gethostname), as the VM's was its host's (macOS 27.3): that host's LocalHostName with .local is the same, so which of the two the VM host's server takes was not told apart
// limit(unmeasured): the address offered is the network's first (192.168.64.2); the host's is the first its own leases (/var/db/dhcpd_leases) leave free, which are not known here
// limit(unmeasured): a reply goes to all where the request asked for one (the broadcast flag) and to the machine's address and hardware address where it did not, from RFC 2131; only the first was measured
func (w *wire) dhcp(from, ip, d []byte) bool {
	if len(d) < 240 || d[0] != 1 || d[1] != 1 || d[2] != 6 || [4]byte(d[236:240]) != [4]byte{0x63, 0x82, 0x53, 0x63} {
		return false
	}
	opts := map[byte][]byte{}
	for o := d[240:]; len(o) > 0 && o[0] != 255; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return false
		}
		opts[o[0]] = o[2 : 2+o[1]]
		o = o[2+o[1]:]
	}
	kind := opts[53]
	if len(kind) != 1 {
		return false
	}
	if w.lease == ([4]byte{}) {
		w.lease = [4]byte{192, 168, 64, 2}
	}
	ciaddr := [4]byte(d[12:16])
	asked := ciaddr
	if r := opts[50]; len(r) == 4 {
		asked = [4]byte(r)
	}
	switch kind[0] {
	case 1: // discover
		w.dhcpReply(d, 2, ciaddr)
		return true
	case 3: // request
		if id := opts[54]; id != nil && (len(id) != 4 || [4]byte(id) != wireHost) {
			return false // of another server, which there is not
		}
		if asked != w.lease {
			return false
		}
		w.leased = true
		w.dhcpReply(d, 5, ciaddr)
		return true
	case 7: // release
		if ciaddr == w.lease {
			w.leased = false
		}
		return true
	}
	return false
}

// dhcpReply is an offer (2) or acknowledgement (5) of the lease, as the VM measured one.
func (w *wire) dhcpReply(req []byte, kind byte, ciaddr [4]byte) {
	d := make([]byte, 236, 300)
	d[0], d[1], d[2] = 2, 1, 6
	copy(d[4:8], req[4:8])     // xid
	copy(d[10:12], req[10:12]) // flags
	copy(d[12:16], ciaddr[:])
	copy(d[16:20], w.lease[:])
	copy(d[20:24], wireHost[:])
	copy(d[28:44], req[28:44]) // chaddr
	copy(d[44:107], w.name)    // sname, ending in a nothing
	d = append(d, 0x63, 0x82, 0x53, 0x63, 53, 1, kind, 54, 4)
	d = append(d, wireHost[:]...)
	d = append(append(d, 51, 4), be32(wireLease)...)
	d = append(append(d, 1, 4), wireMask[:]...)
	d = append(append(d, 3, 4), wireHost[:]...)
	d = append(append(d, 6, 4), wireHost[:]...)
	d = append(d, 255)
	d = append(d, make([]byte, max(0, 300-len(d)))...)
	to, toMAC := [4]byte{255, 255, 255, 255}, []byte{255, 255, 255, 255, 255, 255}
	switch {
	case ciaddr != [4]byte{}:
		to, toMAC = ciaddr, req[28:34]
	case req[10]&0x80 == 0:
		to, toMAC = w.lease, req[28:34]
	}
	w.sendUDP(toMAC, to, 67, 68, d)
}

// sendUDP is a datagram from the host to the machine, of IPv4 as the VM measured one: no
// fragmenting, a time to live of 255, and checksums.
func (w *wire) sendUDP(toMAC []byte, to [4]byte, from, port uint16, data []byte) {
	n := 8 + len(data)
	u := append(append(append(be16b(from), be16b(port)...), be16b(uint16(n))...), 0, 0)
	u = append(u, data...)
	pseudo := append(append(append(slices.Clone(wireHost[:]), to[:]...), 0, 17), be16b(uint16(n))...)
	sum := inetSum(pseudo, u)
	if sum == 0 {
		sum = 0xffff
	}
	copy(u[6:], be16b(sum))
	w.ipID++
	ip := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 255, 17, 0, 0}
	copy(ip[2:], be16b(uint16(20+n)))
	copy(ip[4:], be16b(w.ipID))
	ip = append(append(ip, wireHost[:]...), to[:]...)
	copy(ip[10:], be16b(inetSum(ip)))
	f := append(append(slices.Clone(toMAC), w.host...), 8, 0)
	w.deliver(append(append(f, ip...), u...))
}

func be16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }

func be16b(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }
