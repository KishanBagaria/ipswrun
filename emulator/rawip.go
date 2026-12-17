package emulator

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"slices"
)

// Raw sockets of the Internet, socket(AF_INET or AF_INET6, SOCK_RAW, a protocol), which only root
// opens, and the machine's loopback interface beneath them: what a packet sent to 127.0.0.1 or ::1
// comes to as the machine receives it. traceroute and traceroute6 send probes by them and read
// the ICMP that answers; ping and ping6 do as root. ICMP's datagram sockets (icmp.go) are raw
// sockets of the kernel's too, with a narrower send, so what comes in reaches both alike.
//
// Measured on this Mac (macOS 27.3) without root: which protocols are refused (EOPNOTSUPP)
// before the privilege is asked and EPERM for one who is not root; the ICMP port unreachable
// that a UDP datagram to a closed loopback port brings, both domains, as an ICMP datagram socket
// receives it (every one of them, not only the sender's); what traceroute quotes back of its own
// probes (traceroute -D); and what traceroute and traceroute6 print over loopback. What a raw
// socket alone does (its sends, IP_HDRINCL, IPV6_CHECKSUM) only root can measure, and follows
// xnu's raw_ip.c, raw_ip6.c, ip_icmp.c, icmp6.c, ip_input.c and udp_usrreq.c.

var (
	loopback4 = [4]byte{127, 0, 0, 1}
	loopback6 = [16]byte{15: 1}
)

const (
	protoUDP      = 17
	protoNoNext6  = 59    // IPPROTO_NONE
	ipMaxPacket   = 65535 // IP_MAXPACKET
	loopbackMTU   = 16384 // lo0's
	icmp6MostSaid = 1232  // ICMPV6_PLD_MAXLEN: what of a packet an ICMPv6 error carries at most
	optionHdrIncl = 8     // INP_HDRINCL, which getsockopt IP_HDRINCL says (measured of an ICMP datagram socket)
)

// rawSocket is socket(AF_INET or AF_INET6, SOCK_RAW, protocol).
func (p *Process) rawSocket(six bool, protocol uint64) int64 {
	// What has no socket of its own (pru_attach is not supported) is EOPNOTSUPP to anyone, and
	// anything else EPERM to one who is not root: as measured of protocols 0 to 1000.
	none := []uint64{50, 51} // AH, ESP
	if six {
		none = []uint64{43, 44, 50, 51, 60} // and the extension headers: routing, fragment, destination options
	}
	switch {
	case slices.Contains(none, protocol):
		return -eOPNOTSUPP
	case p.uid != 0:
		return -ePERM
	case !six && protocol > 255 && protocol < 1<<31:
		return -eINVAL // limit(unmeasured): rip_attach refuses a protocol above 255, from xnu's source.
	case protocol > 255:
		p.unimplemented("a raw Internet socket of a protocol above 255, which the kernel would truncate", []uint64{protocol})
		return -eNOSYS
	}
	return p.icmpSocket(six, true, byte(protocol))
}

// randomBits is so many bits of chance, as the kernel draws an IP datagram's identification
// (ip_randomid) and a socket's IPv6 flow label.
func randomBits(n uint) uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:]) & (1<<n - 1)
}

func sockaddr6(ip [16]byte) []byte {
	b := make([]byte, 28)
	b[0], b[1] = 28, domainSix
	copy(b[8:24], ip[:])
	return b
}

// inetSum is the Internet checksum of so many parts, one after another.
func inetSum(parts ...[]byte) uint16 {
	var sum uint32
	odd := false
	for _, b := range parts {
		for _, c := range b {
			if odd {
				sum += uint32(c)
			} else {
				sum += uint32(c) << 8
			}
			odd = !odd
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// pseudo4 and pseudo6 are the headers a transport's checksum covers ahead of it.
func pseudo4(src, dst [4]byte, proto byte, n int) []byte {
	return append(append(append([]byte(nil), src[:]...), dst[:]...), 0, proto, byte(n>>8), byte(n))
}

func pseudo6(src, dst [16]byte, next byte, n int) []byte {
	return append(append(append([]byte(nil), src[:]...), dst[:]...), byte(n>>24), byte(n>>16), byte(n>>8), byte(n), 0, 0, 0, next)
}

// chosenFlow is a socket's IPv6 flow label with 1<<31, chosen at its first send and kept after
// (net.inet6.ip6.auto_flowlabel, 1 as measured).
func chosenFlow(flow *uint32) uint32 {
	if *flow == 0 {
		*flow = 1<<31 | randomBits(20)
	}
	return *flow
}

// asReceived4 is an IPv4 packet in the network's order as ip_input leaves it for a raw socket:
// its length without its header, and its fragment field, in the host's order.
func asReceived4(pkt []byte) []byte {
	b := slices.Clone(pkt)
	hl := int(b[0]&15) * 4
	le.PutUint16(b[2:], binary.BigEndian.Uint16(pkt[2:])-uint16(hl))
	le.PutUint16(b[6:], binary.BigEndian.Uint16(pkt[6:]))
	return b
}

// ripInput4 is rip_input: a packet that came by loopback goes to every raw socket of the older
// domain of its protocol or of none, bound to its destination or to nothing, and connected to its
// source or to nobody, each of which receives all of it, its header as ip_input leaves it. ICMP's
// datagram sockets are among them, as measured: two of them both receive the one error. What
// they are handed is theirs, and only read, so they share it.
func (p *Process) ripInput4(pkt []byte) {
	src, dst := [4]byte(pkt[12:16]), [4]byte(pkt[16:20])
	from := inetAddress(src[:]...)
	for _, s := range p.m.rips {
		ic := s.icmpProto()
		switch {
		case ic.six, ic.proto != 0 && ic.proto != pkt[9]:
			continue
		case len(ic.local) >= 8 && [4]byte(ic.local[4:8]) != [4]byte{} && [4]byte(ic.local[4:8]) != dst:
			continue
		case ic.connected && [4]byte(ic.distant[4:8]) != src:
			continue
		}
		p.ripAppend(s, icmpDatagram{data: pkt, from: from}, uint32(pkt[8]), uint32(pkt[1]))
	}
}

// ripInput6 is rip6_input and, for ICMPv6, icmp6_rip6_input: what came by loopback goes to every
// raw socket of the newer domain of its protocol (ICMPv6's only to those of ICMPv6, and not those
// it is filtered from), bound to its destination or to nothing and connected to its source or to
// nobody, without its IPv6 header. Whether any took it is said.
func (p *Process) ripInput6(next byte, src, dst [16]byte, payload []byte, hops, class uint32) bool {
	taken, from := false, sockaddr6(src)
	for _, s := range p.m.rips {
		ic := s.icmpProto()
		switch {
		case !ic.six:
			continue
		case next == protoICMPv6 && (ic.proto != protoICMPv6 || !ic.filter6Passes(payload[0])):
			continue
		case next != protoICMPv6 && ic.proto != 0 && ic.proto != next:
			continue
		case len(ic.local) >= 24 && [16]byte(ic.local[8:24]) != [16]byte{} && [16]byte(ic.local[8:24]) != dst:
			continue
		case ic.connected && [16]byte(ic.distant[8:24]) != src:
			continue
		case next != protoICMPv6 && ic.cksum != -1 && inetSum(pseudo6(src, dst, next, len(payload)), payload) != 0:
			continue // a socket told to have a checksum at a place has what does not sum there dropped
		}
		taken = true
		p.ripAppend(s, icmpDatagram{data: payload, from: from}, hops, class)
	}
	return taken
}

func (p *Process) ripAppend(s *socket, d icmpDatagram, hops, class uint32) {
	ic := s.icmpProto()
	d.stamp, d.monoStamp, d.contStamp, d.beside = p.m.icmpBeside(ic, hops, class)
	if s.cantReceive || !ic.enqueue(d) { // sbappendaddr fails, and it is lost
		return
	}
	s.networkWake(p.m, true, false)
	p.socketChanged(s)
}

// loopbackInput4 is ip_input of a packet sent to 127.0.0.1, in the network's order as ip_output
// left it, and what the protocol it is of does with it.
func (p *Process) loopbackInput4(pkt []byte) {
	hl := int(pkt[0]&15) * 4
	if len(pkt) < 20 || pkt[0]>>4 != 4 || hl < 20 { // dropped, as a bad version or a short header
		return
	}
	if hl > 20 {
		p.unimplemented("an IPv4 packet with options to the machine itself", nil)
		return
	}
	n := int(binary.BigEndian.Uint16(pkt[2:]))
	if n < hl || n > len(pkt) {
		return
	}
	pkt = pkt[:n]
	if binary.BigEndian.Uint16(pkt[6:])&0x3fff != 0 {
		p.unimplemented("an IPv4 fragment to the machine itself", nil)
		return
	}
	body := pkt[hl:]
	switch pkt[9] {
	case protoICMP:
		if len(body) < 8 || inetSum(body) != 0 { // too short, or a bad checksum: dropped
			return
		}
		switch body[0] {
		case 8: // an echo is answered (icmp_reflect), and not handed to raw sockets itself
			reply := slices.Clone(pkt)
			icmp := reply[hl:]
			icmp[0], icmp[2], icmp[3] = 0, 0, 0
			binary.BigEndian.PutUint16(icmp[2:], inetSum(icmp))
			// Its kind of service kept, ip_defttl (64), no fragment field but DF and a random
			// identification but for an atomic datagram (rfc6864), the checksum left to lo0.
			reply[6], reply[7], reply[8], reply[10], reply[11] = reply[6]&0x40, 0, 64, 0, 0
			binary.BigEndian.PutUint16(reply[4:], uint16(randomBits(16)*uint32(1-reply[6]>>6)))
			copy(reply[12:16], pkt[16:20])
			copy(reply[16:20], pkt[12:16])
			if p.answerHome4(reply) {
				p.ripInput4(asReceived4(reply))
			}
			return
		case 3, 4, 5, 11, 12:
			p.unimplemented(fmt.Sprintf("an ICMP error (type %d) to the machine itself, which its kernel hands to the protocol it quotes", body[0]), nil)
			return
		}
		// Anything else is for raw sockets alone, a timestamp request among them: a Mac does not
		// answer one (net.inet.icmp.timestamp is 0, as measured; xnu's default), nor an address
		// mask request (net.inet.icmp.maskrepl, 0 too).
		p.ripInput4(asReceived4(pkt))
	case protoUDP:
		p.udpInput4(pkt)
	case 2, 4, 6, 41, 47, 50, 51:
		p.unimplemented(fmt.Sprintf("an IPv4 packet of protocol %d sent by a raw socket to the machine itself", pkt[9]), nil)
	default: // no protocol of the kernel's takes it, and it is for raw sockets alone (nobody's is lost)
		p.ripInput4(asReceived4(pkt))
	}
}

// udpInput4 is udp_input of a datagram a raw socket made: one with a bad length or checksum is
// dropped, and one to a port nobody has brings ICMP's port unreachable.
func (p *Process) udpInput4(pkt []byte) {
	hl := int(pkt[0]&15) * 4
	udp := slices.Clone(pkt[hl:])
	if len(udp) < 8 {
		return
	}
	port, n := binary.BigEndian.Uint16(udp[2:]), int(binary.BigEndian.Uint16(udp[4:]))
	if port == 0 || n > len(udp) || n < 8 {
		return
	}
	if binary.BigEndian.Uint16(udp[6:]) != 0 {
		if inetSum(pseudo4([4]byte(pkt[12:16]), [4]byte(pkt[16:20]), protoUDP, n), udp[:n]) != 0 {
			return
		}
		udp[6], udp[7] = 0, 0 // the checksum is checked where it lies, which leaves it 0 (measured: what is quoted)
	}
	if len(p.m.udpPorts[port]) != 0 {
		p.unimplemented("a UDP datagram a raw socket sent to a loopback port a socket has", []uint64{uint64(port)})
		return
	}
	if p.udpNotified(binary.BigEndian.Uint16(udp[0:]), port) {
		return
	}
	p.icmpUnreachable4(append(slices.Clone(pkt[:hl]), udp...), 3)
}

// udpNotified is whether a UDP socket of the port a datagram came from is connected to the
// one it went to, which the ICMP error it brings would be told to (udp_ctlinput), and stops.
func (p *Process) udpNotified(from, to uint16) bool {
	for _, s := range p.m.udpPorts[from] {
		if u := s.udpProto(); u.connected && u.far == to {
			p.unimplemented("an ICMP error for a datagram a raw socket sent from a connected UDP socket's port", []uint64{uint64(from), uint64(to)})
			return true
		}
	}
	return false
}

// icmpUnreachable4 is icmp_error of an IPv4 packet that came by loopback (in the network's order,
// the length of it all): ICMP's destination unreachable of a code, which quotes the header and 8
// bytes beyond it, comes back to its sender and so to the raw sockets. The receiving ICMP turns
// the quoted length to the host's order before they have it (icmp_input), after its checksum
// was made, as measured.
func (p *Process) icmpUnreachable4(pkt []byte, code byte) {
	hl := int(pkt[0]&15) * 4
	quote := slices.Clone(pkt[:min(len(pkt), hl+8)])
	icmp := append([]byte{3, code, 0, 0, 0, 0, 0, 0}, quote...)
	binary.BigEndian.PutUint16(icmp[2:], inetSum(icmp))
	le.PutUint16(icmp[10:], binary.BigEndian.Uint16(quote[2:]))
	out := make([]byte, 20, 20+len(icmp))
	out[0], out[8], out[9] = 0x45, 64, protoICMP
	le.PutUint16(out[2:], uint16(len(icmp)))
	binary.BigEndian.PutUint16(out[4:], uint16(randomBits(16)))
	copy(out[12:16], pkt[16:20])
	copy(out[16:20], pkt[12:16])
	if p.answerHome4(out) {
		p.ripInput4(append(out, icmp...))
	}
}

// answerHome4 is whether the kernel's answer to what came by loopback comes back to the machine:
// to 127.0.0.1 it does. A header a raw socket wrote (IP_HDRINCL) can say it came from elsewhere,
// and the answer goes there: without --network there is no route but the loopback's, and it is
// dropped (to another address of 127/8, lo0 brings it back to a machine that is not it and does
// not forward it, and drops it too); with it, the run stops.
// limit(unmeasured): what becomes of such an answer is from xnu's source (ip_output, ip_input), as
// only root can write a header.
func (p *Process) answerHome4(answer []byte) bool {
	to := [4]byte(answer[16:20])
	if to != loopback4 && to[0] != 127 && p.m.cfg.Network {
		p.unimplemented("the kernel's answer to a packet whose header a raw socket wrote, to another host", nil)
	}
	return to == loopback4
}

// header4 is an IPv4 header of a packet of so much payload, as ip_output makes one: a random
// identification (ip_randomid), no fragment field, and the checksum left to lo0.
func header4(tos, ttl, proto byte, n int, src, dst [4]byte) []byte {
	b := make([]byte, 20, 20+n)
	b[0], b[1], b[8], b[9] = 0x45, tos, ttl, proto
	binary.BigEndian.PutUint16(b[2:], uint16(20+n))
	binary.BigEndian.PutUint16(b[4:], uint16(randomBits(16)))
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	return b
}

// header6 is an IPv6 header of a packet of so much payload.
func header6(class, flow uint32, n int, next byte, hops uint32, src, dst [16]byte) []byte {
	b := make([]byte, 40, 40+n)
	binary.BigEndian.PutUint32(b, 6<<28|class<<20|flow&0xfffff)
	binary.BigEndian.PutUint16(b[4:], uint16(n))
	b[6], b[7] = next, byte(hops)
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])
	return b
}

// loopbackInput6 is ip6_input of a packet sent to ::1 (its header and payload) and what the
// protocol it is of does with it.
func (p *Process) loopbackInput6(pkt []byte) {
	next, hops, class := pkt[6], uint32(pkt[7]), binary.BigEndian.Uint32(pkt)>>20&0xff
	src, dst, body := [16]byte(pkt[8:24]), [16]byte(pkt[24:40]), pkt[40:]
	switch next {
	case protoICMPv6:
		if len(body) < 8 || inetSum(pseudo6(src, dst, next, len(body)), body) != 0 {
			return
		}
		switch t := body[0]; {
		case t == 128 && body[1] == 0: // an echo request is answered, and raw sockets have it too, first
			p.ripInput6(next, src, dst, body, hops, class)
			reply := slices.Clone(body)
			reply[0], reply[2], reply[3] = 129, 0, 0
			binary.BigEndian.PutUint16(reply[2:], inetSum(pseudo6(dst, src, next, len(reply)), reply))
			p.ripInput6(next, dst, src, reply, 64, 0) // icmp6_reflect: the interface's hop limit and no class
			return
		case t < 128, t >= 130 && t <= 138, t == 143:
			p.unimplemented(fmt.Sprintf("an ICMPv6 message (type %d) to the machine itself, which its kernel acts on", t), nil)
			return
		}
		// An echo reply, a node information query (net.inet6.icmp6.nodeinfo is 0, as measured,
		// and it is not answered) and what the kernel does not know are for raw sockets alone.
		p.ripInput6(next, src, dst, body, hops, class)
	case protoUDP:
		p.udpInput6(pkt)
	case protoNoNext6: // nothing follows: for raw sockets, and nobody's is dropped
		p.ripInput6(next, src, dst, body, hops, class)
	case 0, 6, 43, 44, 50, 51, 60:
		p.unimplemented(fmt.Sprintf("an IPv6 packet of next header %d sent by a raw socket to the machine itself", next), nil)
	default:
		if !p.ripInput6(next, src, dst, body, hops, class) { // nobody's: a parameter problem, at the next header (rip6_input)
			p.icmp6Error(pkt, 4, 1, 6)
		}
	}
}

// udpInput6 is udp6_input of a datagram a raw socket made: one without a checksum, with a bad
// one or of a length that is not its payload's is dropped, and one to a port nobody has brings
// ICMPv6's port unreachable.
func (p *Process) udpInput6(pkt []byte) {
	pkt = slices.Clone(pkt)
	src, dst, udp := [16]byte(pkt[8:24]), [16]byte(pkt[24:40]), pkt[40:]
	if len(udp) < 8 || int(binary.BigEndian.Uint16(udp[4:])) != len(udp) || binary.BigEndian.Uint16(udp[6:]) == 0 {
		return
	}
	port := binary.BigEndian.Uint16(udp[2:])
	if inetSum(pseudo6(src, dst, protoUDP, len(udp)), udp) != 0 || port == 0 {
		return
	}
	udp[6], udp[7] = 0, 0 // as it is quoted, measured
	if len(p.m.udpPorts[port]) != 0 {
		p.unimplemented("a UDP datagram a raw socket sent to a loopback port a socket has", []uint64{uint64(port)})
		return
	}
	if p.udpNotified(binary.BigEndian.Uint16(udp[0:]), port) {
		return
	}
	p.icmp6Error(pkt, 1, 4, 0)
}

// icmp6Error is icmp6_error of a packet that came by loopback: an ICMPv6 error of a type, a code
// and a word, which quotes as much of the packet as fits in 1280 bytes, back to its sender and
// so to the raw sockets, with the interface's hop limit (64, as measured) and no class.
func (p *Process) icmp6Error(pkt []byte, kind, code byte, word uint32) {
	src, dst := [16]byte(pkt[8:24]), [16]byte(pkt[24:40])
	msg := append([]byte{kind, code, 0, 0, byte(word >> 24), byte(word >> 16), byte(word >> 8), byte(word)}, pkt[:min(len(pkt), icmp6MostSaid)]...)
	binary.BigEndian.PutUint16(msg[2:], inetSum(pseudo6(dst, src, protoICMPv6, len(msg)), msg))
	p.ripInput6(protoICMPv6, dst, src, msg, 64, 0)
}

// rawSend4 is rip_output of a raw socket of the older domain to 127.0.0.1: the header it is
// given (IP_HDRINCL) or the one it is made, and what the machine does with what it receives.
func (p *Process) rawSend4(ic *icmp, data []byte) int64 {
	var pkt []byte
	if ic.kept[[2]uint64{0, optionIPHdrIncl}] != 0 {
		if len(data) > ipMaxPacket {
			return -eMSGSIZE
		}
		// The header as the sender has it, its length and fragment field in the host's order;
		// one shorter than a header, or whose length is less than its header's or more than
		// was sent, is EINVAL.
		if len(data) < 20 {
			return -eINVAL
		}
		n := int(le.Uint16(data[2:]))
		if n > len(data) || n < int(data[0]&15)*4 {
			return -eINVAL
		}
		pkt = slices.Clone(data)
		// No identification is given one, unless the datagram is atomic (rfc6864), which
		// rip_output asks of the fragment field as if it were in the network's order.
		if binary.BigEndian.Uint16(pkt[4:]) == 0 && binary.BigEndian.Uint16(data[6:])&0x7fff != 0x4000 {
			binary.BigEndian.PutUint16(pkt[4:], uint16(randomBits(16)))
		}
		binary.BigEndian.PutUint16(pkt[2:], uint16(n))
		binary.BigEndian.PutUint16(pkt[6:], le.Uint16(data[6:]))
		if [4]byte(pkt[12:16]) == [4]byte{} {
			copy(pkt[12:16], loopback4[:]) // ip_output gives it the interface's address
		}
	} else {
		if len(data)+20 > ipMaxPacket {
			return -eMSGSIZE
		}
		src := loopback4
		if len(ic.local) >= 8 && [4]byte(ic.local[4:8]) != [4]byte{} {
			src = [4]byte(ic.local[4:8])
		}
		pkt = append(header4(byte(ic.kept[[2]uint64{0, 3}]), byte(ic.kept[[2]uint64{0, 4}]), ic.proto, len(data), src, loopback4), data...)
	}
	pkt[10], pkt[11] = 0, 0 // ip_output clears it, and lo0 leaves it to be made by nobody (measured: quoted as 0)
	if len(pkt) > loopbackMTU {
		p.unimplemented("a raw IPv4 packet larger than the loopback interface's MTU, which is fragmented", []uint64{uint64(len(pkt))})
		return -eNOSYS
	}
	if [4]byte(pkt[16:20]) != loopback4 {
		p.unimplemented("a raw IPv4 packet whose header is to another address than the one it was sent to", nil)
		return -eNOSYS
	}
	p.loopbackInput4(pkt)
	return int64(len(data))
}

// rawSend6 is rip6_output of a socket of the newer domain to ::1: the header it is made, with
// the checksum the kernel puts in for ICMPv6 and where a socket told it to (IPV6_CHECKSUM), and
// what the machine does with what it receives.
func (p *Process) rawSend6(ic *icmp, data []byte, hops, class uint32) int64 {
	off := -1
	switch {
	case ic.proto == protoICMPv6:
		off = 2
	case ic.cksum != -1:
		off = int(ic.cksum)
	}
	// rip6_output compares the length with the place and one as unsigned, which no length is
	// past for a negative place.
	if ic.cksum < -1 || off >= 0 && len(data) < off+1 {
		return -eINVAL
	}
	if off >= 0 && len(data) < off+2 {
		p.unimplemented("a raw IPv6 send with room for one byte of its checksum", nil)
		return -eNOSYS
	}
	if 40+len(data) > loopbackMTU {
		p.unimplemented("a raw IPv6 packet larger than the loopback interface's MTU, which is fragmented", []uint64{uint64(len(data))})
		return -eNOSYS
	}
	src := loopback6
	if len(ic.local) >= 24 && [16]byte(ic.local[8:24]) != [16]byte{} {
		src = [16]byte(ic.local[8:24])
	}
	pkt := append(header6(class, chosenFlow(&ic.flow), len(data), ic.proto, hops, src, loopback6), data...)
	if off >= 0 {
		body := pkt[40:]
		body[off], body[off+1] = 0, 0
		binary.BigEndian.PutUint16(body[off:], inetSum(pseudo6(src, loopback6, ic.proto, len(body)), body))
	}
	p.loopbackInput6(pkt)
	return int64(len(data))
}

// udpUnreachable is the ICMP a UDP datagram a socket sent over loopback to a port nobody has
// brings (udp_input, udp6_input): the datagram as its kernel sent it, its checksum 0 (as
// measured of what is quoted), is answered as one a raw socket sent is.
// Only as much of the datagram is made as the error quotes.
func (p *Process) udpUnreachable(u *udp, data []byte, port uint16, older bool) {
	if len(p.m.rips) == 0 {
		return
	}
	n := 8 + len(data)
	udp := make([]byte, 8, n)
	binary.BigEndian.PutUint16(udp, u.port)
	binary.BigEndian.PutUint16(udp[2:], port)
	binary.BigEndian.PutUint16(udp[4:], uint16(n))
	if older {
		p.icmpUnreachable4(append(header4(byte(u.service()), byte(u.hops()), protoUDP, n, loopback4, loopback4), udp...), 3)
		return
	}
	// As a raw socket's, its flow label is kept from the first (measured: the one quoted).
	pkt := header6(u.service(), chosenFlow(&u.flow), n, protoUDP, u.hops(), loopback6, loopback6)
	pkt = append(append(pkt, udp...), data[:min(len(data), icmp6MostSaid-len(pkt)-8)]...)
	p.icmp6Error(pkt, 1, 4, 0)
}
