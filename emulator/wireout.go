package emulator

import (
	"bufio"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// What a machine with the card sends beyond itself by a socket still goes out by the host's own
// sockets (outbound.go, udp_outbound.go), as from the network's host: the host's network
// translates a VM's addresses (NAT) to its own the same way. The machine's side of each is its
// leased address, as on a VM. A datagram to the host's name server at 192.168.64.1:53 is the
// host's to answer, which it does by asking its own resolver: here, the first name server the
// host's /etc/resolv.conf names. Anything else to the network's own addresses stops.
//
// limit(divergence): the host's name server (vmnet's DNS proxy) asks the host's mDNSResponder; here a query is sent on to the first name server of the host's /etc/resolv.conf
// limit(divergence): a socket of the newer domain still goes out by the host's, with the host's address of it, where the VM has an address of the host's network's prefix (fdb2:…), which is not modelled

// leased4 is the machine's address on the card's interface, if it has one.
func (m *Machine) leased4() ([4]byte, bool) {
	for _, i := range m.cardInterfaces {
		for _, a := range i.in4 {
			return a.addr, true
		}
	}
	return [4]byte{}, false
}

// ownName is the name of a socket of the machine that goes out by the host's: the host's
// kernel's name of it, with the machine's leased address for the host's own of the older
// domain.
func (m *Machine) ownName(name []byte) []byte {
	addr, ok := m.leased4()
	if !ok || len(name) < 8 {
		return name
	}
	switch {
	case name[1] == domainInternet && len(name) >= 16 && name[4] != 127 && [4]byte(name[4:8]) != [4]byte{}:
		name = append([]byte(nil), name...)
		copy(name[4:8], addr[:])
	case name[1] == domainSix && len(name) >= 28 && [12]byte(name[8:20]) == [12]byte{10: 0xff, 11: 0xff} && name[20] != 127 && [4]byte(name[20:24]) != [4]byte{}:
		name = append([]byte(nil), name...)
		copy(name[20:24], addr[:])
	}
	return name
}

// onWire says whether a sockaddr of the Internet is of the card's network: the host's address
// or one of its subnet.
func (m *Machine) onWire(raw []byte) ([4]byte, bool) {
	if !m.hasCard() || len(raw) < 8 {
		return [4]byte{}, false
	}
	var a [4]byte
	switch {
	case raw[1] == domainInternet && len(raw) >= 8:
		a = [4]byte(raw[4:8])
	case raw[1] == domainSix && len(raw) >= 24 && [12]byte(raw[8:20]) == [12]byte{10: 0xff, 11: 0xff}:
		a = [4]byte(raw[20:24])
	default:
		return a, false
	}
	return a, a[0]&wireMask[0] == wireHost[0]&wireMask[0] && a[1]&wireMask[1] == wireHost[1]&wireMask[1] && a[2]&wireMask[2] == wireHost[2]&wireMask[2]
}

// beyondUDP is where the host's socket sends a datagram the socket u sends to raw: the host's
// resolver in place of the network's name server, which the socket keeps so that what comes
// back from it is said to come from the name server; nil where the network's address is not
// modelled.
func (p *Process) beyondUDP(u *udp, raw []byte) unix.Sockaddr {
	a, on := p.m.onWire(raw)
	if !on {
		return hostAddress(raw, u.six)
	}
	if a != wireHost || be16(raw[2:]) != 53 {
		p.unimplemented("a datagram to an address of the card's network other than its name server", nil)
		return nil
	}
	ns, ok := hostNameServer()
	if !ok {
		p.unimplemented("a query to the network's name server, where the host's /etc/resolv.conf names none of the older domain", nil)
		return nil
	}
	u.nameServer = &ns
	if u.six {
		return &unix.SockaddrInet6{Port: 53, Addr: netip.AddrFrom4(ns).As16()}
	}
	return &unix.SockaddrInet4{Port: 53, Addr: ns}
}

// fromBeyond is where a datagram the host's socket received says it came from: the network's
// name server for the host's resolver the socket's queries were sent to in its place, and
// otherwise where it came from.
func (m *Machine) fromBeyond(u *udp, name []byte) []byte {
	if u.nameServer == nil || len(name) < 8 || be16(name[2:]) != 53 {
		return name
	}
	ns := *u.nameServer
	switch {
	case name[1] == domainInternet && [4]byte(name[4:8]) == ns:
		name = append([]byte(nil), name...)
		copy(name[4:8], wireHost[:])
	case name[1] == domainSix && len(name) >= 24 && [12]byte(name[8:20]) == [12]byte{10: 0xff, 11: 0xff} && [4]byte(name[20:24]) == ns:
		name = append([]byte(nil), name...)
		copy(name[20:24], wireHost[:])
	}
	return name
}

// ownNameOfNameServer is the name of a socket whose queries go to the host's resolver in place
// of the network's name server: the leased address where the host's socket has the loopback's,
// the host's resolver being one of its own (127.0.0.1).
func (m *Machine) ownNameOfNameServer(u *udp, name []byte) []byte {
	addr, ok := m.leased4()
	if u.nameServer == nil || !ok || len(name) < 8 {
		return name
	}
	switch {
	case name[1] == domainInternet && len(name) >= 16 && name[4] == 127:
		name = append([]byte(nil), name...)
		copy(name[4:8], addr[:])
	case name[1] == domainSix && len(name) >= 28 && [12]byte(name[8:20]) == [12]byte{10: 0xff, 11: 0xff} && name[20] == 127:
		name = append([]byte(nil), name...)
		copy(name[20:24], addr[:])
	}
	return name
}

// icmpBeyondWire says whether an ICMP datagram to dst may go out by the host's socket: not one
// to the card's network, whose host is not modelled to answer ICMP, which stops.
func (p *Process) icmpBeyondWire(dst []byte) bool {
	if _, on := p.m.onWire(dst); on {
		p.unimplemented("an ICMP datagram to an address of the card's network", nil)
		return false
	}
	return true
}

// hostNameServer is the first name server of the older domain the host's /etc/resolv.conf names.
func hostNameServer() ([4]byte, bool) {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return [4]byte{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if a, err := netip.ParseAddr(fields[1]); err == nil && a.Is4() {
				return a.As4(), true
			}
		}
	}
	return [4]byte{}, false
}
