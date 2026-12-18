package emulator

import "net"

// outsideInterface is the host's interface by which what is beyond the machine is reached,
// under --network: the one the host would send from to an address that is nobody's. A guest is
// told of it by the host's own name, number and size of a packet, so that the path a policy
// client is given, the list of interfaces and a connection's own account agree with each other
// and with the host. Its hardware address and the signatures of the network it is on are never
// passed on: they are the user's, and no part of the machine.
type outsideInterface struct {
	name       string
	index, mtu uint32
	four, six  bool
	card       *kextIfnet // the card's interface, where the machine has one (cardnet.go)
}

// outside is that interface, or nil with no --network or no way out. It is looked for once.
func (m *Machine) outside() *outsideInterface {
	if !m.cfg.Network {
		return nil
	}
	if m.hasCard() {
		// The card's interface, once its driver has attached it; the host's is not named.
		for _, i := range m.cardInterfaces {
			if i.attached {
				return &outsideInterface{name: i.String(), index: i.index, mtu: i.mtu, four: len(i.in4) > 0, card: i}
			}
		}
		return nil
	}
	if !m.outsideAsked {
		m.outsideAsked = true
		four := hostSourceIP(domainInternet, []byte{192, 0, 2, 1})        // TEST-NET-1 (RFC 5737)
		six := hostSourceIP(domainSix, net.ParseIP("2001:db8::1").To16()) // the documentation prefix (RFC 3849)
		interfaces, _ := net.Interfaces()
		for _, i := range interfaces {
			addresses, _ := i.Addrs()
			var has4, has6 bool
			for _, a := range addresses {
				n, ok := a.(*net.IPNet)
				has4 = has4 || ok && four != nil && n.IP.Equal(four)
				has6 = has6 || ok && six != nil && n.IP.Equal(six)
			}
			if has4 || has6 && m.outsideIs == nil { // the older domain's way out, where the two differ
				m.outsideIs = &outsideInterface{name: i.Name, index: uint32(i.Index), mtu: uint32(i.MTU), four: has4, six: has6}
			}
		}
	}
	return m.outsideIs
}

// outsideIndex is its number, or 0.
func (m *Machine) outsideIndex() uint32 {
	if o := m.outside(); o != nil {
		return o.index
	}
	return 0
}
