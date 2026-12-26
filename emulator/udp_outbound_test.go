package emulator

import (
	"net"
	"testing"
	"time"
)

// Exercise the host send path directly with a peer on the host's own
// loopback. The ninth packet travels only over the guest's loopback.
// A Mac with a VZ peer kept the same port in all three cases.
func TestUDPMixedPorts(t *testing.T) {
	for _, setup := range []string{"new", "bind", "local"} {
		t.Run(setup, func(t *testing.T) {
			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			p := newProcess(t)
			onMain(func() {
				m := p.m
				defer m.hostClose()
				m.cfg.Network, m.outsideAsked = true, true
				m.mbufs = layoutFor(288, 288)
				r, s := m.udpEnd(false, false), m.udpEnd(false, false)
				u := r.udpProto()
				u.takes = 65536
				switch setup {
				case "bind":
					p.write(dataAddr, tcpName(true, 0))
					if got := u.bind(p, r, []uint64{0, dataAddr, 16}); got != 0 {
						t.Errorf("bind: %d", got)
						return
					}
				case "local":
					p.write(dataAddr, tcpName(false, 50000))
					if got := p.udpSend(newSocketFD(r, 2), []byte{1}, 0, dataAddr, 16, nil); got != 1 {
						t.Errorf("local send: %d", got)
						return
					}
				}
				before := u.port
				p.write(dataAddr, tcpName(false, uint16(peer.LocalAddr().(*net.UDPAddr).Port)))
				if got := p.udpOutboundSend(r, []byte{1}, dataAddr, 16); got != 1 {
					t.Errorf("host send: %d", got)
					return
				}
				port := u.port
				if !u.any || port < firstChosenPort || before != 0 && before != port || be16(u.name()[2:]) != port {
					t.Errorf("port %d -> %d, name %x, wildcard %t", before, port, u.name(), u.any)
					return
				}
				if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Error(err)
					return
				}
				_, src, err := peer.ReadFromUDP(make([]byte, 1))
				if err != nil {
					t.Error(err)
					return
				}
				for range 8 {
					if _, err := peer.WriteToUDP(make([]byte, 100), src); err != nil {
						t.Error(err)
						return
					}
				}
				limit := m.clock.now().Add(3 * time.Second)
				for len(u.waiting) < 8 {
					if !m.hostWait(limit) {
						t.Errorf("received %d of 8 replies", len(u.waiting))
						return
					}
				}
				p.write(dataAddr, tcpName(false, port))
				if got := p.udpSend(newSocketFD(s, 2), []byte{2}, 0, dataAddr, 16, nil); got != 1 || len(u.waiting) != 9 || u.waiting[8].port != s.udpProto().port {
					t.Errorf("loopback: send=%d, queued=%d", got, len(u.waiting))
				}
				other := m.udpEnd(false, false)
				bind := func() int64 { return other.udpProto().bind(p, other, []uint64{0, dataAddr, 16}) }
				if got := bind(); got != -eADDRINUSE {
					t.Errorf("bind while open: %d", got)
					return
				}
				p.udpClosed(r)
				if got := bind(); got != 0 {
					t.Errorf("bind after close: %d", got)
				}
			})
		})
	}
}

func TestUDPHostPortCollision(t *testing.T) {
	m := new(Machine)
	a, b := m.udpEnd(false, false), m.udpEnd(false, false)
	m.udpHold(a, firstChosenPort, true)
	m.udpHostName(b, tcpName(true, firstChosenPort))
	u := b.udpProto()
	if u.port != firstChosenPort+1 || len(m.udpPorts[firstChosenPort]) != 1 || m.udpPorts[firstChosenPort][0] != a {
		t.Fatalf("claimed an occupied port: %d", u.port)
	}
	m.udpHostName(b, tcpName(false, firstChosenPort))
	if be16(u.name()[2:]) != u.port || len(m.udpPorts[u.port]) != 1 || m.udpPorts[u.port][0] != b {
		t.Fatalf("lost or duplicated port %d on connect", u.port)
	}
}
