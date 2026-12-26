package emulator

import (
	"net"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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

// Use a host peer and a guest peer with the very same port. Neither a
// pending outside reply nor a local send should cross associations.
func TestUDPHostAssociations(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			six := network == "udp6"
			ip := net.IPv4(127, 0, 0, 1)
			if six {
				ip = net.IPv6loopback
			}
			peer, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			p := newProcess(t)
			onMain(func() {
				m := p.m
				defer m.hostClose()
				m.cfg.Network, m.outsideAsked = true, true
				m.mbufs = layoutFor(288, 288)
				f := newSocketFD(m.udpEnd(six, false), 2)
				p.fds[3] = f
				u := f.sock.udpProto()
				remote := uint16(peer.LocalAddr().(*net.UDPAddr).Port)
				sender := newSocketFD(m.udpEnd(six, false), 2)
				m.udpHold(sender.sock, remote, false)
				to := u.address(remote, false, false)
				size := uint64(len(to))
				p.write(dataAddr, to)
				if got := p.udpOutboundConnect(f.sock, dataAddr, size); got != 0 {
					t.Errorf("host connect: %d", got)
					return
				}
				port := u.port
				if !u.outsidePeer() || port == 0 || u.any {
					t.Error("missing outside association")
					return
				}
				// On a Mac an explicit local bind succeeds alongside
				// this connection. The wildcard bind fails with EADDRINUSE.
				check := m.udpEnd(six, false)
				if ok, _ := m.udpBindable(check, port, false, false); !ok {
					t.Error("loopback bind conflicts with outside association")
				}
				if ok, _ := m.udpBindable(check, port, true, false); ok {
					t.Error("wildcard bind ignored outside association")
				}
				if got := p.udpSend(f, []byte{'a'}, 0, 0, 0, nil); got != 1 {
					t.Errorf("host send: %d", got)
					return
				}
				var b [1]byte
				_, src, err := peer.ReadFromUDP(b[:])
				if err != nil || b[0] != 'a' {
					t.Errorf("host received %q: %v", b, err)
					return
				}
				p.write(dataAddr+64, u.address(port, false, false))
				if got := p.udpSend(sender, []byte{'b'}, 0, dataAddr+64, size, nil); got != 1 || len(u.waiting) != 0 {
					t.Errorf("local send while connected outside: %d, queued %d", got, len(u.waiting))
				}
				if got := sysDisconnectx(p, []uint64{3, 0, 0}); got != 0 || u.port != port || !u.any || u.connected {
					t.Errorf("disconnect: %d port=%d wildcard=%t connected=%t", got, u.port, u.any, u.connected)
					return
				}
				if _, err := peer.WriteToUDP([]byte{'c'}, src); err != nil {
					t.Error(err)
					return
				}
				if !m.hostWait(m.clock.now().Add(3*time.Second)) || len(u.waiting) != 1 || string(u.waiting[0].data) != "c" {
					t.Error("reply to original port lost after disconnect")
					return
				}
				u.removePacket(m)
				if got := p.udpOutboundConnect(f.sock, dataAddr, size); got != 0 {
					t.Errorf("host reconnect: %d", got)
					return
				}
				p.write(dataAddr+128, []byte{'d'})
				n, id, errno := p.connectInitial(f, []uint64{3, 0, 0}, []uint64{3, dataAddr, size}, 0, 0, []stretch{{dataAddr + 128, 1}}, 1)
				got := sender.sock.udpProto().waiting
				if n != 1 || id != 1 || errno != 0 || u.outsidePeer() || !u.connected || u.port != port || len(got) != 1 || string(got[0].data) != "d" {
					t.Errorf("connectx to local: %d/%d/%d, queued %d", n, id, errno, len(got))
					return
				}
				if _, err := peer.WriteToUDP([]byte{'e'}, src); err != nil {
					t.Error(err)
					return
				}
				if !m.hostWait(m.clock.now().Add(3*time.Second)) || len(u.waiting) != 0 {
					t.Error("outside data passed local connected filter or host stopped reading")
				}
				if got := p.udpSend(sender, []byte{'f'}, 0, dataAddr+64, size, nil); got != 1 || len(u.waiting) != 1 || string(u.waiting[0].data) != "f" {
					t.Errorf("local send after reconnect: %d, queued %d", got, len(u.waiting))
				}
			})
		})
	}
}

func TestUDPRestoreOutsidePeer(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	p := newProcess(t)
	onMain(func() {
		m := p.m
		defer m.hostClose()
		m.cfg.Network, m.outsideAsked = true, true
		remote := uint16(peer.LocalAddr().(*net.UDPAddr).Port)
		other := m.udpEnd(false, false)
		m.udpHold(other, remote, false)
		s := m.udpEnd(false, false)
		p.write(dataAddr, tcpName(false, remote))
		if got := p.udpOutboundConnect(s, dataAddr, 16); got != 0 {
			t.Errorf("host connect: %d", got)
			return
		}
		if m.hostBusy() {
			t.Error("idle UDP connection prevents warmup from settling")
		}
		m.mbufs = layoutFor(288, 288)
		var local unix.Sockaddr
		if ctl := s.udpProto().host.control(func(fd int) { local, err = unix.Getsockname(fd) }); ctl != nil || err != nil {
			t.Errorf("host address: %v, %v", ctl, err)
			return
		}
		to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: local.(*unix.SockaddrInet4).Port}
		if _, err := peer.WriteToUDP([]byte("inbound"), to); err != nil {
			t.Error(err)
			return
		}
		select {
		case ready := <-m.events:
			if !m.hostBusy() {
				t.Error("warmup settled before reading a pending host packet")
			}
			ready()
		case <-time.After(3 * time.Second):
			t.Error("no readiness for inbound datagram")
			return
		}
		if m.hostBusy() {
			t.Error("guest-queued packet cannot settle")
		}
		e := snapEncoder{pairIDs: make(map[*socketPair]uint32)}
		saved := e.encodeSocket(s, 1)
		port := s.udpProto().port
		p.udpClosed(s)
		for _, legacy := range []bool{false, true} {
			sm := snapshotMachine{Sockets: []snapSocket{saved}}
			if !legacy {
				sm.UDPPorts = map[uint16][]uint32{port: {1}}
			}
			d := snapDecoder{m: m, sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{saved.PairID: {id: 500}}}
			d.decodeSocket(&saved)
			if err := d.restoreUDPPorts(&sm); err != nil {
				t.Error(err)
				return
			}
			r := d.sockets[1]
			if got := r.udpProto().waiting; len(got) != 1 || string(got[0].data) != "inbound" {
				t.Errorf("legacy %t: lost inbound UDP packet", legacy)
				return
			}
			f := newSocketFD(r, 2)
			if held := m.udpPorts[port]; len(held) != 1 || held[0] != r || r.udpProto().host != nil {
				t.Errorf("legacy %t: lost binding or opened host on restore", legacy)
				return
			}
			p.survey, m.cfg.Network = true, false
			if got := p.udpSend(f, []byte("skip"), 0, 0, 0, nil); got != -eNOSYS || r.udpProto().host != nil || len(other.udpProto().waiting) != 0 {
				t.Errorf("offline send: %d", got)
				return
			}
			p.survey, m.cfg.Network = false, true
			if got := p.udpSend(f, []byte("host"), 0, 0, 0, nil); got != 4 || r.udpProto().port != port || len(other.udpProto().waiting) != 0 {
				t.Errorf("restored send: %d guest port %d", got, r.udpProto().port)
				return
			}
			if !m.hostBusy() {
				t.Error("warmup settled while a reply could be pending")
			}
			buf := make([]byte, 16)
			n, _, err := peer.ReadFromUDP(buf)
			if err != nil || string(buf[:n]) != "host" {
				t.Errorf("restored host peer received %q, error %v", buf[:n], err)
				return
			}
			p.udpClosed(r)
		}
	})
}

func TestUDPRestoreInvalidPeer(t *testing.T) {
	m := &Machine{udpPorts: map[uint16][]*socket{}}
	s := m.udpEnd(false, false)
	u := s.udpProto()
	u.local, u.port = tcpName(true, 50001), 50001
	u.connected, u.far = true, 50002
	d := snapDecoder{m: m, sockets: map[uint32]*socket{1: s}}
	sm := snapshotMachine{Sockets: []snapSocket{{ID: 1, UDP: &snapUDP{Local: u.local}}}}
	for _, peer := range [][]byte{{16, 2}, tcpName(false, 50003), (&udp{six: true}).address(50002, false, false)} {
		u.distant = peer
		if err := d.restoreUDPPorts(&sm); err == nil {
			t.Fatalf("accepted bad peer %x", peer)
		}
	}
	u.distant = tcpName(false, 50002)
	m.udpHold(m.udpEnd(false, false), u.port, true)
	if err := d.restoreUDPPorts(&sm); err == nil {
		t.Fatal("restored an ambiguous binding")
	}
}

func TestUDPRestoreSharedPort(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		m.mbufs = layoutFor(288, 288)
		s := m.udpEnd(false, false)
		u := s.udpProto()
		u.local, u.port = tcpName(true, 50001), 50001
		u.connected, u.far, u.farOlder, u.distant = true, 50002, true, tcpName(false, 50002)
		local := m.udpEnd(false, false)
		m.udpHold(local, u.port, false)
		d := snapDecoder{m: m, sockets: map[uint32]*socket{1: s}}
		sm := snapshotMachine{Sockets: []snapSocket{{ID: 1, UDP: &snapUDP{Local: u.local}}}}
		if err := d.restoreUDPPorts(&sm); err != nil {
			t.Error(err)
			return
		}
		sender := m.udpEnd(false, false)
		m.udpHold(sender, u.far, false)
		p.write(dataAddr, tcpName(false, u.port))
		send := func() int64 { return p.udpSend(newSocketFD(sender, 2), []byte{1}, 0, dataAddr, 16, nil) }
		if got := send(); got != 1 || len(local.udpProto().waiting) != 1 || len(u.waiting) != 0 {
			t.Errorf("shared port send: %d, local %d, outside %d", got, len(local.udpProto().waiting), len(u.waiting))
			return
		}
		// Old saves retained Local after connecting back to loopback.
		p.udpClosed(local)
		u.distant = nil
		if err := d.restoreUDPPorts(&sm); err != nil {
			t.Error(err)
			return
		}
		if got := send(); got != 1 || len(u.waiting) != 1 || u.local != nil || len(m.udpPorts[u.port]) != 1 {
			t.Errorf("reconnected local send: %d, queued %d, name %x", got, len(u.waiting), u.local)
		}
	})
}

func TestUDPRestoreMappedAfterHost(t *testing.T) {
	m := &Machine{udpPorts: map[uint16][]*socket{}}
	s := m.udpEnd(true, false)
	u := s.udpProto()
	u.port, u.far, u.farOlder, u.connected, u.mapped = 50001, 50002, true, true, true
	u.local = u.address(u.port, true, false)
	u.distant = u.address(u.far, false, true)
	u.distant[23] = 0 // a mapped loopback peer whose literal address was retained
	d := snapDecoder{m: m, sockets: map[uint32]*socket{1: s}}
	sm := snapshotMachine{Sockets: []snapSocket{{ID: 1, UDP: &snapUDP{Local: u.local}}}}
	if err := d.restoreUDPPorts(&sm); err != nil {
		t.Fatal(err)
	}
	if u.local != nil || u.outsidePeer() || len(u.distant) != 28 || u.distant[23] != 0 {
		t.Fatalf("restored local=%x peer=%x", u.local, u.distant)
	}
}

// Hold the readiness event until after the next connect. The first
// reply arrived while A was the peer. The second arrived while only
// the guest's loopback peer was eligible. Neither belongs to B.
func TestUDPHostQueuedBeforeSwitch(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			testUDPHostQueued(t, network, false)
		})
		if runtime.GOOS == "linux" {
			// Only Linux delivers the pending socket error before the
			// queued datagram and reports it separately as POLLERR.
			t.Run(network+"/refused", func(t *testing.T) {
				testUDPHostQueued(t, network, true)
			})
		}
	}
}

func testUDPHostQueued(t *testing.T, network string, refused bool) {
	six := network == "udp6"
	ip := net.IPv4(127, 0, 0, 1)
	if six {
		ip = net.IPv6loopback
	}
	listen := func() *net.UDPConn {
		conn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	a, b := listen(), listen()
	p := newProcess(t)
	onMain(func() {
		m := p.m
		defer m.hostClose()
		m.cfg.Network, m.outsideAsked = true, true
		m.mbufs = layoutFor(288, 288)
		f := newSocketFD(m.udpEnd(six, false), 2)
		u := f.sock.udpProto()
		connect := func(peer *net.UDPConn) bool {
			name := u.address(uint16(peer.LocalAddr().(*net.UDPAddr).Port), false, !six)
			p.write(dataAddr, name)
			if got := p.udpOutboundConnect(f.sock, dataAddr, uint64(len(name))); got != 0 {
				t.Errorf("host connect: %d", got)
				return false
			}
			return true
		}
		if !connect(a) {
			return
		}
		if got := p.udpSend(f, []byte{1}, 0, 0, 0, nil); got != 1 {
			t.Errorf("host send: %d", got)
			return
		}
		_, src, err := a.ReadFromUDP(make([]byte, 1))
		if err != nil {
			t.Error(err)
			return
		}
		hold := func(peer *net.UDPConn, data string) func() {
			if _, err := peer.WriteToUDP([]byte(data), src); err != nil {
				t.Error(err)
				return nil
			}
			select {
			case event := <-m.events:
				return event
			case <-time.After(3 * time.Second):
				t.Error("no host readiness event")
				return nil
			}
		}
		first := hold(a, "first")
		if first == nil {
			return
		}
		old := u.address(uint16(a.LocalAddr().(*net.UDPAddr).Port), false, !six)
		var want int64
		if refused {
			a.Close()
			if got := p.udpSend(f, []byte{2}, 0, 0, 0, nil); got != 1 {
				t.Errorf("send after peer closed: %d", got)
				return
			}
			var events int16
			ctl := u.host.control(func(fd int) {
				set := []unix.PollFd{{Fd: int32(fd)}}
				_, err = unix.Poll(set, 1000)
				events = set[0].Revents
			})
			if ctl != nil || err != nil || events&unix.POLLERR == 0 {
				t.Errorf("waiting for a pending socket error: %#x, %v, %v", events, ctl, err)
				return
			}
			want = -eCONNREFUSED
		}
		name := u.address(50005, false, !six)
		p.write(dataAddr, name)
		if got := p.udpConnect(f.sock, []uint64{3, dataAddr, uint64(len(name))}); got != want || !u.connected || u.far != 50005 {
			t.Errorf("connect to loopback: %d, want %d, connected %t port %d", got, want, u.connected, u.far)
			return
		}
		first()
		if len(u.waiting) != 1 || string(u.waiting[0].data) != "first" {
			t.Errorf("lost queued reply, %d packets", len(u.waiting))
		}
		u.udpQueue = udpQueue{}
		second := hold(b, "second")
		if second == nil {
			return
		}
		if got := u.disconnect(); got != 0 {
			t.Errorf("disconnect: %d", got)
			return
		}
		if !connect(b) {
			return
		}
		second()
		if len(u.waiting) != 0 {
			t.Error("outside packet accepted after a switch from loopback")
		}
		if u.host.onPacket([]byte("old peer"), old) {
			t.Error("accepted a stale source after reconnect")
		}
	})
}

func TestUDPReadPending(t *testing.T) {
	m := &Machine{}
	s, other := m.udpEnd(false, false), m.udpEnd(false, false)
	f, alt := newSocketFD(s, 2), newSocketFD(other, 2)
	p := &Process{fds: map[uint64]fd{3: f, 4: alt}}
	m.procs = []*Process{p}
	check := func(name string, want bool) {
		t.Helper()
		if got := m.udpReadPending(s); got != want {
			t.Errorf("%s: pending %t, want %t", name, got, want)
		}
	}
	w := &thread{state: waiting, kind: waitPipe, pipeOp: &pipeOp{f: alt}}
	p.threads = []*thread{w}
	check("unrelated receive", false)
	w.pipeOp.f = f
	check("recv", true)
	w.pipeOp = nil
	w.polling = &polling{entries: le32(4, pollIn, 3, pollOut)}
	check("poll output", false)
	w.polling.entries = le32(4, pollIn, 3, pollRdNorm)
	check("poll input", true)
	w.polling = nil
	w.selecting = &selecting{}
	w.selecting.asked[0] = []byte{1 << 4}
	check("unrelated select", false)
	w.selecting.asked[0][0] |= 1 << 3
	check("select", true)
	w.selecting = nil
	n := &knote{event: kevent{filter: filterRead, ident: 3}}
	q := &userKqueue{notes: []*knote{n}}
	p.fds[5] = q
	w.kevent = &keventWait{q: q}
	check("kevent", true)
	w.kevent = nil
	w.polling = &polling{entries: le32(5, pollIn)}
	check("nested kqueue", true)
	n.disabled = true
	check("disabled", false)
	key := pipeWatch{filter: filterRead, ident: 3}
	p.kqueues = map[uint64]*kqueue{1: {pipes: map[pipeWatch]kevent{key: {}}}}
	check("workqueue", true)
	p.kqueues[1].pipes[key] = kevent{flags: evDisable}
	check("disabled workqueue", false)
}

// Native connect with two SO_REUSEPORT bindings to the same local
// address returns EADDRINUSE for equal peers and 0 for distinct peers.
func TestUDPRestoreDuplicateAssociation(t *testing.T) {
	for _, same := range []bool{true, false} {
		m := &Machine{udpPorts: map[uint16][]*socket{}}
		d := snapDecoder{m: m, sockets: map[uint32]*socket{}}
		sm := &snapshotMachine{}
		for id := uint32(1); id <= 2; id++ {
			s := m.udpEnd(false, false)
			u := s.udpProto()
			u.local, u.port = tcpName(false, 50001), 50001
			u.connected, u.far, u.farOlder = true, 50002, true
			if !same && id == 2 {
				u.far++
			}
			u.distant = tcpName(false, u.far)
			u.distant[15] = byte(id) // sin_zero padding
			d.sockets[id] = s
			sm.Sockets = append(sm.Sockets, snapSocket{ID: id, UDP: &snapUDP{Local: u.local}})
		}
		if err := d.restoreUDPPorts(sm); (err != nil) != same {
			t.Errorf("same peer %t: restore returned %v", same, err)
		}
	}
}

// Make a second ICMP error arrive between two queued packets. In one
// case reconnect at once. In the other read across a readiness batch
// without serving a second event, just as a guest in a recv loop can.
func TestUDPHostErrorBurst(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux returns ECONNREFUSED before the queued packet")
	}
	for _, reconnect := range []bool{true, false} {
		peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { peer.Close() })
		if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		p := newProcess(t)
		onMain(func() {
			m := p.m
			defer m.hostClose()
			m.cfg.Network, m.outsideAsked = true, true
			m.mbufs = layoutFor(288, 288)
			f := newSocketFD(m.udpEnd(false, false), 2)
			u := f.sock.udpProto()
			p.write(dataAddr, tcpName(false, uint16(peer.LocalAddr().(*net.UDPAddr).Port)))
			if got := p.udpOutboundConnect(f.sock, dataAddr, 16); got != 0 {
				t.Errorf("host connect: %d", got)
				return
			}
			send := func() {
				if n := u.host.send([]byte{1}, nil, true); n != 1 {
					t.Errorf("host send: %d", n)
				}
			}
			send()
			_, src, err := peer.ReadFromUDP(make([]byte, 1))
			if err != nil {
				t.Error(err)
				return
			}
			count := cap(m.events) + 2
			for i := range count {
				if _, err := peer.WriteToUDP([]byte{byte(i)}, src); err != nil {
					t.Error(err)
					return
				}
			}
			var ready func()
			select {
			case ready = <-m.events:
			case <-time.After(3 * time.Second):
				t.Error("no readiness event")
				return
			}
			peer.Close()
			send()
			take := u.host.onPacket
			u.host.onPacket = func(data, from []byte) bool {
				u.host.onPacket = take
				send()
				return take(data, from)
			}
			if reconnect {
				p.write(dataAddr, tcpName(false, 50005))
				if got := p.udpConnect(f.sock, []uint64{3, dataAddr, 16}); got != -eCONNREFUSED {
					t.Errorf("connect after error: %d", got)
				}
			}
			ready()
			recv := func() (int64, bool) {
				return p.udpTryReceive(&pipeOp{f: f, into: []stretch{{dataAddr, 1}}, room: 1})
			}
			for i := range count {
				if n, ok := recv(); !ok || n != 1 || p.read(dataAddr, 1)[0] != byte(i) {
					t.Errorf("reconnect %t: reply %d of %d returned %d, ready %t", reconnect, i, count, n, ok)
					return
				}
			}
			if !reconnect {
				if n, ok := recv(); !ok || n != -eCONNREFUSED {
					t.Errorf("error after replies: %d, ready %t", n, ok)
				}
			}
			if n, ok := recv(); ok {
				t.Errorf("unexpected second error or reply: %d", n)
			}
		})
	}
}
