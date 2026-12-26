package emulator

import "testing"

func TestSnapshotUDPPCBInfo(t *testing.T) {
	want := udpPCBInfo{Headroom: udpRoomIPv6, Generation: 12, Anonymous: true, FromAny: true, SendResized: true, ReceiveResized: true}
	u := &udp{info: want}
	u.enqueuePacket(udpDatagram{data: make([]byte, 257), older: true, overhead: 16, headroom: udpRoomNone})
	u.enqueuePacket(udpDatagram{data: make([]byte, 257), older: true, overhead: 32, headroom: udpRoomIPv4})
	e := snapEncoder{pairIDs: make(map[*socketPair]uint32)}
	s := &socket{proto: u, pair: &socketPair{id: 1}, privileged: true, selecting: [2]bool{true, false}}
	saved := e.encodeSocket(s, 1)
	u.info = udpPCBInfo{}
	d := snapDecoder{sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{saved.PairID: {id: 1}}}
	d.decodeSocket(&saved)
	m := Machine{mbufs: layoutFor(288, 288)}
	if memory, ok := m.udpQueueMemory(d.sockets[1].udpProto()); !ok || memory != 1536+3584 {
		t.Fatalf("restored packets: memory=%d, known=%t", memory, ok)
	}
	if got := d.sockets[1]; !got.privileged || got.selecting != s.selecting {
		t.Fatal("lost socket privilege or pending select")
	}
	if got := d.sockets[1].udpProto().info; got != want {
		t.Fatalf("restored PCB %+v, want %+v", got, want)
	}
}

func TestUDPQueueMemory(t *testing.T) {
	m := Machine{mbufs: layoutFor(288, 288)}
	var u udp
	u.enqueuePacket(udpDatagram{overhead: 16, older: true})
	u.enqueuePacket(udpDatagram{overhead: 32, older: true, data: []byte("a")})
	if n, ok := m.udpQueueMemory(&u); !ok || n != 3072 {
		t.Fatalf("queued empty IPv4 and tracked IPv4 charges = %d, %t", n, ok)
	}
	for _, d := range []udpDatagram{
		{overhead: 28, data: make([]byte, 237)}, // legacy snapshot without a route
		{overhead: 16, beside: make([]byte, 289)},
		{overhead: 16, from: make([]byte, 16)},
		{overhead: 0},
	} {
		u.udpQueue = udpQueue{}
		u.enqueuePacket(d)
		if _, ok := m.udpQueueMemory(&u); ok {
			t.Fatal("unmeasured UDP allocation accepted")
		}
	}
}

func TestUDPDataCharge(t *testing.T) {
	l := layoutFor(288, 288)
	for _, tc := range []struct {
		n     int
		older bool
		room  udpHeadroom
		want  int
	}{
		{0, true, udpRoomNone, 1024},
		{0, false, udpRoomNone, 512},
		{256, true, udpRoomNone, 512},
		{257, true, udpRoomNone, 1024},
		{257, true, udpRoomIPv4, 2560},
		{237, false, udpRoomNone, 512},
		{237, false, udpRoomIPv6, 2560},
		{241, false, udpRoomNone, 2560},
		{1999, false, udpRoomNone, 2560},
		{2000, false, udpRoomNone, 3072},
		{4096, true, udpRoomNone, 5120},
		{4096, true, udpRoomIPv4, 9216},
	} {
		if got, high := l.udpDataBounds(udpDatagram{data: make([]byte, tc.n), older: tc.older, headroom: tc.room}); got != high || got != tc.want {
			t.Errorf("%+v: charge %d..%d", tc, got, high)
		}
	}
	old := layoutFor(224, 80)
	if got, high := old.udpDataBounds(udpDatagram{data: make([]byte, 28)}); got != high || got != 256 {
		t.Fatalf("small legacy datagram: %d..%d", got, high)
	}
	if low, high := old.udpDataBounds(udpDatagram{data: make([]byte, 29)}); low == high {
		t.Fatal("assumed a reservation for a legacy datagram")
	}
	if got, high := old.udpChargeBounds(udpDatagram{overhead: 28, stamp: make([]byte, 28), beside: make([]byte, 64), data: make([]byte, 29), headroom: udpRoomIPv6}); got != high || got != 2816 {
		t.Fatalf("mcache with packed control: %d..%d", got, high)
	}
}

func TestUDPSavedDestination(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		m := &Machine{mbufs: layoutFor(224, 80)}
		m.mbufs.withoutFlows = legacy
		u := udp{six: true, kept: map[[2]uint64]uint32{}}
		if n := u.recordOverhead(m); n != 28 {
			t.Fatalf("first packet: %d", n)
		}
		want := 60
		if legacy {
			want = 28
		}
		if n := u.recordOverhead(m); n != want {
			t.Fatalf("second packet, legacy=%t: %d", legacy, n)
		}
		u.kept[[2]uint64{levelSix, 61}] = 1
		if n := u.recordOverhead(m); n != 28 {
			t.Fatalf("explicit IPV6_PKTINFO counted twice: %d", n)
		}
	}
}

func TestLegacyUDPDestinations(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		m := &Machine{mbufs: layoutFor(224, 80)}
		m.mbufs.withoutFlows = legacy
		d := snapDecoder{m: m, sockets: map[uint32]*socket{1: {}}}
		d.decodeSocket(&snapSocket{ID: 1, ProtoKind: "udp", UDP: &snapUDP{Sent: true, Waiting: []snapUDPDatagram{
			{Overhead: 32, Older: true, Data: []byte{1}},
			{Overhead: 48, Older: true, Data: []byte{2}},
			{Overhead: 60, Data: []byte{3}},
			{Overhead: 16, Older: true, Beside: make([]byte, 16), Data: []byte{4}},
		}}})
		u := d.sockets[1].udpProto()
		if u.info.Headroom != udpRoomExternal {
			t.Fatal("forgot previous external send")
		}
		bytes, memory := int64(176), 3072
		if legacy {
			bytes, memory = 96, 2304
		}
		if got, payload := u.queuedBytes(); got != bytes || payload != 4 {
			t.Fatalf("legacy=%t: bytes %d/%d", legacy, got, payload)
		}
		// Even tiny packets in an old save may have arrived after
		// the sender used a non-loopback interface. On mcache that
		// reservation alone may have forced a cluster.
		if got, ok := m.udpQueueMemory(u); ok || got != memory || u.most <= memory {
			t.Fatalf("legacy=%t: charge %d..%d known=%t", legacy, got, u.most, ok)
		}
	}
}

func TestUDPReturnToLoopback(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.m.mbufs = layoutFor(288, 288)
		recv := uint64(sysSocket(p, []uint64{domainInternet, 2, 0}))
		send := uint64(sysSocket(p, []uint64{domainInternet, 2, 0}))
		r := p.fds[recv].(*socketFD)
		w := p.fds[send].(*socketFD)
		p.write(dataAddr, tcpName(false, 50001))
		if got := r.sock.proto.bind(p, r.sock, []uint64{recv, dataAddr, 16}); got != 0 {
			t.Errorf("bind = %d", got)
			return
		}
		// A previous non-loopback send left an unknown interface header.
		out := w.sock.udpProto()
		out.info.Headroom, out.info.LastOutIf, out.sent = udpRoomExternal, 2, true
		for _, n := range []int{1, 257} {
			if got := p.udpSend(w, make([]byte, n), 0, dataAddr, 16, nil); got != int64(n) {
				t.Errorf("send %d: %d", n, got)
				return
			}
		}
		q := r.sock.udpProto().waiting
		if len(q) != 2 || q[0].headroom != udpRoomExternal || q[1].headroom != udpRoomIPv4 {
			t.Errorf("wrong reservation after returning to loopback: %d packets", len(q))
			return
		}
		if low, high := p.m.mbufs.udpChargeBounds(q[0]); low == high {
			t.Error("inferred unknown outside reservation")
		}
		if got, high := p.m.mbufs.udpChargeBounds(q[1]); got != high || got != 3584 {
			t.Errorf("second packet charge: %d..%d", got, high)
		}
	})
}
