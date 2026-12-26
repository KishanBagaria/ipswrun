package emulator

import "testing"

func TestSnapshotUDPPCBInfo(t *testing.T) {
	want := udpPCBInfo{Generation: 12, Anonymous: true, FromAny: true, SendResized: true, ReceiveResized: true}
	u := &udp{info: want}
	e := snapEncoder{pairIDs: make(map[*socketPair]uint32)}
	s := &socket{proto: u, pair: &socketPair{id: 1}, privileged: true, selecting: [2]bool{true, false}}
	saved := e.encodeSocket(s, 1)
	u.info = udpPCBInfo{}
	d := snapDecoder{sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{saved.PairID: {id: 1}}}
	d.decodeSocket(&saved)
	if got := d.sockets[1]; !got.privileged || got.selecting != s.selecting {
		t.Fatal("lost socket privilege or pending select")
	}
	if got := d.sockets[1].udpProto().info; got != want {
		t.Fatalf("restored PCB %+v, want %+v", got, want)
	}
}

func TestUDPQueueMemory(t *testing.T) {
	m := Machine{mbufs: layoutFor(288, 288)}
	u := udp{waiting: []udpDatagram{{overhead: 16, older: true}, {overhead: 32, older: true, data: []byte("a")}}}
	if n, ok := m.udpQueueMemory(&u); !ok || n != 3072 {
		t.Fatalf("queued empty IPv4 and tracked IPv4 charges = %d, %t", n, ok)
	}
	for _, d := range []udpDatagram{{data: make([]byte, 289)}, {beside: make([]byte, 16)}, {from: make([]byte, 16)}} {
		u.waiting = []udpDatagram{d}
		if _, ok := m.udpQueueMemory(&u); ok {
			t.Fatal("unmeasured UDP allocation accepted")
		}
	}
}
