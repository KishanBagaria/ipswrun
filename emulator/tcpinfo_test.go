package emulator

import (
	"bytes"
	"testing"
	"time"
)

// Keep more than a segment waiting for a full receiver. Only the bytes
// delivered to the peer should appear in the counters and sequences.
func TestSnapshotTCPInfo(t *testing.T) {
	m := &Machine{clock: newClock()}
	p := &Process{m: m}
	a, b := m.tcpEnd(), m.tcpEnd()
	a.peer, b.peer = b, a
	x, y := a.tcpProto(), b.tcpProto()
	x.state, y.state = tcpConnected, tcpConnected
	x.port, x.far, x.anonymous, x.fromAny = 51000, 51001, true, true
	y.port, y.far = x.far, x.port
	p.nstatOpened(a, nstatTCP)
	p.nstatOpened(b, nstatTCP)
	m.tcpNewFlow(x, false, false)
	m.tcpNewFlow(y, false, true)
	if x.flow.ID == y.flow.ID || x.flow.ID>>30 != 2 || y.flow.ID>>30 != 2 {
		t.Fatalf("bad INPCB flow IDs %#x and %#x", x.flow.ID, y.flow.ID)
	}
	x.flow.ISN = ^uint32(0) - 10 // exercise sequence wrap
	x.out = make([]byte, y.takes()+x.segment()+1)
	p.tcpFlush(a)
	before, ok := m.tcpInfo(a, 0x200)
	if !ok || le.Uint64(before[76:]) != uint64(y.takes()) || le.Uint64(before[68:]) != 25 ||
		le.Uint32(before[52:]) != uint32(y.takes()-10) || le.Uint32(before[64:]) != uint32(x.segment()+1) ||
		le.Uint32(before[48:]) != 0 {
		t.Fatalf("TCP_INFO with a full receiver: %x", before)
	}
	e := snapEncoder{
		m: m, snapNow: time.Now(),
		pairIDs: map[*socketPair]uint32{a.pair: 1, b.pair: 2},
		sockIDs: map[*socket]uint32{a: 1, b: 2},
	}
	sender, receiver := e.encodeSocket(a, 1), e.encodeSocket(b, 2)
	d := snapDecoder{
		m: &Machine{clock: newClock()}, now: time.Now(),
		pairs:   map[uint32]*socketPair{1: {id: 1}, 2: {id: 2}},
		sockets: map[uint32]*socket{1: {}, 2: {}},
	}
	d.decodeSocket(&sender)
	d.decodeSocket(&receiver)
	a, b = d.sockets[1], d.sockets[2]
	after, ok := d.m.tcpInfo(a, 0x200)
	if !ok || !bytes.Equal(before, after) || !a.tcpProto().anonymous || !a.tcpProto().fromAny {
		t.Fatalf("connection changed on restore: %x", after)
	}
	b.data = nil
	q := &Process{m: d.m}
	q.tcpFlush(a)
	brief, ok := d.m.tcpInfo(b, 0x106)
	if !ok || le.Uint64(brief[80:]) != 27 || le.Uint64(brief[88:]) != uint64(y.takes()+x.segment()+1) {
		t.Fatalf("TCP_CONNECTION_INFO after receiver drained: %x", brief)
	}
	d.m.tcpDrop(a, eCONNRESET)
	dropped, ok := d.m.tcpInfo(a, 0x200)
	if !ok || dropped[0] != 0 || le.Uint32(dropped[280:]) != x.flow.ID ||
		le.Uint64(dropped[76:]) != le.Uint64(brief[88:]) {
		t.Fatalf("reset lost connection history: %x", dropped)
	}
	a.tcpProto().flow = tcpFlow{}
	if _, ok = d.m.tcpInfo(b, 0x200); ok {
		t.Fatal("reported counters without the peer's sequence history")
	}
	if _, ok = d.m.tcpInfo(a, 0x200); ok {
		t.Fatal("reported counters for a snapshot without connection history")
	}
}
