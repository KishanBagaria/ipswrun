package emulator

import (
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestSnapshotTCPProbe(t *testing.T) {
	m := &Machine{}
	s, r := m.tcpEnd(), m.tcpEnd()
	s.peer, r.peer = r, s
	s.tcpProto().state, r.tcpProto().state = tcpConnected, tcpConnected
	s.tcpProto().out = []byte("pending")
	r.cantReceive, r.tcpProto().deaf = true, true
	e := snapEncoder{
		m: m, snapNow: time.Unix(100, 0),
		pairIDs: map[*socketPair]uint32{s.pair: 1, r.pair: 2},
		sockIDs: map[*socket]uint32{s: 1, r: 2},
	}
	s.tcpProto().probe = e.snapNow.Add(time.Second)
	m.scheduleTCPProbe(s)
	sender, receiver := e.encodeSocket(s, 1), e.encodeSocket(r, 2)

	d := snapDecoder{
		m: &Machine{}, now: time.Unix(200, 0),
		pairs:   map[uint32]*socketPair{1: {id: 1}, 2: {id: 2}},
		sockets: map[uint32]*socket{1: {}, 2: {}},
	}
	d.decodeSocket(&sender)
	d.decodeSocket(&receiver)
	due := d.now.Add(time.Second)
	if next := d.m.tcpProbeTimers(d.now); !next.Equal(due) {
		t.Fatalf("next probe %v, want %v", next, due)
	}
	if next := d.m.tcpProbeTimers(due); !next.IsZero() || len(d.m.tcpProbes) != 0 {
		t.Fatalf("probe still scheduled after reset: %v", next)
	}
	a, b := d.sockets[1].tcpProto(), d.sockets[2].tcpProto()
	if a.failed != eCONNRESET || b.failed != 0 || a.state != tcpDropped || b.state != tcpDropped || len(a.out) != 0 {
		t.Fatalf("sender %d/%d out=%d, receiver %d/%d", a.state, a.failed, len(a.out), b.state, b.failed)
	}
}

func TestSnapshotTCPLingerExpiry(t *testing.T) {
	m := &Machine{}
	p := &Process{m: m}
	w := &thread{kind: waitPipe, deadline: time.Unix(100, 0), pipeOp: &pipeOp{f: newSocketFD(m.tcpEnd(), 2), closing: true}}
	restoreExpired(m, p, w)
	if w.expired == nil {
		t.Fatal("missing close timeout")
	}
	if r := w.expired(); r.carry || r.x0 != 0 || w.pipeOp != nil {
		t.Fatalf("close timeout result %+v, still waiting: %t", r, w.pipeOp != nil)
	}
}

// The close waiter is the only reference to the removed descriptor.
// Snapshot it via the full FD queue and verify the peer can wake it.
func TestSnapshotTCPLingerClose(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	var snap *Snapshot
	var err error
	var peer uint64
	onMain(func() {
		a, b := m.tcpEnd(), m.tcpEnd()
		a.peer, b.peer = b, a
		a.tcpProto().state, b.tcpProto().state = tcpConnected, tcpConnected
		a.tcpProto().linger = [2]uint32{1, 200}
		b.data = make([]byte, b.tcpProto().takes())
		a.tcpProto().out = []byte("tail")
		fd := p.newFD(newSocketFD(a, 2))
		peer = p.newFD(newSocketFD(b, 2))
		sysClose(p, []uint64{uint64(fd)})
		snap, err = m.Snapshot()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	data := t.TempDir()
	cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: data, Mounts: []Mount{{Guest: "/var/mobile/test", Host: data, Data: true}}}
	var restored *Machine
	onMain(func() { restored, err = snap.Instantiate(cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	q := restored.Main()
	w := q.threads[0]
	if w.state != waiting || w.pipeOp == nil || !w.pipeOp.closing {
		t.Fatal("lost pending close")
	}
	b := q.fds[peer].(*socketFD).sock
	if w.pipeOp.f.(*socketFD).sock != b.peer {
		t.Fatal("lost closed descriptor")
	}
	onMain(func() { b.data = nil; q.tcpFlush(b.peer) })
	if w.state != runnable || w.pipeOp != nil || string(b.data) != "tail" {
		t.Fatal("peer drain did not complete restored close")
	}
}

func TestTCPShutdownDropsBothPorts(t *testing.T) {
	m := &Machine{}
	p := &Process{m: m}
	s, r := m.tcpEnd(), m.tcpEnd()
	s.peer, r.peer = r, s
	m.tcpHold(s, 50001, false)
	m.tcpHold(r, 50002, false)
	s.tcpProto().state, r.tcpProto().state = tcpConnected, tcpConnected
	s.tcpProto().out = []byte("pending")
	m.scheduleTCPProbe(s)
	r.tcpProto().deaf = true
	p.tcpEnds(r)
	for _, end := range []*socket{s, r} {
		ep := end.tcpProto()
		if ep.state != tcpDropped || len(m.tcpPorts[ep.port].held) != 0 || end.pair.changes == 0 {
			t.Fatalf("port %d: state=%d notifications=%d", ep.port, ep.state, end.pair.changes)
		}
	}
	if len(m.tcpProbes) != 0 || s.tcpProto().resetBytes != 7 {
		t.Fatal("probe cleanup or reset accounting lost")
	}
}
