package emulator

import (
	"bytes"
	"testing"
)

func TestSnapshotUDPMappedPeer(t *testing.T) {
	for _, only := range []bool{false, true} {
		u := &udp{six: true, connected: true, only: only, farOlder: true, mapped: !only,
			port: 50000, far: 50001, sends: udpSends, kept: map[[2]uint64]uint32{{levelSix, optionIPv6BoundIf}: 1}}
		u.distant = u.address(u.far, false, true)
		u.distant[23] = 0
		want := int64(1)
		if only {
			u.distant[20] = 0
			want = -eINVAL
		}
		peer := bytes.Clone(u.distant)
		e := snapEncoder{pairIDs: make(map[*socketPair]uint32)}
		saved := e.encodeSocket(&socket{proto: u, pair: &socketPair{id: 1}}, 1)
		u.distant[23] = 1
		d := snapDecoder{sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{saved.PairID: {id: 1}}}
		d.decodeSocket(&saved)
		s := d.sockets[1]
		if got := s.udpProto().distant; !bytes.Equal(got, peer) {
			t.Fatalf("restored peer %x, want %x", got, peer)
		}
		p := Process{m: &Machine{}}
		if got := p.udpSend(newSocketFD(s, 2), []byte("x"), 0, 0, 0, nil); got != want || s.udpProto().failed != 0 {
			t.Fatalf("restored peer %x send = %d, SO_ERROR %d, want %d and 0", peer, got, s.udpProto().failed, want)
		}
	}
}

// A socket root has told SO_DEFUNCTOK off keeps it off across a snapshot.
func TestSnapshotUDPNoDefunct(t *testing.T) {
	for _, off := range []bool{false, true} {
		u := &udp{noDefunct: off, sends: udpSends}
		e := snapEncoder{pairIDs: make(map[*socketPair]uint32)}
		saved := e.encodeSocket(&socket{proto: u, pair: &socketPair{id: 1}}, 1)
		d := snapDecoder{sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{saved.PairID: {id: 1}}}
		d.decodeSocket(&saved)
		if got := d.sockets[1].udpProto().noDefunct; got != off {
			t.Fatalf("restored SOF_NODEFUNCT %v, want %v", got, off)
		}
	}
}
