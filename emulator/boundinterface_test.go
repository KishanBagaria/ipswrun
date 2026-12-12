package emulator

import "testing"

func TestSnapshotBoundInterface(t *testing.T) {
	for _, six := range []bool{false, true} {
		for _, proto := range []sockProto{&tcp{six: six}, &udp{six: six, kept: map[[2]uint64]uint32{}}} {
			s := &socket{proto: proto}
			if errno := s.bindLoopbackInterface(1); errno != 0 {
				t.Fatalf("bind %T: %d", proto, errno)
			}
			e := snapEncoder{}
			saved := e.encodeSocket(s, 1)
			if errno := s.bindLoopbackInterface(0); errno != 0 {
				t.Fatalf("clear %T: %d", proto, errno)
			}
			d := snapDecoder{sockets: map[uint32]*socket{1: {}}}
			d.decodeSocket(&saved)
			got := d.sockets[1]
			var scope uint32
			if u := got.udpProto(); u != nil {
				scope = u.kept[u.interfaceKey()]
			} else {
				scope = got.tcpProto().ifscope
			}
			if scope != 1 {
				t.Fatalf("restored %T (IPv6=%v) interface %d, want 1", proto, six, scope)
			}
		}
	}
}
