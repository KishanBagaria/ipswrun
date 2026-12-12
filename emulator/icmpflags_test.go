package emulator

import (
	"reflect"
	"testing"
)

// The host need not return echo replies. Exercise the queued records and
// the snapshot boundary directly, including sender and control bytes.
func TestICMPQueueSnapshot(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		f := newSocketFD(&socket{proto: &icmp{pgid: 41}, pair: &socketPair{id: 1}}, 2)
		ic := f.sock.icmpProto()
		ic.waiting = []icmpDatagram{
			{data: []byte("first"), from: make([]byte, 16), stamp: make([]byte, 28),
				monoStamp: make([]byte, 20), contStamp: make([]byte, 20), beside: make([]byte, 16)},
			{data: []byte("second"), from: make([]byte, 16)},
		}
		encoder := snapEncoder{pairIDs: make(map[*socketPair]uint32)}
		saved := encoder.encodeSocket(f.sock, 1)
		decoder := snapDecoder{sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{1: {id: 1}}}
		decoder.decodeSocket(&saved)
		f.sock = decoder.sockets[1]
		restored := f.sock.icmpProto()
		if !reflect.DeepEqual(ic, restored) {
			t.Fatal("ICMP queue or owner changed across snapshot")
		}
		available := func(want uint32) {
			t.Helper()
			if r := restored.ioctl(p, f, []uint64{0, ioctlAvailable, dataAddr}); r != 0 || p.u32(dataAddr) != want {
				t.Fatalf("FIONREAD returned %d and %d bytes, want %d", r, p.u32(dataAddr), want)
			}
		}
		available(127)
		op := &pipeOp{f: f, flags: messagePeek | messageWaitAll, into: []stretch{{dataAddr, 32}}}
		if n := restored.receive(p, f, op); n != 5 || string(p.read(dataAddr, 5)) != "first" {
			t.Fatalf("peek returned %d", n)
		}
		available(127)
		op = &pipeOp{f: f, flags: messageWaitAll, into: []stretch{{dataAddr, 32}}}
		if n := restored.receive(p, f, op); n != 5 {
			t.Fatalf("waitall crossed record boundary: %d", n)
		}
		available(22)
	})
}
