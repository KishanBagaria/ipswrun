package emulator

import (
	"bytes"
	"testing"
)

// Keep live subscriptions inside the emulated machine. A second guest opens
// the sockets and sends a datagram to its own isolated loopback.
func TestNstatGuestSources(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		fd := uint64(p.result(t, "socket", domainSystem, socketDatagram, protocolControl))
		p.write(dataAddr, append([]byte{32, domainSystem, 2, 0}, le32(nstatID, 0, 0, 0, 0, 0, 0)...))
		if r := p.result(t, "connect", fd, dataAddr, 32); r != 0 {
			t.Fatalf("connect: %d", r)
		}
		send := func(kind uint32, ref uint64) {
			t.Helper()
			b := append(le64(7), le32(kind, 24)...)
			b = append(b, le64(ref)...)
			if kind == 1002 {
				b = append(b, make([]byte, 32)...)
				le.PutUint32(b[12:], 56)
				le.PutUint64(b[16:], 0)
				le.PutUint32(b[32:], uint32(ref))
			}
			p.write(dataAddr, b)
			if r := p.result(t, "write", fd, dataAddr, uint64(len(b))); r != int64(len(b)) {
				t.Fatalf("send %d: %d", kind, r)
			}
		}
		expect := func(want ...uint32) {
			t.Helper()
			n := p.result(t, "recvfrom", fd, dataAddr, 128, messageDontWait, 0, 0)
			if n < 0 || !bytes.Equal(p.read(dataAddr, uint64(n)), le32(want...)) {
				t.Fatalf("received %d bytes %x, want %x", n, p.read(dataAddr, uint64(max(n, 0))), le32(want...))
			}
		}
		tcpFD := q.result(t, "socket", domainInternet, socketStream, 0)
		send(1002, nstatTCP)
		expect(0, 0, 10001, 32, 1, 0, nstatTCP, 0)
		expect(7, 0, 0, 16)
		send(1002, nstatTCP)
		if n := p.result(t, "read", fd, dataAddr, 128); n != 80 || p.u32(dataAddr+16) != eALREADY {
			t.Fatalf("duplicate watch: %d bytes, errno %d", n, p.u32(dataAddr+16))
		}
		send(1002, nstatUDP)
		expect(7, 0, 0, 16)
		udpFD := q.result(t, "socket", domainSix, socketDatagram, 0)
		expect(0, 0, 10001, 32, 2, 0, nstatUDP, 0)
		q.write(dataAddr, (&udp{six: true}).address(12345, false, false))
		q.write(dataAddr+32, []byte("ping"))
		if n := q.result(t, "sendto", uint64(udpFD), dataAddr+32, 4, 0, dataAddr, 28); n != 4 {
			t.Fatalf("sendto: %d", n)
		}
		send(1004, ^uint64(0))
		if n := p.result(t, "read", fd, dataAddr, 300); n != 288 || p.u64(dataAddr+16) != 2 || p.u64(dataAddr+160) != 1 || p.u32(dataAddr+284) != 4000 {
			t.Fatalf("mixed counts: %d bytes, newest %d, oldest %d, RTT variance %d", n, p.u64(dataAddr+16), p.u64(dataAddr+160), p.u32(dataAddr+284))
		}
		expect(7, 0, 0, 16)
		q.write(dataAddr, tcpName(false, 12345))
		if r, carry, stop := q.trap(number(t, "connect"), uint64(tcpFD), dataAddr, 16); stop != "" || !carry || r != eCONNREFUSED {
			t.Fatalf("connect: %d, carry %t, stop %q", r, carry, stop)
		}
		send(1004, 1)
		// A refused SYN has gone back to CLOSED. No payload crossed
		// the loopback and there is no round trip sample.
		if n := p.result(t, "read", fd, dataAddr, 160); n != 144 || p.u64(dataAddr+16) != 1 ||
			!bytes.Equal(p.read(dataAddr+32, 108), make([]byte, 108)) || p.u32(dataAddr+140) != 4000 {
			t.Fatalf("refused TCP counts: %d bytes, %x", n, p.read(dataAddr, 144))
		}
		send(1004, 2)
		if n := p.result(t, "read", fd, dataAddr, 160); n != 144 || p.u64(dataAddr+48) != 1 || p.u64(dataAddr+56) != 4 {
			t.Fatalf("UDP counts: %d bytes, tx %d packets %d bytes", n, p.u64(dataAddr+48), p.u64(dataAddr+56))
		}
		id := q.fds[uint64(udpFD)].(*socketFD).sock.pair.id
		snap, err := p.m.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		defer snap.Close()
		s := p.fds[fd].(*socketFD).sock
		var e snapEncoder
		state := e.encodeKernControl(s.proto.(*kernControl))
		for _, ref := range []uint64{1, 2} {
			send(1003, ref)
			expect(0, 0, 10002, 24, uint32(ref), 0)
		}
		if len(state.Nstat.Refs) != 2 || state.Nstat.Next != 2 {
			t.Fatal("snapshot lost watch references")
		}
		q.closeFD(uint64(tcpFD))
		q.closeFD(uint64(udpFD))
		if got := snap.state.UDPCounts[id]; got != (udpCounters{TxPackets: 1, TxBytes: 4}) {
			t.Fatalf("snapshot lost UDP counts: %+v", got)
		}
		send(1007, ^uint64(0))
		expect(7, 0, 0, 16)
		p.closeFD(fd)
		if len(p.m.nstatWatchers) != 0 || len(p.m.nstatSources) != 0 || len(p.m.udpCounts) != 0 {
			t.Fatal("statistics sources or watchers survived last close")
		}
	})
}

// A zero-length UDP datagram still increments the packet count. The
// NOZEROBYTES filter tests the bytes alone, even after a packet arrived.
func TestNstatNonzeroBytes(t *testing.T) {
	m := &Machine{nstatSources: map[uint64]nstatSource{1: {provider: nstatUDP}}}
	p := &Process{m: m}
	udp := &socket{pair: &socketPair{id: 1}}
	c := &kernControl{holds: 8192, nstat: nstatWatch{
		Nonzero: 1 << nstatUDP, Refs: map[uint64]uint64{1: 7},
	}}
	client := &socket{proto: c}
	m.nstatDatagram(udp, udp, 0)
	if code := p.nstatCounts(client, 7, 1, 0); code != eAGAIN || len(c.answers) != 0 {
		t.Fatalf("zero-byte count returned %d with %d replies", code, len(c.answers))
	}
	m.nstatDatagram(udp, udp, 1)
	if code := p.nstatCounts(client, 7, 1, 0); code != 0 || len(c.answers) != 1 {
		t.Fatalf("nonzero count returned %d with %d replies", code, len(c.answers))
	}
	if got := c.answers[0][32:64]; !bytes.Equal(got, le64(2, 1, 2, 1)) {
		t.Fatalf("packet and byte totals %x", got)
	}
}

func TestNstatInterfaceFilter(t *testing.T) {
	for _, test := range []struct {
		mask                     uint64
		network, excluded, known bool
	}{
		{0, true, false, true},
		{4 | 8 | 16, false, true, true},
		{1 | 2 | 8, false, false, true},
		{0x7ffff, false, false, true},
		{2 | 8, false, false, false},
		{1, false, false, false},
		{0x800, false, false, false},
		{4, true, false, false},
		{0x80000, false, false, false},
	} {
		excluded, known := nstatInterfaceFilter(test.mask, test.network)
		if excluded != test.excluded || known != test.known {
			t.Errorf("mask %#x network %t: excluded %t known %t", test.mask, test.network, excluded, known)
		}
	}
}

func TestNstatOwnerIdentity(t *testing.T) {
	p := &Process{pid: 71}
	p.unique = 3
	p.uuid[0] = 9
	s := &socket{proto: &udp{}, pair: &socketPair{id: 1}}
	s.usedBy(p)
	w := nstatWatch{Owners: map[uint32]nstatOwnerFilter{nstatUDP: {Flags: nstatByUUID, UUID: p.uuid}}}
	src := nstatSource{nstatUDP, s}
	p.uuid[0] = 10
	s.usedBy(p)
	if !p.nstatAllowed(&w, src) {
		t.Fatal("exec with unchanged PID and unique ID lost previous socket UUID")
	}
	e := snapEncoder{pairIDs: map[*socketPair]uint32{}}
	saved := e.encodeSocket(s, 1)
	copyWatch := w.clone()
	w.Owners[nstatUDP] = nstatOwnerFilter{Flags: nstatByPID, PID: 72}
	p.unique++
	s.usedBy(p)
	if p.nstatAllowed(&copyWatch, src) || p.nstatAllowed(&w, src) {
		t.Fatal("PID reuse did not change executable owner")
	}
	d := snapDecoder{sockets: map[uint32]*socket{1: {}}, pairs: map[uint32]*socketPair{saved.PairID: {id: 1}}}
	d.decodeSocket(&saved)
	restored := nstatSource{nstatUDP, d.sockets[1]}
	if !p.nstatAllowed(&copyWatch, restored) || p.nstatAllowed(&w, restored) {
		t.Fatal("snapshot lost owner or shared filter state")
	}
	copyWatch.Excluded = 1 << nstatUDP
	if p.nstatAllowed(&copyWatch, restored) {
		t.Fatal("UUID match overrode interface exclusion")
	}
}
