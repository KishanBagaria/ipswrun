package emulator

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// A network driver socket on the card's interface, as EAP8021X uses one, against what one did on
// a feth interface of the same name, number and hardware address on macOS 27.2: bound, it
// attaches PF_NDRV and brings the interface up; its spec attaches its family; a group it adds is
// told to the routing sockets; what it sends goes to the driver whole; a frame of its ether type
// comes to it whole, from the frame's destination; closed, it takes all of it away again.
func TestNDRVSocket(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	k.mbufMLen, k.mbufMHLen, k.mbufMinCl = 0x120, 0x120, 0x240
	p.m.kext = k
	mac := []byte{0x66, 0x65, 0x74, 0x68, 0x00, 0x5a}
	i := &kextIfnet{name: "feth", unit: 90, typ: iftEther, family: ifnetFamilyEther, mtu: 1500, flags: 0x8802, lladdr: mac, addrlen: 6, hdrlen: 14,
		attached: true, index: 12, start: 0x1234}
	k.ifnets = map[uint64]*kextIfnet{0x1000: i}
	p.m.cardInterfaces = []*kextIfnet{i}
	unhexed := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	onMain(func() {
		if r := sysSocket(p, []uint64{domainNDRV, socketRaw, 0}); r != -ePERM {
			t.Fatalf("a user's socket = %d", r)
		}
		p.uid = 0
		rs := p.fds[uint64(p.routeSocket(0))].(*socketFD).sock.proto.(*routeSock)
		ev := p.fds[uint64(sysSocket(p, []uint64{domainSystem, socketRaw, protocolEvent}))].(*socketFD).sock.proto.(*eventSock)
		ev.vendor = 0
		k.callDepth = 1
		events := func(want ...string) {
			t.Helper()
			for n, w := range want {
				if len(ev.messages) <= n || !bytes.Equal(ev.messages[n].data[24:], unhexed(w)) {
					t.Fatalf("event %d: %v, want %s", n, ev.messages, w)
				}
			}
			if len(ev.messages) != len(want) {
				t.Fatalf("%d events, want %d", len(ev.messages), len(want))
			}
			ev.messages = nil
		}
		at := uint64(dataAddr)
		for _, proto := range []uint64{0, 77} {
			if r := sysSocket(p, []uint64{domainNDRV, socketRaw, proto}); r < 0 {
				t.Fatalf("socket of protocol %d = %d", proto, r)
			}
		}
		fd := uint64(sysSocket(p, []uint64{domainNDRV, socketRaw, 0}))
		f := p.fds[fd].(*socketFD)
		n := f.sock.proto.(*ndrvSock)
		name := func(s string) uint64 {
			b := make([]byte, 18)
			b[0], b[1] = 18, domainNDRV
			copy(b[2:], s)
			p.write(at, b)
			return at
		}
		if r := sysGetsockname(p, []uint64{fd, at + 0x100, at + 0x200}); r != -eINVAL {
			t.Fatalf("getsockname unbound = %d", r)
		}
		if r := sysBind(p, []uint64{fd, name("nosuch0"), 18}); r != -eADDRNOTAVAIL {
			t.Fatalf("bind nosuch0 = %d", r)
		}
		if r := sysBind(p, []uint64{fd, name("feth90"), 18}); r != -eINVAL {
			t.Fatalf("bind after a failed one = %d", r)
		}
		fd = uint64(sysSocket(p, []uint64{domainNDRV, socketRaw, 0}))
		f = p.fds[fd].(*socketFD)
		n = f.sock.proto.(*ndrvSock)
		if r := sysBind(p, []uint64{fd, name("feth90"), 18}); r != 0 || i.flags&iffUp == 0 {
			t.Fatalf("bind = %d, flags %#x", r, i.flags)
		}
		events("020000005a000000666574680000000000000000000000001b00000001000000", "020000005a00000066657468000000000000000000000000")
		if len(rs.messages) != 1 || rs.messages[0].data[3] != rtmIfInfo {
			t.Fatalf("routing messages of bind: %v", rs.messages)
		}
		rs.messages = nil
		if r := sysBind(p, []uint64{fd, name("feth90"), 18}); r != -eINVAL {
			t.Fatalf("bind twice = %d", r)
		}
		p.write(at+0x200, le32(64))
		if r := sysGetsockname(p, []uint64{fd, at + 0x100, at + 0x200}); r != 0 || !bytes.Equal(p.read(at+0x100, uint64(p.u32(at+0x200))), unhexed("121b66657468393000000000000000000000")) {
			t.Fatalf("getsockname = %d, %x", r, p.read(at+0x100, 18))
		}
		demux := at + 0x300
		p.write(demux, []byte{4, 0, 2, 0, 0x88, 0x8e})
		p.write(at, append(le32(1, 0x8021ec, 1, 0), le64(demux)...))
		if r := sysSetsockopt(p, []uint64{fd, 0, 4, at, 20}); r != -eINVAL {
			t.Fatalf("NDRV_SETDMXSPEC of 20 bytes = %d", r)
		}
		// No family is EINVAL, and an ether type given twice EADDRINUSE (ifnet_attach_protocol,
		// ether_add_proto), each leaving the socket's spec unset.
		p.write(at, append(le32(1, 0, 1, 0), le64(demux)...))
		if r := sysSetsockopt(p, []uint64{fd, 0, 4, at, 24}); r != -eINVAL || n.family != domainNDRV {
			t.Fatalf("NDRV_SETDMXSPEC of no family = %d, family %d", r, n.family)
		}
		p.write(demux+32, []byte{4, 0, 2, 0, 0x88, 0x8e})
		p.write(at, append(le32(1, 0x8021ec, 2, 0), le64(demux)...))
		if r := sysSetsockopt(p, []uint64{fd, 0, 4, at, 24}); r != -eADDRINUSE || n.family != domainNDRV {
			t.Fatalf("NDRV_SETDMXSPEC of an ether type twice = %d, family %d", r, n.family)
		}
		p.write(at, append(le32(1, 0x8021ec, 1, 0), le64(demux)...))
		if r := sysSetsockopt(p, []uint64{fd, 0, 4, at, 24}); r != 0 {
			t.Fatalf("NDRV_SETDMXSPEC = %d", r)
		}
		events("020000005a00000066657468000000000000000000000000ec21800002000000", "020000005a00000066657468000000000000000000000000")
		if r := sysSetsockopt(p, []uint64{fd, 0, 4, at, 24}); r != -eBUSY {
			t.Fatalf("NDRV_SETDMXSPEC twice = %d", r)
		}
		group := func(b byte) uint64 {
			p.write(at, []byte{20, 18, 0, 0, 0, 0, 6, 0, b, 0x80, 0xc2, 0, 0, 3, 0, 0, 0, 0, 0, 0})
			return at
		}
		newMaddr := "3800050f30000000000000000c00000014120c000606060066657468393066657468005a14120000000006000180c2000003000000000000"
		if r := sysSetsockopt(p, []uint64{fd, 0, 5, group(1), 20}); r != 0 || len(rs.messages) != 1 || !bytes.Equal(rs.messages[0].data, unhexed(newMaddr)) {
			t.Fatalf("NDRV_ADDMULTICAST = %d, %v", r, rs.messages)
		}
		rs.messages = nil
		for _, c := range []struct {
			what       string
			name, size uint64
			want       int64
		}{{"twice", 5, 20, -eEXIST}, {"of one not a group", 5, 20, -eADDRNOTAVAIL}, {"of a wrong length", 5, 18, -eINVAL}, {"of an option there is not", 9, 4, -eNOTSUP}} {
			b := byte(1)
			if c.want == -eADDRNOTAVAIL {
				b = 2
			}
			if r := sysSetsockopt(p, []uint64{fd, 0, c.name, group(b), c.size}); r != c.want {
				t.Fatalf("setsockopt %s = %d, want %d", c.what, r, c.want)
			}
		}
		// What it sends: an address is needed, though not looked at.
		frame := append(append([]byte{1, 0x80, 0xc2, 0, 0, 3}, mac...), 0x88, 0x8e, 1, 1)
		frame = append(frame, make([]byte, 60-len(frame))...)
		p.write(at, frame)
		if r := sysSendto(p, []uint64{fd, at, 60, 0, 0, 0}); r != -eDESTADDRREQ {
			t.Fatalf("send with no address = %d", r)
		}
		if r := sysSendto(p, []uint64{fd, at, 60, 0, at + 0x400, 2}); r != 60 || len(i.sndq) != 1 || !bytes.Equal(k.mbufBytes(i.sndq[0]), frame) {
			t.Fatalf("sendto = %d, %d sent", r, len(i.sndq))
		}
		if r := sysSendto(p, []uint64{fd, at, 8193, 0, at + 0x400, 2}); r != -eMSGSIZE {
			t.Fatalf("sendto of 8193 bytes = %d", r)
		}
		// What it receives: a frame of its type, whole, from its destination.
		in := append(append([]byte{1, 0x80, 0xc2, 0, 0, 3}, 0x66, 0x65, 0x74, 0x68, 0, 0x5b), frame[12:]...)
		p.m.received(i, in)
		p.write(at+0x200, le32(64))
		if r := sysRecvfrom(p, []uint64{fd, at, 2048, 0, at + 0x100, at + 0x200}); r != 60 || !bytes.Equal(p.read(at, 60), in) ||
			!bytes.Equal(p.read(at+0x100, uint64(p.u32(at+0x200))), unhexed("141b0000060006000180c2000003000000000000")) {
			t.Fatalf("recvfrom = %d: %x from %x", r, p.read(at, 60), p.read(at+0x100, 20))
		}
		if r := sysSetsockopt(p, []uint64{fd, 0, 6, group(1), 20}); r != 0 || len(rs.messages) != 1 || rs.messages[0].data[3] != rtmDelMaddr {
			t.Fatalf("NDRV_DELMULTICAST = %d, %v", r, rs.messages)
		}
		rs.messages = nil
		if r := sysSetsockopt(p, []uint64{fd, 0, 6, group(1), 20}); r != -eNXIO {
			t.Fatalf("NDRV_DELMULTICAST again = %d", r)
		}
		sysSetsockopt(p, []uint64{fd, 0, 5, group(1), 20})
		rs.messages = nil
		// Closed: its group, its family, and PF_NDRV, and the interface is down.
		if r := sysClose(p, []uint64{fd}); r != 0 || i.flags&iffUp != 0 || len(i.groups) != 0 || len(i.protocols) != 0 {
			t.Fatalf("close = %d, flags %#x, groups %d, protocols %v", r, i.flags, len(i.groups), i.protocols)
		}
		events("020000005a00000066657468000000000000000000000000ec21800001000000", "020000005a000000666574680000000000000000000000001b00000000000000", "020000005a00000066657468000000000000000000000000")
		if len(rs.messages) != 2 || rs.messages[0].data[3] != rtmDelMaddr || rs.messages[1].data[3] != rtmIfInfo {
			t.Fatalf("routing messages of close: %v", rs.messages)
		}
		_ = n
	})
}
