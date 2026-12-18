package emulator

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

// A link-local address started on the card's interface as IPConfiguration starts it
// (SIOCLL_START), against what a feth interface told and sent on macOS 27.2: an interface of the
// same name, number and hardware address is told the same routing messages and events in the
// same bytes, sends the same multicast listener report and a neighbour solicitation of the
// address, is optimistic until duplicate address detection ends, and has the address taken away
// by SIOCLL_STOP.
func TestCardLinkLocal(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	k.mbufMLen, k.mbufMHLen, k.mbufMinCl = 0x120, 0x120, 0x240
	p.m.kext = k
	p.uid = 0
	p.m.bootIdentity.Hostname, p.m.bootIdentity.HostnameSet = "Manageds-Virtual-Machine", true
	mac := []byte{0x66, 0x65, 0x74, 0x68, 0x00, 0x5a}
	i := &kextIfnet{name: "feth", unit: 90, typ: iftEther, family: ifnetFamilyEther, mtu: 1500, flags: 0x8843, lladdr: mac, addrlen: 6, hdrlen: 14,
		attached: true, index: 12, start: 0x1234, protocols: map[uint32]bool{pfInet6: true}}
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
		fd := p.routeSocket(0)
		rs := p.fds[uint64(fd)].(*socketFD).sock.proto.(*routeSock)
		k.callDepth = 1 // the driver is not run: what it is to send stays on its queue
		req := uint64(dataAddr)
		b := make([]byte, 128)
		copy(b, "feth90")
		p.write(req, b)
		if r := p.cardIoctl(i, true, 0xc0806982, req); r != 0 {
			t.Fatalf("SIOCLL_START = %d", r)
		}
		for n, want := range []string{
			"6000050c34000000000100000c000000000000001c1e000000000000ffffffffffffffff00000000000000000000000014120c000606060066657468393066657468005a1c1e000000000000fe80000c00000000646574fffe68005a00000000",
			"8c0005010c0000000504200103000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001c1e000000000000fe80000c00000000646574fffe68005a0000000014120c000600060066657468005a000000000000",
			"5400050f32000000000000000c00000014120000000006003333ff68005a00000000000014120c000606060066657468393066657468005a1c1e000000000000ff02000c0000000000000001ff68005a00000000",
			"5400050f32000000000000000c000000141200000000060033330000000100000000000014120c000606060066657468393066657468005a1c1e000000000000ff02000c00000000000000000000000100000000",
			"5400050f32000000000000000c00000014120000000006003333ff710e9300000000000014120c000606060066657468393066657468005a1c1e000000000000ff02000c0000000000000002ff710e9300000000",
			"5400050f32000000000000000c000000141200000000060033330000000100000000000014120c000606060066657468393066657468005a1c1e000000000000ff01000c00000000000000000000000100000000",
			"d8000501000000004101000137000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001c1e000000000000fe80000c0000000000000000000000000000000014120c00060000000000000000000000000000001cffffffffffffffffffffffffffffff00000000000000000000000014120c000606060066657468393066657468005a1c1e000000000000fe80000c00000000646574fffe68005a00000000",
		} {
			if len(rs.messages) == 0 {
				t.Fatalf("message %d: none", n)
			}
			if got := rs.messages[0].data; !bytes.Equal(got, unhexed(want)) {
				t.Fatalf("message %d:\n got %x\nwant %s", n, got, want)
			}
			rs.messages = rs.messages[1:]
		}
		if len(rs.messages) != 0 {
			t.Fatalf("more messages: %x", rs.messages[0].data)
		}
		event := unhexed("020000005a000000666574680000000000000000000000001c1e000000000000fe80000c00000000646574fffe68005a0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001c1e000000000000ffffffffffffffff00000000000000000000000040000000000200000000000000000000ffffffffffffffff0000000000000000")
		if got := inet6EventData(i, i.in6[0]); !bytes.Equal(got, event) {
			t.Fatalf("kev_in6_data:\n got %x\nwant %x", got, event)
		}
		// What it sends: the report of the solicited-node group first, as measured; then
		// the solicitation, whose nonce (and so checksum) is new each time.
		var frames [][]byte
		for _, m := range i.sndq {
			frames = append(frames, k.mbufBytes(m))
		}
		report := unhexed("333300000016666574680" + "05a86dd6000000000240001fe80000000000000646574fffe68005aff0200000000000000000000000000163a000100050200008f00981f0000000104000000ff0200000000000000000001ff68005a")
		if len(frames) == 0 || !bytes.Equal(frames[0], report) {
			t.Fatalf("first frame %x, want %x", frames, report)
		}
		ns := unhexed("3333ff68005a66657468005a86dd6000000000203aff00000000000000000000000000000000ff0200000000000000000001ff68005a8700")
		var found bool
		for _, f := range frames {
			if len(f) == 86 && bytes.Equal(f[:len(ns)], ns) && bytes.Equal(f[58:78], unhexed("00000000fe80000000000000646574fffe68005a")) && f[78] == 14 && f[79] == 1 {
				found = true
			}
		}
		if !found {
			t.Fatalf("no neighbour solicitation among %x", frames)
		}
		// SIOCGIFAFLAG_IN6: optimistic, then not once DAD is done.
		ask := make([]byte, 48)
		copy(ask, "feth90")
		copy(ask[16:], sockaddrIn6(i.in6[0].addr, 0))
		le.PutUint32(ask[16+24:], 12)
		p.write(req, ask)
		if r := p.cardIoctl(i, true, 0xc1206949, req); r != 0 || p.u32(req+16) != 0x200 {
			t.Fatalf("SIOCGIFAFLAG_IN6 = %d, %#x", r, p.u32(req+16))
		}
		p.m.runNetTimers(p.m.clock.now().Add(2 * time.Second))
		p.write(req, ask)
		if r := p.cardIoctl(i, true, 0xc1206949, req); r != 0 || p.u32(req+16) != 0 {
			t.Fatalf("SIOCGIFAFLAG_IN6 after DAD = %d, %#x", r, p.u32(req+16))
		}
		// SIOCLL_STOP: as measured, the address's route, the address, the groups and the prefix.
		rs.messages = nil
		p.write(req, b)
		if r := p.cardIoctl(i, true, 0xc1206983, req); r != 0 || len(i.in6) != 0 {
			t.Fatalf("SIOCLL_STOP = %d, left %v", r, i.in6)
		}
		var kinds []byte
		for _, m := range rs.messages {
			kinds = append(kinds, m.data[3])
		}
		if !bytes.Equal(kinds, []byte{2, rtmDelAddr, rtmDelMaddr, rtmDelMaddr, 2, rtmDelMaddr, rtmDelMaddr}) {
			t.Fatalf("SIOCLL_STOP told %v", kinds)
		}
		if got, want := rs.messages[0].data, unhexed("8c0005020c0000000400200303000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001c1e000000000000fe80000c00000000646574fffe68005a0000000014120c000600060066657468005a000000000000"); !bytes.Equal(got, want) {
			t.Fatalf("RTM_DELETE:\n got %x\nwant %x", got, want)
		}
		if got, want := rs.messages[4].data, unhexed("d8000502000000004001000337000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001c1e000000000000fe80000c0000000000000000000000000000000014120c00060000000000000000000000000000001cffffffffffffffffffffffffffffff00000000000000000000000014120c000606060066657468393066657468005a1c1e000000000000fe80000c00000000646574fffe68005a00000000"); !bytes.Equal(got, want) {
			t.Fatalf("RTM_DELETE of the prefix:\n got %x\nwant %x", got, want)
		}
		if len(i.groups) != 0 || len(p.m.routes6) != 0 {
			t.Fatalf("left groups %d, routes %d", len(i.groups), len(p.m.routes6))
		}

		// Given again: the groups of the newer domain and of the link are listed by their own
		// family; the timer of an address given before does not end the new one's DAD; and
		// the node-information group joined is the one left, though the host name changed.
		p.write(req, b)
		if r := p.cardIoctl(i, true, 0xc0806982, req); r != 0 {
			t.Fatalf("SIOCLL_START again = %d", r)
		}
		for _, c := range []struct {
			family int32
			size   int
		}{{pfInet6, 4}, {18, 3}, {0, 7}} {
			if got := p.cardGroupList(i, c.family); bytes.Count(got, []byte{5, rtmNewMaddr2}) != c.size {
				t.Fatalf("groups of family %d: %x", c.family, got)
			}
		}
		i.in6[0].seq-- // as if the timer were of an address given before
		p.m.runNetTimers(p.m.clock.now().Add(2 * time.Second))
		if i.in6[0].flags&in6IffOptimistic == 0 {
			t.Fatal("a timer of an earlier address ended DAD")
		}
		p.m.bootIdentity.Hostname = "Another-Name"
		p.write(req, b)
		if r := p.cardIoctl(i, true, 0xc1206983, req); r != 0 || len(i.groups) != 0 {
			t.Fatalf("SIOCLL_STOP after a new host name = %d, left %d groups", r, len(i.groups))
		}

		// A raw packet to a group of the link: the hop limit IPV6_HOPLIMIT gives; EINVAL of a
		// checksum offset below -1; one beyond the MTU stops.
		p.write(req, b)
		p.cardIoctl(i, true, 0xc0806982, req)
		i.sndq = nil
		ic := &icmp{six: true, proto: 255, cksum: -1}
		group := [16]byte{0xff, 0x02, 15: 2}
		if r := p.cardRawSend6(ic, i, nil, group, 0, 255, true, []byte{1, 2}); r != 2 || len(i.sndq) != 1 || k.mbufBytes(i.sndq[0])[14+7] != 255 {
			t.Fatalf("send with IPV6_HOPLIMIT 255 = %d, %d frames", r, len(i.sndq))
		}
		ic.cksum = -2
		if r := p.cardRawSend6(ic, i, nil, group, 0, 0, false, []byte{1, 2}); r != -eINVAL {
			t.Fatalf("send with checksum offset -2 = %d", r)
		}
	})
}
