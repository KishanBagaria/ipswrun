package emulator

import (
	"bytes"
	"slices"
	"testing"
)

// A packet is made of as many mbufs and clusters as m_allocpacket_internal makes it of, its
// data read back across them (mbuf_copydata), and an interface is allocated, checked and
// attached as ifnet_allocate_extended and ifnet_attach do (kext_mbuf.go, kext_ifnet.go).
func TestKextMbufsAndInterfaces(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	k.mbufMLen, k.mbufMHLen, k.mbufMinCl = 0x120, 0x120, 0x240 // macOS 27.2's

	const page = kextImageBase + 0x20000
	k.mapZero(page, 4*pageSize, protAll)
	call := func(fn kextKPIHandler, args ...uint64) uint64 {
		for i, a := range args {
			k.setX(i, a)
		}
		fn(k)
		return k.x(0)
	}
	chain := func(at uint64) (sizes []uint64) {
		for ; at != 0; at = k.mbufs[at].next {
			sizes = append(sizes, k.mbufs[at].size)
		}
		return sizes
	}
	onMain(func() {
		out, chunks := page, page+8
		for _, c := range []struct {
			length uint64
			sizes  []uint64
		}{
			{100, []uint64{0x120}},
			{0x200, []uint64{0x120, 0x120}},
			{1518, []uint64{2048}},
			{3000, []uint64{4096}},
			{9000, []uint64{16384}},
			{20000, []uint64{16384, 4096}},
		} {
			k.write(chunks, le32(0))
			if err := call(kpiMbufAllocPacket, 1, c.length, chunks, out); err != 0 {
				t.Fatalf("mbuf_allocpacket(%d) = %d", c.length, err)
			}
			first := k.u64(out)
			if got := chain(first); !slices.Equal(got, c.sizes) || uint64(k.u32(chunks)) != uint64(len(c.sizes)) {
				t.Errorf("mbuf_allocpacket(%d): %v in %d, want %v", c.length, got, k.u32(chunks), c.sizes)
			}
			if k.mbufs[first].flags&mbufPkthdr == 0 || call(kpiMbufLen, first) != 0 {
				t.Errorf("mbuf_allocpacket(%d): its first has flags %#x and length %d", c.length, k.mbufs[first].flags, k.mbufs[first].len)
			}
			call(kpiMbufFreem, first)
		}
		k.write(chunks, le32(1))
		if err := call(kpiMbufAllocPacket, 1, 20000, chunks, out); err != eNOBUFS || k.u32(chunks) != 2 {
			t.Errorf("mbuf_allocpacket of two segments in one = %d, %d", err, k.u32(chunks))
		}

		// Data across a chain, read from an offset in its second mbuf.
		call(kpiMbufGetHdr, 1, 1, out)
		a := k.u64(out)
		call(kpiMbufGet, 1, 1, out)
		b := k.u64(out)
		call(kpiMbufSetNext, a, b)
		k.write(call(kpiMbufData, a), []byte("hello, "))
		call(kpiMbufSetLen, a, 7)
		k.write(call(kpiMbufData, b), []byte("world"))
		call(kpiMbufSetLen, b, 5)
		if err := call(kpiMbufCopyData, a, 9, 3, page+0x100); err != 0 || !bytes.Equal(k.read(page+0x100, 3), []byte("rld")) {
			t.Errorf("mbuf_copydata = %d, %q", err, k.read(page+0x100, 3))
		}
		if err := call(kpiMbufCopyData, a, 9, 4, page+0x100); err != eINVAL {
			t.Errorf("mbuf_copydata past the chain = %d", err)
		}
		if err := call(kpiMbufSetFlags, a, mbufPkthdr|mbufExt); err != eINVAL {
			t.Errorf("mbuf_setflags giving M_EXT = %d", err)
		}
		call(kpiMbufFreem, a)
		if len(k.mbufs) != 0 {
			t.Errorf("%d mbufs left", len(k.mbufs))
		}

		// An interface: a version that is not the kernel's is EINVAL, and one of the new model
		// with a start is attached as the interface after the loopback.
		init := page + 0x1000
		name := page + 0x200
		k.write(name, []byte("en\x00"))
		k.write(init, le32(1, ifnetInitLen, 0))
		k.write(init+0x20, le64(name))
		k.write(init+0x28, le32(0, 6, 6)) // unit, IFNET_FAMILY_ETHERNET, IFT_ETHER
		k.write(init+0x48, le64(page+0x300))
		if err := call(kpiIfnetAllocateExtended, init, out); err != eINVAL {
			t.Errorf("ifnet_allocate_extended of version 1 = %d", err)
		}
		k.write(init, le32(ifnetInitVersion))
		if err := call(kpiIfnetAllocateExtended, init, out); err != 0 {
			t.Fatalf("ifnet_allocate_extended = %d", err)
		}
		ifp := k.u64(out)
		sdl := page + 0x400
		k.write(sdl, []byte{20, 18, 0, 0, 6, 0, 6, 0, 0xa2, 0xf4, 0x9b, 0xb0, 0xa0, 0x68})
		if err := call(kpiIfnetAttach, ifp, sdl); err != 0 {
			t.Fatalf("ifnet_attach = %d", err)
		}
		i := k.ifnets[ifp]
		if i.index != 2 || i.eflags&ifefTXStart == 0 || !bytes.Equal(i.lladdr, []byte{0xa2, 0xf4, 0x9b, 0xb0, 0xa0, 0x68}) || k.cstr(call(kpiIfnetName, ifp)) != "en" {
			t.Errorf("attached: index %d, eflags %#x, address %x, name %q", i.index, i.eflags, i.lladdr, k.cstr(call(kpiIfnetName, ifp)))
		}
		if i.eflags != ifefTXStart || !bytes.Equal(i.netEventData(), append(le32(6, 0), "en\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"...)) {
			t.Errorf("eflags %#x (want IFEF_TXSTART, 0x80), event data % x", i.eflags, i.netEventData())
		}
		if err := call(kpiIfnetDequeue, ifp, out); err != eAGAIN {
			t.Errorf("ifnet_dequeue of nothing = %d", err)
		}
		// What is enqueued has the driver told to start.
		call(kpiMbufGetHdr, 1, 1, out)
		pkt := k.u64(out)
		if err := call(kpiIfnetEnqueue, ifp, pkt); err != 0 || !slices.Equal(k.ifnetStarts, []uint64{ifp}) {
			t.Errorf("ifnet_enqueue = %d, starts %#x", err, k.ifnetStarts)
		}
		if err := call(kpiIfnetDequeue, ifp, out); err != 0 || k.u64(out) != pkt {
			t.Errorf("ifnet_dequeue = %d, %#x", err, k.u64(out))
		}
		k.ifnetStarts = nil
		call(kpiMbufFreem, pkt)
		// ifnet_dequeue_multi: as many as asked, linked, how many and their bytes.
		var pkts []uint64
		for range 3 {
			call(kpiMbufGetHdr, 1, 1, out)
			pkts = append(pkts, k.u64(out))
			k.mbufs[k.u64(out)].pktLen = 10
			call(kpiIfnetEnqueue, ifp, k.u64(out))
		}
		head, tail, cnt, n := out+8, out+16, out+24, out+28
		if err := call(kpiIfnetDequeueMulti, ifp, 2, head, tail, cnt, n); err != 0 || k.u64(head) != pkts[0] || k.u64(tail) != pkts[1] ||
			k.mbufs[pkts[0]].nextpkt != pkts[1] || k.mbufs[pkts[1]].nextpkt != 0 || k.u32(cnt) != 2 || k.u32(n) != 20 || len(i.sndq) != 1 {
			t.Errorf("ifnet_dequeue_multi = %d: head %#x tail %#x count %d bytes %d, left %d", err, k.u64(head), k.u64(tail), k.u32(cnt), k.u32(n), len(i.sndq))
		}
		call(kpiIfnetDequeueMulti, ifp, 2, head, 0, 0, 0)
		if err := call(kpiIfnetDequeueMulti, ifp, 2, head, 0, cnt, 0); err != eAGAIN || k.u64(head) != 0 || k.u32(cnt) != 0 {
			t.Errorf("ifnet_dequeue_multi of nothing = %d, head %#x", err, k.u64(head))
		}
		for _, m := range pkts {
			call(kpiMbufFreem, m)
		}
		k.ifnetStarts = nil
		// The groups it listens to, as its driver reads them.
		i.groups = []*cardGroup{{addr: []byte{0xff, 2, 15: 1}, refs: 1}, {addr: []byte{0x33, 0x33, 0, 0, 0, 1}, refs: 1}}
		if err := call(kpiIfnetGetMulticastList, ifp, out); err != 0 {
			t.Fatalf("ifnet_get_multicast_list = %d", err)
		}
		list := k.u64(out)
		sa := page + 0x500
		if err := call(kpiIfmaddrAddress, k.u64(list+8), sa, 20); err != 0 || !bytes.Equal(k.read(sa, 14), []byte{20, 18, 0, 0, 0, 0, 6, 0, 0x33, 0x33, 0, 0, 0, 1}) || k.u64(list+16) != 0 {
			t.Errorf("ifmaddr_address of the link's group = %d, % x", err, k.read(sa, 20))
		}
		if err := call(kpiIfmaddrAddress, k.u64(list), sa, 16); err != eMSGSIZE {
			t.Errorf("ifmaddr_address of a group of the newer domain into 16 bytes = %d", err)
		}
		call(kpiIfnetFreeMulticastList, list)
		if err := call(kpiIfnetSetLladdr, ifp, sdl+8, 4); err != eINVAL {
			t.Errorf("ifnet_set_lladdr of 4 bytes = %d", err)
		}
	})
}
