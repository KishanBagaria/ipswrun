package emulator

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// The dump of a machine with the card has the routes of the VM's (macOS 27.2, NET_RT_DUMP2 of
// its en0 and lo0) in their order and bytes, but for how many held each and how often it was
// used, which are said as none, and its hardware address, which a user is not shown.
func TestRouteDump(t *testing.T) {
	p := newProcess(t)
	mac, _ := hex.DecodeString("a2f49bb0a068")
	i := &kextIfnet{name: "en", unit: 0, typ: iftEther, mtu: 1500, flags: 0x8863, lladdr: mac, index: 5, attached: true}
	p.m.kext = newTestKextHost(t, p)
	p.m.kext.pcie = &pcieHost{net: &virtioNet{}}
	p.m.cardInterfaces = []*kextIfnet{i}
	own := [4]byte{192, 168, 64, 3}
	gw := sockaddrIn([4]byte{192, 168, 64, 1})
	gw[8] = 5
	p.m.routes4 = []*route4{
		{dst: [4]byte{192, 168, 64}, mask: [4]byte{255, 255, 255}, gateway: cardLink(i), flags: rtfUp | rtfCloning | rtfStatic, ifp: i, ifa: own, expire: 0x6b24da8b},
		{gateway: gw, flags: rtfUp | rtfGateway | rtfStatic | rtfPRCloning | rtfGlobal, ifp: i, ifa: own},
	}
	ll := [16]byte{0xfe, 0x80, 8: 0x04, 0x4b, 0x3f, 0x83, 0xc2, 0xc1, 0xee, 0x64}
	p.m.routes6 = []*route6{{dst: ll, plen: 128, flags: rtfUp | rtfHost | rtfLLInfo | rtfLocal | rtfIfScope, ifp: i, ifa: ll, local: true}}
	want := []string{
		// default
		"14050090 00000005 40010803 00000027 00000000 00000000 00000000 00000000 00000000 00000000 000005dc 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"10020000 00000000 00000000 00000000 10020000 c0a84001 05000000 00000000 00000000 10020000 c0a84003 00000000 00000000",
		// 127
		"14050094 00000001 00000901 00000027 00000000 00000000 00000000 00000000 00000000 00000000 00004000 00000000 00000000 0000c000 0000c000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"10020000 7f000000 00000000 00000000 10020000 7f000001 00000000 00000000 05ffffff ff000000 10020000 7f000001 00000000 00000000",
		// 127.0.0.1
		"1405008c 00000001 00200005 00000023 00000000 00000000 00000000 00000000 00000000 00000000 00004000 00000000 00000000 0000c000 0000c000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"10020000 7f000001 00000000 00000000 10020000 7f000001 00000000 00000000 10020000 7f000001 00000000 00000000",
		// 192.168.64
		"14050098 00000005 00000901 00000027 00000000 00000000 00000000 00000000 00000000 00000000 000005dc 00000000 6b24da8b 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"10020000 c0a84000 00000000 00000000 14120500 06000000 00000000 00000000 00000000 07ffffff ffffff00 10020000 c0a84003 00000000 00000000",
		// ::1
		"140500b0 00000001 00200405 00000023 00000000 00000000 00000000 00000000 00000000 00000000 00004000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000",
		// fe80::%lo0/64
		"140500c0 00000001 01010001 00000027 00000000 00000000 00000000 00000000 00000000 00000000 00004000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"1c1e0000 00000000 fe800001 00000000 00000000 00000000 00000000 1c1e0000 00000000 fe800001 00000000 00000000 00000001 00000000 10ffffff ffffffff ffffffff ffffffff 1c1e0000 00000000 fe800001 00000000 00000000 00000001 00000000",
		// fe80::1%lo0
		"140500a8 00000001 01200405 00000023 00000000 00000000 00000000 00000000 00000000 00000000 00004000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"1c1e0000 00000000 fe800001 00000000 00000000 00000001 00000000 14120100 18000000 00000000 00000000 00000000 1c1e0000 00000000 fe800001 00000000 00000000 00000001 00000000",
		// en0's link-local address, its hardware address not shown
		"140500a8 00000001 01200405 00000023 00000000 00000000 00000000 00000000 00000000 00000000 00004000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"1c1e0000 00000000 fe800005 00000000 044b3f83 c2c1ee64 00000000 14120500 06000600 02000000 00000000 00000000 1c1e0000 00000000 fe800005 00000000 044b3f83 c2c1ee64 00000000",
		// ff00::/8 of lo0, ff01::%lo0/32, ff02::%lo0/32
		"140500bc 00000001 01800101 00000027 00000000 00000000 00000000 00000000 00000000 00000000 00004000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"1c1e0000 00000000 ff000000 00000000 00000000 00000000 00000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000 09ffffff ffffffff ff000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000",
		"140500bc 00000001 01800101 00000027 00000000 00000000 00000000 00000000 00000000 00000000 00004000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"1c1e0000 00000000 ff010001 00000000 00000000 00000000 00000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000 0cffffff ffffffff ffffffff 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000",
		"140500bc 00000001 01800101 00000027 00000000 00000000 00000000 00000000 00000000 00000000 00004000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000|" +
			"1c1e0000 00000000 ff020001 00000000 00000000 00000000 00000000 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000 0cffffff ffffffff ffffffff 1c1e0000 00000000 00000000 00000000 00000000 00000001 00000000",
	}
	p.uid = 501
	routes := p.routeTable()
	if len(routes) != len(want) {
		t.Fatalf("%d routes, want %d", len(routes), len(want))
	}
	for k, r := range routes {
		head, addrs, _ := strings.Cut(want[k], "|")
		w := unhex(head) // the header's words as the probe printed them, numbers of the VM's order
		for at := 0; at < len(w); at += 4 {
			w[at], w[at+1], w[at+2], w[at+3] = w[at+3], w[at+2], w[at+1], w[at]
		}
		w = append(w, unhex(addrs)...)
		if got := r.message(0x14); !bytes.Equal(got, w) {
			t.Errorf("route %d:\n%x\nwant\n%x", k, got, w)
		}
	}
	// NET_RT_FLAGS of RTF_LLINFO: the routes of the newer domain with it (::1, fe80::1%lo0 and
	// en0's link-local address), none of the older's having it.
	onMain(func() {
		at := uint64(dataAddr)
		for _, c := range []struct {
			family int32
			n      int
		}{{pfInet, 0}, {pfInet6, 3}} {
			p.write(at+0x1000, le64(0x1000))
			if r := p.sysctlRoutes([]int32{4, 17, 0, c.family, netRouteFlags, 0x400}, at, at+0x1000, 0, nil); r != 0 {
				t.Fatalf("NET_RT_FLAGS of family %d = %d", c.family, r)
			}
			got, n := p.read(at, le.Uint64(p.read(at+0x1000, 8))), 0
			for len(got) > 0 {
				got, n = got[le.Uint16(got):], n+1
			}
			if n != c.n {
				t.Fatalf("NET_RT_FLAGS of family %d: %d routes, want %d", c.family, n, c.n)
			}
		}
	})
}

// configd's route by the loopback for what is sent to many on the local net is dumped where the
// tree has it, with the flags, metrics and addresses the kernel told of it taken away; a gateway
// whose name and address run past it is given as it is; a dump asked for with no length to hold
// what it has is ENOMEM.
func TestRouteDumpMulticastAndEdges(t *testing.T) {
	p := newProcess(t)
	p.m.multicastRoute = true
	routes := p.routeTable()
	k := slices.IndexFunc(routes, func(r dumpedRoute) bool { return r.family == domainInternet && r.key[0] == 224 })
	if k != 2 {
		t.Fatalf("224.0.0.0/24 is route %d, want 2 (after 127 and 127.0.0.1)", k)
	}
	want := slices.Clone(multicastRouteGone)
	want[3] = 4                                                                             // RTM_GET
	le.PutUint32(want[8:], 0x800901)                                                        // up, and not condemned or done
	want = append(want[:len(want)-len(routeLoopbackLink)-16], inetAddress(127, 0, 0, 1)...) // no interface by name
	le.PutUint16(want, uint16(len(want)))
	le.PutUint32(want[12:], rtaDst|rtaGateway|rtaNetmask|rtaIfa)
	want[4] = 1
	if got := routes[k].message(4); !bytes.Equal(got, want) {
		t.Errorf("224.0.0.0/24:\n%x\nwant\n%x", got, want)
	}

	p.uid = 501
	gw := append([]byte{20, 18, 2, 0, 6, 250, 6, 0}, make([]byte, 12)...)
	if got := p.scrubbedGateway(gw); !bytes.Equal(got, gw) {
		t.Errorf("a gateway whose name runs past it: %x", got)
	}

	onMain(func() {
		if r := p.sysctlRoutes([]int32{4, 17, 0, 0, netRouteDump, 0}, dataAddr, 0, 0, nil); r != -eNOMEM {
			t.Errorf("a dump with nowhere to say its length = %d, want ENOMEM", r)
		}
		if r := p.sysctlRoutes([]int32{4, 17, 0, 0, netRouteDump, 0}, 0, 0, 0, nil); r != 0 {
			t.Errorf("a dump with neither = %d, want 0", r)
		}
	})
}
