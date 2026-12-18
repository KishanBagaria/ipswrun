package emulator

import (
	"bytes"
	"encoding/hex"
	"slices"
	"testing"
)

// RTM_GET of an address of the card's subnet with no route of its own is answered by the
// subnet's route, not cloned, as the VM's en0 answered one (macOS 27.2): but for the flags,
// whose STATIC the VM's route has of configd, and its expiry.
func TestCardRouteGet(t *testing.T) {
	p := newProcess(t)
	mac, _ := hex.DecodeString("a2f49bb0a068")
	i := &kextIfnet{name: "en", unit: 0, typ: iftEther, mtu: 1500, flags: 0x8863, lladdr: mac, index: 5}
	p.m.kext = newTestKextHost(t, p)
	p.m.kext.pcie = &pcieHost{net: &virtioNet{}}
	p.m.cardInterfaces = []*kextIfnet{i}
	p.m.routes4 = []*route4{{dst: [4]byte{192, 168, 64}, mask: [4]byte{255, 255, 255}, gateway: cardLink(i), flags: rtfUp | rtfCloning | rtfStatic, ifp: i, ifa: [4]byte{192, 168, 64, 3}}}
	req := routeMessageHead(108, 4, 0, rtaDst|rtaIfp|rtaIfa)
	req = append(req, inetAddress(192, 168, 64, 200)...)
	got, errno, ok := p.cardRouteGet(req, req[92:], rtaDst|rtaIfp|rtaIfa)
	// As measured, but for who asked, the number they gave it and the route's expiry.
	want, _ := hex.DecodeString("ac000504050000004109000037000000030600001600000000000000000000000000000000000000dc050000000000008bda246b0000000000000000000000000000000000000000000000000000000000000000000000000000000010020000c0a840000000000000000000141205000600000000000000000000000000000007ffffffffffff001412050006030600656e30a2f49bb0a06800000010020000c0a840030000000000000000")
	clear(want[16:24])
	clear(want[48:52])
	if !ok || errno != 0 || !bytes.Equal(got, want) {
		t.Fatalf("RTM_GET = %v %d\n%x\nwant\n%x", ok, errno, got, want)
	}
	scoped := slices.Clone(req)
	le.PutUint32(scoped[8:], rtfIfScope|rtfUp)
	if _, _, ok := p.cardRouteGet(scoped, scoped[92:], rtaDst); ok {
		t.Fatal("RTM_GET of RTF_IFSCOPE was answered by the unscoped table")
	}
	le.PutUint32(scoped[8:], rtfProxy)
	if _, errno, ok := p.cardRouteGet(scoped, scoped[92:], rtaDst); !ok || errno != eINVAL {
		t.Fatalf("RTM_GET of RTF_PROXY = %v %d", ok, errno)
	}
	// One beyond the subnet falls to the default route, whose mask is of sa_len 0 in four
	// bytes, as the VM answered a lookup of 17.1.1.1.
	p.m.routes4 = append(p.m.routes4, &route4{gateway: sockaddrIn([4]byte{192, 168, 64, 1}), flags: rtfUp | rtfGateway | rtfStatic, ifp: i, ifa: [4]byte{192, 168, 64, 3}})
	far := slices.Clone(req)
	copy(far[92:], inetAddress(17, 1, 1, 1))
	if got, _, ok := p.cardRouteGet(far, far[92:], rtaDst); !ok || !bytes.Equal(got[92+32:92+36], []byte{0, 0, 0, 0}) {
		t.Fatalf("RTM_GET of 17.1.1.1 = %v %x", ok, got)
	}
	// SIOCSIFORDER of numbers where nothing is mapped is EFAULT.
	p.uid = 0
	at := uint64(dataAddr)
	p.write(at, append(le32(1, 0), le64(0x10)...))
	if r := p.interfaceOrder(at); r != -eFAULT {
		t.Fatalf("SIOCSIFORDER of an unmapped list = %d", r)
	}
	p.m.routes4 = nil
	if _, errno, ok := p.cardRouteGet(req, req[92:], rtaDst); !ok || errno != eSRCH {
		t.Fatalf("RTM_GET with no route = %v %d", ok, errno)
	}
}
