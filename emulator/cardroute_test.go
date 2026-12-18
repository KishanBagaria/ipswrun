package emulator

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// RTM_GET of an address of the card's subnet with no route of its own is answered by the
// subnet's route, not cloned, as the VM's en0 answered one (macOS 27.2).
func TestCardRouteGet(t *testing.T) {
	p := newProcess(t)
	mac, _ := hex.DecodeString("a2f49bb0a068")
	i := &kextIfnet{name: "en", unit: 0, typ: iftEther, mtu: 1500, flags: 0x8863, lladdr: mac, index: 5}
	p.m.kext = newTestKextHost(t, p)
	p.m.kext.pcie = &pcieHost{net: &virtioNet{}}
	p.m.cardInterfaces = []*kextIfnet{i}
	p.m.routes4 = []*route4{{dst: [4]byte{192, 168, 64}, mask: [4]byte{255, 255, 255}, gateway: cardLink(i), flags: rtfUp | rtfCloning | rtfStatic, ifp: i, ifa: [4]byte{192, 168, 64, 3}, expire: 0x6b24da8b}}
	req := routeMessageHead(108, 4, 0, rtaDst|rtaIfp|rtaIfa)
	req = append(req, inetAddress(192, 168, 64, 200)...)
	got, errno, ok := p.cardRouteGet(req, req[92:], rtaDst|rtaIfp|rtaIfa)
	// As measured, but for who asked and the number they gave it.
	want, _ := hex.DecodeString("ac000504050000004109000037000000030600001600000000000000000000000000000000000000dc050000000000008bda246b0000000000000000000000000000000000000000000000000000000000000000000000000000000010020000c0a840000000000000000000141205000600000000000000000000000000000007ffffffffffff001412050006030600656e30a2f49bb0a06800000010020000c0a840030000000000000000")
	clear(want[16:24])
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

// What NECP says of a remote on a machine with the card, as the VM's scutil --dns showed its
// name server (Reachable, Directly Reachable Address): the machine's own address is local and
// direct, one on the subnet direct, and one beyond, by the default route, of the Internet.
func TestNECPCardRouteFlags(t *testing.T) {
	p := newProcess(t)
	i := &kextIfnet{name: "en", unit: 0, typ: iftEther, mtu: 1500, flags: 0x8863, index: 2, in4: []cardAddr4{{addr: [4]byte{192, 168, 64, 2}}}}
	p.m.cardInterfaces = []*kextIfnet{i}
	own := [4]byte{192, 168, 64, 2}
	p.m.routes4 = []*route4{
		{dst: [4]byte{192, 168, 64}, mask: [4]byte{255, 255, 255}, gateway: cardLink(i), flags: rtfUp | rtfCloning | rtfStatic, ifp: i, ifa: own},
		{gateway: sockaddrIn([4]byte{192, 168, 64, 1}), flags: rtfUp | rtfGateway | rtfStatic | rtfGlobal, ifp: i, ifa: own},
	}
	for _, c := range []struct {
		to   [4]byte
		want uint32
	}{
		{own, necpClientResultFlagIsLocal | necpClientResultFlagIsDirect},
		{[4]byte{192, 168, 64, 1}, necpClientResultFlagIsDirect},
		{[4]byte{17, 1, 1, 1}, necpClientResultFlagIsGlobalInternet},
	} {
		if got, ok := p.necpCardRoute(sockaddrIn(c.to)); got != c.want || !ok {
			t.Errorf("flags of %v = %#x %v, want %#x", c.to, got, ok, c.want)
		}
	}
	if got, ok := p.necpCardRoute(nil); got != necpClientResultFlagIsGlobalInternet || !ok {
		t.Errorf("flags of no remote = %#x %v", got, ok)
	}
	// A global address of the newer domain has no route (the card has no router of it), and
	// with no default route nor does one beyond the subnet.
	if _, ok := p.necpCardRoute(sockaddrIn6([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}, 0)); ok {
		t.Errorf("a route for 2001:db8::1")
	}
	p.m.routes4 = p.m.routes4[:1]
	if _, ok := p.necpCardRoute(sockaddrIn([4]byte{17, 1, 1, 1})); ok {
		t.Errorf("a route for 17.1.1.1 with no default route")
	}
}

// A machine with the card is not snapshotted, and says why.
func TestCardSnapshotRefused(t *testing.T) {
	p := newProcess(t)
	p.m.kext = newTestKextHost(t, p)
	p.m.kext.pcie = &pcieHost{net: &virtioNet{}}
	if _, err := p.m.Snapshot(); err == nil || !strings.Contains(err.Error(), "network card (a virtual Mac run with --network)") {
		t.Fatalf("snapshot of a machine with the card: %v", err)
	}
}

// A virtual Mac run with --network has its card before the kernel's drivers have found it: it
// is not told of the host's interface meanwhile, and its machine is not snapshotted.
func TestCardBeforeKextHost(t *testing.T) {
	p := newProcess(t)
	p.m.cfg.Network = true
	p.m.cfg.OS = map[string]string{"model": "VirtualMac2,1"}
	if !p.m.hasCard() || p.m.outside() != nil {
		t.Fatalf("before the kext host: card %v, outside %v", p.m.hasCard(), p.m.outside())
	}
	if _, err := p.m.Snapshot(); err == nil {
		t.Fatal("snapshot of a virtual Mac run with --network")
	}
	p.m.cfg.OS["model"] = "Mac14,2"
	if p.m.hasCard() {
		t.Fatal("a model with no virtual platform's bus has the card")
	}
}
