package emulator

import (
	"bytes"
	"testing"
)

// The card's interface as the machine's network layer answers of it (cardnet.go, cardroute.go):
// its flags and MTU by ioctl, an address given and taken away by root told to the routing
// sockets in the order and the bytes measured of a feth interface on macOS 27.2 (RTM_NEWADDR,
// then RTM_ADD of its subnet by the link; RTM_DELETE, condemned and down, then RTM_DELADDR),
// and an interface brought up told as an RTM_IFINFO of no addresses.
func TestCardInterface(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	p.m.kext = k
	p.uid = 0
	mac := []byte{0xa2, 0xf4, 0x9b, 0xb0, 0xa0, 0x68}
	i := &kextIfnet{name: "en", typ: iftEther, family: ifnetFamilyEther, mtu: 1500, flags: 0x8842, lladdr: mac, addrlen: 6, hdrlen: 14, attached: true, index: 2}
	k.ifnets = map[uint64]*kextIfnet{0x1000: i}
	p.m.cardInterfaces = []*kextIfnet{i}
	onMain(func() {
		fd := p.routeSocket(0)
		rs := p.fds[uint64(fd)].(*socketFD).sock.proto.(*routeSock)
		next := func() []byte {
			t.Helper()
			if len(rs.messages) == 0 {
				t.Fatalf("no message")
			}
			m := rs.messages[0].data
			rs.messages = rs.messages[1:]
			return m
		}
		req := uint64(dataAddr)
		ifreq := func(rest ...byte) {
			b := make([]byte, 64)
			copy(b, "en0")
			copy(b[16:], rest)
			p.write(req, b)
		}
		ifreq()
		if r := p.cardIoctl(i, false, 0xc0206911, req); r != 0 || le.Uint16(p.read(req+16, 2)) != 0x8842 {
			t.Fatalf("SIOCGIFFLAGS = %d, %#x", r, le.Uint16(p.read(req+16, 2)))
		}
		if r := p.cardIoctl(i, false, 0xc0206933, req); r != 0 || p.u32(req+16) != 1500 {
			t.Fatalf("SIOCGIFMTU = %d, %d", r, p.u32(req+16))
		}
		// Brought up: one RTM_IFINFO of 112 bytes and no addresses.
		k.ifnetSetFlags(i, iffUp, iffUp)
		if m := next(); len(m) != 112 || le.Uint16(m) != 112 || m[3] != rtmIfInfo || le.Uint32(m[4:]) != 0 {
			t.Fatalf("RTM_IFINFO: % x", m)
		}
		// SIOCAIFADDR of 192.168.64.3/24.
		ifreq(append(append(sockaddrIn([4]byte{192, 168, 64, 3}), make([]byte, 16)...), sockaddrIn([4]byte{255, 255, 255, 0})...)...)
		if r := p.cardIoctl(i, false, 0x8040691a, req); r != 0 {
			t.Fatalf("SIOCAIFADDR = %d", r)
		}
		m := next()
		if m[3] != rtmNewAddr || le.Uint32(m[4:]) != 0xb4 || le.Uint32(m[8:]) != 0x100 || !bytes.Equal(m[20:28], []byte{7, 2, 0, 0, 255, 255, 255, 0}) || !bytes.Contains(m, mac) {
			t.Fatalf("RTM_NEWADDR: % x", m)
		}
		m = next()
		want := []byte{7, 0xff, 0xff, 0xff, 255, 255, 255}
		if m[3] != 1 || len(m) != 135 || le.Uint32(m[8:]) != 0x101 || le.Uint32(m[12:]) != 7 || !bytes.Equal(m[len(m)-7:], want) || !bytes.Equal(m[92:100], []byte{16, 2, 0, 0, 192, 168, 64, 0}) {
			t.Fatalf("RTM_ADD: % x", m)
		}
		if r := p.cardIoctl(i, false, 0xc0206921, req); r != 0 || !bytes.Equal(p.read(req+16, 8), []byte{16, 2, 0, 0, 192, 168, 64, 3}) {
			t.Fatalf("SIOCGIFADDR = %d, % x", r, p.read(req+16, 8))
		}
		if r := p.cardIoctl(i, false, 0xc0206925, req); r != 0 || !bytes.Equal(p.read(req+16, 8), []byte{7, 2, 0, 0, 255, 255, 255, 0}) {
			t.Fatalf("SIOCGIFNETMASK = %d, % x", r, p.read(req+16, 8))
		}
		// SIOCDIFADDR: RTM_DELETE then RTM_DELADDR.
		ifreq(sockaddrIn([4]byte{192, 168, 64, 3})...)
		if r := p.cardIoctl(i, false, 0x80206919, req); r != 0 {
			t.Fatalf("SIOCDIFADDR = %d", r)
		}
		if m := next(); m[3] != 2 || le.Uint32(m[8:]) != 0x02000100 {
			t.Fatalf("RTM_DELETE: % x", m)
		}
		if m := next(); m[3] != rtmDelAddr || le.Uint32(m[8:]) != 0x101 {
			t.Fatalf("RTM_DELADDR: % x", m)
		}
		if len(i.in4) != 0 || len(p.m.routes4) != 0 {
			t.Fatalf("left: %v, %v", i.in4, p.m.routes4)
		}
		// Not root: EPERM.
		p.uid = 501
		if r := p.cardIoctl(i, false, 0x8040691a, req); r != -ePERM {
			t.Fatalf("SIOCAIFADDR as a user = %d", r)
		}
	})
}

// What the kernel says of the card's interface as measured of a feth interface on macOS 27.2:
// the address given to one with no protocol attaches it and brings it up; an address's mask
// changed is told as its route gone, the address as it was gone, the address as it is and its
// route made; an event's other end is where its subnet is sent to all; a route root deletes is
// reported condemned and down, of its interface; and the answers that are larger than four
// bytes are written whole.
func TestCardInterfaceChanges(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	p.m.kext = k
	p.uid = 0
	mac := []byte{0x66, 0x65, 0x74, 0x68, 0x00, 0x5a}
	i := &kextIfnet{name: "en", typ: iftEther, family: ifnetFamilyEther, mtu: 1500, flags: 0x8842, lladdr: mac, addrlen: 6, hdrlen: 14, attached: true, index: 2}
	k.ifnets = map[uint64]*kextIfnet{0x1000: i}
	p.m.cardInterfaces = []*kextIfnet{i}
	onMain(func() {
		fd := p.routeSocket(0)
		rs := p.fds[uint64(fd)].(*socketFD).sock.proto.(*routeSock)
		next := func() []byte {
			t.Helper()
			if len(rs.messages) == 0 {
				t.Fatalf("no message")
			}
			m := rs.messages[0].data
			rs.messages = rs.messages[1:]
			return m
		}
		req := uint64(dataAddr)
		ifreq := func(rest ...byte) {
			b := make([]byte, 0x110)
			for k := range b {
				b[k] = 0xee
			}
			copy(b, "en0\x00")
			copy(b[16:], rest)
			p.write(req, b)
		}
		add := func(mask [4]byte) {
			t.Helper()
			ifreq(append(append(sockaddrIn([4]byte{10, 99, 0, 5}), make([]byte, 16)...), sockaddrIn(mask)...)...)
			if r := p.cardIoctl(i, false, 0x8040691a, req); r != 0 {
				t.Fatalf("SIOCAIFADDR = %d", r)
			}
		}
		add([4]byte{255, 255, 255, 0})
		if i.flags&iffUp == 0 || !i.protocols[pfInet] {
			t.Fatalf("flags %#x, protocols %v", i.flags, i.protocols)
		}
		for _, kind := range []byte{rtmIfInfo, rtmNewAddr, 1} {
			if m := next(); m[3] != kind {
				t.Fatalf("message of type %d, want %d: % x", m[3], kind, m)
			}
		}
		add([4]byte{255, 255, 0, 0})
		for _, want := range []struct {
			kind  byte
			flags uint32
		}{{2, 0x02000100}, {rtmDelAddr, 0x101}, {rtmNewAddr, 0x100}, {1, 0x101}} {
			if m := next(); m[3] != want.kind || le.Uint32(m[8:]) != want.flags {
				t.Fatalf("message of type %d flags %#x, want %d %#x: % x", m[3], le.Uint32(m[8:]), want.kind, want.flags, m)
			}
		}
		if d := inetEventData(i, i.in4[0]); !bytes.Equal(d[len(d)-4:], []byte{10, 99, 255, 255}) {
			t.Fatalf("kev_in_data's other end % x", d[len(d)-4:])
		}
		// root deletes the subnet's route.
		del := routeMessageHead(92, 2, rtfUp, rtaDst|rtaNetmask)
		del = append(del, sockaddrIn([4]byte{10, 99, 0, 0})...)
		del = append(del, 6, 2, 0, 0, 255, 255, 0, 0)
		le.PutUint16(del, uint16(len(del)))
		if r, ok := p.cardRouteSend(nil, del); !ok || r != int64(len(del)) {
			t.Fatalf("RTM_DELETE = %d, %v", r, ok)
		}
		if m := next(); m[3] != 2 || le.Uint32(m[8:]) != 0x02000140 || le.Uint16(m[4:]) != 2 || le.Uint32(m[12:]) != 7 || len(m) != 92+16+20+8 {
			t.Fatalf("RTM_DELETE report: % x", m)
		}
		ifreq()
		if r := p.cardIoctl(i, false, 0xc02069d9, req); r != 0 || le.Uint64(p.read(req+16, 8)) != 2 {
			t.Fatalf("SIOCGIFGENERATIONID = %d, % x", r, p.read(req+16, 8))
		}
		if r := p.cardIoctl(i, false, 0xc1006992, req); r != 0 || !bytes.Equal(p.read(req+0x100, 0x10), bytes.Repeat([]byte{0xee}, 16)) || p.read(req+0xff, 1)[0] != 0 {
			t.Fatalf("SIOCGIFLINKPARAMS = %d, % x", r, p.read(req+16, 0x100))
		}
	})
	if ifreqRequest(0xc0106981) || !ifreqRequest(0x80206941) {
		t.Fatalf("SIOCIFGCLONERS is taken to name an interface, or SIOCDIFPHYADDR not")
	}
}
