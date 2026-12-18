package emulator

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// The network's host answers a DHCP discover and an ARP request for its address as the VM's
// host answered a probe's (macOS 27.2): the reply's addresses, lengths, flags and options, but
// for the address offered (the VM's was .3 of its host's leases), the packet's identification
// and checksums, and the server's name, which is the host's.
func TestWireDHCPAndARP(t *testing.T) {
	var got [][]byte
	w := &wire{host: []byte{0x62, 0x3e, 0x5f, 0x54, 0x79, 0x64}, name: "host.local", deliver: func(f []byte) { got = append(got, f) }}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	mac := unhex("a2f49bb0a068")
	d := make([]byte, 300)
	copy(d, unhex("010106005a5a1234000080000000000000000000000000000000000000000000"))
	copy(d[28:], mac)
	copy(d[236:], unhex("6382536335010137040103060fff"))
	ip := append(unhex("450001480000000040110000"), 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)
	u := append(unhex("004400430134"+"0000"), d...)
	frame := append(append(append(unhex("ffffffffffff"), mac...), 8, 0), append(ip, u...)...)
	w.fromMachine(frame)
	if len(got) != 1 || len(got[0]) != 342 {
		t.Fatalf("offers %d", len(got))
	}
	r := got[0]
	want := unhex("ffffffffffff623e5f547964080045000148" + "0001" + "0000ff11" + "0000" + "c0a84001ffffffff" + "004300440134" + "0000" +
		"020106005a5a12340000800000000000c0a84002c0a8400100000000a2f49bb0a06800000000000000000000")
	clear(r[24:26]) // the IP checksum
	clear(r[40:42]) // the UDP checksum
	if !bytes.Equal(r[:86], want) {
		t.Fatalf("offer\n%x\nwant\n%x", r[:86], want)
	}
	if opts := unhex("638253633501023604c0a84001330400000e100104ffffff000304c0a840010604c0a84001ff"); !bytes.Equal(r[42+236:42+236+len(opts)], opts) || len(bytes.Trim(r[42+236+len(opts):], "\x00")) != 0 || string(bytes.Trim(r[42+44:42+236], "\x00")) != w.name {
		t.Fatalf("offer's options %x", r[42+236:])
	}
	// An ARP request for the host's address; and one for another, which nobody answers.
	got = nil
	arp := append(append(append(unhex("ffffffffffff"), mac...), unhex("08060001080006040001")...), mac...)
	arp = append(append(arp, 192, 168, 64, 3), 0, 0, 0, 0, 0, 0, 192, 168, 64, 1)
	w.fromMachine(arp)
	arp[41] = 77
	w.fromMachine(arp)
	if len(got) != 1 || !bytes.Equal(got[0], unhex("a2f49bb0a068623e5f54796408060001080006040002623e5f547964c0a84001a2f49bb0a068c0a84003")) {
		t.Fatalf("ARP replies %x", got)
	}
}

// Malformed frames are refused, not taken: an IPv4 datagram whose total length is shorter than
// its headers, to the machine; and a DHCP request whose server identifier is not four bytes.
func TestWireMalformed(t *testing.T) {
	m := &Machine{}
	i := &kextIfnet{in4: []cardAddr4{{addr: [4]byte{192, 168, 64, 2}}}}
	f := make([]byte, 60)
	f[12], f[13] = 8, 0
	ip := f[14:]
	ip[0], ip[3], ip[8], ip[9] = 0x45, 20, 64, 17
	copy(ip[16:], []byte{192, 168, 64, 2})
	le.PutUint16(ip[10:], 0)
	sum := inetSum(ip[:20])
	ip[10], ip[11] = byte(sum>>8), byte(sum)
	if inetSum(ip[:20]) != 0 {
		t.Fatalf("checksum %x", inetSum(ip[:20]))
	}
	if m.cardInput(i, f) {
		t.Fatal("a datagram shorter than its headers was taken")
	}
	var got [][]byte
	w := &wire{host: make([]byte, 6), deliver: func(f []byte) { got = append(got, f) }}
	d := make([]byte, 300)
	d[0], d[1], d[2] = 1, 1, 6
	copy(d[236:], []byte{0x63, 0x82, 0x53, 0x63, 53, 1, 3, 54, 1, 7, 255})
	if w.dhcp(make([]byte, 6), nil, d) || len(got) != 0 {
		t.Fatal("a request with a server identifier of one byte was answered")
	}
}

// Only a reply from the resolver a socket's queries to the network's name server went to is
// said to come from the name server; one from it to a socket that asked it directly is not.
func TestFromBeyondNameServer(t *testing.T) {
	m := &Machine{}
	ns := [4]byte{8, 8, 8, 8}
	from := sockaddrIn(ns)
	from[3] = 53
	if got := m.fromBeyond(&udp{}, from); !bytes.Equal(got, from) {
		t.Fatalf("a direct query's reply is said to come from %x", got)
	}
	if got := m.fromBeyond(&udp{nameServer: &ns}, from); [4]byte(got[4:8]) != wireHost {
		t.Fatalf("the name server's reply is said to come from %x", got)
	}
}
