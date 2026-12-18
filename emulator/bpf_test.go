package emulator

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// A bpf device on the card's interface as IPConfiguration and the probe on a feth pair used one
// (macOS 27.2): the four nodes, one open at a time and the last making another; its buffer's
// size and bounds; its errors before it is bound; two frames read as the kernel lays them out;
// what a filter keeps; what it sends, its own frame or with the interface's address; and its
// counts.
func TestBPFDevice(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	k.mbufMLen, k.mbufMHLen, k.mbufMinCl = 0x120, 0x120, 0x240
	p.m.kext = k
	if n := p.m.bpfNodes(); n != 0 {
		t.Fatalf("a machine with no card has %d bpf nodes", n)
	}
	k.pcie = &pcieHost{net: &virtioNet{}}
	mac := []byte{0x66, 0x65, 0x74, 0x68, 0x00, 0x5a}
	i := &kextIfnet{name: "feth", unit: 90, typ: iftEther, family: ifnetFamilyEther, mtu: 1500, flags: 0x8843, lladdr: mac, addrlen: 6, hdrlen: 14,
		attached: true, index: 12, start: 0x1234, dlt: 1}
	k.ifnets = map[uint64]*kextIfnet{0x1000: i}
	p.m.cardInterfaces = []*kextIfnet{i}
	p.uid = 0
	unhexed := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	onMain(func() {
		k.callDepth = 1
		at := uint64(dataAddr)
		path := func(s string) uint64 {
			p.write(at+0x800, append([]byte(s), 0))
			return at + 0x800
		}
		if names := p.bpfNames(); len(names) != 4 || names[3] != "bpf3" {
			t.Fatalf("nodes %v", names)
		}
		if info, ok := p.devfsDevice("/dev/bpf2"); !ok || info.mode != 0o20600 || info.rdev != 0x17000002 || info.owner.UID != 0 || info.owner.GID != 0 {
			t.Fatalf("stat of /dev/bpf2: %+v", info)
		}
		a := uint64(sysOpen(p, []uint64{path("/dev/bpf0"), 2, 0}))
		if r := sysOpen(p, []uint64{path("/dev/bpf0"), 2, 0}); r != -eBUSY {
			t.Fatalf("second open of bpf0 = %d", r)
		}
		// Opened only to write it is not read (EBADF); it is always ready to write; and
		// BIOCIMMEDIATE takes a u_int.
		w := uint64(sysOpen(p, []uint64{path("/dev/bpf1"), 1, 0}))
		if r := sysRead(p, []uint64{w, at, 4096}); r != -eBADF {
			t.Fatalf("read of a bpf device opened to write = %d", r)
		}
		wf := p.fds[w].(*bpfFD)
		if got, _ := wf.polled(p, pollWriting); got != pollWriting {
			t.Fatalf("poll for writing = %#x", got)
		}
		p.write(at, le32(0x100))
		if r := sysIoctl(p, []uint64{w, 0x80044270, at}); r != 0 || !wf.dev.immediate {
			t.Fatalf("BIOCIMMEDIATE of 256 = %d, immediate %v", r, wf.dev.immediate)
		}
		sysClose(p, []uint64{w})
		b := uint64(sysOpen(p, []uint64{path("/dev/bpf1"), 2, 0}))
		ioctl := func(fd uint64, cmd uint32, arg []byte) (int64, []byte) {
			t.Helper()
			p.write(at, arg)
			r := sysIoctl(p, []uint64{fd, uint64(cmd), at})
			return r, p.read(at, uint64(cmd>>16&0x1fff))
		}
		if r, v := ioctl(a, 0x40044266, nil); r != 0 || le.Uint32(v) != 4096 {
			t.Fatalf("BIOCGBLEN = %d, %x", r, v)
		}
		for _, c := range [][2]uint32{{10, 32}, {1 << 30, 1 << 25}, {4096, 4096}} {
			if r, v := ioctl(a, 0xc0044266, le32(c[0])); r != 0 || le.Uint32(v) != c[1] {
				t.Fatalf("BIOCSBLEN %d = %d, %d", c[0], r, le.Uint32(v))
			}
		}
		if r, v := ioctl(a, 0x40044271, nil); r != 0 || !bytes.Equal(v, []byte{1, 0, 1, 0}) {
			t.Fatalf("BIOCVERSION = %d, %x", r, v)
		}
		if r, _ := ioctl(a, 0x4004426a, nil); r != -eINVAL {
			t.Fatalf("BIOCGDLT unbound = %d", r)
		}
		if r := sysRead(p, []uint64{a, at, 4096}); r != -eNXIO {
			t.Fatalf("read unbound = %d", r)
		}
		if r := sysWrite(p, []uint64{a, at, 60}); r != -eNXIO {
			t.Fatalf("write unbound = %d", r)
		}
		name := func(s string) []byte {
			b := make([]byte, 32)
			copy(b, s)
			return b
		}
		if r, _ := ioctl(a, 0x8020426c, name("nosuch0")); r != -eNXIO {
			t.Fatalf("BIOCSETIF nosuch0 = %d", r)
		}
		if r, _ := ioctl(a, 0x8020426c, name("feth90")); r != 0 {
			t.Fatalf("BIOCSETIF = %d", r)
		}
		if r, v := ioctl(a, 0x4020426b, nil); r != 0 || string(v[:7]) != "feth90\x00" {
			t.Fatalf("BIOCGETIF = %d, %q", r, v)
		}
		if r, v := ioctl(a, 0x4004426a, nil); r != 0 || le.Uint32(v) != 1 {
			t.Fatalf("BIOCGDLT = %d, %x", r, v)
		}
		if r, _ := ioctl(a, 0xc0044266, le32(8192)); r != -eINVAL {
			t.Fatalf("BIOCSBLEN bound = %d", r)
		}
		if r, v := ioctl(a, 0x40044276, nil); r != 0 || le.Uint32(v) != 1 {
			t.Fatalf("BIOCGSEESENT = %d, %x", r, v)
		}
		if r := sysRead(p, []uint64{a, at, 100}); r != -eINVAL {
			t.Fatalf("read of 100 = %d", r)
		}
		ioctl(a, ioctlNonblocking, le32(1))
		if r := sysRead(p, []uint64{a, at, 4096}); r != -eAGAIN {
			t.Fatalf("read of nothing not waiting = %d", r)
		}
		ioctl(a, 0x80044270, le32(1)) // BIOCIMMEDIATE
		// Two frames come in: read as measured, but for when.
		frame := unhexed("ffffffffffff02000000000108060e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b")
		p.m.bpfTap(i, frame, false)
		p.m.bpfTap(i, frame, false)
		if r, v := ioctl(a, 0x4004667f, nil); r != 0 || le.Uint32(v) != 158 {
			t.Fatalf("FIONREAD = %d, %x", r, v)
		}
		r := sysRead(p, []uint64{a, at, 4096})
		got := p.read(at, 158)
		want := unhexed("00000000000000003c0000003c0000001200" + hex.EncodeToString(frame) + "0000" + "000000000000000003c0000003c0000001200"[1:] + hex.EncodeToString(frame))
		for _, o := range []int{0, 80} { // the times
			copy(got[o:o+8], make([]byte, 8))
		}
		if r != 158 || !bytes.Equal(got, want) {
			t.Fatalf("read = %d:\n%x\nwant\n%x", r, got, want)
		}
		// A filter of ARP, 42 bytes of it.
		prog := at + 0x400
		p.write(prog, unhexed("28000000"+"0c000000"+"15000001"+"06080000"+"06000000"+"2a000000"+"06000000"+"00000000"))
		if r, _ := ioctl(a, 0x80104267, append(le32(4, 0), le64(prog)...)); r != 0 {
			t.Fatalf("BIOCSETF = %d", r)
		}
		if r, _ := ioctl(a, 0x80104267, append(le32(1, 0), le64(prog)...)); r != -eINVAL {
			t.Fatalf("BIOCSETF of one not ending in a return = %d", r)
		}
		ip := append([]byte(nil), frame...)
		ip[13] = 0
		p.m.bpfTap(i, ip, false)
		p.m.bpfTap(i, frame, false)
		if r := sysRead(p, []uint64{a, at, 4096}); r != 60 || !bytes.Equal(p.read(at+8, 52), append(unhexed("2a0000003c0000001200"), frame[:42]...)) {
			t.Fatalf("read filtered = %d, %x", r, p.read(at, 60))
		}
		if r, v := ioctl(a, 0x4008426f, nil); r != 0 || le.Uint32(v) != 2 || le.Uint32(v[4:]) != 0 {
			t.Fatalf("BIOCGSTATS = %d, %x", r, v)
		}
		ioctl(a, 0x20004268, nil) // BIOCFLUSH
		if _, v := ioctl(a, 0x4008426f, nil); le.Uint32(v) != 0 {
			t.Fatalf("BIOCGSTATS after BIOCFLUSH = %x", v)
		}
		if r, _ := ioctl(a, 0x20004269, nil); r != 0 || i.flags&iffPromisc == 0 {
			t.Fatalf("BIOCPROMISC = %d, flags %#x", r, i.flags)
		}
		// Sending: not with the header complete, from the interface (ENXIO with no Internet);
		// complete, as it is. Its own device sees it, as one that sees what is sent.
		ioctl(b, 0x8020426c, name("feth90"))
		p.write(at, frame)
		if r := sysWrite(p, []uint64{b, at, 60}); r != -eNXIO {
			t.Fatalf("write with no Internet = %d", r)
		}
		i.protocols = map[uint32]bool{pfInet: true}
		if r := sysWrite(p, []uint64{b, at, 60}); r != 60 || len(i.sndq) != 1 || !bytes.Equal(k.mbufBytes(i.sndq[0]), append(append(frame[:6:6], mac...), frame[12:]...)) {
			t.Fatalf("write = %d, %d sent", r, len(i.sndq))
		}
		ioctl(b, 0x80044275, le32(1)) // BIOCSHDRCMPLT
		p.write(at, frame)
		if r := sysWrite(p, []uint64{b, at, 60}); r != 60 || len(i.sndq) != 2 || !bytes.Equal(k.mbufBytes(i.sndq[1]), frame) {
			t.Fatalf("write complete = %d, %d sent", r, len(i.sndq))
		}
		if r := sysWrite(p, []uint64{b, at, 1519}); r != -eMSGSIZE {
			t.Fatalf("write of 1519 = %d", r)
		}
		ioctl(b, 0x80044270, le32(1))
		ioctl(b, ioctlNonblocking, le32(1))
		if r := sysRead(p, []uint64{b, at, 4096}); r != 158 {
			t.Fatalf("read of what it sent = %d", r)
		}
		if r := sysClose(p, []uint64{a}); r != 0 || i.flags&iffPromisc != 0 {
			t.Fatalf("close = %d, flags %#x", r, i.flags)
		}
		// Opening the last node makes another.
		sysOpen(p, []uint64{path("/dev/bpf3"), 2, 0})
		if n := p.m.bpfNodes(); n != 5 {
			t.Fatalf("%d nodes after the last was opened", n)
		}
		if r := sysOpen(p, []uint64{path("/dev/bpf0"), 2, 0}); r < 0 {
			t.Fatalf("open of bpf0 again = %d", r)
		}
	})
}

// The filter's interpreter over what tcpdump makes of "udp dst port 68": the header's length
// by BPF_MSH, a load past it by X, a jump over fragments, and a load beyond the frame refused.
func TestBPFFilter(t *testing.T) {
	prog := []bpfInsn{
		{code: 0x28, k: 12}, {code: 0x15, jt: 0, jf: 8, k: 0x800}, // ldh [12]; jeq ip
		{code: 0x30, k: 23}, {code: 0x15, jt: 0, jf: 6, k: 17}, // ldb [23]; jeq udp
		{code: 0x28, k: 20}, {code: 0x45, jt: 4, jf: 0, k: 0x1fff}, // ldh [20]; jset fragment
		{code: 0xb1, k: 14}, {code: 0x48, k: 16}, // ldxb 4*([14]&0xf); ldh [x+16]
		{code: 0x15, jt: 0, jf: 1, k: 68}, {code: 0x06, k: 262144}, {code: 0x06, k: 0},
	}
	if !bpfValidate(prog) {
		t.Fatal("not valid")
	}
	frame := make([]byte, 14+20+8)
	frame[12], frame[13], frame[14], frame[23] = 8, 0, 0x45, 17
	frame[36], frame[37] = 0, 68
	if r := bpfFilter(prog, frame); r != 262144 {
		t.Fatalf("to port 68: %d", r)
	}
	frame[37] = 67
	if r := bpfFilter(prog, frame); r != 0 {
		t.Fatalf("to port 67: %d", r)
	}
	frame[14] = 0x4f // a header of 60 bytes, beyond the frame
	if r := bpfFilter(prog, frame); r != 0 {
		t.Fatalf("a load beyond the frame: %d", r)
	}
	for _, bad := range [][]bpfInsn{
		{{code: 0x34, k: 0}, {code: 0x06}},         // division by a constant 0
		{{code: 0x15, jt: 2}, {code: 0x06}},        // a jump beyond the end
		{{code: 0x60, k: 16}, {code: 0x06}},        // memory beyond its words
		{{code: 0x20, k: bpfMaxBuf}, {code: 0x06}}, // an offset beyond the largest buffer
		{{code: 0x06}, {code: 0x00}},               // not ending in a return
	} {
		if bpfValidate(bad) {
			t.Fatalf("%v taken", bad)
		}
	}
}
