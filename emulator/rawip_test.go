package emulator

import (
	"slices"
	"testing"
)

// With --network, what root's raw sockets would send beyond the machine stops rather than going
// out through an unprivileged ICMP socket of the host's: a connect, and the kernel's answer to a
// header that says it came from another host.
func TestRawSocketsBeyondTheMachineStop(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid, p.survey, p.m.cfg.Network = 0, true, true
		base, ok := p.alloc(0x4000, allocation{name: "test-raw"})
		if !ok {
			t.Fatal("alloc failed")
		}
		stopped := func(what string) bool {
			return slices.ContainsFunc(p.missing, func(m *missingCall) bool { return m.name == what })
		}
		const connectOut = "a connect beyond the machine, where only root's sockets on the host could send of a raw Internet socket"

		four := sysSocket(p, []uint64{domainInternet, socketRaw, 253})
		far := make([]byte, 16)
		far[0], far[1], far[4], far[5], far[6], far[7] = 16, domainInternet, 192, 0, 2, 1
		p.write(base, far)
		if r := sysConnect(p, []uint64{uint64(four), base, 16}); r != -eNOSYS || !stopped(connectOut) {
			t.Errorf("connect(raw, 192.0.2.1) = %d, stopped %v", r, stopped(connectOut))
		}
		if ic := p.fds[uint64(four)].(*socketFD).sock.icmpProto(); ic.host != nil || ic.connected {
			t.Errorf("a raw socket's connect beyond the machine left host %v, connected %v", ic.host, ic.connected)
		}

		p.missing = nil
		six := sysSocket(p, []uint64{domainSix, socketRaw, 253})
		far6 := make([]byte, 28)
		far6[0], far6[1], far6[8], far6[9], far6[10], far6[11], far6[23] = 28, domainSix, 0x20, 0x01, 0x0d, 0xb8, 1
		p.write(base, far6)
		if r := sysConnect(p, []uint64{uint64(six), base, 28}); r != -eNOSYS || !stopped(connectOut) {
			t.Errorf("connect(raw6, 2001:db8::1) = %d, stopped %v", r, stopped(connectOut))
		}

		// An echo request to 127.0.0.1 whose header says it is from 192.0.2.1: the answer would go
		// there.
		p.missing = nil
		snd := sysSocket(p, []uint64{domainInternet, socketRaw, 255})
		p.write(base, le32(1))
		if r := sysSetsockopt(p, []uint64{uint64(snd), 0, optionIPHdrIncl, base, 4}); r != 0 {
			t.Fatalf("IP_HDRINCL = %d", r)
		}
		pkt := []byte{0x45, 0, 28, 0, 0, 0, 0, 0, 64, protoICMP, 0, 0, 192, 0, 2, 1, 127, 0, 0, 1, 8, 0, 0, 0, 0, 1, 0, 1}
		sum := inetSum(pkt[20:])
		pkt[22], pkt[23] = byte(sum>>8), byte(sum)
		lo := []byte{16, domainInternet, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
		p.write(base, pkt)
		p.write(base+0x100, lo)
		if r := sysSendto(p, []uint64{uint64(snd), base, uint64(len(pkt)), 0, base + 0x100, 16}); r != int64(len(pkt)) {
			t.Errorf("sendto(echo from 192.0.2.1) = %d", r)
		}
		if what := "the kernel's answer to a packet whose header a raw socket wrote, to another host"; !stopped(what) {
			t.Errorf("the answer to 192.0.2.1 did not stop: %v", p.missing)
		}
	})
}

// IPV6_CHECKSUM as ip6_raw_ctloutput has it: -1 is odd and refused, a negative even place is
// kept, and a send with it fails as rip6_output's unsigned comparison has it.
func TestRawIPv6ChecksumPlaces(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 0
		base, ok := p.alloc(0x4000, allocation{name: "test-raw6"})
		if !ok {
			t.Fatal("alloc failed")
		}
		s := sysSocket(p, []uint64{domainSix, socketRaw, 253})
		set := func(v int32) int64 {
			p.write(base, le32(uint32(v)))
			return sysSetsockopt(p, []uint64{uint64(s), levelSix, optionIPv6Checksum, base, 4})
		}
		get := func() int32 {
			p.write(base+8, le32(4))
			sysGetsockopt(p, []uint64{uint64(s), levelSix, optionIPv6Checksum, base, base + 8})
			return int32(p.u32(base))
		}
		if r := set(-1); r != -eINVAL || get() != -1 {
			t.Errorf("IPV6_CHECKSUM -1 = %d, then %d; want EINVAL, -1", r, get())
		}
		if r := set(-2); r != 0 || get() != -2 {
			t.Errorf("IPV6_CHECKSUM -2 = %d, then %d; want 0, -2", r, get())
		}
		lo := make([]byte, 28)
		lo[0], lo[1], lo[23] = 28, domainSix, 1
		p.write(base+0x100, lo)
		p.write(base+0x200, []byte("abcdefgh"))
		if r := sysSendto(p, []uint64{uint64(s), base + 0x200, 8, 0, base + 0x100, 28}); r != -eINVAL {
			t.Errorf("sendto with IPV6_CHECKSUM -2 = %d, want %d", r, -eINVAL)
		}
	})
}
