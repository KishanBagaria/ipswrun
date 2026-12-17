package emulator

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestICMPv4LoopbackAndOptions(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		base, ok := p.alloc(0x4000, allocation{name: "test-icmp4"})
		if !ok {
			t.Errorf("alloc failed")
			return
		}
		valAddr := base
		lenAddr := base + 0x40
		saAddr := base + 0x80
		pktAddr := base + 0x100
		rxAddr := base + 0x200
		iovAddr := base + 0x400
		cmsgAddr := base + 0x500
		msgAddr := base + 0x800

		s := sysSocket(p, []uint64{domainInternet, socketDatagram, protoICMP})
		if s < 0 {
			t.Errorf("socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) = %d", s)
			return
		}
		setU32 := func(level, opt uint64, v uint32) int64 {
			p.write(valAddr, le32(v))
			return sysSetsockopt(p, []uint64{uint64(s), level, opt, valAddr, 4})
		}
		getU32 := func(level, opt uint64) (int64, uint32) {
			p.write(valAddr, le32(0xdeadbeef))
			p.write(lenAddr, le32(4))
			r := sysGetsockopt(p, []uint64{uint64(s), level, opt, valAddr, lenAddr})
			return r, p.u32(valAddr)
		}

		// Measured defaults: SO_TYPE=2, SO_SNDBUF=8192, SO_RCVBUF=8192, IP_TTL=64.
		if r, v := getU32(levelSocket, optionType); r != 0 || v != socketDatagram {
			t.Errorf("SO_TYPE = (%d, %d), want (0, 2)", r, v)
		}
		if r, v := getU32(levelSocket, optionSendSize); r != 0 || v != icmpDefaultBuf {
			t.Errorf("SO_SNDBUF = (%d, %d), want (0, %d)", r, v, icmpDefaultBuf)
		}
		if r, v := getU32(levelSocket, optionReceiveSize); r != 0 || v != icmpDefaultBuf {
			t.Errorf("SO_RCVBUF = (%d, %d), want (0, %d)", r, v, icmpDefaultBuf)
		}
		if r, v := getU32(0, 4); r != 0 || v != 64 {
			t.Errorf("IP_TTL = (%d, %d), want (0, 64)", r, v)
		}

		// Options: IP_RECVTOS -> EINVAL, IP_BOUND_IF (0/1 ok, 99 -> ENXIO), SO_TIMESTAMP_MONOTONIC -> 0x800.
		if r := setU32(0, 27, 1); r != -eINVAL {
			t.Errorf("IP_RECVTOS set = %d, want %d", r, -eINVAL)
		}
		if r := setU32(0, optionIPBoundIf, 1); r != 0 {
			t.Errorf("IP_BOUND_IF(1) = %d, want 0", r)
		}
		if r := setU32(0, optionIPBoundIf, 99); r != -eNXIO {
			t.Errorf("IP_BOUND_IF(99) = %d, want %d", r, -eNXIO)
		}
		if r := setU32(levelSocket, optionStampMonotonic, 1); r != 0 {
			t.Errorf("SO_TIMESTAMP_MONOTONIC set = %d, want 0", r)
		}
		if r, v := getU32(levelSocket, optionStampMonotonic); r != 0 || v != optionStampMonotonic {
			t.Errorf("SO_TIMESTAMP_MONOTONIC get = (%d, %#x), want (0, %#x)", r, v, optionStampMonotonic)
		}
		if r := sysListen(p, []uint64{uint64(s), 1}); r != -eOPNOTSUPP {
			t.Errorf("listen on ICMP = %d, want %d", r, -eOPNOTSUPP)
		}
		if r := sysShutdown(p, []uint64{uint64(s), 0}); r != -eNOTCONN {
			t.Errorf("shutdown unconnected ICMP = %d, want %d", r, -eNOTCONN)
		}

		// Validation errors: short packet, bad type, bad code, external air-gapped -> ENETUNREACH.
		loop := make([]byte, 16)
		loop[0], loop[1], loop[4], loop[7] = 16, domainInternet, 127, 1
		p.write(saAddr, loop)
		p.write(pktAddr, []byte{8, 0, 0, 0})
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, 4, 0, saAddr, 16}); r != -eINVAL {
			t.Errorf("sendto 4B = %d, want %d", r, -eINVAL)
		}
		p.write(pktAddr, []byte{3, 0, 0, 0, 0, 1, 0, 1})
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, 8, 0, saAddr, 16}); r != -eINVAL {
			t.Errorf("sendto type 3 = %d, want %d", r, -eINVAL)
		}
		p.write(pktAddr, []byte{8, 1, 0, 0, 0, 1, 0, 1})
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, 8, 0, saAddr, 16}); r != -eINVAL {
			t.Errorf("sendto type 8 code 1 = %d, want %d", r, -eINVAL)
		}

		ext := make([]byte, 16)
		ext[0], ext[1], ext[4], ext[5], ext[6], ext[7] = 16, domainInternet, 1, 1, 1, 1
		p.write(saAddr+32, ext)
		echo := append([]byte{8, 0, 0, 0, 0x12, 0x34, 0x00, 0x07}, []byte("hello-ping")...)
		cs := inetSum(echo)
		echo[2], echo[3] = byte(cs>>8), byte(cs)
		p.write(pktAddr, echo)
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, uint64(len(echo)), 0, saAddr + 32, 16}); r != -eNETUNREACH {
			t.Errorf("air-gapped external sendto = %d, want %d", r, -eNETUNREACH)
		}

		// Loopback Echo Request with IP_TTL=42, SO_TIMESTAMP_MONOTONIC, IP_RECVIF, IP_RECVTTL.
		setU32(0, 4, 42)
		setU32(0, 20, 1)
		setU32(0, 24, 1)
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, uint64(len(echo)), 0, saAddr, 16}); r != int64(len(echo)) {
			t.Errorf("loopback echo sendto = %d, want %d", r, len(echo))
			return
		}
		// Poll should now report POLLIN|POLLOUT.
		if got := p.fds[uint64(s)].(*socketFD).sock.polled(pollIn | pollOut); got != pollIn|pollOut {
			t.Errorf("polled after echo = %#x, want %#x", got, pollIn|pollOut)
		}

		// Receive via recvmsg and verify Darwin 20-byte IP header + ICMP reply + cmsgs.
		p.write(iovAddr, append(le64(rxAddr), le64(256)...))
		mh := make([]byte, 48)
		le.PutUint64(mh[0:], saAddr+64)
		le.PutUint32(mh[8:], 16)
		le.PutUint64(mh[16:], iovAddr)
		le.PutUint32(mh[24:], 1)
		le.PutUint64(mh[32:], cmsgAddr)
		le.PutUint32(mh[40:], 256)
		p.write(msgAddr, mh)
		rn := sysRecvmsg(p, []uint64{uint64(s), msgAddr, 0})
		if rn != int64(20+len(echo)) {
			t.Errorf("recvmsg len = %d, want %d", rn, 20+len(echo))
			return
		}
		raw := p.read(rxAddr, uint64(rn))
		// Check 20-byte IPv4 header: v=4/hl=5, host-order ip_len = len(echo), proto=1, src/dst=127.0.0.1,
		// and icmp_reflect's ttl (ip_defttl, 64) rather than the request's.
		if raw[0] != 0x45 || binary.LittleEndian.Uint16(raw[2:4]) != uint16(len(echo)) || raw[8] != 64 || raw[9] != 1 {
			t.Errorf("unexpected IPv4 header: %x", raw[:20])
		}
		reply := raw[20:]
		if reply[0] != 0 || reply[1] != 0 || reply[4] != 0x12 || reply[5] != 0x34 || reply[6] != 0x00 || reply[7] != 0x07 || !bytes.Equal(reply[8:], []byte("hello-ping")) {
			t.Errorf("unexpected ICMP reply: %x", reply)
		}
		if inetSum(reply) != 0 {
			t.Errorf("ICMP reply checksum invalid: %#x", inetSum(reply))
		}
		// Check cmsgs: SO_TIMESTAMP_MONOTONIC (20) + IP_RECVIF (32) + IP_RECVTTL (16 padded) = 68.
		clen := p.u32(msgAddr + 40)
		if clen != 68 {
			t.Errorf("v4 controllen = %d, want 68", clen)
			return
		}
		cb := p.read(cmsgAddr, 68)
		if binary.LittleEndian.Uint32(cb[0:]) != 20 || binary.LittleEndian.Uint32(cb[4:]) != levelSocket || binary.LittleEndian.Uint32(cb[8:]) != 4 {
			t.Errorf("cmsg[0] SO_TIMESTAMP_MONOTONIC = %x", cb[:12])
		}
		if binary.LittleEndian.Uint32(cb[20:]) != 32 || binary.LittleEndian.Uint32(cb[24:]) != 0 || binary.LittleEndian.Uint32(cb[28:]) != 20 || string(cb[40:43]) != "lo0" {
			t.Errorf("cmsg[1] IP_RECVIF = %x", cb[20:52])
		}
		if binary.LittleEndian.Uint32(cb[52:]) != 13 || binary.LittleEndian.Uint32(cb[56:]) != 0 || binary.LittleEndian.Uint32(cb[60:]) != 24 || cb[64] != 64 {
			t.Errorf("cmsg[2] IP_RECVTTL = %x", cb[52:68])
		}

		// Zero-length receive on empty socket returns 0 immediately (blocking or non-blocking).
		if r := sysRecvfrom(p, []uint64{uint64(s), rxAddr, 0, 0, 0, 0}); r != 0 {
			t.Errorf("recvfrom(len=0, empty) = %d, want 0", r)
		}
		// Send larger than SO_SNDBUF (8192) returns EMSGSIZE.
		bigAddr, ok := p.alloc(0x4000, allocation{name: "test-icmp4-big"})
		if !ok {
			t.Errorf("alloc big failed")
			return
		}
		big := make([]byte, 9000)
		big[0] = 8
		p.write(bigAddr, big)
		if r := sysSendto(p, []uint64{uint64(s), bigAddr, 9000, 0, saAddr, 16}); r != -eMSGSIZE {
			t.Errorf("sendto(9000B, sndbuf=8192) = %d, want %d", r, -eMSGSIZE)
		}

		// Connect to 127.0.0.1 and verify getpeername, EISCONN on explicit dest, and that an ICMP_TSTAMP
		// is not answered (net.inet.icmp.timestamp is 0) but handed to the socket itself.
		if r := sysConnect(p, []uint64{uint64(s), saAddr, 16}); r != 0 {
			t.Errorf("connect(127.0.0.1) = %d, want 0", r)
		}
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, uint64(len(echo)), 0, saAddr, 16}); r != -eISCONN {
			t.Errorf("connected sendto(non-null) = %d, want %d", r, -eISCONN)
		}
		p.write(lenAddr, le32(16))
		if r := sysGetpeername(p, []uint64{uint64(s), saAddr + 96, lenAddr}); r != 0 {
			t.Errorf("getpeername = %d, want 0", r)
		}
		if got := p.read(saAddr+96+4, 4); !bytes.Equal(got, []byte{127, 0, 0, 1}) {
			t.Errorf("peer ip = %v, want 127.0.0.1", got)
		}
		ts := make([]byte, 20)
		ts[0], ts[4], ts[5] = 13, 0xaa, 0xbb
		tsum := inetSum(ts)
		ts[2], ts[3] = byte(tsum>>8), byte(tsum)
		p.write(pktAddr, ts)
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, 20, 0, 0, 0}); r != 20 {
			t.Errorf("connected ICMP_TSTAMP send = %d, want 20", r)
		}
		if rn := sysRecvfrom(p, []uint64{uint64(s), rxAddr, 256, 0, 0, 0}); rn != 40 {
			t.Errorf("ICMP_TSTAMP received len = %d, want 40", rn)
		} else if b := p.read(rxAddr+20, 20); !bytes.Equal(b, ts) {
			t.Errorf("ICMP_TSTAMP received: %x, want %x", b, ts)
		}
		// Disconnect with AF_UNSPEC returns EAFNOSUPPORT and clears peer.
		unspec := make([]byte, 16)
		unspec[0] = 16
		p.write(saAddr+128, unspec)
		if r := sysConnect(p, []uint64{uint64(s), saAddr + 128, 16}); r != -eAFNOSUPPORT {
			t.Errorf("disconnect(AF_UNSPEC) = %d, want %d", r, -eAFNOSUPPORT)
		}
		p.write(lenAddr, le32(16))
		if r := sysGetpeername(p, []uint64{uint64(s), saAddr + 96, lenAddr}); r != -eNOTCONN {
			t.Errorf("getpeername after disconnect = %d, want %d", r, -eNOTCONN)
		}
	})
}

func TestICMPv6LoopbackFilterAndCmsgs(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		base, ok := p.alloc(0x4000, allocation{name: "test-icmp6"})
		if !ok {
			t.Errorf("alloc failed")
			return
		}
		valAddr := base
		lenAddr := base + 0x40
		filtAddr := base + 0x80
		saAddr := base + 0x100
		pktAddr := base + 0x180
		rxAddr := base + 0x200
		iovAddr := base + 0x400
		sendCmsgAddr := base + 0x500
		recvCmsgAddr := base + 0x600
		msgAddr := base + 0x800

		s := sysSocket(p, []uint64{domainSix, socketDatagram, protoICMPv6})
		if s < 0 {
			t.Errorf("socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) = %d", s)
			return
		}
		setU32 := func(level, opt uint64, v uint32) int64 {
			p.write(valAddr, le32(v))
			return sysSetsockopt(p, []uint64{uint64(s), level, opt, valAddr, 4})
		}
		getU32 := func(level, opt uint64) (int64, uint32) {
			p.write(valAddr, le32(0xdeadbeef))
			p.write(lenAddr, le32(4))
			r := sysGetsockopt(p, []uint64{uint64(s), level, opt, valAddr, lenAddr})
			return r, p.u32(valAddr)
		}

		// IPV6_USE_MIN_MTU default -1, valid -1..1, invalid 2/-2 -> EINVAL; IPV6_CHECKSUM -> ENOPROTOOPT.
		if r, v := getU32(levelSix, optionIPv6UseMinMTU); r != 0 || int32(v) != -1 {
			t.Errorf("IPV6_USE_MIN_MTU default = (%d, %d), want (0, -1)", r, int32(v))
		}
		if r := setU32(levelSix, optionIPv6UseMinMTU, 2); r != -eINVAL {
			t.Errorf("IPV6_USE_MIN_MTU(2) = %d, want %d", r, -eINVAL)
		}
		if r := setU32(levelSix, optionIPv6UseMinMTU, 1); r != 0 {
			t.Errorf("IPV6_USE_MIN_MTU(1) = %d, want 0", r)
		}
		if r := setU32(levelSix, optionIPv6Checksum, 2); r != -eNOPROTOOPT {
			t.Errorf("IPV6_CHECKSUM = %d, want %d", r, -eNOPROTOOPT)
		}

		// Default ICMP6_FILTER is all 0xFFFFFFFF (pass all).
		p.write(lenAddr, le32(32))
		if r := sysGetsockopt(p, []uint64{uint64(s), protoICMPv6, optionICMP6Filter, filtAddr, lenAddr}); r != 0 {
			t.Errorf("getsockopt ICMP6_FILTER = %d, want 0", r)
			return
		}
		for i, b := range p.read(filtAddr, 32) {
			if b != 0xff {
				t.Errorf("default ICMP6_FILTER byte %d = %#x, want 0xff", i, b)
				break
			}
		}

		// Validation errors: <8B -> ENOBUFS, disallowed type -> EPERM, external air-gapped -> EHOSTUNREACH.
		loop6 := make([]byte, 28)
		loop6[0], loop6[1], loop6[23] = 28, domainSix, 1
		p.write(saAddr, loop6)
		p.write(pktAddr, []byte{128, 0, 0, 0})
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, 4, 0, saAddr, 28}); r != -eNOBUFS {
			t.Errorf("v6 sendto 4B = %d, want %d", r, -eNOBUFS)
		}
		p.write(pktAddr, []byte{1, 0, 0, 0, 0, 1, 0, 1})
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, 8, 0, saAddr, 28}); r != -ePERM {
			t.Errorf("v6 sendto type 1 = %d, want %d", r, -ePERM)
		}
		ext6 := make([]byte, 28)
		ext6[0], ext6[1], ext6[8], ext6[23] = 28, domainSix, 0x26, 1
		p.write(saAddr+32, ext6)
		echo6 := append([]byte{128, 0, 0, 0, 0xab, 0xcd, 0x00, 0x02}, []byte("ping6!")...)
		p.write(pktAddr, echo6)
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, uint64(len(echo6)), 0, saAddr + 32, 28}); r != -eHOSTUNREACH {
			t.Errorf("v6 air-gapped external sendto = %d, want %d", r, -eHOSTUNREACH)
		}

		// Block all in ICMP6_FILTER -> loopback echo reply is filtered out (EAGAIN on nonblocking recv).
		p.write(filtAddr, make([]byte, 32))
		if r := sysSetsockopt(p, []uint64{uint64(s), protoICMPv6, optionICMP6Filter, filtAddr, 32}); r != 0 {
			t.Errorf("setsockopt ICMP6_FILTER block-all = %d, want 0", r)
		}
		if r := sysSendto(p, []uint64{uint64(s), pktAddr, uint64(len(echo6)), 0, saAddr, 28}); r != int64(len(echo6)) {
			t.Errorf("v6 sendto filtered = %d, want %d", r, len(echo6))
		}
		if r := sysRecvfrom(p, []uint64{uint64(s), rxAddr, 256, messageDontWait, 0, 0}); r != -eAGAIN {
			t.Errorf("recvfrom with blocked filter = %d, want %d", r, -eAGAIN)
		}

		// Allow ICMP6_ECHO_REPLY (129): bit (129&31)=1 in word (129>>5)=4.
		filt := make([]byte, 32)
		le.PutUint32(filt[4*4:], 1<<(129&31))
		p.write(filtAddr, filt)
		if r := sysSetsockopt(p, []uint64{uint64(s), protoICMPv6, optionICMP6Filter, filtAddr, 32}); r != 0 {
			t.Errorf("setsockopt ICMP6_FILTER pass-129 = %d, want 0", r)
		}
		setU32(levelSix, 61, 1) // IPV6_RECVPKTINFO
		setU32(levelSix, 37, 1) // IPV6_RECVHOPLIMIT

		// Send with IPV6_PKTINFO + IPV6_HOPLIMIT(55) + IPV6_USE_MIN_MTU(1) cmsgs via sendmsg.
		var sc []byte
		// IPV6_PKTINFO (len=32, level=41, type=46, 20B in6_pktinfo with ::1, ifindex=1)
		pi := make([]byte, 20)
		pi[15] = 1
		le.PutUint32(pi[16:], 1)
		sc = append(sc, le32(32, levelSix, 46)...)
		sc = append(sc, pi...)
		// IPV6_HOPLIMIT (len=16, level=41, type=47, hops=55)
		sc = append(sc, le32(16, levelSix, 47, 55)...)
		// IPV6_USE_MIN_MTU (len=16, level=41, type=42, val=1)
		sc = append(sc, le32(16, levelSix, optionIPv6UseMinMTU, 1)...)
		p.write(sendCmsgAddr, sc)
		p.write(iovAddr, append(le64(pktAddr), le64(uint64(len(echo6)))...))
		smh := make([]byte, 48)
		le.PutUint64(smh[0:], saAddr)
		le.PutUint32(smh[8:], 28)
		le.PutUint64(smh[16:], iovAddr)
		le.PutUint32(smh[24:], 1)
		le.PutUint64(smh[32:], sendCmsgAddr)
		le.PutUint32(smh[40:], uint32(len(sc)))
		p.write(msgAddr, smh)
		if r := sysSendmsg(p, []uint64{uint64(s), msgAddr, 0}); r != int64(len(echo6)) {
			t.Errorf("v6 sendmsg with cmsgs = %d, want %d", r, len(echo6))
			return
		}

		// Receive via recvmsg: NO IPv6 header, starts directly with ICMP6_ECHO_REPLY (129), and
		// icmp6_reflect's hop limit (64) in the cmsg rather than the request's 55.
		p.write(iovAddr, append(le64(rxAddr), le64(256)...))
		rmh := make([]byte, 48)
		le.PutUint64(rmh[0:], saAddr+64)
		le.PutUint32(rmh[8:], 28)
		le.PutUint64(rmh[16:], iovAddr)
		le.PutUint32(rmh[24:], 1)
		le.PutUint64(rmh[32:], recvCmsgAddr)
		le.PutUint32(rmh[40:], 256)
		p.write(msgAddr, rmh)
		rn := sysRecvmsg(p, []uint64{uint64(s), msgAddr, 0})
		if rn != int64(len(echo6)) {
			t.Errorf("v6 recvmsg len = %d, want %d", rn, len(echo6))
			return
		}
		reply := p.read(rxAddr, uint64(rn))
		if reply[0] != 129 || reply[1] != 0 || reply[4] != 0xab || reply[5] != 0xcd || !bytes.Equal(reply[8:], []byte("ping6!")) {
			t.Errorf("unexpected ICMPv6 reply: %x", reply)
		}
		loopAddr := [16]byte{15: 1}
		if inetSum(pseudo6(loopAddr, loopAddr, protoICMPv6, len(reply)), reply) != 0 {
			t.Errorf("ICMPv6 reply checksum invalid")
		}
		clen := p.u32(msgAddr + 40)
		if clen != 48 { // 32 (IPV6_PKTINFO) + 16 (IPV6_HOPLIMIT)
			t.Errorf("v6 controllen = %d, want 48", clen)
			return
		}
		cb := p.read(recvCmsgAddr, 48)
		if binary.LittleEndian.Uint32(cb[32:]) != 16 || binary.LittleEndian.Uint32(cb[36:]) != levelSix || binary.LittleEndian.Uint32(cb[40:]) != 47 || binary.LittleEndian.Uint32(cb[44:]) != 64 {
			t.Errorf("v6 IPV6_HOPLIMIT cmsg = %x", cb[32:48])
		}
	})
}
