package emulator

import (
	"fmt"
	"time"
)

// Unprivileged ICMP (IPPROTO_ICMP) and ICMPv6 (IPPROTO_ICMPV6) datagram sockets:
// socket(AF_INET, SOCK_DGRAM, 1) and socket(AF_INET6, SOCK_DGRAM, 58).
// Measured on macOS 27.2.1. By default (air-gapped), loopback echo/timestamp requests
// (127.0.0.1 / ::1) receive synthesized Darwin replies and external addresses fail with
// ENETUNREACH / EHOSTUNREACH; under --network, external destinations use host unprivileged
// ICMP sockets (see icmp_outbound.go).

const (
	protoICMP            = 1
	protoICMPv6          = 58
	optionStampMonotonic = 0x800 // SO_TIMESTAMP_MONOTONIC
	optionIPHdrIncl      = 2     // IP_HDRINCL
	optionIPBoundIf      = 25    // IP_BOUND_IF
	optionIPv6Checksum   = 26    // IPV6_CHECKSUM
	optionIPv6UseMinMTU  = 42    // IPV6_USE_MIN_MTU
	optionICMP6Filter    = 18    // ICMP6_FILTER
	icmpDefaultBuf       = 8192
)

type icmpDatagram struct {
	data      []byte
	from      []byte
	stamp     []byte
	monoStamp []byte
	contStamp []byte
	beside    []byte
}

type icmp struct {
	baseProto
	six       bool
	sends     uint32
	takes     uint32
	gives     [2]time.Duration
	bound     bool
	local     []byte
	connected bool
	distant   []byte
	kept      map[[2]uint64]uint32
	filter6   [8]uint32 // ICMP6_FILTER (bit 1 = pass, default all 1s)
	waiting   []icmpDatagram
	failed    int64
	nextID    uint16
	pgid      uint32 // so_pgid shared by SIOCSPGRP and FIOSETOWN
	host      *outboundDgram
}

func (p *Process) icmpSocket(six bool, a []uint64) int64 {
	if p.full() {
		return -eMFILE
	}
	p.m.pipes++
	const readWrite = 2 // O_RDWR
	ic := &icmp{
		six:   six,
		sends: icmpDefaultBuf,
		takes: icmpDefaultBuf,
		kept:  map[[2]uint64]uint32{{0, 4}: 64, {levelSix, optionIPv6UseMinMTU}: 0xFFFFFFFF},
		filter6: [8]uint32{
			0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
			0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
		},
	}
	return int64(p.newFD(newSocketFD(&socket{proto: ic, pair: &socketPair{id: p.m.pipes}}, readWrite)))
}

func (p *Process) icmpStops(_ *socket, what string, a []uint64) bool {
	p.unimplemented(what+" of an ICMP datagram socket, which was not measured", a)
	return true
}

func (ic *icmp) close(p *Process, s *socket, _ bool)            { p.icmpClosed(s) }
func (*icmp) connect(p *Process, f *socketFD, a []uint64) int64 { return p.icmpConnect(f.sock, a) }
func (*icmp) send(p *Process, f *socketFD, data []byte, flags uint64, _ bool) int64 {
	return p.icmpSend(f, data, flags, 0, 0, nil)
}

func (*icmp) sendto(p *Process, f *socketFD, a []uint64) int64 {
	if a[3]&messageSkipFilter != 0 {
		return -ePERM
	}
	return p.icmpSend(f, p.read(a[1], a[2]), a[3], a[4], uint64(uint32(a[5])), nil)
}

func (*icmp) sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64 {
	if a[2]&messageSkipFilter != 0 {
		return -ePERM
	}
	var beside []byte
	if h.beside != 0 && h.room != 0 {
		beside = p.read(h.beside, uint64(h.room))
	}
	return p.icmpSend(f, p.readMessage(h), a[2], h.name, uint64(h.nameSize), beside)
}

func (*icmp) trySend(p *Process, op *pipeOp) (int64, bool) {
	p.icmpStops(op.f.(*socketFD).sock, "a send that waited", nil)
	return -eNOSYS, true
}

func (*icmp) recvfrom(p *Process, f *socketFD, a []uint64) int64 { return recvfromWithAddr(p, f, a) }
func (*icmp) tryReceive(p *Process, op *pipeOp) (int64, bool) {
	return p.icmpTryReceive(op)
}

func (*icmp) getsockopt(p *Process, f *socketFD, a []uint64) int64 {
	said, errno, measured := p.icmpOption(f, a)
	if !measured {
		p.icmpStops(f.sock, fmt.Sprintf("getsockopt level %d option %#x", a[1], a[2]), a)
		return -eNOSYS
	}
	return p.writeDgramOpt(a, said, errno)
}

func (ic *icmp) getsockname(p *Process, _ *socket, a []uint64) int64 {
	return p.socketName(a, ic.name())
}

func (ic *icmp) getpeername(p *Process, _ *socket, a []uint64) int64 {
	if !ic.connected {
		return -eNOTCONN
	}
	return p.socketName(a, ic.distant)
}

func (ic *icmp) stat(p *Process, _ *socketFD) []byte { return p.icmpStat(ic) }
func (ic *icmp) ready(s *socket, sending bool) bool {
	return sending || len(ic.waiting) > 0 || ic.failed != 0 || s.cantReceive
}
func (ic *icmp) polled(s *socket, events uint16) uint16 {
	return dgramSocketPolled(s, events, len(ic.waiting) > 0 || ic.failed != 0)
}
func (*icmp) filtered(s *socket, filter int16, _ int64) (int64, bool, int64, bool) {
	return s.icmpFiltered(filter)
}
func (ic *icmp) preWrite(s *socket) int64 {
	if !ic.connected && !s.cantSend && ic.failed == 0 {
		return -eDESTADDRREQ
	}
	return 0
}

func (ic *icmp) name() []byte {
	if ic.local != nil {
		return ic.local
	}
	if ic.six {
		b := make([]byte, 28)
		b[0], b[1] = 28, domainSix
		return b
	}
	b := make([]byte, 16)
	b[0], b[1] = 16, domainInternet
	return b
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func icmp6Checksum(src, dst [16]byte, payload []byte) uint16 {
	var sum uint32
	addBytes := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	addBytes(src[:])
	addBytes(dst[:])
	var pseudo [8]byte
	pseudo[0] = byte(len(payload) >> 24)
	pseudo[1] = byte(len(payload) >> 16)
	pseudo[2] = byte(len(payload) >> 8)
	pseudo[3] = byte(len(payload))
	pseudo[7] = protoICMPv6
	addBytes(pseudo[:])
	addBytes(payload)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (ic *icmp) filter6Passes(typ byte) bool {
	return (ic.filter6[typ>>5] & (1 << (typ & 31))) != 0
}

func (m *Machine) icmpBeside(ic *icmp, ttl, tclass uint32) (stamp, monoStamp, contStamp, rest []byte) {
	var out []byte
	add := func(level, kind uint32, data []byte) {
		out = append(out, le32(uint32(besideHeader+len(data)), level, kind)...)
		out = append(out, data...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
	}
	if ic.kept[[2]uint64{levelSocket, optionStamp}] != 0 {
		now := m.clock.wall()
		add(levelSocket, 2, le64(uint64(now.Unix()), uint64(now.Nanosecond()/1000)))
		stamp, out = out, nil
	}
	if ic.kept[[2]uint64{levelSocket, optionStampMonotonic}] != 0 {
		add(levelSocket, 4, le64(m.clock.ticks()))
		monoStamp, out = out, nil
	}
	if ic.kept[[2]uint64{levelSocket, optionStampContinuous}] != 0 {
		add(levelSocket, 7, le64(m.clock.continuous()))
		contStamp, out = out, nil
	}
	if !ic.six && ic.kept[[2]uint64{0, 7}] != 0 { // IP_RECVDSTADDR
		dst := []byte{127, 0, 0, 1}
		if len(ic.local) >= 8 && ([4]byte(ic.local[4:8]) != [4]byte{}) {
			dst = ic.local[4:8]
		}
		add(0, 7, dst)
	}
	if !ic.six && ic.kept[[2]uint64{0, 20}] != 0 { // IP_RECVIF
		sdl := make([]byte, 20)
		sdl[0], sdl[1], sdl[2], sdl[4], sdl[5] = 20, 18, 1, 24, 3 // len=20, AF_LINK, index=1, IFT_LOOP, nlen=3
		copy(sdl[8:], "lo0")
		add(0, 20, sdl)
	}
	if !ic.six && ic.kept[[2]uint64{0, 24}] != 0 { // IP_RECVTTL
		add(0, 24, []byte{byte(ttl)})
	}
	if ic.six && ic.kept[[2]uint64{levelSix, 61}] != 0 { // IPV6_RECVPKTINFO
		add(levelSix, 46, append(append(make([]byte, 15), 1), le32(1)...))
	}
	if ic.six && ic.kept[[2]uint64{levelSix, 37}] != 0 { // IPV6_RECVHOPLIMIT
		add(levelSix, 47, le32(ttl))
	}
	if ic.six && ic.kept[[2]uint64{levelSix, 35}] != 0 { // IPV6_RECVTCLASS
		add(levelSix, 36, le32(tclass))
	}
	return stamp, monoStamp, contStamp, out
}

func (ic *icmp) bind(p *Process, s *socket, a []uint64) int64 {
	want := uint64(16)
	if ic.six {
		want = 28
	}
	if a[1] == 0 || a[2] != want {
		return -eINVAL
	}
	b := append([]byte(nil), p.read(a[1], want)...)
	if !ic.six {
		if b[1] != domainInternet {
			return -eAFNOSUPPORT
		}
		ip := [4]byte(b[4:8])
		if ip != [4]byte{} && ip != [4]byte{127, 0, 0, 1} {
			return -eADDRNOTAVAIL
		}
		b[0], b[2], b[3] = 16, 0, 0
		ic.bound, ic.local = true, b
		return 0
	}
	if b[1] != domainSix {
		return -eAFNOSUPPORT
	}
	ip6 := [16]byte(b[8:24])
	if ip6 != [16]byte{} && ip6 != [16]byte{15: 1} {
		return -eADDRNOTAVAIL
	}
	b[0], b[2], b[3] = 28, 0, 0
	ic.bound, ic.local = true, b
	return 0
}

func (p *Process) icmpConnect(s *socket, a []uint64) int64 {
	ic := s.icmpProto()
	want := uint64(16)
	if ic.six {
		want = 28
	}
	if a[1] == 0 || a[2] < 2 {
		return -eINVAL
	}
	raw := p.read(a[1], min(a[2], want))
	if raw[1] == 0 { // AF_UNSPEC disconnects and returns EAFNOSUPPORT on Darwin rip_connect (measured)
		if ic.host != nil {
			ic.host.close()
			ic.host = nil
		}
		ic.connected, ic.distant = false, nil
		return -eAFNOSUPPORT
	}
	if a[2] != want {
		return -eINVAL
	}
	dst := append([]byte(nil), raw...)
	if !ic.six {
		if dst[1] != domainInternet {
			return -eAFNOSUPPORT
		}
		dst[0], dst[2], dst[3] = 16, 0, 0
		if [4]byte(dst[4:8]) == [4]byte{127, 0, 0, 1} {
			ic.connected, ic.distant = true, dst
			if !ic.bound {
				ic.local = append([]byte(nil), dst...)
			}
			return 0
		}
		if !p.m.cfg.Network {
			return -eNETUNREACH
		}
		return p.icmpOutboundConnect(s, dst)
	}
	if dst[1] != domainSix {
		return -eAFNOSUPPORT
	}
	dst[0], dst[2], dst[3] = 28, 0, 0
	if [16]byte(dst[8:24]) == [16]byte{15: 1} && le.Uint32(dst[24:]) == 0 {
		ic.connected, ic.distant = true, dst
		if !ic.bound {
			ic.local = append([]byte(nil), dst...)
		}
		return 0
	}
	if !p.m.cfg.Network {
		return -eHOSTUNREACH
	}
	return p.icmpOutboundConnect(s, dst)
}

func (p *Process) icmpSend(f *socketFD, data []byte, flags, addr, size uint64, beside []byte) int64 {
	s, ic := f.sock, f.sock.icmpProto()
	// XNU sosend rejects out-of-band data on datagrams. An echo
	// reply is a new packet, so it does not inherit MSG_EOR.
	if flags&messageOOB != 0 {
		return -eOPNOTSUPP
	}
	if s.cantSend {
		return p.brokenPipe(f, flags&messageNoSignal != 0)
	}
	var hopsOverride, tclassOverride uint32
	var hasHops, hasTclass bool
	for off := 0; off < len(beside); {
		if len(beside)-off < besideHeader {
			return -eINVAL
		}
		clen := int(le.Uint32(beside[off:]))
		level := le.Uint32(beside[off+4:])
		kind := le.Uint32(beside[off+8:])
		if clen < besideHeader || off+clen > len(beside) {
			return -eINVAL
		}
		cmsgData := beside[off+besideHeader : off+clen]
		switch {
		case ic.six && level == levelSix && kind == optionIPv6UseMinMTU: // IPV6_USE_MIN_MTU
			if len(cmsgData) != 4 {
				return -eINVAL
			}
			v := int32(le.Uint32(cmsgData))
			if v < -1 || v > 1 {
				return -eINVAL
			}
		case ic.six && level == levelSix && kind == 46: // IPV6_PKTINFO
			if len(cmsgData) != 20 {
				return -eINVAL
			}
			ifidx := le.Uint32(cmsgData[16:20])
			if ifidx != 0 && ifidx != 1 && ifidx != p.m.outsideIndex() {
				return -eNXIO
			}
		case ic.six && level == levelSix && kind == 47: // IPV6_HOPLIMIT
			if len(cmsgData) != 4 {
				return -eINVAL
			}
			v := int32(le.Uint32(cmsgData))
			if v < -1 || v > 255 {
				return -eINVAL
			}
			if v >= 0 {
				hopsOverride, hasHops = uint32(v), true
			}
		case ic.six && level == levelSix && kind == 36: // IPV6_TCLASS
			if len(cmsgData) != 4 {
				return -eINVAL
			}
			v := int32(le.Uint32(cmsgData))
			if v < -1 || v > 255 {
				return -eINVAL
			}
			if v >= 0 {
				tclassOverride, hasTclass = uint32(v), true
			}
		default:
			p.icmpStops(s, fmt.Sprintf("sendmsg with control data level %d type %d", level, kind), []uint64{uint64(level), uint64(kind)})
			return -eNOSYS
		}
		step := (clen + 3) &^ 3
		off += step
	}
	want := uint64(16)
	if ic.six {
		want = 28
	}
	var dst []byte
	if addr != 0 {
		if ic.connected {
			return -eISCONN
		}
		if size != want {
			return -eINVAL
		}
		dst = append([]byte(nil), p.read(addr, want)...)
		if !ic.six && dst[1] != domainInternet || ic.six && dst[1] != domainSix {
			return -eAFNOSUPPORT
		}
	} else if ic.connected {
		dst = ic.distant
	} else {
		return -eDESTADDRREQ
	}
	loopback := !ic.six && [4]byte(dst[4:8]) == [4]byte{127, 0, 0, 1} ||
		ic.six && [16]byte(dst[8:24]) == [16]byte{15: 1} && le.Uint32(dst[24:]) == 0
	if !loopback && flags&^messageDontWait != 0 {
		p.icmpStops(s, "outbound send with flags", []uint64{flags})
		return -eNOSYS
	}

	// Validate ICMP/ICMPv6 packet as measured on macOS 27.2.1.
	if !ic.six {
		if len(data) < 8 {
			return -eINVAL
		}
		if (data[0] != 8 && data[0] != 13) || data[1] != 0 {
			return -eINVAL
		}
		if len(data) > int(ic.sends) || len(data) > udpLongest {
			return -eMSGSIZE
		}
		if loopback {
			p.icmpLoopbackV4(s, data)
			return int64(len(data))
		}
		if !p.m.cfg.Network {
			return -eNETUNREACH
		}
		return p.icmpOutboundSend(s, data, dst, addr == 0)
	}

	// IPv6 ICMPv6 validation as measured on macOS 27.2.1.
	if len(data) < 8 {
		return -eNOBUFS
	}
	if (data[0] != 128 || data[1] != 0) && data[0] != 139 {
		return -ePERM
	}
	if len(data) > int(ic.sends) || len(data) > udpLongest {
		return -eMSGSIZE
	}
	if loopback {
		p.icmpLoopbackV6(s, data, hopsOverride, hasHops, tclassOverride, hasTclass)
		return int64(len(data))
	}
	if !p.m.cfg.Network {
		return -eHOSTUNREACH
	}
	return p.icmpOutboundSend(s, data, dst, addr == 0)
}

func (ic *icmp) enqueue(d icmpDatagram) bool {
	if len(ic.waiting) > 0 {
		queued := uint64(len(d.data)) + 16
		for _, w := range ic.waiting {
			queued += uint64(len(w.data)) + 16
		}
		if queued > uint64(ic.takes) {
			return false
		}
	}
	ic.waiting = append(ic.waiting, d)
	return true
}

func (p *Process) icmpLoopbackV4(s *socket, data []byte) {
	ic := s.icmpProto()
	var replyICMP []byte
	switch data[0] {
	case 8: // ICMP_ECHO -> ICMP_ECHOREPLY (0)
		replyICMP = append([]byte(nil), data...)
		replyICMP[0], replyICMP[1], replyICMP[2], replyICMP[3] = 0, 0, 0, 0
		cs := icmpChecksum(replyICMP)
		replyICMP[2], replyICMP[3] = byte(cs>>8), byte(cs)
	case 13: // ICMP_TSTAMP -> ICMP_TSTAMPREPLY (14)
		if len(data) < 20 {
			return
		}
		replyICMP = append([]byte(nil), data...)
		replyICMP[0], replyICMP[1], replyICMP[2], replyICMP[3] = 14, 0, 0, 0
		now := p.m.clock.wall().UTC()
		ms := uint32((now.Hour()*3600+now.Minute()*60+now.Second())*1000 + now.Nanosecond()/1e6)
		// Receive and transmit timestamps (big-endian) at offsets 12..19.
		for _, off := range []int{12, 16} {
			replyICMP[off] = byte(ms >> 24)
			replyICMP[off+1] = byte(ms >> 16)
			replyICMP[off+2] = byte(ms >> 8)
			replyICMP[off+3] = byte(ms)
		}
		cs := icmpChecksum(replyICMP)
		replyICMP[2], replyICMP[3] = byte(cs>>8), byte(cs)
	default:
		return
	}

	// Build 20-byte Darwin IPv4 header with host-order ip_len = len(replyICMP) (as measured).
	ic.nextID++
	ttl := ic.kept[[2]uint64{0, 4}]
	if ttl == 0 {
		ttl = 64
	}
	tos := ic.kept[[2]uint64{0, 3}]
	pkt := make([]byte, 20+len(replyICMP))
	pkt[0] = 0x45
	pkt[1] = byte(tos)
	le.PutUint16(pkt[2:4], uint16(len(replyICMP)))
	le.PutUint16(pkt[4:6], ic.nextID)
	pkt[8] = byte(ttl)
	pkt[9] = protoICMP
	copy(pkt[12:16], []byte{127, 0, 0, 1})
	copy(pkt[16:20], []byte{127, 0, 0, 1})
	copy(pkt[20:], replyICMP)

	from := make([]byte, 16)
	from[0], from[1] = 16, domainInternet
	copy(from[4:8], []byte{127, 0, 0, 1})
	stamp, mono, cont, rest := p.m.icmpBeside(ic, ttl, tos)
	if ic.enqueue(icmpDatagram{
		data:      pkt,
		from:      from,
		stamp:     stamp,
		monoStamp: mono,
		contStamp: cont,
		beside:    rest,
	}) {
		s.tell(true, false)
		p.socketChanged(s)
	}
}

func (p *Process) icmpLoopbackV6(s *socket, data []byte, hopsOverride uint32, hasHops bool, tclassOverride uint32, hasTclass bool) {
	ic := s.icmpProto()
	if data[0] != 128 { // Only Echo Request gets a loopback reply; Node Info (139) is silent.
		return
	}
	if !ic.filter6Passes(129) { // ICMP6_ECHO_REPLY filtered out
		return
	}
	reply := append([]byte(nil), data...)
	reply[0], reply[1], reply[2], reply[3] = 129, 0, 0, 0
	loop6 := [16]byte{15: 1}
	cs := icmp6Checksum(loop6, loop6, reply)
	reply[2], reply[3] = byte(cs>>8), byte(cs)

	from := make([]byte, 28)
	from[0], from[1], from[23] = 28, domainSix, 1
	hops := uint32(64)
	if hasHops {
		hops = hopsOverride
	} else if h, ok := ic.kept[[2]uint64{levelSix, 4}]; ok && h != 0xFFFFFFFF {
		hops = h
	}
	tclass := ic.kept[[2]uint64{levelSix, 36}]
	if hasTclass {
		tclass = tclassOverride
	}
	stamp, mono, cont, rest := p.m.icmpBeside(ic, hops, tclass)
	if ic.enqueue(icmpDatagram{
		data:      reply,
		from:      from,
		stamp:     stamp,
		monoStamp: mono,
		contStamp: cont,
		beside:    rest,
	}) {
		s.tell(true, false)
		p.socketChanged(s)
	}
}

func (ic *icmp) receive(p *Process, f *socketFD, op *pipeOp) int64 {
	s := f.sock
	for _, part := range op.into {
		op.room += part.size
	}
	if op.flags&messageOOB != 0 {
		return -eOPNOTSUPP
	}
	if ic.host != nil && op.flags&^(messageDontWait|messagePeek) != 0 {
		p.icmpStops(s, "an outbound socket receive with flags", []uint64{op.flags})
		return -eNOSYS
	}
	if r, ok := p.icmpTryReceive(op); ok {
		return r
	}
	if f.flags&flagNonblock != 0 || op.flags&(messageDontWait|messageNBIO) != 0 {
		return -eAGAIN
	}
	waiter := p.current
	waiter.pipeOp = op
	if gives := ic.gives[1]; gives != 0 {
		op.timed = waiter
		p.wait(waitPipe, s.pair.id, p.m.clock.now().Add(gives), result{})
		waiter.expired = func() result {
			waiter.pipeOp = nil
			return result{x0: eAGAIN, carry: true}
		}
		return 0
	}
	p.wait(waitPipe, s.pair.id, time.Time{}, result{})
	return 0
}

func (p *Process) icmpTryReceive(op *pipeOp) (int64, bool) {
	s := op.f.(*socketFD).sock
	ic := s.icmpProto()
	if ic.failed != 0 && len(ic.waiting) == 0 {
		r := -ic.failed
		if op.flags&messagePeek == 0 {
			ic.failed = 0
			p.socketChanged(s)
		}
		return r, true
	}
	if len(ic.waiting) == 0 {
		if s.cantReceive || op.room == 0 {
			if op.address != 0 && op.length != 0 {
				p.write(op.length, le32(0))
			}
			return p.received(op), true
		}
		return 0, false
	}
	d := ic.waiting[0]
	n := uint64(0)
	for _, part := range op.into {
		take := min(part.size, uint64(len(d.data))-n)
		if take > 0 {
			p.write(part.addr, d.data[n:n+take])
			n += take
		}
	}
	op.done = int64(n)
	if op.flags&messagePeek == 0 {
		ic.waiting = ic.waiting[1:]
		p.socketChanged(s)
	}
	switch {
	case op.message != 0:
		h := p.messageHeader(op.message)
		marks := uint32(op.flags)
		if h.beside != 0 && h.room != 0 {
			var beside []byte
			if ic.kept[[2]uint64{levelSocket, optionStamp}] != 0 && d.stamp != nil {
				beside = append(beside, d.stamp...)
			}
			if ic.kept[[2]uint64{levelSocket, optionStampMonotonic}] != 0 && d.monoStamp != nil {
				beside = append(beside, d.monoStamp...)
			}
			if ic.kept[[2]uint64{levelSocket, optionStampContinuous}] != 0 && d.contStamp != nil {
				beside = append(beside, d.contStamp...)
			}
			beside = append(beside, d.beside...)
			fits := min(len(beside), int(h.room))
			p.write(h.beside, beside[:fits])
			p.write(op.message+40, le32(uint32(fits)))
			if fits < len(beside) {
				marks |= 0x20 // MSG_CTRUNC
			}
		}
		if h.name != 0 {
			p.write(h.name, d.from[:min(len(d.from), int(h.nameSize))])
			p.write(op.message+8, le32(uint32(len(d.from))))
		}
		if n < uint64(len(d.data)) {
			marks |= 0x10 // MSG_TRUNC
		}
		p.write(op.message+44, le32(marks))
	case op.address != 0 && op.length != 0:
		p.write(op.address, d.from[:min(uint64(len(d.from)), uint64(p.u32(op.length)))])
		p.write(op.length, le32(uint32(len(d.from))))
	}
	return op.done, true
}

func (p *Process) icmpOption(f *socketFD, a []uint64) (said []byte, errno int64, measured bool) {
	ic := f.sock.icmpProto()
	flag := func(on bool) []byte { return le32(uint32(a[2]) * uint32(truth(on))) }
	switch {
	case a[1] == levelSocket:
		switch a[2] {
		case optionType:
			return le32(socketDatagram), 0, true
		case optionSendSize:
			return le32(ic.sends), 0, true
		case optionReceiveSize:
			return le32(ic.takes), 0, true
		case optionNoSignal:
			return le32(uint32(truth(f.noSigpipe))), 0, true
		case optionError:
			failed := ic.failed
			if ic.failed = 0; failed != 0 {
				p.socketChanged(f.sock)
			}
			return le32(uint32(failed)), 0, true
		case optionToRead:
			if len(ic.waiting) > 0 {
				return le32(uint32(len(ic.waiting[0].data))), 0, true
			}
			return le32(0), 0, true
		case optionDatagramCount:
			return le32(uint32(len(ic.waiting))), 0, true
		case optionToSend:
			return le32(0), 0, true
		case 0x20, 0x10, optionAlive, optionStamp, optionStampMonotonic, optionNoWakeFromSleep, optionStampContinuous:
			return flag(ic.kept[[2]uint64{a[1], a[2]}] != 0), 0, true
		case optionTrafficClass, optionRecvAnyIf:
			return le32(ic.kept[[2]uint64{a[1], a[2]}]), 0, true
		case optionDelegatedUUID:
			return nil, -eNOPROTOOPT, true
		case optionSendTime, optionReceiveTime:
			gives := ic.gives[truth(a[2] == optionReceiveTime)]
			return append(le64(uint64(gives/time.Second)), le64(uint64(gives%time.Second/time.Microsecond))...), 0, true
		}
	case a[1] == 0:
		if ic.six {
			return nil, -eINVAL, true
		}
		switch a[2] {
		case optionIPHdrIncl, 3, 4, 7, 20, 24, optionIPBoundIf, 28:
			return le32(ic.kept[[2]uint64{0, a[2]}]), 0, true
		case 27: // IP_RECVTOS -> EINVAL on ICMP
			return nil, -eINVAL, true
		}
	case a[1] == levelSix:
		if !ic.six {
			return nil, -eINVAL, true
		}
		switch a[2] {
		case 4, 35, 36, 37, optionIPv6UseMinMTU, 61, 62, optionIPv6BoundIf:
			return le32(ic.kept[[2]uint64{levelSix, a[2]}]), 0, true
		case optionIPv6Checksum:
			return nil, -eNOPROTOOPT, true
		}
	case a[1] == protoICMPv6 && a[2] == optionICMP6Filter && ic.six:
		b := make([]byte, 32)
		for i, w := range ic.filter6 {
			le.PutUint32(b[i*4:], w)
		}
		return b, 0, true
	}
	return nil, 0, false
}

func (ic *icmp) setsockopt(p *Process, f *socketFD, a []uint64) int64 {
	s := f.sock
	if a[1] == protoICMPv6 && a[2] == optionICMP6Filter {
		if !ic.six || a[4] != 32 {
			return -eINVAL
		}
		b := p.read(a[3], 32)
		for i := range ic.filter6 {
			ic.filter6[i] = le.Uint32(b[i*4:])
		}
		return 0
	}
	if errno, ok := p.dgramCommonSetsockopt(ic.six, ic.kept, &ic.gives, a, func(what string, args []uint64) { p.icmpStops(s, what, args) }); ok {
		return errno
	}
	if a[4] < 4 && a[1] == levelSocket {
		return -eINVAL
	}
	if a[4] != 4 {
		p.icmpStops(s, "setsockopt with a value that is not four bytes", a)
		return -eNOSYS
	}
	value := p.u32(a[3])
	switch {
	case a[1] == levelSocket && a[2] == optionNoSignal:
		f.noSigpipe = value != 0
	case a[1] == levelSocket && (a[2] == optionSendSize || a[2] == optionReceiveSize) && int32(value) <= 0:
		return -eINVAL
	case a[1] == levelSocket && a[2] == optionSendSize:
		ic.sends = min(value, udpMost)
	case a[1] == levelSocket && a[2] == optionReceiveSize:
		ic.takes = min(value, udpMost)
	case a[1] == levelSocket && (a[2] == 0x20 || a[2] == 0x10 || a[2] == optionAlive || a[2] == optionStamp || a[2] == optionStampMonotonic || a[2] == optionNoWakeFromSleep || a[2] == optionStampContinuous):
		ic.kept[[2]uint64{a[1], a[2]}] = uint32(truth(value != 0))
	case a[1] == 0 && ic.six:
		return -eINVAL
	case a[1] == 0 && a[2] == 27: // IP_RECVTOS -> EINVAL on ICMP
		return -eINVAL
	case a[1] == 0 && a[2] == optionIPBoundIf:
		if !p.dgramValidIfIndex(value) {
			return -eNXIO
		}
		ic.kept[[2]uint64{0, a[2]}] = value
	case a[1] == 0 && (a[2] == optionIPHdrIncl || a[2] == 7 || a[2] == 20 || a[2] == 24 || a[2] == 28):
		ic.kept[[2]uint64{0, a[2]}] = uint32(truth(value != 0))
	case a[1] == 0 && (a[2] == 3 || a[2] == 4) && value <= 255:
		ic.kept[[2]uint64{0, a[2]}] = value
		if ic.host != nil {
			ic.host.applyIPOpts(ic.kept)
		}
	case a[1] == levelSix && !ic.six:
		return -eINVAL
	case a[1] == levelSix && a[2] == optionIPv6Checksum:
		return -eNOPROTOOPT
	case a[1] == levelSix && (a[2] == 35 || a[2] == 37 || a[2] == 61 || a[2] == 62):
		ic.kept[[2]uint64{levelSix, a[2]}] = uint32(truth(value != 0))
	case a[1] == levelSix && a[2] == 4 && (value <= 255 || value == 0xFFFFFFFF):
		ic.kept[[2]uint64{levelSix, 4}] = value
		if ic.host != nil {
			ic.host.applyIPOpts(ic.kept)
		}
	case a[1] == levelSix && a[2] == 36 && value <= 255:
		ic.kept[[2]uint64{levelSix, 36}] = value
		if ic.host != nil {
			ic.host.applyIPOpts(ic.kept)
		}
	case a[1] == levelSix && a[2] == 36 && value == 0xFFFFFFFF:
		ic.kept[[2]uint64{levelSix, 36}] = 0
		if ic.host != nil {
			ic.host.applyIPOpts(ic.kept)
		}
	default:
		p.icmpStops(s, fmt.Sprintf("setsockopt level %d option %#x", a[1], a[2]), a)
		return -eNOSYS
	}
	return 0
}

func (ic *icmp) ioctl(p *Process, f *socketFD, a []uint64) int64 {
	switch uint32(a[1]) {
	case ioctlAvailable:
		// limit(unmeasured): ICMP FIONREAD follows XNU sb_cc, including sender addresses and control bytes. Native loopback echo replies were unavailable.
		var avail uint32
		for _, d := range ic.waiting {
			avail += uint32(len(d.data) + len(d.from) + len(d.stamp) + len(d.monoStamp) + len(d.contStamp) + len(d.beside))
		}
		p.write(a[2], le32(avail))
		return 0
	case 0x80047308, 0x8004667c: // SIOCSPGRP, FIOSETOWN
		ic.pgid = p.u32(a[2])
		return 0
	case 0x40047309: // SIOCGPGRP
		p.write(a[2], le32(ic.pgid))
		return 0
	case 0x4004667b: // FIOGETOWN
		// sys_generic.c handles this in the socket case and breaks
		// before the default case's copyout. The caller's word stays
		// unchanged (icmpflags.c), unlike SIOCGPGRP.
		return 0
	case ioctlNonblocking:
		f.setNonblock(p, a[2])
		return 0
	case ioctlDeviceKind, ioctlGetTerm, ioctlGetSize, 0:
		return -eNXIO
	case 0x20006601, 0x20006602: // FIOCLEX, FIONCLEX
		if p.cloexec[a[0]] = true; uint32(a[1]) == 0x20006602 {
			delete(p.cloexec, a[0])
		}
		return 0
	case 0x40047307: // SIOCATMARK
		p.write(a[2], le32(0))
		return 0
	}
	if answer, ok := p.interfaceIoctl(ic.six, uint32(a[1]), a[2]); ok {
		return answer
	}
	p.icmpStops(f.sock, "an ioctl", a)
	return -eNOSYS
}

func (p *Process) icmpStat(ic *icmp) []byte {
	b := make([]byte, 144)
	le.PutUint16(b[4:], 0o140666)
	le.PutUint32(b[16:], p.uid)
	le.PutUint32(b[20:], p.gid)
	le.PutUint32(b[112:], ic.sends)
	return b
}

func (ic *icmp) shutdown(p *Process, s *socket, a []uint64) int64 {
	if !ic.connected {
		return -eNOTCONN
	}
	switch how := uint32(a[1]); {
	case how > 2:
		return -eINVAL
	case how == 0:
		s.cantReceive = true
	case how == 1:
		s.cantSend = true
	case how == 2:
		s.cantReceive, s.cantSend = true, true
	}
	p.socketChanged(s)
	return 0
}

func (p *Process) icmpClosed(s *socket) {
	ic := s.icmpProto()
	if ic.host != nil {
		ic.host.close()
		ic.host = nil
	}
	ic.waiting = nil
}

func (s *socket) icmpFiltered(filter int16) (data int64, ended bool, least int64, applies bool) {
	ic := s.icmpProto()
	if filter != filterRead {
		return int64(ic.sends), s.cantSend, 1, true
	}
	if s.cantReceive && len(ic.waiting) == 0 && ic.failed == 0 {
		return 0, true, 0, true
	}
	for _, d := range ic.waiting {
		data += int64(len(d.data))
	}
	if len(ic.waiting) > 0 || ic.failed != 0 {
		return data, false, 0, true
	}
	return 0, false, 1, true
}
