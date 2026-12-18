package emulator

import (
	"runtime"

	"golang.org/x/sys/unix"
)

// Outbound unprivileged ICMP/ICMPv6 beyond the machine for runs given --network (Config.Network),
// mirroring udp_outbound.go. Opens a non-blocking host SOCK_DGRAM ICMP/ICMPv6 socket, forwards
// sends through the host kernel, and posts replies back onto the machine thread.

func (p *Process) icmpEnsureHost(s *socket) (*outboundDgram, func(), int64) {
	ic := s.icmpProto()
	m := p.m
	return p.ensureDgramHost(&ic.host, s, func() dgramHostConfig {
		proto := unix.IPPROTO_ICMP
		if ic.six {
			proto = unix.IPPROTO_ICMPV6
		}
		return dgramHostConfig{
			six:         ic.six,
			skipZeroTTL: true,
			proto:       proto,
			bufSize:     udpLongest + 64,
			name:        "icmp",
			what:        "ICMP",
			defaultErr:  eIO,
			kept:        ic.kept,
			onError:     func(mapped int64) { ic.failed = mapped },
			onPacket: func(payload, fromName []byte) bool {
				if fromName == nil && ic.distant != nil {
					fromName = append([]byte(nil), ic.distant...)
				}
				if len(fromName) >= 4 {
					fromName[2], fromName[3] = 0, 0
				}
				// On Linux hosts, SOCK_DGRAM IPPROTO_ICMP strips the IPv4 header; synthesize
				// Darwin's 20-byte IPv4 header with host-order ip_len = len(payload).
				// limit(host:linux): Outbound ICMPv4 on Linux synthesizes the stripped 20-byte IPv4 header with fixed TTL 64 and requires ping_group_range permission.
				ttl := uint32(64)
				if !ic.six {
					if runtime.GOOS != "darwin" {
						hdr := make([]byte, 20+len(payload))
						hdr[0] = 0x45
						le.PutUint16(hdr[2:4], uint16(len(payload)))
						hdr[8] = 64
						hdr[9] = protoICMP
						if len(fromName) >= 8 {
							copy(hdr[12:16], fromName[4:8])
						}
						copy(hdr[20:], payload)
						payload = hdr
					} else if len(payload) >= 20 {
						ttl = uint32(payload[8])
					}
				} else if len(payload) > 0 && !ic.filter6Passes(payload[0]) {
					return false
				}
				stamp, mono, cont, rest := m.icmpBeside(ic, ttl, 0)
				return ic.enqueue(icmpDatagram{
					data:      payload,
					from:      fromName,
					stamp:     stamp,
					monoStamp: mono,
					contStamp: cont,
					beside:    rest,
				})
			},
		}
	})
}

func (p *Process) icmpOutboundConnect(s *socket, dst []byte) int64 {
	ic := s.icmpProto()
	if !p.icmpBeyondWire(dst) {
		return -eNOSYS
	}
	o, undo, errno := p.icmpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	if errno := o.connect(hostAddress(dst, ic.six)); errno != 0 {
		undo()
		return errno
	}
	ic.connected, ic.distant = true, dst
	o.start()
	return 0
}

func (p *Process) icmpOutboundSend(s *socket, data, dst []byte, connectedSend bool) int64 {
	ic := s.icmpProto()
	if !p.icmpBeyondWire(dst) {
		return -eNOSYS
	}
	o, undo, errno := p.icmpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	n := o.send(data, hostAddress(dst, ic.six), connectedSend && ic.connected)
	if n < 0 {
		undo()
		return n
	}
	o.start()
	return n
}
