package emulator

import (
	"os"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// Outbound unprivileged ICMP/ICMPv6 beyond the machine for runs given --network (Config.Network),
// mirroring udp_outbound.go. Opens a non-blocking host SOCK_DGRAM ICMP/ICMPv6 socket, forwards
// sends through the host kernel, and posts replies back onto the machine thread.
type outboundICMP struct {
	m       *Machine
	s       *socket
	file    *os.File
	raw     syscall.RawConn
	started bool
	gone    bool
}

func hostICMPSocket(six bool) (*os.File, error) {
	domain, proto := unix.AF_INET, unix.IPPROTO_ICMP
	if six {
		domain, proto = unix.AF_INET6, unix.IPPROTO_ICMPV6
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM, proto)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "icmp"), nil
}

func (p *Process) icmpEnsureHost(s *socket) (*outboundICMP, bool, int64) {
	ic := s.icmp
	if ic.host != nil {
		return ic.host, false, 0
	}
	file, err := hostICMPSocket(ic.six)
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok {
			return nil, false, -hostFailure(errno)
		}
		stopf("the host gave no socket for ICMP beyond this machine: %v", err)
	}
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		stopf("the host's socket for ICMP beyond this machine: %v", err)
	}
	m := p.m
	m.ensureEvents()
	if m.icmpHosts == nil {
		m.icmpHosts = map[*outboundICMP]bool{}
	}
	o := &outboundICMP{m: m, s: s, file: file, raw: raw}
	o.applyIPOpts(ic)
	ic.host, m.icmpHosts[o] = o, true
	return o, true, 0
}

func (o *outboundICMP) applyIPOpts(ic *icmp) {
	o.raw.Control(func(fd uintptr) {
		if !ic.six {
			if ttl := ic.kept[[2]uint64{0, 4}]; ttl != 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, int(ttl))
			}
			if tos, ok := ic.kept[[2]uint64{0, 3}]; ok {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, int(tos))
			}
			return
		}
		if hops, ok := ic.kept[[2]uint64{levelSix, 4}]; ok {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, int(int32(hops)))
		}
		if tc, ok := ic.kept[[2]uint64{levelSix, 36}]; ok {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, int(int32(tc)))
		}
	})
}

func (o *outboundICMP) start() {
	if !o.started && !o.gone {
		o.started = true
		go o.readLoop()
	}
}

func (o *outboundICMP) readLoop() {
	buf := make([]byte, udpLongest+64)
	for {
		var n int
		var from unix.Sockaddr
		var rerr syscall.Errno
		err := o.raw.Read(func(fd uintptr) bool {
			var e error
			n, from, e = unix.Recvfrom(int(fd), buf, 0)
			if e == nil {
				rerr = 0
				return true
			}
			if errno, ok := e.(syscall.Errno); ok {
				if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
					return false
				}
				rerr = errno
				return true
			}
			rerr = unix.EIO
			return true
		})
		if err != nil {
			return
		}
		if rerr != 0 {
			if rerr == unix.EBADF {
				return
			}
			mapped, ok := hostSocketErrno(rerr)
			if !ok {
				continue
			}
			o.m.post(func() {
				if o.gone {
					return
				}
				o.s.icmp.failed = mapped
				o.s.tell(true, false)
				o.m.streamChanged(o.s.pair.id)
			})
			continue
		}
		payload := append([]byte(nil), buf[:n]...)
		fromName := darwinName(from)
		o.m.post(func() {
			if o.gone {
				return
			}
			ic := o.s.icmp
			if fromName == nil && ic.distant != nil {
				fromName = append([]byte(nil), ic.distant...)
			}
			if !ic.six && len(fromName) >= 4 {
				fromName[2], fromName[3] = 0, 0
			} else if ic.six && len(fromName) >= 4 {
				fromName[2], fromName[3] = 0, 0
			}
			// On Linux hosts, SOCK_DGRAM IPPROTO_ICMP strips the IPv4 header; synthesize
			// Darwin's 20-byte IPv4 header with host-order ip_len = len(payload).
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
				return
			}
			stamp, mono, cont, rest := o.m.icmpBeside(ic, ttl, 0)
			if ic.enqueue(icmpDatagram{
				data:      payload,
				from:      fromName,
				stamp:     stamp,
				monoStamp: mono,
				contStamp: cont,
				beside:    rest,
			}) {
				o.s.tell(true, false)
				o.m.streamChanged(o.s.pair.id)
			}
		})
	}
}

func (o *outboundICMP) close() {
	if o.gone {
		return
	}
	o.gone = true
	o.file.Close()
	delete(o.m.icmpHosts, o)
}

func (p *Process) icmpOutboundConnect(s *socket, dst []byte) int64 {
	ic := s.icmp
	o, fresh, errno := p.icmpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	sa := hostAddress(dst, ic.six)
	var cerr error
	if err := o.raw.Control(func(fd uintptr) {
		cerr = unix.Connect(int(fd), sa)
	}); err != nil {
		if fresh {
			o.close()
			ic.host = nil
		}
		return -eIO
	}
	if cerr != nil {
		if fresh {
			o.close()
			ic.host = nil
		}
		if e, ok := cerr.(syscall.Errno); ok {
			return -hostFailure(e)
		}
		return -eIO
	}
	ic.connected, ic.distant = true, dst
	o.start()
	return 0
}

func (p *Process) icmpOutboundSend(s *socket, data, dst []byte, connectedSend bool) int64 {
	ic := s.icmp
	o, fresh, errno := p.icmpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	sa := hostAddress(dst, ic.six)
	var serr error
	if err := o.raw.Control(func(fd uintptr) {
		if connectedSend && ic.connected {
			_, serr = unix.Write(int(fd), data)
		} else {
			serr = unix.Sendto(int(fd), data, 0, sa)
		}
	}); err != nil {
		if fresh {
			o.close()
			ic.host = nil
		}
		return -eIO
	}
	if serr != nil {
		if fresh {
			o.close()
			ic.host = nil
		}
		if e, ok := serr.(syscall.Errno); ok {
			return -hostFailure(e)
		}
		return -eIO
	}
	o.start()
	return int64(len(data))
}
