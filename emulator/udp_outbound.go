package emulator

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Outbound UDP beyond the machine for runs given --network (Config.Network): mirrors
// outbound.go for TCP. When a UDP socket connects or sends to an address beyond the machine,
// it opens a non-blocking host UDP socket, forwards sends through the host's kernel, and runs
// a background reader goroutine that posts incoming datagrams back onto the machine thread.
type outboundUDP struct {
	m       *Machine
	s       *socket
	file    *os.File
	raw     syscall.RawConn
	started bool
	gone    bool
}

func hostUDPSocket(six, only bool) (*os.File, error) {
	domain := unix.AF_INET
	if six {
		domain = unix.AF_INET6
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM, unix.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if six && only {
		_ = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
	}
	return os.NewFile(uintptr(fd), "udp"), nil
}

func (p *Process) udpEnsureHost(s *socket) (*outboundUDP, bool, int64) {
	u := s.udp
	if u.host != nil {
		return u.host, false, 0
	}
	file, err := hostUDPSocket(u.six, u.only)
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok {
			return nil, false, -hostFailure(errno)
		}
		stopf("the host gave no socket for UDP beyond this machine: %v", err)
	}
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		stopf("the host's socket for UDP beyond this machine: %v", err)
	}
	m := p.m
	m.ensureEvents()
	if m.udpHosts == nil {
		m.udpHosts = map[*outboundUDP]bool{}
	}
	o := &outboundUDP{m: m, s: s, file: file, raw: raw}
	u.host, m.udpHosts[o] = o, true
	o.tell(u)
	return o, true, 0
}

// tell tells the host's socket what the guest's was told of how far a datagram goes and its
// kind of service (IP_TTL, IP_TOS, IPV6_UNICAST_HOPS, IPV6_TCLASS), so that what is sent
// beyond the machine is sent so. A send beyond the machine with something beside it stops.
func (o *outboundUDP) tell(u *udp) {
	for _, option := range []struct {
		kept        [2]uint64
		level, name int
		six         bool
	}{
		{[2]uint64{0, 3}, unix.IPPROTO_IP, unix.IP_TOS, false},
		{[2]uint64{0, 4}, unix.IPPROTO_IP, unix.IP_TTL, false},
		{[2]uint64{levelSix, 4}, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, true},
		{[2]uint64{levelSix, 36}, unix.IPPROTO_IPV6, unix.IPV6_TCLASS, true},
	} {
		if value, told := u.kept[option.kept]; told && option.six == u.six {
			o.raw.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), option.level, option.name, int(int32(value))) })
		}
	}
}

func (o *outboundUDP) start() {
	if !o.started && !o.gone {
		o.started = true
		go o.readLoop()
	}
}

func (o *outboundUDP) refreshLocal() {
	var sa unix.Sockaddr
	o.raw.Control(func(fd uintptr) {
		sa, _ = unix.Getsockname(int(fd))
	})
	if name := darwinName(sa); name != nil {
		o.m.udpDropPort(o.s)
		o.s.udp.ephemeral = false
		o.s.udp.local = name
		o.s.udp.port = uint16(name[2])<<8 | uint16(name[3])
	}
}

func (o *outboundUDP) readLoop() {
	buf := make([]byte, udpLongest+1)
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
				e := rerr
				o.m.post(func() {
					if o.gone {
						return
					}
					stopf("receiving on the host's UDP socket failed in a way the host says as %d (%v), which has no number of a Mac's here", int(e), e)
				})
				return
			}
			o.m.post(func() {
				if o.gone {
					return
				}
				o.s.udp.failed = mapped
				o.s.tell(true, false)
				o.m.streamChanged(o.s.pair.id)
			})
			continue
		}
		payload := append([]byte(nil), buf[:n]...)
		fromName := darwinName(from)
		o.m.post(func() {
			if o.gone || o.s.cantReceive {
				return
			}
			u := o.s.udp
			// Respect SO_RCVBUF so an unread outbound UDP socket cannot grow without bound.
			if len(u.waiting) > 0 {
				queued := uint64(len(payload)) + 16
				for _, d := range u.waiting {
					queued += uint64(len(d.data)) + 16
				}
				if queued > uint64(u.takes) {
					return
				}
			}
			if fromName == nil && u.distant != nil {
				fromName = append([]byte(nil), u.distant...)
			}
			var port uint16
			if len(fromName) >= 4 {
				port = uint16(fromName[2])<<8 | uint16(fromName[3])
			}
			stamp, contStamp, rest := o.m.udpBeside(u, 0, 64)
			u.waiting = append(u.waiting, udpDatagram{
				data:      payload,
				port:      port,
				older:     !u.six,
				from:      fromName,
				stamp:     stamp,
				contStamp: contStamp,
				beside:    rest,
			})
			o.s.tell(true, false)
			o.m.streamChanged(o.s.pair.id)
		})
	}
}

func (o *outboundUDP) close() {
	if o.gone {
		return
	}
	o.gone = true
	o.file.Close()
	delete(o.m.udpHosts, o)
}

func (p *Process) udpOutboundCheck(s *socket, rawAddr []byte, what string) bool {
	u := s.udp
	if u.six {
		if le.Uint32(rawAddr[24:]) != 0 {
			p.udpStops(s, what+" to an address with a scope beyond this machine", nil)
			return false
		}
		if [12]byte(rawAddr[8:20]) == [12]byte{10: 0xFF, 11: 0xFF} {
			p.udpStops(s, what+" to an address of the older domain said in the newer beyond this machine", nil)
			return false
		}
	}
	if u.host == nil && u.port != 0 && !(u.any && u.ephemeral) {
		p.udpStops(s, what+" beyond this machine from a socket that already has a local port", nil)
		return false
	}
	return true
}

func (p *Process) udpOutboundConnect(s *socket, addr, size uint64) int64 {
	u := s.udp
	rawAddr := p.read(addr, size)
	if !p.udpOutboundCheck(s, rawAddr, "connect") {
		return -eNOSYS
	}
	port := uint16(rawAddr[2])<<8 | uint16(rawAddr[3])
	if port == 0 {
		return -eADDRNOTAVAIL
	}
	o, fresh, errno := p.udpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	sa := hostAddress(rawAddr, u.six)
	var cerr error
	if err := o.raw.Control(func(fd uintptr) {
		cerr = unix.Connect(int(fd), sa)
	}); err != nil {
		cerr = err
	}
	if cerr != nil {
		if fresh {
			o.close()
			u.host = nil
		}
		if e, ok := cerr.(syscall.Errno); ok {
			return -hostFailure(e)
		}
		return -eHOSTUNREACH
	}
	o.refreshLocal()
	o.start()
	u.connected = true
	u.distant = rawAddr
	u.far = port
	u.farOlder = !u.six
	failed := u.failed
	u.failed = 0
	return -failed
}

func (p *Process) udpOutboundSend(s *socket, data []byte, addr, size uint64) int64 {
	u := s.udp
	var sa unix.Sockaddr
	if addr != 0 {
		rawAddr := p.read(addr, size)
		if !p.udpOutboundCheck(s, rawAddr, "a send") {
			return -eNOSYS
		}
		if uint16(rawAddr[2])<<8|uint16(rawAddr[3]) == 0 {
			return -eADDRNOTAVAIL
		}
		sa = hostAddress(rawAddr, u.six)
	}
	o, fresh, errno := p.udpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	var serr error
	if err := o.raw.Control(func(fd uintptr) {
		if sa != nil {
			serr = unix.Sendto(int(fd), data, 0, sa)
		} else {
			serr = unix.Send(int(fd), data, 0)
		}
	}); err != nil {
		serr = err
	}
	if serr != nil {
		if fresh {
			o.close()
			u.host = nil
		}
		if e, ok := serr.(syscall.Errno); ok {
			return -hostFailure(e)
		}
		return -eHOSTUNREACH
	}
	if u.local == nil {
		o.refreshLocal()
	}
	u.sent = true
	o.start()
	return int64(len(data))
}
