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
	m    *Machine
	s    *socket
	file *os.File
	raw  syscall.RawConn
	done chan struct{}
	gone bool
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

func (p *Process) udpEnsureHost(s *socket) (*outboundUDP, int64) {
	u := s.udp
	if u.host != nil {
		return u.host, 0
	}
	file, err := hostUDPSocket(u.six, u.only)
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok {
			return nil, hostFailure(errno)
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
	o := &outboundUDP{m: m, s: s, file: file, raw: raw, done: make(chan struct{})}
	u.host, m.udpHosts[o] = o, true
	go o.readLoop()
	return o, 0
}

func (o *outboundUDP) refreshLocal() {
	var sa unix.Sockaddr
	o.raw.Control(func(fd uintptr) {
		sa, _ = unix.Getsockname(int(fd))
	})
	if name := darwinName(sa); name != nil {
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
				continue
			}
			errnoVal := -mapped
			o.m.post(func() {
				if o.gone {
					return
				}
				o.s.udp.failed = errnoVal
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
			if fromName == nil && u.distant != nil {
				fromName = append([]byte(nil), u.distant...)
			}
			var port uint16
			if len(fromName) >= 4 {
				port = uint16(fromName[2])<<8 | uint16(fromName[3])
			}
			stamp, rest := o.m.udpBeside(u, 0)
			u.waiting = append(u.waiting, udpDatagram{
				data:   payload,
				port:   port,
				older:  !u.six,
				from:   fromName,
				stamp:  stamp,
				beside: rest,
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
	close(o.done)
	o.file.Close()
	delete(o.m.udpHosts, o)
}

func (p *Process) udpOutboundConnect(s *socket, addr, size uint64) int64 {
	u := s.udp
	rawAddr := append([]byte(nil), p.read(addr, size)...)
	port := uint16(rawAddr[2])<<8 | uint16(rawAddr[3])
	if port == 0 {
		return -eADDRNOTAVAIL
	}
	o, errno := p.udpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	sa := hostAddress(rawAddr, u.six)
	var cerr error
	o.raw.Control(func(fd uintptr) {
		cerr = unix.Connect(int(fd), sa)
	})
	if cerr != nil {
		if e, ok := cerr.(syscall.Errno); ok {
			return hostFailure(e)
		}
		return -eHOSTUNREACH
	}
	o.refreshLocal()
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
	o, errno := p.udpEnsureHost(s)
	if errno != 0 {
		return errno
	}
	var sa unix.Sockaddr
	if addr != 0 {
		rawAddr := p.read(addr, size)
		if uint16(rawAddr[2])<<8|uint16(rawAddr[3]) == 0 {
			return -eADDRNOTAVAIL
		}
		sa = hostAddress(rawAddr, u.six)
	}
	var serr error
	o.raw.Control(func(fd uintptr) {
		if sa != nil {
			serr = unix.Sendto(int(fd), data, 0, sa)
		} else {
			_, serr = unix.Write(int(fd), data)
		}
	})
	if serr != nil {
		if e, ok := serr.(syscall.Errno); ok {
			return hostFailure(e)
		}
		return -eHOSTUNREACH
	}
	if u.local == nil {
		o.refreshLocal()
	}
	return int64(len(data))
}
