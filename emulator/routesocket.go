package emulator

import (
	"bytes"
	"slices"
)

// A routing socket (PF_ROUTE, raw) is how a program is told of changes to the machine's routes
// and interfaces, and asks about them by writing a message. Anyone may open one, with any
// protocol number, as measured on macOS 27.2.1 of 0, 2, 17, 30, 255, 256 and -1
// (tests/kernel/sockets/routesock.c). Nothing about the network of a machine here changes
// while it runs, so nothing ever arrives to be read: a read waits, or is EAGAIN for one that
// does not wait, and poll and kevent never say there is something. What was measured of one
// that nothing was written to is answered: what it says of itself (getsockopt), that it has no
// name and is connected to the routing domain, and what it refuses. A message written to it,
// which a Mac's kernel would answer from its table of routes, stops the run, as does what was
// not measured. Not measured on an iPhone.

const domainRoute = 17 // PF_ROUTE

// routeRoom is how much a routing socket says it sends and holds, as measured.
const routeRoom = 8192

// routeSocket is socket(PF_ROUTE, SOCK_RAW, any protocol).
func (p *Process) routeSocket(family uint32) int64 {
	if p.full() {
		return -eMFILE
	}
	p.m.pipes++
	pair := &socketPair{id: p.m.pipes}
	one, never := &socket{pair: pair, route: true, family: family}, &socket{pair: pair, second: true}
	one.peer, never.peer = never, one
	const readWrite = 2 // O_RDWR
	return int64(p.newFD(&fd{kind: socketFD, sock: one, flags: readWrite, refs: 1}))
}

// routeSend is a write to a routing socket: of less than a message's first word there is no
// room for it (ENOBUFS, as measured of nothing and of three bytes). One message is answered,
// the one configd writes when it starts: the route to the loopback's net (127.0.0.0 with the
// mask 255.0.0.0, by 127.0.0.1 on lo0, a static route that makes others) to be added, which a
// Mac that runs has. As measured natively and as root in a virtual machine of macOS 27.2: a
// user is refused (EPERM) and root is told it is there (EEXIST), and what was written is told
// to every routing socket that takes every family's messages, the one that wrote among them,
// and to no other, with what went wrong in it and, where root wrote, who did.
func (p *Process) routeSend(data []byte) int64 {
	if len(data) < 4 {
		return -eNOBUFS
	}
	kind := int(data[3])                                                                                                                      // rtm_type
	if len(data) == len(loopbackNetRoute) && bytes.Equal(data[:16], loopbackNetRoute[:16]) && bytes.Equal(data[24:], loopbackNetRoute[24:]) { // but for who wrote it and the number they gave it
		told, errno := slices.Clone(data), int64(eEXIST)
		if p.uid != 0 {
			errno = ePERM
		} else {
			le.PutUint32(told[16:], uint32(p.pid))
		}
		le.PutUint32(told[24:], uint32(errno))
		for _, other := range p.kernelSockets() {
			if other.route && other.family == 0 {
				p.kernelTells(other, told, []byte{2, domainRoute})
			}
		}
		return -errno
	}
	p.unimplemented("a message written to a routing socket, which asks about or changes the machine's routes", []uint64{uint64(len(data)), uint64(kind)})
	return -eNOSYS
}

// loopbackNetRoute is that message (struct rt_msghdr of version 5 to add, RTM_ADD, with the
// flags RTF_UP, RTF_CLONING and RTF_STATIC, then where to, by what, the mask, the interface
// by its name and the interface's address), with nothing where the writer's own are.
var loopbackNetRoute = func() []byte {
	m := append([]byte{176, 0, 5, 1, 0, 0, 0, 0}, le32(0x901, 0x37)...)
	m = append(m, make([]byte, 92-len(m))...)
	inet := func(a ...byte) []byte { return append(append([]byte{16, 2, 0, 0}, a...), make([]byte, 8)...) }
	m = append(m, inet(127, 0, 0, 0)...)
	m = append(m, inet(127, 0, 0, 1)...)
	m = append(m, inet(255, 0, 0, 0)...)
	m = append(m, 20, 18, 0, 0, 0, 3, 0, 0, 'l', 'o', '0', 0, 0, 0, 0, 0, 0, 0, 0, 0)
	return append(m, inet(127, 0, 0, 1)...)
}()

// routeOption is getsockopt of a routing socket, as measured: a raw socket that sends and holds
// 8192 bytes, with no error and nothing to read, that is given back what it sends
// (SO_USELOOPBACK, said as the option's own bit), and that is asked in vain whether it
// listens (ENOPROTOOPT).
func (p *Process) routeOption(s *socket, a []uint64) (uint32, int64) {
	const useLoopback, toRead, listens = 0x40, 0x1020, 0x2 // SO_USELOOPBACK, SO_NREAD, SO_ACCEPTCONN
	if a[1] == levelSocket {
		switch a[2] {
		case optionType:
			return socketRaw, 0
		case optionSendSize, optionReceiveSize:
			return routeRoom, 0
		case optionError:
			return 0, 0
		case toRead:
			return s.firstKernelMessage(), 0 // the first that waits, as measured
		case useLoopback:
			return useLoopback, 0
		case listens:
			return 0, -eNOPROTOOPT
		}
	}
	p.unimplemented("getsockopt of a routing socket that was not measured", a)
	return 0, -eNOSYS
}

// routeSetOption is setsockopt of a routing socket: not to be given back what it sends is
// refused (EINVAL, as measured of SO_USELOOPBACK set to 0), and nothing else was measured.
func (p *Process) routeSetOption(a []uint64) int64 {
	const useLoopback = 0x40
	if a[1] == levelSocket && a[2] == useLoopback && a[4] == 4 && p.u32(a[3]) == 0 {
		return -eINVAL
	}
	p.unimplemented("setsockopt of a routing socket that was not measured", a)
	return -eNOSYS
}

// routeIoctl is ioctl of a routing socket: whether it waits, and how much there is to read,
// which is nothing.
func (p *Process) routeIoctl(f *fd, a []uint64) int64 {
	switch uint32(a[1]) {
	case ioctlNonblocking:
		if p.u32(a[2]) != 0 {
			f.flags |= flagNonblock
		} else {
			f.flags &^= flagNonblock
		}
		return 0
	case 0x4004667f: // FIONREAD: what waits, and two bytes of whom each message is from, as measured
		n := len(f.sock.data)
		for _, m := range f.sock.kernel {
			n += len(m.from)
		}
		p.write(a[2], le32(uint32(n)))
		return 0
	}
	p.unimplemented("ioctl of a routing socket that was not measured", a)
	return -eNOSYS
}
