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

// routeSock is a PF_ROUTE raw socket.
type routeSock struct {
	baseProto
	kernelQueue
	family uint32
}

func (*routeSock) kernelRoom() int                     { return routeRoom }
func (*routeSock) told(s *socket, filter int16) uint64 { return s.told[truth(filter == filterWrite)] }

func (*routeSock) bind(*Process, *socket, []uint64) int64      { return -eINVAL }
func (*routeSock) connect(*Process, *socketFD, []uint64) int64 { return -eINVAL }
func (*routeSock) accept(p *Process, _ *socketFD, a []uint64) int64 {
	p.unimplemented("accept on a routing socket, which was not measured", a)
	return -eNOSYS
}
func (*routeSock) send(p *Process, _ *socketFD, data []byte, _ uint64, _ bool) int64 {
	return p.routeSend(data)
}
func (*routeSock) sendmsg(p *Process, _ *socketFD, h messageHeader, a []uint64) int64 {
	if h.name != 0 {
		p.unimplemented("sendmsg to an address, on a stream socket", a)
		return -eNOSYS
	}
	p.unimplemented("sendmsg on a routing socket, which was not measured", a)
	return -eNOSYS
}
func (*routeSock) shutdown(p *Process, _ *socket, a []uint64) int64 {
	p.unimplemented("shutdown of a routing socket, after which what it answers was not measured", a)
	return -eNOSYS
}
func (r *routeSock) getsockopt(p *Process, _ *socketFD, a []uint64) int64 {
	if a[1] != levelSocket {
		p.unimplemented("getsockopt of an option that was not measured", a)
		return -eNOSYS
	}
	value, errno := p.routeOption(r, a)
	if errno != 0 {
		return errno
	}
	return p.writeSockOptU32(a, value)
}
func (*routeSock) setsockopt(p *Process, _ *socketFD, a []uint64) int64 { return p.routeSetOption(a) }
func (*routeSock) getsockname(*Process, *socket, []uint64) int64        { return -eINVAL }
func (*routeSock) getpeername(p *Process, _ *socket, a []uint64) int64 {
	return p.socketName(a, []byte{2, domainRoute})
}
func (r *routeSock) ioctl(p *Process, f *socketFD, a []uint64) int64 { return p.routeIoctl(f, r, a) }

// routeSocket is socket(PF_ROUTE, SOCK_RAW, any protocol).
func (p *Process) routeSocket(family uint32) int64 {
	if p.full() {
		return -eMFILE
	}
	p.m.pipes++
	pair := &socketPair{id: p.m.pipes}
	one, never := &socket{proto: &routeSock{family: family}, pair: pair}, &socket{pair: pair, second: true}
	one.peer, never.peer = never, one
	const readWrite = 2 // O_RDWR
	return int64(p.newFD(newSocketFD(one, readWrite)))
}

// routeSend is a write to a routing socket: of less than a message's first word there is no
// room for it (ENOBUFS, as measured of nothing and of three bytes). Two routes are answered
// for, the two configd asks for when it starts on a machine with no network but the loopback,
// each by the one message that it writes, as measured natively and as root in a virtual
// machine of macOS 27.2 (tests/kernel/sockets/routesock.c and ifaddr.c):
//
//   - the route to the loopback's net (127.0.0.0 with the mask 255.0.0.0, by 127.0.0.1 on lo0,
//     a static route that makes others), which a Mac that runs has: root is told it is there
//     (EEXIST);
//   - the route for what is sent to many on the local net (224.0.0.0 with the mask
//     255.255.255.0, by the loopback as a link), which no Mac has until it is asked for: root
//     adds it, is told it is there when asking again, and takes it away again.
//
// A user is refused either (EPERM). What was written is told to every routing socket that
// takes every family's messages, the one that wrote among them, and to no other: with what
// went wrong in it, or that it was done, and, where root wrote, who did. Of a route taken away
// the kernel tells what it had of it, to the sockets that take the Internet's messages too.
// Taking away a route that is not there, and every other message, stops.
func (p *Process) routeSend(data []byte) int64 {
	if len(data) < 4 {
		return -eNOBUFS
	}
	kind := int(data[3])                 // rtm_type
	const add, remove, done = 1, 2, 0x40 // RTM_ADD, RTM_DELETE, RTF_DONE
	is := func(route []byte) bool {      // but for what is asked, who wrote it and the number they gave it
		return len(data) == len(route) && bytes.Equal(data[:3], route[:3]) && bytes.Equal(data[4:16], route[4:16]) && bytes.Equal(data[24:], route[24:])
	}
	tell := func(message []byte, internet bool) {
		for _, other := range p.kernelSockets() {
			if r, ok := other.proto.(*routeSock); ok && (r.family == 0 || internet && r.family == 2) {
				p.kernelTells(other, message, []byte{2, domainRoute})
			}
		}
	}
	local, many := is(loopbackNetRoute), is(multicastRoute)
	if (local || many) && (kind == add || many && kind == remove) {
		told, errno := slices.Clone(data), int64(0)
		switch {
		case p.uid != 0:
			errno = ePERM
		case kind == add && (local || p.m.multicastRoute):
			errno = eEXIST
		case kind == remove && !p.m.multicastRoute:
			p.unimplemented("a route that is not there asked to be taken away, which was not measured", nil)
			return -eNOSYS
		}
		if p.uid == 0 {
			le.PutUint32(told[16:], uint32(p.pid))
		}
		le.PutUint32(told[24:], uint32(errno))
		switch {
		case errno != 0:
			tell(told, false)
			return -errno
		case kind == add:
			p.m.multicastRoute = true
			told[8] |= done
			tell(told, false)
		default:
			p.m.multicastRoute = false
			gone := slices.Clone(multicastRouteGone)
			copy(gone[16:24], told[16:24])
			tell(gone, true)
		}
		return int64(len(data))
	}
	p.unimplemented("a message written to a routing socket, which asks about or changes the machine's routes", []uint64{uint64(len(data)), uint64(kind)})
	return -eNOSYS
}

// inetAddress is an address of the Internet as a routing message has it, and loopbackLink the
// loopback as a link by its number alone.
func inetAddress(a ...byte) []byte {
	return append(append([]byte{16, 2, 0, 0}, a...), make([]byte, 8)...)
}

var loopbackLink = append([]byte{20, 18, 1, 0}, make([]byte, 16)...)

// routeMessageHead is the struct rt_msghdr (version 5) that starts a routing message.
func routeMessageHead(size, kind byte, flags, addresses uint32) []byte {
	m := append([]byte{size, 0, 5, kind, 0, 0, 0, 0}, le32(flags, addresses)...)
	return append(m, make([]byte, 92-len(m))...)
}

// loopbackNetRoute is the message that asks for the loopback's net (RTM_ADD with the flags
// RTF_UP, RTF_CLONING and RTF_STATIC, then where to, by what, the mask, the interface by its
// name and the interface's address), with nothing where the writer's own are.
var loopbackNetRoute = func() []byte {
	m := routeMessageHead(176, 1, 0x901, 0x37)
	m = append(m, inetAddress(127, 0, 0, 0)...)
	m = append(m, inetAddress(127, 0, 0, 1)...)
	m = append(m, inetAddress(255, 0, 0, 0)...)
	m = append(m, 20, 18, 0, 0, 0, 3, 0, 0, 'l', 'o', '0', 0, 0, 0, 0, 0, 0, 0, 0, 0)
	return append(m, inetAddress(127, 0, 0, 1)...)
}()

// multicastRoute is the message that asks for the other (the same flags; where to, the
// loopback as a link, the mask, and the loopback as a link again for the interface).
var multicastRoute = func() []byte {
	m := routeMessageHead(164, 1, 0x901, 0x17)
	m = append(m, inetAddress(224, 0, 0, 0)...)
	m = append(m, loopbackLink...)
	m = append(m, inetAddress(255, 255, 255, 0)...)
	return append(m, loopbackLink...)
}()

// multicastRouteGone is what the kernel tells of that route taken away, as measured on macOS
// 27.2 and not on another release: the interface's number, the route's flags as it had them,
// the most it sends at once (16384) and holds (49152 each way), where to, by what, the mask as
// the kernel keeps it, the loopback by its name and its address.
var multicastRouteGone = func() []byte {
	m := append([]byte{172, 0, 5, 2, 1, 0, 0, 0}, le32(0x02800940, 0x37)...)
	m = append(m, make([]byte, 20)...) // who, the number, what went wrong, use, what is set
	m = append(m, le32(0, 0x4000, 0, 0, 0xc000, 0xc000)...)
	m = append(m, make([]byte, 92-len(m))...)
	m = append(m, inetAddress(224, 0, 0, 0)...)
	m = append(m, loopbackLink...)
	m = append(m, 7, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0)
	m = append(m, 20, 18, 1, 0, 24, 3, 0, 0, 'l', 'o', '0', 0, 0, 0, 0, 0, 0, 0, 0, 0)
	return append(m, inetAddress(127, 0, 0, 1)...)
}()

// routeOption is getsockopt of a routing socket, as measured: a raw socket that sends and holds
// 8192 bytes, with no error and nothing to read, that is given back what it sends
// (SO_USELOOPBACK, said as the option's own bit), and that is asked in vain whether it
// listens (ENOPROTOOPT).
func (p *Process) routeOption(r *routeSock, a []uint64) (uint32, int64) {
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
			return r.firstKernelMessage(), 0 // the first that waits, as measured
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
func (p *Process) routeIoctl(f *socketFD, r *routeSock, a []uint64) int64 {
	switch uint32(a[1]) {
	case ioctlNonblocking:
		f.setNonblock(p, a[2])
		return 0
	case 0x4004667f: // FIONREAD: what waits, and two bytes of whom each message is from, as measured
		n := len(f.sock.data)
		for _, m := range r.messages {
			n += len(m.from)
		}
		p.write(a[2], le32(uint32(n)))
		return 0
	}
	p.unimplemented("ioctl of a routing socket that was not measured", a)
	return -eNOSYS
}
