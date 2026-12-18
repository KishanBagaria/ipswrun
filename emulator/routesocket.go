package emulator

import (
	"bytes"
	"fmt"
	"slices"
)

// A routing socket (PF_ROUTE, raw) is how a program is told of changes to the machine's routes
// and interfaces, and asks about them by writing a message. Anyone may open one, with any
// protocol number, as measured on macOS 27.2.1 of 0, 2, 17, 30, 255, 256 and -1
// (tests/kernel/sockets/routesock.c). XNU route_output and raw_usend,
// measured with loopback queries in routeops.c, deliver messages to all
// matching listeners unless the writer requests otherwise.

const domainRoute = 17 // PF_ROUTE

// routeRoom is how much a routing socket says it sends and holds, as measured.
const routeRoom = 8192

// routeSock is a PF_ROUTE raw socket.
type routeSock struct {
	baseProto
	kernelQueue
	family       uint32
	skipSelf     bool // SO_USELOOPBACK cleared
	disconnected bool // connect dropped the routing peer before raw_uconnect failed
}

func (*routeSock) kernelRoom() int                     { return routeRoom }
func (*routeSock) told(s *socket, filter int16) uint64 { return s.told[truth(filter == filterWrite)] }

func (*routeSock) bind(*Process, *socket, []uint64) int64 { return -eINVAL }
func (r *routeSock) connect(p *Process, f *socketFD, a []uint64) int64 {
	if a[1] == 0 {
		return -eINVAL
	}
	if errno := streamDestination(p, a[1], uint32(a[2])); errno != 0 {
		return errno
	}
	// soconnect first disconnects the connected raw socket. Unlike
	// SHUT_RD, soisdisconnected leaves the receive buffer intact.
	r.disconnected = true
	f.sock.cantReceive, f.sock.cantSend = true, true
	f.sock.tell(true, true)
	p.socketChanged(f.sock)
	return -eINVAL
}

func (r *routeSock) send(p *Process, f *socketFD, data []byte, flags uint64, written bool) int64 {
	if f.sock.cantSend {
		return p.brokenPipe(f, flags&messageNoSignal != 0)
	}
	if len(data) > routeRoom {
		return -eMSGSIZE
	}
	if flags&messageOOB != 0 {
		return -eOPNOTSUPP
	}
	n := p.routeSend(f.sock, data)
	if written && n > 0 {
		f.flags |= flagWritten
	}
	return n
}

func (r *routeSock) sendto(p *Process, f *socketFD, a []uint64) int64 {
	if a[3]&messageSkipFilter != 0 {
		return -ePERM
	}
	if errno := streamDestination(p, a[4], uint32(a[5])); errno != 0 {
		return errno
	}
	if a[4] != 0 && !f.sock.cantSend {
		return -eISCONN
	}
	return r.send(p, f, p.read(a[1], a[2]), a[3], false)
}

func (r *routeSock) sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64 {
	if a[2]&messageSkipFilter != 0 {
		return -ePERM
	}
	if errno := streamDestination(p, h.name, h.nameSize); errno != 0 {
		return errno
	}
	if h.beside != 0 {
		if h.room < besideHeader || h.room > besideHeader+(clusterSize-besideHeader)/2 {
			return -eINVAL
		}
		if !p.readableAll(h.beside, uint64(h.room)) {
			return -eFAULT
		}
		return -eOPNOTSUPP
	}
	if h.name != 0 && !f.sock.cantSend {
		return -eISCONN
	}
	return r.send(p, f, p.readMessage(h), a[2], false)
}

func (*routeSock) recvfrom(p *Process, f *socketFD, a []uint64) int64 {
	return recvfromWithAddr(p, f, a)
}

func (r *routeSock) shutdown(p *Process, s *socket, a []uint64) int64 {
	how := uint32(a[1])
	if how > 2 {
		return -eINVAL
	}
	if how != 1 {
		if s.cantReceive {
			return -eNOTCONN
		}
		s.cantReceive = true
		r.messages, s.data = nil, nil
		s.tell(true, false)
		p.socketChanged(s)
	}
	if how != 0 {
		if s.cantSend {
			return -eNOTCONN
		}
		s.cantSend = true
		s.tell(false, true)
		p.socketChanged(s)
	}
	return 0
}
func (r *routeSock) getsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if a[1] != levelSocket {
		p.unimplemented("getsockopt of an option that was not measured", a)
		return -eNOSYS
	}
	value, errno := p.routeOption(f, r, a)
	if errno != 0 {
		return errno
	}
	return p.writeSockOptU32(a, value)
}
func (*routeSock) getsockname(*Process, *socket, []uint64) int64 { return -eINVAL }
func (r *routeSock) getpeername(p *Process, _ *socket, a []uint64) int64 {
	if r.disconnected {
		return -eINVAL
	}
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

// routeSend follows XNU route_output. Besides looking up the loopback and
// its network, it handles two changes configd asks for at startup,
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
func (p *Process) routeSend(writer *socket, data []byte) int64 {
	if len(data) < 8 { // m_pullup of sizeof(intptr_t)
		return -eNOBUFS
	}
	// A malformed header is returned unchanged to wildcard listeners.
	// Version errors have an errno but no PID. Only after permission
	// checks does route_output set the PID (routeops.c).
	if len(data) < 92 || int(le.Uint16(data)) != len(data) {
		p.routeReply(writer, 0, data)
		return -eINVAL
	}
	if data[2] != 5 {
		reply := slices.Clone(data)
		le.PutUint32(reply[24:], ePROTONOSUPPORT)
		p.routeReply(writer, 0, reply)
		return -ePROTONOSUPPORT
	}
	kind := int(data[3])
	if kind == 4 || kind == 0x11 { // RTM_GET, RTM_GET_SILENT
		return p.routeGet(writer, data)
	}
	const add, remove, done = 1, 2, 0x40 // RTM_ADD, RTM_DELETE, RTF_DONE
	is := func(route []byte) bool {      // but for what is asked, who wrote it and the number they gave it
		return len(data) == len(route) && bytes.Equal(data[:3], route[:3]) && bytes.Equal(data[4:16], route[4:16]) && bytes.Equal(data[24:], route[24:])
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
			p.routeReply(writer, 0, told)
			return -errno
		case kind == add:
			p.m.multicastRoute = true
			told[8] |= done
			p.routeReply(writer, 0, told)
		default:
			p.m.multicastRoute = false
			gone := slices.Clone(multicastRouteGone)
			copy(gone[16:24], told[16:24])
			p.routeReply(writer, domainInternet, gone)
		}
		return int64(len(data))
	}
	if p.m.hasCard() {
		if n, ok := p.cardRouteSend(writer, data); ok {
			return n
		}
	}
	p.unimplemented("a message written to a routing socket, which asks about or changes the machine's routes", []uint64{uint64(len(data)), uint64(kind)})
	return -eNOSYS
}

// routeGet reports the host route and the cloning route for 127/8.
// RTM_GET_SILENT changes the type in the answer and delivers it only
// to the requester, regardless of its protocol filter.
func (p *Process) routeGet(writer *socket, data []byte) int64 {
	const dst, gateway, mask, ifp, ifa = 1, 2, 4, 16, 32
	silent := data[3] == 0x11
	reply := slices.Clone(data)
	if silent && writer.proto.(*routeSock).skipSelf {
		// XNU rejects this before it changes the type or sets the PID.
		le.PutUint32(reply[24:], eINVAL)
		p.routeReply(writer, 0, reply)
		return -eINVAL
	}
	if silent && writer.cantReceive {
		return -eINVAL
	}
	reply[3] = 4
	le.PutUint32(reply[16:], p.pid)
	want := le.Uint32(data[12:])
	addr := data[92:]
	var errno int64
	var family uint32
	switch {
	case want&dst == 0 || len(addr) == 0 || int(addr[0]) > len(addr):
		errno = eINVAL
	case len(addr) == 16 && addr[0] == 16 && addr[1] == domainInternet && addr[4] == 127 &&
		want & ^uint32(dst|ifp|ifa) == 0 && le.Uint32(data[8:]) & ^uint32(0x807) == 0: // what it says of RTF_UP, RTF_GATEWAY, RTF_HOST and RTF_STATIC changes nothing, as measured (traceroute's findsaddr says all four)
		family = domainInternet
		host := inetAddress(127, 0, 0, 1)
		target := host
		flags, have := uint32(0x200045), uint32(dst|gateway) // UP, HOST, LOCAL, DONE
		if [4]byte(addr[4:8]) != [4]byte(host[4:8]) {
			target = inetAddress(127, 0, 0, 0)
			flags, have = 0x941, have|mask // UP, CLONING, STATIC, DONE
		}
		le.PutUint16(reply[4:], 1) // lo0
		le.PutUint32(reply[8:], flags)
		// limit(diverge): Loopback route metrics use the measured MTU and pipe sizes but do not accumulate TCP timing or packet statistics.
		clear(reply[36:92])
		le.PutUint32(reply[40:], 16384)
		le.PutUint32(reply[52:], 49152)
		le.PutUint32(reply[56:], 49152)
		reply = append(reply[:92], target...)
		reply = append(reply, host...)
		if have&mask != 0 {
			reply = append(reply, 5, 255, 255, 255, 255, 0, 0, 0)
		}
		if want&(ifp|ifa) != 0 {
			have |= ifp | ifa
			reply = append(reply, routeLoopbackLink...)
			reply = append(reply, host...)
		}
		le.PutUint32(reply[12:], have)
		le.PutUint16(reply, uint16(len(reply)))
	case p.m.hasCard():
		got, failed, ok := p.cardRouteGet(data, addr, want)
		if !ok {
			p.unimplemented(fmt.Sprintf("routing lookup of %x outside the routes modelled", addr), []uint64{uint64(want), uint64(len(addr))})
			return -eNOSYS
		}
		family, errno = domainInternet, failed
		if got != nil {
			le.PutUint32(got[16:], p.pid)
			reply = got
		}
	default:
		p.unimplemented(fmt.Sprintf("routing lookup outside the measured loopback routes (of %x)", addr), []uint64{uint64(want), uint64(len(addr))})
		return -eNOSYS
	}
	if errno != 0 {
		le.PutUint32(reply[24:], uint32(errno))
	}
	if silent {
		// The send reports the result of queuing the answer, even when
		// the answer itself reports a malformed request.
		p.kernelTells(writer, reply, []byte{2, domainRoute})
		return int64(len(data))
	}
	p.routeReply(writer, family, reply)
	if errno != 0 {
		return -errno
	}
	return int64(len(data))
}

// inetAddress is an address of the Internet as a routing message has it, and loopbackLink the
// loopback as a link by its number alone.
func inetAddress(a ...byte) []byte {
	return append(append([]byte{16, 2, 0, 0}, a...), make([]byte, 8)...)
}

var routeLoopbackLink = []byte{20, 18, 1, 0, 24, 3, 0, 0, 'l', 'o', '0', 0, 0, 0, 0, 0, 0, 0, 0, 0}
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
	m = append(m, routeLoopbackLink...)
	return append(m, inetAddress(127, 0, 0, 1)...)
}()

// routeOption reports SO_USELOOPBACK as its own bit. SHUT_RD clears
// both receive watermarks, unlike a failed connect.
func (p *Process) routeOption(f *socketFD, r *routeSock, a []uint64) (uint32, int64) {
	const useLoopback, toRead, listens = 0x40, 0x1020, 0x2 // SO_USELOOPBACK, SO_NREAD, SO_ACCEPTCONN
	if a[1] == levelSocket {
		switch a[2] {
		case optionType:
			return socketRaw, 0
		case optionSendSize:
			return routeRoom, 0
		case optionReceiveSize, optionReceiveLeast:
			if f.sock.cantReceive && !r.disconnected {
				return 0, 0
			}
			if a[2] == optionReceiveLeast {
				return 1, 0
			}
			return routeRoom, 0
		case optionSendLeast:
			return socketLeast, 0
		case optionToSend:
			return 0, 0
		case optionDatagramCount:
			return uint32(len(r.messages)), 0
		case optionNoSignal:
			return uint32(truth(f.noSigpipe)), 0
		case optionError:
			return 0, 0
		case toRead:
			return r.firstKernelMessage(), 0 // the first that waits, as measured
		case useLoopback:
			return useLoopback * uint32(truth(!r.skipSelf)), 0
		case listens:
			return 0, -eNOPROTOOPT
		}
	}
	p.unimplemented("getsockopt of a routing socket that was not measured", a)
	return 0, -eNOSYS
}

func (r *routeSock) setsockopt(p *Process, f *socketFD, a []uint64) int64 {
	const useLoopback = 0x40
	if f.sock.cantSend && f.sock.cantReceive {
		return -eINVAL
	}
	if a[1] == levelSocket && (a[2] == useLoopback || a[2] == optionNoSignal) {
		if a[4] < 4 {
			return -eINVAL
		}
		if a[2] == useLoopback {
			r.skipSelf = p.u32(a[3]) == 0
		} else {
			f.noSigpipe = p.u32(a[3]) != 0
		}
		return 0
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
