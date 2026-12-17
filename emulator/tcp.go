package emulator

import (
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// TCP between sockets of the machine itself: a socket of the Internet's domain bound to
// 127.0.0.1, which listens and accepts, and others that connect to it there, from the same
// process or another of the run. A connection to any other address is made by the host for a
// run that was given the network (see outbound.go), and by nothing otherwise; nothing beyond the
// machine connects to a socket that listens. A TCP socket is a kind of its own: nothing of a
// pair of the local domain (sockets.go, localsockets.go) answers for it, and what was not
// measured of it stops. As measured on macOS 27.2.1 (tests/kernel/sockets/loopback.c), but for
// what is said to be from the source.
//
// A connection is two ends, each with what it has sent that the other has not yet taken (out)
// and what it has taken and its program has not yet read (data). An end that says it sends no
// more, or is closed with nothing unread, ends its sending once what it sent is through; one
// closed with something unread, or sent to after it was closed, resets the other, which is then
// told so once (ECONNRESET) and can neither send nor receive.
type tcpState uint8

const (
	tcpFresh     tcpState = iota // connected to nobody, and never tried to be
	tcpListening                 // it takes those who connect
	tcpConnected
	tcpRefused // it tried to connect where nothing listened
	tcpDropped // it was connected, and the connection is no more: reset, or ended both ways
	// A connection beyond the machine is on its way (see outbound.go). As measured of one that
	// does not wait, to where nothing answers: nothing is to be read or written by poll's word
	// or a kqueue's, nothing has gone wrong, a send is ENOTCONN and a receive EAGAIN, the other
	// has no name (ENOTCONN), and to connect again, there or elsewhere, is EALREADY; of one that
	// waits, as it is once a signal has ended its wait, EISCONN. What else it is asked stops.
	tcpConnecting
)

const (
	eADDRNOTAVAIL = 49
	eNOPROTOOPT   = 42
	eINPROGRESS   = 36

	// What a connected socket says it holds of what it sends and of what it receives
	// (SO_SNDBUF, SO_RCVBUF), and what one that is not connected says of both. A Mac's
	// grow as a connection is used, by how fast it is read: how much is taken before a sender
	// waits differs there from one run to the next, and here it is these two together.
	tcpUnconnected = 131072
	tcpLeast       = 2048 // SO_SNDLOWAT

	tcpInitialRTTVar = 250 // TCP_INFO.tcpi_rttvar on fresh and listening sockets (tcpinfo.c)

	firstChosenPort = 49152 // where the ports the kernel chooses begin (net.inet.ip.portrange.first)
	// How long a port stays taken after the connection that had it has ended, for the end
	// that ended it first: this long from when the other ended too, and that long while the
	// other never does. As measured, to the second.
	tcpLingers = 30 * time.Second
	tcpOrphan  = 60 * time.Second

	ioctlDeviceKind   = 0x4004667a // FIODTYPE
	optionOOBInline   = 0x100      // SO_OOBINLINE
	ioctlAtMark       = 0x40047307 // SIOCATMARK
	levelSix          = 41         // IPPROTO_IPV6
	optionOnlySix     = 27         // IPV6_V6ONLY
	domainSix         = 30         // AF_INET6
	levelTCP          = 6          // IPPROTO_TCP
	optionTCPPeerPID  = 0x204      // TCP_PEER_PID
	optionReuse       = 0x4        // SO_REUSEADDR
	optionAlive       = 0x8        // SO_KEEPALIVE
	optionLinger      = 0x80       // SO_LINGER
	optionSendTime    = 0x1005     // SO_SNDTIMEO
	optionReceiveTime = 0x1006     // SO_RCVTIMEO
	eDOM              = 33
	optionShare       = 0x200 // SO_REUSEPORT
	optionPatience    = 0x20  // TCP_CONNECTIONTIMEOUT
)

type tcp struct {
	baseProto
	state     tcpState
	listening bool
	backlog   int
	pending   []*socket
	// six is a socket of the newer Internet's domain (AF_INET6), only one told to have nothing
	// to do with the older (IPV6_V6ONLY), and mapped one of the newer domain whose name or
	// connection is of the older, which it then says as ::ffff:127.0.0.1.
	six, only, mapped bool
	linkLocal         bool // fe80::1%1 on lo0, distinct from ::1
	// lone is of a socket of the newer domain that has its port from a connection that failed
	// for where it was to go (tcpUnplaced): which domain it then is of, though it names itself
	// as at every address and says it has to do with both.
	lone int
	// hops and class are IPV6_UNICAST_HOPS and IPV6_TCLASS as the socket was told them, kept and
	// said back; hopped says hops was told.
	hops, class uint32
	hopped      bool
	// SO_TIMESTAMP and IP_RECVTOS are kept and said back. Neither
	// supplies control data with a TCP recvmsg (tcpflags.c).
	stamps, service bool
	// ports is the range a port of the kernel's choosing is to be from (IP_PORTRANGE,
	// IPV6_PORTRANGE): 0 as usual, 1 high, which is the same here, and 2 low, below 1024, which
	// only root may have.
	ports uint32
	// Its name: a port of this machine, 0 while it has none, and whether it is at every
	// address of the machine (0.0.0.0) and not at 127.0.0.1.
	port       uint16
	any        bool
	far        uint16 // the port of the one it is connected to
	out        []byte // what it sent that the other has not taken yet
	resetBytes uint32 // SO_NWRITE retains the size of an undeliverable send queue
	// ending says it sends no more once out is through, and first that it said so before
	// the other did.
	ending, first bool
	// ended says that the other has been told so, and deaf that this end receives no more
	// by its own word (SHUT_RD): what is then sent to it resets the connection.
	ended, deaf bool
	finDeaf     bool // reads already shut when our FIN was acknowledged
	urgent      tcpUrgent
	// linger is what a close is to do (SO_LINGER, its two numbers): with the first set and the
	// second 0, to reset the other. gives is how long a send and a receive wait at most
	// (SO_SNDTIMEO, SO_RCVTIMEO), 0 for good; tos is IP_TOS, kept and said back.
	linger  [2]uint32
	gives   [2]time.Duration
	tos     uint32
	failed  int64     // what went wrong, to be said once (SO_ERROR)
	closed  bool      // no descriptor has it any more
	probe   time.Time // first zero-window probe if the send queue stays blocked
	waits   time.Time // of the end that ended first: until when its port stays taken once it is closed
	nodelay bool      // TCP_NODELAY, which changes nothing here: nothing waits to be sent
	ifscope uint32    // IP_BOUND_IF or IPV6_BOUND_IF
	noGone  bool      // SO_NOADDRERR: not to be told its address went away, which here none does
	reuse   bool      // SO_REUSEADDR
	share   bool      // SO_REUSEPORT
	// Whether it asks the other now and then if it is still there (SO_KEEPALIVE), after how
	// long, how often and how many times (TCP_KEEPALIVE, TCP_KEEPINTVL, TCP_KEEPCNT; 0 is
	// what a socket has at first: 7200, 75 and 8): kept and said back, and nothing more,
	// since the other end is of this machine and is there while it is open.
	alive bool
	keep  [3]uint32
	// Of a socket that has tried to connect beyond the machine, and of the end that stands for
	// whom it reached: the host's socket (see outbound.go), and the two names as the host says
	// them, its own and the other's.
	host           *outbound
	local, distant []byte
	// patience is for how many seconds at most a connection may be on its way
	// (TCP_CONNECTIONTIMEOUT), 0 for as long as the kernel tries: kept and said back, and told
	// to the host for a connection beyond the machine, none within it being on its way.
	patience     uint32
	notSentLowat uint32   // TCP_NOTSENT_LOWAT
	traffic      uint32   // SO_TRAFFIC_CLASS: what it was given, an accepted one's 0 (see trafficClass)
	necpUUID     [16]byte // SO_NECP_CLIENTUUID: the NECP client it was given to, or nothing
	delegatedPID uint32   // SO_DELEGATED (write-only attribution pid)
}

// tcpPort is who has a port: the sockets that are open, and the closed ends of connections
// it stays taken for a while for.
type tcpPort struct {
	held    map[*socket]bool
	lingers map[*socket]time.Time
}

func (p *Process) tcpSocket(six bool) int64 {
	if p.full() {
		return -eMFILE
	}
	const readWrite = 2 // O_RDWR
	end := p.m.tcpEnd()
	end.usedBy(p)
	end.tcpProto().six = six
	p.nstatOpened(end, nstatTCP)
	return int64(p.newFD(newSocketFD(end, readWrite)))
}

func (t *tcp) changed(_ *Process, _ *socket) {
	if t.host != nil { // what has become due for the host's socket (see outbound.go)
		t.host.settle()
	}
}

func (t *tcp) close(p *Process, s *socket, waits bool)         { p.tcpClosed(s, waits) }
func (*tcp) bind(p *Process, s *socket, a []uint64) int64      { return p.tcpBind(s, a) }
func (*tcp) connect(p *Process, f *socketFD, a []uint64) int64 { return p.tcpConnect(f, a, false) }
func (t *tcp) accept(p *Process, f *socketFD, a []uint64) int64 {
	return acceptWait(p, f, t.listening, a)
}
func (*tcp) send(p *Process, f *socketFD, data []byte, flags uint64, written bool) int64 {
	return p.tcpSend(f, data, flags, written)
}
func (*tcp) sendto(p *Process, f *socketFD, a []uint64) int64 {
	if a[3]&messageSkipFilter != 0 {
		return -ePERM
	}
	if err := streamDestination(p, a[4], uint32(a[5])); err != 0 {
		return err
	}
	if a[2] > 1<<31-1 || a[3]&messageEOR != 0 {
		return -eINVAL
	}
	return p.tcpSend(f, p.read(a[1], a[2]), a[3], false)
}
func (*tcp) trySend(p *Process, op *pipeOp) (int64, bool)       { return p.tcpTrySend(op) }
func (*tcp) recvfrom(p *Process, f *socketFD, a []uint64) int64 { return recvfromWithAddr(p, f, a) }
func (*tcp) tryReceive(p *Process, op *pipeOp) (int64, bool)    { return p.tcpTryReceive(op) }
func (*tcp) ready(s *socket, sending bool) bool                 { return s.tcpReady(sending) }
func (*tcp) polled(s *socket, events uint16) uint16             { return s.tcpPolled(events) }
func (*tcp) filtered(s *socket, filter int16, least int64) (int64, bool, int64, bool) {
	return s.tcpFiltered(filter, least)
}
func (*tcp) told(s *socket, filter int16) uint64 { return s.told[truth(filter == filterWrite)] }
func (t *tcp) wrong() uint32                     { return uint32(t.failed) }

func (t *tcp) getsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if said, more := p.tcpOption(f.sock, a); more {
		p.writeSockOptBytes(a, said)
		return 0
	}
	var value uint32
	var errno int64
	if a[1] == levelSocket && a[2] == optionNoSignal {
		value = uint32(truth(f.noSigpipe))
	} else if a[1] == levelSocket && a[2] == optionRestrictions {
		value = f.sock.restrictionsSaid()
	} else if value, errno = p.tcpGetsockopt(f.sock, a); errno != 0 {
		return errno
	}
	return p.writeSockOptU32(a, value)
}

func (t *tcp) getsockname(p *Process, _ *socket, a []uint64) int64 {
	if t.local != nil { // as the host says it, of one that has tried to connect beyond the machine
		return p.socketName(a, t.local)
	}
	return p.socketName(a, t.named(t.port, t.any || t.port == 0, p.m.tcpOver(t), t.linkLocal))
}

func (t *tcp) sockEvents(s *socket) (bits uint32, eof bool, data int64, ok bool) {
	switch t.state {
	case tcpConnected:
		bits |= noteConnected
		data = 1
	case tcpRefused, tcpDropped:
		bits |= noteConnected | noteDisconnected | noteConnReset | noteReadClosed | noteWriteClosed
		eof = true
		if t.failed != 0 {
			data = t.failed
		} else if t.state == tcpRefused {
			data = eCONNREFUSED
		} else {
			data = eCONNRESET
		}
	}
	if s.cantReceive {
		bits |= noteReadClosed
	}
	if s.cantSend {
		bits |= noteWriteClosed
	}
	return bits, eof, data, true
}

// segment is the most that goes over a connection at once, and the room a receiver has to have
// before it takes more of what waits than all of it: with less, the one that sent was not told
// there was room. sends and takes are what a connected socket says it holds of what it sends
// and of what it receives (SO_SNDBUF, SO_RCVBUF), nine and twenty-five segments. As measured of
// both domains; a Mac's grow as a connection is used, by how fast it is read, so that how much
// is taken before a sender waits differs there from one run to the next, and here it is the
// two together.
func (t *tcp) segment() int {
	if t.six && !t.mapped {
		return 16312
	}
	return 16332
}

func (t *tcp) sends() int { return 9 * t.segment() }
func (t *tcp) takes() int { return 25 * t.segment() }

// named is an address as a program reads it of a socket: a sockaddr_in of 16 bytes or a
// sockaddr_in6 of 28, at this machine or at every address of it.
func (t *tcp) named(port uint16, any, over, linkLocal bool) []byte {
	if !t.six {
		return tcpName(any, port)
	}
	name := make([]byte, 28)
	name[0], name[1], name[2], name[3] = 28, domainSix, byte(port>>8), byte(port)
	switch {
	case any:
	case linkLocal:
		name[8], name[9], name[23] = 0xfe, 0x80, 1
		le.PutUint32(name[24:], 1)
	case t.mapped && over: // as measured: not ::ffff:127.0.0.1 once it was refused there, or the connection is no more
		copy(name[20:], []byte{127, 0, 0, 1})
	case t.mapped:
		copy(name[18:], []byte{0xFF, 0xFF, 127, 0, 0, 1})
	default:
		name[23] = 1
	}
	return name
}

// over says that a socket's connection is no more, for what one of the newer domain connected by
// the older is then named: refused, reset, ended both ways with this end the second to say so,
// or the first and the time its port is held for after that is up. As measured.
func (m *Machine) tcpOver(t *tcp) bool {
	return t.state == tcpRefused || t.state == tcpDropped || !t.waits.IsZero() && !m.clock.now().Before(t.waits)
}

// tcpSlot is where a socket listens: a port, of the older domain or of the newer. One of the
// newer bound to every address, and not told otherwise, listens at both.
type tcpSlot struct {
	port      uint16
	six       bool
	linkLocal bool
}

// What a socket that has its port from a connection that failed is of (tcp.lone).
const (
	loneNot   = iota
	loneNewer // the newer domain alone: it was to go to an address of the newer
	loneOlder // the older alone: it was to go to ::ffff:127.0.0.1
	loneWhich // no family supplied: listen accepts IPv6 only (tcplisten.c)
)

// Where an address a program gives is.
const (
	toLoop      = iota // this machine: 127.0.0.1, or ::1
	toAny              // no address, or every one: 0.0.0.0, or ::
	toMapped           // this machine by its older address, said in the newer domain: ::ffff:127.0.0.1
	toElse             // anywhere else
	toMappedAny        // IPv4 wildcard bind via ::ffff:0.0.0.0
	toLinkLocal        // fe80::1 on lo0
)

// tcpWhere follows getsockaddr_s, tcp[6]_usr_bind and tcp_usr_connect_common.
// TCP checks family before length. A dual-stack socket converts a mapped
// address to IPv4 before checking the IPv6 length (measured in tcpbind.c).
func (p *Process) tcpWhere(t *tcp, a []uint64, what string) (port uint16, where int, said string, errno int64) {
	addr, size := a[1], uint32(a[2])
	if addr == 0 {
		switch {
		case what == "bind":
			return 0, 0, "", -eDESTADDRREQ
		case size > mostOfAddress:
			return 0, 0, "", -eNAMETOOLONG
		case size > 128:
			return 0, 0, "", -eFAULT
		default:
			return 0, 0, "", -eINVAL
		}
	}
	if errno := streamDestination(p, addr, size); errno != 0 {
		return 0, 0, "", errno
	}
	var b [28]byte // getsockaddr_s zeroes the rest of a short address
	copy(b[:], p.read(addr, min(uint64(size), 28)))
	if t.six {
		if b[1] != 0 && b[1] != domainSix {
			return 0, 0, "", -eAFNOSUPPORT
		}
		at, scope := [16]byte(b[8:24]), le.Uint32(b[24:])
		port = uint16(b[2])<<8 | uint16(b[3])
		mapped := [12]byte(at[:12]) == [12]byte{10: 0xff, 11: 0xff}
		switch {
		case what == "connect" && mapped && (t.only || t.port != 0 && !t.any && !t.mapped):
			// tcp_usr_connect_common allows an unspecified IPv6 source
			// to become IPv4, even after a failed IPv6 connect.
			return 0, 0, "", -eAFNOSUPPORT
		case what == "connect" && !mapped && (t.mapped || t.lone == loneOlder):
			// The converse conversion is forbidden once INP_IPV4 is alone.
			return 0, 0, "", -eAFNOSUPPORT
		case b[1] == domainSix && (at[0] == 0xff || mapped && (at[12]&0xf0 == 0xe0 || [4]byte(at[12:]) == [4]byte{255, 255, 255, 255})):
			return 0, 0, "", -eAFNOSUPPORT
		case (!mapped || t.only) && size != 28:
			return 0, 0, "", -eINVAL
		case what == "bind" && t.port != 0:
			return 0, 0, "", -eINVAL
		case (!mapped || t.only) && b[1] == 0 && what == "bind":
			return 0, 0, "", -eAFNOSUPPORT
		case at == [16]byte{15: 1}:
			return port, toLoop, "::1", 0
		case at == [16]byte{}: // in6_embedscope ignores the scope on :: and ::1
			return port, toAny, "::", 0
		case mapped && [4]byte(at[12:]) == [4]byte{127, 0, 0, 1}:
			return port, toMapped, "::ffff:127.0.0.1", 0
		case mapped && what == "bind" && [4]byte(at[12:]) == [4]byte{}:
			return port, toMappedAny, "::ffff:0.0.0.0", 0
		case mapped && what == "bind" && at[12] == 127:
			return 0, 0, "", -eADDRNOTAVAIL
		case mapped && port == 0 && what == "connect":
			return port, toMapped, "", 0 // tcp_connect binds before rejecting port zero
		case at[0] == 0xfe && at[1]&0xc0 == 0x80:
			// in6_pcbladdr checks the port before in6_embedscope.
			if what == "connect" && port == 0 {
				return 0, toElse, "", 0
			}
			// An explicit scope replaces the KAME embedded interface
			// index. lo0 owns exactly fe80::1%1 (interfaces.go).
			zone := scope
			if zone == 0 {
				zone = uint32(at[2])<<8 | uint32(at[3])
			}
			at[2], at[3] = 0, 0
			if zone == 1 && at == [16]byte{0xfe, 0x80, 15: 1} {
				return port, toLinkLocal, "fe80::1%1", 0
			}
			if what == "bind" && (zone == 1 || !p.m.cfg.Network) {
				if scope > 1 {
					return 0, 0, "", -eINVAL
				}
				return 0, 0, "", -eADDRNOTAVAIL
			}
			if what == "connect" && zone == 0 && !p.m.cfg.Network {
				return port, toElse, "", 0 // no route to it (tests/kernel/sockets/nowhere.c)
			}
			p.unimplemented(what+" of a TCP link-local address outside lo0", a)
			return 0, 0, "", -eNOSYS
		case mapped, scope != 0:
			p.unimplemented(what+" of a TCP socket with an unmeasured mapped or scoped address", a)
			return 0, 0, "", -eNOSYS
		}
		return port, toElse, fmt.Sprintf("%x", at), 0
	}
	if b[1] != domainInternet && b[1] != 0 {
		return 0, 0, "", -eAFNOSUPPORT
	}
	if size != 16 {
		return 0, 0, "", -eINVAL
	}
	port, said = uint16(b[2])<<8|uint16(b[3]), fmt.Sprintf("%d.%d.%d.%d", b[4], b[5], b[6], b[7])
	switch [4]byte(b[4:8]) {
	case [4]byte{127, 0, 0, 1}:
		return port, toLoop, said, 0
	case [4]byte{}:
		return port, toAny, said, 0
	}
	return port, toElse, said, 0
}

func (m *Machine) tcpEnd() *socket {
	m.pipes++
	return &socket{proto: &tcp{}, pair: &socketPair{id: m.pipes}}
}

// tcpChanged tells who waits on a socket, and on the one it is connected to, that something
// has happened.
func (p *Process) tcpChanged(s *socket) {
	p.socketChanged(s)
	if s.peer != nil {
		p.socketChanged(s.peer)
	}
}

// tcpName is an address as a program reads it (sockaddr_in).
func tcpName(any bool, port uint16) []byte {
	name := make([]byte, 16)
	name[0], name[1], name[2], name[3] = 16, domainInternet, byte(port>>8), byte(port)
	if !any {
		name[4], name[7] = 127, 1
	}
	return name
}

// tcpTaken says whether a port is one a socket cannot be bound to: one an open socket has,
// or one a connection that ended had, for a while. A socket told that an address may be used
// again (SO_REUSEADDR) is not held up by the second.
func (m *Machine) tcpTaken(port uint16, reuse bool) bool {
	held, lingers := m.tcpUse(port)
	return held > 0 || !reuse && lingers > 0
}

// tcpUse is how many open sockets have a port, and how many closed ends it is still held for.
func (m *Machine) tcpUse(port uint16) (held, lingers int) {
	use := m.tcpPorts[port]
	if use == nil {
		return 0, 0
	}
	now := m.clock.now()
	for end, until := range use.lingers {
		if !now.Before(until) {
			delete(use.lingers, end)
		}
	}
	if len(use.held) == 0 && len(use.lingers) == 0 {
		delete(m.tcpPorts, port)
	}
	return len(use.held), len(use.lingers)
}

// tcpBindable checks other holders of a port. A mapped loopback address
// competes with native IPv4 binds. Wildcard, connected and lingering sockets
// have separate sharing rules. Return a reason for unmeasured combinations.
func (m *Machine) tcpBindable(s *socket, port uint16, where int) (bool, string) {
	any, mapped := where == toAny || where == toMappedAny, where == toMapped || where == toMappedAny
	t := s.tcpProto()
	if held, lingers := m.tcpUse(port); held == 0 && lingers == 0 {
		return true, ""
	}
	use, told := m.tcpPorts[port], t.reuse || t.share
	for other := range use.lingers {
		switch {
		case other.tcpProto().six != t.six || other.tcpProto().mapped || mapped:
			return false, "a port a closed connection of the other Internet domain still has"
		case !told:
			return false, ""
		case !t.reuse:
			return false, "a port a closed connection still has, bound to by a socket told only that the port may be used again (SO_REUSEPORT)"
		}
	}
	for other := range use.held {
		o := other.tcpProto()
		joined := o.state == tcpConnected || o.state == tcpDropped
		switch {
		case o.lone != loneNot:
			// A failed connect keeps a wildcard port in just one family.
			// Specific addresses can reuse it. A plain wildcard needs
			// SO_REUSEPORT on both sockets (tcpfamily.c).
			v4 := o.lone == loneOlder
			if any {
				overlaps := !mapped && (t.six && (!v4 || !t.only) || !t.six && v4)
				if overlaps && !(t.share && o.share) {
					return false, ""
				}
			} else if v4 == (!t.six || mapped) && !told {
				return false, ""
			}
		case !o.any && !any && o.six && !o.mapped && t.six && !mapped && o.linkLocal != (where == toLinkLocal):
			// ::1 and fe80::1%lo0 can listen at the same port.
		case o.state == tcpFresh && !o.any && !any:
			// Specific loopback binds share a port within the same IP
			// version only with SO_REUSEPORT on both (tcpbind.c).
			if (o.six && !o.mapped) == (t.six && !mapped) && !(t.share && o.share) {
				return false, ""
			}
		case o.mapped || mapped:
			return false, "a port shared with a socket of the newer Internet domain that has an address of the older"
		case o.six != t.six && !joined && o.state != tcpRefused && !t.share && !o.share && (o.six && o.only || t.six && t.only): // IPV6_V6ONLY separates the two domains, with or without SO_REUSEADDR (measured)
		case o.six != t.six && !joined && o.state != tcpRefused && !t.share && !o.share && (t.reuse || o.reuse):
			if o.six && o.any && (any || !t.reuse) || !t.reuse && !o.six && !o.any && any { // v6(::,dual)->v4(0.0.0.0 or no reuse) and v4(127,reuse)->v6(::,dual,no): EADDRINUSE (measured)
				return false, ""
			}
		case o.six != t.six && (joined || o.state == tcpRefused || told || o.reuse || o.share):
			return false, "a port shared between the two Internet domains by sockets that are connected, or were told an address or a port may be used again"
		case o.six != t.six && o.six:
			if o.any {
				return false, ""
			}
		case o.six != t.six:
			if !o.any && any {
				return false, ""
			}
		case !told:
			return false, ""
		case t.six:
			return false, "a port shared by two sockets of the newer Internet domain, one told an address or a port may be used again"
		case joined:
			if !t.reuse {
				return false, "a port a connected socket has, bound to by a socket told only that the port may be used again (SO_REUSEPORT)"
			}
		case o.state == tcpRefused:
			return false, "a port bound to that a socket whose connection was refused has"
		case t.share && o.share, o.any != any:
		default:
			return false, ""
		}
	}
	return true, ""
}

// lowChosen is a port below 1024 that nothing has, for root's socket that asked for one of the
// kernel's choosing (IP_PORTRANGE_LOW): from 1023 down to 600 and round again, each one below
// the last, whichever the domain, as measured of TCP by root in a virtual machine (macOS 27.2),
// where 80 in a row went from 1023 to 944. A Mac's for datagram sockets are scattered over the
// same 600 to 1023, as measured there. 0 when every one is taken.
// limit(diverge): a datagram socket's port below 1024 of the kernel's choosing goes down from 1023 one at a time, where a Mac's are scattered over 600 to 1023.
func lowChosen(last *uint16, taken func(uint16) bool) uint16 {
	const first, least = 1023, 600
	for range first - least + 1 {
		if *last--; *last > first || *last < least {
			*last = first
		}
		if !taken(*last) {
			return *last
		}
	}
	return 0
}

// tcpChosen is a port nothing has, for a socket that asked for none: the next one up from the
// last, where a Mac's are scattered; 0 when every one is taken.
func (m *Machine) tcpChosen() uint16 {
	for range 65536 - firstChosenPort {
		if m.tcpLast++; m.tcpLast < firstChosenPort {
			m.tcpLast = firstChosenPort
		}
		if !m.tcpTaken(m.tcpLast, false) {
			return m.tcpLast
		}
	}
	return 0
}

func (m *Machine) tcpHold(s *socket, port uint16, any bool) {
	if m.tcpPorts == nil {
		m.tcpPorts = map[uint16]*tcpPort{}
	}
	if m.tcpPorts[port] == nil {
		m.tcpPorts[port] = &tcpPort{held: map[*socket]bool{}, lingers: map[*socket]time.Time{}}
	}
	m.tcpPorts[port].held[s] = true
	t := s.tcpProto()
	t.port, t.any = port, any
}

// tcpFree is a socket whose connection is no more having its port no longer, open though it
// is and named as before: as measured, another can then be bound to it.
func (m *Machine) tcpFree(s *socket) {
	if use := m.tcpPorts[s.tcpProto().port]; use != nil {
		delete(use.held, s)
	}
}

// tcpLetGo is a closed socket having its port no more; until is when the port is free of it,
// if not at once.
func (m *Machine) tcpLetGo(s *socket, until time.Time) {
	port := s.tcpProto().port
	use := m.tcpPorts[port]
	if use == nil {
		return
	}
	delete(use.held, s)
	if !until.IsZero() {
		use.lingers[s] = until
	}
	for _, slot := range []tcpSlot{{port: port}, {port: port, six: true}, {port: port, six: true, linkLocal: true}} {
		if m.tcpListeners[slot] == s {
			delete(m.tcpListeners, slot)
		}
	}
}

// tcpAutoPort shares in_pcbbind's automatic range selection between
// bind, listen and connect. A low range requires privilege even when
// connect will fail for a destination port of zero (tcplisten.c).
func (p *Process) tcpAutoPort(t *tcp) (uint16, int64) {
	var port uint16
	if t.ports == 2 {
		if p.uid != 0 {
			return 0, -ePERM
		}
		// limit(unmeasured): root's implicit low TCP ports at listen and connect use the allocator measured for bind, per XNU.
		port = lowChosen(&p.m.tcpLow, func(port uint16) bool { return p.m.tcpTaken(port, false) })
	} else {
		port = p.m.tcpChosen()
	}
	if port == 0 {
		return 0, -eADDRNOTAVAIL
	}
	return port, 0
}

// portReserved says whether a port is kept from this process at one address, which is EACCES: on
// macOS those below 1024 are root's, but for a socket of every address of the machine, which
// whoever makes it may have there, as measured of TCP and UDP (lowports.c).
// limit(unmeasured): on iOS no port is root's alone, from xnu's source (in_pcbbind, in6_pcbbind)
func (p *Process) portReserved(port uint16) bool {
	return port != 0 && port < 1024 && p.uid != 0 && !p.cache.Platform.Embedded()
}

// tcpBind is bind: to 127.0.0.1 or to every address of the machine (0.0.0.0), at a port or at
// one of the kernel's choosing (0). As measured: a socket that has a name already is EINVAL,
// a port that is taken EADDRINUSE (see tcpBindable), and an address that is not the
// machine's EADDRNOTAVAIL. A port below 1024 is root's as any other port is (as measured as
// root in a virtual machine, macOS 27.2: 127.0.0.1 and ::1 at 1, 631, 700 and 1023, a second
// bind EADDRINUSE, listened at and connected to).
func (p *Process) tcpBind(s *socket, a []uint64) int64 {
	t := s.tcpProto()
	port, where, said, errno := p.tcpWhere(t, a, "bind")
	wildcard, mapped := where == toAny || where == toMappedAny, where == toMapped || where == toMappedAny
	switch {
	case errno != 0:
		return errno
	case t.host != nil:
		p.unimplemented("bind of a TCP socket that has tried to connect beyond this machine", a)
		return -eNOSYS
	case t.port != 0:
		return -eINVAL
	case where == toElse && t.six && strings.HasPrefix(said, "ff"): // one that many have (ff02::1 was measured)
		return -eAFNOSUPPORT
	case where == toElse, mapped && t.only: // an address that is not the machine's, or not of its domain alone: as measured
		return -eADDRNOTAVAIL
	case !wildcard && p.portReserved(port):
		return -eACCES
	case port == 0:
		if port, errno = p.tcpAutoPort(t); errno != 0 {
			return errno
		}
	default:
		switch may, unmeasured := p.m.tcpBindable(s, port, where); {
		case unmeasured != "":
			p.unimplemented("bind of a TCP socket to "+unmeasured, a)
			return -eNOSYS
		case !may:
			return -eADDRINUSE
		}
	}
	t.mapped, t.linkLocal = mapped, where == toLinkLocal
	p.m.tcpHold(s, port, wildcard)
	return 0
}

// listen is listen. As measured: a socket with no name is given a port of the kernel's
// choosing at every address of the machine, one that listens already may be told again, and
// one whose connection was refused is EINVAL.
func (t *tcp) listen(p *Process, s *socket, a []uint64) int64 {
	switch {
	case t.state == tcpConnecting, t.state == tcpRefused, t.state == tcpDropped:
		return -eINVAL
	case t.state == tcpConnected:
		// solisten rejects an active connection. After soisdisconnected
		// at FIN_WAIT_2 or TIME_WAIT the socket can listen again but its
		// foreign address is still set: no new client reaches its queue.
		if t.host != nil && s.cantSend && s.cantReceive {
			p.unimplemented("listen after an external TCP connection shut down in both directions", a)
			return -eNOSYS
		}
		if !t.finDeaf && t.waits.IsZero() {
			return -eINVAL
		}
		if s.restrictions&restrictIn != 0 { // solisten, by the source
			return -ePERM
		}
		t.listening, t.backlog = true, clampBacklog(int(int32(a[1])))
		return 0
	case s.restrictions&restrictIn != 0: // before a port is chosen (solisten), as measured
		return -ePERM
	case t.host != nil:
		p.unimplemented("listen after an external TCP connect failed before its handshake", a)
		return -eNOSYS
	case t.port == 0:
		port, errno := p.tcpAutoPort(t)
		if errno != 0 {
			return errno
		}
		p.m.tcpHold(s, port, true)
	}
	if p.m.tcpListeners == nil {
		p.m.tcpListeners = map[tcpSlot]*socket{}
	}
	// One of the newer domain at every address, not told otherwise, takes those who connect
	// by the older too: as measured.
	// A mapped bind or failed mapped connect leaves an IPv4 PCB.
	six := t.six && !t.mapped && t.lone != loneOlder
	at := []tcpSlot{{port: t.port, six: six, linkLocal: t.linkLocal}}
	if six && t.any {
		at = append(at, tcpSlot{port: t.port, six: true, linkLocal: true})
		if !t.only && t.lone == loneNot {
			at = append(at, tcpSlot{port: t.port})
		}
	}
	for _, slot := range at {
		if other := p.m.tcpListeners[slot]; other != nil && other != s {
			p.unimplemented("two TCP sockets that listen at one port: which of them a connection goes to was not measured", a)
			return -eNOSYS
		}
	}
	for _, slot := range at {
		p.m.tcpListeners[slot] = s
	}
	t.state, t.listening, t.backlog = tcpListening, true, clampBacklog(int(int32(a[1])))
	return 0
}

// tcpConnect is connect to a port of this machine. The two ends are connected at once,
// accepted or not. As measured: nothing at the port is ECONNREFUSED, after which the socket
// can neither send nor receive and counts as connected; a socket that is, or was, or whose
// connection was refused, is EISCONN; the port 0 is EADDRNOTAVAIL; a socket with no name is
// given a port, and one with a name keeps it. One that does not wait is told the connection
// is on its way (EINPROGRESS), and is connected, or finds in its error (SO_ERROR) that it
// was refused.
//
// Also as measured: what the socket is is looked at before where it is to go, so that one
// connected already is EISCONN whatever the address, and one that listens EOPNOTSUPP; a
// socket's own port is EINVAL, and it stays as it was; and where another connection, open or
// just closed, has the same two ports already, it is EADDRINUSE. Strict is connectx, which
// unlike connect rejects an IPv4 address of no family. Both convert a mapped
// address to AF_INET before validating its family (tcpfamily.c).
func (p *Process) tcpConnect(f *socketFD, a []uint64, strict bool) int64 {
	return p.tcpConnectData(f, a, strict, nil)
}

func (p *Process) tcpConnectData(f *socketFD, a []uint64, strict bool, initial []stretch) int64 {
	s, t := f.sock, f.sock.tcpProto()
	s.usedBy(p) // soconnectlock and soconnectxlocked
	switch {
	case t.state == tcpListening:
		return -eOPNOTSUPP
	case t.state == tcpConnecting && f.flags&flagNonblock != 0: // wherever to: as measured
		return -eALREADY
	case s.restrictions&restrictOut != 0: // soconnectlock, as measured of a fresh socket
		return -ePERM
	case t.state != tcpFresh:
		return -eISCONN
	}
	port, where, said, errno := p.tcpWhere(t, a, "connect")
	older := !t.six || where == toMapped // it goes by the older domain
	familyless := errno == 0 && p.read(a[1], 2)[1] == 0
	switch {
	case errno == -eINVAL && (a[1] == 0 || uint32(a[2]) < 2):
		return errno // getsockaddr_s failed before TCP could assign a port
	case errno == -eINVAL && t.six && p.read(a[1], 2)[1] == 0:
		return p.tcpUnplaced(s, errno, loneWhich)
	case errno == -eINVAL:
		return p.tcpUnplaced(s, errno, loneNewer)
	case errno != 0:
		return errno
	case familyless && t.six && where != toMapped:
		return p.tcpUnplaced(s, -eAFNOSUPPORT, loneWhich)
	case strict && familyless && !t.six:
		return p.tcpUnplaced(s, -eAFNOSUPPORT, loneOlder)
	case port == 0 && where == toMapped:
		return p.tcpUnplaced(s, -eADDRNOTAVAIL, loneOlder)
	case port == 0:
		return p.tcpUnplaced(s, -eADDRNOTAVAIL, loneNewer)
	case where == toElse && !p.m.cfg.Network: // to no address is to this machine, as measured
		return p.tcpNowhere(s, a, familyless, said)
	case where == toElse && t.linkLocal:
		p.unimplemented("a TCP connection beyond this machine from fe80::1%lo0", a)
		return -eNOSYS
	case where == toElse && t.ifscope != 0:
		p.unimplemented("a TCP connection beyond this machine from a loopback-bound socket", a)
		return -eNOSYS
	case where == toElse && familyless:
		p.unimplemented("a TCP connection beyond this machine to an address of no family", a)
		return -eNOSYS
	case where == toElse && t.urgent.Inline:
		p.unimplemented("SO_OOBINLINE on an external TCP connection", a)
		return -eNOSYS
	case where == toElse:
		return p.tcpOutbound(f, hostAddress(p.read(a[1], uint64(uint32(a[2]))), t.six), a)
	case t.host != nil:
		p.unimplemented("a TCP connection within this machine from a socket that has tried to connect beyond it", a)
		return -eNOSYS
	case t.port == port && !t.six:
		return -eINVAL
	case t.port == port:
		p.unimplemented("a TCP socket of the newer Internet domain connected to its own port, which a Mac connects to itself", a)
		return -eNOSYS
	}
	if t.port != 0 {
		p.m.tcpUse(t.port) // forgets the closed ends whose time is over
		use := p.m.tcpPorts[t.port]
		for other := range use.held {
			if ot := other.tcpProto(); other != s && ot.state == tcpConnected && ot.far == port {
				return -eADDRINUSE
			}
		}
		for other := range use.lingers {
			if other.tcpProto().far == port {
				return -eADDRINUSE
			}
		}
	}
	to := p.m.tcpListeners[tcpSlot{port: port, six: !older, linkLocal: where == toLinkLocal}]
	unconnected := 0
	if use := p.m.tcpPorts[port]; use != nil {
		for other := range use.held {
			if ot := other.tcpProto(); other != to && other != s && (ot.state == tcpFresh || ot.state == tcpRefused) {
				unconnected++
			}
		}
	}
	switch {
	case unconnected > 0, to != nil && len(to.tcpProto().pending) >= to.tcpProto().backlog:
		// A Mac was seen to wait and then give up (ETIMEDOUT); for how long was not measured.
		p.unimplemented("a TCP connection to a port that a socket has and does not listen at, or that has as many waiting as it takes", a)
		return -eNOSYS
	}
	// What the kernel says is known of the way to 127.0.0.1 (see control.go) counts a
	// connection as tried when the way there is looked up for it, which it is not for a socket
	// bound to 127.0.0.1 already: as measured.
	placed := t.port != 0 && !t.any
	tried, made := &p.m.tcpTried, &p.m.tcpMade
	if !older {
		tried, made = &p.m.tcpTried6, &p.m.tcpMade6
	}
	if t.port == 0 {
		chosen, errno := p.tcpAutoPort(t)
		if errno != 0 {
			return errno
		}
		p.m.tcpHold(s, chosen, false)
	}
	// Preconnect data is copied after port assignment but before the SYN.
	for _, v := range initial {
		if !p.readableAll(v.addr, v.size) {
			return -eFAULT
		}
	}
	waits := f.flags&flagNonblock == 0
	t.lone = loneNot
	if !placed {
		t.linkLocal = where == toLinkLocal
	}
	t.any, t.mapped = false, t.six && older // it is at this machine's own address from now on, as measured, refused or not
	if to == nil {
		t.state, s.cantSend, s.cantReceive = tcpRefused, true, true
		*tried += uint32(truth(!placed))
		s.networkWake(p.m, true, true)
		p.tcpChanged(s)
		if !waits {
			t.failed = eCONNREFUSED
			return -eINPROGRESS
		}
		return -eCONNREFUSED
	}
	end := p.m.tcpEnd()
	p.m.tcpHold(end, port, false)
	et, with := end.tcpProto(), to.tcpProto()
	et.state, et.far, end.peer = tcpConnected, t.port, s
	end.ioOwner = to.ioOwner
	end.privileged, end.lastPID = to.privileged, to.lastPID // sonewconn
	end.lastUnique, end.lastUUID = to.lastUnique, to.lastUUID
	p.nstatOpened(end, nstatTCP)
	et.linkLocal = where == toLinkLocal
	et.six, et.mapped = with.six, with.six && older // one that came by the older domain to one of the newer is named in the newer's way: as measured
	// The end made for the one that listens has its options, as measured, but for after how
	// long it asks whether the other is still there.
	et.alive, et.reuse, et.share, et.nodelay, et.keep[1], et.keep[2] = with.alive, with.reuse, with.share, with.nodelay, with.keep[1], with.keep[2]
	et.ifscope = with.ifscope
	et.noGone = with.noGone
	et.urgent.Inline = with.urgent.Inline
	// And how it lingers and its kind of service, but not how long it waits at most. One whose
	// listener lingers for no time lingers for 12000 hundredths of a second: as measured.
	et.class = with.class // and its class, but not how far a packet goes: as measured
	if et.linger, et.tos = with.linger, with.tos; with.linger == [2]uint32{1, 0} {
		et.linger[1] = 12000
	}
	t.state, t.far, s.peer = tcpConnected, port, end
	*tried, *made = *tried+uint32(truth(!placed)), *made+2
	with.pending = append(with.pending, end)
	to.networkWake(p.m, true, false)
	s.networkWake(p.m, false, true)
	p.m.socketAsked(p, to)
	p.socketChanged(to)
	p.tcpChanged(s)
	if !waits {
		return -eINPROGRESS
	}
	return 0
}

// tcpNowhere is connect, or connectx, to an address that is not the machine's own in a run that
// was not given the network: the machine is a Mac with no interface but the loopback, and
// answers as one, as measured on macOS 27.2 with its addresses taken away (and on 27.2.1 for
// the newer domain, which it has no way out by). There is no way there, at once, whether the
// socket waits or not: ENETUNREACH of an address of the older domain and EHOSTUNREACH of one
// of the newer, and of the older too from a socket bound to 127.0.0.1. A socket with no port
// has one by then, at every address; it has nothing wrong to be asked for, and may be
// connected again, to the same end. To an address for many (224.0.0.0 to 239.255.255.255,
// 255.255.255.255, ff00::/8) it is EAFNOSUPPORT, which leaves a socket as it was. Not
// measured, and stopping: the rest of 127.0.0.0/8, which a Mac sends to its loopback and
// waits; an address of no family; and a socket bound by the older domain said in the newer.
func (p *Process) tcpNowhere(s *socket, a []uint64, familyless bool, said string) int64 {
	t, b := s.tcpProto(), p.read(a[1], a[2])
	many := !t.six && (b[4] >= 224 && b[4] < 240 || [4]byte(b[4:8]) == [4]byte{255, 255, 255, 255}) || t.six && b[8] == 0xFF
	switch {
	case familyless, !t.six && b[4] == 127, t.mapped:
		p.unimplemented("a TCP connection to "+said+", which is not this machine (127.0.0.1 and ::1), of a kind that was not measured of a Mac with no network: the run was not given the network (--network)", a)
		return -eNOSYS
	case many:
		return -eAFNOSUPPORT
	case t.six, t.port != 0 && !t.any:
		return p.tcpUnplaced(s, -eHOSTUNREACH, loneNewer)
	}
	return p.tcpUnplaced(s, -eNETUNREACH, loneNewer)
}

// tcpUnplaced is a connection that fails for where it is to go: an address of the wrong size
// (EINVAL) or the port 0 (EADDRNOTAVAIL). As measured, a socket with no port has one by then, at
// every address, and keeps it; an address of the wrong family is found sooner and leaves it none.
// One of the newer domain names itself as at every address then, and is of one domain only:
// lone says which.
func (p *Process) tcpUnplaced(s *socket, errno int64, lone int) int64 {
	t := s.tcpProto()
	if t.port == 0 {
		chosen, problem := p.tcpAutoPort(t)
		if problem != 0 {
			return problem
		}
		p.m.tcpHold(s, chosen, true)
	}
	if t.six && t.any && !t.mapped {
		t.lone = lone
	}
	return errno
}

// tryAccept gives the first that waits a descriptor, if any does: one that waits or not as
// the one that listens does, by the source.
func (t *tcp) tryAccept(p *Process, op *pipeOp) (int64, bool) {
	f := op.f.(*socketFD)
	s := f.sock
	switch {
	case !t.listening: // closed by another thread meanwhile: from the source, not measured
		return -eCONNABORTED, true
	case len(t.pending) == 0:
		return 0, false
	}
	end := t.pending[0]
	t.pending = t.pending[1:]
	if p.full() { // with no descriptor to give, the one that waited is let go, by the source
		p.tcpAbort(end)
		return -eMFILE, true
	}
	const readWrite = 2 // O_RDWR
	end.usedBy(p)       // soacceptlock updates the new socket, not the listener
	accepted := newSocketFD(end, readWrite|f.flags&flagNonblock)
	accepted.setAsync(f.flags&flagAsync != 0)
	accepted.noSigpipe = f.noSigpipe
	n := p.newFD(accepted)
	if op.address != 0 && op.length != 0 {
		et := end.tcpProto()
		p.socketName([]uint64{0, op.address, op.length}, et.named(et.far, false, false, end.peer.tcpProto().linkLocal))
	}
	p.socketChanged(s)
	return int64(n), true
}

// tcpReset is a connection ending for an end because the other would have none of it: the
// end can neither send nor receive, though what it had taken is still read, and is told
// why once.
func (p *Process) tcpReset(s *socket, errno int64) {
	p.m.tcpDrop(s, errno)
	p.socketChanged(s)
}

func (m *Machine) tcpDrop(s *socket, errno int64) {
	t := s.tcpProto()
	if len(t.out) != 0 {
		t.resetBytes = uint32(len(t.out))
	}
	t.state, t.failed, t.out, t.ending = tcpDropped, errno, nil, false
	delete(m.tcpProbes, s)
	m.tcpFree(s)
	s.cantSend, s.cantReceive = true, true
	s.networkWake(m, true, true)
}

// A full receive window does not reopen at SHUT_RD. The first persist
// probe (TCPTV_PERSMIN) encounters the shutdown and resets the sender.
// Only sockets due to reset need a timer in the scheduler.
func (m *Machine) scheduleTCPProbe(sender *socket) {
	if m.tcpProbes == nil {
		m.tcpProbes = make(map[*socket]bool)
	}
	m.tcpProbes[sender] = true
}

func (m *Machine) tcpProbeTimers(now time.Time) (next time.Time) {
	for s := range m.tcpProbes {
		t := s.tcpProto()
		if t.probe.After(now) {
			next = earlier(next, t.probe)
			continue
		}
		m.tcpDrop(s, eCONNRESET)
		m.tcpDrop(s.peer, 0)
		m.streamChanged(s.pair.id)
		m.streamChanged(s.peer.pair.id)
	}
	return next
}

// tcpAbort is an end going with no word of an ending: one closed with something unread, or
// with more on its way to it, or never accepted. The other is reset, if it is still there,
// and the port is free of this one at once (the second from the source, not measured).
func (p *Process) tcpAbort(s *socket) {
	p.nstatClosed(s)
	t, peer := s.tcpProto(), s.peer
	pt := peer.tcpProto()
	delete(p.m.tcpProbes, s)
	t.closed, t.out, s.data = true, nil, nil
	if pt.closed {
		if use := p.m.tcpPorts[pt.port]; use != nil {
			delete(use.lingers, peer)
		}
		if len(pt.out) != 0 { // the peer's last close may still be lingering
			p.tcpReset(peer, eCONNRESET)
		}
	} else if pt.state == tcpConnected {
		p.tcpReset(peer, eCONNRESET)
	}
	t.state = tcpDropped
	p.m.tcpLetGo(s, time.Time{})
}

// tcpEnds is an end saying it sends no more: the other is told once what was sent is through.
func (p *Process) tcpEnds(s *socket) {
	t := s.tcpProto()
	s.cantSend, t.ending, t.first = true, true, !s.peer.tcpProto().ended
	s.wakeIO(p, false, true)
	p.tcpFlush(s)
}

// tcpFlush takes over to the other end what an end has sent, as far as there is room: for
// all of it, or for as much as goes over at once. Once all is through, an end that sends no
// more has the other told so; the one of the two that said so second has no connection any
// more, and the first has its port held for a while from then.
// limit(diverge): Guest TCP delivers data and ACK wakeups synchronously. Native SIGIO can arrive later and coalesce differently.
func (p *Process) tcpFlush(s *socket) {
	t, peer := s.tcpProto(), s.peer
	pt := peer.tcpProto()
	if t.state != tcpConnected || pt.state != tcpConnected {
		return
	}
	if len(t.out) > 0 && pt.deaf {
		if p.m.tcpProbes[s] && !pt.ended {
			return // still blocked until a probe or the peer's FIN
		}
		// What comes to an end that receives no more is answered with a reset, as measured:
		// the one that sent it is told so, and the other can then not send either.
		p.tcpReset(s, eCONNRESET)
		p.tcpReset(peer, 0)
		return
	}
	for len(t.out) > 0 && !pt.closed {
		room := pt.takes() - len(peer.data)
		if room < min(len(t.out), t.segment()) {
			break
		}
		n := min(room, len(t.out))
		peer.data = append(peer.data, t.out[:n]...)
		peer.networkWake(p.m, true, false) // more has come to the one
		s.networkWake(p.m, false, true)    // and the other has room again: its own write tells it so, as measured
		t.out = t.out[n:]
		t.probe = time.Time{}
	}
	if len(t.out) > 0 && t.host == nil && t.probe.IsZero() {
		t.probe = p.m.clock.now().Add(5 * time.Second)
	}
	if len(t.out) == 0 && t.ending && !t.ended {
		// limit(diverge): loopback FIN acknowledgement is synchronous. Native listen immediately after SHUT_RDWR can race the ACK.
		t.ended, t.finDeaf = true, t.deaf
		peer.networkWake(p.m, true, false)
		if t.deaf && len(pt.out) != 0 && t.host == nil {
			// The FIN advertises the freed receive window immediately.
			p.tcpFlush(peer)
			return
		}
		if peer.cantReceive = true; !t.first {
			t.state = tcpDropped
			p.m.tcpFree(s)
			pt.waits = p.m.clock.now().Add(tcpLingers)
			if use := p.m.tcpPorts[pt.port]; pt.closed && use != nil {
				use.lingers[peer] = pt.waits
			}
		}
	}
	p.tcpChanged(s)
}

// soclose_locked lets a blocking close wait for the queued tail after
// removing the descriptor. Once the peer drains it (or resets), streamChanged
// wakes the closer. Expiry is success and does not discard the tail.
func (p *Process) tcpLinger(f *socketFD) {
	s := f.sock
	t := s.tcpProto()
	if t == nil || t.host != nil || !t.closed || len(t.out) == 0 || t.linger[0] == 0 || t.linger[1] == 0 {
		return
	}
	waiter := p.current
	waiter.pipeOp = &pipeOp{f: f, closing: true}
	until := p.m.clock.now().Add(time.Duration(t.linger[1]) * 10 * time.Millisecond)
	p.wait(waitPipe, s.pair.id, until, result{})
	waiter.expired = func() result {
		waiter.pipeOp = nil
		return result{}
	}
}

// tcpClosed is the last descriptor of a TCP socket closing. One that listens resets those who
// connected and were never accepted, as measured. A connected one with something unread, or
// with more on its way to it, resets the other; otherwise it ends its sending, and what it
// sent is still received.
func (p *Process) tcpClosed(s *socket, waits bool) {
	p.nstatClosed(s)
	t := s.tcpProto()
	if t.host != nil {
		defer t.host.left()
	}
	if waits && t.host != nil && t.state == tcpConnected && t.linger[0] != 0 && t.linger[1] != 0 && len(t.out) > 0 {
		p.unimplemented("a lingering close with unsent data on an external TCP socket", nil)
	}
	switch {
	case t.listening && t.state != tcpConnected: // includes a listener disconnected with accepts still pending
		for _, end := range t.pending {
			p.tcpAbort(end)
		}
		t.pending, t.listening = nil, false
	case t.state == tcpConnected && (len(s.data) > 0 || len(s.peer.tcpProto().out) > 0), t.state == tcpConnected && t.linger[0] != 0 && t.linger[1] == 0: // or told to (SO_LINGER with no time), as measured
		p.tcpAbort(s)
		return
	case t.state == tcpConnected:
		if !s.cantSend {
			p.tcpEnds(s)
		}
		t.closed, s.data = true, nil
		switch {
		case t.state == tcpDropped: // the second to end: the port is free of it at once
			p.m.tcpLetGo(s, time.Time{})
		case !t.waits.IsZero(): // both have ended, this one first
			p.m.tcpLetGo(s, t.waits)
		default: // the other has not ended
			p.m.tcpLetGo(s, p.m.clock.now().Add(tcpOrphan))
		}
		p.tcpChanged(s)
		return
	}
	t.closed, s.data = true, nil
	p.m.tcpLetGo(s, time.Time{})
	p.socketChanged(s)
}

// tcpUrgent keeps the mark separate from the byte: tcp_usr_rcvoob may
// consume the byte while ordinary reads still have to stop at the mark.
type tcpUrgent struct {
	Before                    int
	Byte                      byte
	Available, AtMark, Inline bool
}

func (t *tcp) marked() bool {
	return t != nil && (t.urgent.Before > 0 || t.urgent.AtMark)
}

// tcp_input takes the last byte of an urgent segment out of the stream
// unless SO_OOBINLINE is set. A later urgent pointer replaces the old one.
func (p *Process) tcpSendUrgent(s *socket, data []byte) int64 {
	t, peer := s.tcpProto(), s.peer
	if t.host != nil || peer == nil || len(t.out) != 0 || len(data) > t.segment() || peer.cantReceive || len(peer.data)+len(data) > peer.tcpProto().takes() {
		p.unimplemented("TCP urgent send outside one available loopback segment", nil)
		return -eNOSYS
	}
	if peer.ioOwner != 0 {
		p.unimplemented("TCP urgent data with a SIGURG recipient", nil)
		return -eNOSYS
	}
	u := &peer.tcpProto().urgent
	// limit(diverge): the first TCP segment always sets a mark here. On a Mac it can lose the mark depending on the initial sequence number.
	u.Before = len(peer.data) + len(data) - 1
	u.AtMark, u.Available = u.Before == 0, !u.Inline
	n := len(data)
	if !u.Inline {
		u.Byte, data = data[n-1], data[:n-1]
	}
	peer.data = append(peer.data, data...)
	peer.networkWake(p.m, true, false)
	s.networkWake(p.m, false, true)
	p.tcpChanged(s)
	return int64(n)
}

// tcpSend is a write or a send. As measured: of a socket that never tried to connect, or
// that listens, it is ENOTCONN; of one that sends no more, or whose connection was refused
// or reset, EPIPE and the signal; a send of nothing is 0.
func (p *Process) tcpSend(f *socketFD, data []byte, flags uint64, written bool) int64 {
	if flags&messageSkipFilter != 0 {
		return -ePERM
	}
	f.sock.usedBy(p)
	return p.tcpSendPayload(f, data, flags, written, 0)
}

// sendfile reaches the protocol directly for the file bytes, bypassing
// sosend's owner update. See tests/kernel/sockets/tcppeerpid.c.
func (p *Process) tcpSendPayload(f *socketFD, data []byte, flags uint64, written bool, trailerAt int64) int64 {
	s, t := f.sock, f.sock.tcpProto()
	if t.host != nil {
		t.host.ask()
	}
	switch {
	case flags&messageEOR != 0:
		return -eINVAL
	case t.state == tcpFresh, t.state == tcpListening, t.state == tcpConnecting:
		return -eNOTCONN
	case s.cantSend:
		return p.brokenPipe(f, flags&messageNoSignal != 0)
	case len(data) == 0:
		return 0
	case flags&messageOOB != 0:
		return p.tcpSendUrgent(s, data)
	}
	op := &pipeOp{f: f, data: data, sending: true, flags: flags, trailerAt: trailerAt}
	r, ok := p.tcpTrySend(op)
	if written && op.done > 0 {
		f.flags |= flagWritten
	}
	if ok {
		return r
	}
	if f.flags&flagNonblock != 0 || flags&messageNBIO != 0 { // MSG_DONTWAIT alone does not bypass sosendcheck's wait for space.
		if op.done > 0 {
			return op.done
		}
		return -eAGAIN
	}
	if p.tcpTimed(op).IsZero() {
		p.current.pipeOp = op
		p.wait(waitPipe, s.pair.id, time.Time{}, result{})
	}
	return 0
}

// tcpTrySend puts in what there is room for, and says whether that is the end of the send:
// a part goes in only where there is room for the least a socket takes, by the source. What
// is sent to an end that is closed is taken, as measured, and answered with a reset.
func (p *Process) tcpTrySend(op *pipeOp) (int64, bool) {
	f := op.f.(*socketFD)
	s, t := f.sock, f.sock.tcpProto()
	quiet := op.flags&messageNoSignal != 0
	for {
		// A blocked file transfer has not reached the trailer writev yet.
		if op.trailerAt != 0 && op.done == op.trailerAt {
			s.usedBy(p)
			op.trailerAt = 0
		}
		if len(op.data) == 0 {
			break
		}
		if s.cantSend && op.done > 0 && (f.flags&flagNonblock != 0 || op.flags&messageNBIO != 0) {
			return op.done, true // one that does not wait says what went before it was reset, as measured
		}
		if s.cantSend { // also of a write that had waited and of which some had gone, as measured
			return p.brokenPipe(f, quiet), true
		}
		space := t.sends() - len(t.out)
		if pt := s.peer.tcpProto(); pt.closed {
			if len(op.data) > space {
				p.unimplemented("a send of more than a TCP socket holds to one that is closed", nil)
				return -eNOSYS, true
			}
			op.done, op.data = op.done+int64(len(op.data)), nil
			if use := p.m.tcpPorts[pt.port]; use != nil { // the closed end is no more: from the source
				delete(use.lingers, s.peer)
			}
			p.tcpReset(s, eCONNRESET)
			break
		}
		remaining := len(op.data)
		if op.trailerAt != 0 {
			remaining = int(op.trailerAt - op.done)
		}
		if space < remaining && space < tcpLeast {
			p.tcpAgain(op, int(op.done))
			return 0, false
		}
		n := min(space, remaining)
		t.out = append(t.out, op.data[:n]...)
		op.data, op.done = op.data[n:], op.done+int64(n)
		p.tcpFlush(s)
	}
	return op.done, true
}

// receive is a read or a receive. As measured: of a socket that never tried to connect, or
// that listens, it is ENOTCONN; what waits is given, and with nothing waiting what went
// wrong is said, once, and then the end.
func (t *tcp) receive(p *Process, f *socketFD, op *pipeOp) int64 {
	s, flags := f.sock, op.flags
	s.usedBy(p)
	waits := f.flags&flagNonblock == 0 && flags&(messageDontWait|messageNBIO) == 0
	for _, part := range op.into {
		op.room += part.size
	}
	if t.host != nil {
		t.host.ask()
	}
	switch {
	case flags&messageOOB != 0 && t.host != nil:
		p.unimplemented("TCP urgent receive from an external connection", nil)
		return -eNOSYS
	case flags&messageOOB != 0:
		u := &t.urgent
		if !t.marked() || !u.Available || u.Inline {
			return -eINVAL
		}
		u.AtMark = false // even a peek clears SS_RCVATMARK
		if flags&messagePeek == 0 {
			u.Available = false
		}
		if op.room > 0 {
			p.put(op, []byte{u.Byte})
			op.done = 1
		}
		p.socketChanged(s)
		return p.received(op)
	case t.state == tcpFresh, t.state == tcpListening:
		return -eNOTCONN
	case t.state == tcpConnecting && waits:
		p.unimplemented("a receive that waits from a TCP socket whose connection is on its way", nil)
		return -eNOSYS
	case t.state == tcpConnecting:
		return -eAGAIN
	case op.room == 0 && t.failed != 0 && len(s.data) == 0:
		errno := t.failed
		if flags&messagePeek == 0 {
			t.failed = 0
		}
		return -errno
	case op.room == 0: // nothing, whatever waits and whether more can come, as measured
		return p.received(op)
	}
	if r, ok := p.tcpTryReceive(op); ok {
		return r
	}
	// Once soreceive starts copying a partial MSG_WAITALL or
	// MSG_WAITSTREAM, its second wait ignores nonblocking mode.
	if !waits && op.done == 0 {
		return -eAGAIN
	}
	if p.tcpTimed(op).IsZero() {
		p.current.pipeOp = op
		p.wait(waitPipe, s.pair.id, time.Time{}, result{})
	}
	return 0
}

// A partial timed receive still copies out the sender length. Carry
// its copyout error through the timeout completion just as on a wakeup.
func (p *Process) tcpReceiveResult(op *pipeOp) result {
	prev := p.checkProt
	p.checkProt = true
	defer func() { p.checkProt = prev }()
	var n int64
	if faultedIn(func() { n = p.received(op) }) {
		return result{x0: eFAULT, carry: true}
	}
	return result{x0: uint64(n)}
}

func (p *Process) tcpTryReceive(op *pipeOp) (int64, bool) {
	s := op.f.(*socketFD).sock
	t := s.tcpProto()
	// A receive that waits for all it asked for (MSG_WAITALL), of no more than the socket
	// holds, takes nothing until all of it is there or no more can come: what is there
	// stays to be read if the wait is cut short by its time or by a signal, as measured.
	// Of more than the socket holds it takes what comes as it comes.
	const waitStream = 0x200 // MSG_WAITSTREAM
	waitAll := op.flags&(messageWaitAll|waitStream) != 0
	if op.flags&messageWaitAll != 0 && op.flags&messageDontWait == 0 && op.done == 0 && op.room <= uint64(t.takes()) && uint64(len(s.data)) < op.room && !s.cantReceive && t.failed == 0 {
		p.tcpAgain(op, len(s.data))
		return 0, false
	}
	if n := min(uint64(len(s.data)), op.room-uint64(op.done)); n > 0 {
		u := &t.urgent
		// soreceive_m_list detaches the whole record without advancing
		// the mark, even if that leaves NOTE_OOB reporting negative data.
		if op.list == nil && u.Before > 0 && uint64(u.Before) <= n {
			n, waitAll = uint64(u.Before), false
		}
		if op.list == nil && u.AtMark {
			u.AtMark, u.Available = false, false
		}
		p.put(op, s.data[:n])
		if op.flags&messagePeek != 0 {
			op.done += int64(n)
			// In the second wait loop, a peek starts again at the
			// head of the still nonempty receive queue (tcpflags.c).
			for waitAll && uint64(op.done) < op.room && !s.cantReceive && t.failed == 0 {
				n = min(n, op.room-uint64(op.done))
				p.put(op, s.data[:n])
				op.done += int64(n)
			}
			return p.received(op), true
		}
		s.data = s.data[n:]
		if op.list == nil && u.Before > 0 {
			u.Before -= int(n)
			u.AtMark = u.Before == 0
		}
		op.done += int64(n)
		if s.peer != nil {
			p.tcpFlush(s.peer) // there is room for more of what it sent
		}
		p.socketChanged(s)
	}
	switch {
	case uint64(op.done) == op.room, op.done > 0 && (!waitAll || s.cantReceive || t.failed != 0):
		return p.received(op), true
	case t.failed != 0: // a look (MSG_PEEK) leaves it to be said again, as measured
		errno := t.failed
		if op.flags&messagePeek == 0 {
			t.failed = 0
		}
		return -errno, true
	case s.cantReceive:
		return p.received(op), true
	}
	p.tcpAgain(op, int(op.done))
	return 0, false
}

// shutdown is shutdown. As measured: a socket that is not connected, and one asked to do
// again what it can no longer do, is ENOTCONN; to send no more is told to the other once
// what was sent is through.
func (t *tcp) shutdown(p *Process, s *socket, a []uint64) int64 {
	const sending = 1 // SHUT_WR
	switch {
	case a[1] > 2:
		return -eINVAL
	case t.state == tcpFresh, t.state == tcpListening:
		return -eNOTCONN
	case t.state == tcpConnecting: // a Mac does it; what the connection is then, once made, was not measured
		p.unimplemented("shutdown of a TCP socket whose connection is on its way", a)
		return -eNOSYS
	case t.state == tcpRefused: // whichever way, and again: as measured
		return -eNOTCONN
	case a[1] != sending && s.cantReceive, a[1] == sending && s.cantSend:
		return -eNOTCONN
	case a[1] != sending && len(s.peer.tcpProto().out) > 0:
		peer := s.peer.tcpProto()
		if t.host != nil || peer.probe.IsZero() || !peer.probe.After(p.m.clock.now()) {
			p.unimplemented("TCP receive shutdown with queued external data or after the first persist probe", a)
			return -eNOSYS
		}
		p.m.scheduleTCPProbe(s.peer)
	}
	if a[1] != sending {
		// To receive no more, as measured: what waited unread is gone, the socket reads the
		// end, and the other is told nothing until it sends, which resets the connection.
		s.cantReceive, s.data, t.deaf = true, nil, true
		t.urgent = tcpUrgent{Inline: t.urgent.Inline}
		s.wakeIO(p, true, false)
	}
	p.tcpChanged(s)
	if a[1] == 2 && s.cantSend { // both ways of one that sends no more already: it receives no more, by the source, and is told it is not connected, as measured
		return -eNOTCONN
	}
	if a[1] != 0 {
		p.tcpEnds(s)
	}
	return 0
}

// tcpTimed is a send or a receive that waits doing so for no longer than the socket was told
// (SO_SNDTIMEO, SO_RCVTIMEO). As measured: a send then says how much went, or EAGAIN if
// none; a receive says EAGAIN, or how much it had taken of more than the socket holds.
func (p *Process) tcpTimed(op *pipeOp) time.Time {
	s := op.f.(*socketFD).sock
	t := s.tcpProto()
	gives := t.gives[truth(!op.sending)]
	if gives == 0 {
		return time.Time{}
	}
	waiter := p.current
	waiter.pipeOp, op.timed = op, waiter
	p.wait(waitPipe, s.pair.id, p.m.clock.now().Add(gives), result{})
	waiter.expired = func() result {
		waiter.pipeOp = nil
		switch {
		case op.sending && op.done > 0:
			return result{x0: uint64(op.done)}
		case !op.sending && op.done > 0:
			return p.tcpReceiveResult(op)
		}
		return result{x0: eAGAIN, carry: true}
	}
	return waiter.deadline
}

// tcpAgain begins the time of a send or a receive that waits no longer than it was told
// again, which what comes, or what room comes, does: as measured.
func (p *Process) tcpAgain(op *pipeOp, got int) {
	if op.had == got {
		return
	}
	if op.had = got; op.timed != nil && op.timed.state == waiting && op.timed.pipeOp == op {
		t := op.f.(*socketFD).sock.tcpProto()
		op.timed.deadline = p.m.clock.now().Add(t.gives[truth(!op.sending)])
	}
}

// tcpReady says whether a socket can be received from, or sent to, without waiting, as select
// has it: one that listens when someone waits to be accepted.
func (s *socket) tcpReady(sending bool) bool {
	switch t := s.tcpProto(); {
	case t.state == tcpConnecting:
		return false
	case t.state == tcpFresh, t.state == tcpListening:
		return !sending && len(t.pending) > 0
	case sending:
		return s.cantSend || t.sends()-len(t.out) >= tcpLeast
	}
	return len(s.data) > 0 || s.cantReceive
}

// tcpPolled is what poll answers, as measured: nothing of a socket that never tried to
// connect; of one that can receive no more a hangup with everything asked about reading, and
// nothing then about writing; of one that itself sends no more a hangup alone.
func (s *socket) tcpPolled(events uint16) uint16 {
	if t := s.tcpProto(); t.state == tcpConnecting {
		return 0
	} else if t.listening && t.state != tcpListening && len(t.pending) == 0 {
		return pollHangup
	} else if t.state == tcpFresh || t.state == tcpListening {
		if s.tcpReady(false) {
			return events & (pollIn | pollRdNorm)
		}
		return 0
	}
	return s.streamPolled(events)
}

// tcpFiltered is what a kqueue's two filters say, as measured: of one that listens how many
// wait to be accepted; of a connected one how much there is to read and whether no more
// comes, and how much it can be sent and whether it sends no more; of one whose connection
// was refused the end, with nothing to read and 2048 to write. With the end a kqueue also
// says what went wrong, while that has not been asked for (see tcpWrong).
func (s *socket) tcpFiltered(filter int16, least int64) (data int64, ended bool, need int64, applies bool) {
	t := s.tcpProto()
	switch {
	case t.state == tcpConnecting:
		return 0, false, 1, true
	case t.state == tcpFresh, t.state == tcpListening:
		if filter == filterRead {
			return int64(len(t.pending)), false, 1, true
		}
		return 0, false, 1, true
	case t.state == tcpRefused && filter == filterRead:
		return 0, true, 1, true
	case t.state == tcpRefused:
		return tcpLeast, true, 1, true
	case filter == filterRead:
		return int64(len(s.data)), s.cantReceive, least, true
	}
	return int64(t.sends() - len(t.out)), s.cantSend, tcpLeast, true
}

// tcpSize is what a socket says it holds of what it sends, or of what it receives.
func (s *socket) tcpSize(sends bool) uint32 {
	t := s.tcpProto()
	if o := t.host; o != nil && t.state == tcpConnected { // the host's, of a connection it made
		if n, ok := o.number(unix.SOL_SOCKET, [2]int{unix.SO_RCVBUF, unix.SO_SNDBUF}[truth(sends)]); ok {
			return n
		}
	}
	switch {
	case t.state == tcpFresh, t.state == tcpListening, t.state == tcpRefused, t.state == tcpDropped && s.peer == nil:
		return tcpUnconnected
	case sends:
		return uint32(t.sends())
	}
	return uint32(t.takes())
}

// stat is the struct stat64 of a TCP socket, as measured: of no device and no number, read
// while more can come or something waits and written while it can send, as long as what
// waits to be read, and with what it holds of what it sends for the size of its blocks.
func (*tcp) stat(p *Process, f *socketFD) []byte {
	b := make([]byte, 144)
	mode := uint16(0o140000)
	if !f.sock.cantReceive || len(f.sock.data) > 0 {
		mode |= 0o444
	}
	if !f.sock.cantSend {
		mode |= 0o222
	}
	le.PutUint16(b[4:], mode)
	le.PutUint32(b[16:], p.uid)
	le.PutUint32(b[20:], p.gid)
	le.PutUint64(b[96:], uint64(len(f.sock.data)))
	le.PutUint32(b[112:], f.sock.tcpSize(true))
	return b
}

// ioctl is ioctl of a TCP socket: how much waits to be read, whether it waits, and
// whether it is at a mark, which with nothing sent out of turn it never is.
func (*tcp) ioctl(p *Process, f *socketFD, a []uint64) int64 {
	switch uint32(a[1]) {
	case ioctlDeviceKind, ioctlGetTerm, ioctlGetSize: // what kind of device it is, and what a terminal is asked (FIODTYPE, TIOCGETA, TIOCGWINSZ): none, as measured
		return -eNXIO
	case ioctlAvailable:
		p.write(a[2], le32(uint32(len(f.sock.data))))
	case ioctlNonblocking:
		f.setNonblock(p, a[2])
	case ioctlAtMark:
		p.write(a[2], le32(uint32(truth(f.sock.tcpProto().urgent.AtMark))))
	case 0xc0407398: // SIOCGCONNINFO (struct so_cinforeq64), as measured on macOS 27.2.1
		t := f.sock.tcpProto()
		b := append([]byte(nil), p.read(a[2], 64)...)
		ifIndex := uint32(1)
		if t.host != nil {
			ifIndex = p.m.outsideIndex()
		}
		var flags uint32
		if t.state == tcpConnected {
			flags = 0x82 // CIF_CONNECTED | CIF_PREFERRED
		}
		src := t.local
		if src == nil {
			src = t.named(t.port, t.any, false, t.linkLocal)
		}
		dst := t.distant
		if dst == nil && t.state == tcpConnected {
			dst = t.named(t.far, false, false, f.sock.peer.tcpProto().linkLocal)
		}
		le.PutUint32(b[4:], flags)
		le.PutUint32(b[8:], ifIndex)
		le.PutUint32(b[12:], uint32(t.failed))
		if srcPtr, srcLen := le.Uint64(b[16:]), le.Uint32(b[24:]); srcPtr != 0 && int(srcLen) >= len(src) {
			p.write(srcPtr, src)
		}
		le.PutUint32(b[24:], uint32(len(src)))
		if dstPtr, dstLen := le.Uint64(b[32:]), le.Uint32(b[40:]); dstPtr != 0 && int(dstLen) >= len(dst) {
			p.write(dstPtr, dst)
		}
		le.PutUint32(b[40:], uint32(len(dst)))
		le.PutUint32(b[44:], 1) // CIAUX_TCP
		info, said := tcpInfo(t, 0x200)
		if !said {
			p.unimplemented("ioctl of a TCP socket for its connection (SIOCGCONNINFO), where what TCP says of it is not known", a)
			return -eNOSYS
		}
		if auxPtr, auxLen := le.Uint64(b[48:]), le.Uint32(b[56:]); auxPtr != 0 && int(auxLen) >= len(info) {
			p.write(auxPtr, info)
		}
		le.PutUint32(b[56:], uint32(len(info)))
		p.write(a[2], b)
	default:
		p.unimplemented("ioctl of a TCP socket that was not measured", a)
		return -eNOSYS
	}
	return 0
}

// tcpGetsockopt is getsockopt, of what was measured: its kind, what went wrong (which is
// then forgotten), its sizes and the least it wants, how much waits to be read, and whether
// it sends at once.
func (p *Process) tcpGetsockopt(s *socket, a []uint64) (uint32, int64) {
	t := s.tcpProto()
	live := t.state == tcpFresh || t.state == tcpListening || t.state == tcpConnected
	if t.host != nil && a[1] == levelSocket && a[2] == optionError {
		t.host.ask()
	}
	switch {
	case a[1] == levelTCP && a[2] == optionTCPPeerPID:
		// tcp_lookup_peer_pid_locked reads last_pid on the reverse PCB.
		// A peer FIN leaves that PCB visible in CLOSE_WAIT. Once our
		// socket has lost SS_ISCONNECTED the lookup fails before probing it.
		if t.state != tcpConnected || t.finDeaf || !t.waits.IsZero() {
			return 0, -eNOTCONN
		}
		if t.host != nil || s.peer == nil || s.peer.lastPID == 0 {
			p.unimplemented("TCP_PEER_PID without a known guest TCP peer", a)
			return 0, -eNOSYS
		}
		// limit(diverge): Guest loopback completes both sides of the handshake synchronously. Native TCP_PEER_PID can briefly return EHOSTUNREACH before the server PCB is visible.
		return s.peer.lastPID, 0
	case t.state == tcpConnecting && (a[1] != levelSocket || a[2] != optionError):
		p.unimplemented("getsockopt of a TCP socket whose connection is on its way, but for what went wrong", a)
		return 0, -eNOSYS
	case a[1] == levelSocket && a[2] == optionOOBInline:
		return uint32(truth(t.urgent.Inline)) * optionOOBInline, 0
	case boundInterfaceOption(a):
		if (a[1] == levelSix) != t.six {
			return 0, -eINVAL
		}
		return t.ifscope, 0
	case a[1] == levelSocket && a[2] == optionNecpListenUUID && t.state == tcpFresh: // of a socket with no port kept for it outside, as measured
		return 0, -eNOENT
	case a[1] == levelSix && a[2] == optionOnlySix && !t.six, t.six && a[1] == 0 && (a[2] == 3 || a[2] == 4):
		// Whether it has to do with the older domain, of a socket that is of it; and the older
		// domain's kind of service and how far a packet goes, of one of the newer: as measured.
		return 0, -eINVAL
	case a[1] == levelSix && a[2] == optionOnlySix:
		return uint32(truth(t.only)), 0
	case live && a[1] == levelSix && a[2] == 4 && t.hopped:
		return t.hops, 0
	case live && a[1] == levelSix && a[2] == 4: // IPV6_UNICAST_HOPS: whatever the machine's is, as measured
		return 0xFFFFFFFF, 0
	case live && a[1] == levelSix && a[2] == 36: // IPV6_TCLASS
		return t.class, 0
	case live && a[1] == levelTCP && a[2] == 4: // TCP_NOPUSH: nothing here sets it
		return 0, 0
	case live && a[1] == levelTCP && a[2] == optionPatience: // as measured of a fresh one; that it stays once connected is from the source
		return t.patience, 0
	case live && a[1] == levelTCP && a[2] == 0x201: // TCP_NOTSENT_LOWAT, as measured on macOS 27.2.1
		return t.notSentLowat, 0
	case a[1] == levelSocket && a[2] == optionTrafficClass: // kept even once ended both ways, as measured
		return t.traffic, 0
	case live && a[1] == 0 && a[2] == 0x25e0: // IP_OUT_IF (outbound interface index), as measured on macOS 27.2.1
		if t.host != nil {
			return 2, 0
		}
		return 1, 0
	case live && a[1] == 0 && a[2] == 3: // IP_TOS
		return t.tos, 0
	case t.state == tcpFresh && (a[1] == 0 && a[2] == 19 && !t.six || a[1] == levelSix && a[2] == 14 && t.six): // IP_PORTRANGE, IPV6_PORTRANGE
		return t.ports, 0
	case t.state == tcpFresh && (a[1] == 0 && a[2] == 19 || a[1] == levelSix && a[2] == 14): // the other domain's: as measured
		return 0, -eINVAL
	case live && a[1] == 0 && a[2] == 27 && !t.six: // IP_RECVTOS
		return uint32(truth(t.service)), 0
	case live && a[1] == levelSocket && a[2] == optionStamp: // SO_TIMESTAMP, said as its own number
		return optionStamp * uint32(truth(t.stamps)), 0
	case live && a[1] == 0 && a[2] == 4: // IP_TTL
		return 64, 0
	case live && a[1] == levelSocket && a[2] == optionNoAddressError: // said back as the flag it sets, as measured (tests/kernel/sockets/noaddrerr.c)
		return uint32(truth(t.noGone)) * 2, 0
	case a[1] == levelTCP && a[2] == 1: // TCP_NODELAY: said back as the flag it sets, as measured
		return uint32(truth(t.nodelay)) * 4, 0
	case a[1] == levelTCP && a[2] == 2: // TCP_MAXSEG
		if t.state == tcpFresh || t.state == tcpListening { // as measured of each family
			return 512 * uint32(1+truth(t.six)), 0
		}
		if t.state == tcpConnected && t.host != nil { // the host's, of a connection it made
			if n, ok := t.host.number(unix.IPPROTO_TCP, unix.TCP_MAXSEG); ok {
				return n, 0
			}
		} else if t.state == tcpConnected {
			return uint32(t.segment()), 0
		}
	case a[1] == levelTCP && tcpKeeps(a[2]) >= 0:
		if kept := t.keep[tcpKeeps(a[2])]; kept != 0 {
			return kept, 0
		}
		return [3]uint32{7200, 75, 8}[tcpKeeps(a[2])], 0
	case a[1] != levelSocket:
	case a[2] == optionType:
		return socketStream, 0
	case a[2] == optionError:
		failed := t.failed
		t.failed = 0
		return uint32(failed), 0
	case a[2] == optionSendSize:
		return s.tcpSize(true), 0
	case a[2] == optionReceiveSize:
		return s.tcpSize(false), 0
	case a[2] == optionToRead:
		return uint32(len(s.data)), 0
	case a[2] == optionToSend && t.resetBytes != 0:
		return t.resetBytes, 0
	case a[2] == optionToSend && t.state != tcpRefused && t.state != tcpDropped:
		return uint32(len(t.out)), 0
	case a[2] == optionReuse:
		return uint32(truth(t.reuse)) * optionReuse, 0
	case a[2] == 0x2 || a[2] == 0x1107 || a[2] == 0x1108: // SO_ACCEPTCONN, SO_DELEGATED, SO_DELEGATED_UUID: write-only / ENOPROTOOPT as measured on macOS 27.2.1
		return 0, -eNOPROTOOPT
	case live && (a[2] == 0x1 || a[2] == 0x10 || a[2] == 0x20): // SO_DEBUG, SO_DONTROUTE, SO_BROADCAST: nothing here sets them
		return 0, 0
	case a[2] == optionShare:
		return uint32(truth(t.share)) * optionShare, 0
	case a[2] == optionAlive:
		return uint32(truth(t.alive)) * optionAlive, 0
	case a[2] == optionSendLeast:
		return tcpLeast, 0
	case a[2] == optionReceiveLeast:
		return 1, 0
	}
	if a[1] == levelTCP && (a[2] == 0x200 || a[2] == 0x106) {
		where := "within the machine"
		if t.host != nil {
			where = fmt.Sprintf("beyond the machine (the host's socket closed: %v, what it said kept: %v)", t.host.gone, t.host.said[0] != nil)
		}
		p.unimplemented(fmt.Sprintf("what TCP says of a connection (TCP_INFO, TCP_CONNECTION_INFO) in state %d %s, which was not measured", t.state, where), a)
		return 0, -eNOSYS
	}
	p.unimplemented("getsockopt of a TCP socket that was not measured", a)
	return 0, -eNOSYS
}

// tcpInfo is what TCP says of a socket (TCP_INFO, 424 bytes, and TCP_CONNECTION_INFO, 112), and
// whether it can be said: of a socket just made and of one that listens, what a Mac says of
// each, which is the same every time (macOS 27.2.1: the state, the segment a socket of its
// domain begins with, ten of them to send at first, and the kernel's numbers for the rest);
// of a connection the host carries, what the host says of its own socket where the host is a
// Mac. A connection within the machine has no sequence numbers, windows or times to say.
func tcpInfo(t *tcp, option uint64) ([]byte, bool) {
	whole := option == 0x200
	if t.host != nil {
		// The host's socket is there from the connect on, and is asked while the connection is
		// on its way as after. A Mac goes on saying it of a connection that has ended or was
		// reset, and says it of a socket whose connect was refused or had no route (measured on
		// macOS 27.2.1: the state is then 0), so what the host said as its socket was closed is
		// kept.
		said := t.host.said[truth(!whole)]
		if !t.host.gone {
			t.host.raw.Control(func(fd uintptr) { said = hostTCPInfo(int(fd), int(option), map[bool]int{true: 424, false: 112}[whole]) })
		}
		return said, said != nil
	}
	if t.state != tcpFresh && t.state != tcpListening {
		return nil, false // a connection within the machine
	}
	listens, segment := uint32(truth(t.state == tcpListening)), uint32(512)
	if t.six {
		segment = 1024
	}
	if !whole {
		b := make([]byte, 112)
		for at, v := range map[int]uint32{0: listens, 4: 2, 16: segment, 20: 0x3fffc000, 24: 10 * segment, 48: tcpInitialRTTVar} {
			le.PutUint32(b[at:], v)
		}
		return b, true
	}
	b := make([]byte, 424)
	for at, v := range map[int]uint32{0: 0x200 | listens, 12: segment, 16: segment, 28: tcpInitialRTTVar, 36: 0x3fffc000, 40: 10 * segment, 60: listens, 296: 1, 300: 1, 416: ^uint32(0), 420: ^uint32(0)} {
		le.PutUint32(b[at:], v)
	}
	return b, true
}

// tcpOption is what getsockopt says of an option that is more than a number, and whether it
// is one: SO_LINGER's two numbers, the two times a socket waits at most as seconds and
// millionths in 16 bytes, and the options of its packets (IP_OPTIONS), of which there are
// none, as measured.
func (p *Process) tcpOption(s *socket, a []uint64) ([]byte, bool) {
	t := s.tcpProto()
	switch {
	case a[1] == levelSocket && a[2] == optionLinger: // these are said of a socket whatever has become of it, as measured
		return le32(t.linger[0], t.linger[1]), true
	case a[1] == levelSocket && (a[2] == optionSendTime || a[2] == optionReceiveTime):
		gives := t.gives[truth(a[2] == optionReceiveTime)]
		return append(le64(uint64(gives/time.Second)), le64(uint64(gives%time.Second/time.Microsecond))...), true
	case a[1] == 0 && a[2] == 1 && t.state == tcpConnected && !t.six: // IP_OPTIONS
		return []byte{}, true
	case a[1] == levelSocket && a[2] == optionNecpClientUUID && t.state == tcpFresh: // the client's, or sixteen bytes of nothing, as measured
		return append([]byte(nil), t.necpUUID[:]...), true
	case a[1] == levelTCP && (a[2] == 0x200 || a[2] == 0x106): // TCP_INFO, TCP_CONNECTION_INFO
		return tcpInfo(t, a[2])
	}
	return nil, false
}

// tcpKeeps is which of the three numbers of asking whether the other is still there an
// option of TCP's is (TCP_KEEPALIVE, TCP_KEEPINTVL, TCP_KEEPCNT), or -1.
func tcpKeeps(option uint64) int {
	switch option {
	case 0x10:
		return 0
	case 0x101:
		return 1
	case 0x102:
		return 2
	}
	return -1
}

// tcpMarkOption is whether setsockopt marks a socket for the kernel in a way that is taken and
// not kept here: SO_NOAPNFALLBK, SO_NOWAKEFROMSLEEP and 0x1137, which Network.framework sets.
func tcpMarkOption(a []uint64) bool {
	return a[4] == 4 && a[1] == levelSocket && (a[2] == 0x20000 || a[2] == 0x10000 || a[2] == 0x1137)
}

// setsockopt is setsockopt, of what was measured: to send at once, which is kept and
// taken even once the other has closed; that its address may be used again, which is
// looked at when it is bound; and that a write to it when it can send no more makes no
// signal.
func (t *tcp) setsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if t.state == tcpConnecting && !tcpMarkOption(a) {
		p.unimplemented("setsockopt of a TCP socket whose connection is on its way", a)
		return -eNOSYS
	}
	r := p.tcpSet(f, a)
	if r == 0 && t.host != nil {
		t.host.options()
	}
	return r
}

func (p *Process) tcpSet(f *socketFD, a []uint64) int64 {
	t := f.sock.tcpProto()
	switch {
	case f.sock.cantSend && f.sock.cantReceive:
		// A socket that can neither send nor receive takes none, as measured of one that has
		// ended both ways and of one that was reset; of one refused, from the source.
		return -eINVAL
	case a[1] == levelSocket && a[2] == optionRestrictions:
		return p.restrict(f.sock, a)
	case a[1] == levelSocket && a[2] == optionOOBInline:
		if a[4] < 4 {
			return -eINVAL
		}
		if t.host != nil {
			p.unimplemented("SO_OOBINLINE on an external TCP connection", a)
			return -eNOSYS
		}
		t.urgent.Inline = p.u32(a[3]) != 0
		return 0
	case boundInterfaceOption(a):
		return p.setBoundInterface(f.sock, a, t.six, t.mapped || t.lone == loneOlder, t.host != nil)
	case a[1] == levelSocket && a[2] == optionNoAddressError && (t.state == tcpFresh || t.state == tcpListening || t.state == tcpConnected):
		// SO_NOADDRERR, which smbd tells the socket it listens on: a socket is then not failed
		// (EADDRNOTAVAIL) when the address it sends from is gone. It is kept, and the one a
		// listener accepts has it; of less than four bytes EINVAL, of more the first four: as
		// measured (tests/kernel/sockets/noaddrerr.c).
		// limit(diverge): no address of this machine goes away, so the option changes nothing; a connection beyond the machine (--network) is the host's socket, which is not told it.
		if a[4] < 4 {
			return -eINVAL
		}
		t.noGone = p.u32(a[3]) != 0
		return 0
	case a[4] == 4 && a[1] == levelSocket && a[2] == optionAlive && (t.state == tcpFresh || t.state == tcpListening || t.state == tcpConnected):
		t.alive = p.u32(a[3]) != 0
		return 0
	case a[4] == 4 && a[1] == levelSocket && a[2] == optionShare && (t.state == tcpFresh || t.state == tcpListening):
		t.share = p.u32(a[3]) != 0
		return 0
	case a[4] == 4 && a[1] == levelTCP && a[2] == 0x10 && int32(p.u32(a[3])) < 0: // TCP_KEEPALIVE, as measured
		return -eINVAL
	case a[4] == 4 && a[1] == levelTCP && a[2] == 0x102 && int32(p.u32(a[3])) < 0: // TCP_KEEPCNT, as measured
		return -eINVAL
	case a[4] == 4 && a[1] == levelTCP && tcpKeeps(a[2]) >= 0 && (t.state == tcpFresh || t.state == tcpListening || t.state == tcpConnected) && p.u32(a[3]) <= 7202:
		t.keep[tcpKeeps(a[2])] = p.u32(a[3]) // 0 is what a socket has at first, as measured
		return 0
	case a[4] == 4 && a[1] == levelTCP && a[2] == optionPatience && t.state == tcpFresh && int32(p.u32(a[3])) < 0: // as measured
		return -eINVAL
	case a[4] == 4 && a[1] == levelTCP && a[2] == optionPatience && t.state == tcpFresh && p.u32(a[3]) <= 100000: // as measured of 0, 1, 75 and 100000
		t.patience = p.u32(a[3])
		return 0
	case a[1] == levelSocket && a[2] == optionLinger && a[4] == 4:
		return -eINVAL
	case a[1] == levelSocket && a[2] == optionLinger && a[4] == 8:
		// Whether it lingers is said back as 1; for how long, in hundredths of a second, is
		// at most 32767 of one that does (EDOM past that and before 0), and of one that does
		// not is kept in 16 bits: as measured.
		on, long := p.u32(a[3]) != 0, int32(p.u32(a[3]+4))
		switch {
		case on && (long < 0 || long > 32767):
			return -eDOM
		case !on:
			long = int32(int16(long))
		}
		t.linger = [2]uint32{uint32(truth(on)), uint32(long)}
		return 0
	case a[1] == levelSocket && (a[2] == optionSendTime || a[2] == optionReceiveTime) && a[4] == 8:
		return -eINVAL
	case a[1] == levelSocket && (a[2] == optionSendTime || a[2] == optionReceiveTime) && a[4] == 16:
		seconds, micro := int64(p.u64(a[3])), int32(p.u32(a[3]+8))
		switch {
		case seconds < 0 || micro < 0 || micro >= 1000000:
			return -eDOM
		case seconds > 1000000:
			p.unimplemented("a time for a TCP socket to wait at most of more than a million seconds", a)
			return -eNOSYS
		}
		t.gives[truth(a[2] == optionReceiveTime)] = time.Duration(seconds)*time.Second + time.Duration(micro)*time.Microsecond
		return 0
	case a[4] == 4 && a[1] == levelSix && a[2] == optionOnlySix && (!t.six || t.port != 0), a[4] == 4 && a[1] == 0 && (a[2] == 3 || a[2] == 4) && t.six, a[4] < 4 && a[1] == levelSix && a[2] == optionOnlySix && t.six && t.state == tcpFresh:
		// Of a socket of the older domain, or of one that has a name already; the older domain's
		// kind of service, and how far a packet goes, of a socket of the newer; and told in
		// fewer than four bytes: as measured.
		return -eINVAL
	case a[4] == 4 && a[1] == levelSix && (a[2] == 4 || a[2] == 36) && t.six && !t.mapped && (t.state == tcpFresh || t.state == tcpListening || t.state == tcpConnected) && p.u32(a[3]) <= 255:
		// IPV6_UNICAST_HOPS and IPV6_TCLASS, kept and said back, of a socket fresh, listening or
		// connected: as measured with a few numbers; that 0 to 255 are taken is from the source.
		if a[2] == 4 {
			t.hops, t.hopped = p.u32(a[3]), true
		} else {
			t.class = p.u32(a[3])
		}
		return 0
	case a[4] == 4 && a[1] == levelSix && a[2] == optionOnlySix:
		t.only = p.u32(a[3]) != 0
		return 0
	case a[4] == 4 && t.state == tcpFresh && (a[1] == 0 && a[2] == 19 && !t.six || a[1] == levelSix && a[2] == 14 && t.six) && p.u32(a[3]) <= 3: // the range a port is chosen from: 3 is none there is
		if p.u32(a[3]) == 3 {
			return -eINVAL
		}
		t.ports = p.u32(a[3])
		return 0
	case a[4] == 4 && a[1] == 0 && a[2] == 27 && !t.six && (t.state == tcpFresh || t.state == tcpConnected): // IP_RECVTOS
		t.service = p.u32(a[3]) != 0
		return 0
	case a[4] == 4 && a[1] == levelSocket && a[2] == optionStamp && (t.state == tcpFresh || t.state == tcpConnected): // SO_TIMESTAMP
		t.stamps = p.u32(a[3]) != 0
		return 0
	case a[4] == 4 && a[1] == 0 && a[2] == 3 && p.u32(a[3]) == 256: // IP_TOS, as measured
		return -eINVAL
	case a[4] == 4 && a[1] == 0 && a[2] == 3 && p.u32(a[3]) <= 255 && (t.state == tcpFresh || t.state == tcpListening || t.state == tcpConnected): // IP_TOS
		t.tos = p.u32(a[3])
		return 0
	case a[4] == 4 && a[1] == levelTCP && a[2] == 0x201 && (t.state == tcpFresh || t.state == tcpConnected): // TCP_NOTSENT_LOWAT, as measured on macOS 27.2.1
		t.notSentLowat = p.u32(a[3])
		return 0
	case a[1] == levelSocket && a[2] == optionNecpClientUUID && (t.state == tcpFresh || t.state == tcpConnected), a[1] == levelSocket && a[2] == optionNecpListenUUID && t.state == tcpFresh: // of a fresh socket as measured on macOS 27.2.1
		return p.necpSocketUUID(&t.necpUUID, a)
	case a[1] == levelSocket && a[2] == 0x1109 && a[4] > 0 && (t.state == tcpFresh || t.state == tcpConnected): // SO_NECP_ATTRIBUTES, as measured on macOS 27.2.1
		_ = p.read(a[3], a[4])
		return 0
	case a[1] == levelSocket && a[2] == 0x1107 && (t.state == tcpFresh || t.state == tcpConnected): // SO_DELEGATED, as measured on macOS 27.2.1
		if a[4] != 4 {
			return -eINVAL
		}
		pid := int32(p.u32(a[3]))
		if pid == 0 {
			return -eINVAL
		}
		if uint32(pid) != p.pid && p.uid != 0 && !p.hasBoolEntitlement("com.apple.private.network.socket-delegate") {
			return -eACCES
		}
		if pid < 0 || p.m.process(uint32(pid)) == nil {
			return -eSRCH
		}
		t.delegatedPID = uint32(pid)
		return 0
	case a[1] == levelSocket && a[2] == 0x1108 && (t.state == tcpFresh || t.state == tcpConnected): // SO_DELEGATED_UUID, as measured on macOS 27.2.1
		if a[4] != 16 {
			return -eINVAL
		}
		var zero [16]byte
		if [16]byte(p.read(a[3], 16)) == zero {
			return -eINVAL
		}
		if p.uid != 0 && !p.hasBoolEntitlement("com.apple.private.network.socket-delegate") {
			return -eACCES
		}
		p.unimplemented("setsockopt SO_DELEGATED_UUID by root/entitled", a)
		return -eNOSYS
	case a[1] == levelSocket && a[2] == optionTrafficClass:
		// As of a datagram socket (see trafficClass), of one fresh, listening or connected, and
		// told in at least four bytes: as measured on macOS 27.2.1, of each family.
		if a[4] < 4 {
			return -eINVAL
		}
		class, ok := trafficClass(p.u32(a[3]))
		if !ok {
			return -eINVAL
		}
		t.traffic = class
		return 0
	case tcpMarkOption(a) && (t.state == tcpFresh || t.state == tcpConnecting || t.state == tcpConnected): // as measured on macOS 27.2.1, of 0 and 1 as the connection is on its way
		_ = p.u32(a[3])
		return 0
	case a[4] != 4, t.state == tcpRefused, t.state == tcpDropped:
	case a[1] == levelTCP && a[2] == 1:
		t.nodelay = p.u32(a[3]) != 0
		return 0
	case a[1] == levelSocket && a[2] == optionReuse:
		t.reuse = p.u32(a[3]) != 0
		return 0
	case a[1] == levelSocket && a[2] == optionNoSignal:
		f.noSigpipe = p.u32(a[3]) != 0
		return 0
	}
	p.unimplemented("setsockopt of a TCP socket that was not measured", a)
	return -eNOSYS
}

// getpeername is getpeername, as measured: ENOTCONN of a socket that never tried to connect or
// that listens, EINVAL of one whose connection was refused, is no more or has ended both
// ways, and the other's address while there is a connection, the other closed or not.
func (t *tcp) getpeername(p *Process, s *socket, a []uint64) int64 {
	switch {
	case t.state == tcpFresh, t.state == tcpListening, t.state == tcpConnecting:
		return -eNOTCONN
	case t.state != tcpConnected, s.cantSend && s.cantReceive:
		return -eINVAL
	case t.distant != nil:
		return p.socketName(a, t.distant)
	}
	return p.socketName(a, t.named(t.far, false, false, s.peer.tcpProto().linkLocal))
}

// tcp_usr_send drops SCM_RIGHTS and other unsupported controls without
// interpreting their payloads. tcp_get_mpkl_send_info validates the
// header chain and the one supported metadata type (tcpflags.c).
func validTCPControl(data []byte) bool {
	for at := 0; at+besideHeader <= len(data); {
		c := data[at:]
		size := int(le.Uint32(c))
		padded := (size + 3) &^ 3
		if at == 0 && padded > len(data) {
			return true // M_FIRST_CMSGHDR found no complete header
		}
		if size < besideHeader || size > len(data) {
			return false
		}
		const mpklSendInfo = 8 // SCM_MPKL_SEND_INFO: uuid_t and one byte
		if le.Uint32(c[4:]) == levelSocket && le.Uint32(c[8:]) == mpklSendInfo {
			return size == besideHeader+17
		}
		at += padded
	}
	return true
}

func (t *tcp) sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64 {
	if a[2]&messageSkipFilter != 0 {
		return -ePERM
	}
	var total uint64
	for _, part := range p.stretches(h) {
		if part.size > 1<<31-1-total {
			return -eINVAL
		}
		total += part.size
	}
	if err := streamDestination(p, h.name, h.nameSize); err != 0 {
		return err
	}
	if h.beside != 0 {
		// sockargs expands descriptor slots to pointers in a 2 KiB cluster.
		if h.room < besideHeader || besideHeader+2*(uint64(h.room)-besideHeader) > 2048 {
			return -eINVAL
		}
		data := p.read(h.beside, uint64(h.room))
		if t.state == tcpConnected && !f.sock.cantSend && !validTCPControl(data) {
			return -eINVAL
		}
	}
	return p.tcpSend(f, p.readMessage(h), a[2], false)
}
