package emulator

import (
	"bytes"
	"fmt"
	"strings"
	"time"
)

// A control socket is one by which a program talks to a part of the kernel that has a name
// (socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)): it asks for the part's number by its
// name, connects to that, and sends requests and receives answers. See ctlops.c and
// bsd/kern/kern_control.c. One part is com.apple.netsrc, which name lookups ask (libinfo,
// sorting what getaddrinfo found): from which of the machine's own addresses a destination
// would be reached, and what is known of the way there. As measured on macOS 27.2.1, on the
// Mac measured and on a machine just started (scratchpad ns.c, ns2.c). A control socket is a
// kind of its own: nothing of the other sockets answers for it, and what was not measured
// stops.
const (
	protocolControl = 2          // SYSPROTO_CONTROL
	ioctlControlID  = 0xc0644e03 // CTLIOCGINFO
	netsrcName      = "com.apple.netsrc"
	// netsrcID is the number the part is asked for by: a Mac gives its parts numbers as they
	// come, and which this one gets is the machine's own.
	netsrcID = 1
	// nstatName is the part that tells of the network's traffic (see nstat.go), numbered next.
	nstatName = "com.apple.network.statistics"
	nstatID   = 2
	// agentsName is the part by which root's daemons tell the kernel of what serves the
	// network (bsd/net/network_agent.c), numbered next: only root connects to it (EPERM to a
	// user, as measured on macOS 27.2.1 and, as root, in a virtual Mac). See netagents.go.
	agentsName = "com.apple.net.netagent"
	agentsID   = 3
)

type kernControl struct {
	baseProto
	boundOnly bool     // ctl_bind reserved a controller unit but did not connect
	part      uint32   // the part it is connected to, by its number
	unit      uint32   // which of the part's connections this is, once it is one
	holds     uint32   // how much it holds of what it has not received (SO_RCVBUF): 8192 once connected, as measured
	answers   [][]byte // what it was answered and has not received yet

	nstat       nstatWatch
	receiveTime time.Duration // SO_RCVTIMEO
	agentSocket *socket       // where trigger requests for these agents are delivered
	agents      []*netAgent   // what it registered with the network's agents (see netagents.go)
	manyAgents  bool          // whether it may register more than one
}

func (*kernControl) acceptsExcept() bool { return false }

func (c *kernControl) close(p *Process, s *socket, _ bool) {
	delete(p.m.controlUnits, [2]uint32{c.part, c.unit})
	if c.part == agentsID && !c.boundOnly {
		p.agentsClosed(c)
	} else if c.part == nstatID {
		delete(p.m.nstatWatchers, s)
	}
	s.closePair(p) // wake a reader on the last close (soo_drain)
}

func (c *kernControl) bind(p *Process, s *socket, a []uint64) int64 {
	if err := p.controlSetup(s, a, true); err != 0 {
		return err
	}
	// None of the registered controllers supplies a bind callback.
	// ctl_bind returns EINVAL without undoing ctl_setup_kctl.
	return -eINVAL
}

func (c *kernControl) connected() bool { return c.unit != 0 && !c.boundOnly }

func (c *kernControl) listen(*Process, *socket, []uint64) int64 {
	if c.connected() {
		return -eINVAL
	}
	return -eOPNOTSUPP
}

func (c *kernControl) connect(p *Process, f *socketFD, a []uint64) int64 {
	return p.controlConnect(f.sock, a)
}

func (*kernControl) accept(*Process, *socketFD, []uint64) int64 { return -eINVAL }

func (c *kernControl) send(p *Process, f *socketFD, data []byte, flags uint64, _ bool) int64 {
	return p.controlSend(f, data, flags)
}

// ctl_send discards the destination and control mbuf after sendit has
// copied them in. A connected socket always sends to its own controller.
func (c *kernControl) sendmsg(p *Process, f *socketFD, h messageHeader, a []uint64) int64 {
	if a[2]&messageSkipFilter != 0 {
		return -ePERM
	}
	if err := streamDestination(p, h.name, h.nameSize); err != 0 {
		return err
	}
	if h.beside != 0 {
		if h.room < besideHeader || besideHeader+2*(uint64(h.room)-besideHeader) > 2048 {
			return -eINVAL
		}
		if !p.readableAll(h.beside, uint64(h.room)) {
			return -eFAULT
		}
	}
	var size uint64
	for _, part := range p.stretches(h) {
		if part.size > 1<<63-1-size {
			return -eINVAL
		}
		size += part.size
	}
	if err := c.sendCheck(a[2], size); err != 0 {
		return err
	}
	return p.controlSend(f, p.readMessage(h), a[2])
}

func (c *kernControl) sendto(p *Process, f *socketFD, a []uint64) int64 {
	if a[3]&messageSkipFilter != 0 {
		return -ePERM
	}
	if err := streamDestination(p, a[4], uint32(a[5])); err != 0 {
		return err
	}
	if err := c.sendCheck(a[3], a[2]); err != 0 {
		return err
	}
	return p.controlSend(f, p.read(a[1], a[2]), a[3])
}

func (c *kernControl) trySend(p *Process, op *pipeOp) (int64, bool) {
	p.controlStops(op.f.(*socketFD).sock, "a send that waited", nil)
	return -eNOSYS, true
}

func (c *kernControl) receive(p *Process, f *socketFD, op *pipeOp) int64 {
	return p.controlReceive(f, op)
}

func (*kernControl) recvfrom(p *Process, f *socketFD, a []uint64) int64 {
	if a[5] != 0 {
		p.u32(a[5]) // recvfrom copies in the address length before receiving
	}
	return recvfromWithAddr(p, f, a)
}

// netsrc, network statistics and network agents use CTL_DATA_EOR. As
// measured with netsrc, a whole record carries MSG_EOR, a partial one
// MSG_TRUNC instead, and there is neither a source address nor ancillary data.
func (c *kernControl) tryReceive(p *Process, op *pipeOp) (int64, bool) {
	s := op.f.(*socketFD).sock
	if s.gone {
		return -eBADF, true
	}
	if len(c.answers) == 0 {
		if !s.cantReceive && op.room != 0 {
			return 0, false
		}
	} else {
		answer := c.answers[0]
		n := min(uint64(len(answer)), op.room)
		p.put(op, answer[:n])
		op.done = int64(n)
		if n < uint64(len(answer)) {
			op.marks |= messageShort
		} else {
			op.marks |= 0x8 // MSG_EOR
		}
		if op.flags&messagePeek == 0 {
			c.answers = c.answers[1:]
			p.socketChanged(s)
		}
	}
	if op.address != 0 && op.length != 0 {
		p.write(op.length, le32(0))
	}
	return p.received(op), true
}

func (c *kernControl) shutdown(p *Process, s *socket, a []uint64) int64 {
	// soshutdownlock_final first flushes the read side, then calls the
	// protocol's write shutdown, unsupported on control sockets.
	how := uint32(a[1])
	if how > 2 {
		return -eINVAL
	}
	if !c.connected() {
		return -eNOTCONN
	}
	if how != 1 {
		if s.cantReceive {
			return -eNOTCONN
		}
		s.cantReceive = true
		c.answers, c.holds, c.receiveTime = nil, 0, 0 // sorflush
		p.socketChanged(s)
	}
	if how != 0 {
		return -eOPNOTSUPP
	}
	return 0
}

func (c *kernControl) getsockopt(p *Process, f *socketFD, a []uint64) int64 {
	if a[1] != levelSocket {
		if a[1] != protocolControl || c.unit == 0 {
			return -eINVAL
		}
		if c.part != agentsID {
			return -eNOTSUP
		}
		// limit(unmeasured): XNU netagent_ctl_getopt and netagent_ctl_setopt reject a nil session after bind without connect.
		if c.boundOnly {
			return -eINVAL
		}
		return p.agentsGetOption(c, a)
	}
	if a[2] == 2 { // SO_ACCEPTCONN
		return -eNOPROTOOPT
	}
	if a[2] == optionReceiveTime {
		p.writeSockOptBytes(a, le64(uint64(c.receiveTime/time.Second), uint64(c.receiveTime%time.Second/time.Microsecond)))
		return 0
	}
	said, measured := p.controlOption(f.sock, a)
	if a[2] == optionNoSignal {
		said, measured = uint32(truth(f.noSigpipe)), true
	}
	if !measured {
		p.controlStops(f.sock, "getsockopt of an option", a)
		return -eNOSYS
	}
	return p.writeSockOptU32(a, said)
}

func (c *kernControl) setsockopt(p *Process, f *socketFD, a []uint64) int64 {
	switch {
	case a[1] == levelSocket && a[2] == optionReceiveTime:
		if a[4] < 16 {
			return -eINVAL
		}
		tv := p.read(a[3], 16)
		sec, usec := int64(le.Uint64(tv)), int32(le.Uint32(tv[8:]))
		if sec < 0 || usec < 0 || usec >= 1000000 {
			return -eDOM
		}
		if sec > (1<<63-1-int64(usec)*1000)/1e9 {
			p.controlStops(f.sock, "a receive timeout beyond the clock's range", a)
			return -eNOSYS
		}
		c.receiveTime = time.Duration(sec)*time.Second + time.Duration(usec)*time.Microsecond
		return 0
	case a[1] == levelSocket && a[2] == optionReceiveSize && a[4] == 4 && p.u32(a[3]) >= 300 && p.u32(a[3]) <= 1<<20: // kept as it is given, as measured from 300 to 1 MB
		c.holds = p.u32(a[3])
		return 0
	case a[1] == levelSocket && a[2] == optionNoSignal && a[4] == 4: // as measured
		f.noSigpipe = p.u32(a[3]) != 0
		return 0
	case c.part == agentsID && a[1] == protocolControl:
		if c.boundOnly {
			return -eINVAL
		}
		return p.agentsSetOption(c, a)
	case a[1] == protocolControl && c.unit != 0:
		return -eNOTSUP
	case a[1] != levelSocket:
		return -eINVAL
	}
	p.controlStops(f.sock, "setsockopt", a)
	return -eNOSYS
}

func (*kernControl) getsockname(p *Process, _ *socket, a []uint64) int64 {
	p.u32(a[2])
	return -eOPNOTSUPP
}
func (c *kernControl) getpeername(p *Process, s *socket, a []uint64) int64 {
	return p.controlPeer(s, a)
}
func (c *kernControl) ioctl(p *Process, f *socketFD, a []uint64) int64 {
	return p.controlIoctl(f, a)
}
func (c *kernControl) stat(p *Process, _ *socketFD) []byte { return p.controlStat(c) }
func (c *kernControl) ready(s *socket, sending bool) bool {
	if sending {
		return c.connected()
	}
	return c.unit == 0 || len(c.answers) > 0 || s.cantReceive
}

func (p *Process) controlSocket() int64 {
	if p.full() {
		return -eMFILE
	}
	p.m.pipes++
	const readWrite = 2 // O_RDWR
	return int64(p.newFD(newSocketFD(&socket{proto: &kernControl{}, pair: &socketPair{id: p.m.pipes}}, readWrite)))
}

// controlStops stops the run for something asked of a control socket that was not measured.
func (p *Process) controlStops(s *socket, what string, a []uint64) bool {
	p.unimplemented(what+" of a control socket (PF_SYSTEM, SYSPROTO_CONTROL), which was not measured", a)
	return true
}

// controlIoctl is ioctl: the number of the part that has a name (CTLIOCGINFO), ENOENT of a
// name there is not, as measured.
func (p *Process) controlIoctl(f *socketFD, a []uint64) int64 {
	if uint32(a[1]) == ioctlAvailable { // all that waits, as measured
		p.write(a[2], le32(uint32(f.sock.proto.(*kernControl).waiting())))
		return 0
	}
	if uint32(a[1]) == ioctlNonblocking {
		f.setNonblock(p, a[2])
		return 0
	}
	if n := uint32(a[1]); n == ioctlDeviceKind || n == ioctlGetTerm || n == ioctlGetSize { // as measured
		return -eNOTSUP
	}
	if uint32(a[1]) != ioctlControlID {
		p.controlStops(f.sock, "an ioctl", a)
		return -eNOSYS
	}
	name := p.read(a[2]+4, 96)
	ended := bytes.IndexByte(name, 0)
	switch {
	case ended <= 0: // no name, or one with no end: as measured
		return -eINVAL
	case string(name[:ended]) == netsrcName:
	case string(name[:ended]) == nstatName:
		p.write(a[2], le32(nstatID))
		return 0
	case string(name[:ended]) == agentsName:
		p.write(a[2], le32(agentsID))
		return 0
	case strings.HasPrefix(string(name[:ended]), "com.apple."):
		// A Mac has other parts with such names (the network's statistics, tunnels, content
		// filters and more), which are not here.
		p.controlStops(f.sock, "the number of the part "+string(name[:ended]), a)
		return -eNOSYS
	default:
		return -eNOENT
	}
	p.write(a[2], le32(netsrcID))
	return 0
}

// ctl_setup_kctl selects by ID and unit, ignoring the family and system
// fields. The generic socket layer copies the address first (ctlops.c).
func (p *Process) controlSetup(s *socket, a []uint64, bind bool) int64 {
	c := s.proto.(*kernControl)
	size := uint32(a[2])
	if a[1] == 0 {
		if bind {
			return -eDESTADDRREQ
		}
		return -eINVAL
	}
	if err := streamDestination(p, a[1], size); err != 0 {
		return err
	}
	to := p.read(a[1], uint64(size))
	if !bind && c.connected() {
		return -eISCONN
	}
	if c.unit != 0 {
		return 0
	}
	if size != 32 {
		return -eINVAL
	}
	id, unit := le.Uint32(to[4:]), le.Uint32(to[8:])
	switch id {
	case netsrcID, nstatID:
	case agentsID:
		if p.uid != 0 {
			return -ePERM
		}
	default:
		if id != 0 && id < 1000 {
			p.controlStops(s, fmt.Sprintf("a request for the part numbered %d", id), a)
			return -eNOSYS
		}
		return -eNOENT
	}
	if unit == 0 {
		// limit(unmeasured): ctl_setup_kctl stops the automatic search at ctl_maxunit (65536).
		for unit = 1; unit < 65536 && p.m.controlUnits[[2]uint32{id, unit}]; unit++ {
		}
		if unit == 65536 {
			return -eBUSY
		}
	} else if p.m.controlUnits[[2]uint32{id, unit}] {
		return -eBUSY
	}
	c.part, c.unit, c.holds, c.boundOnly = id, unit, 8192, bind
	p.m.reserveControlUnit(c)
	return 0
}

func (m *Machine) reserveControlUnit(c *kernControl) {
	if m.controlUnits == nil {
		m.controlUnits = make(map[[2]uint32]bool)
	}
	m.controlUnits[[2]uint32{c.part, c.unit}] = true
}

func (p *Process) controlConnect(s *socket, a []uint64) int64 {
	if err := p.controlSetup(s, a, false); err != 0 {
		return err
	}
	c := s.proto.(*kernControl)
	c.boundOnly = false
	if c.part == agentsID {
		c.agentSocket = s
		p.m.agentSessions = append(p.m.agentSessions, c)
	}
	p.socketChanged(s)
	return 0
}

func (c *kernControl) sendCheck(flags, size uint64) int64 {
	switch {
	case flags&messageSkipFilter != 0:
		return -ePERM
	case flags&messageOOB != 0:
		return -eOPNOTSUPP
	case !c.connected():
		return -eNOTCONN
	case c.part != agentsID && size > 2048:
		return -eMSGSIZE
	}
	return 0
}

// controlSend is a request: of com.apple.netsrc, {a version, an interface, a destination}
// in the first 36 bytes, answered at once with where it would be reached from and what is known of the
// way. As measured: ENOTCONN before the socket is connected; EINVAL of fewer bytes, of a
// version that is not 1 or 2, of a family that is not the Internet's, and of no address; the
// destinations of this machine (127.0.0.0/8 and ::1) are reached from 127.0.0.1 and ::1, on
// the interface 1, directly, with the label and the precedence a Mac gives each, and with how
// often a connection there was tried and made (two for each made, as measured) and the least
// time one took, which is 0 until one was made and 32 after, on the two machines measured.
// Any other destination is, in a run that was not given the network, as of a Mac with no
// interface but the loopback, as measured on macOS 27.2 with its addresses taken away (and on
// 27.2.1 for the newer domain): there is no way there, which the first version says as
// EHOSTUNREACH and the second as an answer from nowhere by no interface, with the destination's
// label and precedence; 224.0.0.0 to 239.255.255.255 is reached by the loopback. In a run that
// was given the network (see outbound.go) it stops: from which of the host's addresses it
// would be reached is not built.
func (p *Process) controlSend(f *socketFD, data []byte, flags uint64) int64 {
	c := f.sock.proto.(*kernControl)
	if err := c.sendCheck(flags, uint64(len(data))); err != 0 {
		return err
	}
	switch {
	case c.part == nstatID:
		return p.nstatSend(f, data)
	case c.part == agentsID:
		kind := -1
		if len(data) > 0 {
			kind = int(data[0])
		}
		p.controlStops(f.sock, fmt.Sprintf("the request %d of %d bytes to the network's agents", kind, len(data)), nil)
		return -eNOSYS
	case len(data) < 36:
		return -eINVAL
	}
	version, scope, family := le.Uint32(data), le.Uint32(data[4:]), data[9]
	var from []byte
	var label, precedence uint16
	var tried, made, least uint32
	switch {
	case version == 0 || version > 2:
		return -eINVAL
	case scope > 1:
		p.controlStops(f.sock, fmt.Sprintf("a request for the interface %d", scope), nil)
		return -eNOSYS
	case family == domainInternet && (data[8] < 16 || [4]byte(data[12:16]) == [4]byte{}), family == 30 && (data[8] < 28 || [16]byte(data[16:32]) == [16]byte{}): // an address shorter than its kind is, or no address: as measured
		return -eINVAL
	case family == domainInternet && data[8] >= 16 && data[12] == 127:
		from = append([]byte{16, domainInternet, 0, 0, 127, 0, 0, 1}, make([]byte, 20)...)
		label, precedence = 4, 35
		if [4]byte(data[12:16]) == [4]byte{127, 0, 0, 1} {
			if tried, made = p.m.tcpTried, p.m.tcpMade; made > 0 {
				least = 32
			}
		}
	case family == 30 && data[8] >= 28 && [16]byte(data[16:32]) == [16]byte{15: 1}: // AF_INET6, ::1
		from = make([]byte, 28)
		from[0], from[1], from[23] = 28, 30, 1
		label, precedence = 0, 50
		if tried, made = p.m.tcpTried6, p.m.tcpMade6; made > 0 {
			least = 32
		}
	case family != domainInternet && family != 30:
		return -eINVAL
	case scope != 0:
		p.controlStops(f.sock, "a request about a destination that is not this machine's by an interface: from which address it would be reached is the host's to say, which is not built", nil)
		return -eNOSYS
	case p.m.cfg.Network:
		var dst []byte
		if family == domainInternet {
			dst = data[12:16]
		} else {
			dst = data[16:32]
		}
		if src := hostSourceIP(family, dst); src != nil {
			if family == domainInternet {
				from = append([]byte{16, domainInternet, 0, 0, src[0], src[1], src[2], src[3]}, make([]byte, 20)...)
				label, precedence = 4, 35
			} else {
				from = make([]byte, 28)
				from[0], from[1] = 28, 30
				copy(from[8:24], src)
				label, precedence = 1, 40
			}
			break
		}
		if version == 1 {
			return -eHOSTUNREACH
		}
		answer := make([]byte, 28+16)
		toLabel, toPrecedence := uint16(4), uint16(35)
		if family == 30 {
			answer[0], answer[1] = 28, 30
			toLabel, toPrecedence = 1, 40
			answer = append(answer, le16(3, 1, toLabel, toPrecedence, 0, 0)...)
		} else {
			answer = append(answer, le16(0, 0, toLabel, toPrecedence, 0, 0)...)
		}
		if waiting := c.waiting(); waiting+len(answer) > int(c.holds) {
			return -eNOBUFS
		}
		c.answers = append(c.answers, answer)
		p.socketChanged(f.sock)
		return int64(len(data))
	case family == domainInternet && data[12] >= 224 && data[12] < 240: // to many: by the loopback, as measured of 224.0.0.251
		from = append([]byte{16, domainInternet, 0, 0, 127, 0, 0, 1}, make([]byte, 20)...)
		label, precedence = 4, 35
	case version == 1: // there is no way there
		return -eHOSTUNREACH
	default:
		// From nowhere, by no interface, with nothing known of the way: and the label and the
		// precedence of the destination, which are the kernel's table's (RFC 6724, as
		// measured of each row), with those of no address for where it would be from.
		answer := make([]byte, 28+16)
		toLabel, toPrecedence := uint16(4), uint16(35)
		if family == 30 {
			answer[0], answer[1] = 28, 30
			at := [16]byte(data[16:32])
			switch {
			case [12]byte(at[:12]) == [12]byte{10: 0xFF, 11: 0xFF}:
			case at[0] == 0x20 && at[1] == 0x02:
				toLabel, toPrecedence = 2, 30
			case [4]byte(at[:4]) == [4]byte{0x20, 0x01, 0, 0}:
				toLabel, toPrecedence = 5, 5
			case at[0]&0xFE == 0xFC:
				toLabel, toPrecedence = 13, 3
			case at[0] == 0xFE && at[1]&0xC0 == 0xC0:
				toLabel, toPrecedence = 11, 1
			case at[0] == 0x3F && at[1] == 0xFE:
				toLabel, toPrecedence = 12, 1
			case [12]byte(at[:12]) == [12]byte{}:
				toLabel, toPrecedence = 3, 1
			default:
				toLabel, toPrecedence = 1, 40
			}
			answer = append(answer, le16(3, 1, toLabel, toPrecedence, 0, 0)...)
		} else {
			answer = append(answer, le16(0, 0, toLabel, toPrecedence, 0, 0)...)
		}
		if waiting := c.waiting(); waiting+len(answer) > int(c.holds) {
			return -eNOBUFS
		}
		c.answers = append(c.answers, answer)
		p.socketChanged(f.sock)
		return int64(len(data))
	}
	const reached = 0x60 // NETSRC_FLAG_ROUTEABLE | NETSRC_FLAG_DIRECT
	answer := from
	if version == 2 {
		answer = append(answer, le32(least, tried, made, reached)...)
		answer = append(answer, le16(label, precedence, label, precedence, 1, 0)...)
	} else {
		answer = append(answer, le16(0, label, precedence, label, precedence, 0)...)
	}
	if waiting := c.waiting(); waiting+len(answer) > int(c.holds) { // no room for the answer: as measured
		return -eNOBUFS
	}
	c.answers = append(c.answers, answer)
	p.socketChanged(f.sock)
	return int64(len(data))
}

// controlReceive is the next answer. With none there a socket that does not wait is EAGAIN,
// as measured. An agent may wait for another process to trigger it.
func (p *Process) controlReceive(f *socketFD, op *pipeOp) int64 {
	c := f.sock.proto.(*kernControl)
	for _, part := range op.into {
		op.room += part.size
	}
	switch {
	case op.flags&messageOOB != 0:
		return -eOPNOTSUPP
	case !c.connected():
		return -eNOTCONN
	}
	if n, done := c.tryReceive(p, op); done {
		return n
	}
	if f.flags&flagNonblock != 0 || op.flags&(messageDontWait|messageNBIO) != 0 {
		return -eAGAIN
	}
	waiter := p.current
	waiter.pipeOp = op
	var deadline time.Time
	if c.receiveTime != 0 {
		deadline = p.m.clock.now().Add(c.receiveTime)
		op.timed = waiter
	}
	p.wait(waitPipe, f.sock.pair.id, deadline, result{})
	if !deadline.IsZero() {
		waiter.expired = func() result {
			waiter.pipeOp = nil
			return result{x0: eAGAIN, carry: true}
		}
	}
	return 0
}

// waiting is how many bytes of answers wait to be received.
func (c *kernControl) waiting() int {
	n := 0
	for _, answer := range c.answers {
		n += len(answer)
	}
	return n
}

// controlOption is getsockopt, of what was measured: its kind, how much it holds of what it
// has not received and of what it sends (nothing before it is connected), and how long the
// answer is that waits first.
func (p *Process) controlOption(s *socket, a []uint64) (uint32, bool) {
	c := s.proto.(*kernControl)
	switch {
	case a[1] != levelSocket:
	case a[2] == optionType:
		return socketDatagram, true
	case a[2] == optionError || a[2] == optionToSend:
		return 0, true
	case a[2] == optionReceiveLeast:
		return uint32(truth(c.unit != 0 && !s.cantReceive)), true
	case a[2] == optionReceiveSize:
		return c.holds, true
	case a[2] == optionSendSize || a[2] == optionSendLeast:
		return 2048 * uint32(truth(c.unit != 0)), true
	case a[2] == optionToRead:
		if len(c.answers) == 0 {
			return 0, true
		}
		return uint32(len(c.answers[0])), true
	}
	return 0, false
}

// controlStat is the struct stat64 of a control socket, as measured: a socket read and written
// by all, as long as the answers that wait, and once connected with blocks of 2048.
func (p *Process) controlStat(c *kernControl) []byte {
	b := make([]byte, 144)
	le.PutUint16(b[4:], 0o140666)
	le.PutUint32(b[16:], p.uid)
	le.PutUint32(b[20:], p.gid)
	le.PutUint64(b[96:], uint64(c.waiting()))
	le.PutUint32(b[112:], 2048*uint32(truth(c.unit != 0)))
	return b
}

// filtered is what a kqueue's two filters say, as measured: of one that is not connected
// that it can be read, with nothing to read, and not that it can be written; of a connected
// one how much waits to be read, and that 2048 can be written. Of more than one answer
// waiting it is all of them, from the source and not measured.
func (c *kernControl) filtered(s *socket, filter int16, _ int64) (data int64, ended bool, least int64, applies bool) {
	switch {
	case c.boundOnly:
		return 0, false, 1, true
	case c.unit == 0 && filter == filterRead:
		return 0, false, 0, true
	case c.unit == 0:
		return 0, false, 1, true
	case filter == filterRead:
		return int64(c.waiting()), s.cantReceive, 1, true
	}
	return 2048, false, 1, true
}

// controlPeer is getpeername: the part and which of its connections, in 32 bytes, as measured.
func (p *Process) controlPeer(s *socket, a []uint64) int64 {
	c := s.proto.(*kernControl)
	if !c.connected() {
		return -eNOTCONN
	}
	name := append([]byte{32, domainSystem}, le16(2)...)
	name = append(name, le32(c.part, c.unit, 0, 0, 0, 0, 0)...)
	return p.socketName(a, name)
}
