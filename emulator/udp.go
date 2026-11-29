package emulator

// A datagram socket of the Internet (UDP), of the older domain or the newer, as it is made:
// with no name and connected to nobody. That much was measured, and is what a program has
// that makes one to see whether the machine has the domain at all, as curl does. To give it a
// name, to connect it, to send from it or to wait at it stops: there is no UDP yet.

type udp struct {
	six bool // of the newer Internet domain (AF_INET6)
}

// What a fresh one says it holds, as measured.
const (
	udpSends = 9216   // of what it sends
	udpTakes = 786896 // and of what it has not received
)

// udpSocket is socket(AF_INET or AF_INET6, SOCK_DGRAM, a protocol). As measured of one who is
// not root: no protocol and UDP's (17) make one; a protocol that is no datagram's is
// EPROTOTYPE, and one there is not EPROTONOSUPPORT. The older domain's ICMP (1) and the newer's
// (58) make one on a Mac, by which ping asks without being root, and stop here.
func (p *Process) udpSocket(six bool, a []uint64) int64 {
	protocol := a[2] & 0xFFFFFFFF
	wrong := []uint64{2, 4, 6, 41, 47, 50, 51, 255}
	if six {
		wrong = []uint64{4, 6, 41, 43, 44, 50, 51, 60, 255}
	}
	switch {
	case protocol == 0 || protocol == 17:
	case protocol == 1 && !six, protocol == 58 && six:
		p.unimplemented("a datagram socket of the Internet for ICMP", a)
		return -eNOSYS
	case containsU64(wrong, protocol):
		return -ePROTOTYPE
	default: // every other of some eighty that were asked, among them -1, 256 and 65553
		return -ePROTONOSUPPORT
	}
	if p.full() {
		return -eMFILE
	}
	p.m.pipes++
	const readWrite = 2 // O_RDWR
	return int64(p.newFD(&fd{kind: socketFD, sock: &socket{pair: &socketPair{id: p.m.pipes}, udp: &udp{six: six}}, flags: readWrite, refs: 1}))
}

func containsU64(list []uint64, v uint64) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// udpStops stops the run for what was asked of one and not measured.
func (p *Process) udpStops(s *socket, what string, a []uint64) bool {
	if s.udp == nil {
		return false
	}
	p.unimplemented(what+" of a datagram socket of the Internet (UDP): only one that is made, asked about and closed is there", a)
	return true
}

// udpName is the name of one that has none: the family and nothing else, as measured.
func (u *udp) name() []byte {
	if u.six {
		return append([]byte{28, domainSix}, make([]byte, 26)...)
	}
	return append([]byte{16, domainInternet}, make([]byte, 14)...)
}

// udpIoctl is ioctl, as measured: nothing waits (FIONREAD), whether it waits is set (FIONBIO),
// and what is asked of a terminal or a device is ENXIO.
func (p *Process) udpIoctl(f *fd, a []uint64) int64 {
	switch uint32(a[1]) {
	case ioctlAvailable:
		p.write(a[2], le32(0))
		return 0
	case ioctlNonblocking:
		f.flags &^= flagNonblock
		if p.u32(a[2]) != 0 {
			f.flags |= flagNonblock
		}
		return 0
	case ioctlDeviceKind, ioctlGetTerm, ioctlGetSize:
		return -eNXIO
	}
	p.udpStops(f.sock, "an ioctl", a)
	return -eNOSYS
}

// udpReceive is a receive: nothing can have come to one with no name, so one that does not
// wait is EAGAIN, as measured, and one that waits would wait for good. With room for nothing
// it is 0, waiting or not.
func (p *Process) udpReceive(f *fd, op *pipeOp) int64 {
	room := uint64(0)
	for _, part := range op.into {
		room += part.size
	}
	switch {
	case op.flags&^messageDontWait != 0 || op.message != 0 || op.address != 0:
		p.udpStops(f.sock, "a receive with flags, or as a message, or asking from whom", nil)
		return -eNOSYS
	case room == 0:
		return 0
	case f.flags&flagNonblock != 0 || op.flags&messageDontWait != 0:
		return -eAGAIN
	}
	p.udpStops(f.sock, "a receive that waits", nil)
	return -eNOSYS
}

// udpStat is the struct stat64, as measured: a socket read and written by all, with blocks of
// what it sends.
func (p *Process) udpStat() []byte {
	b := make([]byte, 144)
	le.PutUint16(b[4:], 0o140666)
	le.PutUint32(b[16:], p.uid)
	le.PutUint32(b[20:], p.gid)
	le.PutUint32(b[112:], udpSends)
	return b
}

// udpOption is getsockopt, as measured of a fresh one; measured says the option is one of
// those.
func (p *Process) udpOption(f *fd, a []uint64) (said []byte, errno int64, measured bool) {
	u := f.sock.udp
	switch {
	case a[1] == levelSocket:
		switch a[2] {
		case optionType:
			return le32(socketDatagram), 0, true
		case optionSendSize:
			return le32(udpSends), 0, true
		case optionReceiveSize:
			return le32(udpTakes), 0, true
		case optionNoSignal:
			return le32(uint32(truth(f.noSigpipe))), 0, true
		case optionError, optionToRead, optionToSend, optionReuse, optionShare, 0x20, optionAlive: // 0x20 is SO_BROADCAST
			return le32(0), 0, true
		case 2: // SO_ACCEPTCONN
			return nil, -eNOPROTOOPT, true
		case optionLinger:
			return make([]byte, 8), 0, true
		case optionSendTime, optionReceiveTime:
			return make([]byte, 16), 0, true
		}
	case a[1] == levelSix && a[2] == optionOnlySix && u.six:
		return le32(0), 0, true
	case a[1] == levelSix && a[2] == optionOnlySix, a[1] == 0 && (a[2] == 3 || a[2] == 4) && u.six, a[1] == levelTCP && a[2] == 1:
		return nil, -eINVAL, true
	case a[1] == 0 && a[2] == 3: // IP_TOS
		return le32(0), 0, true
	case a[1] == 0 && a[2] == 4: // IP_TTL
		return le32(64), 0, true
	}
	return nil, 0, false
}
