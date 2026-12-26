package emulator

// Messages over a socket (sendmsg, recvmsg): what is sent from several places and received
// into several, and the descriptors a program sends beside the bytes for another to have
// (SCM_RIGHTS). As measured on macOS 27.2.1 (tests/kernel/sockets/passfd.c) and as the kernel's source has
// it (unp_internalize and unp_externalize in bsd/kern/uipc_usrreq.c, soreceive in
// uipc_socket.c): a descriptor sent is one more for the same open file, held by the socket
// until it is received; whoever receives the first bytes of its message is given all of them
// as new descriptors, the lowest free, whether there is room to be told their numbers or not;
// with room for part of that, as much as fits is told and the message is marked as cut short;
// with none asked for, or by recv or read, nothing is told and the descriptors are open all
// the same. What is sent and never received goes when the socket does.

// rights are the descriptors sent with a message, and where in what waits to be received that
// message starts.
type rights struct {
	at    int
	files []fd
	size  int // the room it takes in the socket until it is received
}

const (
	messageCut   = 0x20 // MSG_CTRUNC: not all that came beside the bytes was told
	rightsKind   = 1    // SCM_RIGHTS
	besideHeader = 12   // a struct cmsghdr: its length, its level and its kind
	eMSGSIZE     = 40
)

// messageHeader is a struct msghdr as a program gives it.
type messageHeader struct {
	name, parts, beside   uint64
	nameSize, count, room uint32
}

func (p *Process) messageHeader(addr uint64) messageHeader {
	b := p.read(addr, 48)
	return messageHeader{name: le.Uint64(b), nameSize: le.Uint32(b[8:]), parts: le.Uint64(b[16:]), count: le.Uint32(b[24:]), beside: le.Uint64(b[32:]), room: le.Uint32(b[40:])}
}

// stretches are the places a message's bytes are sent from or received to.
func (p *Process) stretches(h messageHeader) []stretch {
	var out []stretch
	for i := uint64(0); i < uint64(h.count); i++ {
		out = append(out, stretch{p.u64(h.parts + 16*i), p.u64(h.parts + 16*i + 8)})
	}
	return out
}

// readMessage gathers the byte payload described by h's iovecs.
func (p *Process) readMessage(h messageHeader) []byte {
	var data []byte
	for _, part := range p.stretches(h) {
		data = append(data, p.read(part.addr, part.size)...)
	}
	return data
}

// sysSendmsg is sendmsg(socket, message, how). As measured: a message with no places for
// bytes is EMSGSIZE whatever else it has; what is beside the bytes has to be one lot of
// descriptors at the socket's level and as long as it is said to be (EINVAL), and each
// descriptor open (EBADF). From the source: the places are counted before the socket is looked
// at, what is beside is looked at after the socket is found able to send, a kqueue is not to be
// sent (EINVAL), nor more than 254 descriptors.
// See rightsedge.c for empty records, peeking and descriptor exhaustion.
func sysSendmsg(p *Process, a []uint64) int64 {
	h := p.messageHeader(a[1])
	if int32(h.count) <= 0 || h.count > 1024 {
		return -eMSGSIZE
	}
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	return f.sock.proto.sendmsg(p, f, h, a)
}

// sysRecvmsg is recvmsg(socket, message, how): the bytes into the message's places, and what
// came beside them where the message says, with how much of it and whether it was cut short.
// Nobody is named as whom it is from, the socket being connected.
func sysRecvmsg(p *Process, a []uint64) int64 {
	h := p.messageHeader(a[1])
	if int32(h.count) <= 0 || h.count > 1024 { // counted before the socket is looked at, as measured
		return -eMSGSIZE
	}
	f, errno := p.socketOf(a[0])
	if errno != 0 {
		return errno
	}
	return p.socketReceiveInto(f, &pipeOp{f: f, into: p.stretches(h), flags: a[2], message: a[1]})
}

// sendRights follows sockargs and unp_internalize. The mbuf needs room
// for a fileglob pointer in place of every 32-bit descriptor, but the
// length charged to the socket is still the original control length.
func (p *Process) sendRights(h messageHeader, a []uint64) (*rights, int64) {
	b, errno := p.copyControl(h)
	if errno != 0 {
		return nil, errno
	}
	return p.internalizeRights(b, a)
}

// sockargs copies the control bytes before sosend can wait. unp_internalize
// resolves the descriptor numbers only when the protocol gets the record.
func (p *Process) copyControl(h messageHeader) ([]byte, int64) {
	if h.beside == 0 {
		return nil, 0
	}
	if h.room < besideHeader || h.room > besideHeader+(clusterSize-besideHeader)/2 {
		return nil, -eINVAL
	}
	return p.read(h.beside, uint64(h.room)), 0
}

func (p *Process) internalizeRights(b []byte, a []uint64) (*rights, int64) {
	if len(b) == 0 {
		return nil, 0
	}
	if le.Uint32(b) != uint32(len(b)) || le.Uint32(b[4:]) != levelSocket || le.Uint32(b[8:]) != rightsKind {
		return nil, -eINVAL
	}
	files := make([]fd, (len(b)-besideHeader)/4)
	for i := range files {
		n := uint64(le.Uint32(b[besideHeader+4*i:]))
		files[i] = p.fds[n]
		switch files[i].(type) {
		case nil:
			return nil, -eBADF
		case *userKqueue, *semFD, *fseWatcher:
			return nil, -eINVAL // fg_sendable in kern_descrip.c
		}
		if fdConfined(files[i]) {
			return nil, -eINVAL
		}
		// limit(unmeasured): XNU permits DTYPE_NETPOLICY for both NECP sessions and clients. Only client transfers were measured.
		const guardSocketIPC = 1 << 2
		if p.guards[n]&guardSocketIPC != 0 {
			p.unimplemented("SCM_RIGHTS guard exception for GUARD_SOCKET_IPC", a)
			return nil, -eNOSYS
		}
	}
	for i, file := range files {
		dup, err := duplicateFD(file)
		if err != nil {
			for _, held := range files[:i] {
				p.dropFD(held)
			}
			return nil, hostErrno(err)
		}
		files[i] = dup
	}
	return &rights{files: files, size: len(b)}, 0
}

func (r *rights) discard(p *Process) {
	for _, file := range r.files {
		p.dropFD(file)
	}
}

// XNU sopeek_scm_rights zeroes all descriptor slots in the copy. Only a
// consuming receive externalizes the record and installs new descriptors.
func (p *Process) takeRights(op *pipeOp, with *rights) int64 {
	count := len(with.files)
	op.beside = le32(uint32(besideHeader+4*count), levelSocket, rightsKind)
	if op.flags&messagePeek != 0 {
		op.beside = append(op.beside, make([]byte, 4*count)...)
		return 0
	}
	// unp_externalize reserves the whole batch before installing anything.
	// fdt_available_locked includes slots above a recently lowered limit,
	// but fdalloc cannot allocate them (EMFILE instead of EMSGSIZE).
	next := uint64(0)
	limit := p.fdLimit()
	for range count {
		next = p.allocFD(next) + 1
	}
	if next > limit {
		with.discard(p)
		if p.fdRoom == fdRoomUnknown {
			p.unimplemented("descriptor table size missing from an older snapshot", nil)
			return -eNOSYS
		}
		if next > uint64(p.fdRoom) {
			return -eMSGSIZE
		}
		return -eMFILE
	}
	for _, file := range with.files {
		op.beside = append(op.beside, le32(uint32(p.newFD(file)))...)
	}
	return 0
}

// received ends a receive: a recvmsg is told in its message how the receive was asked for and
// whether what came beside the bytes was cut short, how much of that there was where there is
// a place for it, and that nobody is named where there is a place for a name, as measured.
func (p *Process) received(op *pipeOp) int64 {
	if op.message == 0 {
		// Stream recvfrom has no sender address. recvit copies out
		// its zero length after consuming data, including on EOF.
		if op.address != 0 && op.length != 0 {
			s := op.f.(*socketFD).sock
			if s.local() != nil || s.tcpProto() != nil {
				p.write(op.length, le32(0))
			}
		}
		return op.done
	}
	h := p.messageHeader(op.message)
	marks := uint32(op.flags) | op.marks
	if h.beside != 0 {
		fits := min(len(op.beside), int(h.room))
		if fits > 0 {
			p.write(h.beside, op.beside[:fits])
		}
		if fits < len(op.beside) && h.room != 0 {
			marks |= messageCut
		}
		p.write(op.message+40, le32(uint32(fits)))
	}
	if h.name != 0 {
		var from []byte
		if op.named { // of a datagram: whom it was from, as much as there is room for
			from = address(op.from) // how long all of it is is said, as measured of recvfrom
			p.write(h.name, from[:min(len(from), int(h.nameSize))])
		}
		p.write(op.message+8, le32(uint32(len(from))))
	}
	p.write(op.message+44, le32(marks))
	return op.done
}
