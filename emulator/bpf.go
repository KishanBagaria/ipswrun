package emulator

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The Berkeley packet filter's devices, /dev/bpf0 and on, root's, by which a program reads the
// frames an interface sends and receives that a filter of its own lets through, and sends frames
// of its own: IPConfiguration does DHCP and ARP by them. A device is opened by one at a time
// (EBUSY), bound to an interface (BIOCSETIF), given a filter (BIOCSETF), and read whole: what it
// caught, each frame after a header (struct bpf_hdr: when, how much of it was kept and how long
// it was, how long the header is), as the two buffers of the kernel's have it, the one being
// read and the one being filled. Opening the last one makes another.
//
// As xnu's bsd/net/bpf.c and bpf_filter.c have it, and as measured on a feth pair in a virtual Mac
// of macOS 27.2 (as root): the four nodes and their owner, mode and numbers; that opening one
// in use is EBUSY; the buffer's size, its least and most, and that it cannot change once bound;
// the errors of a device not bound and of a read of the wrong size; the version; the link type;
// the flags' first values; a read that times out; what is read of two frames, and of one a
// filter cut short; that it sees what its interface sends; its counts; and promiscuous mode on
// the interface while it is asked for. Only the card's interfaces can be bound; a machine with no
// card has no devices.

const (
	bpfMajor      = 23      // the bpf devices' major number, as measured
	bpfFirst      = 4       // the nodes a Mac starts with, as measured
	bpfMost       = 256     // debug.bpf_maxdevices
	bpfDefault    = 4096    // debug.bpf_bufsize, as measured
	bpfLeast      = 32      // BPF_MINBUFSIZE, as measured
	bpfCap        = 1 << 25 // BPF_BUFSIZE_CAP, as measured
	bpfMaxBuf     = 524288  // debug.bpf_maxbufsize, which a filter's offsets are held under
	bpfHeader     = 18      // sizeof(struct bpf_hdr), with a 32-bit time
	bpfMaxInsns   = 512     // BPF_MAXINSNS
	bpfMemWords   = 16      // BPF_MEMWORDS
	bpfHz         = 100     // the kernel's ticks a second, in which a read's timeout is kept
	iffPromisc    = 0x100
	bpfDirIn      = 1 // BPF_D_IN
	bpfDirOut     = 2 // BPF_D_OUT
	eNETDOWN      = 50
	ifnetDLTEther = 1 // DLT_EN10MB
)

// bpfDev is an open bpf device (struct bpf_d).
type bpfDev struct {
	minor     int
	id        uint64     // what a thread waiting to read it waits on
	ifp       *kextIfnet // bd_bif
	bufsize   int
	immediate bool
	hdrcmplt  bool
	direction int
	promisc   bool
	filter    []bpfInsn
	rtout     int // in ticks
	store     []byte
	hold      []byte // nil while there is none
	rcount    uint32
	dcount    uint32
	timedOut  bool
	caught    uint64 // how many it has caught, which a kqueue is told of
	tc        int32  // the traffic class its writes are sent by (BIOCSETTC); not looked at further
}

type bpfInsn struct {
	code   uint16
	jt, jf uint8
	k      uint32
}

// bpfFD is a descriptor of a bpf device.
type bpfFD struct {
	refFD
	dev *bpfDev
}

// bpfNodes is how many bpf nodes there are: none on a machine with no card.
func (m *Machine) bpfNodes() int {
	if !m.hasCard() {
		return 0
	}
	return max(m.bpfCount, bpfFirst)
}

func (p *Process) bpfNames() []string {
	var names []string
	for n := range p.m.bpfNodes() {
		names = append(names, "bpf"+strconv.Itoa(n))
	}
	return names
}

// bpfNamed is the minor of the bpf node a path names, or -1.
func (p *Process) bpfNamed(path string) int {
	digits, ok := strings.CutPrefix(p.absolute(path), "/dev/bpf")
	n, err := strconv.Atoi(digits)
	if !ok || err != nil || n < 0 || n >= p.m.bpfNodes() || strconv.Itoa(n) != digits {
		return -1
	}
	return n
}

// bpfInfo is what stat says of a bpf node: root's, read and written by root only, as measured.
// limit(unmeasured): a bpf node's inode and times are not measured; it has those of any device node here
func bpfInfo(path string, n int) fileInfo {
	return devfsChar(path, 0o600, Owner{}, uint32(bpfMajor<<24|n))
}

// openBPF is bpfopen: EBUSY of one open already; the last made another.
func (p *Process) openBPF(path string, flags uint64) (int64, bool) {
	n := p.bpfNamed(path)
	if n < 0 {
		return 0, false
	}
	switch {
	case flags&3 == 3, flags&(oCreate|oDirectory) == oCreate|oDirectory:
		return -eINVAL, true
	case asDirectory(path):
		return -eNOTDIR, true
	case flags&(oCreate|oExcl) == oCreate|oExcl:
		return -eEXIST, true
	case flags&oDirectory != 0:
		return -eNOTDIR, true
	}
	want := [...]uint16{4, 2, 6}[flags&3]
	if !p.permits(bpfInfo(p.absolute(path), n), want) {
		return -eACCES, true
	}
	m := p.m
	if n == m.bpfNodes()-1 && m.bpfNodes() < bpfMost {
		m.bpfCount = m.bpfNodes() + 1
	}
	if m.bpfs == nil {
		m.bpfs = map[int]*bpfDev{}
	}
	if m.bpfs[n] != nil {
		return -eBUSY, true
	}
	m.pipes++
	d := &bpfDev{minor: n, id: m.pipes, bufsize: bpfDefault, direction: bpfDirIn | bpfDirOut}
	m.bpfs[n] = d
	f := &bpfFD{refFD: refFD{fdBase: fdBase{path: "/dev/bpf" + strconv.Itoa(n), flags: uint32(flags) & 3}, refs: 1}, dev: d}
	f.opened(flags)
	return int64(p.newFD(f)), true
}

func (f *bpfFD) accessMode() uint64 { return uint64(f.flags & 3) }

func (f *bpfFD) fstat(p *Process) ([]byte, int64) {
	return statBuf(bpfInfo(f.path, f.dev.minor), user{}), 0
}

// drop is bpfclose at the last close: the device let go of its interface, and free.
func (f *bpfFD) drop(p *Process) {
	if f.refs--; f.refs > 0 {
		return
	}
	d := f.dev
	p.m.bpfDetach(d)
	delete(p.m.bpfs, d.minor)
	p.m.streamChanged(d.id)
}

// bpfDetach is bpf_detachd: off its interface, which leaves promiscuous mode if it put it there.
func (m *Machine) bpfDetach(d *bpfDev) {
	if d.ifp != nil && d.promisc {
		m.kext.ifnetSetPromisc(d.ifp, -1)
	}
	d.ifp, d.promisc = nil, false
}

// ifnetSetPromisc is ifnet_set_promiscuous: how many ask for it, and IFF_PROMISC while any do.
// limit(unmeasured): the driver is not told of promiscuous mode (SIOCSIFFLAGS), nor the routing sockets
func (k *kextHost) ifnetSetPromisc(i *kextIfnet, by int) {
	i.promisc += by
	if i.promisc > 0 {
		i.flags |= iffPromisc
	} else {
		i.flags &^= iffPromisc
	}
}

// reset is reset_d: what it caught let go, and its counts.
func (d *bpfDev) reset() {
	d.store, d.hold, d.rcount, d.dcount = nil, nil, 0, 0
}

func (d *bpfDev) rotate() {
	d.hold, d.store = d.store, nil
}

func (f *bpfFD) read(p *Process, a []uint64) int64 {
	d := f.dev
	if f.flags&3 == 1 { // opened only to write: read refuses it before bpfread
		return -eBADF
	}
	if a[2] != uint64(d.bufsize) {
		return -eINVAL
	}
	d.timedOut = false
	if r, ok := f.take(p, a[1]); ok {
		return r
	}
	if d.ifp == nil {
		return -eNXIO
	}
	if f.status().flags&flagNonblock != 0 {
		return -eAGAIN
	}
	waiter := p.current
	waiter.pipeOp = &pipeOp{f: f, into: []stretch{{a[1], a[2]}}}
	var deadline time.Time
	if d.rtout > 0 {
		deadline = p.m.clock.now().Add(time.Duration(d.rtout) * (time.Second / bpfHz))
	}
	p.wait(waitPipe, d.id, deadline, result{})
	waiter.expired = func() result {
		// A read that timed out gives what was caught, which may be nothing.
		waiter.pipeOp = nil
		if len(d.store) > 0 && d.hold == nil {
			d.rotate()
		}
		if d.hold == nil {
			return result{}
		}
		out := d.hold
		d.hold = nil
		if !p.wrote(a[1], out) {
			return result{x0: eFAULT, carry: true}
		}
		return result{x0: uint64(len(out))}
	}
	return 0
}

// take is what a read gives at once: the hold buffer, or the store buffer where the device is
// immediate (or its time ran out, or it is not to wait).
func (f *bpfFD) take(p *Process, buf uint64) (int64, bool) {
	d := f.dev
	if d.hold == nil && len(d.store) > 0 && (d.immediate || d.timedOut || f.status().flags&flagNonblock != 0) {
		d.rotate()
	}
	if d.hold == nil {
		return 0, false
	}
	out := d.hold
	d.hold = nil
	p.write(buf, out)
	return int64(len(out)), true
}

// tryOp is a waiting read given what came.
func (f *bpfFD) tryOp(p *Process, op *pipeOp) (int64, bool) {
	if f.refs <= 0 {
		return -eNXIO, true
	}
	if r, ok := f.take(p, op.into[0].addr); ok {
		return r, true
	}
	if f.dev.ifp == nil {
		return -eNXIO, true
	}
	return 0, false
}

// write is bpfwrite: a frame to the interface's driver, as it is where the header is complete,
// and from the interface where it is not; ENXIO of a device not bound, ENETDOWN of an interface
// down.
func (f *bpfFD) write(p *Process, a []uint64) int64 {
	d := f.dev
	switch {
	case f.flags&3 == 0:
		return -eBADF
	case d.ifp == nil:
		return -eNXIO
	case d.ifp.flags&iffUp == 0:
		return -eNETDOWN
	case a[2] == 0:
		return 0
	case a[2] < 14 && !d.hdrcmplt:
		return -eMSGSIZE // bpf_movein: shorter than the header it takes off
	case a[2] < 14:
		p.unimplemented("a frame shorter than an Ethernet header written to a bpf device", []uint64{a[2]})
		return -eNOSYS
	case a[2]-14*uint64(truth(!d.hdrcmplt)) > uint64(d.ifp.mtu)+18:
		return -eMSGSIZE // bpf_movein: more than the MTU and BPF_WRITE_LEEWAY, from xnu's source
	case a[2] > 14+uint64(d.ifp.mtu):
		p.unimplemented("a frame longer than the interface's MTU written to a bpf device", []uint64{a[2]})
		return -eNOSYS
	}
	frame := p.read(a[1], a[2])
	if !d.hdrcmplt {
		// bpf_movein takes the header off into an address of no family, which dlil_output
		// sends as the Internet's (ENXIO where the interface has none), and ether_frameout
		// makes the header again of its destination and type, from the interface's own
		// address: as measured.
		if !d.ifp.protocols[pfInet] {
			return -eNXIO
		}
		frame = append(append(slices.Clone(frame[:6]), d.ifp.lladdr...), frame[12:]...)
	}
	p.m.cardSend(d.ifp, frame)
	return int64(a[2])
}

// bpfTap is bpf_tap_in and bpf_tap_out: a frame the interface received or sent, to each device
// bound to it that sees that way, through its filter.
func (m *Machine) bpfTap(i *kextIfnet, frame []byte, out bool) {
	for _, n := range slices.Sorted(maps.Keys(m.bpfs)) {
		d := m.bpfs[n]
		if d.ifp != i || out && d.direction&bpfDirOut == 0 || !out && d.direction&bpfDirIn == 0 {
			continue
		}
		d.rcount++
		snap := uint32(0xFFFFFFFF)
		if d.filter != nil {
			snap = bpfFilter(d.filter, frame)
		}
		if snap == 0 {
			continue
		}
		if m.catchPacket(d, frame, snap) {
			m.streamChanged(d.id)
		}
	}
}

// catchPacket is catchpacket: the frame after its header in the store buffer, as much as the
// filter keeps; with no room, the buffers rotate if the hold buffer is free, or it is dropped.
// It says whether a reader is to be woken.
func (m *Machine) catchPacket(d *bpfDev, frame []byte, snap uint32) bool {
	caplen := min(uint64(snap), uint64(len(frame)))
	total := min(bpfHeader+caplen, uint64(d.bufsize))
	cur := (len(d.store) + 3) &^ 3
	wake := false
	if uint64(cur)+total > uint64(d.bufsize) {
		if d.hold != nil {
			d.dcount++
			return false
		}
		d.rotate()
		cur, wake = 0, true
	} else if d.immediate || d.timedOut {
		wake = true
	}
	now := m.clock.wall()
	h := le32(uint32(now.Unix()), uint32(now.Nanosecond()/1000), uint32(total-bpfHeader), uint32(len(frame)))
	h = append(h, le16(bpfHeader)...)
	d.store = append(d.store, make([]byte, cur-len(d.store))...)
	d.store = append(append(d.store, h...), frame[:total-bpfHeader]...)
	d.caught++
	return wake
}

func (f *bpfFD) ioctl(p *Process, a []uint64) int64 {
	const (
		biocGBLEN, biocSBLEN, biocSETF, biocFLUSH, biocPROMISC   = 0x40044266, 0xc0044266, 0x80104267, 0x20004268, 0x20004269
		biocGDLT, biocGETIF, biocSETIF                           = 0x4004426a, 0x4020426b, 0x8020426c
		biocSRTIMEOUT, biocGRTIMEOUT, biocGSTATS                 = 0x8010426d, 0x4010426e, 0x4008426f
		biocIMMEDIATE, biocVERSION                               = 0x80044270, 0x40044271
		biocGHDRCMPLT, biocSHDRCMPLT, biocGSEESENT, biocSSEESENT = 0x40044274, 0x80044275, 0x40044276, 0x80044277
		biocSETFNR, biocGETTC, biocSETTC                         = 0x8010427e, 0x4004427a, 0x8004427b
		fionread                                                 = 0x4004667f
		fioasync                                                 = 0x8004667d
	)
	d, arg := f.dev, a[2]
	switch uint32(a[1]) {
	case ioctlCloseOnExec, ioctlKeepOnExec:
		return p.fileIoctl(f, a)
	case ioctlNonblocking:
		if p.u32(arg) != 0 {
			f.status().flags |= flagNonblock
		} else {
			f.status().flags &^= flagNonblock
		}
		return 0
	case fionread:
		n := len(d.store)
		p.write(arg, le32(uint32(n)))
		return 0
	case biocGBLEN:
		p.write(arg, le32(uint32(d.bufsize)))
	case biocSBLEN:
		if d.ifp != nil {
			return -eINVAL
		}
		d.bufsize = int(min(max(p.u32(arg), bpfLeast), bpfCap))
		p.write(arg, le32(uint32(d.bufsize)))
	case biocSETF, biocSETFNR:
		b := p.read(arg, 16)
		return f.setFilter(p, le.Uint32(b), le.Uint64(b[8:]), uint32(a[1]) == biocSETF)
	case biocFLUSH:
		d.reset()
	case biocPROMISC:
		if d.ifp == nil {
			return -eINVAL
		}
		if !d.promisc {
			p.m.kext.ifnetSetPromisc(d.ifp, 1)
			d.promisc = true
		}
	case biocGDLT:
		if d.ifp == nil {
			return -eINVAL
		}
		if d.ifp.dlt != ifnetDLTEther {
			p.unimplemented("the link type of a bpf device on an interface that is not Ethernet", []uint64{uint64(d.ifp.dlt)})
			return -eNOSYS
		}
		p.write(arg, le32(d.ifp.dlt))
	case biocGETIF:
		if d.ifp == nil {
			return -eINVAL
		}
		name := make([]byte, 16)
		copy(name, d.ifp.String())
		p.write(arg, name)
	case biocSETIF:
		name := p.read(arg, 16)
		name[15] = 0
		i := p.m.cardNamed(name)
		if i == nil {
			if k := slices.Index(name, 0); p.m.interfaceExists(string(name[:k])) {
				p.unimplemented("a bpf device bound to an interface other than the network card's", nil)
				return -eNOSYS
			}
			return -eNXIO
		}
		if i.dlt == 0 {
			return -eNXIO // not attached to bpf
		}
		if d.ifp != i {
			p.m.bpfDetach(d)
			d.ifp = i
		}
		d.reset()
	case biocSRTIMEOUT:
		b := p.read(arg, 16)
		sec, usec := int64(le.Uint64(b)), int32(le.Uint32(b[8:]))
		if sec < 0 || usec < 0 || usec >= 1000000 {
			return -eINVAL
		}
		if sec > 100000000 {
			p.unimplemented("a bpf read timeout longer than itimerfix takes", nil)
			return -eNOSYS
		}
		d.rtout = int(sec)*bpfHz + int((usec+9999)/10000)
	case biocGRTIMEOUT:
		p.write(arg, append(le64(uint64(d.rtout/bpfHz)), le64(uint64(d.rtout%bpfHz*10000))...))
	case biocGSTATS:
		p.write(arg, le32(d.rcount, d.dcount))
	case biocIMMEDIATE:
		d.immediate = p.u32(arg) != 0 // a u_int
	case biocVERSION:
		p.write(arg, le16(1, 1))
	case biocGHDRCMPLT:
		p.write(arg, le32(uint32(truth(d.hdrcmplt))))
	case biocSHDRCMPLT:
		d.hdrcmplt = p.u32(arg) != 0
	case biocGSEESENT:
		p.write(arg, le32(uint32(truth(d.direction&bpfDirOut != 0))))
	case biocSSEESENT:
		d.direction = bpfDirIn
		if p.u32(arg) != 0 {
			d.direction = bpfDirIn | bpfDirOut
		}
	case biocSETTC: // bpf_set_traffic_class: a class there is (SO_VALID_TC), by which its writes are sent
		tc := int32(p.u32(arg))
		if !slices.Contains([]int32{100, 200, 0, 300, 400, 500, 600, 700, 800, 900, 10000 + 2}, tc) {
			return -eINVAL
		}
		d.tc = tc
	case biocGETTC:
		p.write(arg, le32(uint32(d.tc)))
	case fioasync:
		p.unimplemented("a bpf device that signals what it catches (FIOASYNC)", a)
		return -eNOSYS
	default:
		p.unimplemented(fmt.Sprintf("ioctl %#x of a bpf device", uint32(a[1])), a)
		return -eNOSYS
	}
	return 0
}

// setFilter is bpf_setf: none, of a length of none, or a program bpf_validate takes (EINVAL);
// BIOCSETF lets go of what was caught, BIOCSETFNR does not.
func (f *bpfFD) setFilter(p *Process, n uint32, at uint64, reset bool) int64 {
	d := f.dev
	if at == 0 {
		if n != 0 {
			return -eINVAL
		}
		d.filter = nil
		d.reset()
		return 0
	}
	if n > bpfMaxInsns {
		return -eINVAL
	}
	b := p.read(at, uint64(n)*8)
	prog := make([]bpfInsn, n)
	for k := range prog {
		e := b[k*8:]
		prog[k] = bpfInsn{code: le.Uint16(e), jt: e[2], jf: e[3], k: le.Uint32(e[4:])}
	}
	if !bpfValidate(prog) {
		return -eINVAL
	}
	d.filter = prog
	if reset {
		d.reset()
	}
	return 0
}

const (
	bpfLD, bpfLDX, bpfST, bpfSTX, bpfALU, bpfJMP, bpfRET, bpfMISC = 0, 1, 2, 3, 4, 5, 6, 7
)

// bpfValidate is bpf_validate.
func bpfValidate(f []bpfInsn) bool {
	if len(f) < 1 || len(f) > bpfMaxInsns {
		return false
	}
	for i, in := range f {
		switch in.code & 7 {
		case bpfLD, bpfLDX:
			switch in.code & 0xe0 {
			case 0x00: // BPF_IMM
			case 0x20, 0x40, 0xa0: // BPF_ABS, BPF_IND, BPF_MSH
				if in.k >= bpfMaxBuf {
					return false
				}
			case 0x60: // BPF_MEM
				if in.k >= bpfMemWords {
					return false
				}
			case 0x80: // BPF_LEN
			default:
				return false
			}
		case bpfST, bpfSTX:
			if in.k >= bpfMemWords {
				return false
			}
		case bpfALU:
			switch in.code & 0xf0 {
			case 0x00, 0x10, 0x20, 0x40, 0x50, 0x60, 0x70, 0x80: // ADD SUB MUL OR AND LSH RSH NEG
			case 0x30: // DIV
				if in.code&0x08 == 0 && in.k == 0 {
					return false
				}
			default:
				return false
			}
		case bpfJMP:
			from := uint32(i + 1)
			switch in.code & 0xf0 {
			case 0x00: // JA
				if from+in.k < from || from+in.k >= uint32(len(f)) {
					return false
				}
			case 0x10, 0x20, 0x30, 0x40: // JEQ JGT JGE JSET
				if from+uint32(in.jt) >= uint32(len(f)) || from+uint32(in.jf) >= uint32(len(f)) {
					return false
				}
			default:
				return false
			}
		}
	}
	return f[len(f)-1].code&7 == bpfRET
}

// bpfFilter is bpf_filter over a whole frame: how much of it to keep, 0 for none; a load
// beyond it, a division by nothing or an instruction there is not ends it with none.
func bpfFilter(prog []bpfInsn, pkt []byte) uint32 {
	var A, X uint32
	var mem [bpfMemWords]uint32
	n := uint64(len(pkt))
	load := func(k uint64, size uint64) (uint32, bool) {
		if k+size > n {
			return 0, false
		}
		var v uint32
		for _, c := range pkt[k : k+size] {
			v = v<<8 | uint32(c)
		}
		return v, true
	}
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		k := in.k
		var ok bool
		switch in.code {
		case 0x06: // RET K
			return k
		case 0x16: // RET A
			return A
		case 0x20, 0x28, 0x30: // LD W/H/B ABS
			if A, ok = load(uint64(k), [...]uint64{4, 2, 1}[(in.code-0x20)/8]); !ok {
				return 0
			}
		case 0x40, 0x48, 0x50: // LD W/H/B IND
			if A, ok = load(uint64(X)+uint64(k), [...]uint64{4, 2, 1}[(in.code-0x40)/8]); !ok {
				return 0
			}
		case 0x80: // LD W LEN
			A = uint32(n)
		case 0x81: // LDX W LEN
			X = uint32(n)
		case 0xb1: // LDX MSH B
			v, ok := load(uint64(k), 1)
			if !ok {
				return 0
			}
			X = (v & 0xf) << 2
		case 0x00: // LD IMM
			A = k
		case 0x01: // LDX IMM
			X = k
		case 0x60: // LD MEM
			if k >= bpfMemWords {
				return 0
			}
			A = mem[k]
		case 0x61: // LDX MEM
			if k >= bpfMemWords {
				return 0
			}
			X = mem[k]
		case 0x02: // ST
			if k >= bpfMemWords {
				return 0
			}
			mem[k] = A
		case 0x03: // STX
			if k >= bpfMemWords {
				return 0
			}
			mem[k] = X
		case 0x05: // JA
			pc += int(k)
		case 0x15, 0x25, 0x35, 0x45, 0x1d, 0x2d, 0x3d, 0x4d: // JEQ JGT JGE JSET, K or X
			v := k
			if in.code&0x08 != 0 {
				v = X
			}
			var yes bool
			switch in.code & 0xf0 {
			case 0x10:
				yes = A == v
			case 0x20:
				yes = A > v
			case 0x30:
				yes = A >= v
			case 0x40:
				yes = A&v != 0
			}
			if yes {
				pc += int(in.jt)
			} else {
				pc += int(in.jf)
			}
		case 0x04, 0x14, 0x24, 0x34, 0x44, 0x54, 0x64, 0x74, 0x0c, 0x1c, 0x2c, 0x3c, 0x4c, 0x5c, 0x6c, 0x7c: // ALU, K or X
			v := k
			if in.code&0x08 != 0 {
				v = X
			}
			switch in.code & 0xf0 {
			case 0x00:
				A += v
			case 0x10:
				A -= v
			case 0x20:
				A *= v
			case 0x30:
				if v == 0 {
					return 0
				}
				A /= v
			case 0x40:
				A |= v
			case 0x50:
				A &= v
			case 0x60:
				A <<= v
			case 0x70:
				A >>= v
			}
		case 0x84: // NEG
			A = -A
		case 0x07: // TAX
			X = A
		case 0x87: // TXA
			A = X
		default:
			return 0
		}
	}
	return 0
}

func (f *bpfFD) filtered(filter int16, asked kevent) (int64, bool, int64, bool) {
	d := f.dev
	if filter != filterRead {
		return 0, false, 0, false
	}
	if d.rtout > 0 && !d.immediate {
		stopKind(StopUnimplemented, "a kqueue on a bpf device that is not immediate and has a read timeout, whose timer was not modelled")
	}
	data := len(d.store)
	if d.hold != nil {
		data = len(d.hold)
	} else if !d.immediate {
		data = 0
	}
	return int64(data), false, 1, true
}

func (f *bpfFD) told(*Process, int16) uint64 { return f.dev.caught }

// polled and selectCheck are bpfselect: always ready to write; ready to read with a buffer
// held, or, immediate, with anything caught; and not, which with a read timeout starts the
// device's timer, which is not modelled and stops.
func (f *bpfFD) polled(p *Process, events uint16) (uint16, bool) {
	out := events & pollWriting
	if events&pollReading != 0 {
		if f.readable() {
			out |= events & pollReading
		} else {
			f.dev.noTimer()
		}
	}
	return out, true
}

func (f *bpfFD) selectCheck(writing bool) (bool, bool) {
	if writing {
		return true, true
	}
	if !f.readable() {
		f.dev.noTimer()
		return true, false
	}
	return true, true
}

func (f *bpfFD) readable() bool {
	d := f.dev
	return d.hold != nil || (d.immediate || d.timedOut) && len(d.store) > 0
}

// noTimer stops where a wait for what is caught would start the device's read timer.
func (d *bpfDev) noTimer() {
	if d.rtout > 0 && !d.immediate {
		stopKind(StopUnimplemented, "a poll or select on a bpf device that is not immediate and has a read timeout, whose timer was not modelled")
	}
}

func (f *bpfFD) watchable() bool { return true }
