package emulator

import "errors"

// XNU bsd/kern/kpi_mbuf.c exports constant getters for
// MLEN, MHLEN and MINCLSIZE, then (if retained) MSIZE and the traffic class
// count. Stripped kernels have the same functions, sometimes with BTI c.
// The packet header takes space out of an mcache mbuf. On the other
// layout MLEN and MHLEN are equal. Require an unambiguous match.
func kernelDatagramRoom(kc []byte) ([]byte, error) {
	k, err := kernelProgram(kc)
	if err != nil {
		return nil, err
	}
	section := k.Section("__TEXT_EXEC", "__text")
	if section == nil {
		return nil, errors.New("no kernel text for mbuf getters")
	}
	code, err := section.Data()
	if err != nil {
		return nil, err
	}
	room, err := datagramRoomFromGetters(code)
	if err != nil {
		return nil, err
	}
	// socket_flows.c registers net.soflow in the same kernels where
	// ip_savecontrol and ip6_savecontrol use SOFLOW_ENABLED. Older
	// kernels only kept a hidden destination for a content filter.
	// Require the socket sysctl strings before concluding it is absent.
	legacy := kernelHasCString(k, "soreserveheadroom") &&
		!kernelHasCString(k, "soflow") && !kernelHasCString(k, "nstat_disable")
	return le.AppendUint32(room, uint32(truth(legacy))), nil
}

func datagramRoomFromGetters(code []byte) ([]byte, error) {
	const ret = 0xd65f03c0
	// Some kernels order the getters as MHLEN, MLEN and, separately,
	// MINCLSIZE, MBUF_TC_MAX. Require the pair of sizes to match the
	// independent sum, even when the kernel's symbols have been stripped.
	var sizes, sums [mcacheMLen]bool
	var matches []mbufLayout
	for len(code) >= 16 {
		b := code
		code = code[4:]
		get := func() uint32 {
			if len(b) >= 4 && le.Uint32(b) == 0xd503245f { // BTI c
				b = b[4:]
			}
			if len(b) < 8 || le.Uint32(b)&0xffe0001f != 0x52800000 || le.Uint32(b[4:]) != ret {
				return 0
			}
			value := le.Uint32(b) >> 5 & 0xffff // mov w0, #imm16
			b = b[8:]
			return value
		}
		mlen := get()
		if mlen == 0 {
			continue
		}
		mhlen := get()
		if mhlen == mcacheMLen && mlen < mcacheMLen && layoutFor(mhlen, mlen).known() {
			sizes[mlen] = true
		}
		if mhlen == 4 && mlen > mcacheMLen && mlen < 2*mcacheMLen {
			sums[mlen-mcacheMLen] = true
		}
		layout := layoutFor(mlen, mhlen)
		if !layout.known() || get() != mlen+mhlen {
			continue
		}
		next := get()
		if next == uint32(layout.size) {
			next = get()
		}
		if next == 4 { // MBUF_TC_MAX
			matches = append(matches, layout)
		}
	}
	for mhlen, present := range sizes {
		if present && sums[mhlen] {
			matches = append(matches, layoutFor(mcacheMLen, uint32(mhlen)))
		}
	}
	if len(matches) == 0 {
		return nil, errors.New("no matching mbuf getters")
	}
	found := matches[0]
	for _, layout := range matches[1:] {
		if layout != found {
			return nil, errors.New("conflicting mbuf getters")
		}
	}
	return le32(uint32(found.mlen), uint32(found.mhlen)), nil
}

type mbufLayout struct {
	mlen, mhlen  int  // capacity of an ordinary mbuf and one with a packet header
	size         int  // MSIZE, charged by sballoc for either kind
	withoutFlows bool // socket buffers predate the SOFLOW destination control message
}

// bsd/sys/mbuf.h and bsd/arm/param.h. On LP64 the mcache m_hdr
// has three pointers, a 32-bit length, a 16-bit type and 16-bit flags.
// The size of the packet header varies. Read MHLEN from this kernel.
const mcacheMLen = bufferLeast - (3*8 + 4 + 2 + 2)

func layoutFor(mlen, mhlen uint32) mbufLayout {
	switch {
	case mlen == mcacheMLen && mhlen > 0 && mhlen < mlen && mhlen%8 == 0:
		return mbufLayout{mlen: int(mlen), mhlen: int(mhlen), size: bufferLeast}
	case mlen > bufferLeast && mlen < bufferMost && mhlen == mlen:
		return mbufLayout{mlen: int(mlen), mhlen: int(mhlen), size: bufferMost}
	default:
		return mbufLayout{}
	}
}

func (l mbufLayout) known() bool { return l.size > 0 }

// sockargs doubles the descriptor area to hold kernel pointers.
// Unlike the data, the control message has no packet header.
func (l mbufLayout) controlCharge(bytes int) int {
	if 2*bytes-besideHeader > l.mlen {
		return l.size + clusterSize
	}
	return l.size
}

// sosend starts each write with a packet header. With the default
// soreserveheadroom it requests a cluster as soon as the data exceeds
// MHLEN, even if it would have fit in an ordinary mbuf.
func (l mbufLayout) dataBuffer(n int) (capacity, charge int) {
	switch {
	case n > clusterSize:
		return 4096, l.size + 4096
	case n > l.mhlen:
		return clusterSize, l.size + clusterSize
	default:
		return l.mhlen, l.size
	}
}

// accountQueue also rebuilds the derived count on snapshot restore.
func (d *datagrams) accountQueue(m *Machine) {
	if d.layout.size != 0 {
		return
	}
	d.layout = m.localMbufs()
	if !d.layout.known() {
		return
	}
	for _, msg := range d.messages {
		d.memory += d.charge(msg)
	}
}

func (m *Machine) localMbufs() mbufLayout {
	if m.mbufs.size != 0 {
		return m.mbufs
	}
	unknown := mbufLayout{size: -1}
	if m.cfg.KernelReading == nil {
		return unknown
	}
	room, err := away(m.clock, func() ([]byte, error) {
		return m.cfg.KernelReading("socket buffer layout, 3", kernelDatagramRoom)
	})
	m.mbufs = unknown
	if err == nil && len(room) == 12 {
		if l := layoutFor(le.Uint32(room), le.Uint32(room[4:])); l.known() {
			l.withoutFlows = le.Uint32(room[8:]) != 0
			m.mbufs = l
		}
	}
	return m.mbufs
}

func (m datagram) bytes() int {
	n := len(m.data)
	if !m.stripped {
		n += len(address(m.from))
	}
	if m.with != nil {
		n += m.with.size
	}
	return n
}

// sbappendaddr adds an address mbuf even for an empty datagram. sosend
// uses a cluster above MHLEN and 4 KiB clusters above MCLBYTES.
// Measured through 2048 and at larger boundaries (dgsend.c).
// limit(unmeasured): Local datagrams use XNU's default soreserveheadroom and sb_efficiency. Charges on mcache kernels follow xnu-7195.50.7.100.1.
func (d *datagrams) charge(m datagram) int {
	l := d.layout
	if !l.known() {
		return 0
	}
	capacity, charge := l.dataBuffer(len(m.data))
	memory := max(1, (len(m.data)+capacity-1)/capacity) * charge
	if !m.stripped {
		memory += l.size
	}
	if m.with != nil {
		memory += l.controlCharge(m.with.size)
	}
	return memory
}

// sbspace compares both budgets before allocating the next record. One
// allocation can take the queue past its memory budget.
func (d *datagrams) space(room int) int {
	space := room - d.bytes
	if d.layout.known() {
		space = min(space, 8*room-d.memory)
	}
	return max(space, 0)
}
