package emulator

import "errors"

// XNU bsd/kern/kpi_mbuf.c exports three adjacent constant getters for
// MLEN, MHLEN and MINCLSIZE, then (if retained) MSIZE and the traffic class
// count. Stripped kernels have the same functions, sometimes with BTI c.
// Only the non-mcache layout in sys/mbuf.h has equal MLEN and MHLEN larger
// than the entire 256-byte mcache mbuf. Require an unambiguous match.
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
	return datagramRoomFromGetters(code)
}

func datagramRoomFromGetters(code []byte) ([]byte, error) {
	const ret = 0xd65f03c0
	var room uint32
	for len(code) >= 32 {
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
		if mlen <= bufferLeast || mlen >= bufferMost || get() != mlen || get() != 2*mlen {
			continue
		}
		next := get()
		if next == bufferMost {
			next = get()
		}
		if next != 4 { // MBUF_TC_MAX
			continue
		}
		if room != 0 && room != mlen {
			return nil, errors.New("conflicting mbuf getters")
		}
		room = mlen
	}
	if room == 0 {
		return nil, errors.New("no matching mbuf getters")
	}
	return le32(room), nil
}

// accountQueue also rebuilds the derived count on snapshot restore.
// A negative payload means that this kernel's layout is unknown.
func (d *datagrams) accountQueue(m *Machine) {
	if d.payload != 0 {
		return
	}
	d.payload = m.localMbufPayload()
	if d.payload <= 0 {
		return
	}
	for _, msg := range d.messages {
		d.memory += d.charge(msg)
	}
}

func (m *Machine) localMbufPayload() int {
	if m.mbufPayload != 0 {
		return m.mbufPayload
	}
	if m.cfg.KernelReading == nil {
		return -1
	}
	room, err := away(m.clock, func() ([]byte, error) {
		return m.cfg.KernelReading("local datagram mbuf layout, 1", kernelDatagramRoom)
	})
	m.mbufPayload = -1
	if err == nil && len(room) == 4 {
		m.mbufPayload = int(le.Uint32(room))
	}
	return m.mbufPayload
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
// limit(unmeasured): Local datagrams use XNU's default soreserveheadroom and sb_efficiency on kernels with identified non-mcache mbuf getters.
func (d *datagrams) charge(m datagram) int {
	if d.payload <= 0 {
		return 0
	}
	memory := bufferMost
	if len(m.data) > clusterSize {
		memory = ((len(m.data) + 4095) / 4096) * (bufferMost + 4096)
	} else if len(m.data) > d.payload {
		memory += clusterSize
	}
	if !m.stripped {
		memory += bufferMost
	}
	if m.with != nil {
		memory += bufferMost
		// sockargs doubles the descriptor area before allocating.
		if 2*m.with.size-besideHeader > d.payload {
			memory += clusterSize
		}
	}
	return memory
}

// sbspace compares both budgets before allocating the next record. One
// allocation can take the queue past its memory budget.
func (d *datagrams) space(room int) int {
	space := room - d.bytes
	if d.payload > 0 {
		space = min(space, 8*room-d.memory)
	}
	return max(space, 0)
}
