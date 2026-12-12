package emulator

import "slices"

// A stream normally drains before anything asks about mbufs. Keep a
// bounded log of writes until then, so opening a socket pair does not
// require fetching or decompressing the kernelcache. Reads never free
// tail space, so an undrained queue can replay its reads as one prefix.
type streamBuffers struct {
	Writes  []streamWrite
	Read    int
	Mbufs   []streamMbuf
	Unknown bool
}

type streamWrite struct{ Data, Control int }

func (q streamBuffers) clone() streamBuffers {
	q.Writes = slices.Clone(q.Writes)
	q.Mbufs = slices.Clone(q.Mbufs)
	return q
}

func (q *streamBuffers) add(m *Machine, n, control int) {
	if q.Unknown {
		return
	}
	if len(q.Mbufs) == 0 && len(q.Writes) < 256 {
		q.Writes = append(q.Writes, streamWrite{n, control})
		return
	}
	q.expand(m)
	if payload := m.localMbufPayload(); payload > 0 {
		q.queueBuffers(payload, n, control)
	} else {
		*q = streamBuffers{Unknown: true}
	}
}

func (q *streamBuffers) expand(m *Machine) {
	if len(q.Writes) == 0 {
		return
	}
	payload := m.localMbufPayload()
	if payload <= 0 {
		*q = streamBuffers{Unknown: true}
		return
	}
	for _, w := range q.Writes {
		q.queueBuffers(payload, w.Data, w.Control)
	}
	q.Writes = nil
	q.consume(q.Read)
	q.Read = 0
}

func (q *streamBuffers) take(n int, with *rights, drained bool) {
	if drained {
		*q = streamBuffers{}
		return
	}
	if with != nil {
		n += with.size
	}
	if len(q.Writes) > 0 {
		q.Read += n
	} else {
		q.consume(n)
	}
}

// The bytes remaining in an mbuf determine when it can be freed. A read
// advances m_data, so space at the front never becomes trailing space.
// Exported fields are also the snapshot representation.
type streamMbuf struct {
	Bytes, Tail, Charge int
}

// sosend allocates inline data, 2K clusters or 4K clusters. sbcompress
// can append at most MCLBYTES/4 to the previous mbuf without allocating
// another. sbappendcontrol always starts a new record with a separate
// control mbuf, even for a descriptor sent with zero data (procstream.c).
// limit(unmeasured): Local stream mbuf charges assume normal allocation without cluster fallback on kernels with the measured non-mcache layout.
func (q *streamBuffers) queueBuffers(payload, n, control int) {
	if control != 0 {
		charge := bufferMost
		if 2*control-besideHeader > payload {
			charge += clusterSize
		}
		q.Mbufs = append(q.Mbufs, streamMbuf{Bytes: control, Charge: charge})
	} else if n <= clusterSize/4 && len(q.Mbufs) > 0 {
		last := &q.Mbufs[len(q.Mbufs)-1]
		if n <= last.Tail {
			last.Bytes += n
			last.Tail -= n
			return
		}
	}

	capacity, charge := payload, bufferMost
	if n > payload {
		capacity = clusterSize
		if n > clusterSize {
			capacity *= 2
		}
		charge += capacity
	}
	for {
		size := min(n, capacity)
		q.Mbufs = append(q.Mbufs, streamMbuf{Bytes: size, Tail: capacity - size, Charge: charge})
		n -= size
		if n == 0 {
			return
		}
	}
}

func (q *streamBuffers) consume(n int) {
	for len(q.Mbufs) > 0 {
		if n < q.Mbufs[0].Bytes {
			q.Mbufs[0].Bytes -= n
			return
		}
		n -= q.Mbufs[0].Bytes
		q.Mbufs = q.Mbufs[1:]
	}
	q.Mbufs = nil
}

// The receive queue also records the debit against the peer's send
// buffer. sorflush and close discard the queue but do not credit the
// sender. A later uipc_send updates the debit again (procstream.c).
func (l *localStream) bufferUsage(m *Machine, s *socket) (count, memory int, known bool) {
	q := &l.buffers
	q.expand(m)
	if q.Unknown {
		return 0, 0, false
	}
	for _, b := range q.Mbufs {
		count += b.Bytes
		memory += b.Charge
	}
	if s.gone || l.flushed {
		return count, memory, true
	}
	expected := len(s.data)
	for _, r := range l.rights {
		expected += r.size
	}
	return count, memory, count == expected
}
