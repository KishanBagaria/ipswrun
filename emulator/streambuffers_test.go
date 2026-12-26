package emulator

import (
	"slices"
	"testing"
)

func TestMcacheStreamTail(t *testing.T) {
	layout := layoutFor(224, 80)
	var q streamBuffers
	q.queueBuffers(layout, 79, 0)
	q.consume(78)
	q.queueBuffers(layout, 1, 0)
	q.queueBuffers(layout, 1, 0)
	q.queueBuffers(layout, 81, besideHeader+4*27)
	want := []streamMbuf{
		{Bytes: 2, Charge: 256},
		{Bytes: 1, Tail: 79, Charge: 256},
		{Bytes: 120, Charge: 2304},
		{Bytes: 81, Tail: 1967, Charge: 2304},
	}
	if !slices.Equal(q.Mbufs, want) {
		t.Fatalf("mbuf queue %+v, want %+v", q.Mbufs, want)
	}
}

func TestStreamBufferSnapshot(t *testing.T) {
	m := &Machine{mbufs: layoutFor(288, 288)}
	l := &localStream{sendMBDelta: 160}
	l.buffers.add(m, 200, 0)
	l.buffers.take(100, nil, false)
	l.buffers.add(m, 88, 0)
	l.buffers.add(m, 1, 0)
	s := &socket{proto: l, data: make([]byte, 189)}
	for _, expanded := range []bool{false, true} {
		if expanded {
			l.buffers.expand(m)
		}
		e := snapEncoder{}
		saved := e.encodeSocket(s, 1)
		d := snapDecoder{sockets: map[uint32]*socket{1: {}}}
		d.decodeSocket(&saved)
		r := d.sockets[1]
		if n, mem, ok := r.local().bufferUsage(m, r); !ok || n != 189 || mem != 1024 || r.local().sendMBDelta != 160 {
			t.Fatalf("restored expanded=%t: %d bytes, %d memory, known=%t", expanded, n, mem, ok)
		}
		r.local().buffers.take(188, nil, false)
		r.data = r.data[188:]
		if n, mem, ok := r.local().bufferUsage(m, r); !ok || n != 1 || mem != 512 {
			t.Fatalf("after partial read: %d bytes, %d memory, known=%t", n, mem, ok)
		}
	}
}

func TestStreamBufferLegacyAndMissingKernel(t *testing.T) {
	m := &Machine{}
	d := snapDecoder{sockets: map[uint32]*socket{1: {}}}
	d.decodeSocket(&snapSocket{ID: 1, ProtoKind: "localStream", Data: []byte("abc")})
	s := d.sockets[1]
	l := s.local()
	if _, _, ok := l.bufferUsage(m, s); ok {
		t.Fatal("claimed a legacy queue had known memory usage")
	}
	l.buffers.take(3, nil, true)
	s.data = nil
	l.buffers.add(m, 1, 0)
	s.data = []byte("x")
	if m.mbufs.size != 0 || l.buffers.Unknown {
		t.Fatal("ordinary write consulted kernel layout or retained stale state")
	}
	if _, _, ok := l.bufferUsage(m, s); ok {
		t.Fatal("claimed a memory charge without kernel layout")
	}
	l.buffers.take(1, nil, true)
	s.data = nil
	if n, mem, ok := l.bufferUsage(m, s); !ok || n != 0 || mem != 0 {
		t.Fatalf("empty queue: %d bytes, %d memory, known=%t", n, mem, ok)
	}
}
