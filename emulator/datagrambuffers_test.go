package emulator

import (
	"bytes"
	"testing"
)

func TestDatagramRoomFromGetters(t *testing.T) {
	getters := func(bti bool, values ...uint32) []byte {
		var code []byte
		for _, v := range values {
			if bti {
				code = le.AppendUint32(code, 0xd503245f)
			}
			code = append(code, le32(0x52800000|v<<5, 0xd65f03c0)...)
		}
		return code
	}
	mac := getters(false, 288, 288, 576, 4)
	phone := getters(true, 288, 288, 576, 4)
	for _, code := range [][]byte{mac, phone, getters(false, 288, 288, 576, 512, 4)} {
		if room, err := datagramRoomFromGetters(code); err != nil || !bytes.Equal(room, le32(288, 288)) {
			t.Fatalf("mbuf getters: %x, %v", room, err)
		}
	}
	split := append(getters(false, 80, 224), le32(0, 0)...)
	split = append(split, getters(false, 304, 4)...)
	for _, code := range [][]byte{
		getters(false, 224, 80, 304, 4),
		getters(true, 224, 80, 304, 256, 4),
		split,
		append(getters(true, 304, 4), getters(true, 80, 224)...),
	} {
		if room, err := datagramRoomFromGetters(code); err != nil || !bytes.Equal(room, le32(224, 80)) {
			t.Fatalf("mcache getters: %x, %v", room, err)
		}
	}
	for _, code := range [][]byte{
		mac[:len(mac)-1],
		split[:len(split)-1],
		getters(false, 80, 224, 312, 4),
		getters(false, 80, 224, 304, 5),
		getters(false, 224, 81, 305, 4),
		getters(false, 224, 224, 448, 4),
		append(split, mac...),
		append(split, getters(false, 72, 224, 296, 4)...),
		getters(false, 224, 80, 304, 512, 4),
		getters(true, 288, 288, 575, 4),
		getters(false, 288, 288, 576, 5),
		append(mac, getters(true, 304, 304, 608, 4)...),
	} {
		if _, err := datagramRoomFromGetters(code); err == nil {
			t.Fatalf("accepted ambiguous or incomplete getters %x", code)
		}
	}
}

func TestMcacheDatagramCharges(t *testing.T) {
	q := datagrams{layout: layoutFor(224, 80)}
	for _, tc := range []struct{ n, files, want int }{
		{0, 0, 512}, {80, 0, 512}, {81, 0, 2560}, {2048, 0, 2560},
		{2049, 0, 4608}, {4097, 0, 8960}, {80, 26, 768}, {81, 27, 4864},
	} {
		d := datagram{data: make([]byte, tc.n)}
		if tc.files > 0 {
			d.with = &rights{size: besideHeader + 4*tc.files}
		}
		if got := q.charge(d); got != tc.want {
			t.Errorf("%d data bytes and %d rights: charge %d, want %d", tc.n, tc.files, got, tc.want)
		}
		d.stripped = true
		if got := q.charge(d); got != tc.want-256 {
			t.Errorf("stripped %d/%d: charge %d", tc.n, tc.files, got)
		}
	}
	q.memory = 2 * q.charge(datagram{})
	q.bytes = 32
	if got := q.space(130); got != 16 {
		t.Fatalf("space under memory pressure: %d", got)
	}
}

func TestDatagramRightsSnapshot(t *testing.T) {
	// One record lost its header during a failed copyout. Another owns
	// two references to the same pipe, which must stay shared on restore.
	pipeEnd := &pipeFD{}
	q := &datagrams{messages: []datagram{
		{data: []byte("data"), stripped: true},
		{eor: true, with: &rights{size: 20, files: []fd{pipeEnd, pipeEnd}}},
	}}
	for _, message := range q.messages {
		q.bytes += message.bytes()
	}
	e := snapEncoder{fdIDs: map[fd]uint32{}}
	saved := e.encodeSocket(&socket{proto: q}, 1)
	if len(e.fdQueue) != 1 || e.fdQueue[0] != pipeEnd {
		t.Fatal("queued pipe did not enter the snapshot once")
	}
	m := &Machine{clock: &clock{}}
	m.cfg.KernelReading = func(string, func([]byte) ([]byte, error)) ([]byte, error) {
		return le32(288, 288, 0), nil
	}
	end := &pipeFD{refFD: refFD{refs: 3}}
	d := snapDecoder{m: m, sockets: map[uint32]*socket{1: {}}, fds: map[uint32]fd{1: end}}
	d.decodeSocket(&saved)
	got := d.sockets[1].proto.(*datagrams)
	if got.bytes != 40 || got.memory != 2048 || !got.messages[0].stripped || !got.messages[1].eor {
		t.Fatalf("restored queue: %+v", got)
	}
	r := got.messages[1].with
	if r == nil || r.size != 20 || len(r.files) != 2 || r.files[0] != end || r.files[1] != end {
		t.Fatalf("restored rights: %+v", r)
	}
	got.discardQueue(&Process{m: m})
	if end.refs != 1 || got.bytes != 0 || got.memory != 0 || len(got.messages) != 0 {
		t.Fatalf("discard left %d references and queue %+v", end.refs, got)
	}
}
