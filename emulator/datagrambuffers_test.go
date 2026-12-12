package emulator

import "testing"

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
		if room, err := datagramRoomFromGetters(code); err != nil || le.Uint32(room) != 288 {
			t.Fatalf("mbuf getters: %x, %v", room, err)
		}
	}
	for _, code := range [][]byte{
		mac[:len(mac)-1],
		getters(false, 224, 80, 304, 4),
		getters(true, 288, 288, 575, 4),
		getters(false, 288, 288, 576, 5),
		append(mac, getters(true, 304, 304, 608, 4)...),
	} {
		if _, err := datagramRoomFromGetters(code); err == nil {
			t.Fatalf("accepted ambiguous or incomplete getters %x", code)
		}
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
		return le32(288), nil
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
