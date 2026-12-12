package emulator

import "testing"

func TestHostZoneRequests(t *testing.T) {
	p := &Process{uid: 501}
	host := kernelPort{kind: kindHost}
	task := kernelPort{kind: kindTask, of: p}
	for _, id := range []uint32{220, 227, 231} {
		size := uint32(24)
		if id == 231 {
			size = 112
		}
		req := append(header(0, size, 0, id), make([]byte, size-24)...)
		check := func(port kernelPort, wantRefusal bool) {
			t.Helper()
			reply, ok := port.request(p, id, req)
			if ok != wantRefusal || ok && (len(reply.body) != 12 || le.Uint32(reply.body[8:]) != 22) {
				t.Errorf("request %d on kind %d as uid %d: answered %v body %x", id, port.kind, p.uid, ok, reply.body)
			}
		}
		check(task, true)
		check(host, id == 231)
		p.uid = 0
		check(host, id == 231)
		check(kernelPort{kind: kindHostPriv}, false)
		check(task, true)
		p.uid = 501
		for _, malformed := range [][]byte{req[:size-4], append(req, le32(0)...), append(le32(bitsComplex), req[4:]...)} {
			if _, ok := task.request(p, id, malformed); ok {
				t.Errorf("request %d interpreted malformed body as a valid lookup", id)
			}
		}
	}
}
