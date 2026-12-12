package emulator

import "testing"

func TestHostZoneRequests(t *testing.T) {
	p := &Process{uid: 501}
	host := kernelPort{kind: kindHost}
	task := kernelPort{kind: kindTask, of: p}
	for _, id := range []uint32{220, 227, 231, 232} {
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
		check(host, id == 231 || id == 232)
		p.uid = 0
		check(host, id == 231 || id == 232)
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

func TestHostZoneLogging(t *testing.T) {
	for _, id := range []uint32{233, 234} {
		size := uint32(24)
		if id == 234 {
			size += 8 + 80
		}
		req := append(header(0, size, 0, id), make([]byte, size-24)...)
		p := &Process{m: &Machine{clock: &clock{}}}
		host := kernelPort{kind: kindHostPriv}
		if _, ok := host.request(p, id, req); ok {
			t.Errorf("request %d assumed a kernel configuration", id)
		}
		p.m.cfg.KernelReading = func(string, func([]byte) ([]byte, error)) ([]byte, error) {
			return []byte("Darwin Kernel Version 27.2.0: test; root:xnu-1/RELEASE_ARM64_T8103"), nil
		}
		for _, kind := range []portKind{kindTask, kindHost, kindHostPriv} {
			reply, ok := (kernelPort{kind: kind}).request(p, id, req)
			if !ok || len(reply.body) != 12 || le.Uint32(reply.body[8:]) != kernFailure {
				t.Errorf("request %d on kind %d: answered %v body %x", id, kind, ok, reply.body)
			}
		}
		for _, malformed := range [][]byte{req[:size-4], append(req, le32(0)...), append(le32(bitsComplex), req[4:]...)} {
			if _, ok := host.request(p, id, malformed); ok {
				t.Errorf("request %d interpreted malformed body as a valid lookup", id)
			}
		}
		p.m.version = "Darwin Kernel Version 27.2.0: test; root:xnu-1/DEVELOPMENT_ARM64_T8103"
		if _, ok := host.request(p, id, req); ok {
			t.Errorf("request %d assumed logging disabled on a development kernel", id)
		}
	}
}
