package emulator

import "testing"

// Exercise the entitled user-pipe paths from XNU nexus.c and nx_user_pipe.c
// with a provider already registered. The guest probes cover unentitled calls.
func TestNexusPipeOptions(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const req, length, out, key = dataAddr, dataAddr + 256, dataAddr + 512, dataAddr + 768
		p.write(req, le64(1, 0))
		fd := uint64(p.result(t, "__nexus_open", req, 16))
		nc, errno := p.nexusOf(fd)
		if errno != 0 {
			t.Errorf("open: %d", errno)
			return
		}
		id := [16]byte{1}
		nc.providers[id] = &nexusProvider{}
		p.write(req, id[:])
		for i := range 2 {
			if got := p.result(t, "__nexus_create", fd, req, 16, out+uint64(16*i), 16); got != 0 {
				t.Errorf("create: %d", got)
				return
			}
		}
		first := [16]byte(p.read(out, 16))
		p.write(req+16, le64(1, out))
		p.write(out, make([]byte, 32))
		p.write(length, le32(64))
		if got := p.result(t, "__nexus_get_opt", fd, 20, req, length); got != 0 || p.u32(length) != 32 || p.u32(req+16) != 2 || [16]byte(p.read(out, 16)) != first || p.u64(out+16) != 0 {
			t.Errorf("instance list: %d, length %d, count %d, UUIDs %x", got, p.u32(length), p.u32(req+16), p.read(out, 32))
		}
		p.write(req, first[:])
		if got := p.result(t, "__nexus_get_opt", fd, 30, req, length); got != 0 || p.u32(req+16) != 0 {
			t.Errorf("channel list: %d, count %d", got, p.u32(req+16))
		}
		p.write(req+16, le32(0, 4))
		p.write(req+40, le64(key, 3))
		p.write(key, []byte("abc"))
		check := func(op, size uint64, want int64) {
			t.Helper()
			if got := p.result(t, "__nexus_set_opt", fd, op, req, size); got != want {
				t.Errorf("option %d: got %d want %d", op, got, want)
			}
		}
		check(21, 56, 0)
		p.write(key, []byte("xyz"))
		saved := toSnapNexusController(nc)
		nc = fromSnapNexusController(saved)
		p.fds[fd] = nc
		if nc.bindings[nexusPort{first, 0}].Key != "abc" || len(nc.order) != 2 || nc.order[0] != first {
			t.Error("lost key or instance order")
		}
		check(21, 56, -eEXIST)
		check(22, 18, 0)
		check(22, 18, -eNOENT)
		check(40, 32, -ePERM)
		p.write(req+16, le32(2))
		check(21, 56, -eDOM)
		p.write(req+16, le32(1))
		check(21, 56, 0)
		if got := p.result(t, "__nexus_destroy", fd, req, 16); got != 0 || len(nc.bindings) != 0 || len(nc.order) != 1 {
			t.Errorf("destroy: %d, stale state %+v", got, nc)
		}
	})
}
