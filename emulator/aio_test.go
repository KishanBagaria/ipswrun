package emulator

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What is asked to be done behind a process's back is done as it is asked and kept until it is
// taken back (tests/kernel/files/aio.c holds the calls against a Mac); what was not measured or
// is not built stops.
func TestAio(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		home := p.mounts[0].root.Name()
		if err := os.WriteFile(filepath.Join(home, "f"), []byte("0123456789"), 0o644); err != nil {
			t.Fatal(err)
		}
		const buf, list, when, cbs uint64 = dataAddr, dataAddr + 0x1000, dataAddr + 0x2000, dataAddr + 0x3000 // the blocks last: there are some 300
		fd := uint64(p.doOpen(GuestHome+"/f", 2, 0))
		ro := uint64(p.doOpen(GuestHome+"/f", 0, 0))
		next := cbs
		block := func(fd, n, off uint64, op, notify, signo uint32) uint64 {
			cb := next
			next += aiocbSize
			b := make([]byte, aiocbSize)
			le.PutUint32(b[0:], uint32(fd))
			le.PutUint64(b[8:], off)
			le.PutUint64(b[16:], buf)
			le.PutUint64(b[24:], n)
			le.PutUint32(b[40:], notify)
			le.PutUint32(b[44:], signo)
			le.PutUint32(b[72:], op)
			p.write(cb, b)
			return cb
		}
		stops := func(what, name string, args ...uint64) {
			t.Helper()
			if _, _, stopped := p.trap(number(t, name), args...); stopped == "" {
				t.Errorf("%s did not stop", what)
			}
		}

		// Nothing asked by anyone.
		cb := block(fd, 4, 3, 0, 0, 0)
		p.write(list, le64(cb))
		if a, b, c, d := p.result(t, "aio_error", cb), p.result(t, "aio_return", cb), p.result(t, "aio_suspend", list, 1, 0), p.result(t, "aio_cancel", fd, cb); a != -eINVAL || b != -eINVAL || c != -eINVAL || d != aioAllDone {
			t.Errorf("with nothing asked: error %d, return %d, suspend %d, cancel %d", a, b, c, d)
		}

		// One read, kept until it is taken back.
		if got := p.result(t, "aio_read", cb); got != 0 || string(p.read(buf, 4)) != "3456" {
			t.Fatalf("aio_read = %d, read %q", got, p.read(buf, 4))
		}
		if a, b, c := p.result(t, "aio_read", cb), p.result(t, "aio_suspend", list, 1, 0), p.result(t, "aio_error", cb); a != -eAGAIN || b != 0 || c != 0 {
			t.Errorf("with one done: the same again %d, suspend %d, error %d", a, b, c)
		}
		other := block(fd, 4, 0, 0, 0, 0)
		p.write(list, le64(other))
		p.write(when, le64(0, 0))
		if a, b, c := p.result(t, "aio_error", other), p.result(t, "aio_suspend", list, 1, when), p.result(t, "aio_cancel", ro, 0); a != -eINVAL || b != -eAGAIN || c != -eBADF {
			t.Errorf("of another: error %d, suspend for no time %d, cancel of another descriptor %d", a, b, c)
		}
		if a, b, c := p.result(t, "aio_cancel", fd, cb), p.result(t, "aio_cancel", fd, other), p.result(t, "aio_cancel", ro, cb); a != aioAllDone || b != -eBADF || c != -eBADF {
			t.Errorf("cancel: it %d, another %d, it by another descriptor %d", a, b, c)
		}
		// A wait of 1e10 seconds is that long (not past before it starts), and another thread's asking ends it.
		p.write(when, le64(1e10, 0))
		if got := p.result(t, "aio_suspend", list, 1, when); got != 0 || p.current.state != waiting || p.current.deadline.Before(p.m.clock.now().Add(200*365*24*time.Hour)) {
			t.Errorf("suspend for 1e10 seconds = %d, waiting %v until %v", got, p.current.state == waiting, p.current.deadline)
		}
		if sysAioRead(p, []uint64{other}); p.current.state != runnable || p.result(t, "aio_return", other) != 4 {
			t.Errorf("a wait in aio_suspend for one asked meanwhile is not ended (%v)", p.current.state)
		}
		p.current.state = runnable
		if a, b := p.result(t, "aio_return", cb), p.result(t, "aio_return", cb); a != 4 || b != -eINVAL {
			t.Errorf("aio_return = %d, again %d", a, b)
		}

		// What a read leaves when it fails, and a write.
		bad := block(fd, 4, 0, 0, 0, 0)
		p.write(bad+16, le64(nowhere))
		if a, b, c := p.result(t, "aio_read", bad), p.result(t, "aio_error", bad), p.result(t, "aio_return", bad); a != 0 || b != eFAULT || c != 0 {
			t.Errorf("read to nowhere: %d, error %d, return %d", a, b, c)
		}
		p.write(buf, []byte("AB"))
		w := block(fd, 2, 1, 0, 0, 0)
		if a, b := p.result(t, "aio_write", w), p.result(t, "aio_return", w); a != 0 || b != 2 {
			t.Errorf("aio_write = %d, return %d", a, b)
		}
		if got, _ := os.ReadFile(filepath.Join(home, "f")); string(got) != "0AB3456789" {
			t.Errorf("the file after aio_write: %q", got)
		}
		for what, c := range map[string]struct {
			name string
			cb   uint64
			want int64
		}{
			"read from before the start": {"aio_read", block(fd, 4, ^uint64(0), 0, 0, 0), -eINVAL}, "write of one open to read": {"aio_write", block(ro, 2, 0, 0, 0, 0), -eBADF},
			"read of no descriptor": {"aio_read", block(99, 4, 0, 0, 0, 0), -eBADF}, "read told by a thread": {"aio_read", block(fd, 4, 0, 0, 3, 30), -eINVAL},
			"read with SIGKILL": {"aio_read", block(fd, 4, 0, 0, sigevSignal, sigKill), -eINVAL}, "read told by a kqueue that is none": {"aio_read", block(fd, 4, 0, 0, sigevKevent, 0), -eINVAL},
		} {
			if got := p.result(t, c.name, c.cb); got != c.want {
				t.Errorf("%s = %d, want %d", what, got, c.want)
			}
		}
		if a, b := p.result(t, "aio_fsync", 99, block(fd, 0, 0, 0, 0, 0)), p.result(t, "aio_fsync", 0, block(ro, 0, 0, 0, 0, 0)); a != -eINVAL || b != -eBADF {
			t.Errorf("aio_fsync in no way %d, of one open to read %d", a, b)
		}
		stops("a read that tells a kqueue", "aio_read", block(fd, 4, 0, 0, sigevKevent, 5))

		// Several at once.
		l := []uint64{block(fd, 3, 0, lioRead, 0, 0), 0, block(fd, 2, 4, lioWrite, 0, 0), block(ro, 1, 0, lioNop, 0, 0)}
		p.write(list, le64(l...))
		if got := p.result(t, "lio_listio", lioWait, list, 4, 0); got != 0 {
			t.Fatalf("lio_listio = %d", got)
		}
		for i, want := range []int64{3, 0, 2, 0} {
			if l[i] == 0 {
				continue
			}
			if a, b := p.result(t, "aio_error", l[i]), p.result(t, "aio_return", l[i]); a != 0 || b != want {
				t.Errorf("lio_listio's %d: error %d, return %d, want %d", i, a, b, want)
			}
		}
		p.write(list, le64(block(fd, 1, 0, lioRead, 0, 0), block(fd, 1, 0, 9, 0, 0)))
		if a, b, c := p.result(t, "lio_listio", lioNowait, list, 2, 0), p.result(t, "lio_listio", 9, list, 2, 0), p.result(t, "lio_listio", lioWait, list, 33, 0); a != -eINVAL || b != -eINVAL || c != -eINVAL || len(p.aio) != 0 {
			t.Errorf("lio_listio with one to do what there is not %d, in no way %d, of 33 %d, leaving %d", a, b, c, len(p.aio))
		}
		p.write(list, le64(block(fd, 1, 0, 3, 0, 0)))
		stops("lio_listio of LIO_READV", "lio_listio", lioWait, list, 1, 0)
		same := block(fd, 1, 0, lioRead, 0, 0)
		p.write(list, le64(same, same))
		stops("lio_listio of one control block twice", "lio_listio", lioWait, list, 2, 0)
		p.write(list, le64(block(fd, 1, 0, lioRead, sigevSignal, 30)))
		stops("lio_listio that waits, of one with a signal", "lio_listio", lioWait, list, 1, 0)
		stops("lio_listio not waiting, of one with a signal", "lio_listio", lioNowait, list, 1, 0)

		// 256 at most, and whose they are.
		var kept []uint64
		for range aioProcMax {
			kept = append(kept, block(fd, 1, 0, 0, 0, 0))
			if got := p.result(t, "aio_read", kept[len(kept)-1]); got != 0 {
				t.Fatalf("aio_read %d = %d", len(kept), got)
			}
		}
		if got := p.result(t, "aio_read", block(fd, 1, 0, 0, 0, 0)); got != -eAGAIN {
			t.Errorf("aio_read past 256 = %d, want EAGAIN", got)
		}
		// What another process has is not this one's, though the kernel then looks further.
		p.m.procs = append(p.m.procs, &Process{m: p.m, pid: p.pid + 1, aio: p.aio})
		p.aio = nil
		if a, b := p.result(t, "aio_error", kept[0]), p.result(t, "aio_cancel", 0, 0); a != -eINVAL || b != -eBADF {
			t.Errorf("with one asked by another process: error %d, cancel %d", a, b)
		}
		p.m.procs = p.m.procs[:len(p.m.procs)-1]
	})
}
