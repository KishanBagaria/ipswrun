package emulator

import "testing"

type hintReader struct{ off, n int64 }

func (*hintReader) Size() int64 { return 2 * blockSize }
func (r *hintReader) Pread(off, n int64) ([]byte, error) {
	r.off, r.n = off, n
	return make([]byte, n), nil
}

func TestImageReadHints(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		reader := &hintReader{}
		f := &cacheFile{cache: reader}
		f.pos = 77
		p.fds[5] = f
		for _, cmd := range []uint64{44, 101} {
			req := le64(pageSize+3, 9)
			if cmd == 101 {
				req = append(le64(0), req...)
			}
			p.write(dataAddr, req)
			reader.n = 0
			if got := p.result(t, "fcntl", 5, cmd, dataAddr); got != 0 || reader.off != pageSize || reader.n != 12 || f.pos != 77 {
				t.Fatalf("command %d returned %d, read %+v, position %d", cmd, got, reader, f.pos)
			}
		}
	})
}
