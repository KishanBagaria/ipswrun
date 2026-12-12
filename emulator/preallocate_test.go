package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPreallocateStdio(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	open := func(path string, flags int) *os.File {
		f, err := os.OpenFile(path, flags, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	fifo := open(path, os.O_RDWR|syscall.O_NONBLOCK)
	null := open(os.DevNull, os.O_WRONLY)
	input := open(os.DevNull, os.O_RDONLY)

	p := newProcess(t)
	onMain(func() {
		for _, tc := range []struct {
			name string
			f    *os.File
			want int64
		}{
			{"pipe reader", r, -eBADF},
			{"pipe writer", w, -eBADF},
			{"fifo", fifo, -eNOTSUP},
			{"null reader", input, -eBADF},
			{"null writer", null, -eNOTSUP},
		} {
			f := &stdioFile{host: int(tc.f.Fd())}
			request := make([]byte, 32)
			le.PutUint32(request[4:], 3)
			le.PutUint64(request[24:], 17)
			p.write(dataAddr, request)
			if got := p.preallocate(f, dataAddr, nil); got != tc.want {
				t.Errorf("%s = %d, want %d", tc.name, got, tc.want)
			}
			if got := p.u64(dataAddr + 24); (tc.want == -eBADF && got != 17) || (tc.want == -eNOTSUP && got != 0) {
				t.Errorf("%s fst_bytesalloc = %d", tc.name, got)
			}
		}
	})
}
