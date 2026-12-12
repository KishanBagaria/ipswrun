package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Unlike the guest's descriptors, inherited streams all use stdioFile.
// Validate their actual host descriptor before checking the user pointer.
func TestInheritedReadHints(t *testing.T) {
	dir := t.TempDir()
	open := func(path string, flags int) *os.File {
		f, err := os.OpenFile(path, flags, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	file := open(filepath.Join(dir, "file"), os.O_CREATE|os.O_RDWR)
	if _, err := file.WriteString("abc"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	fifo := open(filepath.Join(dir, "fifo"), os.O_RDWR|syscall.O_NONBLOCK)
	directory := open(dir, os.O_RDONLY)
	null := open(os.DevNull, os.O_RDWR)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	p := newProcess(t)
	onMain(func() {
		for _, tc := range []struct {
			name string
			file *os.File
			want int64
		}{
			{"file", file, 0},
			{"directory", directory, -eINVAL},
			{"fifo", fifo, 0},
			{"reader", r, -eBADF},
			{"writer", w, -eBADF},
			{"null", null, -eNODEV},
		} {
			fd := p.newFD(&stdioFile{host: int(tc.file.Fd())})
			for _, cmd := range []uint64{44, 101} {
				want := int64(-eFAULT)
				if tc.want == -eBADF {
					want = -eBADF
				}
				if got := p.result(t, "fcntl", fd, cmd, 0); got != want {
					t.Errorf("%s fcntl(%d, NULL) = %d, want %d", tc.name, cmd, got, want)
				}
				hint := make([]byte, 24)
				if cmd == 44 {
					le.PutUint32(hint[8:], 1)
				} else {
					le.PutUint64(hint[16:], 1)
				}
				p.write(dataAddr, hint)
				if got := p.result(t, "fcntl", fd, cmd, dataAddr); got != tc.want {
					t.Errorf("%s fcntl(%d) = %d, want %d", tc.name, cmd, got, tc.want)
				}
			}
			p.closeFD(fd)
		}
	})
	if off, err := file.Seek(0, 1); err != nil || off != 3 {
		t.Fatalf("after read hints offset = %d, err = %v", off, err)
	}
}
