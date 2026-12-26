package emulator

import (
	"os"
	"os/exec"
	osuser "os/user"
	"path/filepath"
	"syscall"
	"testing"
)

// A Mac can write back through a mapping when fsetattrlist on the same
// file is forbidden. Deny only explicit timestamp edits on our own file.
func TestMappedFileDeniedTimes(t *testing.T) {
	who, err := osuser.Current()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(path, []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/bin/chmod", "+a", "user:"+who.Username+" deny writeattr", path).CombinedOutput(); err != nil {
		t.Skipf("host lacks file ACLs: %s (%v)", out, err)
	}
	p := newProcess(t)
	onMain(func() {
		host, err := syscall.Open(path, syscall.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := p.newFD(&hostFileFD{fdBase: fdBase{path: path, flags: 2}, host: host})
		defer p.closeFD(n)
		stat := func() [4]int64 {
			f, errno := p.describeFD(p.fds[n])
			if errno != 0 {
				t.Fatalf("fstat: %d", errno)
			}
			return f.times
		}
		for _, sync := range []bool{false, true} {
			at := sysMmap(p, []uint64{0, pageSize, protRead | protWrite, mapShared, n, 0})
			if at < 0 {
				t.Fatalf("mmap: %d", at)
			}
			before := stat()
			ch := byte('b')
			if sync {
				ch = 'c'
			}
			p.write(uint64(at), []byte{ch})
			p.m.beforeRead(host)
			if got, err := os.ReadFile(path); err != nil || string(got) != string(ch) {
				t.Fatalf("mapped data: %q, %v", got, err)
			}
			if read := stat(); read[1] != before[1] || read[2] != before[2] {
				t.Fatal("descriptor read advanced timestamps")
			}
			if sync && sysMsync(p, []uint64{uint64(at), 1, 16}) != 0 {
				t.Fatal("msync")
			}
			after := stat()
			if (after[1] != before[1]) != sync || (after[2] != before[2]) != sync {
				t.Fatalf("msync=%v: wrong writeback times", sync)
			}
			p.unmap(uint64(at), uint64(at)+pageSize)
			p.m.runDeferred()
			if last := stat(); last[1] != after[1] || last[2] == after[2] {
				t.Fatalf("msync=%v: last unmap should advance only ctime", sync)
			}
		}
		if _, err := syscall.Pwrite(host, []byte("d"), 0); err != nil {
			t.Fatal(err)
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(host, &st); err != nil || stat() != fileTimes(&st) {
			t.Errorf("guest kept stale times after a host write: %v", err)
		}
	})
}
