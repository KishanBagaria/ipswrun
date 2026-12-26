package emulator

import (
	"os"
	"os/exec"
	osuser "os/user"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A Mac can write back through a mapping when fsetattrlist on the same
// file is forbidden. Deny only explicit timestamp edits on our own file.
func TestMappedFileDeniedTimes(t *testing.T) {
	who, err := osuser.Current()
	if err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	path := filepath.Join(data, "data")
	if err := os.WriteFile(path, []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/bin/chmod", "+a", "user:"+who.Username+" deny writeattr", path).CombinedOutput(); err != nil {
		t.Skipf("host lacks file ACLs: %s (%v)", out, err)
	}
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), data, "")
	onMain(func() {
		const file = "/var/mobile/test/data"
		rw := p.doOpen(file, 2, 0)
		if rw < 0 {
			t.Fatalf("open: %d", rw)
		}
		n := uint64(rw)
		host := p.fds[n].(*hostFileFD).host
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
			if errno := sysFchown(p, []uint64{n, uint64(p.uid), uint64(noID)}); errno != 0 {
				t.Fatalf("fchown: %d", errno)
			}
			if next := stat(); next[1] != before[1] || next[2] == before[2] {
				t.Fatal("changing owner should advance only ctime")
			} else {
				before = next
			}
			if errno := sysFchmod(p, []uint64{n, 0600}); errno != 0 {
				t.Fatalf("fchmod: %d", errno)
			}
			if next := stat(); next[1] != before[1] || next[2] == before[2] {
				t.Fatal("changing mode should advance only ctime")
			} else {
				before = next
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
		want := stat()
		snap, err := m.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		defer snap.Close()
		for _, upper := range []string{t.TempDir(), data} {
			restored, err := snap.Instantiate(SnapshotRunConfig{
				Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn),
				Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: upper,
				Mounts: []Mount{{Guest: "/var/mobile/test", Host: upper, Data: true}},
			})
			if err != nil {
				t.Fatal(err)
			}
			q := restored.Main()
			info, errno := q.describeFD(q.fds[n])
			restored.Close()
			if errno != 0 || info.times[1] != want[1] || info.times[2] != want[2] {
				t.Errorf("after unmap, reused=%v: %v (errno %d), want %v", upper == data, info.times[1:3], errno, want[1:3])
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
