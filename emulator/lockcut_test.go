package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestSnapshotLockedOpen(t *testing.T) {
	data := t.TempDir()
	file := filepath.Join(data, "file")
	if err := os.WriteFile(file, []byte("sample"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", filepath.Join(data, "link")); err != nil {
		t.Fatal(err)
	}
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), data, "")
	const path = "/var/mobile/test/file"
	const link = "/var/mobile/test/link"
	const symlink = 0x200000
	if fd := p.doOpen(link, symlink|oSharedLock, 0); fd < 0 {
		t.Fatalf("open link: %d", fd)
	}
	held := p.doOpen(path, oExclusiveLock, 0)
	if held < 0 {
		t.Fatalf("holder: %d", held)
	}
	waitingFD := p.doOpen(path, oTruncate|oSharedLock, 0)
	if waitingFD < 0 || p.current.rangeWait == nil {
		t.Fatalf("waiting open: %d", waitingFD)
	}
	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir()}
	cfg.Mounts = []Mount{{Guest: "/var/mobile/test", Host: cfg.Data, Data: true}}
	var restored *Machine
	onMain(func() { restored, err = snap.Instantiate(cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	q := restored.Main()
	th := q.threads[0]
	hf := q.fds[uint64(waitingFD)].(*hostFileFD)
	var st syscall.Stat_t
	if err := syscall.Fstat(hf.host, &st); err != nil || st.Size != 6 || hf.cutWriter == nil {
		t.Fatalf("before unlock: size %d writer %v err %v", st.Size, hf.cutWriter, err)
	}
	q.closeFD(uint64(held))
	if th.rangeWait != nil || th.answer == nil || th.answer.carry || th.answer.x0 != uint64(waitingFD) {
		t.Fatalf("unlock: answer %+v wait %+v", th.answer, th.rangeWait)
	}
	if err := syscall.Fstat(hf.host, &st); err != nil || st.Size != 0 || hf.cutWriter != nil || hf.accessMode() != 0 {
		t.Fatalf("after unlock: size %d writer %v mode %d err %v", st.Size, hf.cutWriter, hf.accessMode(), err)
	}
	if n := q.doOpen(link, symlink|oExclusiveLock|flagNonblock, 0); n != -eAGAIN {
		t.Fatalf("link lock lost: %d", n)
	}
	if content, err := os.ReadFile(file); err != nil || string(content) != "sample" {
		t.Fatalf("original file: %q %v", content, err)
	}
}
