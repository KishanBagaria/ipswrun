package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestSnapshotPendingPoll(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	fd := p.doOpen("/var/mobile/test/poll", 0x602, 0600)
	if fd < 0 {
		t.Fatalf("open: %d", fd)
	}
	p.write(dataAddr, le32(uint32(fd), pollWrite))
	if n := sysPoll(p, []uint64{dataAddr, 1, 500}); n != 0 || p.current.polling == nil {
		t.Fatalf("poll: %d", n)
	}
	// Guest memory no longer describes the watch the kernel installed.
	p.write(dataAddr, le32(0xffffffff, pollOut))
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
	id, _, ok := q.vnodeOf(q.fds[uint64(fd)])
	if !ok {
		t.Fatal("lost file")
	}
	restored.vnodeTold(id, noteWrite)
	q.serveKevents()
	if q.current.polling != nil || q.current.answer == nil || *q.current.answer != (result{x0: 1}) {
		t.Fatalf("watch did not wake: %+v", q.current.answer)
	}
	if q.u32(dataAddr) != uint32(fd) || q.u32(dataAddr+4) != pollWrite|pollWrite<<16 {
		t.Fatalf("copied out %x", q.read(dataAddr, 8))
	}
	if p.current.polling == nil || p.u32(dataAddr) != 0xffffffff || le.Uint16(p.current.polling.entries[6:]) != 0 {
		t.Fatal("snapshot shared poll state")
	}
}
