package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestSnapshotConfined(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	n := p.doOpen("/var/mobile/test/lock", 0x602, 0600)
	if n < 0 {
		t.Fatalf("open: %d", n)
	}
	fd := uint64(n)
	p.noFork(fd, true)
	if r := sysFcntl(p, []uint64{fd, 95, 1}); r != 0 {
		t.Fatalf("F_SETCONFINED: %d", r)
	}
	p.write(dataAddr, append(le64(0, 1), le64(lockWrite<<32)...))
	if r := sysFcntl(p, []uint64{fd, 90, dataAddr}); r != 0 {
		t.Fatalf("F_OFD_SETLK: %d", r)
	}
	std := p.newFD(&stdioFile{host: 1})
	p.noFork(std, true)
	dup := p.dupFD(std, 0, false)
	if dup < 0 {
		t.Fatal(dup)
	}
	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	// Older checkpoints did not record stdio references.
	for i := range snap.state.Statuses {
		if snap.state.Statuses[i].ConfinedPID == 0 {
			snap.state.Statuses[i].Descriptors = 0
		}
	}
	cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir()}
	cfg.Mounts = []Mount{{Guest: "/var/mobile/test", Host: cfg.Data, Data: true}}
	var restored *Machine
	onMain(func() { restored, err = snap.Instantiate(cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	q := restored.Main()
	if !fdConfined(q.fds[fd]) || sysFileportMakeport(q, []uint64{fd, dataAddr}) != -eINVAL {
		t.Fatal("confined descriptor can escape through a fileport")
	}
	other := q.doOpen("/var/mobile/test/lock", 2, 0)
	if other < 0 || sysFcntl(q, []uint64{uint64(other), 92, dataAddr}) != 0 || q.u32(dataAddr+16) != q.pid {
		t.Fatalf("lost lock holder: %x", q.read(dataAddr, 24))
	}
	if r := sysFcntl(q, []uint64{std, 95, 1}); r != -eAGAIN {
		t.Fatalf("confine duplicated stdio: %d", r)
	}
	q.closeFD(uint64(dup))
	if r := sysFcntl(q, []uint64{std, 95, 1}); r != 0 || !fdConfined(q.fds[std]) {
		t.Fatalf("confine after last duplicate closed: %d", r)
	}
}
