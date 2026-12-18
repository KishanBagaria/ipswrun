package emulator

import (
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A time asked to move in the second it last moved in is left, and then moved to no later than
// a second after itself, at the microseconds of when it is asked about (dn_times_locked).
func TestDevfsTimesLazy(t *testing.T) {
	at := func(seconds float64) time.Time { return time.Unix(0, int64(seconds*1e9)) }
	made := int64(5e9)
	d := devfsTimes{Access: made, Modify: made, Change: made}
	d.consider(at(10.5), true, false) // of an earlier second: now
	if d.Access != 10_500_000_000 || d.Accessed {
		t.Fatalf("a read at 10.5 left access %d, pending %v", d.Access, d.Accessed)
	}
	d.consider(at(10.7), true, false) // in that second: left
	if d.Access != 10_500_000_000 || !d.Accessed {
		t.Fatalf("a read at 10.7 left access %d, pending %v", d.Access, d.Accessed)
	}
	d.move(at(12.3000014), false, false) // asked about two seconds on: a second after it, at the asking's microseconds
	if d.Access != 11_300_001_000 || d.Accessed {
		t.Fatalf("asked at 12.3000014, access is %d, pending %v", d.Access, d.Accessed)
	}
	if d.Modify != made || d.Change != made {
		t.Fatalf("reads moved modification %d and change %d", d.Modify, d.Change)
	}
	d.consider(at(12.4), false, true) // a write: modification and change now
	d.consider(at(12.6), false, true)
	d.move(at(12.8), false, false)
	if d.Modify != 12_800_000_000 || d.Change != 12_800_000_000 || d.Access != 11_300_001_000 {
		t.Fatalf("writes at 12.4 and 12.6 asked at 12.8: %+v", d)
	}
}

// A snapshot restored at another time keeps the device nodes' times as of kern.boottime: one
// made at boot is of the restored machine's boot, and one moved since as far after it as before.
func TestDevfsTimesSnapshot(t *testing.T) {
	m, _ := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	m.deviceTimes("/dev/zero", m.clock.wall())
	m.deviceUsed("/dev/null", m.clock.wall(), false)
	boot := m.clock.reportedBoot().UnixNano()
	was := m.devTimes["/dev/null"]
	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	snap.state.ClockElapNs += int64(90 * time.Minute) // restored as if an hour and a half later
	cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir()}
	var restored *Machine
	onMain(func() { restored, err = snap.Instantiate(cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	rboot := restored.clock.reportedBoot().UnixNano()
	if rboot == boot {
		t.Fatal("the restored machine came up when the first did")
	}
	if z := restored.devTimes["/dev/zero"]; z.Access != rboot || z.Modify != rboot || z.Change != rboot {
		t.Errorf("/dev/zero restored %+v, want all at the boot %d", z, rboot)
	}
	if n := restored.devTimes["/dev/null"]; n.Access-rboot != was.Access-boot || n.Change != rboot {
		t.Errorf("/dev/null restored %+v from %+v, boot %d then %d", n, was, boot, rboot)
	}
}

// A read of /dev/null where it is open only to be written, and a write of nothing, move no time;
// a read of nothing moves the time of access.
func TestDevfsTimesRefused(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	wr, rw := p.doOpen("/dev/null", 1, 0), p.doOpen("/dev/null", 2, 0)
	if wr < 0 || rw < 0 {
		t.Fatalf("open /dev/null: %d %d", wr, rw)
	}
	if r := sysRead(p, []uint64{uint64(wr), 0, 1}); r != -eBADF {
		t.Fatalf("read where it is open only to be written: %d", r)
	}
	sysWrite(p, []uint64{uint64(rw), 0, 0})
	if _, ok := m.devTimes["/dev/null"]; ok {
		t.Fatalf("a refused read or a write of nothing moved /dev/null's times: %+v", m.devTimes["/dev/null"])
	}
	sysRead(p, []uint64{uint64(rw), 0, 0})
	if n, ok := m.devTimes["/dev/null"]; !ok || n.Access == n.Change && !n.Accessed {
		t.Fatalf("a read of nothing left /dev/null's times %+v", n)
	}
}
