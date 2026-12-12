package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// Workqueue watches use watchedPipes instead of a user kqueue's
// descriptorStatus. Match pipeends.c on this path as well.
func TestPipeWrongEndWorkqueue(t *testing.T) {
	for _, filter := range []int16{filterRead, filterWrite} {
		buf := &pipe{size: pipeSize, readers: 1, writers: 1, data: []byte("abc")}
		f := &pipeFD{pipe: buf}
		if filter == filterRead {
			f.flags = flagWriteOnly
		}
		p := &Process{fds: map[uint64]fd{3: f}}
		q := &kqueue{pipes: map[pipeWatch]kevent{}}
		c := kevent{ident: 3, filter: filter, flags: evAdd | evClear, fflags: noteLowWater, data: 12345, ext: [4]uint64{2, 45}}
		if !p.changePipe(q, c) {
			t.Fatal("attach rejected")
		}
		check := func(count int) {
			t.Helper()
			p.watchedPipes(q)
			if len(q.ready) != count {
				t.Fatalf("filter %d: %#v, want %d events", filter, q.ready, count)
			}
			if count != 0 {
				e := q.ready[0]
				if e.flags&evEOF == 0 || e.data != 0 || e.fflags != 0 || e.ext != c.ext {
					t.Fatalf("EOF: %#v", e)
				}
			}
			q.ready = nil
		}
		check(0)
		if filter == filterRead {
			buf.readers = 0
		} else {
			buf.writers = 0
		}
		buf.changes++
		check(1)
		for key, w := range q.pipes {
			q.pipes[key] = fromSnapKevent(toSnapKevent(w))
		}
		check(0)
		if filter == filterWrite {
			buf.data = buf.data[1:]
			buf.changes++
			check(1)
		}
		p.changePipe(q, c)
		check(1)
	}
}

func TestPipeAllocationSnapshot(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	buf := &pipe{id: 1, readers: 1, writers: 1, size: pipeSize, alloc: pipeBuf}
	buf.grow(8191)
	buf.data = make([]byte, 8191)
	reader := &pipeFD{pipe: buf, refFD: refFD{refs: 1}}
	n := p.newFD(reader)
	reader.fcntlSpecial(p, 6, uint64(p.pid))
	reader.fcntlSpecial(p, 4, flagAsync)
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
	f := restored.Main().fds[n].(*pipeFD)
	got := f.pipe
	if f.flags&flagAsync == 0 || !got.async[pipeReadEnd] || got.owner[pipeReadEnd] != int32(p.pid) {
		t.Fatalf("restored SIGIO flags %#x async %v owners %v", f.flags, got.async, got.owner)
	}
	if got.alloc != 8192 || got.size != pipeSize {
		t.Fatalf("allocation after restore: %d/%d", got.alloc, got.size)
	}
	got.grow(pipeSize)
	if got.size != pipeSizeBig {
		t.Fatalf("allocation after second write: %d", got.size)
	}
}
