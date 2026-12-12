package emulator

import (
	"testing"

	"github.com/KishanBagaria/ipswrun/rangefs"
)

func TestSnapshotImageLockIdentity(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		const id = 1<<55 + 73
		open := func(q *Process, path, vol string, number uint64) uint64 {
			inode := inodeOf(rangefs.Entry{Volume: vol, ObjectID: number, Links: 10})
			return q.newFD(&dataFile{memFile: memFile{fdBase: fdBase{path: path}, inode: inode}})
		}
		a := open(p, "/one", rangefs.FileSystem, id)
		if sysFlock(p, []uint64{a, lockExclusive | lockNonblock}) != 0 {
			t.Error("could not acquire image lock")
			return
		}
		snap, err := m.Snapshot()
		if err != nil {
			t.Error(err)
			return
		}
		defer snap.Close()
		r, err := snap.Instantiate(SnapshotRunConfig{Config: Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache}})
		if err != nil {
			t.Error(err)
			return
		}
		defer r.Close()
		q := r.Main()
		if info, errno := q.describeFD(q.fds[a]); errno != 0 || info.linkCount() != 10 {
			t.Errorf("restored links = %d, errno = %d", info.linkCount(), errno)
		}
		b := open(q, "/two", rangefs.FileSystem, id)
		if got := sysFlock(q, []uint64{b, lockShared | lockNonblock}); got != -eAGAIN {
			t.Errorf("alias lost conflict: %d", got)
		}
		for _, other := range []uint64{open(q, "/three", rangefs.SystemOS, id), open(q, "/four", rangefs.FileSystem, 73)} {
			if got := sysFlock(q, []uint64{other, lockExclusive | lockNonblock}); got != 0 {
				t.Errorf("unrelated inode conflict: %d", got)
			}
		}
		q.closeFD(a)
		if got := sysFlock(q, []uint64{b, lockShared | lockNonblock}); got != 0 {
			t.Errorf("lock survived final close: %d", got)
		}
	})
}

func TestLegacyImageLockNames(t *testing.T) {
	const path = "/link"
	m := Machine{lockNames: map[string]uint64{path: 0}}
	old := &dataFile{memFile: memFile{fdBase: fdBase{path: path}}}
	current := &cacheFile{memFile: memFile{fdBase: fdBase{path: path}, inode: &Inode{ObjectID: 42}}}
	link := &symlinkFD{fdBase: fdBase{path: path}, inode: &Inode{ObjectID: 43}, system: true}
	a, okA := m.imageLockID(old, false)
	b, okB := m.imageLockID(current, true)
	c, okC := m.imageLockID(link, true)
	if !okA || !okB || !okC || a != b || a == c {
		t.Errorf("old %v, reopened %v, link %v", a, b, c)
	}
}
