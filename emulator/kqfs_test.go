package emulator

import "testing"

func TestFilesystemEvents(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), t.TempDir())
	onMain(func() {
		starts := 0
		m.cfg.PathJobs = func() ([]PathJob, error) {
			return []PathJob{{Label: "mount", User: true, StartOnMount: true, Start: func() (*Guest, error) { starts++; return &Guest{}, nil }}}, nil
		}
		m.loadPathJobs()
		q := &userKqueue{}
		p.newFD(q)
		change := func(id uint64, flags uint16, mask uint32) {
			if err := p.changeNote(q, kevent{filter: filterFS, ident: id, flags: flags, fflags: mask, data: 123}); err != 0 {
				t.Fatalf("change: %d", err)
			}
		}
		change(0, evAdd, 0)
		change(1, evAdd|evOneshot, vqMount)
		change(2, evAdd|evDisable, vqUnmount)
		work := p.kqueue(77)
		p.change(work, []kevent{{filter: filterFS, flags: evAdd, fflags: vqMount}})
		m.filesystemEvent(vqUnmount)
		m.filesystemEvent(vqUpdate)
		if starts != 0 {
			t.Error("agent started without mount")
		}
		m.filesystemEvent(vqMount)
		if starts != 1 {
			t.Errorf("mount launched %d jobs", starts)
		}
		if count, _ := p.userKqueueReadyCount(q, m.clock.now()); count != 2 {
			t.Errorf("ready count %d", count)
		}
		events := p.pollNotes(q, 5)
		if len(events) != 2 || events[0].fflags != vqMount|vqUnmount|vqUpdate || events[0].data != 0 || events[0].flags != evAdd|evClear || events[1].fflags != vqMount {
			t.Errorf("mount delivery %+v", events)
		}
		if len(q.notes) != 2 || len(p.pollNotes(q, 5)) != 0 {
			t.Error("oneshot or clear failed")
		}
		change(2, evEnable, vqMount)
		if got := p.pollNotes(q, 5); len(got) != 1 || got[0].fflags != vqUnmount {
			t.Errorf("disabled delivery %+v", got)
		}
		if got := p.pollNotes(work.fs, 5); len(got) != 1 || got[0].fflags != vqMount {
			t.Errorf("workloop delivery %+v", got)
		}
	})
}

func TestMountOnSnapshotResume(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	dir := t.TempDir()
	onMain(func() {
		starts := 0
		m.cfg.PathJobs = func() ([]PathJob, error) {
			return []PathJob{{Label: "mount", User: true, StartOnMount: true, Start: func() (*Guest, error) { starts++; return &Guest{}, nil }}}, nil
		}
		m.loadPathJobs()
		q := &userKqueue{eventSize: keventSize32}
		fd := p.newFD(q)
		watch := kevent{filter: filterFS, flags: evAdd, fflags: vqMount | vqUpdate}
		if err := p.changeNote(q, watch); err != 0 {
			t.Fatal(err)
		}
		p.change(p.kqueue(17), []kevent{watch})
		m.filesystemEvent(vqUpdate)
		snap, err := m.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		defer snap.Close()
		const path = "/Volumes/ExternalTestVolume"
		for _, add := range []bool{false, true} {
			cfg := Config{Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, PathJobs: m.cfg.PathJobs}
			want := uint32(vqUpdate)
			if add {
				cfg.Mounts = []Mount{{Guest: path, Host: dir}}
				want |= vqMount
			}
			r, err := snap.Instantiate(SnapshotRunConfig{Config: cfg})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if (starts == 1) != add {
				t.Errorf("added %t: got %d starts", add, starts)
			}
			main := r.Main()
			if main.fds[fd].(*userKqueue).eventSize != keventSize32 {
				t.Fatal("lost kevent ABI")
			}
			if target, ok := main.resolveMeta(path); add && (!ok || target.root == nil) {
				t.Error("new mount not visible")
			}
			for _, queue := range []*userKqueue{main.fds[fd].(*userKqueue), main.kqueue(17).fs} {
				if got := main.pollNotes(queue, 1); len(got) != 1 || got[0].fflags != want {
					t.Errorf("added %t: got %+v want %#x", add, got, want)
				}
			}
		}
	})
}
