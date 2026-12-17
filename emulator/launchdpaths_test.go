package emulator

import (
	"os"
	"syscall"
	"testing"
)

func TestQueueDirectories(t *testing.T) {
	home, base := t.TempDir(), t.TempDir()
	for _, dir := range []string{home + "/empty", home + "/queue", base + "/queue", base + "/queue/subdir"} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("queue", home+"/alias"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", home+"/queue/link"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(home+"/file", nil, 0600); err != nil {
		t.Fatal(err)
	}
	m, _ := setupTestProcessBacked(t, BackendUnicorn, home, t.TempDir(), base)
	onMain(func() {
		for _, tc := range []struct {
			dirs []string
			want bool
		}{
			{[]string{"~/missing", "~/empty", "~/file"}, false},
			{[]string{"~/empty", "~/alias"}, true},
			{[]string{"/var/mobile/test/queue"}, true},
		} {
			j := &pathJob{PathJob: PathJob{User: true, QueueDirectories: tc.dirs, afterDemand: true}}
			j.expandPaths(GuestHome)
			if got := m.conditionsHold(j); got != tc.want {
				t.Errorf("queues %v: got %v, want %v", tc.dirs, got, tc.want)
			}
		}
	})
}

func TestQueueDirectoryRestart(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(home+"/queue", 0700); err != nil {
		t.Fatal(err)
	}
	entry := home + "/queue/.hidden"
	if err := os.WriteFile(entry, nil, 0600); err != nil {
		t.Fatal(err)
	}
	m, p := setupTestProcessBacked(t, BackendUnicorn, home, t.TempDir(), t.TempDir())
	onMain(func() {
		starts := 0
		j := &pathJob{PathJob: PathJob{Label: "queue", User: true, QueueDirectories: []string{GuestHome + "/queue"},
			Start: func() (*Guest, error) { starts++; return &Guest{}, nil },
		}}
		m.pathJobs = []*pathJob{j}
		child := siblingProcess(t, p, m.user.uid)
		child.plist = &Job{Label: j.Label, Agent: true}
		child.began = m.clock.now()
		child.exited = true
		m.pathJobEnded(child)
		if want := child.nextJobStart(); !j.due.Equal(want) {
			t.Errorf("restart due %v, want %v", j.due, want)
		}
		if err := os.Remove(entry); err != nil {
			t.Error(err)
			return
		}
		if m.pathsHold(j) {
			t.Error("empty queue still matches")
		}
		m.startPathJobs(child.nextJobStart())
		if starts != 1 {
			t.Errorf("got %d restarts after draining during throttle, want 1", starts)
		}
	})
}

func TestWatchPathsEvents(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(home+"/watched", 0700); err != nil {
		t.Fatal(err)
	}
	m, p := setupTestProcessBacked(t, BackendUnicorn, home, t.TempDir(), t.TempDir())
	onMain(func() {
		starts := 0
		job := PathJob{
			Label: "watch", User: true,
			WatchPaths: launchPaths([]any{"~/watched/", "/etc/config"}),
			Start: func() (*Guest, error) {
				starts++
				return &Guest{}, nil
			},
		}
		job.expandPaths(GuestHome)
		m.cfg.PathJobs = func() ([]PathJob, error) { return []PathJob{job}, nil }
		m.loadPathJobs()
		if !m.needsFileEvent(GuestHome+"/watched/sub") || m.needsFileEvent(GuestHome+"/watched.other") {
			t.Error("launchd watch should cover just the selected subtree")
		}
		p.tell(fseCreateFile, fsePart{path: GuestHome + "/watched.other"})
		if starts != 0 {
			t.Errorf("existing directory or sibling started the job")
		}
		change := fsePart{path: dataMount + GuestHome + "/watched/sub/file"}
		p.tell(fseChown, change)
		p.tell(fseContentModified, change)
		if starts != 1 {
			t.Errorf("got %d launches for nested changes before startup, want 1", starts)
		}
		child := siblingProcess(t, p, m.user.uid)
		child.plist = &Job{Label: job.Label, Agent: true}
		child.began = m.clock.now()
		m.pathJobStarted(job.key())
		p.tell(fseDelete, change)
		child.exited = true
		m.pathJobEnded(child)
		j := m.pathJobs[0]
		if !j.due.IsZero() {
			t.Errorf("change during a running job triggered restart at %v", j.due)
		}
		p.tell(fseRename, fsePart{path: "/private/etc/tmp"}, fsePart{path: "/private/etc/config"})
		if !j.due.Equal(child.nextJobStart()) {
			t.Errorf("rename into watched path due %v, want %v", j.due, child.nextJobStart())
		}
	})
}

// A path already on the data volume is told as it is, and a copy of a watched symbolic link by
// its descriptor (fclonefileat), which was not measured, stops the run though the copy is not
// watched.
func TestWatchPathsDataVolumeAndClonedLink(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(home+"/watched", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("x", home+"/copy"); err != nil {
		t.Fatal(err)
	}
	m, p := setupTestProcessBacked(t, BackendUnicorn, home, t.TempDir(), t.TempDir())
	onMain(func() {
		job := PathJob{Label: "watch", User: true, WatchPaths: launchPaths([]any{"~/watched/"}),
			Start: func() (*Guest, error) { return &Guest{}, nil }}
		job.expandPaths(GuestHome)
		m.cfg.PathJobs = func() ([]PathJob, error) { return []PathJob{job}, nil }
		m.loadPathJobs()
		for _, path := range []string{GuestHome + "/watched", dataMount + GuestHome + "/watched"} {
			if got := p.partOf(path, fileInfo{mode: syscall.S_IFDIR}).path; got != dataMount+GuestHome+"/watched" {
				t.Errorf("%s is told as %s", path, got)
			}
		}
		p.fds[9] = &symlinkFD{fdBase: fdBase{path: GuestHome + "/watched/link"}}
		var caught any
		func() {
			defer func() { caught = recover() }()
			p.write(dataAddr, append([]byte(GuestHome+"/copy"), 0))
			changes["fclonefileat"](p, []uint64{9, 0, dataAddr, 0})(0)
		}()
		if s, ok := caught.(stop); !ok || s.kind != StopUnimplemented {
			t.Errorf("a copy of a watched link by its descriptor: %v", caught)
		}
	})
}
