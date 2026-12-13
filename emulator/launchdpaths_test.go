package emulator

import (
	"os"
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
