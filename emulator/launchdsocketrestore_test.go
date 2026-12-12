package emulator

import (
	"errors"
	"strings"
	"testing"
)

func TestSnapshotLaunchdSocketJobs(t *testing.T) {
	const label = "test.socketrestore"
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	job := SocketJob{Label: label, Sockets: map[string]any{
		"first":  map[string]any{"SockPathName": GuestHome + "/first"},
		"second": map[string]any{"SockPathName": GuestHome + "/second"},
	}}
	m.cfg.SocketJobs = func() ([]SocketJob, error) { return []SocketJob{job}, nil }
	m.loadJobSockets(p)
	if len(m.socketJobs) != 2 {
		t.Fatal("expected two armed sockets")
	}
	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()

	restore := func(load func() ([]SocketJob, error)) (*Machine, error) {
		cfg := SnapshotRunConfig{Config: Config{
			Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, SocketJobs: load,
		}}
		var restored *Machine
		var err error
		onMain(func() { restored, err = snap.Instantiate(cfg) })
		if restored != nil {
			t.Cleanup(func() { onMain(restored.Close) })
		}
		return restored, err
	}
	if _, err := restore(nil); err == nil {
		t.Fatal("restored armed sockets without a loader")
	}
	failure := errors.New("failed to read jobs")
	if _, err := restore(func() ([]SocketJob, error) { return nil, failure }); !errors.Is(err, failure) {
		t.Fatalf("loader error lost: %v", err)
	}
	for _, jobs := range [][]SocketJob{nil, {job}} {
		if _, err := restore(func() ([]SocketJob, error) { return jobs, nil }); err == nil || !strings.Contains(err.Error(), label) {
			t.Fatalf("expected error naming the missing or unstartable job, got %v", err)
		}
	}

	starts := 0
	job.Start = func() (*Guest, error) {
		starts++
		return &Guest{Executable: "/test"}, nil
	}
	restored, err := restore(func() ([]SocketJob, error) { return []SocketJob{job}, nil })
	if err != nil {
		t.Fatal(err)
	}
	files := restored.jobSockets[label]
	for _, name := range []string{"first", "second"} {
		if len(files[name]) != 1 || restored.socketJobs[files[name][0].sock] == nil {
			t.Fatalf("listener %s not restored", name)
		}
	}
	restored.socketAsked(restored.Main(), files["first"][0].sock)
	restored.socketAsked(restored.Main(), files["second"][0].sock)
	if starts != 1 || len(restored.socketJobs) != 0 {
		t.Fatalf("got %d starts and %d sockets still armed", starts, len(restored.socketJobs))
	}
}
