package emulator

import (
	"bytes"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A read of an empty pipe at fd 0 parks its thread, and is served by the host's notice alone, as
// in a machine that is never idle, and in one restored from a snapshot. As in
// TestHostStdinHangup, a worker has the pipe for its own standard input.
func TestHostStdinRead(t *testing.T) {
	const worker = "IPSW_TEST_STDIN_READ"
	if os.Getenv(worker) == "" {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		cmd := exec.Command(os.Args[0], "-test.run=^TestHostStdinRead$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), worker+"=1")
		cmd.Stdin = r
		cmd.ExtraFiles = []*os.File{w}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err = cmd.Start()
		w.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("%v: %s", err, out.String())
		}
		return
	}
	w := os.NewFile(3, "writer")
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	giveStdin(t, p)
	const second = dataAddr + 64
	first := p.current
	if r := sysRead(p, []uint64{0, dataAddr, 4}); r != 0 || first.state != waiting || first.pipeOp == nil {
		t.Fatalf("a read of an empty pipe: %d, state %v", r, first.state)
	}

	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()

	other := &thread{state: waiting, kind: waitPipe, key: hostStdinKey, order: first.order + 1,
		pipeOp: &pipeOp{f: p.fds[0], into: []stretch{{second, 4}}, room: 4}}
	p.threads = append(p.threads, other)
	// served has the machine do what the host brought, and never look for itself.
	served := func(m *Machine, th *thread) bool {
		for end := time.Now().Add(5 * time.Second); th.pipeOp != nil && time.Now().Before(end); {
			onMain(m.hostEvents)
			time.Sleep(time.Millisecond)
		}
		return th.pipeOp == nil
	}
	write := func(s string) {
		if _, err := w.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	write("abcd")
	if !served(m, first) || first.answer == nil || *first.answer != (result{x0: 4}) || string(p.read(dataAddr, 4)) != "abcd" {
		t.Fatalf("the first read: %+v", first.answer)
	}
	if other.pipeOp == nil {
		t.Fatal("one write answered two reads")
	}
	write("ef")
	if !served(m, other) || other.answer == nil || *other.answer != (result{x0: 2}) || string(p.read(second, 2)) != "ef" {
		t.Fatalf("the second read: %+v", other.answer)
	}

	cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir()}
	cfg.Mounts = []Mount{{Guest: "/var/mobile/test", Host: cfg.Data, Data: true}}
	var restored *Machine
	cfg.Stdin = os.Stdin
	onMain(func() { restored, err = snap.Instantiate(cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	q := restored.Main()
	idle := func() (found bool) {
		onMain(func() { found = restored.checkHostStdin() })
		return
	}
	if q.current.pipeOp == nil || idle() || restored.stdinWaiterFD() != 0 || !restored.hostLive() {
		t.Fatal("the restored read does not wait for the host")
	}
	w.Close()
	if !served(restored, q.current) || q.current.answer == nil || *q.current.answer != (result{}) {
		t.Fatalf("the restored read at the end: %+v", q.current.answer)
	}
}
