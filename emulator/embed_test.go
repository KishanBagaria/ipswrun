package emulator

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestHostThread(t *testing.T) {
	th := newHostThread()
	defer th.end()
	did := 0
	th.do(func() { th.do(func() { did++ }) }) // what is done on it may do more on it
	func() {
		defer func() {
			if r := recover(); r != "ours" {
				t.Errorf("recovered %v, want the panic of what was done", r)
			}
		}()
		th.do(func() { panic("ours") })
	}()
	th.do(func() { did++ })
	(*hostThread)(nil).do(func() { did++ })
	if did != 3 {
		t.Errorf("%d of 3 were done", did)
	}
}

func TestStdin(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err = file.WriteString("of a file"); err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in    io.Reader
		kind  hostInput
		reads string
	}{
		{nil, inputNothing, ""},
		{(*os.File)(nil), inputNothing, ""},
		{strings.NewReader("of a reader"), inputPipe, "of a reader"},
		{file, inputFile, "of a file"},
	} {
		m := &Machine{}
		if err := m.openStdin(c.in); err != nil {
			t.Fatal(err)
		}
		if got := m.stdinFile().input(); got != c.kind {
			t.Errorf("%T: input %v, want %v", c.in, got, c.kind)
		}
		if got, err := io.ReadAll(m.stdin); string(got) != c.reads || err != nil {
			t.Errorf("%T: read %q, %v, want %q", c.in, got, err, c.reads)
		}
		m.closeStdin()
	}
	if _, err := file.Stat(); err != nil {
		t.Errorf("the run closed a file that is its caller's: %v", err)
	}
}

// giveStdin has a process read the test's own standard input.
func giveStdin(t *testing.T, p *Process) {
	p.m.closeStdin()
	if err := p.m.openStdin(os.Stdin); err != nil {
		t.Fatal(err)
	}
	p.fds[0] = p.m.stdinFile()
}

// A reader that fails gives the guest what it had, and the run its error.
func TestStdinFails(t *testing.T) {
	why := errors.New("ours")
	m := &Machine{clock: newClock()}
	if err := m.openStdin(io.MultiReader(strings.NewReader("some"), iotest.ErrReader(why))); err != nil {
		t.Fatal(err)
	}
	defer m.closeStdin()
	err := m.runUntil(t.Context(), func() error {
		if got, err := io.ReadAll(m.stdin); string(got) != "some" || err != nil {
			t.Errorf("read %q, %v", got, err)
		}
		return nil
	})
	if !errors.Is(err, why) {
		t.Errorf("the run's error is %v", err)
	}
}

func TestOwnDirs(t *testing.T) {
	run := Run{}
	owned, err := run.ownDirs()
	if err != nil || len(owned) != 2 || run.Home != owned[0] || run.Data != owned[1] {
		t.Errorf("a run that names none: %q, home %q, data %q, %v", owned, run.Home, run.Data, err)
	}
	removeAll(owned)
	if !(&Run{NoData: true}).ephemeral() || (&Run{Data: "d"}).ephemeral() || (&Run{Trace: true}).ephemeral() {
		t.Error("what is kept of a run is not told from what is not")
	}
	if owned, err := (&Run{NoData: true, Data: "d"}).ownDirs(); err == nil {
		removeAll(owned)
		t.Error("a run with no data volume was given one")
	}
	for _, run := range []Run{{Home: "h", Data: "d"}, {Home: "h", DataBase: "b"}, {Home: "h", NoData: true}} {
		if owned, err := run.ownDirs(); len(owned) != 0 || err != nil {
			removeAll(owned)
			t.Errorf("%+v: made %q, %v", run, owned, err)
		}
	}
}

func TestCanceled(t *testing.T) {
	why := errors.New("ours")
	timeout := &StopError{Kind: StopTimeout, Message: "timed out"}
	idle := &StopError{Kind: StopIdle, Message: "idle"}
	for _, c := range []struct {
		name  string
		first bool // done before the run
		ends  error
		kind  StopKind
	}{{"before", true, nil, StopCanceled}, {"during", false, timeout, StopCanceled}, {"as others of its guests ended", false, nil, StopCanceled}, {"as it stopped for another reason", false, idle, StopIdle}} {
		m := &Machine{clock: newClock()}
		ctx, cancel := context.WithCancelCause(t.Context())
		if c.first {
			cancel(why)
		}
		ran := false
		err := m.runUntil(ctx, func() error {
			ran = true
			// As a guest that computes: the alarm of the run's far deadline is what stops it.
			rang := make(chan struct{})
			var once sync.Once
			off := m.clock.alarm(m.clock.now().Add(time.Hour), func() { once.Do(func() { close(rang) }) })
			defer off()
			cancel(why)
			select {
			case <-rang:
			case <-time.After(10 * time.Second):
				t.Errorf("%s: the alarm did not ring", c.name)
			}
			(<-m.events)()
			if m.deadline.After(m.clock.now()) {
				t.Errorf("%s: the run has time left", c.name)
			}
			return c.ends
		})
		var stopped *StopError
		if !errors.As(err, &stopped) || stopped.Kind != c.kind || ran == c.first || errors.Is(err, why) != (c.kind == StopCanceled) {
			t.Errorf("%s: ran %v, error %v", c.name, ran, err)
		}
		cancel(nil)
	}
}

// A poll of standard input that a snapshot has waits, once restored, for the input given there,
// which is another descriptor of the host's.
func TestRestoredPollWaitsForItsOwnStdin(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	pipe := func() (r, w *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	was, _ := pipe()
	m.closeStdin()
	if err := m.openStdin(was); err != nil {
		t.Fatal(err)
	}
	p.fds[0] = m.stdinFile()
	poll := &polling{entries: le32(0, uint32(pollIn)), fds: dataAddr}
	if n, known := p.pollAll(poll); n != 0 || !known || poll.stdinFD != int(was.Fd()) {
		t.Fatalf("a poll of an empty pipe: %d, %v, for %d", n, known, poll.stdinFD)
	}
	p.current.state, p.current.kind, p.current.polling = waiting, waitSelect, poll
	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()

	now, _ := pipe()
	cfg := SnapshotRunConfig{Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn), Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: t.TempDir(), Stdin: now}
	cfg.Mounts = []Mount{{Guest: "/var/mobile/test", Host: cfg.Data, Data: true}}
	var restored *Machine
	onMain(func() { restored, err = snap.Instantiate(cfg) })
	if err != nil {
		t.Fatal(err)
	}
	defer onMain(restored.Close)
	if got := restored.Main().current.stdinFD(); got != int(now.Fd()) {
		t.Errorf("the restored poll is for descriptor %d, want %d (it was %d)", got, now.Fd(), was.Fd())
	}
}
