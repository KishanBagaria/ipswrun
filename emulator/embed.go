package emulator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync/atomic"
	"time"
)

// newDir makes a temporary directory, for at, that is the machine's own.
func newDir(at *string, kind string, owned *[]string) error {
	dir, err := os.MkdirTemp("", "ipswrun-"+kind+"-*")
	if err == nil {
		*at, *owned = dir, append(*owned, dir)
	}
	return err
}

// ownDirs gives a run that names no directory for its home, or for its data volume, a new one,
// as a new device has: they are removed once the machine is closed.
func (run *Run) ownDirs() (owned []string, err error) {
	if run.NoData && (run.Data != "" || run.DataBase != "") {
		return nil, errors.New("a run with NoData has no Data or DataBase")
	}
	if run.Home == "" {
		err = newDir(&run.Home, "home", &owned)
	}
	if err == nil && run.Data == "" && run.DataBase == "" && !run.NoData {
		err = newDir(&run.Data, "data", &owned)
	}
	if err != nil {
		removeAll(owned)
		return nil, err
	}
	return owned, nil
}

// limit is the time the guests have: with no timeout, all the clock can tell.
func (run *Run) limit() time.Duration {
	if run.Timeout == 0 {
		return math.MaxInt64
	}
	return run.Timeout
}

func removeAll(dirs []string) {
	for _, dir := range dirs {
		_ = os.RemoveAll(dir)
	}
}

// ephemeral says whether nothing the guests write as they are asked to end would be kept, before
// ownDirs has named directories that are not.
func (run *Run) ephemeral() bool {
	return run.Home == "" && run.Data == "" && len(run.Mounts) == 0 && len(run.Daemons) == 0 && !run.Trace && !run.TraceFilter.Active()
}

// runUntil runs the machine as Run does, and until ctx is done at most.
func (m *Machine) runUntil(ctx context.Context, run func() error) error {
	if err := ctx.Err(); err != nil {
		return canceled(ctx, nil)
	}
	m.ctx = ctx
	defer func() { m.ctx = nil }()
	m.ensureEvents()
	stop := context.AfterFunc(ctx, func() {
		// The run's time is up, now: a guest that computes is stopped by the clock, and a
		// machine that waits for the host is woken.
		m.clock.ringAll()
		m.post(func() { m.deadline = m.clock.now() })
	})
	err := run()
	var stopped *StopError
	if !stop() { // ctx was done before the run was
		if err == nil {
			// What its guests were doing after the main one exited was cut short.
			return canceled(ctx, &StopError{Message: "the guest had exited, and the run had not ended"})
		}
		if errors.As(err, &stopped) && stopped.Kind == StopTimeout {
			return canceled(ctx, stopped)
		}
	}
	if failed := m.stdinErr.Load(); err == nil && failed != nil {
		return fmt.Errorf("the guests' standard input ended early: %w", *failed)
	}
	return err
}

// context is what the run is until.
func (m *Machine) context() context.Context {
	if m.ctx == nil {
		return context.Background()
	}
	return m.ctx
}

// canceled is the error of a run whose context was done: at says where the guests were, if they ran.
func canceled(ctx context.Context, at *StopError) error {
	cause := context.Cause(ctx)
	if at == nil {
		return &StopError{Message: "canceled before the guests ran: " + cause.Error(), Kind: StopCanceled, Cause: cause}
	}
	e := *at
	e.Message, e.Kind, e.Cause = "canceled: "+cause.Error()+" ("+at.Message+")", StopCanceled, cause
	return &e
}

// openStdin makes in the guests' standard input: a file as it is, and anything else through a
// pipe that a goroutine fills (see Run.Stdin). With none the guests read nothing.
func (m *Machine) openStdin(in io.Reader) error {
	if f, ok := in.(*os.File); ok && f == nil {
		in = nil
	}
	switch in := in.(type) {
	case nil:
		f, err := os.Open(os.DevNull)
		if err != nil {
			return err
		}
		m.stdin, m.ownsStdin = f, true
	case *os.File:
		m.stdin = in
	default:
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		m.stdin, m.stdinPipe, m.ownsStdin = r, w, true
		from := &failing{Reader: in, err: &m.stdinErr}
		go func() {
			_, _ = io.Copy(w, from) // an error to write is that nobody reads any more
			w.Close()
		}()
	}
	return nil
}

// failing keeps the error a reader fails with, before who reads it sees the end.
type failing struct {
	io.Reader
	err *atomic.Pointer[error]
}

func (f *failing) Read(b []byte) (int, error) {
	n, err := f.Reader.Read(b)
	if err != nil && err != io.EOF {
		f.err.Store(&err)
	}
	return n, err
}

func (m *Machine) closeStdin() {
	if m.ownsStdin {
		m.stdin.Close()
	}
	if m.stdinPipe != nil {
		m.stdinPipe.Close() // the goroutine may stay in a Read, and is not to keep it open
	}
	m.stdin, m.stdinPipe, m.ownsStdin = nil, nil, false
}

// stdinFile is a descriptor of the guests' standard input.
func (m *Machine) stdinFile() *stdioFile {
	return &stdioFile{host: int(m.stdin.Fd()), stdin: true}
}
