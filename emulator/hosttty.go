package emulator

import (
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// HostTerminal connects the guest's controlling terminal (/dev/ttys000) to the host terminal the
// run was started at: raw host input is fed into the emulated terminal's line discipline, terminal
// output is written directly to Out, and host window resizes (SIGWINCH) update the terminal's size
// and deliver SIGWINCH to the guest's foreground process group.
type HostTerminal struct {
	In  *os.File // host terminal input (typically os.Stdin)
	Out *os.File // host terminal output (typically os.Stdout)
	// ErrIsTTY attaches guest fd 2 to the same terminal when stderr also goes to the host terminal;
	// when false (e.g. stderr redirected), guest fd 2 stays a separate stdio stream.
	ErrIsTTY bool
	// BeforeStart, if non-nil, is called right before the host terminal enters raw mode (for
	// example to clear a status line before the guest draws to the screen).
	BeforeStart func()
	// OnRestore, if non-nil, is called with a callback that restores the host terminal's original
	// mode (and with nil once restored), so a signal handler can restore the terminal on SIGTERM.
	OnRestore func(restore func())
}

type hostTTY struct {
	m      *Machine
	cfg    *HostTerminal
	t      *terminal
	inFD   int
	outFD  int
	out    io.Writer
	saved  *term.State
	wakeR  int
	wakeW  int
	stopCh chan struct{}
	eof    bool
	once   sync.Once
	wg     sync.WaitGroup
}

// attachHostTTY gives the main process an emulated controlling terminal backed by cfg.
func (m *Machine) attachHostTTY(p *Process, cfg *HostTerminal) {
	if cfg == nil || cfg.In == nil || cfg.Out == nil {
		return
	}
	m.ensureEvents()
	m.pipes++
	t := &terminal{id: m.pipes, number: 0, clock: m.clock}
	t.reset()
	t.firsts, t.seconds, t.was, t.granted, t.unlocked, t.owner = 1, 1, true, true, true, p.uid
	if cols, rows, err := term.GetSize(int(cfg.Out.Fd())); err == nil && cols > 0 && rows > 0 {
		t.size = [4]uint16{uint16(rows), uint16(cols), 0, 0}
	}
	m.terminals = []*terminal{t}

	refs := 2
	if cfg.ErrIsTTY {
		refs = 3
	}
	f := &ttyFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: refs}, tty: t} // O_RDWR shared across 0, 1 (and 2 if TTY)
	p.fds[0] = f
	p.fds[1] = f
	if cfg.ErrIsTTY {
		p.fds[2] = f
	}
	p.takeTerminal(t)
	m.hostTTY = &hostTTY{
		m:     m,
		cfg:   cfg,
		t:     t,
		inFD:  int(cfg.In.Fd()),
		outFD: int(cfg.Out.Fd()),
		out:   cfg.Out,
		wakeR: -1,
		wakeW: -1,
	}
}

func (h *hostTTY) start() error {
	if h.cfg.BeforeStart != nil {
		h.cfg.BeforeStart()
	}
	saved, err := term.MakeRaw(h.inFD)
	if err != nil {
		return err
	}
	h.saved = saved
	if h.cfg.OnRestore != nil {
		h.cfg.OnRestore(func() {
			_ = term.Restore(h.inFD, saved)
		})
	}

	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		_ = term.Restore(h.inFD, saved)
		h.saved = nil
		return err
	}
	unix.CloseOnExec(pipeFDs[0])
	unix.CloseOnExec(pipeFDs[1])
	h.wakeR, h.wakeW = pipeFDs[0], pipeFDs[1]
	h.stopCh = make(chan struct{})

	// Read raw bytes from host stdin using poll + self-pipe so close() exits cleanly without
	// leaving a goroutine blocked on os.Stdin after the guest finishes.
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		var buf [256]byte
		pfds := []unix.PollFd{
			{Fd: int32(h.inFD), Events: unix.POLLIN},
			{Fd: int32(h.wakeR), Events: unix.POLLIN},
		}
		for {
			pfds[0].Revents, pfds[1].Revents = 0, 0
			_, err := unix.Poll(pfds, -1)
			if err == unix.EINTR {
				continue
			}
			if err != nil || pfds[1].Revents != 0 {
				return
			}
			if pfds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) == 0 {
				continue
			}
			n, rerr := unix.Read(h.inFD, buf[:])
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				h.m.post(func() {
					if len(h.m.procs) == 0 || h.t.firsts == 0 {
						return
					}
					p := h.m.procs[0]
					p.terminalType(h.t, chunk)
					p.terminalChanged(h.t)
				})
				continue
			}
			if rerr == unix.EINTR || rerr == unix.EAGAIN {
				continue
			}
			h.m.post(func() {
				h.eof = true
				h.t.firsts = 0
				if len(h.m.procs) > 0 {
					h.m.procs[0].terminalChanged(h.t)
				}
			})
			return
		}
	}()

	// Watch host terminal resizes and forward SIGWINCH to the guest foreground process group.
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		defer signal.Stop(winch)
		for {
			select {
			case <-h.stopCh:
				return
			case <-winch:
				cols, rows, err := term.GetSize(h.outFD)
				if err != nil || cols <= 0 || rows <= 0 {
					continue
				}
				size := [4]uint16{uint16(rows), uint16(cols), 0, 0}
				h.m.post(func() {
					if size != h.t.size {
						h.t.size = size
						h.m.signalFront(h.t, sigWindow)
					}
				})
			}
		}
	}()
	return nil
}

func (m *Machine) flushHostTTY(t *terminal) {
	h := m.hostTTY
	if h == nil || h.t != t || len(t.shown) == 0 {
		return
	}
	_, _ = h.out.Write(t.shown)
	t.shown = t.shown[:0]
}

func (h *hostTTY) close() {
	h.once.Do(func() {
		if h.stopCh != nil {
			close(h.stopCh)
		}
		if h.wakeW >= 0 {
			_, _ = unix.Write(h.wakeW, []byte{0})
		}
		h.wg.Wait()
		if h.wakeR >= 0 {
			_ = unix.Close(h.wakeR)
			h.wakeR = -1
		}
		if h.wakeW >= 0 {
			_ = unix.Close(h.wakeW)
			h.wakeW = -1
		}
		if h.saved != nil {
			_ = term.Restore(h.inFD, h.saved)
			h.saved = nil
			if h.cfg.OnRestore != nil {
				h.cfg.OnRestore(nil)
			}
		}
	})
}
