package emulator

import (
	"fmt"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// The standard input a run was started with is the host's, and where it is no terminal the host
// is asked whether it can be read: a file always can, a pipe when something is in it or nobody
// is left to write, and of nothing (/dev/null) poll says it is no descriptor to ask of while
// select finds it ready both ways. As measured on macOS 27.2.1 (tests/kernel/io/input.c, and by hand
// of a file and of pipes). When a guest waits on an empty host pipe/socket stdin in poll, select,
// kqueue or a read, hostStdin polls the host descriptor on a background goroutine (without
// consuming any bytes) and wakes the machine when data or EOF arrives.

type hostStdin struct {
	m      *Machine
	fd     int
	wakeR  int
	wakeW  int
	armCh  chan struct{}
	stopCh chan struct{}
	armed  bool // main-thread only: background goroutine is actively polling fd
	once   sync.Once
	wg     sync.WaitGroup
}

func (m *Machine) armHostStdin(hostFD int) {
	if m.hostStdin == nil {
		var pipeFDs [2]int
		if err := unix.Pipe(pipeFDs[:]); err != nil {
			stopf("hostStdin wake pipe: %v", err)
		}
		unix.CloseOnExec(pipeFDs[0])
		unix.CloseOnExec(pipeFDs[1])
		m.ensureEvents()
		h := &hostStdin{
			m:      m,
			fd:     hostFD,
			wakeR:  pipeFDs[0],
			wakeW:  pipeFDs[1],
			armCh:  make(chan struct{}, 1),
			stopCh: make(chan struct{}),
		}
		m.hostStdin = h
		h.wg.Add(1)
		go h.loop()
	}
	m.hostStdin.arm()
}

func (h *hostStdin) arm() {
	if h.armed {
		return
	}
	h.armed = true
	select {
	case h.armCh <- struct{}{}:
	default:
	}
}

func (h *hostStdin) loop() {
	defer h.wg.Done()
	pfds := []unix.PollFd{
		{Fd: int32(h.fd), Events: unix.POLLIN},
		{Fd: int32(h.wakeR), Events: unix.POLLIN},
	}
	for {
		select {
		case <-h.armCh:
		case <-h.stopCh:
			return
		}
		for {
			pfds[0].Revents, pfds[1].Revents = 0, 0
			n, err := unix.Poll(pfds, -1)
			if err != nil {
				if err == unix.EINTR {
					continue
				}
				return
			}
			if n == 0 {
				continue
			}
			if pfds[1].Revents != 0 {
				return
			}
			if pfds[0].Revents != 0 {
				fn := func() {
					h.armed = false
					h.m.stdinChanges++
					h.m.streamChanged(hostStdinKey)
				}
				select {
				case h.m.events <- fn:
				case <-h.m.quit:
					return
				case <-h.stopCh:
					return
				}
				break
			}
		}
	}
}

func (h *hostStdin) close() {
	h.once.Do(func() {
		close(h.stopCh)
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
	})
}

// isWaitableHostStdin reports whether f is a host piped/socket stdin descriptor that can become
// readable later from the host.
func (f *stdioFile) isWaitableHostStdin() bool {
	if f == nil {
		return false
	}
	k := f.input()
	return k == inputPipe || k == inputStream
}

// hostStdinRead reads a piped or socket stdin: what is there, up to what was asked for. With
// nothing there and somebody left to write, only the thread that reads waits, for the host.
// None asked for is none given at once, even of a descriptor that does not wait, as measured on
// macOS 27.3 of a pipe, a named pipe and a local socket.
func (p *Process) hostStdinRead(f *stdioFile, into []stretch) int64 {
	op := &pipeOp{f: f, into: into}
	for _, s := range into {
		op.room += s.size
	}
	if op.room == 0 {
		return 0
	}
	if r, ok := p.tryHostStdinRead(op); ok {
		return r
	}
	if f.status().flags&flagNonblock != 0 {
		return -eAGAIN
	}
	// The host is watched from here on, and not only once the machine is idle, which is when
	// checkHostStdin looks: one with other threads to run need never be.
	p.m.stdinWatched = true
	p.m.armHostStdin(f.host)
	// limit(diverge): a close of the descriptor by another thread does not end the read, which on macOS 27.3 ends of a pipe (0) and of a socket (EBADF).
	p.current.pipeOp = op
	p.wait(waitPipe, hostStdinKey, time.Time{}, result{})
	return 0
}

// hostStdinKey is what the readers of the host's stdin wait on: the number streamChanged is given
// when that changes, which is no pipe's or socket's.
const hostStdinKey = 0

// tryHostStdinRead gives a read what the host has now, and says whether that is the end of it.
func (p *Process) tryHostStdinRead(op *pipeOp) (int64, bool) {
	f := op.f.(*stdioFile)
	in := hostFDInput(f.host, f.input())
	if readable, _ := in.hostReadable(); readable {
		// What cannot be written to the guest's buffer stays in the pipe, as measured.
		size := op.room
		if there := uint64(in.hostBytesAvailable()); there > 0 {
			size = min(size, there)
			p.ensureWritable(op.into, size)
		}
		data := hostBuffer(size)
		n, err := syscall.Read(f.host, data)
		switch err {
		case nil:
			p.m.stdinChanges++
			p.put(op, data[:n])
			return int64(n), true
		case syscall.EAGAIN, syscall.EINTR: // another reader on the host had it first
		default:
			return hostErrno(err), true
		}
	}
	if op.trying { // another reader had it: this one waits for more
		p.m.armHostStdin(f.host)
	}
	return 0, false
}

// ensureWritable faults, as writing them would, unless the first n bytes of the pieces can be written.
func (p *Process) ensureWritable(into []stretch, n uint64) {
	for _, s := range into {
		size, addr := min(s.size, n), s.addr&tbiMask
		if size == 0 {
			continue
		}
		if addr+size > vaLimit {
			panic(fault{fmt.Sprintf("kernel access to guest memory %#x+%#x", addr, size)})
		}
		p.ensureProt(addr, size, true)
		n -= size
	}
}

// stdinFD is the host descriptor whose input a waiting thread's poll, select or read is for, or -1.
func (t *thread) stdinFD() int {
	switch {
	case t.polling != nil:
		return t.polling.stdinFD
	case t.selecting != nil:
		return t.selecting.stdinFD
	case t.kind == waitPipe && t.pipeOp != nil:
		if f, ok := t.pipeOp.f.(*stdioFile); ok {
			return f.host
		}
	}
	return -1
}

// XNU poll_nocancel installs an EV_ONESHOT read filter for POLLHUP.
// Unread data consumes that filter even if poll_callback masks POLLIN
// out of the result. A later EOF can wake a fresh poll but not this
// one. Linux poll does not consume the interest, so keep it per guest
// call and watch the host for POLLIN on both systems.
func (p *Process) pollEntry(w *polling, n int32, events uint16) (uint16, bool) {
	f, ok := p.fds[uint64(n)].(*stdioFile)
	if !ok || events&(pollReading|pollHangup) == 0 || !f.isWaitableHostStdin() {
		return p.polled(n, events)
	}
	hangupOnly := events&pollReading == 0
	if hangupOnly {
		if w.stdinHangupSpent {
			answer, known := p.polled(n, events&^pollHangup)
			return answer &^ pollHangup, known
		}
		events |= pollIn
	}
	answer, known := p.polled(n, events)
	if hangupOnly && answer&pollIn != 0 {
		w.stdinHangupSpent = true
		return answer &^ pollIn, known
	}
	w.stdinFD = f.host
	p.m.stdinWatched = true
	return answer, known
}

// checkHostStdin checks parked host-stdin waiters before sleeping in hostWait: if the stdin of
// a poll, a select or a read became readable or EOF since parking, it wakes it via streamChanged
// and returns true; if any waiter is blocked on a currently-empty stdin, it arms hostStdin.
func (m *Machine) checkHostStdin() bool {
	if !m.stdinWatched {
		return false // nothing has ever waited for one: there is none to find, in any process
	}
	empty := func(host int) bool {
		readable, _ := hostFDInput(host, inputPipe).hostReadable()
		return !readable
	}
	armFD := -1
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		for _, t := range p.threads {
			if t.state != waiting {
				continue
			}
			if fd := t.stdinFD(); fd >= 0 {
				if !empty(fd) {
					m.stdinChanges++
					m.streamChanged(hostStdinKey)
					return true
				}
				armFD = fd
			}
			if t.kevent != nil {
				for _, note := range t.kevent.q.notes {
					if !note.disabled && note.event.filter == filterRead {
						if sf, ok := p.fds[note.event.ident].(*stdioFile); ok && sf.isWaitableHostStdin() {
							if empty(sf.host) {
								if armFD < 0 {
									armFD = sf.host
								}
							} else if note.event.flags&evClear == 0 && note.event.fflags&noteLowWater == 0 {
								m.stdinChanges++
								return true
							}
						}
					}
				}
			}
		}
		if armFD < 0 {
			for _, q := range p.kqueues {
				for key, w := range q.pipes {
					if w.flags&evDisable == 0 && key.filter == filterRead {
						if sf, ok := p.fds[key.ident].(*stdioFile); ok && sf.isWaitableHostStdin() && empty(sf.host) {
							armFD = sf.host
							break
						}
					}
				}
			}
		}
	}
	if armFD >= 0 {
		m.armHostStdin(armFD)
	}
	return false
}

// stdinWaiterFD returns the host fd (>= 0) of an active waiter on a piped/socket
// host stdin descriptor, or -1 if no further host notification is needed
// (preventing level-triggered unix.Poll busy-spins on EV_CLEAR/EOF or NOTE_LOWAT).
func (m *Machine) stdinWaiterFD() int {
	empty := func(host int) bool {
		readable, _ := hostFDInput(host, inputPipe).hostReadable()
		return !readable
	}
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		for _, t := range p.threads {
			if t.state != waiting {
				continue
			}
			if fd := t.stdinFD(); fd >= 0 {
				// Readiness can arrive between checkHostStdin and hostLive.
				// Keep the outstanding notification alive until it is handled.
				if m.hostStdin != nil && m.hostStdin.armed || empty(fd) {
					return fd
				}
			}
			if t.kevent != nil {
				for _, note := range t.kevent.q.notes {
					if !note.disabled && note.event.filter == filterRead {
						if sf, ok := p.fds[note.event.ident].(*stdioFile); ok && sf.isWaitableHostStdin() && empty(sf.host) {
							return sf.host
						}
					}
				}
			}
		}
		for _, q := range p.kqueues {
			for key, w := range q.pipes {
				if w.flags&evDisable == 0 && key.filter == filterRead {
					if sf, ok := p.fds[key.ident].(*stdioFile); ok && sf.isWaitableHostStdin() && empty(sf.host) {
						return sf.host
					}
				}
			}
		}
	}
	return -1
}

type hostInput int

const (
	inputOther hostInput = iota // what was not measured
	inputFile
	inputNothing
	inputPipe
	inputStream  // host socket or non-bridged terminal on stdio (readable via poll, writable)
	inputOutPipe // host stdout or stderr pipe/socket (writable, not readable)
)

// nothingDevices are the host's /dev/null and /dev/zero, which poll, select and mmap were
// measured to answer alike.
var nothingDevices = sync.OnceValue(func() map[uint64]bool {
	are := map[uint64]bool{}
	for _, name := range []string{"/dev/null", "/dev/zero"} {
		var st syscall.Stat_t
		if syscall.Stat(name, &st) == nil {
			are[uint64(st.Rdev)] = true
		}
	}
	return are
})

type hostFDIO struct {
	host int
	in   hostInput
}

func hostFDInput(host int, in hostInput) hostFDIO {
	return hostFDIO{host: host, in: in}
}

// hostInputOf says what kind of thing a host or stdio descriptor is connected to.
func hostInputOf(host int, isStdio, stdin bool) hostInput {
	var st syscall.Stat_t
	if syscall.Fstat(host, &st) != nil {
		if isStdio && (host == 1 || host == 2) {
			return inputOutPipe
		}
		return inputOther
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		if isStdio {
			return inputFile
		}
	case syscall.S_IFCHR:
		if nothingDevices()[uint64(st.Rdev)] {
			return inputNothing
		}
		if isStdio && term.IsTerminal(host) {
			return inputStream
		}
	case syscall.S_IFIFO, syscall.S_IFSOCK:
		if isStdio {
			if stdin {
				if st.Mode&syscall.S_IFMT == syscall.S_IFIFO {
					return inputPipe
				}
				return inputStream
			}
			return inputOutPipe
		}
	}
	return inputOther
}

// hostReadable asks the host whether its pipe can be read now, and whether nobody is left to
// write to it. Hosts differ in what they say of an ended pipe with nothing in it; either way it
// can be read, of nothing.
func (f hostFDIO) hostReadable() (readable, ended bool) {
	asked := []unix.PollFd{{Fd: int32(f.host), Events: unix.POLLIN}}
	if n, err := unix.Poll(asked, 0); err != nil || n == 0 {
		return false, false
	}
	ended = asked[0].Revents&unix.POLLHUP != 0
	return ended || asked[0].Revents&unix.POLLIN != 0, ended
}

// hostBytesAvailable returns how many bytes are queued to read on a host pipe/socket descriptor.
func (f hostFDIO) hostBytesAvailable() int64 {
	if n, err := unix.IoctlGetInt(f.host, hostFIONREAD); err == nil && n > 0 {
		return int64(n)
	}
	return 0
}

// hostOutEnded returns whether the reader of a host stdout/stderr pipe has closed.
func (f hostFDIO) hostOutEnded() bool {
	asked := []unix.PollFd{{Fd: int32(f.host), Events: unix.POLLOUT}}
	if n, err := unix.Poll(asked, 0); err != nil || n == 0 {
		return false
	}
	return asked[0].Revents&(unix.POLLHUP|unix.POLLERR) != 0
}

// inputFiltered returns kqueue EVFILT_READ / EVFILT_WRITE state for a stdioFD, matching macOS 27.2.1.
func (f hostFDIO) inputFiltered(filter int16, least int64) (data int64, ended bool, minData int64, applies bool) {
	switch f.in {
	case inputPipe:
		if filter != filterRead {
			return 0, false, 0, false
		}
		readable, eof := f.hostReadable()
		avail := f.hostBytesAvailable()
		if avail == 0 && readable && !eof {
			avail = 1
		}
		return avail, eof, least, true
	case inputStream:
		if filter == filterWrite {
			return pipeSize, false, 1, true
		}
		readable, eof := f.hostReadable()
		avail := f.hostBytesAvailable()
		if avail == 0 && readable && !eof {
			avail = 1
		}
		return avail, eof, least, true
	case inputFile:
		if filter == filterWrite {
			return 1, false, 1, true
		}
		var st syscall.Stat_t
		if syscall.Fstat(f.host, &st) == nil {
			if pos, err := syscall.Seek(f.host, 0, 1); err == nil {
				return max(st.Size-pos, 0), false, 1, true
			}
		}
		return 0, false, 1, true
	case inputOutPipe:
		if filter != filterWrite {
			return 0, false, 0, false
		}
		if f.hostOutEnded() {
			return 0, true, pipeBuf, true
		}
		return pipeSize, false, pipeBuf, true
	}
	return 0, false, 0, false
}

// inputPolled is what poll answers of the run's standard input, or of /dev/null; false where
// nothing here says.
func (f hostFDIO) inputPolled(events uint16) (uint16, bool) {
	switch f.in {
	case inputFile:
		return events & (pollReading | pollWriting), true
	case inputNothing:
		return pollInvalid, true
	case inputPipe:
		readable, ended := f.hostReadable()
		switch {
		case ended && events != 0:
			return events&pollReading | pollHangup, true
		case readable:
			return events & pollReading, true
		}
		return 0, true
	case inputStream:
		readable, ended := f.hostReadable()
		var out uint16
		if events&pollWriting != 0 {
			out |= events & pollWriting
		}
		if ended {
			out |= events&pollReading | pollHangup
		} else if readable {
			out |= events & pollReading
		}
		return out, true
	case inputOutPipe:
		return events & pollWriting, true
	}
	return 0, false
}

// inputSelected says whether select finds the run's standard I/O, or /dev/null, ready to be
// read or written, and whether anything here says: a read-end pipe is found writable too, and a
// write-end pipe is writable only, as measured on macOS 27.2.1.
func (f hostFDIO) inputSelected(writing bool) (ready, known bool) {
	switch f.in {
	case inputFile, inputNothing:
		return true, true
	case inputPipe, inputStream:
		if writing {
			return true, true
		}
		readable, _ := f.hostReadable()
		return readable, true
	case inputOutPipe:
		return writing, true
	}
	return false, false
}

func (f hostFDIO) inputReady(writing bool) bool {
	ready, _ := f.inputSelected(writing)
	return ready
}
