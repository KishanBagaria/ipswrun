package emulator

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// TCP beyond the machine, for a run that was given the network (Config.Network): a socket that
// connects to an address that is not the machine's own has a socket of the host's from then on,
// and the host's kernel makes the connection. The emulated machine's address on the network is
// the host's. As measured on macOS 27.2.1 (tests/kernel/sockets/outbound.c, against a server at
// the Mac's own address on its network), but for what is said to be from the source.
//
// The other end is an end of the emulator's own, as the one made for a connection that is
// accepted (tcpConnect), which no guest has: the guest's socket's peer. What the guest sends is
// taken over into that end's data by tcpFlush as if another program were to read it there, and
// written to the host's socket from there; what the host's socket yields is put into that end's
// out and taken over by tcpFlush into the guest's. So what a guest's socket holds, when it
// waits, and what poll, select and a kqueue say of it are what was measured of a connection
// within the machine. What the host's kernel says is passed on as a Mac's answer where it is
// one: what connect comes to, what ends a connection and why, and the two names.
//
// The machine runs on one thread and nothing else touches what is its own. What waits on the
// host (for a connection to be made, for bytes to come, for bytes to be taken) does so in a
// goroutine that then posts what happened as a function for the machine to run between two
// stretches of emulation (hostEvents), or while no thread can run (hostWait).
type outbound struct {
	m      *Machine
	s      *socket // the guest's
	remote *socket // the end that stands for the other, once there is a connection
	file   *os.File
	raw    syscall.RawConn
	// connecting says the connection is on its way; writing that some of what the guest sent is
	// with the host now; held that what the host last yielded has not all been taken by the
	// guest's socket, for which the reading waits; ended that the host has said no more comes;
	// shut that the host was told the guest sends no more; gone that the host's socket is closed.
	connecting, writing, held, ended, shut, gone bool
	said                                         [2][]byte     // what the host said of its socket (TCP_INFO, TCP_CONNECTION_INFO) as it was closed
	taken                                        chan struct{} // told when what was held is taken
	done                                         chan struct{} // closed with the host's socket
}

// hostChunk is the most read from the host, or written to it, at once.
const hostChunk = 65536

// ensureEvents allocates the host-event channel and quit channel used by outbound sockets and
// interactive host terminals.
func (m *Machine) ensureEvents() {
	if m.events == nil {
		m.events, m.quit = make(chan func(), 64), make(chan struct{})
	}
	if m.hosts == nil {
		m.hosts = map[*outbound]bool{}
	}
}

// post gives the machine something to do that a goroutine found out.
func (m *Machine) post(f func()) {
	select {
	case m.events <- f:
	case <-m.quit:
	}
}

// hostEvents does what was posted, without waiting for more.
func (m *Machine) hostEvents() {
	for {
		select {
		case f := <-m.events:
			f()
		default:
			return
		}
	}
}

// hostWait waits for something to be posted, until a time of the machine's clock at most, and
// does it. False is that the time came first.
func (m *Machine) hostWait(limit time.Time) bool {
	wait := limit.Sub(m.clock.now())
	if wait <= 0 {
		return false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case f := <-m.events:
		f()
		return true
	case <-timer.C:
		return false
	}
}

// hostLive says whether the host may yet bring something for a thread that waits: a
// connection is on its way, or one is there that has not ended, or has more to take, or an
// interactive host terminal or armed host-stdin waiter is still open.
func (m *Machine) hostLive() bool {
	if m.hostTTY != nil && !m.hostTTY.eof || m.dnsActive > 0 || len(m.udpHosts) > 0 || len(m.icmpHosts) > 0 || (m.hostStdin != nil && m.hostStdin.armed && m.stdinWaiterFD() >= 0) {
		return true
	}
	for o := range m.hosts {
		if o.connecting || o.remote != nil && (!o.ended || o.writing || len(o.remote.data) > 0) {
			return true
		}
	}
	return false
}

// hostOwes says whether something a guest sent has not been given to the host yet, which a
// run that is over waits for as a kernel goes on sending what a program that exited had sent.
func (m *Machine) hostOwes() bool {
	for o := range m.hosts {
		if o.remote != nil && (o.writing || len(o.remote.data) > 0 || o.s.tcp.closed && len(o.s.tcp.out) > 0) {
			return true
		}
	}
	return false
}

// hostClose closes every socket of the host's a run had and stops any host terminal/stdin bridges.
func (m *Machine) hostClose() {
	if m.quit != nil && !m.quitted {
		m.quitted = true
		close(m.quit)
	}
	if m.hostTTY != nil {
		m.hostTTY.close()
	}
	if m.hostStdin != nil {
		m.hostStdin.close()
	}
	for o := range m.hosts {
		o.close()
	}
	for o := range m.udpHosts {
		o.close()
	}
	for o := range m.icmpHosts {
		o.close()
	}
}

// hostAddress is an address a guest gave (a sockaddr_in, or a sockaddr_in6 for a socket of the
// newer domain) as the host is told it.
func hostAddress(b []byte, six bool) unix.Sockaddr {
	port := int(b[2])<<8 | int(b[3])
	if six {
		return &unix.SockaddrInet6{Port: port, Addr: [16]byte(b[8:24]), ZoneId: le.Uint32(b[24:])}
	}
	return &unix.SockaddrInet4{Port: port, Addr: [4]byte(b[4:8])}
}

// darwinName is an address the host says as a guest reads it.
func darwinName(address unix.Sockaddr) []byte {
	switch a := address.(type) {
	case *unix.SockaddrInet4:
		name := make([]byte, 16)
		name[0], name[1], name[2], name[3] = 16, domainInternet, byte(a.Port>>8), byte(a.Port)
		copy(name[4:], a.Addr[:])
		return name
	case *unix.SockaddrInet6:
		name := make([]byte, 28)
		name[0], name[1], name[2], name[3] = 28, domainSix, byte(a.Port>>8), byte(a.Port)
		copy(name[8:], a.Addr[:])
		le.PutUint32(name[24:], a.ZoneId)
		return name
	}
	return nil
}

// hostFailure is what the host's kernel said went wrong as a Mac says it. What this has no
// word for stops the run.
func hostFailure(errno syscall.Errno) int64 {
	said, ok := hostSocketErrno(errno)
	if !ok {
		stopf("a TCP connection beyond this machine failed in a way the host says as %d (%v), which has no number of a Mac's here", int(errno), errno)
	}
	return said
}

// tcpOutbound is connect to an address beyond the machine. As measured: the host's connect
// either fails at once, which is then the answer of a socket that waits and of one that does
// not, with nothing wrong to be asked for afterwards (EHOSTUNREACH of an address there is no
// way to), and the socket may be connected again; or the connection is on its way. A socket
// that does not wait is then told so (EINPROGRESS), and one that waits waits, for no longer
// than it takes whatever time it was told to send within (SO_SNDTIMEO), until a signal
// (EINTR, also with a handler that says calls are to be made again).
//
// A connection that fails once it is on its way leaves the socket as one within the machine
// that was refused, with what the host said for what went wrong: as measured of one that the
// kernel gave up after the time it was told (TCP_CONNECTIONTIMEOUT, then ETIMEDOUT), and for
// any other reason (ECONNREFUSED, EHOSTUNREACH) from the source, the Mac this was measured on
// answering nothing at a port nobody has.
func (p *Process) tcpOutbound(f *fd, to unix.Sockaddr, a []uint64) int64 {
	s, t, m := f.sock, f.sock.tcp, p.m
	if t.port != 0 || t.lone != loneNot {
		p.unimplemented("a TCP connection beyond this machine from a socket that has a name: not built", a)
		return -eNOSYS
	}
	o := t.host
	if o == nil {
		file, err := hostSocket(t.six)
		if err != nil {
			stopf("the host gave no socket for a TCP connection beyond this machine: %v", err)
		}
		raw, err := file.SyscallConn()
		if err != nil {
			stopf("the host's socket for a TCP connection beyond this machine: %v", err)
		}
		m.ensureEvents()
		o = &outbound{m: m, s: s, file: file, raw: raw, taken: make(chan struct{}, 1), done: make(chan struct{})}
		t.host, m.hosts[o] = o, true
		o.options()
	}
	if t.patience != 0 {
		told := false
		o.raw.Control(func(fd uintptr) { told = hostConnectTime(int(fd), int(t.patience)) })
		if !told {
			p.unimplemented("a TCP connection beyond this machine that may be on its way no longer than it was told (TCP_CONNECTIONTIMEOUT), which this host has no word for", a)
			return -eNOSYS
		}
	}
	var failed error
	for {
		o.raw.Control(func(fd uintptr) { failed = unix.Connect(int(fd), to) })
		if failed != unix.EINTR {
			break
		}
	}
	o.raw.Control(func(fd uintptr) {
		if own, err := unix.Getsockname(int(fd)); err == nil {
			t.local = darwinName(own)
		}
	})
	t.distant = darwinName(to)
	switch errno, _ := failed.(syscall.Errno); {
	case failed == nil:
		o.arrived(0)
		return 0
	case errno == unix.EINPROGRESS:
	case errno != 0:
		return -hostFailure(errno)
	default:
		stopf("the host's connect for a TCP connection beyond this machine: %v", failed)
	}
	t.state, o.connecting = tcpConnecting, true
	go o.arrive()
	if f.flags&flagNonblock != 0 {
		return -eINPROGRESS
	}
	p.current.pipeOp = &pipeOp{f: f, connecting: true}
	p.wait(waitPipe, s.pair.id, time.Time{}, result{})
	return 0
}

// tryConnect answers a thread that waits in connect, once the host has said what came of it.
func (p *Process) tryConnect(op *pipeOp) (int64, bool) {
	t := op.f.sock.tcp
	switch t.state {
	case tcpConnecting:
		return 0, false
	case tcpConnected:
		return 0, true
	}
	errno := t.failed // said by connect, it is not there to be asked for
	t.failed = 0
	return -errno, true
}

// options tells the host's socket what the guest's was told that the host's kernel is to do:
// to send at once, and to ask whether the other is still there, after how long, how often and
// how many times. What the host makes of being told is not looked at: what the guest is
// answered is what was measured of a Mac.
func (o *outbound) options() {
	t := o.s.tcp
	o.raw.Control(func(fd uintptr) {
		unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NODELAY, int(truth(t.nodelay)))
		unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE, int(truth(t.alive)))
		for i, option := range [3]int{hostKeepIdle, unix.TCP_KEEPINTVL, unix.TCP_KEEPCNT} {
			if t.keep[i] != 0 {
				unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, option, int(t.keep[i]))
			}
		}
	})
}

// number is a number the host's kernel has of a connection, which is said as a Mac's: the most
// that goes at once (TCP_MAXSEG) and what the socket holds (SO_SNDBUF, SO_RCVBUF). False where
// the host does not say.
func (o *outbound) number(level, option int) (uint32, bool) {
	var value int
	var err error
	if o.gone || o.raw.Control(func(fd uintptr) { value, err = unix.GetsockoptInt(int(fd), level, option) }) != nil || err != nil {
		return 0, false
	}
	return uint32(value), true
}

// arrive waits for the host to say what came of a connection that was on its way.
func (o *outbound) arrive() {
	var failed int
	err := o.raw.Write(func(fd uintptr) bool {
		at := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		if n, err := unix.Poll(at, 0); err != nil || n == 0 {
			return false // not yet
		}
		failed, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
		return true
	})
	if err != nil {
		return // closed meanwhile
	}
	o.m.post(func() { o.arrived(syscall.Errno(failed)) })
}

// arrived is the connection made, or not.
func (o *outbound) arrived(failed syscall.Errno) {
	if o.gone {
		return
	}
	s, t, p := o.s, o.s.tcp, o.m.procs[0]
	o.connecting = false
	if failed != 0 {
		t.state, s.cantSend, s.cantReceive, t.failed = tcpRefused, true, true, hostFailure(failed)
		o.close()
		s.tell(true, true)
		p.tcpChanged(s)
		return
	}
	end := o.m.tcpEnd()
	end.tcp.state, end.tcp.six, end.tcp.host, end.peer = tcpConnected, t.six, o, s
	t.state, s.peer, o.remote = tcpConnected, end, end
	go o.read()
	s.tell(false, true)
	p.tcpChanged(s)
}

// read reads what the host's socket yields, a part at a time, each once the one before is
// taken by the guest's socket: what a guest does not read is not kept without end.
func (o *outbound) read() {
	buf := make([]byte, hostChunk)
	for {
		n, err := o.file.Read(buf)
		if n > 0 {
			data := slices.Clone(buf[:n])
			o.m.post(func() { o.came(data) })
			select {
			case <-o.taken:
			case <-o.done:
				return
			}
		}
		if err != nil {
			o.m.post(func() { o.over(err) })
			return
		}
	}
}

// came is bytes from the other end.
func (o *outbound) came(data []byte) {
	if o.gone {
		return
	}
	s, r := o.s, o.remote
	if s.tcp.closed || s.tcp.state != tcpConnected { // nobody is there to read them
		o.taken <- struct{}{}
		return
	}
	r.tcp.out, o.held = append(r.tcp.out, data...), true
	o.m.procs[0].tcpFlush(r)
	o.settle()
}

// over is the host's socket yielding no more: the other end sends no more, or the connection
// is no more and the host says why.
func (o *outbound) over(err error) {
	if o.gone {
		return
	}
	var errno syscall.Errno
	switch {
	case err == io.EOF:
		if o.ended = true; !o.s.tcp.closed && o.remote.tcp.state == tcpConnected {
			o.m.procs[0].tcpEnds(o.remote)
		}
		o.settle()
	case errors.As(err, &errno):
		o.fail(hostFailure(errno))
	default:
		stopf("reading from the host's socket of a TCP connection beyond this machine: %v", err)
	}
}

// write gives the host some of what the guest sent.
func (o *outbound) write(chunk []byte) {
	n, err := o.file.Write(chunk)
	o.m.post(func() { o.wrote(n, err) })
}

// wrote is the host having taken it, for which there is room for more; or not, the connection
// being no more. A write that fails as one to a socket that sends no more (EPIPE), where the
// host was not told so, is of a connection the other end has reset.
func (o *outbound) wrote(n int, err error) {
	if o.gone {
		return
	}
	o.writing = false
	o.remote.data = o.remote.data[n:]
	var errno syscall.Errno
	switch {
	case err == nil:
		o.m.procs[0].tcpFlush(o.s)
		o.settle()
	case errors.As(err, &errno) && errno == unix.EPIPE:
		o.fail(eCONNRESET)
	case errors.As(err, &errno):
		o.fail(hostFailure(errno))
	default:
		stopf("writing to the host's socket of a TCP connection beyond this machine: %v", err)
	}
}

// fail is the connection being no more by the host's word: the guest's socket is reset, with
// what the host said for why.
func (o *outbound) fail(errno int64) {
	s, r, held := o.s, o.remote, o.remote.tcp.out
	o.close()
	r.tcp.out, r.tcp.state, r.tcp.ended = nil, tcpDropped, true
	if !s.tcp.closed && s.tcp.state == tcpConnected {
		s.data = append(s.data, held...) // it had come before
		o.m.procs[0].tcpReset(s, errno)
	}
}

// ask asks the host whether something went wrong with a connection, before a guest sends,
// receives or asks that itself: nothing reads from the host's socket once it has said no more
// comes, or while the guest has not taken what came, and a reset would not be heard of.
func (o *outbound) ask() {
	if o.gone || o.remote == nil || o.s.tcp.state != tcpConnected {
		return
	}
	var wrong int
	o.raw.Control(func(fd uintptr) { wrong, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR) })
	if wrong == int(unix.EPIPE) { // as a write's (see wrote)
		o.fail(eCONNRESET)
	} else if wrong != 0 {
		o.fail(hostFailure(syscall.Errno(wrong)))
	}
}

// settle does for the host's socket what has become due by what happened to the two ends:
// it is called whenever something has (see socketChanged).
func (o *outbound) settle() {
	if o.gone || o.remote == nil {
		return
	}
	s, r := o.s, o.remote
	if r.tcp.state == tcpDropped && !r.tcp.ended {
		// The guest's end reset it: closed with something unread or told to linger for no
		// time, or sent to after it said it receives no more.
		o.raw.Control(func(fd uintptr) {
			unix.SetsockoptLinger(int(fd), unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1})
		})
		o.close()
		return
	}
	switch {
	case o.writing:
	case len(r.data) > 0:
		o.writing = true
		go o.write(slices.Clone(r.data[:min(len(r.data), hostChunk)]))
	case r.cantReceive && !o.shut: // the guest sends no more, and all it sent is with the host
		o.shut = true
		o.raw.Control(func(fd uintptr) { unix.Shutdown(int(fd), unix.SHUT_WR) })
	}
	if o.held && len(r.tcp.out) == 0 {
		o.held = false
		o.taken <- struct{}{}
	}
	if s.tcp.closed && o.shut {
		o.close()
	}
}

// left is the guest's socket closing.
func (o *outbound) left() {
	if o.remote == nil {
		o.close()
		return
	}
	o.settle()
}

func (o *outbound) close() {
	if o.gone {
		return
	}
	if o.remote != nil { // what TCP said of a connection that was, which a Mac goes on saying of a socket whose connection is over
		o.raw.Control(func(fd uintptr) {
			o.said = [2][]byte{hostTCPInfo(int(fd), 0x200, 424), hostTCPInfo(int(fd), 0x106, 112)}
		})
	}
	o.gone, o.connecting = true, false
	close(o.done)
	o.file.Close()
	delete(o.m.hosts, o)
}

// hostSocket is a socket of the host's that does not wait, as a file the runtime waits for.
func hostSocket(six bool) (*os.File, error) {
	domain := unix.AF_INET
	if six {
		domain = unix.AF_INET6
	}
	fd, err := unix.Socket(domain, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), fmt.Sprintf("a TCP socket of the host's (%d)", fd)), nil
}
