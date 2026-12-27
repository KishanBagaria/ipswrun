package emulator

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The tests of connections beyond the machine have a listener of the test's own at 127.0.0.1
// stand for the network: tcpOutbound is given its address as tcpConnect gives it one that is
// not the machine's. The guest's socket does not wait, there being no thread to.

type outboundTest struct {
	t *testing.T
	m *Machine
	p *Process
	f *socketFD
	l *net.TCPListener
}

func newOutbound(t *testing.T) *outboundTest {
	t.Helper()
	m := &Machine{clock: &clock{boot: time.Now()}, cfg: Config{Network: true}}
	p := &Process{m: m}
	m.procs = []*Process{p}
	t.Cleanup(m.hostClose)
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return &outboundTest{t: t, m: m, p: p, l: l, f: &socketFD{refFD: refFD{fdBase: fdBase{flags: flagNonblock | 2, noSigpipe: true}, refs: 1}, sock: m.tcpEnd()}}
}

// connect begins a connection to a port of 127.0.0.1.
func (o *outboundTest) connect(port int) int64 {
	return o.p.tcpOutbound(o.f, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}, nil)
}

func (o *outboundTest) port() int { return o.l.Addr().(*net.TCPAddr).Port }

// until lets the machine do what the host brings until something is so.
func (o *outboundTest) until(what string, so func() bool) {
	o.t.Helper()
	limit := o.m.clock.now().Add(10 * time.Second)
	for !so() {
		if !o.m.hostWait(limit) {
			o.t.Fatalf("waited in vain for %s", what)
		}
	}
}

// connected is a guest's socket connected to the listener, and the listener's end of it.
func (o *outboundTest) connected() *net.TCPConn {
	o.t.Helper()
	if r := o.connect(o.port()); r != -eINPROGRESS && r != 0 {
		o.t.Fatalf("connect is %d", r)
	}
	c, err := o.l.AcceptTCP()
	if err != nil {
		o.t.Fatal(err)
	}
	o.t.Cleanup(func() { c.Close() })
	o.until("the connection", func() bool { return o.f.sock.tcpProto().state == tcpConnected })
	return c
}

// take is the guest reading all that its socket has.
func (o *outboundTest) take() []byte {
	s := o.f.sock
	data := s.data
	if s.data = nil; s.peer != nil {
		o.p.tcpFlush(s.peer)
	}
	return data
}

func TestOutboundTalks(t *testing.T) {
	o := newOutbound(t)
	s := o.f.sock
	if r := o.connect(o.port()); r != -eINPROGRESS {
		t.Fatalf("connect of a socket that does not wait is %d", r)
	}
	st := s.tcpProto()
	if st.state != tcpConnecting || s.polled(pollIn|pollOut) != 0 || !o.m.hostLive() {
		t.Fatalf("a connection on its way: state %d, poll %#x, live %v", st.state, s.polled(pollIn|pollOut), o.m.hostLive())
	}
	if r := o.p.tcpSend(o.f, []byte("x"), 0, false); r != -eNOTCONN {
		t.Errorf("a send while the connection is on its way is %d", r)
	}
	c, err := o.l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	o.until("the connection", func() bool { return st.state == tcpConnected })
	// The two names are the host's.
	from := c.RemoteAddr().(*net.TCPAddr)
	if want := tcpName(false, uint16(from.Port)); !bytes.Equal(st.local, want) {
		t.Errorf("its own name is %x, not %x", st.local, want)
	}
	if want := tcpName(false, uint16(o.port())); !bytes.Equal(st.distant, want) {
		t.Errorf("the other's name is %x, not %x", st.distant, want)
	}
	if s.polled(pollIn|pollOut) != pollOut {
		t.Errorf("poll of a connection is %#x", s.polled(pollIn|pollOut))
	}
	if r := o.p.tcpSend(o.f, []byte("hello"), 0, false); r != 5 {
		t.Fatalf("send is %d", r)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("the other end read %q, %v", buf, err)
	}
	c.Write([]byte("and back"))
	o.until("the answer", func() bool { return len(s.data) == 8 })
	if got := o.take(); string(got) != "and back" {
		t.Errorf("received %q", got)
	}
	// The guest sends no more: the other end reads the end, and may still send.
	o.p.tcpEnds(s)
	// The reply can arrive before the machine processes the completion
	// of "hello". Keep servicing host events until settle sends the FIN.
	o.until("write shutdown", func() bool { return st.host.shut })
	if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("the other end read %d, %v after the guest sent no more", n, err)
	}
	c.Write([]byte("last"))
	c.Close()
	o.until("the end", func() bool { return s.cantReceive })
	if got := o.take(); string(got) != "last" {
		t.Errorf("received %q before the end", got)
	}
	if s.polled(pollIn)&pollHangup == 0 || o.m.hostLive() {
		t.Errorf("an ended connection: poll %#x, live %v", s.polled(pollIn), o.m.hostLive())
	}
	o.p.tcpClosed(s, false)
	if len(o.m.hosts) != 0 {
		t.Errorf("the host's socket is still open after the guest's closed")
	}
}

// A socket of the newer domain is carried the same way, and named in its domain's way.
func TestOutboundNewer(t *testing.T) {
	l, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("the host has no ::1 to listen at: %v", err)
	}
	defer l.Close()
	o := newOutbound(t)
	s := o.f.sock
	st := s.tcpProto()
	st.six = true
	to := &unix.SockaddrInet6{Port: l.Addr().(*net.TCPAddr).Port, Addr: [16]byte{15: 1}}
	if r := o.p.tcpOutbound(o.f, to, nil); r != -eINPROGRESS && r != 0 {
		t.Fatalf("connect is %d", r)
	}
	c, err := l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	o.until("the connection", func() bool { return st.state == tcpConnected })
	want := make([]byte, 28)
	want[0], want[1], want[2], want[3], want[23] = 28, domainSix, byte(to.Port>>8), byte(to.Port), 1
	if !bytes.Equal(st.distant, want) {
		t.Errorf("the other's name is %x, not %x", st.distant, want)
	}
	from := c.RemoteAddr().(*net.TCPAddr).Port
	if want[2], want[3] = byte(from>>8), byte(from); !bytes.Equal(st.local, want) {
		t.Errorf("its own name is %x, not %x", st.local, want)
	}
	c.Write([]byte("six"))
	o.until("what was sent", func() bool { return len(s.data) == 3 })
	if s.peer.tcpProto().segment() != st.segment() {
		t.Errorf("the two ends are not of one domain")
	}
}

func TestOutboundRefused(t *testing.T) {
	o := newOutbound(t)
	port := o.port()
	o.l.Close() // nobody has the port now
	s := o.f.sock
	st := s.tcpProto()
	if r := o.connect(port); r != -eINPROGRESS && r != -eCONNREFUSED {
		t.Fatalf("connect is %d", r)
	}
	o.until("the refusal", func() bool { return st.state != tcpConnecting })
	if st.state != tcpRefused || st.failed != eCONNREFUSED || !s.cantSend || !s.cantReceive {
		t.Errorf("a refused connection: state %d, wrong %d", st.state, st.failed)
	}
	if len(o.m.hosts) != 0 || o.m.hostLive() {
		t.Errorf("the host's socket is still open after it was refused")
	}
	if runtime.GOOS == "darwin" { // a Mac says what TCP has of it all the same, in the state of one closed
		for _, option := range []uint64{0x200, 0x106} {
			if said, has := o.m.tcpInfo(s, option); !has || said[0] != 0 {
				t.Errorf("of a refused connection TCP says (option %#x) %v, %x", option, has, said)
			}
		}
	}
}

// TestOutboundOnItsWay asks what TCP says of a connection that is still on its way: the host's
// socket is there by then, and is asked as it is of one that has arrived.
func TestOutboundOnItsWay(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("what TCP says of a connection is a Mac's own")
	}
	o := newOutbound(t)
	s := o.f.sock
	st := s.tcpProto()
	if r := o.connect(o.port()); r != -eINPROGRESS && r != 0 {
		t.Fatalf("connect is %d", r)
	}
	o.until("the connection", func() bool { return st.state != tcpConnecting })
	arrived := st.state
	st.state = tcpConnecting // the loopback is never caught on its way
	for _, option := range []uint64{0x200, 0x106} {
		if said, has := o.m.tcpInfo(s, option); !has || len(said) == 0 {
			t.Errorf("of a connection on its way TCP says (option %#x) %v, %d bytes", option, has, len(said))
		}
	}
	st.state = arrived
}

func TestOutboundReset(t *testing.T) {
	o := newOutbound(t)
	s := o.f.sock
	st := s.tcpProto()
	c := o.connected()
	c.Write([]byte("before"))
	o.until("what came before", func() bool { return len(s.data) == 6 })
	c.SetLinger(0)
	c.Close()
	o.until("the reset", func() bool { return st.state == tcpDropped })
	if st.failed != eCONNRESET || string(s.data) != "before" {
		t.Errorf("a reset connection says %d went wrong and has %q to read", st.failed, s.data)
	}
	if r := o.p.tcpSend(o.f, []byte("x"), 0, false); r != -ePIPE {
		t.Errorf("a send after the reset is %d", r)
	}
	if runtime.GOOS == "darwin" { // a Mac goes on saying what TCP has of it, in the state of one closed
		for _, option := range []uint64{0x200, 0x106} {
			if said, has := o.m.tcpInfo(s, option); !has || said[0] != 0 {
				t.Errorf("of a reset connection TCP says (option %#x) %v, %x", option, has, said)
			}
		}
	}
}

// What the other end sends and the guest does not read is not taken from the host without end.
func TestOutboundHolds(t *testing.T) {
	o := newOutbound(t)
	s := o.f.sock
	st := s.tcpProto()
	c := o.connected()
	// The host can grow the two loopback buffers enough to absorb the
	// entire write (measured on Linux). Keep both well below the payload
	// so a completed write really would mean the guest took too much.
	const hostBuffer = 256 << 10
	if err := c.SetWriteBuffer(hostBuffer); err != nil {
		t.Fatal(err)
	}
	var setErr error
	if err := st.host.control(func(fd int) {
		setErr = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, hostBuffer)
	}); err != nil {
		t.Fatal(err)
	}
	if setErr != nil {
		t.Fatal(setErr)
	}
	const much = 8 << 20
	sent := make(chan error, 1)
	go func() {
		_, err := c.Write(make([]byte, much))
		c.Close()
		sent <- err
	}()
	o.until("as much as the socket takes", func() bool { return len(s.data) >= st.takes()-st.segment() })
	for o.m.hostWait(o.m.clock.now().Add(300 * time.Millisecond)) {
	}
	if held := len(s.data) + len(s.peer.tcpProto().out); held > st.takes()+hostChunk {
		t.Fatalf("%d bytes are held for a guest that reads nothing", held)
	}
	select {
	case err := <-sent:
		t.Fatalf("the other end sent %d bytes to a guest that reads nothing: %v", much, err)
	default:
	}
	got := 0
	o.until("the rest", func() bool {
		got += len(o.take())
		return s.cantReceive && len(s.data) == 0
	})
	if err := <-sent; err != nil || got != much {
		t.Errorf("read %d of %d bytes: %v", got, much, err)
	}
}

// What the guest sent is with the host before a run is over, though the guest closed at once.
func TestOutboundCloses(t *testing.T) {
	o := newOutbound(t)
	s := o.f.sock
	c := o.connected()
	read := make(chan int, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		n, _ := io.Copy(io.Discard, c)
		read <- int(n)
	}()
	const much = 3 << 20
	data, done := make([]byte, much), 0
	for done < much {
		r := o.p.tcpSend(o.f, data[done:], 0, false)
		switch {
		case r > 0:
			done += int(r)
		case r == -eAGAIN:
			if !o.m.hostWait(o.m.clock.now().Add(10 * time.Second)) {
				t.Fatalf("no room after %d bytes", done)
			}
		default:
			t.Fatalf("send is %d after %d bytes", r, done)
		}
	}
	o.p.tcpClosed(s, false)
	if !o.m.hostOwes() {
		t.Fatalf("nothing is owed the host after %d bytes were sent and the socket closed at once", much)
	}
	o.until("the host to take it all", func() bool { return !o.m.hostOwes() })
	if n := <-read; n != much {
		t.Errorf("the other end read %d of %d bytes before the end", n, much)
	}
	if len(o.m.hosts) != 0 {
		t.Errorf("the host's socket is still open")
	}
}

// A guest's socket closed with something unread resets the other end.
func TestOutboundAborts(t *testing.T) {
	o := newOutbound(t)
	s := o.f.sock
	c := o.connected()
	c.Write([]byte("unread"))
	o.until("what is not read", func() bool { return len(s.data) == 6 })
	o.p.tcpClosed(s, false)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := c.Read(make([]byte, 1))
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("the other end read %v, not a reset", err)
	}
	if len(o.m.hosts) != 0 {
		t.Errorf("the host's socket is still open")
	}
}
