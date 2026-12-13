package emulator

import "testing"

func TestLaunchdTCPListener(t *testing.T) {
	m := &Machine{clock: &clock{}}
	p := &Process{m: m, uid: 501}
	// The caller's uid does not prevent launchd from binding a low port.
	f, ok := m.makeJobTCP(p, 631, jobSocket{})
	if !ok {
		t.Fatal("could not create listener")
	}
	s := f.sock
	l := s.tcpProto()
	if s.lastPID != launchdPID || !s.privileged || f.flags != 2 || f.noSigpipe ||
		l.six || l.any || l.port != 631 || l.state != tcpListening || !l.listening || l.backlog != 128 ||
		!l.reuse || l.share || l.alive || l.nodelay || s.tcpSize(true) != 131072 || s.tcpSize(false) != 131072 {
		t.Fatalf("listener %+v, flags %#x", l, f.flags)
	}
	if _, ok := m.makeJobTCP(p, 631, jobSocket{}); ok {
		t.Fatal("duplicate listener")
	}
	if m.tcpListeners[tcpSlot{port: 631}] != s || len(m.tcpPorts[631].held) != 1 || m.nstatSources[s.pair.id].provider != nstatTCP {
		t.Fatal("duplicate bind changed the first listener")
	}
	p.dropFD(f)
	if m.tcpTaken(631, false) || len(m.tcpListeners) != 0 || len(m.nstatSources) != 0 {
		t.Fatal("listener still registered after close")
	}
}

func TestLaunchdTCPActivation(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		f, ok := m.makeJobTCP(p, 0, jobSocket{})
		if !ok {
			t.Error("could not create listener")
			return
		}
		defer p.dropFD(f)
		l := f.sock.tcpProto()
		if l.port < firstChosenPort || m.tcpListeners[tcpSlot{port: l.port}] != f.sock {
			t.Errorf("automatic port %d", l.port)
			return
		}
		var queued []int
		m.socketJobs = map[*socket]*SocketJob{f.sock: {
			Label: "test.launchdtcp",
			Start: func() (*Guest, error) {
				queued = append(queued, len(l.pending))
				return &Guest{Executable: "/test"}, nil
			},
		}}
		p.write(dataAddr, tcpName(false, l.port))
		for range 2 {
			client := uint64(p.tcpSocket(false))
			defer p.closeFD(client)
			c := p.fds[client].(*socketFD)
			if r := p.tcpConnect(c, []uint64{client, dataAddr, 16}, false); r != 0 {
				t.Errorf("connect returned %d", r)
				return
			}
			n, ok := l.tryAccept(p, &pipeOp{f: f, accepting: true})
			if !ok || n < 0 {
				t.Errorf("accept returned %d, ready %t", n, ok)
				return
			}
			defer p.closeFD(uint64(n))
			end := p.fds[uint64(n)].(*socketFD).sock
			if end.peer != c.sock || !end.privileged || !end.tcpProto().reuse || end.tcpProto().host != nil {
				t.Error("accepted connection did not inherit the guest listener's state")
			}
		}
		if len(queued) != 1 || queued[0] != 1 {
			t.Errorf("pending connections at activation %v, want [1]", queued)
		}
	})
}
