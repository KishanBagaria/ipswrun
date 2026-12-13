package emulator

import "testing"

func TestLaunchdWildcardGroup(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		socketCheckInJob(t, p)
		m := p.m
		label := p.plist.Label
		group := []any{
			map[string]any{"SockServiceName": "8221"},
			map[string]any{"SockServiceName": "8221", "SockType": "dgram", "ReceivePacketInfo": true},
		}
		p.plist.plist.Sockets["both"] = group
		reply := &xpcDictionary{}
		if !m.activateSocket(p, (&xpcDictionary{}).set("name", "both"), reply) {
			t.Error("could not activate wildcard group")
			return
		}
		files := m.jobSockets[label]["both"]
		if len(files) != 4 {
			t.Errorf("got %d sockets", len(files))
			return
		}
		// Measured for a two-entry group: UDP6, UDP4, TCP6, TCP4.
		checkSocketFiles(t, p, reply.values["port"], files[3], files[2], files[1], files[0])
		for i, six := range []bool{false, true} {
			l := files[i].sock.tcpProto()
			u := files[i+2].sock.udpProto()
			if !l.any || l.six != six || l.only != six || !u.any || u.six != six || u.only != six {
				t.Errorf("unexpected family or bind for IPv6=%t", six)
			}
			addr := u.address(8221, false, false)
			p.write(dataAddr, addr)
			fd := uint64(p.tcpSocket(six))
			defer p.closeFD(fd)
			if errno := p.tcpConnect(p.fds[fd].(*socketFD), []uint64{fd, dataAddr, uint64(len(addr))}, false); errno != 0 || len(l.pending) != 1 {
				t.Errorf("connect IPv6=%t: %d", six, errno)
			}
			send := uint64(p.udpSocket(six, []uint64{uint64(addr[1]), socketDatagram, 17}))
			defer p.closeFD(send)
			if n := p.udpSend(p.fds[send].(*socketFD), []byte("probe"), 0, dataAddr, uint64(len(addr)), nil); n != 5 || len(u.waiting) != 1 {
				t.Errorf("send IPv6=%t: %d", six, n)
				continue
			}
			c := u.waiting[0].beside
			if six {
				if len(c) != 32 || le.Uint32(c[4:]) != levelSix || le.Uint32(c[8:]) != 46 || c[27] != 1 || le.Uint32(c[28:]) != 1 {
					t.Errorf("IPv6 packet metadata: %x", c)
				}
			} else if len(c) != 48 || le.Uint32(c[8:]) != 7 || c[12] != 127 || c[15] != 1 || le.Uint32(c[24:]) != 20 {
				t.Errorf("IPv4 packet metadata: %x", c)
			}
		}
	})
}

func TestLaunchdWildcardRollback(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		six := map[string]any{"SockServiceName": "8222", "SockType": "dgram", "SockFamily": "IPv6"}
		first := m.makeJobSocketGroup(p, "one", false, "group", six)
		if len(first) != 1 {
			t.Error("missing IPv6 socket")
			return
		}
		defer p.dropFD(first[0])
		both := map[string]any{"SockServiceName": "8222", "SockType": "dgram"}
		if files := m.makeJobSocketGroup(p, "both", false, "group", both); files != nil || len(m.udpPorts[8222]) != 1 || m.udpPorts[8222][0] != first[0].sock {
			t.Error("partial bind leaked IPv4 socket or lost original listener")
		}
	})
}

func TestLaunchdDualStack(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		socketCheckInJob(t, p)
		m := p.m
		p.plist.plist.Sockets["dual"] = []any{
			map[string]any{"SockFamily": "IPv4v6", "SockProtocol": "TCP", "SockServiceName": "0"},
			map[string]any{"SockFamily": "IPv4v6", "SockProtocol": "UDP", "SockType": "dgram", "SockServiceName": "0"},
		}
		reply := &xpcDictionary{}
		if !m.activateSocket(p, (&xpcDictionary{}).set("name", "dual"), reply) {
			t.Error("could not activate dual-stack group")
			return
		}
		files := m.jobSockets[p.plist.Label]["dual"]
		if len(files) != 2 {
			t.Errorf("got %d sockets", len(files))
			return
		}
		checkSocketFiles(t, p, reply.values["port"], files[1], files[0])
		l, u := files[0].sock.tcpProto(), files[1].sock.udpProto()
		if !l.six || l.only || !l.any || l.port == 0 || !u.six || u.only || !u.any || u.port == 0 {
			t.Error("expected two IPv6 wildcard sockets with V6ONLY off")
		}
		for i, six := range []bool{false, true} {
			addr := (&udp{six: six}).address(l.port, false, false)
			p.write(dataAddr, addr)
			fd := uint64(p.tcpSocket(six))
			defer p.closeFD(fd)
			if r := p.tcpConnect(p.fds[fd].(*socketFD), []uint64{fd, dataAddr, uint64(len(addr))}, false); r != 0 || len(l.pending) != i+1 {
				t.Errorf("IPv6=%t connect %d pending %d", six, r, len(l.pending))
			}
			p.write(dataAddr, (&udp{six: six}).address(u.port, false, false))
			send := uint64(p.udpSocket(six, []uint64{uint64(addr[1]), socketDatagram, 17}))
			defer p.closeFD(send)
			if n := p.udpSend(p.fds[send].(*socketFD), []byte("probe"), 0, dataAddr, uint64(len(addr)), nil); n != 5 || len(u.waiting) != i+1 {
				t.Errorf("IPv6=%t sent %d waiting %d", six, n, len(u.waiting))
			}
		}
	})
}

func TestLaunchdSocketConflicts(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		socketCheckInJob(t, p)
		conflicts := []any{
			map[string]any{"SockFamily": "IPv4v6", "SockNodeName": "127.0.0.1", "SockServiceName": "0"},
			map[string]any{"SockFamily": "IPv4", "SockNodeName": "::", "SockServiceName": "0"},
			map[string]any{"SockProtocol": "TCP", "SockType": "dgram", "SockServiceName": "0"},
			map[string]any{"SockProtocol": "UDP", "SockServiceName": "0"},
		}
		p.plist.plist.Sockets["empty"] = conflicts
		p.plist.plist.Sockets["mixed"] = append(conflicts, map[string]any{"SockFamily": "IPv4v6", "SockNodeName": "localhost", "SockServiceName": "0"})
		reply := &xpcDictionary{}
		if !p.m.activateSocket(p, (&xpcDictionary{}).set("name", "empty"), reply) {
			t.Error("conflicting entries should yield an empty group")
			return
		}
		checkSocketFiles(t, p, reply.values["port"])
		files := p.m.jobSockets[p.plist.Label]["mixed"]
		if len(files) != 1 || files[0].sock.tcpProto().any || files[0].sock.tcpProto().only || !files[0].sock.tcpProto().six {
			t.Error("expected only the IPv6 loopback listener")
		}
	})
}
