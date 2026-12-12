package emulator

import "testing"

// A queued connection has the listener's owner. Accept changes only the
// new end, and a shared descriptor can change ownership again on I/O.
func TestTCPPeerPID(t *testing.T) {
	client := newProcess(t)
	onMain(func() {
		server, err := client.m.newProcess(client.exePath, client.exe, GuestExe)
		if err != nil {
			t.Error(err)
			return
		}
		listener, ok := client.m.makeJobTCP(server, 0, jobSocket{})
		if !ok {
			t.Error("could not create listener")
			return
		}
		l := server.newFD(listener)
		peer := func(p *Process, fd uint64, want uint32) {
			t.Helper()
			p.write(dataAddr, le32(8, 0xffffffff, 0xffffffff))
			r := p.result(t, "getsockopt", fd, levelTCP, 0x204, dataAddr+4, dataAddr)
			if want == 0 {
				if r != -eNOTCONN || p.u32(dataAddr) != 8 || p.u32(dataAddr+4) != 0xffffffff {
					t.Errorf("disconnected TCP_PEER_PID returned %d, size %d, pid %d", r, p.u32(dataAddr), p.u32(dataAddr+4))
				}
				return
			}
			if r != 0 || p.u32(dataAddr) != 4 || p.u32(dataAddr+4) != want || p.u32(dataAddr+8) != 0xffffffff {
				t.Errorf("TCP_PEER_PID returned %d, size %d, pid %d, want %d", r, p.u32(dataAddr), p.u32(dataAddr+4), want)
			}
		}
		peer(server, l, 0)
		for i := range 2 {
			c := uint64(client.result(t, "socket", domainInternet, socketStream, 0))
			peer(client, c, 0)
			client.write(dataAddr, tcpName(false, listener.sock.tcpProto().port))
			if r := client.result(t, "connect", c, dataAddr, 16); r != 0 {
				t.Errorf("connect returned %d", r)
				return
			}
			peer(client, c, launchdPID)
			s := uint64(server.result(t, "accept", l, 0, 0))
			peer(client, c, server.pid)
			peer(server, s, client.pid)
			if i == 0 {
				shared := client.fds[c]
				shared.retain()
				other := server.newFD(shared)
				peer(server, other, server.pid)
				peer(server, s, client.pid) // getsockopt does not claim the socket
				if server.result(t, "write", other, dataAddr, 1) != 1 || server.result(t, "read", s, dataAddr, 1) != 1 {
					t.Error("shared socket write failed")
					return
				}
				peer(server, s, server.pid)
				if server.result(t, "write", s, dataAddr, 1) != 1 || client.result(t, "read", c, dataAddr, 1) != 1 {
					t.Error("shared socket read failed")
					return
				}
				peer(server, s, client.pid)
				server.closeFD(other)
				client.closeFD(c)
				if server.result(t, "read", s, dataAddr, 1) != 0 {
					t.Error("expected EOF")
				}
				peer(server, s, client.pid)
			} else {
				client.result(t, "shutdown", c, 1)
				peer(client, c, server.pid)
				peer(server, s, client.pid)
				server.result(t, "shutdown", s, 1)
				peer(client, c, 0)
				peer(server, s, 0)
				client.closeFD(c)
			}
			server.closeFD(s)
		}
		server.closeFD(l)
	})
}
