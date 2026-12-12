package emulator

import (
	"testing"
	"time"
)

func TestLaunchdMulticastRestart(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		const label = "test.multicast"
		group := map[string]any{"SockFamily": "IPv4", "SockServiceName": "0", "SockType": "dgram"}
		sockets := map[string]any{"packet": group}
		j := &Job{Label: label, Sockets: true, plist: &launchdJob{Label: label, Sockets: sockets}}
		starts := 0
		job := SocketJob{Label: label, Sockets: sockets, Start: func() (*Guest, error) {
			starts++
			return &Guest{Job: j, Executable: "/test"}, nil
		}}
		m.cfg.SocketJobs = func() ([]SocketJob, error) { return []SocketJob{job}, nil }
		m.loadJobSockets(p)
		listener := m.jobSockets[label]["packet"][0]
		u := listener.sock.udpProto()
		// The job joins a group on the socket that launchd keeps open.
		p.write(dataAddr, []byte{239, 1, 2, 3, 127, 0, 0, 1})
		if errno := p.udpSetsockopt(listener, []uint64{0, 0, optionIPAddMembership, dataAddr, 8}); errno != 0 {
			t.Errorf("join: %d", errno)
			return
		}
		child := siblingProcess(t, p, 0)
		child.plist = j
		child.began = p.began.Add(-time.Minute)
		m.jobStarts = map[string]int{label: 1}
		m.exit(child, "clean")

		fd := uint64(p.udpSocket(false, []uint64{domainInternet, socketDatagram, 17}))
		defer p.closeFD(fd)
		sender := p.fds[fd].(*socketFD)
		if errno := p.udpSetsockopt(sender, []uint64{fd, 0, optionIPMulticastIf, dataAddr + 4, 4}); errno != 0 {
			t.Errorf("set interface: %d", errno)
			return
		}
		send := func(last byte, nBytes int) {
			addr := tcpName(true, u.port)
			copy(addr[4:], []byte{239, 1, 2, last})
			p.write(dataAddr, addr)
			if n := p.udpSend(sender, make([]byte, nBytes), 0, dataAddr, 16, nil); n != int64(nBytes) {
				t.Errorf("send: %d", n)
			}
		}
		send(4, 140)
		if starts != 0 || len(u.waiting) != 0 || len(m.activationDue) != 0 {
			t.Error("unrelated group triggered job")
		}
		u.kept[[2]uint64{levelSocket, optionReceiveLeast}] = 128
		send(3, 1)
		if starts != 0 || len(m.activationDue) != 0 || len(u.waiting) != 1 {
			t.Error("relaunched below receive low water mark")
		}
		send(3, 140)
		send(3, 1)
		if starts != 1 || len(m.deferred) != 1 || !listener.sock.ready(false) {
			t.Errorf("got %d starts, %d deferred and %d packets", starts, len(m.deferred), len(u.waiting))
		}
	})
}
