package emulator

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLaunchdLoopbackGroup(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		socketCheckInJob(t, p)
		m := p.m
		m.cfg.launchService = func(name, protocol string) (uint16, bool, error) {
			return 8201, name == "example" && protocol == "tcp", nil
		}
		entry := func(name string) map[string]any {
			return map[string]any{"SockFamily": "IPv4", "SockNodeName": "localhost", "SockServiceName": name}
		}
		for _, bad := range []string{"65536", "missing", "8200"} {
			if files := m.makeJobSocketGroup(p, p.plist.Label, false, "group", []any{entry("8200"), entry(bad)}); files != nil || m.tcpTaken(8200, false) {
				t.Errorf("failed group with %q left a listener", bad)
			}
		}
		for key, value := range map[string]string{"SockFamily": "unknown", "SockNodeName": "*", "SockType": "seqpacket", "extra": "invalid"} {
			bad := entry("8200")
			bad[key] = value
			if _, ok := jobSocketsOf(bad); ok {
				t.Errorf("accepted %s=%s", key, value)
			}
		}
		p.plist.plist.Sockets["tcp"] = []any{entry("8200"), entry("example")}
		job := SocketJob{Label: p.plist.Label, Sockets: map[string]any{"tcp": p.plist.plist.Sockets["tcp"]},
			Start: func() (*Guest, error) { return &Guest{Executable: "/test"}, nil }}
		m.cfg.SocketJobs = func() ([]SocketJob, error) { return []SocketJob{job}, nil }
		m.jobStarts[job.Label] = 0
		m.loadJobSockets(p)
		files := m.jobSockets[job.Label]["tcp"]
		if len(files) != 2 {
			t.Error("missing on-demand listeners")
			return
		}
		m.socketAsked(p, files[0].sock)
		m.socketAsked(p, files[1].sock)
		if len(m.deferred) != 1 || len(m.socketJobs) != 2 {
			t.Error("expected a single launch for both listeners")
		}
		reply := &xpcDictionary{}
		if !m.activateSocket(p, (&xpcDictionary{}).set("name", "tcp"), reply) {
			t.Error("activation failed")
			return
		}
		if files[0].sock.tcpProto().port != 8200 || files[1].sock.tcpProto().port != 8201 {
			t.Errorf("unexpected TCP listeners %v", files)
			return
		}
		checkSocketFiles(t, p, reply.values["port"], files[1], files[0])
	})
}

func TestLaunchdMixedSockets(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		socketCheckInJob(t, p)
		m := p.m
		label := p.plist.Label
		stream := map[string]any{"SockPathName": GuestHome + "/one"}
		tcp := map[string]any{"SockFamily": "IPv4", "SockNodeName": "localhost", "SockServiceName": "8200"}
		dgram := map[string]any{"SockPathName": GuestHome + "/two", "SockType": "dgram"}
		before := len(m.sockets)
		for _, conflict := range []any{tcp, stream, map[string]any{"SockPathName": GuestHome + "/control"}} {
			if files := m.makeJobSocketGroup(p, label, false, "group", []any{stream, tcp, dgram, conflict}); files != nil || m.tcpTaken(8200, false) || len(m.sockets) != before {
				t.Errorf("failed bind leaked sockets for %v", conflict)
			}
			for _, name := range []string{"one", "two"} {
				if _, _, errno := p.describePath("stat", GuestHome+"/"+name, true); errno != -eNOENT {
					t.Errorf("after rollback %s: %d", name, errno)
				}
			}
		}
		p.plist.plist.Sockets["group"] = []any{stream, tcp, dgram}
		reply := &xpcDictionary{}
		if !m.activateSocket(p, (&xpcDictionary{}).set("name", "group"), reply) {
			t.Error("mixed group activation failed")
			return
		}
		files := m.jobSockets[label]["group"]
		if len(files) != 3 || files[1].sock.tcpProto().port != 8200 {
			t.Errorf("wrong listeners: %v", files)
			return
		}
		if _, ok := files[0].sock.proto.(*localStream); !ok {
			t.Error("first socket is not a stream")
		}
		if _, ok := files[2].sock.proto.(*datagrams); !ok {
			t.Error("last socket is not a datagram")
		}
		checkSocketFiles(t, p, reply.values["port"], files[2], files[1], files[0])
	})
}

func TestLaunchdSocketRollbackOverlay(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "hidden"), []byte("base"), 0600); err != nil {
		t.Fatal(err)
	}
	m, p := newOverlayTestMachine(t, []Mount{{Guest: "/Library/Group", Host: t.TempDir(), Base: base, Data: true}})
	onMain(func() {
		const path = "/Library/Group/hidden"
		if errno := p.doUnlink(path, false); errno != 0 {
			t.Errorf("unlink base: %d", errno)
			return
		}
		unix := map[string]any{"SockPathName": path}
		tcp := map[string]any{"SockFamily": "IPv4", "SockNodeName": "localhost", "SockServiceName": "8201"}
		if files := m.makeJobSocketGroup(p, "test", false, "group", []any{unix, tcp, tcp}); files != nil {
			t.Error("accepted conflicting listener")
		}
		if _, _, errno := p.describePath("stat", path, true); errno != -eNOENT {
			t.Errorf("rollback exposed deleted file: %d", errno)
		}
		if files := m.makeJobSocketGroup(p, "test", false, "group", []any{unix, tcp}); len(files) != 2 {
			t.Error("could not reuse group after rollback")
		}
	})
}

func TestLaunchdUDPArrival(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		socketCheckInJob(t, p)
		m := p.m
		label := p.plist.Label
		m.cfg.launchService = launchServiceReader(func(string) ([]byte, bool, error) {
			return []byte("example 8210/tcp\nother 8211/udp example\n"), true, nil
		})
		entry := map[string]any{"SockFamily": "IPv4", "SockNodeName": "localhost", "SockServiceName": "example", "SockType": "dgram"}
		if files := m.makeJobSocketGroup(p, label, false, "group", []any{entry, entry}); files != nil || len(m.udpPorts[8211]) != 0 {
			t.Error("failed group retained UDP port")
		}
		p.plist.plist.Sockets["packet"] = entry
		starts := 0
		job := SocketJob{Label: label, Sockets: map[string]any{"packet": entry}, Start: func() (*Guest, error) {
			starts++
			return &Guest{Executable: "/test"}, nil
		}}
		m.cfg.SocketJobs = func() ([]SocketJob, error) { return []SocketJob{job}, nil }
		m.jobStarts[label] = 0
		m.loadJobSockets(p)
		files := m.jobSockets[label]["packet"]
		if len(files) != 1 || starts != 0 || len(m.deferred) != 0 {
			t.Error("expected one idle UDP socket")
			return
		}
		f := files[0]
		u := f.sock.udpProto()
		if u.port != 8211 || u.any || u.six || !u.reuse || u.share || u.takes != 786896 || u.sends != 9216 || f.flags != 2 || f.sock.lastPID != launchdPID {
			t.Errorf("unexpected launchd UDP socket: %+v", u)
		}
		sender := p.fds[uint64(sysSocket(p, []uint64{domainInternet, 2, 0}))].(*socketFD)
		send := func(port uint16, data string) {
			p.write(dataAddr, tcpName(false, port))
			if n := p.udpSend(sender, []byte(data), 0, dataAddr, 16, nil); n != int64(len(data)) {
				t.Errorf("send: %d", n)
			}
		}
		send(8210, "unrelated")
		if starts != 0 {
			t.Error("wrong port triggered job")
		}
		send(8211, "probe")
		send(8211, "next")
		if starts != 1 || len(m.deferred) != 1 {
			t.Errorf("got %d starts and %d deferred", starts, len(m.deferred))
		}
		reply := &xpcDictionary{}
		if !m.activateSocket(p, (&xpcDictionary{}).set("name", "packet"), reply) {
			t.Error("UDP activation failed")
			return
		}
		checkSocketFiles(t, p, reply.values["port"], f)
		for _, want := range []string{"probe", "next"} {
			if n := p.socketReceive(f, []stretch{{dataAddr + 32, 32}}, 0); n != int64(len(want)) || string(p.read(dataAddr+32, uint64(n))) != want {
				t.Errorf("receive %q: %d", want, n)
			}
		}
	})
}

func TestLaunchdLoopbackFamilies(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		var jobs []SocketJob
		var started []string
		for _, family := range []string{"IPv4", "IPv6"} {
			for _, kind := range []string{"stream", "dgram"} {
				entry := map[string]any{"SockFamily": family, "SockNodeName": "localhost", "SockServiceName": "8220", "SockType": kind}
				label := family + kind
				jobs = append(jobs, SocketJob{Label: label, Sockets: map[string]any{"net": entry}, Start: func() (*Guest, error) {
					started = append(started, label)
					return &Guest{Executable: "/test"}, nil
				}})
			}
		}
		m.cfg.SocketJobs = func() ([]SocketJob, error) { return jobs, nil }
		m.loadJobSockets(p)
		if len(m.socketJobs) != 4 {
			t.Errorf("armed sockets: %d", len(m.socketJobs))
			return
		}
		for i, job := range jobs {
			f := m.jobSockets[job.Label]["net"][0]
			entry := job.Sockets["net"].(map[string]any)
			six := entry["SockFamily"] == "IPv6"
			addr := (&udp{six: six}).address(8220, false, false)
			p.write(dataAddr, addr)
			if entry["SockType"] == "stream" {
				l := f.sock.tcpProto()
				if l.six != six || l.only != six || !l.reuse {
					t.Errorf("%s flags", job.Label)
				}
				fd := uint64(p.tcpSocket(six))
				defer p.closeFD(fd)
				if r := p.tcpConnect(p.fds[fd].(*socketFD), []uint64{fd, dataAddr, uint64(len(addr))}, false); r != 0 || len(l.pending) != 1 {
					t.Errorf("%s connect %d", job.Label, r)
				}
			} else {
				u := f.sock.udpProto()
				if u.six != six || u.only != six || !u.reuse {
					t.Errorf("%s flags", job.Label)
				}
				fd := uint64(p.udpSocket(six, []uint64{uint64(addr[1]), socketDatagram, 17}))
				defer p.closeFD(fd)
				if r := p.udpSend(p.fds[fd].(*socketFD), []byte("a"), 0, dataAddr, uint64(len(addr)), nil); r != 1 || len(u.waiting) != 1 {
					t.Errorf("%s send %d", job.Label, r)
				}
			}
			if len(started) != i+1 || started[i] != job.Label {
				t.Errorf("after %s started %v", job.Label, started)
				return
			}
		}
	})
}
