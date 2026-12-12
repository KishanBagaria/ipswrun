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
		m.cfg.launchService = func(name string) (uint16, bool, error) {
			return 8201, name == "example", nil
		}
		entry := func(name string) map[string]any {
			return map[string]any{"SockFamily": "IPv4", "SockNodeName": "localhost", "SockServiceName": name}
		}
		for _, bad := range []string{"65536", "missing", "8200"} {
			if files := m.makeJobSocketGroup(p, p.plist.Label, []any{entry("8200"), entry(bad)}); files != nil || m.tcpTaken(8200, false) {
				t.Errorf("failed group with %q left a listener", bad)
			}
		}
		for key, value := range map[string]string{"SockFamily": "IPv6", "SockNodeName": "*", "SockType": "dgram", "extra": "invalid"} {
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
		if len(m.deferred) != 1 || len(m.socketJobs) != 0 {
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
			if files := m.makeJobSocketGroup(p, label, []any{stream, tcp, dgram, conflict}); files != nil || m.tcpTaken(8200, false) || len(m.sockets) != before {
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
		if files := m.makeJobSocketGroup(p, "test", []any{unix, tcp, tcp}); files != nil {
			t.Error("accepted conflicting listener")
		}
		if _, _, errno := p.describePath("stat", path, true); errno != -eNOENT {
			t.Errorf("rollback exposed deleted file: %d", errno)
		}
		if files := m.makeJobSocketGroup(p, "test", []any{unix, tcp}); len(files) != 2 {
			t.Error("could not reuse group after rollback")
		}
	})
}
