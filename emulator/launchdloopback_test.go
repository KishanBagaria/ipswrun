package emulator

import "testing"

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
		if _, ok := jobSocketsOf([]any{map[string]any{"SockPathName": GuestHome + "/unused"}, entry("8200")}); ok {
			t.Error("accepted a mixed Unix and TCP group")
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
