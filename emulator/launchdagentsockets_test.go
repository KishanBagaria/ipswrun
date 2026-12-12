package emulator

import "testing"

func TestLaunchdAgentSockets(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		socketCheckInJob(t, p)
		m := p.m
		label := p.plist.Label
		daemon := m.jobSockets[label]["control"][0]
		agent := &launchdJob{Label: label, agent: true, LimitLoadToSessionType: "Aqua", Sockets: map[string]any{
			"control": map[string]any{"SockPathName": GuestHome + "/agent"},
			"events":  map[string]any{"SockPathName": GuestHome + "/events", "SockType": "dgram", "SockPathMode": 0o700},
		}}
		g := &Guest{Job: &Job{Label: label, Agent: true, Session: "Aqua", plist: agent}, Services: []string{label}}
		starts := 0
		job := SocketJob{Label: label, Agent: true, Sockets: agent.Sockets, Start: func() (*Guest, error) { starts++; return g, nil }}
		m.cfg.SocketJobs = func() ([]SocketJob, error) { return []SocketJob{job}, nil }
		m.loadJobSockets(p)
		if starts != 0 {
			t.Error("installed agent started before its socket was used")
		}
		fd := uint64(p.localSocket(false))
		defer p.closeFD(fd)
		f := p.fds[fd].(*socketFD)
		connect := func(name string) int64 {
			addr := append([]byte{0, domainLocal}, GuestHome+"/"+name...)
			p.write(dataAddr, addr)
			return f.sock.proto.connect(p, f, []uint64{fd, dataAddr, uint64(len(addr))})
		}
		if errno := connect("events"); errno != -ePROTOTYPE || starts != 0 {
			t.Errorf("stream to datagram: errno %d starts %d", errno, starts)
		}
		if errno := connect("agent"); errno != 0 {
			t.Errorf("connect: %d", errno)
		}
		if starts != 1 || len(m.deferred) != 1 || !g.userDomain || m.userServices[label] == nil || m.services[label].provider != p {
			t.Error("socket activation did not start exactly one agent in the user domain")
		}
		files := m.jobSockets[jobKey(label, true)]
		if len(files["control"]) != 1 || len(files["events"]) != 1 || m.jobSockets[label]["control"][0] != daemon || files["control"][0] == daemon {
			t.Error("socket groups crossed domains")
			return
		}
		for name, mode := range map[string]uint32{"agent": 0o666, "events": 0o600} {
			_, info, errno := p.describePath("stat", GuestHome+"/"+name, true)
			if errno != 0 || m.ownerOf(info) != (Owner{m.user.uid, 0}) || uint32(info.mode)&0o777 != mode {
				t.Errorf("%s errno %d owner %+v mode %#o", name, errno, m.ownerOf(info), info.mode)
			}
		}
		cred := files["control"][0].sock.proto.(*localStream).listenCred
		if le.Uint32(cred[4:]) != 0 || le.Uint16(cred[8:]) != 1 || le.Uint32(cred[12:]) != 0 {
			t.Error("listener lost launchd credentials")
		}
		p.plist = g.Job
		m.jobStarts[jobKey(label, true)] = 1
		reply := &xpcDictionary{}
		if !m.activateSocket(p, (&xpcDictionary{}).set("name", "control"), reply) {
			t.Error("agent activation failed")
			return
		}
		checkSocketFiles(t, p, reply.values["port"], files["control"][0])
		response := m.jobCheckInResponse(p)
		if response == nil || response.string("LimitLoadToSessionType") != "Aqua" {
			t.Error("missing Aqua check-in")
			return
		}
		groups := response.values["Sockets"].(*xpcDictionary)
		checkSocketFiles(t, p, groups.values["control"])
		checkSocketFiles(t, p, groups.values["events"], files["events"][0])
	})
}

func TestLaunchdLocalDatagramActivation(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const path = GuestHome + "/packet"
		m := p.m
		starts := 0
		job := SocketJob{Label: "test.packet", Agent: true, Sockets: map[string]any{
			"event": map[string]any{"SockPathName": path, "SockType": "dgram"},
		}, Start: func() (*Guest, error) { starts++; return &Guest{Executable: "/test"}, nil }}
		m.cfg.SocketJobs = func() ([]SocketJob, error) { return []SocketJob{job}, nil }
		m.loadJobSockets(p)
		fd := uint64(p.localSocket(true))
		defer p.closeFD(fd)
		f := p.fds[fd].(*socketFD)
		if errno := p.datagramConnect(f.sock, path); errno != 0 || starts != 0 {
			t.Errorf("connect: errno %d starts %d", errno, starts)
			return
		}
		if n := p.socketSend(f, []byte("hello"), 0, true); n != 5 || starts != 1 {
			t.Errorf("send: %d starts %d", n, starts)
		}
	})
}
