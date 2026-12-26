package emulator

import (
	"testing"
	"time"
)

func TestLaunchdSocketRestart(t *testing.T) {
	backends := []Backend{BackendUnicorn}
	if native := NativeBackend(); native != "" && vmSetup() == nil {
		backends = append(backends, native)
	}
	for _, backend := range backends {
		t.Run(string(backend), func(t *testing.T) { testSocketRestart(t, backend) })
	}
}

func testSocketRestart(t *testing.T, backend Backend) {
	for _, queued := range []bool{false, true} {
		name := "later arrival"
		if queued {
			name = "unread at exit"
		}
		t.Run(name, func(t *testing.T) {
			m, p := setupTestProcessBacked(t, backend, t.TempDir(), t.TempDir(), "")
			onMain(func() {
				const label = "test.restart"
				key := jobKey(label, true)
				sockets := map[string]any{"group": map[string]any{"SockFamily": "IPv4", "SockNodeName": "localhost", "SockType": "dgram", "SockServiceName": "0"}}
				j := &Job{Label: label, Agent: true, Sockets: true, plist: &launchdJob{Label: label, agent: true, Sockets: sockets}}
				starts := 0
				load := func() ([]SocketJob, error) {
					return []SocketJob{{Label: label, Agent: true, Sockets: sockets, Start: func() (*Guest, error) {
						starts++
						return &Guest{Job: j, Executable: "/test"}, nil
					}}}, nil
				}
				m.cfg.SocketJobs = load
				m.loadJobSockets(p)
				s := m.jobSockets[key]["group"][0].sock
				child := siblingProcess(t, p, m.user.uid)
				child.plist = j
				child.began = p.began.Add(-2 * time.Second)
				m.jobStarts = map[string]int{key: 1}
				child.exitCode = 7
				if !queued {
					m.exit(child, "with status 7")
				}
				fd := uint64(p.udpSocket(false, []uint64{domainInternet, 2, 17}))
				p.write(dataAddr, tcpName(false, s.udpProto().port))
				for _, data := range []string{"first", "second"} {
					if n := p.udpSend(p.fds[fd].(*socketFD), []byte(data), 0, dataAddr, 16, nil); n != int64(len(data)) {
						t.Errorf("send: %d", n)
						return
					}
				}
				if queued {
					if len(m.activationDue) != 0 {
						t.Error("scheduled while still running")
					}
					m.exit(child, "with status 7")
				}
				if starts != 0 || !m.activationDue[key].Equal(p.began.Add(8*time.Second)) {
					t.Errorf("premature launch or wrong deadline: %d %v", starts, m.activationDue)
					return
				}
				paths := func() ([]PathJob, error) {
					return []PathJob{{Label: label}, {Label: label, User: true}}, nil
				}
				m.cfg.PathJobs = paths
				m.loadPathJobs()
				m.pathJobs[1].due = m.activationDue[key]
				snap, err := m.Snapshot()
				if err != nil {
					t.Error(err)
					return
				}
				defer snap.Close()
				r, err := snap.Instantiate(SnapshotRunConfig{Config: Config{Backend: backend, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, SocketJobs: load, PathJobs: paths}})
				if err != nil {
					t.Error(err)
					return
				}
				defer r.Close()
				due := r.Main().began.Add(8 * time.Second)
				if len(r.pathJobs) != 2 || r.pathJobs[0].User || !r.pathJobs[1].User || !r.pathJobs[1].due.Equal(due) {
					t.Error("lost path job domain or deadline")
					return
				}
				if next := r.startActivationJobs(due.Add(-time.Nanosecond)); !next.Equal(due) || starts != 0 {
					t.Errorf("restored deadline %v want %v", next, due)
				}
				r.startActivationJobs(due)
				r.startActivationJobs(due.Add(time.Second))
				if starts != 1 || len(r.deferred) != 1 {
					t.Errorf("scheduled %d starts, deferred %d", starts, len(r.deferred))
					return
				}
				r.deferred = nil
				next := siblingProcess(t, r.Main(), r.user.uid)
				next.plist = j
				r.jobStarts[key]++
				delete(r.activationDue, key)
				reply := r.jobCheckInResponse(next)
				if reply == nil || reply.values["LastExitStatus"] != int64(1792) {
					t.Errorf("check-in: %v", reply)
					return
				}
				file := r.jobSockets[key]["group"][0]
				checkSocketFiles(t, next, reply.values["Sockets"].(*xpcDictionary).values["group"], file)
				u := file.sock.udpProto()
				if u.port != s.udpProto().port || len(u.waiting) != 2 || string(u.waiting[0].data) != "first" || string(u.waiting[1].data) != "second" {
					t.Error("lost listener or datagrams")
				}
				u.udpQueue = udpQueue{}
				r.exit(next, "clean")
				if len(r.activationDue) != 0 {
					t.Error("empty socket rescheduled job")
				}
			})
		})
	}
}

func TestLaunchdSocketAndPathStartOnce(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		m.hasMain = true
		const label = "test.both"
		j := &Job{Label: label, Sockets: true, plist: &launchdJob{raw: map[string]any{"ThrottleInterval": int64(2)}}}
		previous := siblingProcess(t, p, 0)
		previous.plist = j
		previous.exited = true
		m.jobStarts = map[string]int{label: 1}
		starts := 0
		start := func() (*Guest, error) { starts++; return &Guest{Job: j, Executable: "/test"}, nil }
		job := SocketJob{Label: label, Sockets: map[string]any{"group": map[string]any{"SockPathName": GuestHome + "/both", "SockType": "dgram"}}, Start: start}
		m.cfg.SocketJobs = func() ([]SocketJob, error) { return []SocketJob{job}, nil }
		m.loadJobSockets(p)
		fd := uint64(p.localSocket(true))
		defer p.closeFD(fd)
		f := p.fds[fd].(*socketFD)
		if p.datagramConnect(f.sock, GuestHome+"/both") != 0 || p.socketSend(f, []byte("one"), 0, true) != 3 {
			t.Error("delivery failed")
			return
		}
		due := previous.began.Add(2 * time.Second)
		if !m.activationDue[label].Equal(due) {
			t.Errorf("custom interval: %v", m.activationDue)
		}
		path := &pathJob{PathJob: PathJob{Label: label, Paths: map[string]bool{"/": true}, Start: start}}
		agent := &pathJob{PathJob: PathJob{Label: label, User: true, Start: start}}
		m.pathJobs = []*pathJob{path, agent}
		m.pathJobEnded(previous)
		if !path.due.Equal(due) || !agent.due.IsZero() {
			t.Errorf("path deadlines: system %v agent %v, want %v and none", path.due, agent.due, due)
		}
		m.startActivationJobs(due)
		m.startPathJobs(due)
		if starts != 1 || len(m.deferred) != 1 {
			t.Errorf("overlapping triggers: %d starts, %d deferred", starts, len(m.deferred))
		}
		path.due, agent.due = due, due
		m.pathJobStarted(label)
		if !path.due.IsZero() || !agent.due.Equal(due) {
			t.Error("starting the daemon should consume only its own pending path trigger")
		}
		previous.exited = false
		if m.pathJobRuns(agent, nil) {
			t.Error("daemon masked same-label agent")
		}
		j.plist.raw["ThrottleInterval"] = int64(0)
		if !previous.nextJobStart().Equal(previous.began.Add(time.Second)) {
			t.Error("zero throttle lacked minimum delay")
		}
	})
}
