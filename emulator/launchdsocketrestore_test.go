package emulator

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestSnapshotLaunchdSocketJobs(t *testing.T) {
	const label = "test.socketrestore"
	private := t.TempDir()
	if err := os.MkdirAll(private+"/var/run", 0755); err != nil {
		t.Fatal(err)
	}
	template := func(string) (TemplateEntry, error) { return TemplateEntry{}, nil }
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "",
		Mount{Guest: "/private", Host: private, Data: true, Template: template})
	job := SocketJob{Label: label, Sockets: map[string]any{
		"first":  map[string]any{"SockPathName": GuestHome + "/first"},
		"second": map[string]any{"SockPathName": GuestHome + "/second"},
		"udp":    map[string]any{"SockFamily": "IPv4", "SockNodeName": "localhost", "SockType": "dgram", "SockServiceName": "0"},
	}}
	agent := SocketJob{Label: label, Agent: true, Sockets: map[string]any{
		"first": map[string]any{"SecureSocketWithKey": "CONTROL"},
	}, Start: func() (*Guest, error) { return &Guest{Executable: "/agent"}, nil }}
	m.cfg.SocketJobs = func() ([]SocketJob, error) { return []SocketJob{job, agent}, nil }
	m.loadJobSockets(p)
	if len(m.socketJobs) != 4 {
		t.Fatal("expected four armed sockets")
	}
	port := m.jobSockets[label]["udp"][0].sock.udpProto().port
	if port == 0 {
		t.Fatal("no ephemeral UDP port")
	}
	var snap *Snapshot
	var err error
	onMain(func() { snap, err = m.Snapshot() })
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()

	restore := func(load func() ([]SocketJob, error)) (*Machine, error) {
		cfg := SnapshotRunConfig{Config: Config{
			Backend: BackendUnicorn, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, SocketJobs: load,
		}}
		cfg.Templates = map[string]func(string) (TemplateEntry, error){"/private": template}
		var restored *Machine
		var err error
		onMain(func() { restored, err = snap.Instantiate(cfg) })
		if restored != nil {
			t.Cleanup(func() { onMain(restored.Close) })
		}
		return restored, err
	}
	if _, err := restore(nil); err == nil {
		t.Fatal("restored armed sockets without a loader")
	}
	failure := errors.New("failed to read jobs")
	if _, err := restore(func() ([]SocketJob, error) { return nil, failure }); !errors.Is(err, failure) {
		t.Fatalf("loader error lost: %v", err)
	}
	for _, jobs := range [][]SocketJob{nil, {job}} {
		if _, err := restore(func() ([]SocketJob, error) { return jobs, nil }); err == nil || !strings.Contains(err.Error(), label) {
			t.Fatalf("expected error naming the missing or unstartable job, got %v", err)
		}
	}

	starts := 0
	job.Start = func() (*Guest, error) {
		starts++
		return &Guest{Executable: "/test"}, nil
	}
	restored, err := restore(func() ([]SocketJob, error) { return []SocketJob{job, agent}, nil })
	if err != nil {
		t.Fatal(err)
	}
	files := restored.jobSockets[label]
	for _, name := range []string{"first", "second", "udp"} {
		if len(files[name]) != 1 || restored.socketJobs[files[name][0].sock] == nil {
			t.Fatalf("listener %s not restored", name)
		}
	}
	onMain(func() {
		q := restored.Main()
		send := q.fds[uint64(sysSocket(q, []uint64{domainInternet, 2, 0}))].(*socketFD)
		q.write(dataAddr, tcpName(false, port))
		if n := q.udpSend(send, []byte("probe"), 0, dataAddr, 16, nil); n != 5 || starts != 1 {
			t.Errorf("restored UDP activation: send %d starts %d", n, starts)
		}
		u := files["udp"][0].sock.udpProto()
		if u.port != port || !u.info.Anonymous || len(u.waiting) != 1 || string(u.waiting[0].data) != "probe" {
			t.Errorf("restored UDP listener lost port or payload: %+v", u)
		}
	})
	restored.socketAsked(restored.Main(), files["first"][0].sock)
	restored.socketAsked(restored.Main(), files["second"][0].sock)
	other := restored.jobSockets[jobKey(label, true)]["first"]
	if len(other) != 1 || len(restored.socketJobs) != 4 || restored.socketJobs[other[0].sock] == nil || !restored.socketJobs[other[0].sock].Agent {
		t.Fatal("daemon disarmed same-label agent after restore")
	}
	// Resuming a boot must preserve /var/run and its live bindings.
	onMain(func() {
		name := restored.socketEnv["CONTROL"]
		target, _, errno := restored.Main().describePath("stat", name, true)
		var st syscall.Stat_t
		if name == "" || name != m.socketEnv["CONTROL"] || errno != 0 || target.statRaw(false, &st) != nil || restored.sockets[hostFileOf(&st)] != other[0].sock {
			t.Errorf("lost secure listener at %q on resume (errno %d)", name, errno)
		}
	})
	restored.socketAsked(restored.Main(), other[0].sock)
	if starts != 1 || len(restored.deferred) != 2 {
		t.Fatalf("got %d daemon starts and %d launches queued", starts, len(restored.deferred))
	}
}
