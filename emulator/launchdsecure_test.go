package emulator

import (
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

func TestSecureAgentSockets(t *testing.T) {
	run := t.TempDir()
	m, p := newOverlayTestMachine(t, []Mount{{Guest: "/private/var/run", Host: run, Data: true}})
	onMain(func() {
		job := SocketJob{Label: "test.agent", Agent: true, Sockets: map[string]any{
			"control": map[string]any{"SecureSocketWithKey": "CONTROL", "SockPathMode": 0600},
			"events":  map[string]any{"SecureSocketWithKey": "EVENTS", "SockType": "dgram"},
		}}
		m.cfg.SocketJobs = func() ([]SocketJob, error) { return []SocketJob{job}, nil }
		m.loadJobSockets(p)
		control, events := m.socketEnv["CONTROL"], m.socketEnv["EVENTS"]
		if !strings.HasSuffix(control, "/control") || !strings.HasSuffix(events, "/events") || path.Dir(control) == path.Dir(events) {
			t.Errorf("expected two private paths, got %v", m.socketEnv)
			return
		}
		p.initialDomain = bootstrapSystem
		if env := p.socketEnvironment(nil); len(env) != 0 {
			t.Errorf("system received %v", env)
		}
		p.initialDomain = bootstrapUser
		if env := p.socketEnvironment([]string{"CONTROL=override"}); !slices.Equal(env, []string{"CONTROL=override", "EVENTS=" + events}) {
			t.Errorf("inherited %v", env)
		}
		for name, mode := range map[string]uint16{control: 0600, events: 0666, path.Dir(control): 0700, path.Dir(events): 0700} {
			_, info, errno := p.describePath("stat", name, true)
			if errno != 0 || info.mode&0777 != mode || m.ownerOf(info) != (Owner{m.user.uid, 0}) {
				t.Errorf("%q errno=%d mode=%o owner=%v", name, errno, info.mode, m.ownerOf(info))
			}
		}
		files := m.jobSockets[jobKey(job.Label, true)]
		if len(files["control"]) != 1 || len(files["events"]) != 1 {
			t.Error("missing descriptors")
			return
		}
		listener := files["control"][0].sock.proto.(*localStream)
		if got := strings.TrimRight(string(listener.name[2:]), "\x00"); got != control {
			t.Errorf("bound %q, published %q", got, control)
		}
	})
}

func TestSecureSocketRollback(t *testing.T) {
	run := t.TempDir()
	m, p := newOverlayTestMachine(t, []Mount{{Guest: "/private/var/run", Host: run, Data: true}})
	onMain(func() {
		entry := map[string]any{"SecureSocketWithKey": "TEST"}
		for _, name := range []string{"../escape", "..", ".", "", strings.Repeat("x", 128)} {
			if files := m.makeJobSocketGroup(p, "test", true, name, entry); files != nil {
				t.Errorf("accepted %q", name)
			}
		}
		if files := m.makeJobSocketGroup(p, "test", true, "group", []any{entry, entry}); files != nil {
			t.Error("accepted duplicate key")
		}
		if len(m.socketEnv) != 0 || len(m.sockets) != 0 {
			t.Error("failed group left a binding")
		}
		if items, err := os.ReadDir(run); err != nil || len(items) != 0 {
			t.Errorf("after rollback: %v %v", items, err)
		}
	})
}
