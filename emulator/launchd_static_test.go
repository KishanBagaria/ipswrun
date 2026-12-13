package emulator

import "testing"

func TestLaunchdStaticEvent(t *testing.T) {
	backend, err := ResolveBackend(BackendAuto)
	if err != nil {
		t.Fatal(err)
	}
	m, p := setupTestProcessBacked(t, backend, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		const label, stream = "test.subscriber", "test.stream"
		p.plist = &Job{Label: "test.publisher", plist: &launchdJob{raw: map[string]any{"PublishesEvents": stream}}}
		events := map[string]any{stream: map[string]any{"event": map[string]any{"Notification": "posted"}}}
		starts := 0
		load := func() ([]MatchJob, error) {
			return []MatchJob{{Label: label, Events: events, Start: func() (*Guest, error) {
				starts++
				return &Guest{Executable: "/test", Job: &Job{Label: label, events: events}}, nil
			}}}, nil
		}
		m.cfg.MatchJobs = load
		m.loadMatchJobs()
		list := p.streamEvents(stream)
		if len(list) != 2 || list[1].(*xpcDictionary).string("Notification") != "posted" {
			t.Errorf("static events %v", list)
			return
		}
		token := list[0].(uint64)
		channel, name, asid := p.eventTarget(stream, token)
		if channel == nil || name != "event" || asid != auditSession || len(m.activationDue) != 0 {
			t.Errorf("dormant lookup %v %q %d", channel, name, asid)
			return
		}
		restore := func() *Machine {
			snap, err := m.Snapshot()
			if err != nil {
				t.Error(err)
				return nil
			}
			defer snap.Close()
			r, err := snap.Instantiate(SnapshotRunConfig{Config: Config{Backend: m.backend, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, MatchJobs: load}})
			if err != nil {
				t.Error(err)
				return nil
			}
			return r
		}
		r := restore()
		if r == nil {
			return
		}
		defer r.Close()
		s, _, _ := r.Main().eventTarget(stream, token)
		if s == nil || s.port == channel.port {
			t.Error("lost dormant channel on restore")
			return
		}
		enqueue(s.port, 0, 1, nil, launchdPID)
		enqueue(s.port, 0, 2, nil, launchdPID)
		r.startActivationJobs(r.clock.now())
		if starts != 1 || len(r.deferred) != 1 || len(channel.port.queue) != 0 {
			t.Errorf("starts %d, deferred %d", starts, len(r.deferred))
			return
		}
		// The same job can also start for a Mach service or registry match.
		child := siblingProcess(t, p, 0)
		child.plist = &Job{Label: label, events: events}
		m.bindEventJob(label)
		child.checkInStream(stream, &xpcDictionary{})
		if channel.port.owner != child || !channel.active {
			t.Error("check-in replaced the publisher's channel")
			return
		}
		child.setEvent(stream, "event", nil)
		if _, name, _ := p.eventTarget(stream, token); name != "" || len(p.streamEvents(stream)) != 0 {
			t.Error("removed plist event still published")
			return
		}
		added := child.setEvent(stream, "other", (&xpcDictionary{}).set("Notification", "new"))
		p.streamEvents(stream)
		m.exit(child, "clean")
		if channel.port.dead || channel.port.owner != nil || channel.active || p.eventDirty[stream] {
			t.Error("exit lost the channel or changed the subscription")
			return
		}
		if got := p.streamEvents(stream); len(got) != 2 || got[0] != added || added == 0 || got[1].(*xpcDictionary).string("Notification") != "new" {
			t.Errorf("events after exit %v", got)
			return
		}
		enqueue(channel.port, 0, 3, nil, launchdPID)
		if !m.activationDue[label].Equal(child.nextJobStart()) {
			t.Error("event ignored restart throttle")
			return
		}
		pending := restore()
		if pending == nil {
			return
		}
		defer pending.Close()
		target, key, _ := pending.Main().eventTarget(stream, added)
		if target == nil || key != "other" || len(target.port.queue) != 1 || pending.pendingMatches[label] == nil {
			t.Error("restore lost the changed subscription or queued launch")
			return
		}
		if got := pending.Main().streamEvents(stream); len(got) != 2 || got[0] != added {
			t.Errorf("restoring the job replayed removed plist entries: %v", got)
		}
	})
}
