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
		r := restoreEventJobs(t, m)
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
		pending := restoreEventJobs(t, m)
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

func restoreEventJobs(t *testing.T, m *Machine) *Machine {
	t.Helper()
	snap, err := m.Snapshot()
	if err != nil {
		t.Error(err)
		return nil
	}
	defer snap.Close()
	r, err := snap.Instantiate(SnapshotRunConfig{Config: Config{Backend: m.backend, Unicorn: m.cfg.Unicorn, Cache: m.cfg.Cache, MatchJobs: m.cfg.MatchJobs}})
	if err != nil {
		t.Error(err)
		return nil
	}
	return r
}

func TestEventAgentSession(t *testing.T) {
	// A mixed-session agent received its event in the current login's audit
	// session on macOS 27.2.1. A LoginWindow-only job is not an Aqua agent.
	for _, session := range []any{nil, "Aqua", []any{"Aqua"}, []any{"LoginWindow", "Aqua"}} {
		if !aquaEventAgent(session, false) || aquaEventAgent(session, true) {
			t.Errorf("unexpected event domain for %v", session)
		}
	}
	for _, session := range []any{"LoginWindow", []any{"Background", "System"}} {
		if aquaEventAgent(session, false) {
			t.Errorf("registered %v in Aqua", session)
		}
	}
}

func TestLaunchdStaticEventDomains(t *testing.T) {
	backend, err := ResolveBackend(BackendAuto)
	if err != nil {
		t.Fatal(err)
	}
	m, p := setupTestProcessBacked(t, backend, t.TempDir(), t.TempDir(), "")
	onMain(func() {
		const label, stream = "shared.label", "shared.stream"
		p.plist = &Job{Label: "test.publisher", plist: &launchdJob{raw: map[string]any{"PublishesEvents": stream}}}
		// Both jobs declare the same event and Mach service names.
		job := func(agent bool, notification string) MatchJob {
			events := map[string]any{stream: map[string]any{"event": map[string]any{"Notification": notification}}}
			return MatchJob{Label: label, Agent: agent, Events: events, Start: func() (*Guest, error) {
				return &Guest{Executable: "/test", Services: []string{label}, Job: &Job{Label: label, Agent: agent, events: events}}, nil
			}}
		}
		m.cfg.MatchJobs = func() ([]MatchJob, error) {
			return []MatchJob{job(false, "system"), job(true, "user")}, nil
		}
		m.loadMatchJobs()
		list := p.streamEvents(stream)
		if len(list) != 4 {
			t.Errorf("subscriptions %v", list)
			return
		}
		tokens := map[string]uint64{}
		for i := 0; i < len(list); i += 2 {
			tokens[list[i+1].(*xpcDictionary).string("Notification")] = list[i].(uint64)
		}
		daemon, _, system := p.eventTarget(stream, tokens["system"])
		agent, _, user := p.eventTarget(stream, tokens["user"])
		if daemon == nil || agent == nil || daemon.port == agent.port || system != auditSession || user != loginSession {
			t.Errorf("shared label resolved to daemon %p and agent %p in sessions %d, %d", daemon, agent, system, user)
			return
		}
		m.loginAudit = m.newAuditSession(auditInfo{auid: p.uid})
		enqueue(agent.port, 0, 1, nil, launchdPID)
		r := restoreEventJobs(t, m)
		if r == nil {
			return
		}
		defer r.Close()
		a, _, asid := r.Main().eventTarget(stream, tokens["user"])
		d, _, dsid := r.Main().eventTarget(stream, tokens["system"])
		if a == nil || d == nil || len(a.port.queue) != 1 || len(d.port.queue) != 0 || asid != m.loginAudit || dsid != auditSession {
			t.Error("restore mixed user and system channels or audit sessions")
			return
		}
		key := jobKey(label, true)
		if len(r.pendingMatches) != 1 || r.pendingMatches[key] == nil || !r.pendingMatches[key].Agent {
			t.Errorf("pending launches after restore %v", r.pendingMatches)
			return
		}
		r.startActivationJobs(r.clock.now())
		if len(r.deferred) != 1 || r.userServices[label] == nil || r.services[label] != nil {
			t.Error("agent event failed to reserve only the user service")
			return
		}
		enqueue(d.port, 0, 2, nil, launchdPID)
		r.startActivationJobs(r.clock.now())
		if len(r.deferred) != 2 || r.services[label] == nil || r.services[label] == r.userServices[label] || len(daemon.port.queue) != 0 {
			t.Error("agent launch blocked the daemon or affected the original queue")
		}
	})
}
