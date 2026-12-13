package emulator

import "testing"

func TestLaunchdEventSubscription(t *testing.T) {
	const stream = "example.stream"
	m := &Machine{}
	pub := &Process{m: m, pid: 42, version: 3, plist: &Job{plist: &launchdJob{raw: map[string]any{"PublishesEvents": stream}}}}
	sub := &Process{m: m, pid: 43, plist: &Job{Label: "subscriber"}}
	m.procs = []*Process{pub, sub}
	poll := func() *port {
		q := &port{m: m, onces: 1}
		pub.pollEvents(stream, carried{port: q, disposition: moveSendOnce})
		return q
	}
	descriptor := (&xpcDictionary{}).set("Notification", "first")
	token := sub.setEvent(stream, "subscription", descriptor)
	if events := pub.streamEvents(stream); token == 0 || len(events) != 2 || events[0] != token || events[1] != descriptor {
		t.Fatalf("stream events %v for token %d", events, token)
	}
	if p, name := pub.eventSubscriber(stream, token); p != sub || name != "subscription" {
		t.Fatalf("subscriber %p %q, want %p subscription", p, name, sub)
	}
	if p, _ := sub.eventSubscriber(stream, token); p != nil {
		t.Fatal("non-publisher could resolve subscriber token")
	}
	waiting := poll()
	if len(waiting.queue) != 0 {
		t.Fatal("poll answered before a change")
	}
	next := sub.setEvent(stream, "subscription", (&xpcDictionary{}).set("Notification", "second"))
	if p, _ := pub.eventSubscriber(stream, token); next == 0 || next == token || p != nil {
		t.Fatalf("replacement did not invalidate token %d, got %d", token, next)
	}
	if len(waiting.queue) != 1 || waiting.queue[0].sender != launchdPID || !waiting.queue[0].once {
		t.Fatal("replacement did not answer the pending poll through its send-once right")
	}
	if events := pub.streamEvents(stream); len(events) != 2 || events[0] != next {
		t.Fatalf("events after replacement %v, want token %d", events, next)
	}
	// A change between enumeration and the next poll must still wake the publisher.
	if got := sub.setEvent(stream, "subscription", nil); got != 0 {
		t.Fatalf("removal returned token %d", got)
	}
	if len(poll().queue) != 1 || len(waiting.queue) != 1 {
		t.Fatal("removal did not answer exactly the new poll")
	}
	if p, _ := pub.eventSubscriber(stream, next); p != nil || len(pub.streamEvents(stream)) != 0 {
		t.Fatal("removed subscription still visible")
	}

	sub.setEvent(stream, "subscription", descriptor)
	pub.streamEvents(stream)
	first, second := poll(), poll()
	if len(first.queue) != 1 || len(second.queue) != 0 {
		t.Fatal("second poll did not displace the first")
	}
	sub.exited = true
	sub.leaveEventStreams()
	if len(second.queue) != 1 || len(pub.streamEvents(stream)) != 0 {
		t.Fatal("publisher missed subscriber exit")
	}
}

func TestLaunchdPublisherStreams(t *testing.T) {
	m := &Machine{}
	raw := map[string]any{"PublishesEvents": []any{"first", "second"}}
	pub := &Process{m: m, plist: &Job{plist: &launchdJob{raw: raw}}}
	sub := &Process{m: m}
	m.procs = []*Process{pub, sub}
	waiting := &port{m: m, onces: 1}
	pub.pollEvents("second", carried{port: waiting, disposition: moveSendOnce})
	first := sub.setEvent("first", "same", &xpcDictionary{})
	if first == 0 || len(waiting.queue) != 0 {
		t.Fatal("first stream did not register independently")
	}
	second := sub.setEvent("second", "same", &xpcDictionary{})
	if second == 0 || second == first || len(waiting.queue) != 1 {
		t.Fatal("second stream needs its own token and wakeup")
	}
	if p, _ := pub.eventSubscriber("second", first); p != nil {
		t.Fatal("token resolved on the wrong stream")
	}
	if sub.setEvent("unknown", "same", &xpcDictionary{}) != 0 {
		t.Fatal("undeclared stream received a token")
	}
	raw["PublishesEvents"] = map[string]any{"first": map[string]any{"RequireTrusted": true}}
	if !pub.declaresStream("first") || len(pub.streamEvents("first")) != 0 {
		t.Fatal("restricted declaration must not expose subscriptions")
	}
}

func TestPublisherDictionary(t *testing.T) {
	m := &Machine{}
	streams := map[string]any{
		"enabled":  true,
		"disabled": false,
		"empty":    map[string]any{},
		"open":     map[string]any{"domaininternal": false, "RequireTrusted": false},
		"internal": map[string]any{"DomainInternal": true},
		"trusted":  map[string]any{"RequireTrusted": true, "DomainInternal": false},
		"unknown":  map[string]any{"Other": false},
		"invalid":  map[string]any{"RequireTrusted": "false"},
	}
	pub := &Process{m: m, plist: &Job{plist: &launchdJob{raw: map[string]any{"PublishesEvents": streams}}}}
	sub := &Process{m: m}
	m.procs = []*Process{pub, sub}
	for _, name := range []string{"enabled", "empty", "open"} {
		event := &xpcDictionary{}
		token := sub.setEvent(name, "test", event)
		events := pub.streamEvents(name)
		if !pub.declaresStream(name) || token == 0 || len(events) != 2 || events[0] != token || events[1] != event {
			t.Fatalf("%s: token %d, events %v", name, token, events)
		}
		if target, _ := pub.eventSubscriber(name, token); target != sub {
			t.Fatalf("%s: lost subscriber", name)
		}
	}
	for _, name := range []string{"disabled", "missing", "internal", "trusted", "unknown", "invalid"} {
		if pub.declaresStream(name) != (name != "disabled" && name != "missing") {
			t.Errorf("%s: wrong declaration status", name)
		}
		if sub.setEvent(name, "test", &xpcDictionary{}) != 0 || len(pub.streamEvents(name)) != 0 {
			t.Errorf("%s: exposed subscription", name)
		}
	}
}
