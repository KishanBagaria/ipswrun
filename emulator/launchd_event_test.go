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
