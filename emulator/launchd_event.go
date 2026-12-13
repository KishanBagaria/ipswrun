package emulator

import (
	"maps"
	"slices"
)

// limit(unmeasured): Publisher polling, token lookup errors and audit-session replies follow the macOS launchd binary. Native delivery was measured only on macOS.
// A dictionary can impose additional constraints such as RequireTrusted.
// Recognize the publisher for enumeration and polling, but do not forward
// dynamic descriptors without enforcing those constraints.
func (p *Process) declaresStream(stream string) bool {
	if p.plist == nil || p.plist.plist == nil {
		return false
	}
	streams, _ := p.plist.plist.raw["PublishesEvents"].(map[string]any)
	_, listed := streams[stream]
	return listed || p.publishes(stream)
}

// Only the job declaring the stream may read its subscriptions or acquire
// a send right to a subscriber. The publisher sends the event itself.
func (p *Process) publishes(stream string) bool {
	if stream == "" || p.exited || p.plist == nil || p.plist.plist == nil {
		return false
	}
	switch declared := p.plist.plist.raw["PublishesEvents"].(type) {
	case string:
		return declared == stream
	case []any:
		return slices.Contains(declared, any(stream))
	}
	return false
}

func (p *Process) setEvent(stream, name string, event *xpcDictionary) uint64 {
	if p.events == nil {
		p.events = map[string]map[string]*xpcDictionary{}
	}
	if p.events[stream] == nil {
		p.events[stream] = map[string]*xpcDictionary{}
	}
	old := p.events[stream][name]
	masked := false
	if ej := p.launchEventJob(); ej != nil {
		p.m.jobStream(ej.job.key(), stream)
		masked = ej.tokens[stream][name] != 0
		delete(ej.tokens[stream], name)
	}
	p.events[stream][name] = event // nil also masks a plist entry
	delete(p.eventTokens[stream], name)
	if old == nil && event == nil && !masked {
		return 0
	}
	var token uint64
	for _, pub := range p.m.procs {
		if pub.publishes(stream) {
			if event != nil {
				token = p.eventToken(stream, name)
			}
			pub.eventsChanged(stream)
		}
	}
	return token
}

func (p *Process) eventToken(stream, name string) uint64 {
	if job := p.launchEventJob(); job != nil {
		return p.m.subscriptionToken(job.tokens[stream], name)
	}
	if p.eventTokens == nil {
		p.eventTokens = map[string]map[string]uint64{}
	}
	if p.eventTokens[stream] == nil {
		p.eventTokens[stream] = map[string]uint64{}
	}
	return p.m.subscriptionToken(p.eventTokens[stream], name)
}

func (m *Machine) subscriptionToken(tokens map[string]uint64, name string) uint64 {
	if tokens[name] == 0 {
		m.nextEventToken++
		tokens[name] = m.nextEventToken
	}
	return tokens[name]
}

// A subscriber can set an event before its publisher starts. Assign a token
// on first enumeration in that case and retain it until replacement/removal.
func (p *Process) streamEvents(stream string) []any {
	var events []any
	delete(p.eventDirty, stream)
	if p.publishes(stream) {
		events = p.m.staticEvents(stream)
		for _, sub := range p.m.procs {
			if sub.exited || sub.launchEventJob() != nil {
				continue
			}
			for _, name := range slices.Sorted(maps.Keys(sub.events[stream])) {
				if event := sub.events[stream][name]; event != nil {
					events = append(events, sub.eventToken(stream, name), event)
				}
			}
		}
	}
	return events
}

func (p *Process) eventSubscriber(stream string, token uint64) (*Process, string) {
	if token != 0 && p.publishes(stream) {
		for _, sub := range p.m.procs {
			if sub.exited {
				continue
			}
			for name, t := range sub.eventTokens[stream] {
				if t == token {
					return sub, name
				}
			}
		}
	}
	return nil, ""
}

func (p *Process) answerEventPoll(c carried) {
	if c.port == nil {
		return
	}
	body, _ := xpcEncode((&xpcDictionary{}).set("req_pid", uint64(p.pid)).set("rec_execcnt", uint64(p.version)))
	answerRight(c, xpcReply, migReply{body: body}, launchdPID)
}

// Routine 406 waits for a change since the last 403. A second waiter
// displaces the first, and a change between enumeration and poll is sticky.
func (p *Process) pollEvents(stream string, c carried) {
	if p.eventDirty[stream] {
		p.answerEventPoll(c)
		return
	}
	if p.eventPolls == nil {
		p.eventPolls = map[string]carried{}
	}
	p.answerEventPoll(p.eventPolls[stream])
	delete(p.eventPolls, stream)
	if c.port != nil {
		p.eventPolls[stream] = c
	}
}

func (p *Process) eventsChanged(stream string) {
	if p.eventDirty == nil {
		p.eventDirty = map[string]bool{}
	}
	p.eventDirty[stream] = true
	p.answerEventPoll(p.eventPolls[stream])
	delete(p.eventPolls, stream)
}

func (p *Process) leaveEventStreams() {
	for stream, c := range p.eventPolls {
		discard(machMessage{reply: c})
		delete(p.eventPolls, stream)
	}
	for stream, tokens := range p.eventTokens {
		if len(tokens) > 0 {
			for _, pub := range p.m.procs {
				if pub.publishes(stream) {
					pub.eventsChanged(stream)
				}
			}
		}
	}
}
