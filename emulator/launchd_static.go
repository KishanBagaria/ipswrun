package emulator

import (
	"maps"
	"slices"
)

// limit(unmeasured): Launch event restarts follow Mach service throttling. Channel reuse was not measured. Persistence of additions, replacements and removals follows a native macOS agent.
// The event channel belongs to the job. A publisher can send to it before
// the executable starts, and the job receives that same queue at check-in.
type eventJob struct {
	job    *MatchJob
	tokens map[string]map[string]uint64
	ports  map[string]*service
}

// The most recent process holds the job's overrides, including removals,
// until the next start. Snapshots retain exited processes for job restarts.
func (p *Process) launchEventJob() *eventJob {
	if p.plist == nil {
		return nil
	}
	key := jobKey(p.plist.Label, p.plist.Agent)
	if !p.isJob(key) {
		return nil
	}
	return p.m.eventJobs[key]
}

func (m *Machine) jobStream(key, stream string) *eventJob {
	ej := m.eventJobs[key]
	if ej.ports[stream] == nil {
		var s *service
		if sub := m.lastJob(key, nil); sub != nil && !sub.exited {
			s = sub.eventPorts[stream]
		}
		if s == nil {
			s = &service{port: m.newServicePort()}
		}
		ej.ports[stream] = s
		ej.tokens[stream] = map[string]uint64{}
		m.bindEventJob(key)
	}
	return ej
}

func (m *Machine) staticEvents(stream string) []any {
	var events []any
	for _, job := range m.matchJobs {
		raw, has := job.Events[stream]
		entries, ok := raw.(map[string]any)
		if has && !ok {
			stopKind(StopUnimplemented, "launchd: invalid LaunchEvents stream %s for %s", stream, job.Label)
		}
		sub := m.lastJob(job.key(), nil)
		var overrides map[string]*xpcDictionary
		if sub != nil {
			overrides = sub.events[stream]
		}
		if len(entries) == 0 && len(overrides) == 0 {
			continue
		}
		ej := m.jobStream(job.key(), stream)
		descriptors := make(map[string]*xpcDictionary, len(entries)+len(overrides))
		maps.Copy(descriptors, overrides)
		for name, value := range entries {
			if _, set := overrides[name]; set {
				continue
			}
			v, ok := plistToXPC(value)
			descriptor, dict := v.(*xpcDictionary)
			if !ok || !dict {
				stopKind(StopUnimplemented, "launchd: unsupported LaunchEvents entry %s/%s for %s", stream, name, job.Label)
			}
			descriptors[name] = descriptor
		}
		for _, name := range slices.Sorted(maps.Keys(descriptors)) {
			if event := descriptors[name]; event != nil {
				events = append(events, m.subscriptionToken(ej.tokens[stream], name), event)
			}
		}
	}
	return events
}

func (p *Process) eventTarget(stream string, token uint64) (*service, string, uint32) {
	if sub, name := p.eventSubscriber(stream, token); sub != nil {
		return sub.eventPorts[stream], name, sub.auditSessionOf()
	}
	if token != 0 && p.publishes(stream) {
		for _, ej := range p.m.eventJobs {
			for name, t := range ej.tokens[stream] {
				if t == token {
					asid := uint32(auditSession)
					if ej.job.Agent {
						asid = p.m.userAuditSession()
					}
					return ej.ports[stream], name, asid
				}
			}
		}
	}
	return nil, "", 0
}

func (m *Machine) bindEventJob(key string) {
	ej := m.eventJobs[key]
	if ej == nil {
		return
	}
	if p := m.lastJob(key, nil); p != nil && !p.exited {
		if p.eventPorts == nil {
			p.eventPorts = map[string]*service{}
		}
		for name, s := range ej.ports {
			s.port.onPost = nil
			s.provider = p
			p.eventPorts[name] = s
		}
		return
	}
	for _, s := range ej.ports {
		s.provider = nil
		s.port.onPost = func() { m.queueEventJob(key) }
	}
}

// Reserve one start for all messages. The same deadline handles Mach
// services, socket activity and registry matches for this job.
func (m *Machine) queueEventJob(key string) {
	if due, ok := m.activationDue[key]; ok && due.IsZero() || m.pendingMatches[key] != nil {
		return
	}
	due := m.clock.now()
	if prev := m.lastJob(key, nil); prev != nil {
		if !prev.exited {
			return
		}
		due = prev.nextJobStart()
	}
	if m.pendingMatches == nil {
		m.pendingMatches = map[string]*MatchJob{}
	}
	m.pendingMatches[key] = m.eventJobs[key].job
	m.scheduleActivation(key, due)
}

func (p *Process) detachEventJob() {
	ej := p.launchEventJob()
	if ej == nil {
		return
	}
	key := ej.job.key()
	for name, s := range ej.ports {
		if s.provider != p {
			continue
		}
		if s.port.owner == p {
			s.returnPort(p, name)
		}
		delete(p.eventPorts, name)
		if len(s.port.queue) > 0 {
			p.m.queueEventJob(key)
		}
	}
	p.m.bindEventJob(key)
}
