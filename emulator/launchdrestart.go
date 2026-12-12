package emulator

import (
	"maps"
	"slices"
)

// A Mac agent (27.2.1, MachServices set to true, ThrottleInterval=2)
// received one message and exited with 7. The next process got the
// second queued message two seconds later. Looking up the service
// returned the original send right. Sending on it started a third PID.
func (s *service) canRestart(name string) bool {
	p := s.provider
	if !s.demanded || s.holder != nil || p == nil || !p.demanded || p.plist == nil ||
		p.plist.legacy || p.appClient != nil || p.appInstance != "" || p.plist.plist == nil {
		return false
	}
	return p.plist.plist.MachServices[name] == true || s.resetAtClose(name)
}

// With ResetAtClose alone on the same Mac the old right became a dead
// name, the queued second message was lost, and lookup returned a fresh
// port. This happened even before exit with mach_port_mod_refs(-1).
func (s *service) resetAtClose(name string) bool {
	p := s.provider
	if p == nil || p.plist == nil || p.plist.plist == nil {
		return false
	}
	options, _ := p.plist.plist.MachServices[name].(map[string]any)
	return len(options) == 1 && options["ResetAtClose"] == true
}

// ipc_port_destroy transfers a receive right with a port-destroyed
// request to its backup. Return it before reap destroys ordinary rights.
// On exec the same PID can check in again and take the next queued
// message (macOS 27.2.1). Only an exit arms a replacement process.
func (m *Machine) returnJobPorts(p *Process, exiting bool) {
	for _, domain := range []map[string]*service{m.services, m.userServices} {
		for name, s := range domain {
			if s.provider != p {
				continue
			}
			q := s.port
			if !s.canRestart(name) {
				if exiting && q != nil && q.owner == nil && !s.active && !q.dead {
					destroy(q)
				}
				continue
			}
			if q == nil {
				q = &port{m: m}
				s.port = q
			}
			if q.dead {
				continue
			}
			if q.owner != p && (q.owner != nil || s.active || s.given) {
				stopKind(StopUnimplemented, "launchd provider changing with the receive right for %s transferred elsewhere", name)
			}
			if q.owner == p {
				s.returnPort(p, name)
			}
			if !exiting {
				continue
			}
			m.watchService(s)
			if len(s.port.queue) != 0 {
				s.port.onPost()
			}
		}
	}
}

func (m *Machine) watchService(s *service) {
	p := s.provider
	key := jobKey(p.plist.Label, p.plist.Agent)
	s.port.onPost = func() {
		if _, pending := m.activationDue[key]; !pending {
			m.scheduleActivation(key, p.nextJobStart())
		}
	}
}

// One launch covers all the job's ports. Resolve the executable only
// after the throttle expires and only if a message still waits.
func (m *Machine) restartMachJob(key string) {
	p := m.lastJob(key, nil)
	if p == nil || !p.exited || p.plist.plist == nil {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(p.plist.plist.MachServices)) {
		s := m.userServices[name]
		user := s != nil && s.provider == p
		if !user {
			s = m.services[name]
		}
		if s == nil || s.provider != p || s.port == nil || s.port.onPost == nil || len(s.port.queue) == 0 {
			continue
		}
		find := m.cfg.restart
		if find == nil {
			find = m.cfg.Launch
		}
		if find == nil {
			stopKind(StopUnimplemented, "launchd has no loader to restart %s", name)
		}
		g, err := away(m.clock, func() (*Guest, error) { return find(name, !p.plist.Agent) })
		if err != nil {
			stopf("restarting the provider of %s: %v", name, err)
		}
		if g == nil || g.Job == nil || jobKey(g.Job.Label, g.Job.Agent) != key || !slices.Contains(g.Services, name) {
			stopKind(StopUnimplemented, "launchd could not resolve the previous provider of %s", name)
		}
		if p.plist.Agent && !user && isSession(p.plist.plist.LimitLoadToSessionType, "LoginWindow") {
			g.Root = true
		}
		m.demand(nil, name, g, user)
		return
	}
}
