package emulator

import (
	"maps"
	"slices"
)

func (job *launchdJob) launchOnlyOnce() bool {
	return job != nil && job.raw["LaunchOnlyOnce"] == true
}

// Only persistent registrations can be inferred from a plist in a
// logged-in session. A LoginWindow-only service belongs to the prelogin
// session. A one-shot startup job owns its names while actually running
// (checkInUnstarted checks live providers first), not for the rest of boot.
// limit(unmeasured): Unselected RunAtLoad + LaunchOnlyOnce jobs don't reserve names. The time a native startup job exits varies by boot.
func (job *launchdJob) reservesService(embedded bool) bool {
	return job != nil && !(job.RunAtLoad && job.launchOnlyOnce()) &&
		(embedded || !job.agent || !isSession(job.LimitLoadToSessionType, "LoginWindow"))
}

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
	// Empty dictionaries and HideUntilCheckIn alone preserved the
	// queue, even when the hidden name could no longer be looked up.
	// Adding ResetAtClose invalidated existing send rights and discarded
	// unread messages on release or exit (macOS 27.2.1).
	return p.plist.serviceOptions(name).restart
}

// ipc_port_destroy transfers a receive right with a port-destroyed
// request to its backup. Return it before reap destroys ordinary rights.
// On exec the same PID can check in again and take the next queued
// message (macOS 27.2.1). Only an exit arms a replacement process.
func (m *Machine) returnJobPorts(p *Process, exiting bool) {
	for _, domain := range m.serviceDomains() {
		for name, s := range domain {
			if s.provider != p {
				continue
			}
			q := s.port
			// launchd removes a LaunchOnlyOnce job on exit (job_useless).
			// On macOS 27.2.1 its agent's check-in went from 1100 while
			// running to success and then 1103 after exit.
			if exiting && p.plist != nil && p.plist.plist.launchOnlyOnce() {
				delete(domain, name)
				if q != nil && q.owner == nil && !q.dead {
					destroy(q)
				}
				continue
			}
			if !s.canRestart(name) {
				// launchd keeps a non-launching name's port, and what waits on it, past the
				// end of a job that did not take it (macOS 27.2, measured).
				if exiting && q != nil && q.owner == nil && !s.active && !q.dead && !s.quiet {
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
	key := p.plist.key()
	s.port.onPost = func() {
		if _, pending := m.activationDue[key]; !pending {
			m.scheduleActivation(key, p.nextJobStart())
		}
	}
}

// KeepAlive and queued messages share a throttle. A clean exit may
// suppress a KeepAlive restart without canceling a waiting message.
func (m *Machine) restartExitedJob(key string) {
	p := m.lastJob(key, nil)
	if p == nil || !p.exited {
		return
	}
	if job, keep := m.keepAlive[key]; keep && p.matchesExitCondition() {
		m.launchLoaded(job)
		return
	}
	if p.plist.plist == nil {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(p.plist.plist.MachServices)) {
		s := m.userServices[name]
		user := s != nil && s.provider == p
		if p.domain != nil {
			s, user = p.domain.services[name], false
		} else if !user {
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
		if p.domain != nil && g != nil && g.Job != nil {
			m.ofDomain(g, p.domain)
		}
		if g == nil || g.Job == nil || g.Job.key() != key || !slices.Contains(g.Services, name) {
			stopKind(StopUnimplemented, "launchd could not resolve the previous provider of %s", name)
		}
		if m.cannotStart(g, name) {
			return
		}
		if p.plist.Agent && !user && isSession(p.plist.plist.LimitLoadToSessionType, "LoginWindow") {
			g.Root = true
		}
		m.demand(nil, name, g, user)
		return
	}
}

// On macOS 27.2.1 either value of SuccessfulExit starts an Aqua job at
// load. Crashed=false also starts it, while Crashed=true waits for demand.
// Even an explicit false AfterInitialDemand suppresses the implicit
// start. RunAtLoad and PathState still trigger the first launch.
func (job *launchdJob) restartPolicy(embedded bool) (keep, waitForDemand bool) {
	if job.agent && !aquaEventAgent(job.LimitLoadToSessionType, embedded) &&
		(embedded || !isSession(job.LimitLoadToSessionType, "Background")) {
		return false, false
	}
	if job.KeepAlive == true {
		return true, false
	}
	when, _ := job.KeepAlive.(map[string]any)
	_, success := when["SuccessfulExit"].(bool)
	crashed, crash := when["Crashed"].(bool)
	if !success && !crash {
		return false, false
	}
	_, after := when["AfterInitialDemand"].(bool)
	wait := after || !success && crashed
	return true, wait && !job.RunAtLoad
}

// Conditions are alternatives. On a native Aqua job, status 7, SIGTERM
// and SIGKILL were unsuccessful exits but not crashes. SIGABRT was a crash.
// limit(unmeasured): Other crash signals follow the macOS launchd binary. Non-signal OS termination reasons are not modeled.
func (p *Process) matchesExitCondition() bool {
	if p.plist.plist == nil {
		return true // a LoadedJob with no plist has only its KeepAlive flag
	}
	when, conditional := p.plist.plist.KeepAlive.(map[string]any)
	if !conditional {
		return true
	}
	crashed := false
	switch p.endSignal {
	case sigIll, sigTrap, sigAbort, sigFpe, sigBus, sigSegv, sigSys:
		crashed = true
	}
	return when["SuccessfulExit"] == (p.status() == 0) || when["Crashed"] == crashed
}
