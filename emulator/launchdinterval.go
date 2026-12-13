package emulator

import "time"

// A macOS 27.2.1 Aqua job with StartInterval=2 ran again 2.02 seconds
// after exit, even when it ran for 2.7 seconds. A kickstart before the
// first deadline also reset the interval. Zero did not arm a timer.
// limit(unmeasured): Daemon and iOS StartInterval timing follows macOS Aqua. The throttle uses the exact process start time, without launchd timer coalescing.
type intervalJob struct {
	LoadedJob
	due time.Time // zero while the job is running or starting
}

func (m *Machine) intervalJobEnded(p *Process) {
	for i := range m.intervalJobs {
		j := &m.intervalJobs[i]
		key := jobKey(j.Label, j.Agent)
		if p.isJob(key) && m.lastJob(key, nil) == p {
			j.due = m.clock.now().Add(j.StartInterval)
			if next := p.nextJobStart(); next.After(j.due) {
				j.due = next
			}
			return
		}
	}
}

func (m *Machine) startIntervalJobs(now time.Time) (until time.Time) {
	if main := m.Main(); len(m.intervalJobs) == 0 || !m.warming && (main == nil || main.exited) {
		return
	}
	for i := range m.intervalJobs {
		j := &m.intervalJobs[i]
		if j.due.IsZero() {
			continue
		}
		if j.due.After(now) {
			until = earlier(until, j.due)
			continue
		}
		j.due = time.Time{}
		if !m.jobRunningOrStarting(jobKey(j.Label, j.Agent)) {
			m.launchLoaded(j.LoadedJob)
		}
	}
	return
}
