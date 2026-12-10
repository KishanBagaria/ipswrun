package emulator

import (
	"fmt"
	pathpkg "path"
	"regexp"
	"strings"
)

// StopConditions configures early, event-driven run termination. When any condition fires,
// Machine.Run returns nil and Machine.StopTrigger reports why the run ended.
type StopConditions struct {
	// OnExit stops the run when any process whose label or executable basename matches a
	// path.Match pattern exits (including on-demand daemons and child processes).
	OnExit []string `json:"on_exit,omitempty"`
	// OnFrame stops the run once the paravirtualized display has rendered at least OnFrame frames.
	OnFrame uint64 `json:"on_frame,omitempty"`
	// OnLog stops the run when any guest writes stdout or stderr matching this regular expression.
	OnLog string `json:"on_log,omitempty"`
}

// Active reports whether any early stop condition is configured.
func (sc StopConditions) Active() bool {
	return len(sc.OnExit) > 0 || sc.OnFrame > 0 || sc.OnLog != ""
}

// CheckStopConditions validates glob patterns and regular expressions in sc.
func CheckStopConditions(sc StopConditions) error {
	for _, pat := range sc.OnExit {
		if pat == "" {
			return fmt.Errorf("empty --stop-on-exit pattern")
		}
		if _, err := pathpkg.Match(pat, ""); err != nil {
			return fmt.Errorf("invalid --stop-on-exit pattern %q: %w", pat, err)
		}
	}
	if sc.OnLog != "" {
		if _, err := regexp.Compile(sc.OnLog); err != nil {
			return fmt.Errorf("invalid --stop-on-log regex %q: %w", sc.OnLog, err)
		}
	}
	return nil
}

type stopWatch struct {
	onExit  []string
	onFrame uint64
	onLogRe *regexp.Regexp
	logTail map[*Process]string
}

func newStopWatch(sc StopConditions) (*stopWatch, error) {
	if !sc.Active() {
		return nil, nil
	}
	if err := CheckStopConditions(sc); err != nil {
		return nil, err
	}
	sw := &stopWatch{onExit: sc.OnExit, onFrame: sc.OnFrame}
	if sc.OnLog != "" {
		re, err := regexp.Compile(sc.OnLog)
		if err != nil {
			return nil, err
		}
		sw.onLogRe = re
		sw.logTail = map[*Process]string{}
	}
	return sw, nil
}

// StopTrigger returns the event that ended the run early under StopConditions, or "".
func (m *Machine) StopTrigger() string {
	if m == nil {
		return ""
	}
	m.stopMu.Lock()
	defer m.stopMu.Unlock()
	return m.stopReason
}

func (m *Machine) triggerStop(reason string) {
	if m == nil {
		return
	}
	m.stopMu.Lock()
	if m.stopReason == "" {
		m.stopReason = reason
	}
	m.stopMu.Unlock()
	if !m.stopTriggered.Swap(true) {
		if m.running != nil {
			m.running.yield = true
		}
		if m.multiCore() && len(m.mcVCPUs) > 0 {
			m.mcKickAllLocked(nil)
			if m.schedCond != nil {
				m.schedCond.Broadcast()
			}
			m.mcSignalCoordinator()
		}
	}
}

func (m *Machine) checkExitStop(p *Process, how string) {
	if m == nil || m.stopWatch == nil || len(m.stopWatch.onExit) == 0 || m.warming {
		return
	}
	base := pathpkg.Base(p.path)
	for _, pat := range m.stopWatch.onExit {
		if ok, _ := pathpkg.Match(pat, p.label); ok {
			m.triggerStop(fmt.Sprintf("exit:%s (%s)", p.label, how))
			return
		}
		if base != "" && base != p.label {
			if ok, _ := pathpkg.Match(pat, base); ok {
				m.triggerStop(fmt.Sprintf("exit:%s (%s)", base, how))
				return
			}
		}
	}
}

func (m *Machine) checkLogStop(p *Process, text string) {
	if m == nil || m.stopWatch == nil || m.stopWatch.onLogRe == nil || m.warming || text == "" {
		return
	}
	const maxTail = 4096
	combined := m.stopWatch.logTail[p] + text
	if loc := m.stopWatch.onLogRe.FindString(combined); loc != "" {
		loc = strings.TrimSpace(loc)
		if len(loc) > 120 {
			loc = loc[:120] + "..."
		}
		m.triggerStop(fmt.Sprintf("log:%s (%s)", loc, p.label))
		return
	}
	if len(combined) > maxTail {
		combined = combined[len(combined)-maxTail:]
	}
	m.stopWatch.logTail[p] = combined
}

func (m *Machine) onDisplayFrame(frames uint64) {
	if m == nil || m.stopWatch == nil || m.stopWatch.onFrame == 0 {
		return
	}
	if frames >= m.stopWatch.onFrame && !m.stopPosted.Swap(true) {
		go m.post(func() {
			if m.warming {
				m.stopPosted.Store(false)
				return
			}
			m.triggerStop(fmt.Sprintf("frame:%d", frames))
		})
	}
}
