package emulator

import (
	"fmt"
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
	_, err := newStopWatch(sc)
	return err
}

type stopWatch struct {
	onExit  []string
	onFrame uint64
	onLogRe *regexp.Regexp
	logTail map[*Process]string
}

// newStopWatch validates sc and compiles it; nil when no condition is configured.
func newStopWatch(sc StopConditions) (*stopWatch, error) {
	if err := checkPatterns("stop-on-exit", sc.OnExit); err != nil {
		return nil, err
	}
	var re *regexp.Regexp
	if sc.OnLog != "" {
		var err error
		if re, err = regexp.Compile(sc.OnLog); err != nil {
			return nil, fmt.Errorf("invalid --stop-on-log regex %q: %w", sc.OnLog, err)
		}
	}
	if !sc.Active() {
		return nil, nil
	}
	return &stopWatch{onExit: sc.OnExit, onFrame: sc.OnFrame, onLogRe: re, logTail: map[*Process]string{}}, nil
}

// StopTrigger returns the event that ended the run early under StopConditions, or "".
func (m *Machine) StopTrigger() string {
	if m == nil {
		return ""
	}
	if r := m.stopReason.Load(); r != nil {
		return *r
	}
	return ""
}

// Running names the processes that had not ended when the run did, a line each, as a stop's
// diagnostics name them: for a run a trigger ended, which has none.
func (m *Machine) Running() string {
	var out []string
	for _, p := range m.live() {
		out = append(out, fmt.Sprintf("  running: %s (pid %d)", p.label, p.pid))
	}
	return strings.Join(out, "\n")
}

// stopTriggered reports whether a stop condition has fired.
func (m *Machine) stopTriggered() bool { return m.stopReason.Load() != nil }

func (m *Machine) triggerStop(reason string) {
	if !m.stopReason.CompareAndSwap(nil, &reason) {
		return
	}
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

func (m *Machine) checkExitStop(p *Process, how string) {
	sw := m.stopWatch
	if sw == nil {
		return
	}
	delete(sw.logTail, p)
	if m.warming {
		return
	}
	if name, ok := matchProcess(sw.onExit, p.label, p.path); ok {
		m.triggerStop(fmt.Sprintf("exit:%s (%s)", name, how))
	}
}

func (m *Machine) checkLogStop(p *Process, text string) {
	if m.stopWatch == nil || m.stopWatch.onLogRe == nil || m.warming || text == "" {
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
