package emulator

import (
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"slices"
	"strings"
)

// ValidTraceKinds lists the category names accepted by TraceConfig.Kinds.
var ValidTraceKinds = []string{
	"launchd", "xpc", "mach", "iokit", "kext", "files", "net", "proc", "sandbox", "errors", "io",
}

// TraceConfig narrows or buffers system-call trace output so large multi-daemon runs stay small.
// When zero and Config.Trace is true, every call from every process streams to stderr as before.
type TraceConfig struct {
	// Procs filters traced lines to processes whose label or executable basename matches any
	// path.Match pattern (empty matches every process).
	Procs []string `json:"procs,omitempty"`
	// Kinds filters traced lines to the listed categories from ValidTraceKinds (empty matches all).
	Kinds []string `json:"kinds,omitempty"`
	// Ring, when > 0, buffers only the last Ring matching trace lines in memory instead of
	// streaming them to stderr during execution; call Machine.FlushTrace or Machine.TraceTail
	// when the run ends.
	Ring int `json:"ring,omitempty"`
	// Out is where streaming trace lines are written (os.Stderr if nil).
	Out io.Writer `json:"-"`
}

// Active reports whether any trace filter or ring buffer is configured.
func (tc TraceConfig) Active() bool {
	return len(tc.Procs) > 0 || len(tc.Kinds) > 0 || tc.Ring > 0
}

// CheckTraceConfig validates patterns and category names in tc.
func CheckTraceConfig(tc TraceConfig) error {
	for _, pat := range tc.Procs {
		if pat == "" {
			return fmt.Errorf("empty --trace-proc pattern")
		}
		if _, err := pathpkg.Match(pat, ""); err != nil {
			return fmt.Errorf("invalid --trace-proc pattern %q: %w", pat, err)
		}
	}
	for _, k := range tc.Kinds {
		if !slices.Contains(ValidTraceKinds, strings.ToLower(strings.TrimSpace(k))) {
			return fmt.Errorf("unknown --trace-kind %q (supported: %s)", k, strings.Join(ValidTraceKinds, ", "))
		}
	}
	if tc.Ring < 0 {
		return fmt.Errorf("--trace-ring must be >= 0, got %d", tc.Ring)
	}
	return nil
}

// traceState holds runtime filtering and ring-buffer state on Machine.
type traceState struct {
	enabled bool
	procs   []string
	kinds   map[string]bool
	ringCap int
	ring    []string
	ringPos int
	ringLen int
	out     io.Writer
}

func newTraceState(traceAll bool, tc TraceConfig) *traceState {
	if !traceAll && !tc.Active() {
		return nil
	}
	ts := &traceState{
		enabled: true,
		procs:   slices.Clone(tc.Procs),
		ringCap: tc.Ring,
		out:     tc.Out,
	}
	if len(tc.Kinds) > 0 {
		ts.kinds = make(map[string]bool, len(tc.Kinds))
		for _, k := range tc.Kinds {
			k = strings.ToLower(strings.TrimSpace(k))
			if k != "" {
				ts.kinds[k] = true
			}
		}
	}
	if ts.ringCap > 0 {
		ts.ring = make([]string, ts.ringCap)
	}
	return ts
}

func (ts *traceState) matchesProc(label, execPath string) bool {
	if ts == nil || !ts.enabled {
		return false
	}
	if len(ts.procs) == 0 {
		return true
	}
	base := pathpkg.Base(execPath)
	for _, pat := range ts.procs {
		if ok, _ := pathpkg.Match(pat, label); ok {
			return true
		}
		if base != "" && base != label {
			if ok, _ := pathpkg.Match(pat, base); ok {
				return true
			}
		}
	}
	return false
}

func (ts *traceState) allowsAnyKind(kinds ...string) bool {
	if ts == nil || !ts.enabled {
		return false
	}
	if len(ts.kinds) == 0 {
		return true
	}
	for _, k := range kinds {
		if ts.kinds[k] {
			return true
		}
	}
	return false
}

func (ts *traceState) matchesLine(raw string) bool {
	if len(ts.kinds) == 0 {
		return true
	}
	for k := range ts.kinds {
		if lineMatchesKind(raw, k) {
			return true
		}
	}
	return false
}

func (ts *traceState) emit(raw, formatted string) {
	if ts == nil || !ts.enabled {
		return
	}
	if !ts.matchesLine(raw) {
		return
	}
	if ts.ringCap > 0 {
		ts.ring[ts.ringPos] = formatted
		ts.ringPos = (ts.ringPos + 1) % ts.ringCap
		if ts.ringLen < ts.ringCap {
			ts.ringLen++
		}
		return
	}
	out := ts.out
	if out == nil {
		out = os.Stderr
	}
	fmt.Fprintln(out, "  "+formatted)
}

func (ts *traceState) tail() []string {
	if ts == nil || ts.ringLen == 0 {
		return nil
	}
	out := make([]string, 0, ts.ringLen)
	start := 0
	if ts.ringLen == ts.ringCap {
		start = ts.ringPos
	}
	for i := range ts.ringLen {
		out = append(out, ts.ring[(start+i)%ts.ringCap])
	}
	return out
}

// TraceTail returns buffered trace lines when TraceConfig.Ring > 0, oldest first.
func (m *Machine) TraceTail() []string {
	if m == nil || m.traceState == nil {
		return nil
	}
	return m.traceState.tail()
}

// FlushTrace writes any ring-buffered trace lines to w.
func (m *Machine) FlushTrace(w io.Writer) {
	if w == nil {
		return
	}
	for _, line := range m.TraceTail() {
		fmt.Fprintln(w, "  "+line)
	}
}

// traceStreamStdio reports whether stdio writes should be echoed immediately to stderr during trace.
func (m *Machine) traceStreamStdio(p *Process) bool {
	if m == nil || m.traceState == nil {
		return p.trace
	}
	if m.traceState.ringCap > 0 {
		return false
	}
	if !m.traceState.matchesProc(p.label, p.path) {
		return false
	}
	return len(m.traceState.kinds) == 0
}

// traceActive reports whether p is currently emitting trace output (including scoped/ring trace).
func (p *Process) traceActive() bool {
	if p.m != nil && p.m.traceState != nil {
		return p.m.traceState.matchesProc(p.label, p.path)
	}
	return p.trace
}

func lineMatchesKind(raw, kind string) bool {
	switch kind {
	case "launchd":
		return strings.Contains(raw, "launchd") || strings.Contains(raw, "bootstrap") || strings.Contains(raw, "on-demand")
	case "xpc":
		return strings.Contains(raw, "launchd") || strings.Contains(raw, "mach_msg") || strings.Contains(raw, "xpc") || strings.Contains(raw, "XPC")
	case "mach":
		return strings.Contains(raw, "mach") || strings.Contains(raw, "MIG") || strings.Contains(raw, "mig ") || strings.Contains(raw, "port ") || strings.Contains(raw, "bootstrap") || strings.Contains(raw, "voucher") || strings.Contains(raw, "semaphore")
	case "iokit":
		return strings.Contains(raw, "IOKit") || strings.Contains(raw, "iokit") || strings.Contains(raw, "IORegistry") || strings.Contains(raw, "IOService") || strings.Contains(raw, "kext")
	case "kext":
		return strings.Contains(raw, "kext")
	case "files":
		return containsAny(raw, "open", "stat", "read", "write", "unlink", "rename", "mkdir", "rmdir", "fcntl", "fsctl", "mmap", "chmod", "chown", "xattr", "getattr", "setattr", "fsevents", "clonefile", "truncate", "link", "flock", "dup", "close")
	case "net":
		return containsAny(raw, "socket", "connect", "bind", "listen", "accept", "send", "recv", "dns", "DNS", "tcp", "TCP", "udp", "UDP", "icmp", "ICMP", "necp", "NECP", "route", "interface", "setsockopt", "getsockopt")
	case "proc":
		return containsAny(raw, "fork", "exec", "spawn", "exited", "signal", "wait", "kill", "thread", "sent SIG", "abort", "exit ")
	case "sandbox":
		return containsAny(raw, "sandbox", "Sandbox", "__mac_syscall", "AMFI", "amfi", "csops", "Quarantine", "quarantine", "MAC ")
	case "errors":
		return containsAny(raw, "errno ", "error: ", "failed", "not implemented", "refused", "denied", "killed", "by signal ", "a trap at", "a touch of memory", "an illegal instruction") ||
			(strings.Contains(raw, "exited with status ") && !strings.Contains(raw, "exited with status 0"))
	case "io":
		return lineMatchesKind(raw, "files") || lineMatchesKind(raw, "net") || lineMatchesKind(raw, "iokit")
	}
	return false
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
