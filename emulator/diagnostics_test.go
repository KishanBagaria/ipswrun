package emulator

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestTraceFilterAndRing(t *testing.T) {
	if err := CheckTraceConfig(TraceConfig{Procs: []string{"login*"}, Kinds: []string{"launchd", "errors"}, Ring: 5}); err != nil {
		t.Fatalf("valid TraceConfig failed: %v", err)
	}
	if err := CheckTraceConfig(TraceConfig{Kinds: []string{"bogus"}}); err == nil {
		t.Fatalf("expected error on unknown trace kind")
	}
	if err := CheckTraceConfig(TraceConfig{Procs: []string{"[bad"}}); err == nil {
		t.Fatalf("expected error on invalid glob")
	}

	var buf bytes.Buffer
	m := &Machine{
		traceState: newTraceState(false, TraceConfig{
			Procs: []string{"login*"},
			Kinds: []string{"launchd", "errors"},
			Out:   &buf,
		}),
	}
	pLogin := &Process{m: m, label: "loginwindow", path: "/System/Library/CoreServices/loginwindow"}
	pOther := &Process{m: m, label: "cfprefsd", path: "/usr/sbin/cfprefsd"}
	m.procs = []*Process{pLogin, pOther}

	pOther.note("  to launchd, routine 800: name: foo, answered error: 1102")
	pLogin.note("  open(/tmp/a) = 3")
	pLogin.note("  to launchd, routine 800: name: com.apple.foo, answered error: 1102")
	pLogin.note("  stat(/missing) = errno 2")

	// Verify "files" does not falsely match "thread" via substring "read".
	if lineMatchesKind("  thread 1 waiting on port", "files") {
		t.Fatalf("files trace kind falsely matched thread line")
	}
	if !lineMatchesKind("openat(0xfffffffffffffffe, 0x100, 0, 0) = 3", "files") {
		t.Fatalf("files trace kind missed openat syscall")
	}

	got := buf.String()
	if strings.Contains(got, "cfprefsd") || strings.Contains(got, "open(/tmp/a)") {
		t.Fatalf("unexpected lines in filtered trace:\n%s", got)
	}
	if !strings.Contains(got, "com.apple.foo") || !strings.Contains(got, "errno 2") {
		t.Fatalf("missing expected lines in filtered trace:\n%s", got)
	}

	// Ring buffer keeps only the last N lines without streaming.
	var ringStream bytes.Buffer
	mr := &Machine{
		traceState: newTraceState(false, TraceConfig{Ring: 2, Out: &ringStream}),
	}
	p := &Process{m: mr, label: "guest", path: "/guest"}
	mr.procs = []*Process{p}
	p.note("one")
	p.note("two")
	p.note("three")
	if ringStream.Len() != 0 {
		t.Fatalf("ring mode should not stream, got %q", ringStream.String())
	}
	tail := mr.TraceTail()
	if !slices.Equal(tail, []string{"two", "three"}) {
		t.Fatalf("TraceTail = %v, want [two three]", tail)
	}
}

func TestMissingServicesTracking(t *testing.T) {
	m := &Machine{
		cfg: Config{
			ServiceOwner: func(name string) (ServiceOwner, error) {
				switch name {
				case "com.apple.foo":
					return Daemons, nil
				case "com.apple.bar":
					return Agents, nil
				default:
					return NoJobs, nil
				}
			},
		},
	}
	p1 := &Process{m: m, label: "loginwindow"}
	p2 := &Process{m: m, label: "Finder"}
	m.recordMissingService(p1, "com.apple.foo", false)
	m.recordMissingService(p1, "com.apple.foo", false)
	m.recordMissingService(p2, "com.apple.bar", true)
	m.recordMissingService(p2, "com.apple.nope", true)

	got := m.MissingServices()
	if len(got) != 3 {
		t.Fatalf("len(MissingServices) = %d, want 3: %+v", len(got), got)
	}
	if got[0].Service != "com.apple.foo" || got[0].Count != 2 || got[0].Owner != "daemon" || got[0].Domain != "system" {
		t.Fatalf("first missing service = %+v", got[0])
	}
	if got[1].Service != "com.apple.bar" || got[1].Owner != "agent" || got[1].Domain != "user" {
		t.Fatalf("second missing service = %+v", got[1])
	}
	if got[2].Service != "com.apple.nope" || got[2].Owner != "none" {
		t.Fatalf("third missing service = %+v", got[2])
	}
	formatted := FormatMissingServices(got)
	if !strings.Contains(formatted, "com.apple.foo (caller=loginwindow, domain=system, release=daemon)") {
		t.Fatalf("unexpected formatted output:\n%s", formatted)
	}
	// Warming skips missing-service recording so cold and snapshot runs match.
	m.warming = true
	m.recordMissingService(p1, "com.apple.warmonly", false)
	m.warming = false
	for _, s := range m.MissingServices() {
		if s.Service == "com.apple.warmonly" {
			t.Fatalf("warmup lookup leaked into MissingServices")
		}
	}

	// Machine-wide stop errors (p == nil) must not be attributed to m.running.
	m.running = p1
	se := &StopError{Kind: StopIdle, Message: "nothing left to run"}
	m.enrichStopError(se, nil)
	if se.Process != "" || se.PID != 0 || len(se.Backtrace) != 0 {
		t.Fatalf("machine-wide stop wrongly attributed: %+v", se)
	}
}
