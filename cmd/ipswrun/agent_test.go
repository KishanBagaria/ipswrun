package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KishanBagaria/ipswrun/emulator"
	"github.com/KishanBagaria/ipswrun/rangefs"
)

func TestExpandCSV(t *testing.T) {
	got := expandCSV([]string{"launchd, errors", " xpc ", ",mach"})
	want := []string{"launchd", "errors", "xpc", "mach"}
	if !slices.Equal(got, want) {
		t.Fatalf("expandCSV = %v, want %v", got, want)
	}
}

func TestStopSummaryOf(t *testing.T) {
	se := &emulator.StopError{
		Message:   "unimplemented syscall 999() from main+0x4",
		Kind:      emulator.StopUnimplemented,
		Process:   "guest",
		PID:       42,
		Call:      "syscall 999",
		Where:     "main+0x4",
		Backtrace: []string{"main+0x4"},
	}
	got := stopSummaryOf(se, 30, false)
	if got.Kind != "unimplemented" || got.Process != "guest" || got.PID != 42 || got.Call != "syscall 999" || got.Fix == "" {
		t.Fatalf("stopSummaryOf(StopUnimplemented) = %+v", got)
	}
	off := stopSummaryOf(rangefs.ErrOfflineMiss, 30, false)
	if off.Kind != "error" || off.Fix == "" {
		t.Fatalf("stopSummaryOf(ErrOfflineMiss) = %+v", off)
	}
}

func TestBuildAndPrintPlan(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "local.ipsw")
	if err := os.WriteFile(local, []byte("123456"), 0o644); err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(dir, "snap-26B131")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rels := []release{
		{Version: "27.2.1", Build: "26B131", URL: local},
		{Version: "14.0", Build: "23A344", URL: "https://updates.cdn-apple.com/fake.ipsw"},
	}
	plan := buildPlan("Macmini9,1", emulator.BackendHypervisor, 2, dir, filepath.Join(dir, "snap-{build}"), true, false, rels)
	if len(plan.Releases) != 2 {
		t.Fatalf("plan releases = %d, want 2", len(plan.Releases))
	}
	if !plan.Releases[0].Cache.Local || !plan.Releases[0].Cache.Cached || !plan.Releases[0].SnapshotPresent {
		t.Fatalf("release 0 plan = %+v", plan.Releases[0])
	}
	if !plan.Releases[1].Compressed || !plan.Releases[1].Skipped || plan.Releases[1].Cache.Cached {
		t.Fatalf("release 1 plan = %+v", plan.Releases[1])
	}

	var buf bytes.Buffer
	printPlan(&buf, plan, true)
	var decoded jsonPlanResult
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid plan JSON: %v\n%s", err, buf.String())
	}
	if decoded.Device != "Macmini9,1" || decoded.Backend != "hypervisor" || decoded.CPUs != 2 || !decoded.Offline {
		t.Fatalf("decoded plan = %+v", decoded)
	}
}

func TestBisectReleasesJSON(t *testing.T) {
	rels := []release{
		{Version: "15.0", Build: "24A335"},
		{Version: "15.1", Build: "24B83"},
		{Version: "15.2", Build: "24C101"},
		{Version: "15.3", Build: "24D60"},
	}
	var buf bytes.Buffer
	status := bisectReleasesJSON(rels, nil, func(r release, _ string) outcome {
		if r.Build < "24C101" {
			return outcome{name: r.name(), stdout: "old\n", code: 0}
		}
		return outcome{name: r.name(), stdout: "new\n", code: 0}
	}, &buf)
	if status != 0 {
		t.Fatalf("bisect status = %d, want 0", status)
	}
	var got jsonBisectResult
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal bisect JSON: %v\n%s", err, buf.String())
	}
	if !got.Changed || got.From != "macOS 15.1 (24B83)" || got.To != "macOS 15.2 (24C101)" || got.Runs != 4 {
		t.Fatalf("bisect JSON = %+v", got)
	}

	// Error case.
	buf.Reset()
	status = bisectReleasesJSON(rels[:2], nil, func(r release, _ string) outcome {
		return outcome{name: r.name(), err: errors.New("boom"), runDetails: runDetails{Stop: &jsonStopError{Kind: "error", Message: "boom"}}}
	}, &buf)
	if status != 70 {
		t.Fatalf("error bisect status = %d, want 70", status)
	}
}

func TestOutcomeToJSONStopTriggerNotExited(t *testing.T) {
	got := outcomeToJSON(outcome{
		name:       "macOS 27.2.1 (26B131)",
		code:       exitStopTrigger,
		runDetails: runDetails{StopTrigger: "log:error (guest)"},
	}, "")
	if got.MainExited {
		t.Fatalf("expected Exited=false when main guest did not exit")
	}
	if got.ExitCode != nil {
		t.Fatalf("expected ExitCode=nil when main guest did not exit, got %d", *got.ExitCode)
	}
	if got.StopTrigger != "log:error (guest)" {
		t.Fatalf("StopTrigger = %q", got.StopTrigger)
	}
}
