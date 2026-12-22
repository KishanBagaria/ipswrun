package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/KishanBagaria/ipswrun/emulator"
	"github.com/KishanBagaria/ipswrun/rangefs"
)

// exitStopTrigger is the CLI exit status when a --stop-on-* trigger ends a run before the main
// guest exits (EX_TEMPFAIL, distinct from guest exit 0, bad CLI 2, and run failure 70).
const exitStopTrigger = 75

type jsonErrorResult struct {
	Error  string         `json:"error"`
	Stop   *jsonStopError `json:"stop,omitempty"`
	Status int            `json:"status"`
}

type jsonProcess struct {
	PID       uint32                  `json:"pid"`
	Label     string                  `json:"label"`
	Path      string                  `json:"path,omitempty"`
	OnDemand  bool                    `json:"on_demand,omitempty"`
	Exited    bool                    `json:"exited"`
	ExitCode  int                     `json:"exit_code"`
	Signal    int                     `json:"signal,omitempty"`
	LeftEarly bool                    `json:"left_early,omitempty"`
	Crash     string                  `json:"crash,omitempty"`
	CrashInfo []emulator.CrashMessage `json:"crash_info,omitempty"`
	Missing   []emulator.MissingCall  `json:"missing,omitempty"`
}

type jsonStopError struct {
	Kind      string   `json:"kind"`
	Message   string   `json:"message"`
	Process   string   `json:"process,omitempty"`
	PID       uint32   `json:"pid,omitempty"`
	Call      string   `json:"call,omitempty"`
	Where     string   `json:"where,omitempty"`
	Backtrace []string `json:"backtrace,omitempty"`
	Fix       string   `json:"fix,omitempty"`
}

// runDetails is what a run reports beyond its output and exit status: kept in an outcome, sent
// back by a --jobs worker, and printed under --json.
type runDetails struct {
	Version         string                    `json:"version,omitempty"`
	Build           string                    `json:"build,omitempty"`
	CacheUUID       string                    `json:"cache_uuid,omitempty"`
	MainExited      bool                      `json:"exited"`
	Signal          int                       `json:"signal,omitempty"`
	Crash           string                    `json:"crash,omitempty"`
	CrashInfo       []emulator.CrashMessage   `json:"crash_info,omitempty"`
	StopTrigger     string                    `json:"stop_trigger,omitempty"`
	Stop            *jsonStopError            `json:"stop,omitempty"`
	MissingCalls    []emulator.MissingCall    `json:"missing,omitempty"`
	MissingServices []emulator.MissingService `json:"missing_services,omitempty"`
	Processes       []jsonProcess             `json:"processes,omitempty"`
	TraceTail       []string                  `json:"trace_tail,omitempty"`
	Frames          uint64                    `json:"frames,omitempty"`
	Screenshot      string                    `json:"screenshot,omitempty"`
	Pages           int                       `json:"guest_pages,omitempty"`
	Requests        int64                     `json:"range_requests,omitempty"`
	Bytes           int64                     `json:"bytes_fetched,omitempty"`
	Seconds         float64                   `json:"seconds,omitempty"`
}

type jsonRunResult struct {
	Name     string `json:"name"`
	ExitCode *int   `json:"exit_code,omitempty"`
	SameAs   string `json:"same_as,omitempty"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	Error    string `json:"error,omitempty"`
	runDetails
}

type jsonMultiResult struct {
	Results []jsonRunResult `json:"results"`
	Skipped []string        `json:"skipped,omitempty"`
	Status  int             `json:"status"`
}

type jsonBisectResult struct {
	Changed   bool            `json:"changed"`
	From      string          `json:"from,omitempty"`
	To        string          `json:"to,omitempty"`
	FailedMid int             `json:"failed_between,omitempty"`
	Runs      int             `json:"runs"`
	Total     int             `json:"total"`
	Results   []jsonRunResult `json:"results"`
	Skipped   []string        `json:"skipped,omitempty"`
	Status    int             `json:"status"`
}

type jsonReleaseEntry struct {
	Version    string `json:"version"`
	Build      string `json:"build"`
	URL        string `json:"url"`
	Compressed bool   `json:"compressed,omitempty"`
}

type jsonReleasePlan struct {
	Name            string              `json:"name"`
	Version         string              `json:"version,omitempty"`
	Build           string              `json:"build,omitempty"`
	URL             string              `json:"url"`
	Compressed      bool                `json:"compressed"`
	Skipped         bool                `json:"skipped,omitempty"`
	Cache           rangefs.CacheStatus `json:"cache"`
	SnapshotPath    string              `json:"snapshot_path,omitempty"`
	SnapshotPresent bool                `json:"snapshot_present,omitempty"`
}

type jsonPlanResult struct {
	Device   string            `json:"device"`
	Backend  string            `json:"backend"`
	CPUs     int               `json:"cpus"`
	CacheDir string            `json:"cache_dir"`
	Offline  bool              `json:"offline"`
	Stream   bool              `json:"stream_compressed"`
	Releases []jsonReleasePlan `json:"releases"`
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func expandCSV(values []string) []string {
	var out []string
	for _, item := range values {
		for _, part := range strings.Split(item, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func stopSummaryOf(err error, timeout float64, stream bool) *jsonStopError {
	if err == nil {
		return nil
	}
	summary := &jsonStopError{Kind: "error", Message: err.Error(), Fix: fix(err, timeout, stream)}
	var se *emulator.StopError
	if errors.As(err, &se) {
		summary.Kind, summary.Message = se.Kind.String(), se.Message
		summary.Process, summary.PID, summary.Call, summary.Where, summary.Backtrace = se.Process, se.PID, se.Call, se.Where, se.Backtrace
	}
	return summary
}

func outcomeToJSON(out outcome, sameAs string) jsonRunResult {
	r := jsonRunResult{Name: out.name, SameAs: sameAs, Stdout: out.stdout, Stderr: out.stderr, runDetails: out.runDetails}
	if out.MainExited {
		code := out.code
		r.ExitCode = &code
	}
	if out.err != nil {
		r.Error = out.err.Error()
	}
	return r
}

func buildPlan(device string, backend emulator.Backend, cpus int, cacheDir, snapshotTmpl string, offline, stream bool, releases []release) jsonPlanResult {
	p := jsonPlanResult{
		Device:   device,
		Backend:  string(backend),
		CPUs:     cpus,
		CacheDir: cacheDir,
		Offline:  offline,
		Stream:   stream,
		Releases: make([]jsonReleasePlan, 0, len(releases)),
	}
	for _, r := range releases {
		comp := r.Compressed()
		rp := jsonReleasePlan{
			Name:       r.Name(),
			Version:    r.Version,
			Build:      r.Build,
			URL:        r.URL,
			Compressed: comp,
			Skipped:    comp && !stream,
			Cache:      rangefs.InspectCache(r.URL, cacheDir),
		}
		if snapshotTmpl != "" {
			rp.SnapshotPath = strings.NewReplacer("{build}", r.Build, "{version}", r.Version).Replace(snapshotTmpl)
			_, err := os.Stat(rp.SnapshotPath)
			rp.SnapshotPresent = err == nil
		}
		p.Releases = append(p.Releases, rp)
	}
	return p
}

func printPlan(w io.Writer, plan jsonPlanResult, asJSON bool) {
	if asJSON {
		writeJSON(w, plan)
		return
	}
	fmt.Fprintf(w, "device=%s backend=%s cpus=%d offline=%v cache=%s\n", plan.Device, plan.Backend, plan.CPUs, plan.Offline, plan.CacheDir)
	for _, r := range plan.Releases {
		state := "uncached"
		switch {
		case r.Skipped:
			state = "skipped (needs --stream-compressed)"
		case r.Cache.Local && r.Cache.Cached:
			state = fmt.Sprintf("local (%.1f MB)", float64(r.Cache.TotalBytes)/1e6)
		case r.Cache.Local:
			state = "local (missing)"
		case r.Cache.Cached:
			state = fmt.Sprintf("cached (%.1f/%.1f MB)", float64(r.Cache.CachedBytes)/1e6, float64(r.Cache.TotalBytes)/1e6)
		}
		extra := ""
		if r.SnapshotPath != "" {
			if r.SnapshotPresent {
				extra = " snapshot=ready"
			} else {
				extra = " snapshot=missing"
			}
		}
		fmt.Fprintf(w, "  %-24s  %-36s%s  %s\n", r.Name, state, extra, r.URL)
	}
}

func bisectReleasesJSON(releases []release, skipped []string, run func(release, string) outcome, w io.Writer) int {
	b := bisect(releases, run, nil)
	br := jsonBisectResult{Runs: b.runs, Total: len(releases), Skipped: skipped, Status: b.status()}
	for _, out := range b.ordered {
		br.Results = append(br.Results, outcomeToJSON(out, ""))
	}
	if !b.endpointErr {
		br.Changed = !b.same
		br.From, br.To = b.results[b.lo].name, b.results[b.hi].name
		if br.Changed {
			br.FailedMid = b.hi - b.lo - 1
		}
	}
	writeJSON(w, br)
	return br.Status
}
