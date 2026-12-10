package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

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
	PID       uint32                 `json:"pid"`
	Label     string                 `json:"label"`
	Path      string                 `json:"path,omitempty"`
	OnDemand  bool                   `json:"on_demand,omitempty"`
	Exited    bool                   `json:"exited"`
	ExitCode  int                    `json:"exit_code"`
	Signal    int                    `json:"signal,omitempty"`
	LeftEarly bool                   `json:"left_early,omitempty"`
	Crash     string                 `json:"crash,omitempty"`
	Missing   []emulator.MissingCall `json:"missing,omitempty"`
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

type jsonRunResult struct {
	Name            string                    `json:"name"`
	Version         string                    `json:"version,omitempty"`
	Build           string                    `json:"build,omitempty"`
	CacheUUID       string                    `json:"cache_uuid,omitempty"`
	Exited          bool                      `json:"exited"`
	ExitCode        *int                      `json:"exit_code,omitempty"`
	Signal          int                       `json:"signal,omitempty"`
	Crash           string                    `json:"crash,omitempty"`
	StopTrigger     string                    `json:"stop_trigger,omitempty"`
	SameAs          string                    `json:"same_as,omitempty"`
	Stdout          string                    `json:"stdout,omitempty"`
	Stderr          string                    `json:"stderr,omitempty"`
	Error           string                    `json:"error,omitempty"`
	Stop            *jsonStopError            `json:"stop,omitempty"`
	Missing         []emulator.MissingCall    `json:"missing,omitempty"`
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
	fixLine := fix(err, timeout, stream)
	var se *emulator.StopError
	if errors.As(err, &se) {
		return &jsonStopError{
			Kind:      se.Kind.String(),
			Message:   se.Message,
			Process:   se.Process,
			PID:       se.PID,
			Call:      se.Call,
			Where:     se.Where,
			Backtrace: se.Backtrace,
			Fix:       fixLine,
		}
	}
	return &jsonStopError{
		Kind:    "error",
		Message: err.Error(),
		Fix:     fixLine,
	}
}

func outcomeToJSON(out outcome, sameAs string) jsonRunResult {
	var exitCode *int
	if out.mainExited {
		c := out.code
		exitCode = &c
	}
	r := jsonRunResult{
		Name:            out.name,
		Version:         out.version,
		Build:           out.build,
		CacheUUID:       out.cacheUUID,
		Exited:          out.mainExited,
		ExitCode:        exitCode,
		Signal:          out.signal,
		Crash:           out.crash,
		StopTrigger:     out.stopTrigger,
		SameAs:          sameAs,
		Stdout:          out.stdout,
		Stderr:          out.stderr,
		Stop:            out.stop,
		Missing:         out.missingCalls,
		MissingServices: out.missingServices,
		Processes:       out.processes,
		TraceTail:       out.traceTail,
		Frames:          out.frames,
		Screenshot:      out.screenshot,
		Pages:           out.pages,
		Requests:        out.requests,
		Bytes:           out.bytes,
		Seconds:         out.seconds,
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
		comp := r.compressed()
		rp := jsonReleasePlan{
			Name:       r.name(),
			Version:    r.Version,
			Build:      r.Build,
			URL:        r.URL,
			Compressed: comp,
			Skipped:    comp && !stream,
			Cache:      rangefs.InspectCache(r.URL, cacheDir),
		}
		if snapshotTmpl != "" {
			rep := strings.NewReplacer("{build}", r.Build, "{version}", r.Version)
			sp := rep.Replace(snapshotTmpl)
			rp.SnapshotPath = sp
			if _, err := os.Stat(sp); err == nil {
				rp.SnapshotPresent = true
			}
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

func (o *options) runMultiJSON(releases []release, skipped []string, w io.Writer) int {
	outcomes := make([]outcome, len(releases))
	if o.jobs > 1 && !o.Trace && !o.TraceFilter.Active() && len(releases) > 1 {
		sem := make(chan struct{}, min(o.jobs, len(releases)))
		var wg sync.WaitGroup
		for i, r := range releases {
			sem <- struct{}{}
			wg.Add(1)
			go func(i int, r release) {
				defer wg.Done()
				defer func() { <-sem }()
				outcomes[i] = o.runWorkerProcess(r)
			}(i, r)
		}
		wg.Wait()
	} else {
		for i, r := range releases {
			outcomes[i] = o.runOne(r, fmt.Sprintf("%d/%d ", i+1, len(releases)))
		}
	}
	res := jsonMultiResult{
		Results: make([]jsonRunResult, 0, len(outcomes)),
		Skipped: skipped,
	}
	var shown *outcome
	for i := range outcomes {
		out := outcomes[i]
		sameAs := ""
		switch {
		case out.err != nil:
			res.Status = 70
		case out.repeats(shown):
			sameAs = shown.name
		default:
			shown = &outcomes[i]
		}
		if out.code != 0 && res.Status == 0 {
			res.Status = 1
		}
		res.Results = append(res.Results, outcomeToJSON(out, sameAs))
	}
	writeJSON(w, res)
	return res.Status
}

func bisectReleasesJSON(releases []release, skipped []string, run func(release, string) outcome, w io.Writer) int {
	results := make([]outcome, len(releases))
	tried := make([]bool, len(releases))
	runs := 0
	anyErr := false
	var ordered []jsonRunResult
	eval := func(i int) outcome {
		runs++
		out := run(releases[i], fmt.Sprintf("bisect %d/%d ", runs, len(releases)))
		results[i], tried[i] = out, true
		if out.err != nil {
			anyErr = true
		}
		ordered = append(ordered, outcomeToJSON(out, ""))
		return out
	}

	lo, hi := 0, len(releases)-1
	first := eval(lo)
	last := eval(hi)
	br := jsonBisectResult{Total: len(releases), Skipped: skipped}
	if first.err != nil || last.err != nil {
		br.Runs, br.Results, br.Status = runs, ordered, 70
		writeJSON(w, br)
		return 70
	}
	if last.repeats(&first) {
		br.Changed, br.From, br.To, br.Runs, br.Results, br.Status = false, first.name, last.name, runs, ordered, 1
		writeJSON(w, br)
		return 1
	}
	for hi-lo > 1 {
		mid := pickMid(lo, hi, tried)
		if mid < 0 {
			break
		}
		out := eval(mid)
		if out.err != nil {
			continue
		}
		if out.repeats(&results[lo]) {
			lo = mid
		} else {
			hi = mid
		}
	}
	br.Changed = true
	br.From = results[lo].name
	br.To = results[hi].name
	br.FailedMid = hi - lo - 1
	br.Runs = runs
	br.Results = ordered
	if anyErr {
		br.Status = 70
	}
	writeJSON(w, br)
	return br.Status
}
