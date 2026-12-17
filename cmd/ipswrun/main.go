// ipswrun runs an arm64 Mach-O inside the userland of any macOS or iOS build, taken from that
// build's restore image (IPSW) over HTTP range requests. See the readme.
package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image/png"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/KishanBagaria/ipswrun/dyldcache"
	"github.com/KishanBagaria/ipswrun/emulator"
	"github.com/KishanBagaria/ipswrun/rangefs"
)

const issues = "https://github.com/KishanBagaria/ipswrun/issues"

// version is set at link time for tagged releases (-X main.version=v1.0.0).
var version = "dev"

func versionString() string {
	if version != "" && version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Version != "" && info.Main.Version != "(devel)" {
			return info.Main.Version
		}
		var rev string
		var dirty bool
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
		if rev != "" {
			if len(rev) > 7 {
				rev = rev[:7]
			}
			if dirty {
				return "dev-" + rev + "-dirty"
			}
			return "dev-" + rev
		}
	}
	return "dev"
}

// Unicorn needs the main thread's stack.
func init() { runtime.LockOSThread() }

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// report is what --report writes: enough to tie a run's output to the build that produced it.
type report struct {
	Version   string `json:"version"`
	Build     string `json:"build"`
	CacheUUID string `json:"cache_uuid"`
	ExitCode  int    `json:"exit_code"`
	Pages     int    `json:"guest_pages"`
	Requests  int64  `json:"range_requests"`
	Bytes     int64  `json:"bytes_fetched"`
	Seconds   int    `json:"seconds"`
}

func formatUUID(u [16]byte) string {
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]))
}

const usage = `ipswrun [flags] <release> <guest executable or source> [guest arguments...]
       ipswrun [flags] --save-snapshot <dir> <release> [<warmup executable> [arguments...]]`

// checkArgs says what is wrong with the positional arguments, before anything is fetched for
// them, or returns the releases the first one names.
func checkArgs(known, betas []release, args []string, needGuest bool, current, index func() ([]release, error)) (selected []release, note error, err error) {
	if needGuest && len(args) < 2 {
		return nil, nil, fmt.Errorf("expected a release and a guest executable, got %d argument(s)", len(args))
	}
	if len(args) < 1 {
		return nil, nil, fmt.Errorf("expected a release, got 0 arguments")
	}
	// The guest first: a name may need looking up, and a mistyped path needs nothing.
	if len(args) >= 2 {
		if err := checkExecutable(args[1]); err != nil {
			return nil, nil, fmt.Errorf("guest executable: %w", err)
		}
	}
	return selectReleases(known, betas, args[0], current, index)
}

// checkExecutable says what is wrong with the path of an executable on the host, or of a source
// file to build one from. One that is taken from the release (system:/usr/libexec/dirhelper) is
// looked for when the release is open.
func checkExecutable(path string) error {
	if rest, ok := strings.CutPrefix(path, emulator.SystemPrefix); ok {
		if !strings.HasPrefix(rest, "/") {
			return fmt.Errorf("%s is not %s and an absolute path in the release", path, emulator.SystemPrefix)
		}
		return nil
	}
	switch st, err := os.Stat(path); {
	case err != nil:
		return err
	case st.IsDir():
		return fmt.Errorf("%s is a directory", path)
	case compiler(path, "") != nil && runtime.GOOS != "darwin":
		return fmt.Errorf("compiling %s needs Xcode on a Mac; pass a prebuilt arm64 Mach-O on this host", path)
	}
	return nil
}

// compiler is the command xcrun runs to build an executable for system (see osOf) from a single
// source file, or nil for a path that is not one. The flags are those of tests/guests.mk, and
// are to be kept the same as its. An iOS guest is built against the iOS SDK, which comes with
// Xcode and not with the command line tools alone.
func compiler(path, system string) []string {
	if strings.HasPrefix(path, emulator.SystemPrefix) {
		return nil
	}
	sdk, clangTarget, target := []string{}, []string{"-mmacosx-version-min=11.0"}, "arm64-apple-macos11.0"
	switch system {
	case iOS:
		sdk, clangTarget, target = []string{"--sdk", "iphoneos"}, []string{"-mios-version-min=14.0"}, "arm64-apple-ios14.0"
	case tvOS:
		sdk, clangTarget, target = []string{"--sdk", "appletvos"}, []string{"-mtvos-version-min=14.0"}, "arm64-apple-tvos14.0"
	case watchOS:
		sdk, clangTarget, target = []string{"--sdk", "watchos"}, []string{"-mwatchos-version-min=26.0"}, "arm64-apple-watchos26.0"
	case visionOS:
		sdk, clangTarget, target = []string{"--sdk", "xros"}, []string{"-target", "arm64-apple-xros1.0"}, "arm64-apple-xros1.0"
	}
	clang := append(append(slices.Clone(sdk), "clang", "-arch", "arm64"), append(clangTarget, "-Wl,-no_fixup_chains")...)
	switch filepath.Ext(path) {
	case ".c":
		return clang
	case ".m":
		return append(clang, "-fobjc-arc", "-O1", "-framework", "Foundation")
	case ".swift":
		return append(sdk, "swiftc", "-target", target, "-O", "-Xlinker", "-no_fixup_chains")
	}
	return nil
}

// compile returns the path of an executable built for system from path, if that is a source file,
// and path itself if not. It is built once, for every release it is to run on.
func compile(path, system string) (string, error) {
	build := compiler(path, system)
	if build == nil {
		return path, nil
	}
	// A directory each, as two sources may share a name, and under the name make would give it.
	dir, err := tempDir("build-")
	if err != nil {
		return "", err
	}
	binary := filepath.Join(dir, strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	cmd := exec.Command("xcrun", append(build, "-o", binary, path)...)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("compiling %s with %s: %w", path, strings.Join(build, " "), err)
	}
	return binary, nil
}

// temps is the directory every temporary one of this process is in, made when the first is.
var temps struct {
	sync.Mutex
	root string
}

// tempDir makes a temporary directory, which removeTemps removes if nothing does before.
func tempDir(pattern string) (dir string, err error) {
	temps.Lock()
	defer temps.Unlock()
	if temps.root == "" {
		if temps.root, err = os.MkdirTemp("", "ipswrun-"); err != nil {
			return "", err
		}
	}
	return os.MkdirTemp(temps.root, pattern)
}

// removeTemps removes every temporary directory, at the end of the process.
func removeTemps() {
	temps.Lock()
	defer temps.Unlock()
	if temps.root != "" {
		os.RemoveAll(temps.root)
	}
}

// activeWorkers tracks running worker subprocesses so a terminating signal cleans them up.
var activeWorkers struct {
	sync.Mutex
	cmds []*exec.Cmd
}

func trackWorker(cmd *exec.Cmd) {
	activeWorkers.Lock()
	activeWorkers.cmds = append(activeWorkers.cmds, cmd)
	activeWorkers.Unlock()
}

func untrackWorker(cmd *exec.Cmd) {
	activeWorkers.Lock()
	activeWorkers.cmds = slices.DeleteFunc(activeWorkers.cmds, func(c *exec.Cmd) bool { return c == cmd })
	activeWorkers.Unlock()
}

func killWorkers(sig syscall.Signal) {
	activeWorkers.Lock()
	defer activeWorkers.Unlock()
	for _, c := range activeWorkers.cmds {
		if c.Process != nil {
			_ = c.Process.Signal(sig)
		}
	}
}

// terminalRestore holds the active raw-mode restore callback so SIGTERM restores the terminal.
var terminalRestore struct {
	sync.Mutex
	fn func()
}

func setTerminalRestore(fn func()) {
	terminalRestore.Lock()
	terminalRestore.fn = fn
	terminalRestore.Unlock()
}

func restoreHostTerminal() {
	terminalRestore.Lock()
	fn := terminalRestore.fn
	terminalRestore.fn = nil
	terminalRestore.Unlock()
	if fn != nil {
		fn()
	}
}

// dieOnSignal ends the process at Ctrl-C or a request to terminate, as the signal alone would,
// but leaving no temporary directory behind.
func dieOnSignal() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		received := (<-signals).(syscall.Signal)
		restoreHostTerminal()
		killWorkers(received)
		removeTemps()
		// To die of the signal is what tells a shell to stop its loop. The exit is for a
		// process that was started with the signal ignored, as a background job is, and waits
		// because the signal is not taken at once.
		signal.Reset(received)
		syscall.Kill(os.Getpid(), received)
		time.Sleep(time.Second)
		os.Exit(128 + int(received))
	}()
}

// feedNote says that Apple's feed could not be read, for a command that goes on without it.
func feedNote(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "ipswrun: note: Apple's feed of the current release could not be read, so a release newer than those built in is not among the releases run: %v\n", err)
	}
}

// checkPerRelease refuses a --home or --report that several releases would share: each run would
// start in what the one before left, or overwrite it.
func checkPerRelease(releases int, flag, value string) error {
	if releases < 2 || value == "" || strings.Contains(value, "{build}") || strings.Contains(value, "{version}") {
		return nil
	}
	ext := filepath.Ext(value)
	return fmt.Errorf("--%s %s would be shared by %d releases; put {build} or {version} in it, as in --%s '%s-{build}%s'",
		flag, value, releases, flag, strings.TrimSuffix(value, ext), ext)
}

// parseHooks reads each --hook as <program>=<library>, the library by its whole path on the host.
func parseHooks(values []string) (hooks []emulator.Hook, err error) {
	for _, value := range values {
		program, library, ok := strings.Cut(value, "=")
		if !ok || program == "" || library == "" {
			return nil, fmt.Errorf("--hook %s is not <program>=<library>, as in --hook identityservicesd=hooks.dylib", value)
		}
		if library, err = filepath.Abs(library); err != nil {
			return nil, err
		}
		hooks = append(hooks, emulator.Hook{Program: program, Library: library})
	}
	if err := emulator.CheckHooks(hooks); err != nil {
		return nil, fmt.Errorf("--hook: %w", err)
	}
	return hooks, nil
}

// parseMounts reads each --mount as <guest dir>=<host dir>, and refuses one that several releases
// would share or that the emulator would not take beside the guest's home.
func parseMounts(releases int, values []string, home string) (mounts []emulator.Mount, err error) {
	for _, value := range values {
		guest, host, ok := strings.Cut(value, "=")
		if !ok || host == "" {
			return nil, fmt.Errorf("--mount %s is not <guest dir>=<host dir>, as in --mount /var/db=out/db", value)
		}
		if err := checkPerRelease(releases, "mount", value); err != nil {
			return nil, err
		}
		mounts = append(mounts, emulator.Mount{Guest: guest, Host: host})
	}
	if err := emulator.CheckMounts(mounts, home); err != nil {
		return nil, fmt.Errorf("--mount: %w", err)
	}
	return mounts, nil
}

// parseDaemons reads each --daemon or --agent as <service>[,<service>...]=<executable>[ <argument>...].
func parseDaemons(flag string, values []string) (daemons []emulator.Guest, err error) {
	for _, value := range values {
		names, command, ok := strings.Cut(value, "=")
		words := strings.Fields(command)
		if !ok || names == "" || len(words) == 0 {
			return nil, fmt.Errorf("--%s %s is not <service>[,<service>...]=<executable> [arguments], as in --%s 'com.example.echo=bin/echod --verbose'", flag, value, flag)
		}
		if err := checkExecutable(words[0]); err != nil {
			return nil, fmt.Errorf("--%s %s: %w", flag, value, err)
		}
		daemons = append(daemons, emulator.Guest{Services: strings.Split(names, ","), Executable: words[0], Args: words[1:], Root: flag == "daemon"})
	}
	return daemons, nil
}

// fix is the last line of a failure: what to do about it, for the failures where that is known.
func fix(err error, timeout float64, stream bool) string {
	var status *rangefs.StatusError
	var stopped *emulator.StopError
	switch {
	case errors.As(err, &status):
		return "fix: pass the direct https URL of a restore image (.ipsw), like those ipswrun --releases prints; retrying this URL will not help"
	case errors.Is(err, rangefs.ErrOfflineMiss):
		return "fix: rerun without --offline to download the missing range or key into --cache"
	case errors.Is(err, rangefs.ErrCompressedMember) && !stream:
		return "fix: rerun with --stream-compressed, which downloads the compressed member or OTA payload whole (3.6-4.5 GB for macOS 13 and 14, 1.1-1.4 GB for iOS 16 and 17, 2-4.5 GB for OTAs)"
	case errors.As(err, &stopped) && stopped.Kind == emulator.StopTimeout:
		return fmt.Sprintf("fix: rerun with a larger --timeout (it was %g seconds); the guest had all of it, as time spent fetching its pages is not counted", timeout)
	case errors.As(err, &stopped) && stopped.Kind == emulator.StopUnimplemented:
		return "fix: none on your side, and retrying will not help: the emulator does not implement this call yet. Report it with the output above at " + issues
	}
	return ""
}

// live is where a guest's output goes as it is written: to out, with the status line taken away
// first. Nil, for output that is kept until the run ends, if out is.
func live(status *progress, out io.Writer) io.Writer {
	if out == nil {
		return nil
	}
	return writerFunc(func(b []byte) (int, error) {
		status.erase()
		return out.Write(b)
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// progress keeps one status line on a terminal while a run fetches. Everything else written to
// that terminal goes through Write, which takes the line away first. A progress with no terminal
// only passes writes on.
type progress struct {
	mu      sync.Mutex
	out     io.Writer
	live    bool
	shown   bool
	phase   string
	stats   func() (requests, bytes int64)
	stream  func() (done, total int64)
	started time.Time
	quit    chan struct{}
	done    sync.WaitGroup
}

func newProgress(out io.Writer, live bool) *progress {
	p := &progress{out: out, live: live, started: time.Now(), quit: make(chan struct{})}
	if live {
		p.done.Add(1)
		go func() {
			defer p.done.Done()
			tick := time.NewTicker(500 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-p.quit:
					return
				case <-tick.C:
					p.mu.Lock()
					if p.live && p.phase != "" {
						fmt.Fprint(p.out, "\r\x1b[K"+p.line())
						p.shown = true
					}
					p.mu.Unlock()
				}
			}
		}()
	}
	return p
}

func (p *progress) line() string {
	line := "ipswrun: " + p.phase
	var done, total int64
	if p.stream != nil {
		done, total = p.stream()
	}
	if total > 0 {
		line += fmt.Sprintf(", streaming %.0f/%.0f MB (%.0f%%)", float64(done)/1e6, float64(total)/1e6, float64(done)*100/float64(total))
	} else if p.stats != nil {
		_, fetched := p.stats()
		line += fmt.Sprintf(", %.0f MB fetched", float64(fetched)/1e6)
	}
	return line + fmt.Sprintf(", %ds", int(time.Since(p.started).Seconds()))
}

// set names what the run is doing; stats and stream, if not nil, report transfer and streaming progress.
func (p *progress) set(phase string, stats, stream func() (int64, int64)) {
	p.mu.Lock()
	p.phase, p.stats, p.stream = phase, stats, stream
	p.mu.Unlock()
}

func (p *progress) clear() {
	if p.shown {
		fmt.Fprint(p.out, "\r\x1b[K")
		p.shown = false
	}
}

func (p *progress) erase() {
	p.mu.Lock()
	p.clear()
	p.mu.Unlock()
}

func (p *progress) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
	return p.out.Write(b)
}

// stop removes the line for good.
func (p *progress) stop() {
	p.mu.Lock()
	wasLive := p.live
	p.live = false
	p.clear()
	p.mu.Unlock()
	if wasLive {
		close(p.quit)
		p.done.Wait()
	}
}

// options is what every release of a command line is run with.
type options struct {
	runOptions
	showStatus, bisect, interactive, jsonOut bool
	jobs                                     int
	// Where the guest's output goes as it is written, for the one run of a command line that
	// has one; nil for output that is kept until the run ends.
	liveStdout, liveStderr io.Writer
}

// runOptions is what one release is run with: all a worker is sent.
type runOptions struct {
	Backend                 emulator.Backend
	CPUs                    int
	Unicorn, Cache, Device  string
	Dir                     string
	Home, Report, Data      string // may contain {build} and {version}
	DataBase                string
	Snapshot, SaveSnapshot  string
	WarmKexts, WarmServices []string
	Guest                   string
	Args, Env, System       []string
	Services                []string
	Daemons                 []emulator.Guest
	Mounts                  []emulator.Mount // the host side may contain {build} and {version}
	Hooks                   []emulator.Hook
	Stream, Trace, Missing  bool
	TraceFilter             emulator.TraceConfig
	MissingServices         bool
	Offline                 bool
	FastClock               bool
	Stop                    emulator.StopConditions
	Screenshot              string // where what the guest last showed on its display is written, as a PNG; may contain {build} and {version}
	Network                 bool
	OnDemand                []string
	NoData, Root            bool
	Identity                bool
	Disk                    string
	RestoreDisk             bool
	Input                   string
	Live                    string // the address the run's display is served at as it runs
	Window                  bool   // the run's display has a window of the host's
	Timeout                 float64
}

// tracing reports whether the run traces system calls, all of them or some.
func (o *runOptions) tracing() bool { return o.Trace || o.TraceFilter.Active() }

// outcome is one release's run. A run that failed may still have output from before it stopped.
type outcome struct {
	name           string // "macOS 15.6.1 (24G90)", or the URL of an image that never opened
	stdout, stderr string
	missing        string // under --missing, the calls the guest made that are not implemented
	code           int
	err            error
	runDetails
}

// runOne runs the guest against one release. label starts the status line.
func (o *options) runOne(r release, label string) (out outcome) {
	out.name = r.name()
	status := newProgress(os.Stderr, o.showStatus)
	defer status.stop()
	started := time.Now()
	status.set(label+"opening the restore image", nil, nil)
	open := rangefs.Open
	if o.Offline {
		open = rangefs.OpenOffline
	}
	image, err := open(r.URL, o.Cache, o.Device)
	if err != nil {
		return o.failed(out, err)
	}
	defer image.Close()
	if r.Build != "" && r.Build != image.Build() {
		return o.failed(out, fmt.Errorf("the image at %s is build %s, not the %s it is listed as", r.URL, image.Build(), r.Build))
	}
	if o.Stream {
		image.AllowStreaming()
	}
	out.name = release{Version: image.Version(), Build: image.Build(), OS: r.OS}.name()
	perRelease := strings.NewReplacer("{build}", image.Build(), "{version}", image.Version())
	home := perRelease.Replace(o.Home)
	if home == "" {
		if home, err = tempDir("home-"); err != nil {
			return o.failed(out, err)
		}
		defer os.RemoveAll(home)
	}
	data := perRelease.Replace(o.Data)
	dataBase := perRelease.Replace(o.DataBase)
	snapDir := perRelease.Replace(o.Snapshot)
	saveSnapDir := perRelease.Replace(o.SaveSnapshot)
	if data == "" && !o.NoData {
		// A device has a data volume: a new one for the run, as the release has it for a new device.
		if data, err = tempDir("data-"); err != nil {
			return o.failed(out, err)
		}
		defer os.RemoveAll(data)
	}
	mounts := slices.Clone(o.Mounts)
	for i := range mounts {
		mounts[i].Host = perRelease.Replace(mounts[i].Host)
		if err := os.MkdirAll(mounts[i].Host, 0o777); err != nil {
			return o.failed(out, err)
		}
	}
	var stats, stream func() (int64, int64)
	if !r.local() {
		stats, stream = image.Stats, image.StreamProgress
	}
	status.set(label+out.name, stats, stream)
	runEnv := o.Env
	var hostTerm *emulator.HostTerminal
	if o.interactive {
		hostTerm = &emulator.HostTerminal{
			In:          os.Stdin,
			Out:         os.Stdout,
			ErrIsTTY:    term.IsTerminal(int(os.Stderr.Fd())),
			BeforeStart: status.stop,
			OnRestore:   setTerminalRestore,
		}
		if hostTermName := os.Getenv("TERM"); hostTermName != "" {
			runEnv = append([]string{"TERM=" + hostTermName}, runEnv...)
		}
	}
	var input []emulator.InputEvent
	if o.Input != "" {
		script, err := os.ReadFile(o.Input)
		if err == nil {
			input, err = emulator.ParseInput(string(script))
		}
		if err != nil {
			out.err = fmt.Errorf("--input %s: %w", o.Input, err)
			return out
		}
	}
	runCfg := emulator.Run{
		Backend:     o.Backend,
		CPUs:        o.CPUs,
		Unicorn:     o.Unicorn,
		Dir:         o.Dir,
		Home:        home,
		Data:        data,
		DataBase:    dataBase,
		Mounts:      mounts,
		Hooks:       o.Hooks,
		Services:    o.Services,
		Executable:  o.Guest,
		Args:        o.Args,
		Daemons:     o.Daemons,
		Env:         runEnv,
		System:      o.System,
		Timeout:     time.Duration(o.Timeout * float64(time.Second)),
		Trace:       o.Trace,
		TraceFilter: o.TraceFilter,
		Survey:      o.Missing,
		Network:     o.Network,
		OnDemand:    o.OnDemand,
		Root:        o.Root,
		Identity:    o.Identity,
		Disk:        o.Disk,
		RestoreDisk: o.RestoreDisk,
		Input:       input,
		Live:        o.Live,
		Window:      o.Window,
		Notes:       status,
		Stdout:      live(status, o.liveStdout),
		Stderr:      live(status, o.liveStderr),
		Terminal:    hostTerm,
		SkipSettle:  o.Home == "" && o.Data == "" && len(o.Mounts) == 0 && len(o.Daemons) == 0 && !o.tracing(),
		FastClock:   o.FastClock,
		Stop:        o.Stop,
	}
	if saveSnapDir != "" {
		var warmGuest *emulator.Guest
		if o.Guest != "" {
			warmGuest = &emulator.Guest{Executable: o.Guest, Dir: o.Dir, Args: o.Args, Services: o.Services, Root: o.Root}
		}
		for _, svc := range o.WarmServices {
			if !slices.Contains(runCfg.OnDemand, svc) && !slices.Contains(runCfg.OnDemand, "*") {
				runCfg.OnDemand = append(runCfg.OnDemand, svc)
			}
		}
		snap, _, werr := emulator.WarmBuild(image, runCfg, emulator.WarmOptions{
			Kexts:    o.WarmKexts,
			Services: o.WarmServices,
			Guest:    warmGuest,
		})
		status.stop()
		if werr != nil {
			return o.failed(out, werr)
		}
		defer snap.Close()
		if err := snap.Save(saveSnapDir); err != nil {
			return o.failed(out, err)
		}
		st := snap.Stats()
		out.stdout = fmt.Sprintf("saved snapshot %s (%d process(es), %d unique pages, kext=%v)\n",
			saveSnapDir, st.ProcessCount, st.UniquePages, st.HasKext)
		return out
	}
	if snapDir != "" {
		snap, serr := emulator.LoadSnapshot(snapDir)
		if serr != nil {
			status.stop()
			return o.failed(out, serr)
		}
		defer snap.Close()
		machine, dyldCache, err := emulator.RunFromSnapshot(image, runCfg, snap)
		status.stop()
		return finishRunOutcome(out, started, o, perRelease, image, machine, dyldCache, err)
	}
	machine, dyldCache, err := emulator.RunBuild(image, runCfg)
	status.stop()
	return finishRunOutcome(out, started, o, perRelease, image, machine, dyldCache, err)
}

func finishRunOutcome(out outcome, started time.Time, o *options, perRelease *strings.Replacer, image *rangefs.Image, machine *emulator.Machine, dyldCache *dyldcache.Cache, err error) outcome {
	out.Version = image.Version()
	out.Build = image.Build()
	if dyldCache != nil {
		out.CacheUUID = formatUUID(dyldCache.UUID)
	}
	out.Requests, out.Bytes = image.Stats()
	out.Seconds = time.Since(started).Seconds()
	pages := 0
	if machine != nil {
		defer machine.Close()
		out.StopTrigger = machine.StopTrigger()
		out.Frames = machine.Frames()
		if o.Screenshot != "" {
			shotPath := perRelease.Replace(o.Screenshot)
			if msg := saveScreenshot(machine, shotPath); msg != "" {
				out.stderr += msg
			} else {
				out.Screenshot = shotPath
			}
		}
		if o.MissingServices || o.jsonOut {
			out.MissingServices = machine.MissingServices()
		}
		out.TraceTail = machine.TraceTail()
		for i, process := range machine.Processes() {
			pages += process.MappedPages()
			code, exited := process.ExitCode()
			sig := process.Signal()
			crash := process.Crash()
			said := crashInfoText(process.CrashInfo())
			mc := process.MissingCalls()
			out.Processes = append(out.Processes, jsonProcess{
				PID:       process.PID(),
				Label:     process.Label(),
				Path:      process.Path(),
				OnDemand:  process.OnDemand(),
				Exited:    exited,
				ExitCode:  code,
				Signal:    sig,
				LeftEarly: process.LeftEarly(),
				Crash:     crash,
				CrashInfo: process.CrashInfo(),
				Missing:   mc,
			})
			out.MissingCalls = append(out.MissingCalls, mc...)
			// Of the guest, what it wrote where it wrote it. A daemon has nobody to write to: what
			// it wrote is shown on standard error, under its name.
			who, stderr := "the guest", process.Stderr()
			if i == 0 {
				out.stdout = process.Stdout()
			} else {
				who = process.Label()
				stderr = labelled(who, process.Stdout()+stderr)
				if process.LeftEarly() {
					stderr += fmt.Sprintf("ipswrun: %s exited with status %d while the guest was running\n", who, code)
					stderr += labelled(who, said+crash)
				}
			}
			// A daemon launchd started for a service that was looked up writes to nowhere, as
			// on a Mac, where launchd gives a job no terminal unless its plist names a file,
			// and comes and goes as it will: what it wrote and that it ended are a trace's to
			// show.
			if !machine.TraceStreamedStdio(process) && !(i > 0 && process.OnDemand()) { // tracing already echoed it
				out.stderr += stderr
			} else if i > 0 && process.OnDemand() && said+crash != "" && (o.Missing || o.MissingServices || out.StopTrigger != "") {
				out.stderr += fmt.Sprintf("ipswrun: %s (pid %d) ended by signal %d:\n%s", who, process.PID(), sig, labelled(who, said+crash))
			}
			// Under --missing, a program the guest started that a signal ended is told of as the
			// guest is, how and what it said as it did: a survey starts each program so.
			if o.Missing && i > 0 && !process.OnDemand() && !process.LeftEarly() && sig != 0 {
				out.stderr += endedBySignal(fmt.Sprintf("%s: %s (pid %d)", out.name, process.Path(), process.PID()), sig, said, crash)
			}
			if o.Missing {
				if list := process.Unimplemented(); list != "" {
					out.missing += "ipswrun: " + out.name + ": not implemented, and answered " + who + " with an error:\n" + list + "\n"
				}
			}
		}
		out.Pages = pages
		if o.Missing && out.missing == "" {
			out.missing = "ipswrun: " + out.name + ": every call made is implemented\n"
		}
		if o.MissingServices && len(out.MissingServices) > 0 {
			out.missing += "ipswrun: " + out.name + ": refused launchd service lookups (1102):\n" + emulator.FormatMissingServices(out.MissingServices)
		}
		if len(out.TraceTail) > 0 && !o.jsonOut {
			out.stderr += fmt.Sprintf("ipswrun: %s: last %d trace line(s):\n  %s\n", out.name, len(out.TraceTail), strings.Join(out.TraceTail, "\n  "))
		}
		if out.StopTrigger != "" && !o.jsonOut {
			out.stderr += fmt.Sprintf("ipswrun: %s: stopped on trigger %s\n", out.name, out.StopTrigger)
			if running := machine.Running(); running != "" {
				out.stderr += running + "\n"
			}
		}
		if o.Stop.OnFrame > 0 && out.Frames == 0 && out.StopTrigger == "" && !o.jsonOut {
			out.stderr += fmt.Sprintf("ipswrun: %s: --stop-on-frame=%d did not fire (0 display frames rendered)\n", out.name, o.Stop.OnFrame)
		}
	}
	if err != nil {
		var stopped *emulator.StopError
		if machine != nil && errors.As(err, &stopped) {
			err = fmt.Errorf("%w\n%s", err, machine.Diagnostics())
		}
		return o.failed(out, err)
	}
	out.code, out.MainExited = machine.Main().ExitCode()
	if !out.MainExited && out.StopTrigger != "" {
		out.code = exitStopTrigger
	}
	out.Signal = machine.Main().Signal()
	out.Crash, out.CrashInfo = machine.Main().Crash(), machine.Main().CrashInfo()
	if out.Signal != 0 {
		out.stderr += endedBySignal(out.name+": the guest", out.Signal, crashInfoText(out.CrashInfo), out.Crash)
	}
	if o.Report != "" {
		data, _ := json.MarshalIndent(report{Version: out.Version, Build: out.Build, CacheUUID: out.CacheUUID, ExitCode: out.code,
			Pages: pages, Requests: out.Requests, Bytes: out.Bytes, Seconds: int(out.Seconds)}, "", "  ")
		if err := os.WriteFile(perRelease.Replace(o.Report), append(data, '\n'), 0o666); err != nil {
			return o.failed(out, err)
		}
	}
	return out
}

// failed is out ended by err, which ends with what to do about it, after everything that describes it.
func (o *options) failed(out outcome, err error) outcome {
	out.Stop = stopSummaryOf(err, o.Timeout, o.Stream)
	if line := fix(err, o.Timeout, o.Stream); line != "" {
		err = fmt.Errorf("%w\n%s", err, line)
	}
	out.err = err
	return out
}

// labelled is what a daemon wrote, each line under its name.
func labelled(name, text string) string {
	if text == "" {
		return ""
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	return name + ": " + strings.Join(lines, "\n"+name+": ") + "\n"
}

// endedBySignal is how a process a signal ended is told of: what it left for the crash reporter
// (crashInfoText) and how it ended, as score.py of the survey reads them.
func endedBySignal(who string, sig int, said, crash string) string {
	s := fmt.Sprintf("ipswrun: %s was ended by signal %d\n%s", who, sig, said)
	if crash != "" {
		s += "ipswrun: " + crash + "\n"
	}
	return s
}

// crashInfoText is what a process that crashed had left for the crash reporter, a message to a line
// and what more lines it has under it. The lines are indented, not ipswrun's own: the words in
// them are the guest's.
func crashInfoText(info []emulator.CrashMessage) string {
	var b strings.Builder
	for _, m := range info {
		fmt.Fprintf(&b, "  %s: %s\n", m.Image, strings.ReplaceAll(m.Message, "\n", "\n    "))
	}
	return b.String()
}

// repeats reports whether a run printed and exited as the earlier one did.
func (out outcome) repeats(earlier *outcome) bool {
	return earlier != nil && earlier.stdout == out.stdout && earlier.code == out.code
}

// section is how one of several releases appears on standard output: a line naming it, then what
// the guest printed there. A release whose output and exit status repeat those of same, the
// nearest earlier release that printed its own, says so instead of printing them again.
func section(out outcome, same *outcome) string {
	head := "==> " + out.name
	if out.err == nil && out.code != 0 {
		head += fmt.Sprintf(", exit %d", out.code)
	}
	switch {
	case out.err != nil:
		head += ": failed"
	case out.repeats(same):
		return head + ": same as " + same.name + "\n"
	}
	body := out.stdout
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	return head + "\n" + body
}

// runAll runs the guest against each release in turn (or concurrently with --jobs, or by binary
// search with --bisect). One release behaves as ipswrun always has: the guest's output and
// nothing else, its exit status, an error if it never got to exit. Several are printed as
// sections, a failure does not stop the ones after it, and the status is 70 if any failed, else 1
// if any guest exited with something other than 0.
func (o *options) runAll(releases []release) (int, error) {
	// Asking a compressed release for its cache would only fail, after fetching for it.
	var skipped []string
	if !o.Stream {
		releases = slices.DeleteFunc(slices.Clone(releases), func(r release) bool {
			if r.compressed() {
				skipped = append(skipped, r.name())
			}
			return r.compressed()
		})
	}
	if len(skipped) > 0 {
		err := fmt.Errorf("not run: %s: the image keeps its shared cache in a compressed ZIP member or OTA payload, which %w", strings.Join(skipped, ", "), rangefs.ErrCompressedMember)
		if len(releases) == 0 {
			return 0, fmt.Errorf("%w\n%s", err, fix(err, o.Timeout, o.Stream))
		}
		defer fmt.Fprintf(os.Stderr, "ipswrun: %v; pass --stream-compressed to run them too\n", err)
	}
	if o.bisect {
		if len(releases) < 2 {
			return 0, fmt.Errorf("--bisect needs at least 2 runnable releases (got %d after skipping compressed releases)", len(releases))
		}
		if o.jsonOut {
			return bisectReleasesJSON(releases, skipped, o.runOne, os.Stdout), nil
		}
		return bisectReleases(releases, o.runOne, os.Stdout, os.Stderr), nil
	}
	if o.Live != "" && len(releases) > 1 {
		return 0, fmt.Errorf("--live is for one release, and %d were chosen", len(releases))
	}
	if o.Disk != "" && len(releases) > 1 {
		return 0, fmt.Errorf("--disk is one machine's disk, and %d releases were chosen", len(releases))
	}
	if o.Window && len(releases) > 1 {
		return 0, fmt.Errorf("--window is for one release, and %d were chosen", len(releases))
	}
	if len(releases) == 1 && len(skipped) == 0 {
		if o.jsonOut {
			out := o.runOne(releases[0], "")
			writeJSON(os.Stdout, outcomeToJSON(out, ""))
			if out.err != nil {
				return 70, nil
			}
			return out.code, nil
		}
		// One run: what the guest writes is passed on as it writes it, and the guest has the
		// terminal, if there is one. A trace on the terminal already echoes what the guest
		// writes and keeps it from the terminal; one kept elsewhere (2>file) leaves the guest
		// its standard output and the terminal, so that it can still be answered.
		streamingTrace := o.tracing() && o.TraceFilter.Ring == 0
		streamingFull := streamingTrace && len(o.TraceFilter.Procs) == 0 && len(o.TraceFilter.Kinds) == 0
		if !streamingFull {
			o.liveStderr = os.Stderr
		}
		if !streamingTrace || !term.IsTerminal(int(os.Stderr.Fd())) {
			o.liveStdout = os.Stdout
			o.interactive = term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
		}
		out := o.runOne(releases[0], "")
		os.Stdout.WriteString(out.stdout)
		os.Stderr.WriteString(out.stderr + out.missing)
		return out.code, out.err
	}
	shown := &sections{stdout: os.Stdout, stderr: os.Stderr, asJSON: o.jsonOut}
	if o.jobs > 1 && !o.tracing() && len(releases) > 1 {
		o.runParallel(releases, o.runWorkerProcess, shown)
	} else {
		for i, r := range releases {
			shown.add(o.runOne(r, fmt.Sprintf("%d/%d ", i+1, len(releases))))
		}
	}
	if o.jsonOut {
		writeJSON(os.Stdout, jsonMultiResult{Results: shown.results, Skipped: skipped, Status: shown.status})
	}
	return shown.status, nil
}

// sections prints runs in release order, each run whose output repeats the last one shown as only
// a line saying so, and keeps the exit status: 70 if a run failed, 1 if a guest exited nonzero.
type sections struct {
	stdout, stderr io.Writer
	asJSON         bool // keep the runs in results, for --json, instead of printing them
	results        []jsonRunResult
	shown          *outcome
	status         int
}

func (s *sections) add(out outcome) {
	same := s.shown
	if s.asJSON {
		sameAs := ""
		if out.err == nil && out.repeats(same) {
			sameAs = same.name
		}
		s.results = append(s.results, outcomeToJSON(out, sameAs))
	} else {
		fmt.Fprint(s.stdout, section(out, same))
		fmt.Fprint(s.stderr, out.stderr+out.missing)
		if out.err != nil {
			fmt.Fprintf(s.stderr, "ipswrun: %s: %v\n", out.name, out.err)
		}
	}
	switch {
	case out.err != nil:
		s.status = 70
	case !out.repeats(same):
		s.shown = &out
	}
	if out.code != 0 && s.status == 0 {
		s.status = 1
	}
}

// bisection is what a binary search of releases found.
type bisection struct {
	results     []outcome // by release index, for those run
	ordered     []outcome // in the order they were run
	lo, hi      int       // the last release that behaved as the first, and the first that did not
	runs        int
	anyErr      bool
	endpointErr bool // the first or last release failed, so nothing was searched
	same        bool // the first and last releases behaved alike
}

// status is 0 when a change is found, 1 when both endpoints behave identically, and 70 if an
// endpoint or intermediate run failed.
func (b bisection) status() int {
	switch {
	case b.endpointErr:
		return 70
	case b.same:
		return 1
	case b.anyErr:
		return 70
	}
	return 0
}

// bisect binary-searches releases for the first release whose output or exit status differs from
// the first release's, telling each about every run as it ends.
func bisect(releases []release, run func(release, string) outcome, each func(outcome)) bisection {
	b := bisection{results: make([]outcome, len(releases))}
	tried := make([]bool, len(releases))
	eval := func(i int) outcome {
		b.runs++
		out := run(releases[i], fmt.Sprintf("bisect %d/%d ", b.runs, len(releases)))
		b.results[i], tried[i] = out, true
		b.ordered = append(b.ordered, out)
		b.anyErr = b.anyErr || out.err != nil
		if each != nil {
			each(out)
		}
		return out
	}
	b.lo, b.hi = 0, len(releases)-1
	first, last := eval(b.lo), eval(b.hi)
	if first.err != nil || last.err != nil {
		b.endpointErr = true
		return b
	}
	if last.repeats(&first) {
		b.same = true
		return b
	}
	for b.hi-b.lo > 1 {
		mid := pickMid(b.lo, b.hi, tried)
		if mid < 0 {
			break
		}
		out := eval(mid)
		if out.err != nil {
			continue
		}
		if out.repeats(&b.results[b.lo]) {
			b.lo = mid
		} else {
			b.hi = mid
		}
	}
	return b
}

// bisectReleases bisects releases, printing each run as a section and then what was found.
func bisectReleases(releases []release, run func(release, string) outcome, stdout, stderr io.Writer) int {
	b := bisect(releases, run, func(out outcome) {
		fmt.Fprint(stdout, section(out, nil))
		fmt.Fprint(stderr, out.stderr+out.missing)
		if out.err != nil {
			fmt.Fprintf(stderr, "ipswrun: %s: %v\n", out.name, out.err)
		}
	})
	lo, hi := b.results[b.lo].name, b.results[b.hi].name
	switch {
	case b.endpointErr:
	case b.same:
		fmt.Fprintf(stdout, "bisect: no change between %s and %s (%d of %d releases run)\n", lo, hi, b.runs, len(releases))
	case b.hi-b.lo == 1:
		fmt.Fprintf(stdout, "bisect: changed between %s and %s (%d of %d releases run)\n", lo, hi, b.runs, len(releases))
	default:
		fmt.Fprintf(stdout, "bisect: narrowed to %s .. %s; %d release(s) between them failed (%d of %d releases run)\n",
			lo, hi, b.hi-b.lo-1, b.runs, len(releases))
	}
	return b.status()
}

// pickMid chooses an untested index strictly between lo and hi, closest to the midpoint.
func pickMid(lo, hi int, tried []bool) int {
	center := lo + (hi-lo)/2
	for delta := 0; center-delta > lo || center+delta < hi; delta++ {
		if i := center + delta; i > lo && i < hi && !tried[i] {
			return i
		}
		if delta > 0 {
			if i := center - delta; i > lo && i < hi && !tried[i] {
				return i
			}
		}
	}
	return -1
}

// workerEnv switches the executable into single-release worker mode for --jobs > 1, giving each
// concurrent Unicorn instance its own process and main OS thread.
const workerEnv = "IPSWRUN_WORKER"

type workerJob struct {
	Options runOptions `json:"options"`
	Release release    `json:"release"`
}

type workerResult struct {
	Name    string     `json:"name"`
	Stdout  string     `json:"stdout"`
	Stderr  string     `json:"stderr"`
	Missing string     `json:"missing"`
	Code    int        `json:"code"`
	Err     string     `json:"err,omitempty"`
	Details runDetails `json:"details"`
}

func (o *options) runWorkerProcess(r release) outcome {
	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	payload, err := json.Marshal(workerJob{Options: o.runOptions, Release: r})
	if err != nil {
		return outcome{name: r.name(), err: err}
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), workerEnv+"=1")
	cmd.Stdin = bytes.NewReader(payload)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	cmd.ExtraFiles = []*os.File{os.Stderr} // at workerDumpFD
	if err := cmd.Start(); err != nil {
		return outcome{name: r.name(), err: fmt.Errorf("worker start: %w", err)}
	}
	trackWorker(cmd)
	err = cmd.Wait()
	untrackWorker(cmd)
	if err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg != "" {
			return outcome{name: r.name(), err: fmt.Errorf("worker failed: %v: %s", err, msg)}
		}
		return outcome{name: r.name(), err: fmt.Errorf("worker failed: %w", err)}
	}
	var res workerResult
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil {
		return outcome{name: r.name(), err: fmt.Errorf("worker reply: %w", err)}
	}
	out := outcome{name: res.Name, stdout: res.Stdout, stderr: res.Stderr, missing: res.Missing, code: res.Code, runDetails: res.Details}
	if res.Err != "" {
		out.err = errors.New(res.Err)
	}
	return out
}

func runWorker() int {
	dieOnSignal()
	workerDumps()
	defer removeTemps()
	var job workerJob
	if err := json.NewDecoder(os.Stdin).Decode(&job); err != nil {
		fmt.Fprintf(os.Stderr, "ipswrun worker: %v\n", err)
		return 70
	}
	out := (&options{runOptions: job.Options}).runOne(job.Release, "")
	res := workerResult{Name: out.name, Stdout: out.stdout, Stderr: out.stderr, Missing: out.missing, Code: out.code, Details: out.runDetails}
	if out.err != nil {
		res.Err = out.err.Error()
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		fmt.Fprintf(os.Stderr, "ipswrun worker: %v\n", err)
		return 70
	}
	return 0
}

// runParallel runs releases with up to o.jobs concurrent workers, printing sections in release
// order as contiguous results arrive so output and "same as" deduplication match serial runs.
func (o *options) runParallel(releases []release, run func(release) outcome, shown *sections) int {
	prog := newProgress(shown.stderr, o.showStatus)
	defer prog.stop()
	shown.stderr = prog
	results := make([]outcome, len(releases))
	ready := make([]bool, len(releases))
	var (
		mu        sync.Mutex
		nextPrint int
		done      int
	)
	updateStatus := func(running int) {
		prog.set(fmt.Sprintf("running %d release(s) (%d/%d done)", running, done, len(releases)), nil, nil)
	}
	flush := func() {
		for nextPrint < len(releases) && ready[nextPrint] {
			prog.erase()
			shown.add(results[nextPrint])
			nextPrint++
		}
	}

	sem := make(chan struct{}, min(o.jobs, len(releases)))
	var wg sync.WaitGroup
	active := 0
	for i, r := range releases {
		sem <- struct{}{}
		mu.Lock()
		active++
		updateStatus(active)
		mu.Unlock()
		wg.Add(1)
		go func(i int, r release) {
			defer wg.Done()
			defer func() { <-sem }()
			out := run(r)
			mu.Lock()
			results[i], ready[i] = out, true
			active--
			done++
			flush()
			if active > 0 {
				updateStatus(active)
			}
			mu.Unlock()
		}(i, r)
	}
	wg.Wait()
	return shown.status
}

// defaultCacheDir returns the persistent per-user cache directory for downloaded IPSW ranges,
// falling back to the system temporary directory if the user cache directory is unavailable.
func defaultCacheDir() string {
	if base, err := os.UserCacheDir(); err == nil {
		return filepath.Join(base, "ipswrun", "cache")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("ipswrun-%d", os.Getuid()))
}

// expandSystem replaces the "minimal" preset in --system values with emulator.ClosedSystem.
func expandSystem(values []string) []string {
	var out []string
	for _, v := range values {
		if v == "minimal" {
			out = append(out, emulator.ClosedSystem...)
		} else {
			out = append(out, v)
		}
	}
	return out
}

// run returns the exit status, or an error when a single guest never got to exit.
func run() (int, error) {
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: "+usage+`
       ipswrun --releases
       ipswrun --prune-cache
       ipswrun --version
<release> is the version or build of any macOS release since 11 (15.2, 24C101), latest, all (the first
and last release of each major version), a major version (15, for those of all under it, or 15.* for
every release of it), a range (15.0..15.6.1), the https URL or local path of any restore image, or
several of these separated by commas. With an iPhone or iPad --device (iPhone11,2) they are the
releases of iOS for it, with an Apple TV or HomePod (AppleTV5,3, AudioAccessory5,1, HomeAccessory17,1)
the releases of tvOS, with a Vision Pro (RealityDevice14,1) visionOS, and with an Apple Watch (Watch7,1+)
watchOS 26+.`)
		flag.PrintDefaults()
	}
	data := flag.String("data", "", "host directory to be the machine's data volume, where a device keeps what changes (/Library, /private/var, /Users and the rest a macOS release names; /private/var of iOS, tvOS, visionOS and watchOS): what the release has for a new one, and then what the guests make of it, kept for the next run; {build} and {version} in it become the release's, or 'none' for no data volume (default: a temporary one, new for each run)")
	dataBase := flag.String("data-base", "", "read-only host data volume directory layered beneath --data (or an ephemeral upper overlay) using copy-on-write; {build} and {version} in it become the release's")
	snapshotPath := flag.String("snapshot", "", "load a warm machine snapshot saved by --save-snapshot instead of cold-booting; {build} and {version} in it become the release's")
	saveSnapshotPath := flag.String("save-snapshot", "", "boot and warm daemons / kernel extensions (and optional guest), then save a reusable machine snapshot to this directory and exit; {build} and {version} in it become the release's")
	dir := flag.String("cwd", "", "initial working directory of the main guest (default /, ~/ starts at the guest home)")
	home := flag.String("home", "", "host directory the guest sees as its home, "+emulator.GuestHome+" ("+emulator.GuestHomeIOS+" on iOS, tvOS, visionOS and watchOS); {build} and {version} in it become the release's (default: a temporary one)")
	var env, system, mountValues, services, daemonValues, agentValues, onDemand, hookValues, warmKexts, warmServices, traceProcs, traceKinds, stopOnExit list
	flag.Var(&agentValues, "agent", "<service>[,<service>...]=<executable> [arguments]: another guest, started beside the first as the same user, that provides these Mach services to it; its executable may be a source file, as the first's may (repeatable)")
	flag.Var(&daemonValues, "daemon", "like --agent, for a guest that runs as root, as a daemon of the system does (repeatable)")
	flag.Var(&onDemand, "on-demand", "<service>: start the release's own daemon or agent for this Mach service when the first message arrives, as its launchd plist says to. A job label or service selects a job for RunAtLoad, KeepAlive and StartInterval triggers. A pattern names several (com.apple.cfprefsd.*), and * every one (repeatable); dirhelper, containermanagerd, notifyd, distnoted, cfprefsd, fseventsd, systemstatusd and font services are enabled by default, plus coreservicesd, diskarbitrationd, configd and cupsd on macOS (on the virtual Mac with --identity also authd, opendirectoryd, powerd, pboard, ctkd, keybagd, launchservicesd, usermanagerd, secinitd, trustd and mDNSResponder) and logd with a data volume")
	flag.Var(&services, "service", "name of a Mach service the guest provides, as a daemon does: it can check that name in, and look it up (repeatable)")
	flag.Var(&warmKexts, "warm-kext", "kernel extension to preload when creating a --save-snapshot ("+strings.Join(emulator.WarmKexts, ", ")+"; repeatable)")
	flag.Var(&warmServices, "warm-service", "Mach service whose daemon or agent is pre-launched and settled when creating a --save-snapshot (repeatable)")
	flag.Var(&mountValues, "mount", "<guest dir>=<host dir>: a host directory the guest sees, and may change, at that guest path (repeatable); {build} and {version} in the host directory become the release's")
	flag.Var(&hookValues, "hook", "<program>=<library>: a dynamic library of the host's, built for the guest's platform, that dyld loads into every program of that name (a pattern names several) before its own code runs, by DYLD_INSERT_LIBRARIES, as a Mac whose AMFI lets it does: a way for a run to change what the release's own programs do, which is then not as shipped (repeatable)")
	flag.Var(&env, "env", "KEY=VALUE added to the environment of every guest, or KEY alone taken out of it (repeatable)")
	flag.Var(&system, "system", "system-volume file, directory ending in /, or 'minimal' (feature flags, SystemVersion.plist, /usr/share/icu/, libobjc-trampolines.dylib, sandbox profiles, and system programs) that the guest may read (repeatable; default: all of it; giving any closes the rest)")
	flag.Var(&traceProcs, "trace-proc", "trace only processes whose label or basename matches this path.Match pattern (repeatable; implies tracing)")
	flag.Var(&traceKinds, "trace-kind", "trace only calls in these categories, comma-separated or repeatable ("+strings.Join(emulator.ValidTraceKinds, ", ")+"; implies tracing)")
	traceRing := flag.Int("trace-ring", 0, "keep only the last `n` trace lines in memory and emit them at exit/stop instead of streaming (implies tracing)")
	flag.Var(&stopOnExit, "stop-on-exit", "stop the run cleanly when any process whose label or basename matches this path.Match pattern exits (repeatable)")
	stopOnFrame := flag.Uint64("stop-on-frame", 0, "stop the run cleanly once the paravirtualized display has rendered at least `n` frames")
	stopOnLog := flag.String("stop-on-log", "", "stop the run cleanly when any guest stdout/stderr matches this regular expression")
	fastClock := flag.Bool("fast-clock", false, "warp the virtual clock directly to the next timer deadline whenever all guest threads are idle")
	missingServices := flag.Bool("missing-services", false, "list every Mach service lookup that launchd refused with 1102 and whether the release has a plist for it")
	offline := flag.Bool("offline", false, "refuse network requests: resolve releases from built-in tables and serve restore images only from --cache")
	planOnly := flag.Bool("plan", false, "resolve releases, backend, cache status, and snapshot readiness without downloading or running, then exit")
	jsonOut := flag.Bool("json", false, "emit structured JSON on stdout (for single/multi runs, --bisect, --releases, --plan, and errors)")
	identity := flag.Bool("identity", false, "give the machine a device's identity of its own (serial numbers, ECID, the UUIDs the kernel makes of them), which no restore image has: made up the first time in the form a real device's takes and kept in the --data directory for the next run")
	input := flag.String("input", "", "a script of what is done at the machine's keyboard and trackpad (a VirtualMac2,1's), a line each: a time in seconds since the run started, and move <x> <y>, button <left|right|middle> <down|up>, click [button], key <name|character|usage> [down|up], type <text>, still <seconds> to wait until the display has been still that long, what follows being put off by as much, screenshot <file> for a PNG of the display then, or end to end the run")
	live := flag.Int("live", 0, "a `port` of this computer's own (127.0.0.1) at which the run serves a page that shows the machine's display as it runs and takes the keyboard and the pointer over it for the machine's (a VirtualMac2,1's, with com.apple.Virtualization.AppleVirtualPlatformHIDBridge --on-demand): open http://127.0.0.1:<port>/ in a browser. For one release")
	window := flag.Bool("window", false, "give the machine's display (a VirtualMac2,1's) a window on this Mac, which shows each frame as it is ready and whose keyboard and pointer are the machine's, with com.apple.Virtualization.AppleVirtualPlatformHIDBridge named --on-demand; closing it ends the run. For one release, on a Mac with Apple silicon and the hypervisor backend")
	restoreDisk := flag.Bool("restore-disk", false, "present the restore image’s system disk to the VirtualMac2,1 storage drivers, with empty Preboot and Data volumes added when there is an identity; what the drivers write is kept in the --data directory (in memory without one), never in the image (cannot be combined with --disk or snapshots)")
	disk := flag.String("disk", "", "a raw disk image to be the machine's disk (a VirtualMac2,1's): Apple's own drivers read its partitions and its APFS containers and volumes from it, into the I/O Registry. The guests' files are not on it (see --data), and what the drivers write is written to the image")
	root := flag.Bool("root", false, "run the guest as root, as sudo does")
	device := flag.String("device", "Macmini9,1", "BuildManifest product used to pick disk images and the releases looked up; an iPhone or iPad (iPhone8,1+, iPad5,1+) runs iOS, an Apple TV or HomePod (AppleTV5,3, AudioAccessory5,1/6,1, HomeAccessory17,1/17,2) runs tvOS, a Vision Pro (RealityDevice14,1/17,1) runs visionOS, and a 64-bit Apple Watch (Watch7,1+, watchOS 26+) runs watchOS")
	cache := flag.String("cache", "", "directory that keeps downloaded image ranges and pinned libunicorn between runs (default: ipswrun/cache in the user cache directory)")
	pruneCache := flag.Bool("prune-cache", false, "remove cached restore image downloads from --cache (skipping any a running ipswrun has open), then exit")
	stream := flag.Bool("stream-compressed", false, "download a compressed disk image member front to back when it cannot be read by range")
	timeout := flag.Float64("timeout", 900, "seconds the guest may run on each release, counted from when it starts (opening the image and fetching its pages are not counted)")
	trace := flag.Bool("trace", false, "print every emulated system call")
	screenshot := flag.String("screenshot", "", "`file` to write what the guest last showed on its display to when the run ends, as a PNG (a machine with a display: --device VirtualMac2,1 on an Apple silicon Mac, once its window server has drawn); {build} and {version} in it are the release's")
	network := flag.Bool("network", false, "let the guests make TCP, UDP and ICMP connections and DNS lookups beyond the emulated machine, by sockets of this computer's: without it the machine is one with no network, and there is no way to any address but its own (127.0.0.1, ::1)")
	missing := flag.Bool("missing", false, "answer a system call or Mach trap that is not implemented with an error instead of stopping, and list them all when the guest ends")
	bisect := flag.Bool("bisect", false, "binary-search the selected releases for where the guest's output or exit status changed")
	jobs := flag.Int("jobs", 1, "releases to run at once when running several")
	cpus := flag.Int("cpus", 1, "virtual CPUs for the emulated machine (values > 1 run guest threads and processes in parallel on Hypervisor.framework or KVM)")
	reportPath := flag.String("report", "", "write a JSON summary of the run (build, cache UUID, exit code, transfer) to this file; {build} and {version} in it become the release's")
	backendFlag := flag.String("backend", "auto", "CPU execution backend: auto (Hypervisor.framework on macOS arm64 or /dev/kvm on Linux arm64 when available, else unicorn), hypervisor, kvm, or unicorn")
	listReleases := flag.Bool("releases", false, "print the releases all stands for (version, build, URL): the first and last of each major version, and the one Apple currently offers")
	showVersion := flag.Bool("version", false, "print the version, then exit")
	flag.Parse()
	usageErr := func(msg string) (int, error) {
		if *jsonOut {
			writeJSON(os.Stdout, jsonErrorResult{Error: msg, Status: 2})
			return 2, nil
		}
		fmt.Fprintf(os.Stderr, "ipswrun: %s\n", msg)
		return 2, nil
	}
	if *showVersion {
		if *jsonOut {
			writeJSON(os.Stdout, map[string]string{"version": versionString()})
			return 0, nil
		}
		fmt.Println("ipswrun " + versionString())
		return 0, nil
	}
	noData := *data == "none"
	dataDir := *data
	if noData {
		dataDir = ""
	}
	if noData && *dataBase != "" {
		return usageErr("--data=none and --data-base are one or the other")
	}
	if *identity && noData {
		return usageErr("--identity is kept with the data volume, which --data=none leaves out")
	}
	if *restoreDisk && *disk != "" {
		return usageErr("--restore-disk and --disk use the same disk slot")
	}
	if *restoreDisk && (*snapshotPath != "" || *saveSnapshotPath != "") {
		return usageErr("--restore-disk cannot be used with snapshots")
	}
	if *snapshotPath != "" && *saveSnapshotPath != "" {
		return usageErr("--snapshot and --save-snapshot are one or the other")
	}
	if *offline && *network {
		return usageErr("--offline and --network are one or the other")
	}
	var expandedKexts []string
	for _, item := range warmKexts {
		for _, k := range strings.Split(item, ",") {
			if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
				if !slices.Contains(emulator.WarmKexts, k) {
					return usageErr(fmt.Sprintf("unknown --warm-kext %q (supported: %s)", k, strings.Join(emulator.WarmKexts, ", ")))
				}
				expandedKexts = append(expandedKexts, k)
			}
		}
	}
	if (len(expandedKexts) > 0 || len(warmServices) > 0) && *saveSnapshotPath == "" {
		return usageErr("--warm-kext and --warm-service require --save-snapshot")
	}
	system = expandSystem(system)
	defaultCache := *cache == ""
	if defaultCache {
		*cache = defaultCacheDir()
	}

	known := parseMacOS(macosText)
	current := func() ([]release, error) { return fetchCurrent(*device) }
	index := func() ([]release, error) { return fetchIndex(*device) }
	guestOS := osOf(*device)
	if guestOS != "" {
		if err := checkDevice(*device); err != nil {
			return usageErr(err.Error())
		}
		switch guestOS {
		case iOS:
			known = parseByDevice(iosText, *device)
			index = func() ([]release, error) {
				every, err := fetchIndex(*device)
				return filter(every, func(r release) bool { return supportedIOS(r.Version) }), err
			}
		case tvOS:
			known = parseByDevice(tvosText, *device)
			index = func() ([]release, error) {
				every, err := fetchIndex(*device)
				return filter(every, func(r release) bool { return supportedIOS(r.Version) }), err
			}
		case visionOS:
			known = parseByDevice(visionosText, *device)
		case watchOS:
			known = parseByDevice(watchosText, *device)
		}
	}
	if *offline {
		current = func() ([]release, error) {
			return nil, fmt.Errorf("%w: skipped Apple's release feed", rangefs.ErrOfflineMiss)
		}
		index = func() ([]release, error) {
			return nil, fmt.Errorf("%w: cannot query remote release index", rangefs.ErrOfflineMiss)
		}
	}
	if *listReleases {
		base := known
		if len(base) == 0 {
			if every, err := index(); err == nil && offApple(every) == nil {
				base = every
			}
		}
		offered, err := current()
		feedNote(err)
		list := withCurrent(sampled(base), offered)
		if *jsonOut {
			entries := make([]jsonReleaseEntry, 0, len(list))
			for _, r := range list {
				entries = append(entries, jsonReleaseEntry{Version: r.Version, Build: r.Build, URL: r.URL, Compressed: r.compressed()})
			}
			writeJSON(os.Stdout, entries)
			return 0, nil
		}
		for _, r := range list {
			fmt.Printf("%s\t%s\t%s\n", r.Version, r.Build, r.URL)
		}
		return 0, nil
	}
	if *pruneCache {
		removed, inUse, freed, err := rangefs.PruneCache(*cache)
		if err != nil {
			return 0, err
		}
		if *jsonOut {
			writeJSON(os.Stdout, map[string]any{"removed": removed, "in_use": inUse, "freed_bytes": freed, "cache_dir": *cache})
			return 0, nil
		}
		fmt.Printf("removed %d cached image(s) (%.1f MB) from %s\n", removed, float64(freed)/1e6, *cache)
		if inUse > 0 {
			fmt.Printf("left %d image(s) in use by a running ipswrun\n", inUse)
		}
		return 0, nil
	}
	backend, err := emulator.ParseBackend(*backendFlag)
	if err != nil {
		if *jsonOut {
			return usageErr(fmt.Sprintf("--backend: %v", err))
		}
		fmt.Fprintf(os.Stderr, "ipswrun: --backend: %v\nusage: %s (--help lists the flags)\n", err, usage)
		return 2, nil
	}
	// Nothing is fetched for a command line that cannot run.
	if flag.NArg() == 0 {
		if *jsonOut {
			return usageErr("expected a release and a guest executable")
		}
		flag.Usage()
		return 2, nil
	}
	var releases []release
	var mounts []emulator.Mount
	var hooks []emulator.Hook
	var daemons []emulator.Guest
	var note error
	traceFilter := emulator.TraceConfig{
		Procs: expandCSV(traceProcs),
		Kinds: expandCSV(traceKinds),
		Ring:  *traceRing,
	}
	stopConds := emulator.StopConditions{
		OnExit:  expandCSV(stopOnExit),
		OnFrame: *stopOnFrame,
		OnLog:   *stopOnLog,
	}
	if *jobs < 1 {
		err = fmt.Errorf("--jobs must be at least 1, got %d", *jobs)
	}
	if err == nil && *cpus < 1 {
		err = fmt.Errorf("--cpus must be at least 1, got %d", *cpus)
	}
	if err == nil {
		err = emulator.CheckTraceConfig(traceFilter)
	}
	if err == nil {
		err = emulator.CheckStopConditions(stopConds)
	}
	if err == nil {
		releases, note, err = checkArgs(known, parseByDevice(macosBetasText, *device), flag.Args(), *saveSnapshotPath == "" && !*planOnly, current, index)
	}
	if err == nil {
		feedNote(note)
		if *bisect && len(releases) < 2 {
			err = fmt.Errorf("--bisect needs at least 2 releases, got %d", len(releases))
		}
		if err == nil {
			err = cmp.Or(
				checkPerRelease(len(releases), "home", *home),
				checkPerRelease(len(releases), "data", dataDir),
				checkPerRelease(len(releases), "data-base", *dataBase),
				checkPerRelease(len(releases), "snapshot", *snapshotPath),
				checkPerRelease(len(releases), "save-snapshot", *saveSnapshotPath),
				checkPerRelease(len(releases), "report", *reportPath),
			)
		}
		if err == nil {
			mounts, err = parseMounts(len(releases), mountValues, emulator.HomeOf(platformOf(guestOS)))
		}
		if err == nil {
			hooks, err = parseHooks(hookValues)
		}
		if err == nil {
			daemons, err = parseDaemons("agent", agentValues)
		}
		if err == nil {
			var more []emulator.Guest
			more, err = parseDaemons("daemon", daemonValues)
			daemons = append(daemons, more...)
		}
	}
	if errors.Is(err, errSource) {
		return 0, err
	}
	if err != nil {
		if *jsonOut {
			return usageErr(err.Error())
		}
		fmt.Fprintf(os.Stderr, "ipswrun: %v\nusage: %s (--help lists the flags)\n", err, usage)
		return 2, nil
	}
	for i := range releases {
		releases[i].OS = guestOS
	}
	if *planOnly {
		resolvedBackend, berr := emulator.ResolveBackend(backend)
		if berr == nil {
			backend = resolvedBackend
		}
		plan := buildPlan(*device, backend, *cpus, *cache, *snapshotPath, *offline, *stream, releases)
		printPlan(os.Stdout, plan, *jsonOut)
		return 0, nil
	}
	var guest string
	if flag.NArg() >= 2 {
		if guest, err = compile(flag.Arg(1), guestOS); err != nil {
			return 0, err
		}
	}
	for i := range daemons {
		if daemons[i].Executable, err = compile(daemons[i].Executable, guestOS); err != nil {
			return 0, err
		}
	}
	// The status line is for someone watching a terminal: never when stderr is redirected, and
	// not under --trace (or --json), which writes there throughout.
	showStatus := !*trace && !traceFilter.Active() && !*jsonOut && term.IsTerminal(int(os.Stderr.Fd()))

	if backend, err = emulator.ResolveBackend(backend); err != nil {
		return 0, err
	}
	if *cpus > 1 && backend == emulator.BackendUnicorn {
		return 0, fmt.Errorf("--cpus %d requires the hypervisor or kvm backend (unicorn runs on a single CPU)", *cpus)
	}
	if defaultCache {
		if err := os.MkdirAll(*cache, 0o700); err != nil {
			return 0, err
		}
	}
	var unicorn string
	if backend == emulator.BackendUnicorn {
		if *offline {
			unicorn, err = emulator.CachedUnicorn(*cache)
		} else {
			status := newProgress(os.Stderr, showStatus)
			status.set("preparing libunicorn", nil, nil)
			unicorn, err = emulator.EnsureUnicorn(*cache)
			status.stop()
		}
		if err != nil {
			return 0, err
		}
	}
	var guestArgs []string
	if flag.NArg() > 2 {
		guestArgs = flag.Args()[2:]
	}
	liveAt := ""
	if *live != 0 {
		liveAt = fmt.Sprintf("127.0.0.1:%d", *live)
	}
	o := &options{runOptions: runOptions{Backend: backend, CPUs: *cpus, Unicorn: unicorn, Cache: *cache, Device: *device, Home: *home, Dir: *dir, Data: dataDir, DataBase: *dataBase, Snapshot: *snapshotPath, SaveSnapshot: *saveSnapshotPath, WarmKexts: expandedKexts, WarmServices: warmServices, NoData: noData, Report: *reportPath, Guest: guest, Args: guestArgs,
		Env: env, System: system, Mounts: mounts, Hooks: hooks, Services: services, Daemons: daemons, Stream: *stream, Trace: *trace, TraceFilter: traceFilter, Missing: *missing, MissingServices: *missingServices, Offline: *offline, FastClock: *fastClock, Stop: stopConds, Screenshot: *screenshot, Network: *network, OnDemand: onDemand, Root: *root, Identity: *identity, Disk: *disk, RestoreDisk: *restoreDisk, Input: *input, Live: liveAt, Window: *window, Timeout: *timeout},
		bisect: *bisect, jobs: *jobs, showStatus: showStatus, jsonOut: *jsonOut}
	code, runErr := o.runAll(releases)
	return code, runErr
}

func main() {
	if os.Getenv(workerEnv) == "1" {
		os.Exit(runWorker())
	}
	dieOnSignal()
	dumpOnSignal(os.Stderr)
	if wantsWindow(os.Args[1:]) {
		// A window's is the program's first thread, so the run has another, and ends the
		// program when it is done.
		err := emulator.WindowLoop(func() { finish(run()) })
		fmt.Fprintf(os.Stderr, "ipswrun: --window: %v\n", err)
		os.Exit(70)
	}
	finish(run())
}

// wantsWindow says whether the run is asked to have a window, before its flags are read: the
// flag is among the arguments, ahead of any "--". A guest's own argument of that name is
// taken for it too, which costs the run nothing but its first thread.
func wantsWindow(args []string) bool {
	for _, arg := range args {
		switch arg {
		case "--":
			return false
		case "-window", "--window", "-window=true", "--window=true":
			return true
		}
	}
	return false
}

// finish ends the program as the run ended.
func finish(code int, err error) {
	removeTemps()
	if err != nil {
		if f := flag.Lookup("json"); f != nil && f.Value.String() == "true" {
			writeJSON(os.Stdout, jsonErrorResult{Error: err.Error(), Stop: stopSummaryOf(err, 0, false), Status: 70})
			os.Exit(70)
		}
		fmt.Fprintf(os.Stderr, "ipswrun: %v\n", err)
		os.Exit(70)
	}
	os.Exit(code)
}

// saveScreenshot writes what a machine's display last showed to a file as a PNG, and says what
// it could not do.
func saveScreenshot(machine *emulator.Machine, path string) string {
	shown, frames, err := machine.Screen()
	switch {
	case err != nil:
		return fmt.Sprintf("ipswrun: --screenshot: %v\n", err)
	case shown == nil:
		return fmt.Sprintf("ipswrun: --screenshot: the guest showed nothing on a display (%d frames)\n", frames)
	}
	var data bytes.Buffer
	if err := png.Encode(&data, shown); err != nil {
		return fmt.Sprintf("ipswrun: --screenshot: %v\n", err)
	}
	if err := os.WriteFile(path, data.Bytes(), 0o644); err != nil {
		return fmt.Sprintf("ipswrun: --screenshot: %v\n", err)
	}
	return ""
}
