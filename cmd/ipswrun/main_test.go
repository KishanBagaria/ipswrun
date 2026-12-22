package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/emulator"
	"github.com/KishanBagaria/ipswrun/rangefs"
	"github.com/KishanBagaria/ipswrun/releases"
)

// The test binary is ipswrun itself when asked to be, so that exit statuses and what reaches
// stderr are those of the command.
func TestMain(m *testing.M) {
	if os.Getenv("IPSWRUN_TEST_AS_COMMAND") == "1" || os.Getenv(workerEnv) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// command runs ipswrun with --cache pointed at an empty directory (unless the caller already
// passed --cache), and reports the exit status, stderr and whether anything was put in that directory.
func command(t *testing.T, args ...string) (status int, stderr string, fetched bool) {
	t.Helper()
	dir := t.TempDir()
	hasCache := false
	for _, a := range args {
		if a == "--cache" || a == "-cache" || strings.HasPrefix(a, "--cache=") || strings.HasPrefix(a, "-cache=") {
			hasCache = true
			break
		}
	}
	full := args
	if !hasCache {
		full = append([]string{"--cache", dir}, args...)
	}
	cmd := exec.Command(os.Args[0], full...)
	cmd.Env = append(os.Environ(), "IPSWRUN_TEST_AS_COMMAND=1")
	var out bytes.Buffer
	cmd.Stderr = &out
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	return cmd.ProcessState.ExitCode(), out.String(), len(entries) > 0
}

func TestArgumentsAreCheckedBeforeAnythingIsFetched(t *testing.T) {
	guest := filepath.Join(t.TempDir(), "guest")
	if err := os.WriteFile(guest, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	const url = "https://example.invalid/UniversalMac_Restore.ipsw"
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"nothing":             {nil, "usage: ipswrun"},
		"one argument":        {[]string{url}, "expected a release and a guest executable, got 1 argument(s)"},
		"plain http":          {[]string{"http://example.invalid/x.ipsw", guest}, `must be an https:// URL, not "http://example.invalid/x.ipsw"`},
		"missing local image": {[]string{"./x.ipsw", guest}, "restore image: stat ./x.ipsw: no such file or directory"},
		"local image is dir":  {[]string{filepath.Dir(guest), guest}, "is a directory"},
		"bad jobs":            {[]string{"--jobs", "0", url, guest}, "--jobs must be at least 1"},
		"bad cpus":            {[]string{"--cpus", "0", url, guest}, "--cpus must be at least 1"},
		"bisect one release":  {[]string{"--bisect", "15.0", guest}, "--bisect needs at least 2 releases"},
		"reversed range":      {[]string{"15.6.1..15.0", guest}, "15.6.1 is after 15.0"},
		"shared home":         {[]string{"--home", "out", "15.0,24G90", guest}, "--home out would be shared by 2 releases; put {build} or {version} in it, as in --home 'out-{build}'"},
		"shared mount":        {[]string{"--mount", "/var/db=out", "15.0,24G90", guest}, "as in --mount '/var/db=out-{build}'"},
		"mount no host":       {[]string{"--mount", "/var/db", url, guest}, "--mount /var/db is not <guest dir>=<host dir>"},
		"mount on home":       {[]string{"--mount", "/Users/emu=out", url, guest}, "--mount: a mount at /Users/emu: that is the guest's home"},
		"shared report":       {[]string{"--report", "r.json", "11.0.1,11.6,12.6", guest}, "as in --report 'r-{build}.json'"},
		"missing guest":       {[]string{url, guest + "-typo"}, "guest executable: stat " + guest + "-typo: no such file or directory"},
		"guest is dir":        {[]string{url, filepath.Dir(guest)}, "is a directory"},
		"identity no data":    {[]string{"--identity", "--data=none", url, guest}, "--identity is kept with the data volume, which --data=none leaves out"},
		"no-data and data-base": {
			[]string{"--data=none", "--data-base", "base", url, guest},
			"--data=none and --data-base are one or the other",
		},
		"two disks":                  {[]string{"--restore-disk", "--disk", "image", url, guest}, "--restore-disk and --disk"},
		"restore disk with snapshot": {[]string{"--restore-disk", "--snapshot", "s", url, guest}, "--restore-disk cannot be used with snapshots"},
		"restore disk with save":     {[]string{"--restore-disk", "--save-snapshot", "s", url}, "--restore-disk cannot be used with snapshots"},
		"snapshot and save-snapshot": {
			[]string{"--snapshot", "s1", "--save-snapshot", "s2", url, guest},
			"--snapshot and --save-snapshot are one or the other",
		},
		"bad warm-kext": {
			[]string{"--save-snapshot", "s", "--warm-kext", "bogus", url},
			`unknown --warm-kext "bogus"`,
		},
		"warm-kext without save-snapshot": {
			[]string{"--warm-kext", "iosurface", url, guest},
			"--warm-kext and --warm-service require --save-snapshot",
		},
		"warm-service without save-snapshot": {
			[]string{"--warm-service", "com.apple.example", url, guest},
			"--warm-kext and --warm-service require --save-snapshot",
		},
		"shared data-base": {
			[]string{"--data-base", "base", "15.0,24G90", guest},
			"--data-base base would be shared by 2 releases",
		},
		"shared snapshot": {
			[]string{"--snapshot", "snap", "15.0,24G90", guest},
			"--snapshot snap would be shared by 2 releases",
		},
		"shared save-snapshot": {
			[]string{"--save-snapshot", "snap", "15.0,24G90"},
			"--save-snapshot snap would be shared by 2 releases",
		},
		"save-snapshot one arg": {
			[]string{"--save-snapshot", "out", "./nonexistent.ipsw"},
			"restore image: stat ./nonexistent.ipsw: no such file or directory",
		},
	} {
		status, stderr, fetched := command(t, c.args...)
		if status != 2 || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: exit %d, stderr %q; want exit 2 and %q", name, status, stderr, c.want)
		}
		if fetched {
			t.Errorf("%s: libunicorn was fetched for a command line that cannot run", name)
		}
		if name != "nothing" && strings.Contains(stderr, "-stream-compressed") {
			t.Errorf("%s: the reason is buried under the flag list:\n%s", name, stderr)
		}
	}
}

func TestCompilerBySuffix(t *testing.T) {
	for path, want := range map[string]string{
		"guest": "", "bin/guest.o": "", "system:/usr/share/x.c": "",
		"guest.c": "clang", "dir.d/guest.m": "clang", "guest.swift": "swiftc",
	} {
		if got := append(compiler(path, ""), "")[0]; got != want {
			t.Errorf("compiler(%q) runs %q, want %q", path, got, want)
		}
	}
}

func TestCompilerForIOS(t *testing.T) {
	for path, want := range map[string][]string{
		"guest.c":     {"--sdk", "iphoneos", "clang", "-arch", "arm64", "-mios-version-min=14.0", "-Wl,-no_fixup_chains"},
		"guest.swift": {"--sdk", "iphoneos", "swiftc", "-target", "arm64-apple-ios14.0", "-O", "-Xlinker", "-no_fixup_chains"},
	} {
		if got := compiler(path, releases.IOS); !slices.Equal(got, want) {
			t.Errorf("compiler(%q, iOS) = %q, want %q", path, got, want)
		}
	}
	if got := compiler("guest.c", ""); slices.Contains(got, "iphoneos") {
		t.Errorf("a macOS guest is built against the iOS SDK: %q", got)
	}
}

func TestCompilerForTVOS(t *testing.T) {
	for path, want := range map[string][]string{
		"guest.c":     {"--sdk", "appletvos", "clang", "-arch", "arm64", "-mtvos-version-min=14.0", "-Wl,-no_fixup_chains"},
		"guest.swift": {"--sdk", "appletvos", "swiftc", "-target", "arm64-apple-tvos14.0", "-O", "-Xlinker", "-no_fixup_chains"},
	} {
		if got := compiler(path, releases.TVOS); !slices.Equal(got, want) {
			t.Errorf("compiler(%q, tvOS) = %q, want %q", path, got, want)
		}
	}
}

func TestCompilerForWatchOSAndVisionOS(t *testing.T) {
	for _, tc := range []struct {
		system, path string
		want         []string
	}{
		{releases.WatchOS, "guest.c", []string{"--sdk", "watchos", "clang", "-arch", "arm64", "-mwatchos-version-min=26.0", "-Wl,-no_fixup_chains"}},
		{releases.WatchOS, "guest.swift", []string{"--sdk", "watchos", "swiftc", "-target", "arm64-apple-watchos26.0", "-O", "-Xlinker", "-no_fixup_chains"}},
		{releases.VisionOS, "guest.c", []string{"--sdk", "xros", "clang", "-arch", "arm64", "-target", "arm64-apple-xros1.0", "-Wl,-no_fixup_chains"}},
		{releases.VisionOS, "guest.swift", []string{"--sdk", "xros", "swiftc", "-target", "arm64-apple-xros1.0", "-O", "-Xlinker", "-no_fixup_chains"}},
	} {
		if got := compiler(tc.path, tc.system); !slices.Equal(got, tc.want) {
			t.Errorf("compiler(%q, %s) = %q, want %q", tc.path, tc.system, got, tc.want)
		}
	}
}

func TestSection(t *testing.T) {
	first := outcome{name: "macOS 11.0.1 (20B29)", stdout: "zlib 1.2.11"}
	for want, c := range map[string]struct {
		out  outcome
		same *outcome
	}{
		"==> macOS 11.0.1 (20B29)\nzlib 1.2.11\n":                 {first, nil},
		"==> macOS 11.6 (20G165): same as macOS 11.0.1 (20B29)\n": {outcome{name: "macOS 11.6 (20G165)", stdout: "zlib 1.2.11"}, &first},
		"==> macOS 15.0 (24A335)\nzlib 1.2.12\n":                  {outcome{name: "macOS 15.0 (24A335)", stdout: "zlib 1.2.12\n"}, &first},
		"==> macOS 15.0 (24A335), exit 3\nzlib 1.2.11\n":          {outcome{name: "macOS 15.0 (24A335)", stdout: "zlib 1.2.11", code: 3}, &first},
		"==> macOS 15.0 (24A335): failed\nzlib 1.2.11\n":          {outcome{name: "macOS 15.0 (24A335)", stdout: "zlib 1.2.11", err: errors.New("stopped")}, &first},
		"==> macOS 15.0 (24A335)\n":                               {outcome{name: "macOS 15.0 (24A335)"}, &first},
	} {
		if got := section(c.out, c.same); got != want {
			t.Errorf("section %q, want %q", got, want)
		}
	}
}

func TestExpandSystem(t *testing.T) {
	if got := expandSystem(nil); len(got) != 0 {
		t.Fatalf("expandSystem(nil) = %q, want empty", got)
	}
	got := expandSystem([]string{"minimal", "/usr/share/zoneinfo/"})
	want := append(slices.Clone(emulator.ClosedSystem), "/usr/share/zoneinfo/")
	if !slices.Equal(got, want) {
		t.Fatalf("expandSystem = %q, want %q", got, want)
	}
}

func TestFix(t *testing.T) {
	compressed := fmt.Errorf("fs volume x.dmg: %w", fmt.Errorf("x.dmg is a compressed ZIP member (1 bytes) and %w", rangefs.ErrCompressedMember))
	for name, c := range map[string]struct {
		err    error
		stream bool
		want   string
	}{
		"status":        {&rangefs.StatusError{URL: "https://x", Status: "403 Forbidden"}, false, "ipswrun --releases"},
		"compressed":    {&emulator.StopError{Message: "no cache", Kind: emulator.StopNoCache, Cause: errors.Join(compressed)}, false, "--stream-compressed"},
		"streaming on":  {&emulator.StopError{Message: "no cache", Kind: emulator.StopNoCache, Cause: errors.Join(compressed)}, true, ""},
		"timeout":       {&emulator.StopError{Message: "timed out at 0x1", Kind: emulator.StopTimeout}, false, "larger --timeout (it was 900 seconds)"},
		"unimplemented": {fmt.Errorf("%w\n  backtrace", &emulator.StopError{Message: "unimplemented syscall 2 fork()", Kind: emulator.StopUnimplemented}), false, "retrying will not help"},
		"other stop":    {&emulator.StopError{Message: "guest raised signal 6"}, false, ""},
		"other error":   {errors.New("server does not advertise byte ranges"), false, ""},
	} {
		got := fix(c.err, 900, c.stream)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) || (got != "" && !strings.HasPrefix(got, "fix: ")) {
			t.Errorf("%s: fix %q, want one containing %q", name, got, c.want)
		}
	}
}

func TestProgressOnlyOnATerminal(t *testing.T) {
	var piped bytes.Buffer
	p := newProgress(&piped, false)
	p.set("macOS 15.6.1 (24G90)", func() (int64, int64) { return 3, 42e6 }, nil)
	time.Sleep(700 * time.Millisecond)
	fmt.Fprint(p, "note: one\n")
	p.stop()
	if piped.String() != "note: one\n" {
		t.Errorf("a redirected stderr got %q", piped.String())
	}

	out := &locked{}
	p = newProgress(out, true)
	p.set("macOS 15.6.1 (24G90)", func() (int64, int64) { return 3, 42e6 }, nil)
	time.Sleep(700 * time.Millisecond)
	fmt.Fprint(p, "note: one\n")
	p.stop()
	p.stop() // a second stop does nothing
	got := out.String()
	if !strings.Contains(got, "ipswrun: macOS 15.6.1 (24G90), 42 MB fetched, 0s") {
		t.Errorf("no status line in %q", got)
	}
	// The line is erased before anything else is written, and nothing is left of it at the end.
	if !strings.Contains(got, "\r\x1b[Knote: one\n") || !strings.HasSuffix(got, "note: one\n") {
		t.Errorf("the status line was not cleared around other output: %q", got)
	}

	// Streaming progress replaces "MB fetched" while total > 0 and reverts once done.
	p = newProgress(&bytes.Buffer{}, false)
	var streaming atomic.Bool
	streaming.Store(true)
	p.set("macOS 14.7 (23H124)", func() (int64, int64) { return 3, 42e6 }, func() (int64, int64) {
		if streaming.Load() {
			return 1240e6, 4100e6
		}
		return 0, 0
	})
	if line := p.line(); !strings.Contains(line, "streaming 1240/4100 MB (30%)") {
		t.Errorf("streaming line = %q", line)
	}
	streaming.Store(false)
	if line := p.line(); !strings.Contains(line, "42 MB fetched") {
		t.Errorf("post-stream line = %q", line)
	}
}

func TestPruneCacheFlag(t *testing.T) {
	cacheDir := t.TempDir()
	cached := filepath.Join(cacheDir, "0123456789abcdef")
	if err := os.MkdirAll(cached, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cached, "data"), make([]byte, 8192), 0o644); err != nil {
		t.Fatal(err)
	}
	headFile := filepath.Join(cacheDir, "head-0123456789abcdef")
	if err := os.WriteFile(headFile, []byte("12345\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	keptFile := filepath.Join(cacheDir, "kept-0123456789abcdef")
	if err := os.WriteFile(keptFile, []byte("a reading"), 0o644); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(cacheDir, "keep.txt")
	if err := os.WriteFile(keep, []byte("stay"), 0o644); err != nil {
		t.Fatal(err)
	}
	unicornDir := filepath.Join(cacheDir, "unicorn", "2.1.4")
	if err := os.MkdirAll(unicornDir, 0o755); err != nil {
		t.Fatal(err)
	}
	unicornLib := filepath.Join(unicornDir, "libunicorn")
	if err := os.WriteFile(unicornLib, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}

	status, stderr, fetched := command(t, "--cache", cacheDir, "--prune-cache")
	if status != 0 || fetched {
		t.Fatalf("status=%d fetched=%v stderr=%q", status, fetched, stderr)
	}
	if _, err := os.Stat(cached); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cached release dir still exists: %v", err)
	}
	if _, err := os.Stat(headFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("head file still exists: %v", err)
	}
	if _, err := os.Stat(keptFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("kept reading still exists: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("unrelated file was deleted: %v", err)
	}
	if _, err := os.Stat(unicornLib); err != nil {
		t.Fatalf("cached libunicorn was deleted: %v", err)
	}
}

// locked is a buffer the status goroutine and the test may both touch; progress serialises its
// own writes, the test reads only after stop.
type locked struct{ bytes.Buffer }

func TestBisectReleases(t *testing.T) {
	makeReleases := func(n int) []release {
		out := make([]release, n)
		for i := range out {
			out[i] = release{Version: fmt.Sprintf("15.%d", i), Build: fmt.Sprintf("24A%02d", i), URL: fmt.Sprintf("https://example.invalid/%d.ipsw", i)}
		}
		return out
	}

	// Finds exact transition in 16 releases using O(log N) runs.
	rels := makeReleases(16)
	var runs int
	var stdout, stderr bytes.Buffer
	status := bisectReleases(rels, func(r release, _ string) outcome {
		runs++
		idx := slices.IndexFunc(rels, func(x release) bool { return x.Build == r.Build })
		if idx < 11 {
			return outcome{name: r.Name(), stdout: "old\n", code: 0}
		}
		return outcome{name: r.Name(), stdout: "new\n", code: 0}
	}, &stdout, &stderr)
	if status != 0 {
		t.Fatalf("bisect status = %d, want 0; out=%q err=%q", status, stdout.String(), stderr.String())
	}
	if runs > 7 {
		t.Errorf("bisect took %d runs on 16 releases, want <= 7", runs)
	}
	wantSummary := "bisect: changed between macOS 15.10 (24A10) and macOS 15.11 (24A11)"
	if !strings.Contains(stdout.String(), wantSummary) {
		t.Errorf("bisect output %q does not contain %q", stdout.String(), wantSummary)
	}

	// No change between endpoints stops after 2 runs and exits 1.
	stdout.Reset()
	stderr.Reset()
	runs = 0
	status = bisectReleases(rels, func(r release, _ string) outcome {
		runs++
		return outcome{name: r.Name(), stdout: "same\n", code: 0}
	}, &stdout, &stderr)
	if status != 1 || runs != 2 || !strings.Contains(stdout.String(), "bisect: no change between") {
		t.Errorf("no-change bisect: status=%d runs=%d out=%q", status, runs, stdout.String())
	}

	// Intermediate failure skips the failing build and still narrows around it.
	stdout.Reset()
	stderr.Reset()
	status = bisectReleases(rels[:6], func(r release, _ string) outcome {
		idx := slices.IndexFunc(rels[:6], func(x release) bool { return x.Build == r.Build })
		if idx == 2 {
			return outcome{name: r.Name(), err: errors.New("boom")}
		}
		if idx < 3 {
			return outcome{name: r.Name(), stdout: "old\n"}
		}
		return outcome{name: r.Name(), stdout: "new\n"}
	}, &stdout, &stderr)
	if status != 70 || !strings.Contains(stdout.String(), "bisect: narrowed to macOS 15.1 (24A01) .. macOS 15.3 (24A03); 1 release(s) between them failed") {
		t.Errorf("intermediate-failure bisect: status=%d out=%q err=%q", status, stdout.String(), stderr.String())
	}
}

func TestRunParallelOrdersOutputAndRunsConcurrently(t *testing.T) {
	rels := []release{
		{Version: "11.0.1", Build: "20B29", URL: "https://example.invalid/0"},
		{Version: "11.6", Build: "20G165", URL: "https://example.invalid/1"},
		{Version: "15.0", Build: "24A335", URL: "https://example.invalid/2"},
		{Version: "15.6.1", Build: "24G90", URL: "https://example.invalid/3"},
	}
	var active, peak atomic.Int32
	var stdout, stderr bytes.Buffer
	o := &options{jobs: 3}
	status := o.runParallel(rels, func(r release) outcome {
		cur := active.Add(1)
		for {
			old := peak.Load()
			if cur <= old || peak.CompareAndSwap(old, cur) {
				break
			}
		}
		defer active.Add(-1)
		// Reverse delays so later releases finish before earlier ones.
		idx := slices.IndexFunc(rels, func(x release) bool { return x.Build == r.Build })
		time.Sleep(time.Duration(4-idx) * 25 * time.Millisecond)
		if idx < 2 {
			return outcome{name: r.Name(), stdout: "v1\n", code: 0}
		}
		return outcome{name: r.Name(), stdout: "v2\n", code: 0}
	}, &sections{stdout: &stdout, stderr: &stderr})
	if status != 0 {
		t.Fatalf("runParallel status = %d, stderr = %q", status, stderr.String())
	}
	if peak.Load() < 2 {
		t.Errorf("peak concurrency = %d, want >= 2", peak.Load())
	}
	want := "==> macOS 11.0.1 (20B29)\nv1\n" +
		"==> macOS 11.6 (20G165): same as macOS 11.0.1 (20B29)\n" +
		"==> macOS 15.0 (24A335)\nv2\n" +
		"==> macOS 15.6.1 (24G90): same as macOS 15.0 (24A335)\n"
	if stdout.String() != want {
		t.Errorf("runParallel stdout:\n%s\nwant:\n%s", stdout.String(), want)
	}
}

func TestWorkerSubprocessProtocol(t *testing.T) {
	o := &options{runOptions: runOptions{Device: "Macmini9,1", Timeout: 10}}
	missing := filepath.Join(t.TempDir(), "does-not-exist.ipsw")
	out := o.runWorkerProcess(release{URL: missing})
	if out.err == nil || !strings.Contains(out.err.Error(), "no such file or directory") {
		t.Fatalf("worker subprocess returned out=%+v, want missing file error", out)
	}
}

func TestVersionFlag(t *testing.T) {
	cmd := exec.Command(os.Args[0], "--version")
	cmd.Env = append(os.Environ(), "IPSWRUN_TEST_AS_COMMAND=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--version failed: %v (%s)", err, out)
	}
	if !strings.HasPrefix(string(out), "ipswrun ") {
		t.Errorf("--version output = %q, want prefix %q", string(out), "ipswrun ")
	}
}

// A run wants a window where its own flags ask for one, not where the guest's arguments do.
func TestWantsWindow(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"--window", "27.2.1", "system:/bin/ls"}, true},
		{[]string{"-window=true", "27.2.1"}, true},
		{[]string{"27.2.1", "system:/bin/ls"}, false},
		{[]string{"27.2.1", "--", "system:/bin/echo", "--window"}, false},
	} {
		if got := wantsWindow(c.args); got != c.want {
			t.Errorf("%v: %v", c.args, got)
		}
	}
}
