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
	// streaming them to stderr during execution; Machine.TraceTail returns them when the run ends.
	Ring int `json:"ring,omitempty"`
	// Out is where streaming trace lines are written (os.Stderr if nil).
	Out io.Writer `json:"-"`
}

// Active reports whether any trace filter or ring buffer is configured.
func (tc TraceConfig) Active() bool {
	return len(tc.Procs) > 0 || len(tc.Kinds) > 0 || tc.Ring > 0
}

// checkPatterns validates the path.Match patterns given to a flag.
func checkPatterns(flag string, pats []string) error {
	for _, pat := range pats {
		if pat == "" {
			return fmt.Errorf("empty --%s pattern", flag)
		}
		if _, err := pathpkg.Match(pat, ""); err != nil {
			return fmt.Errorf("invalid --%s pattern %q: %w", flag, pat, err)
		}
	}
	return nil
}

// matchProcess reports which of a process's label and executable basename matches one of pats.
func matchProcess(pats []string, label, execPath string) (string, bool) {
	base := pathpkg.Base(execPath)
	for _, pat := range pats {
		if ok, _ := pathpkg.Match(pat, label); ok {
			return label, true
		}
		if base != "" && base != label {
			if ok, _ := pathpkg.Match(pat, base); ok {
				return base, true
			}
		}
	}
	return "", false
}

// CheckTraceConfig validates patterns and category names in tc.
func CheckTraceConfig(tc TraceConfig) error {
	if err := checkPatterns("trace-proc", tc.Procs); err != nil {
		return err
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

// traceState holds runtime filtering and ring-buffer state on Machine; nil when nothing is traced.
type traceState struct {
	procs   []string
	matched map[procKey]bool // matchesProc's answers, so a process is not matched on every call
	kinds   map[string]bool  // "io" is kept as files, net and iokit
	ring    []string
	pos     int
	full    bool
	out     io.Writer
}

type procKey struct{ label, path string }

func newTraceState(traceAll bool, tc TraceConfig) *traceState {
	if !traceAll && !tc.Active() {
		return nil
	}
	ts := &traceState{procs: slices.Clone(tc.Procs), matched: map[procKey]bool{}, out: tc.Out}
	if ts.out == nil {
		ts.out = os.Stderr
	}
	if len(tc.Kinds) > 0 {
		ts.kinds = make(map[string]bool, len(tc.Kinds))
		for _, k := range tc.Kinds {
			switch k = strings.ToLower(strings.TrimSpace(k)); k {
			case "":
			case "io":
				ts.kinds["files"], ts.kinds["net"], ts.kinds["iokit"] = true, true, true
			default:
				ts.kinds[k] = true
			}
		}
	}
	if tc.Ring > 0 {
		ts.ring = make([]string, tc.Ring)
	}
	return ts
}

func (ts *traceState) matchesProc(label, execPath string) bool {
	if len(ts.procs) == 0 {
		return true
	}
	key := procKey{label, execPath}
	ok, seen := ts.matched[key]
	if !seen {
		_, ok = matchProcess(ts.procs, label, execPath)
		ts.matched[key] = ok
	}
	return ok
}

// allowsAnyKind reports whether lines of any of kinds are traced (every line is when no kinds are given).
func (ts *traceState) allowsAnyKind(kinds ...string) bool {
	if len(ts.kinds) == 0 || len(kinds) == 0 {
		return true
	}
	return slices.ContainsFunc(kinds, func(k string) bool { return ts.kinds[k] })
}

func (ts *traceState) matchesLine(raw string) bool {
	if len(ts.kinds) == 0 {
		return true
	}
	tok := traceToken(raw)
	for k := range ts.kinds {
		if kindMatches(raw, tok, k) {
			return true
		}
	}
	return false
}

func (ts *traceState) emit(raw, formatted string) {
	if !ts.matchesLine(raw) {
		return
	}
	if len(ts.ring) > 0 {
		ts.ring[ts.pos] = formatted
		ts.pos = (ts.pos + 1) % len(ts.ring)
		ts.full = ts.full || ts.pos == 0
		return
	}
	fmt.Fprintln(ts.out, "  "+formatted)
}

// TraceTail returns buffered trace lines when TraceConfig.Ring > 0, oldest first.
func (m *Machine) TraceTail() []string {
	if m == nil || m.traceState == nil {
		return nil
	}
	ts := m.traceState
	if ts.full {
		return append(slices.Clone(ts.ring[ts.pos:]), ts.ring[:ts.pos]...)
	}
	return slices.Clone(ts.ring[:ts.pos])
}

// TraceStreamedStdio reports whether p's stdout/stderr was echoed to stderr as the trace went.
func (m *Machine) TraceStreamedStdio(p *Process) bool {
	if m == nil || m.traceState == nil {
		return p.trace
	}
	ts := m.traceState
	return len(ts.ring) == 0 && len(ts.kinds) == 0 && ts.matchesProc(p.label, p.path)
}

// traceActive reports whether p's trace lines are kept (including scoped/ring trace), and, when
// kinds are given, whether lines of any of them are.
func (p *Process) traceActive(kinds ...string) bool {
	if p.m == nil || p.m.traceState == nil {
		return p.trace
	}
	ts := p.m.traceState
	return ts.matchesProc(p.label, p.path) && ts.allowsAnyKind(kinds...)
}

// traceToken extracts the leading syscall/event identifier from a raw p.note line (before '(' or whitespace).
func traceToken(raw string) string {
	s := strings.TrimLeft(raw, " \t")
	if i := strings.IndexAny(s, "( \t:"); i >= 0 {
		return s[:i]
	}
	return s
}

func lineMatchesKind(raw, kind string) bool {
	return kindMatches(raw, traceToken(raw), kind)
}

// kindMatches reports whether a trace line, whose leading identifier is tok, is of kind.
func kindMatches(raw, tok, kind string) bool {
	switch kind {
	case "launchd":
		return containsAny(raw, "launchd", "bootstrap", "on-demand")
	case "xpc":
		return containsAny(raw, "to launchd", "mach_msg", "xpc", "XPC")
	case "mach":
		return strings.HasPrefix(tok, "mach_") || strings.HasPrefix(tok, "_kernelrpc_") || tok == "semaphore_signal_trap" || tok == "semaphore_wait_trap" ||
			containsAny(raw, "mach_msg", "mach exception", "bootstrap", "MIG")
	case "iokit":
		return containsAny(raw, "IOKit", "IORegistry", "IOService", "kext")
	case "kext":
		return strings.Contains(raw, "kext")
	case "files":
		return isFileSyscall(tok) || hasWordPrefix(raw, "  xattr ", "  clonefile ", "  fsevents")
	case "net":
		return isNetSyscall(tok) || hasWordPrefix(raw, "  dns ", "  DNS ", "  necp ", "  route ")
	case "proc":
		return isProcSyscall(tok) || hasWordPrefix(raw, "exited ", "sent SIG", "  spawn ", "  exec ", "  signal ", "  thread ")
	case "sandbox":
		return tok == "__mac_syscall" || tok == "csops" || tok == "csops_audittoken" ||
			containsAny(raw, "sandbox", "Sandbox", "AMFI", "amfi", "Quarantine", "quarantine")
	case "errors":
		return containsAny(raw, "errno ", "error: ", " failed", "not implemented", "refused", "denied", "killed", "by signal ", "a trap at", "a touch of memory", "an illegal instruction") ||
			(strings.Contains(raw, "exited with status ") && !strings.Contains(raw, "exited with status 0"))
	case "io":
		return kindMatches(raw, tok, "files") || kindMatches(raw, tok, "net") || kindMatches(raw, tok, "iokit")
	}
	return false
}

func isFileSyscall(tok string) bool {
	switch tok {
	case "open", "open_nocancel", "openat", "openat_nocancel", "open_dprotected_np", "openbyid_np",
		"close", "close_nocancel", "read", "read_nocancel", "pread", "pread_nocancel", "readv", "preadv",
		"write", "write_nocancel", "pwrite", "pwrite_nocancel", "writev", "pwritev",
		"stat", "stat64", "lstat", "lstat64", "fstat", "fstat64", "fstatat", "fstatat64",
		"statfs", "statfs64", "fstatfs", "fstatfs64", "getfsstat", "getfsstat64",
		"access", "faccessat", "unlink", "unlinkat", "rename", "renameat", "renameatx_np",
		"mkdir", "mkdirat", "rmdir", "link", "linkat", "symlink", "symlinkat", "readlink", "readlinkat",
		"chmod", "fchmod", "fchmodat", "chown", "fchown", "lchown", "fchownat", "chflags", "fchflags",
		"truncate", "ftruncate", "lseek", "fcntl", "fcntl_nocancel", "fsctl", "ffsctl", "ioctl",
		"mmap", "munmap", "msync", "mprotect", "dup", "dup2", "flock", "fsync", "fsync_nocancel",
		"getattrlist", "fgetattrlist", "getattrlistat", "getattrlistbulk", "setattrlist", "fsetattrlist", "setattrlistat",
		"getxattr", "fgetxattr", "setxattr", "fsetxattr", "removexattr", "fremovexattr", "listxattr", "flistxattr",
		"getdirentries", "getdirentries64", "clonefileat", "fclonefileat", "fsgetpath", "chdir", "fchdir":
		return true
	}
	return false
}

func isNetSyscall(tok string) bool {
	switch tok {
	case "socket", "socketpair", "connect", "connect_nocancel", "connectx", "bind", "listen",
		"accept", "accept_nocancel", "sendto", "sendto_nocancel", "sendmsg", "sendmsg_nocancel", "sendmsg_x",
		"recvfrom", "recvfrom_nocancel", "recvmsg", "recvmsg_nocancel", "recvmsg_x",
		"getsockopt", "setsockopt", "getsockname", "getpeername", "shutdown",
		"necp_open", "necp_client_action", "necp_session_open", "necp_session_action":
		return true
	}
	return false
}

func isProcSyscall(tok string) bool {
	switch tok {
	case "fork", "vfork", "posix_spawn", "execve", "exit", "wait4", "wait4_nocancel", "waitid", "waitid_nocancel",
		"kill", "sigaction", "sigprocmask", "sigreturn", "proc_info", "bsdthread_create", "bsdthread_terminate",
		"bsdthread_register", "bsdthread_ctl", "workq_kernreturn", "workq_open",
		"abort_with_payload", "terminate_with_payload", "getpid", "getppid", "setpgid", "setsid":
		return true
	}
	return false
}

func hasWordPrefix(raw string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(raw, p) {
			return true
		}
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
