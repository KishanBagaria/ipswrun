package emulator

import (
	"slices"
	"strings"
	"time"
)

// The latest process represents the job even between runs. An exec
// replaces its entry in place. A restart appends a new process.
func (m *Machine) legacyProcess(label string, user bool) *Process {
	for _, proc := range slices.Backward(m.procs) {
		if j := proc.plist; j != nil && j.legacy && j.Agent == user && j.Label == label {
			// Removal ends the whole registration, including older runs.
			if proc.exited && !proc.legacyKillAt.IsZero() {
				return nil
			}
			return proc
		}
	}
	return nil
}

// Only the caller's own domain is measured. A daemon running as
// another user cannot submit or remove a system job through this path.
func (m *Machine) legacyDomain(p *Process, request *xpcDictionary) (user, known bool) {
	if request.uint("type") != 7 || request.uint("handle") != 0 || p.detached || p.cache == nil || p.cache.Platform.Embedded() {
		return false, false
	}
	user = m.userDomain(p, request)
	if user {
		return true, p.uid != 0 && p.uid == m.user.uid
	}
	return false, p.uid == 0
}

// Keep operations on jobs from the build's plists distinct from
// dynamically registered jobs with the same name in another domain.
func (m *Machine) legacyLabelFree(label string, user bool) bool {
	if m.cfg.JobByLabel == nil {
		return false
	}
	daemon, agent, err := m.cfg.JobByLabel(label)
	if err != nil {
		stopf("the build's launchd jobs: %v", err)
	}
	if user {
		return !agent
	}
	return daemon == nil
}

// Routine 100, measured on macOS 27.2.1 with a temporary user job.
// The status is an unsigned response, including validation failures.
// limit(unmeasured): System-domain SubmitJob for root uses the user-domain validation and immediate start observed for OnDemand=false. The System session follows ordinary daemon jobs. Shutdown ordering for HopefullyExitsLast was not measured.
func (m *Machine) legacySubmit(p *Process, request *xpcDictionary, value any, reply *xpcDictionary) (*Guest, bool) {
	user, known := m.legacyDomain(p, request)
	if !known {
		return nil, false
	}
	status := func(code uint64) bool { reply.set("response", code); return true }
	var dict *xpcDictionary
	switch v := value.(type) {
	case string:
		if v != "" {
			return nil, false
		}
		return nil, status(eINVAL)
	case []any:
		if len(v) != 0 {
			return nil, false
		}
		reply.set("response", []any{})
		return nil, true
	case *xpcDictionary:
		dict = v
	default:
		return nil, false
	}
	if len(dict.keys) == 0 {
		return nil, status(110)
	}
	label := dict.string("Label")
	if label == "" || strings.IndexByte(label, 0) >= 0 {
		return nil, false
	}
	if len(dict.keys) == 1 {
		return nil, status(111)
	}
	last, hasLast := dict.values["HopefullyExitsLast"]
	expected := 3
	if hasLast {
		expected++
	}
	if len(dict.keys) != expected || hasLast && last != true || dict.values["OnDemand"] != false {
		return nil, false
	}
	argv, ok := dict.values["ProgramArguments"].([]any)
	if !ok || len(argv) == 0 {
		return nil, false
	}
	args := make([]string, len(argv))
	for i, v := range argv {
		s, ok := v.(string)
		if !ok || strings.IndexByte(s, 0) >= 0 {
			return nil, false
		}
		args[i] = s
	}
	path := args[0]
	if !strings.HasPrefix(path, "/") || canonical(path) != path {
		return nil, false
	}
	if proc := m.legacyProcess(label, user); proc != nil {
		j := proc.plist
		if !slices.Equal(args, j.Arguments) || j.plist.raw["HopefullyExitsLast"] != last {
			return nil, false
		}
		return nil, status(0)
	}
	if !m.legacyLabelFree(label, user) {
		return nil, false
	}
	raw := map[string]any{"Label": label, "ProgramArguments": argv, "OnDemand": false}
	if hasLast {
		raw["HopefullyExitsLast"] = true
	}
	session := "System"
	if user {
		session = "Aqua"
	}
	plist := &launchdJob{Label: label, LimitLoadToSessionType: session, ProgramArguments: args, KeepAlive: true, agent: user, raw: raw}
	j := &Job{Label: label, Session: session, Program: path, Arguments: args, KeepAlive: true, Agent: user, legacy: true, plist: plist}
	g := m.legacyGuest(p, j)
	if g == nil {
		return nil, false
	}
	return g, status(0)
}

func (m *Machine) legacyGuest(p *Process, j *Job) *Guest {
	path := j.Program
	var image []byte
	var dir bool
	if path == GuestExe && p.path == path {
		// The run's own executable is visible at its guest path, just as
		// for exec. It does not exist in the restore image.
		image = p.exe
	} else {
		if m.cfg.Program == nil {
			return nil
		}
		var err error
		image, dir, err = away3(m.clock, func() ([]byte, bool, error) { return m.cfg.Program(path) })
		if err != nil {
			stopf("reading a legacy launchd program: %v", err)
		}
	}
	if _, script := scriptLine(image); dir || len(image) == 0 || script {
		return nil
	}
	// A submitted Aqua job observed XPC_FLAGS=0x0 in main. Its two
	// launchd environment entries also appear in routine 301, key 11.
	// limit(unmeasured): System-domain legacy jobs use ordinary daemon XPC flags.
	env := slices.DeleteFunc(slices.Clone(m.cfg.jobEnv), func(entry string) bool {
		return strings.HasPrefix(entry, "XPC_FLAGS=") || strings.HasPrefix(entry, "XPC_SERVICE_NAME=") ||
			(j.Agent && strings.HasPrefix(entry, "OSLogRateLimit="))
	})
	env = append(env, "XPC_SERVICE_NAME="+j.Label)
	if j.Agent {
		env = append(env, "OSLogRateLimit=64", "XPC_FLAGS=0x0")
	} else {
		env = append(env, "XPC_FLAGS=1")
	}
	return &Guest{Job: j, Root: !j.Agent, Executable: path, Image: image, Args: j.Arguments[1:], Env: env}
}

func legacyGetJob(proc *Process, reply *xpcDictionary) bool {
	j := proc.plist
	args := make([]any, len(j.Arguments))
	for i, arg := range j.Arguments {
		args[i] = arg
	}
	response := (&xpcDictionary{}).set("LimitLoadToSessionType", j.Session).set("Label", j.Label).set("OnDemand", false).
		set("LastExitStatus", proc.legacyStatus()).set("Program", j.Program).set("ProgramArguments", args)
	if !proc.exited {
		response.set("PID", int64(proc.pid))
	}
	reply.set("response", response)
	return true
}

// GetJob reports wait status even while the next instance is running.
// A temporary user job exiting with 3 on macOS 27.2.1 gave 768 both
// during the throttle interval and after launchd assigned a new PID.
func (p *Process) legacyStatus() int64 {
	for _, q := range slices.Backward(p.m.procs) {
		if j := q.plist; q.exited && j != nil && j.legacy && j.Agent == p.plist.Agent && j.Label == p.plist.Label {
			if !q.legacyKillAt.IsZero() {
				break
			} // an earlier registration of the same label
			return int64(q.status())
		}
	}
	return 0
}

// OnDemand=false restarts after both successful and unsuccessful exits.
// As measured on macOS 27.2.1 the ten seconds start at launch, and a
// duplicate submission between runs leaves the original deadline intact.
// began is preserved across exec and rebased when a snapshot is restored.
func (m *Machine) restartLegacy(now time.Time) (until time.Time) {
	if main := m.Main(); !m.warming && (main == nil || main.exited) {
		return until
	}
	pending := m.legacyRestarts[:0]
	for _, p := range m.legacyRestarts {
		if due := p.began.Add(pathJobThrottle); due.After(now) {
			until = earlier(until, due)
			pending = append(pending, p)
			continue
		}
		j := p.plist
		g := m.legacyGuest(p, j)
		if g == nil {
			stopKind(StopUnimplemented, "launchd restart of legacy job %s without its program", j.Label)
		}
		m.demand(nil, j.Label, g, j.Agent)
	}
	clear(m.legacyRestarts[len(pending):])
	m.legacyRestarts = pending
	return until
}

// RemoveJob, measured with temporary user jobs on macOS 27.2.1.
// A job between runs disappears immediately. A running one stays
// visible until it exits, even after another removal request. A job
// catching SIGTERM received it once from PID 1 and was killed after
// five seconds. A tracked clean job received SIGKILL immediately.
func (m *Machine) legacyRemove(p *Process, request *xpcDictionary, label string, reply *xpcDictionary) bool {
	user, known := m.legacyDomain(p, request)
	if !known || label == "" || strings.IndexByte(label, 0) >= 0 {
		return false
	}
	q := m.legacyProcess(label, user)
	if q == nil {
		if !m.legacyLabelFree(label, user) {
			return false
		}
		reply.set("response", uint64(eSRCH))
		return true
	}
	if len(m.jobMonitors[q]) != 0 {
		return false
	}
	if q.legacyKillAt.IsZero() {
		q.legacyKillAt = m.clock.now().Add(legacyExitTimeout)
		if q.exited {
			m.legacyRestarts = slices.DeleteFunc(m.legacyRestarts, func(r *Process) bool { return r == q })
			reply.set("response", uint64(0))
			return true
		}
		sig := q.terminate()
		q.sendSignal(pendingSignal{sig: uint64(sig), status: int32(sig), pid: launchdPID})
	}
	reply.set("response", uint64(eINPROGRESS))
	return true
}

// Measured in temporary SubmitJob user jobs on macOS 27.2.1, both with
// and without HopefullyExitsLast. The second run reported the previous
// wait status, but otherwise the same values as the first.
const legacyExitTimeout = 5 * time.Second

func (p *Process) legacyValue(key uint64, reply *xpcDictionary) bool {
	switch key {
	case jobLastExit:
		reply.set("out", p.legacyStatus())
	case 2, 5, 12:
		reply.set("error", jobRefused[key])
	case 7:
		reply.set("out", int64(1))
	case 8, jobOther:
		reply.set("out", int64(0))
	case 10:
		reply.set("out", int64(legacyExitTimeout/time.Second))
	case 11:
		reply.set("out", (&xpcDictionary{}).set("OSLogRateLimit", "64").set("XPC_SERVICE_NAME", p.plist.Label))
	default:
		return false
	}
	return true
}

// Routine 712 called by the submitted job itself. There is no plist
// path, and the service type differs from a plist-backed user agent.
func (p *Process) legacyAttrs() *xpcDictionary {
	return (&xpcDictionary{}).set("label", p.plist.Label).set("program", p.plist.Program).
		set("run-at-load", false).set("keep-alive", p.plist.KeepAlive).set("enable-transactions", false).
		set("process-type", uint64(768)).set("service-type", uint64(4)).set("jp-priority", int64(40)).
		set("extension", false).set("XPCExtensionXPCBundle", false).set("XPCExtensionPID", int64(p.pid))
}
