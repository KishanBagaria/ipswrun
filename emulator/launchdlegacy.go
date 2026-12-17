package emulator

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// Requests that start a process defer the reply until it has a PID.
func (m *Machine) legacyRequest(p *Process, request, reply *xpcDictionary) (*Guest, bool) {
	if asked, ok := request.values["request"].(*xpcDictionary); ok && len(asked.keys) == 1 {
		switch action := asked.keys[0]; action {
		case "SubmitJob":
			return m.legacySubmit(p, request, asked.values[action], reply)
		case "StartJob", "StopJob":
			return m.legacyControl(p, request, action, asked.string(action), reply)
		}
	}
	return nil, m.launchdCheckIn(p, request, reply)
}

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
	demand, hasDemand := dict.values["OnDemand"].(bool)
	run, hasRun := dict.values["RunAtLoad"].(bool)
	if hasLast && last != true || !hasDemand && dict.values["OnDemand"] != nil || !hasRun && dict.values["RunAtLoad"] != nil {
		return nil, false
	}
	keep := hasDemand && !demand
	if !user && (!keep || hasRun) {
		return nil, false
	}
	raw := map[string]any{"Label": label, "OnDemand": !keep, "RunAtLoad": run}
	for _, key := range dict.keys {
		switch key {
		case "ThrottleInterval", "ExitTimeOut":
			if !user {
				return nil, false
			}
			// Unlike a parsed plist, SubmitJob distinguishes signed and
			// unsigned XPC integers. Only signed timers took effect on 27.2.1.
			switch v := dict.values[key].(type) {
			case int64:
				raw[key] = v
			case uint64, bool, string, float64:
				continue
			default:
				return nil, false
			}
		case "Label", "OnDemand", "RunAtLoad", "HopefullyExitsLast", "Program", "ProgramArguments", "EnvironmentVariables":
		default:
			return nil, false
		}
	}
	var vars map[string]string
	if v, present := dict.values["EnvironmentVariables"]; present {
		env, ok := v.(*xpcDictionary)
		if !user || !ok {
			return nil, false
		}
		vars = make(map[string]string)
		for key, value := range env.values {
			if key == "" || strings.ContainsAny(key, "=\x00") {
				return nil, false
			}
			switch val := value.(type) {
			case string:
				if strings.IndexByte(val, 0) >= 0 {
					return nil, false
				}
				vars[key] = val
			case int64, bool: // omitted from both exec and routine 301 on macOS 27.2.1
			default:
				return nil, false
			}
		}
	}
	// Program selects the executable independently of argv[0]. A missing
	// or empty array defaults to the program at exec, but is absent from
	// GetJob and CheckIn (macOS 27.2.1).
	program, explicit := dict.values["Program"]
	path, _ := program.(string)
	arguments, hasArgs := dict.values["ProgramArguments"]
	argv, array := arguments.([]any)
	if explicit && path == "" || hasArgs && !array || !explicit && len(argv) == 0 {
		return nil, status(111)
	}
	args := make([]string, len(argv))
	for i, v := range argv {
		s, ok := v.(string)
		if !ok || strings.IndexByte(s, 0) >= 0 {
			return nil, false
		}
		args[i] = s
	}
	if !explicit {
		path = args[0]
	}
	if !strings.HasPrefix(path, "/") || strings.IndexByte(path, 0) >= 0 || canonical(path) != path {
		return nil, false
	}
	key := jobKey(label, user)
	existing := m.legacyIdle[key]
	if proc := m.legacyProcess(label, user); proc != nil {
		existing = proc.plist
	}
	if j := existing; j != nil {
		if path != j.Program || !slices.Equal(args, j.Arguments) || j.KeepAlive != keep ||
			(j.plist.raw["RunAtLoad"] == true) != run || j.plist.raw["HopefullyExitsLast"] != last ||
			j.plist.raw["ThrottleInterval"] != raw["ThrottleInterval"] || j.plist.raw["ExitTimeOut"] != raw["ExitTimeOut"] {
			return nil, false
		}
		// Resubmitting with new variables did not change the next run.
		return nil, status(0)
	}
	if !m.legacyLabelFree(label, user) {
		return nil, false
	}
	if explicit {
		raw["Program"] = path
	}
	if hasArgs {
		raw["ProgramArguments"] = argv
	}
	if hasLast {
		raw["HopefullyExitsLast"] = true
	}
	session := "System"
	if user {
		session = "Aqua"
	}
	plist := &launchdJob{
		Label: label, LimitLoadToSessionType: session, Program: dict.string("Program"), ProgramArguments: args,
		EnvironmentVariables: vars, KeepAlive: keep, RunAtLoad: run, agent: user, raw: raw,
	}
	j := &Job{Label: label, Session: session, Program: path, Arguments: args, KeepAlive: keep, Agent: user, legacy: true, plist: plist}
	// A default submission registers the job without creating a process.
	// RunAtLoad requests one start, independent of subsequent restarts.
	if !keep && !run {
		if m.legacyIdle == nil {
			m.legacyIdle = make(map[string]*Job)
		}
		m.legacyIdle[key] = j
		return nil, status(0)
	}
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
	// limit(unmeasured): System-domain legacy jobs use ordinary daemon XPC flags.
	flags := "1"
	if j.Agent {
		flags = "0x0"
	}
	env := jobExecEnv(m.cfg.jobEnv, j.legacyEnvironment(true), flags)
	g := &Guest{Job: j, Root: !j.Agent, Executable: path, Image: image, Env: env}
	if len(j.Arguments) > 0 {
		g.Args = j.Arguments[1:]
	}
	return g
}

// A submitted Aqua job on macOS 27.2.1 saw the submitted log rate
// in routine 301 but 64 at exec. launchd supplied the service name in
// both places and exposed XPC_FLAGS only at exec.
func (j *Job) legacyEnvironment(exec bool) []string {
	entries := []string{"XPC_SERVICE_NAME=" + j.Label}
	if !j.Agent {
		return entries
	}
	vars := j.plist.EnvironmentVariables
	rate, supplied := vars["OSLogRateLimit"]
	if exec || !supplied {
		rate = "64"
	}
	entries = append(entries, "OSLogRateLimit="+rate)
	for _, key := range slices.Sorted(maps.Keys(vars)) {
		switch key {
		case "OSLogRateLimit", "XPC_SERVICE_NAME", "XPC_FLAGS":
		default:
			entries = append(entries, key+"="+vars[key])
		}
	}
	return entries
}

func (j *Job) legacyInfo(last int64) *xpcDictionary {
	response := (&xpcDictionary{}).set("LimitLoadToSessionType", j.Session).set("Label", j.Label).set("OnDemand", !j.KeepAlive).
		set("LastExitStatus", last)
	j.describeProgram(response)
	return response
}

func legacyGetJob(proc *Process, reply *xpcDictionary) bool {
	response := proc.plist.legacyInfo(proc.legacyStatus())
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
// As measured on macOS 27.2.1 the throttle interval starts at launch, and a
// duplicate submission between runs leaves the original deadline intact.
// began is preserved across exec and rebased when a snapshot is restored.
func (m *Machine) restartLegacy(now time.Time) (until time.Time) {
	if main := m.Main(); !m.warming && (main == nil || main.exited) {
		return until
	}
	pending := m.legacyRestarts[:0]
	for _, p := range m.legacyRestarts {
		if due := p.nextJobStart(); due.After(now) {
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

// On macOS 27.2.1 a StartJob during the throttle interval queued one
// launch, even when repeated. StopJob cancelled that request (89),
// but a job with OnDemand=false still restarted on its own.
// The system's domain, where rpc.lockd submits com.apple.statd and starts it again as it
// ends, answered a daemon (a job submitted as root, in a macOS 27.2 virtual machine) and a child
// it forked as a user's does: a job it submitted that ended started (0), within its throttle
// interval once and later (0, 0), that start cancelled (89), and a label that is no job's 3.
func (m *Machine) legacyControl(p *Process, request *xpcDictionary, action, label string, reply *xpcDictionary) (*Guest, bool) {
	user, known := m.legacyDomain(p, request)
	if !known || label == "" || strings.IndexByte(label, 0) >= 0 {
		return nil, false
	}
	status := func(code uint64) (*Guest, bool) {
		reply.set("response", code)
		return nil, true
	}
	key := jobKey(label, user)
	job := m.legacyIdle[key]
	q := m.legacyProcess(label, user)
	if q == nil && job == nil {
		if !m.legacyLabelFree(label, user) {
			return nil, false
		}
		return status(eSRCH)
	}
	if q != nil && (len(m.jobMonitors[q]) != 0 || !q.legacyKillAt.IsZero() && !q.legacyStopping) {
		return nil, false
	}
	if action == "StopJob" {
		switch {
		case q == nil || q.legacyStopping:
			return status(eALREADY)
		case q.exited:
			if !slices.Contains(m.legacyRestarts, q) {
				return status(eALREADY)
			}
			if !q.plist.KeepAlive {
				m.legacyRestarts = slices.DeleteFunc(m.legacyRestarts, func(r *Process) bool { return r == q })
			}
			return status(89) // ECANCELED
		}
		q.legacyStopping = true
		q.signalLegacyStop()
		return status(0)
	}
	if q != nil {
		if q.legacyStopping {
			return nil, false
		}
		if !q.exited || slices.Contains(m.legacyRestarts, q) {
			return status(0)
		}
		if m.clock.now().Before(q.nextJobStart()) {
			m.legacyRestarts = append(m.legacyRestarts, q)
			return status(0)
		}
		job, p = q.plist, q
	}
	g := m.legacyGuest(p, job)
	if g == nil {
		return nil, false
	}
	delete(m.legacyIdle, key)
	reply.set("response", uint64(0))
	return g, true
}

func (q *Process) signalLegacyStop() {
	timeout, ok := q.plist.exitTimeout()
	if !ok {
		stopKind(StopUnimplemented, "launchd ExitTimeOut for %s", q.plist.Label)
	}
	q.legacyKillAt = q.m.clock.now().Add(timeout)
	sig := q.terminate()
	q.sendSignal(pendingSignal{sig: uint64(sig), status: int32(sig), pid: launchdPID})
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
	key := jobKey(label, user)
	if m.legacyIdle[key] != nil {
		delete(m.legacyIdle, key)
		reply.set("response", uint64(0))
		return true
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
	q.legacyStopping = false
	if q.legacyKillAt.IsZero() {
		if q.exited {
			q.legacyKillAt = m.clock.now() // removal marker, no live process to signal
			m.legacyRestarts = slices.DeleteFunc(m.legacyRestarts, func(r *Process) bool { return r == q })
			reply.set("response", uint64(0))
			return true
		}
		q.signalLegacyStop()
	}
	reply.set("response", uint64(eINPROGRESS))
	return true
}

// Routine 712 called by the submitted job itself. There is no plist
// path, and the service type differs from a plist-backed user agent.
func (p *Process) legacyAttrs() *xpcDictionary {
	return (&xpcDictionary{}).set("label", p.plist.Label).set("program", p.plist.Program).
		set("run-at-load", p.plist.plist.raw["RunAtLoad"] == true).set("keep-alive", p.plist.KeepAlive).set("enable-transactions", false).
		set("process-type", uint64(768)).set("service-type", uint64(4)).set("jp-priority", int64(40)).
		set("extension", false).set("XPCExtensionXPCBundle", false).set("XPCExtensionPID", int64(p.pid))
}
