package emulator

import (
	"slices"
	"strings"
)

// A running legacy job belongs to the caller's domain. The process and
// its Job are already saved together by the machine snapshot.
func (m *Machine) legacyProcess(label string, user bool) *Process {
	for _, proc := range m.procs {
		if j := proc.plist; j != nil && j.legacy && j.Agent == user && j.Label == label {
			return proc
		}
	}
	return nil
}

// Routine 100, measured on macOS 27.2.1 with a temporary user job.
// The status is an unsigned response, including validation failures.
// limit(unmeasured): System-domain SubmitJob for root uses the user-domain validation and immediate start observed for OnDemand=false. The System session follows ordinary daemon jobs. Shutdown ordering for HopefullyExitsLast was not measured.
func (m *Machine) legacySubmit(p *Process, request *xpcDictionary, value any, reply *xpcDictionary) (*Guest, bool) {
	if request.uint("type") != 7 || request.uint("handle") != 0 || p.detached || p.cache == nil || p.cache.Platform.Embedded() {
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
	if !ok || len(argv) == 0 || m.cfg.Program == nil || m.cfg.JobByLabel == nil {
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
	user := m.userDomain(p, request)
	if !user && p.uid != 0 || user && (p.uid == 0 || p.uid != m.user.uid) {
		return nil, false
	}
	if proc := m.legacyProcess(label, user); proc != nil {
		j := proc.plist
		if proc.exited || !slices.Equal(args, j.Arguments) || j.plist.raw["HopefullyExitsLast"] != last {
			return nil, false
		}
		return nil, status(0)
	}
	daemon, agent, err := m.cfg.JobByLabel(label)
	if err != nil {
		stopf("the build's launchd jobs: %v", err)
	}
	if user && agent || !user && daemon != nil {
		return nil, false
	}
	image, dir, err := away3(m.clock, func() ([]byte, bool, error) { return m.cfg.Program(path) })
	if err != nil {
		stopf("reading a legacy launchd program: %v", err)
	}
	if _, script := scriptLine(image); dir || len(image) == 0 || script {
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
	// As with jobs loaded from plists, use the build environment.
	// limit(unmeasured): Legacy jobs use the XPC environment of ordinary launchd jobs.
	env := slices.DeleteFunc(slices.Clone(m.cfg.jobEnv), func(entry string) bool {
		return strings.HasPrefix(entry, "XPC_FLAGS=") || strings.HasPrefix(entry, "XPC_SERVICE_NAME=")
	})
	env = append(env, "XPC_SERVICE_NAME="+label, "XPC_FLAGS=1")
	return &Guest{Job: j, Root: !user, Executable: path, Image: image, Args: args[1:], Env: env}, status(0)
}

func legacyGetJob(proc *Process, reply *xpcDictionary) bool {
	j := proc.plist
	args := make([]any, len(j.Arguments))
	for i, arg := range j.Arguments {
		args[i] = arg
	}
	response := (&xpcDictionary{}).set("LimitLoadToSessionType", j.Session).set("Label", j.Label).set("OnDemand", false).
		set("LastExitStatus", int64(0)).set("PID", int64(proc.pid)).set("Program", j.Program).set("ProgramArguments", args)
	reply.set("response", response)
	return true
}
