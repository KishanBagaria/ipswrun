package emulator

import (
	pathpkg "path"
	"strings"
	"syscall"
	"time"
)

// launchd keeps a job alive by what paths are there when its plist's KeepAlive is a dictionary
// with PathState: each path with whether it is to be there. As measured of a Mac's launchd
// (macOS 27.2, agents of a user's own with one path and with two, to be there and not):
//
//   - a job is started as it is loaded if a path is as its plist says, and is not otherwise;
//   - it is started at once when a path comes to be as said while it does not run;
//   - one path of several being as said is enough;
//   - when the job exits with a path as said it is started again, whatever becomes of the path
//     after, and with none as said it is not;
//   - starts are at least ten seconds apart by default. With a UDP socket
//     and ThrottleInterval=2, a PathState restart came 2.02 seconds
//     after the first launch even though the path was gone by then (27.2.1).
//
// The jobs are those of the build's a run names (Config.PathJobs). The paths are looked at as
// launchd loads the jobs, when a call that makes, removes or renames a name has succeeded, and
// when a job exits.

// PathJob watches paths, nonempty directories and launchd labels.
// Any condition can start the same job, under one throttle.
type PathJob struct {
	Label            string
	Paths            map[string]bool
	OtherJobEnabled  map[string]bool
	QueueDirectories []string
	WatchPaths       []string
	StartOnMount     bool
	afterDemand      bool // gates label conditions only
	User             bool
	Start            func() (*Guest, error)
	loginWindow      bool // an agent, even though its services are in the system domain
}

// limit(unmeasured): Path triggers ignore relative paths. Only user agents expand a leading tilde.
func (j *PathJob) expandPaths(home string) {
	expand := func(path string) string {
		if pathpkg.IsAbs(path) {
			return path
		}
		if rest, tilde := strings.CutPrefix(path, "~/"); j.User && (tilde || path == "~") {
			return pathpkg.Join(home, rest)
		}
		return ""
	}
	paths := make(map[string]bool, len(j.Paths))
	for name, want := range j.Paths {
		if path := expand(name); path != "" {
			paths[path] = want
		}
	}
	j.Paths = paths
	expandList := func(names []string) []string {
		var list []string
		for _, name := range names {
			if path := expand(name); path != "" {
				list = append(list, path)
			}
		}
		return list
	}
	j.QueueDirectories = expandList(j.QueueDirectories)
	j.WatchPaths = expandList(j.WatchPaths)
	for i, path := range j.WatchPaths {
		j.WatchPaths[i] = canonical(path)
	}
}

func launchPaths(raw any) []string {
	values, _ := raw.([]any)
	var names []string
	for _, v := range values {
		if path, ok := v.(string); ok && path != "" {
			names = append(names, path)
		}
	}
	return names
}

func (j PathJob) key() string { return jobKey(j.Label, j.User || j.loginWindow) }

// pathJob is such a job as launchd has it: when it is to be started
// next if it is, and whether a start of it is on its way.
type pathJob struct {
	PathJob
	due      time.Time
	starting bool
	absent   bool // the build has no program for it, or no user: launchd does not have the job
}

// pathJobThrottle is the default interval between launches.
const pathJobThrottle = 10 * time.Second

// pathNaming are the calls that make, remove or rename a name, and pathOpening those that make
// one only if their flags say so (O_CREAT), with which argument the flags are.
var pathNaming = map[string]bool{
	"unlink": true, "unlinkat": true, "delete": true, "rmdir": true,
	"mkdir": true, "mkdirat": true, "mkdir_extended": true,
	"symlink": true, "symlinkat": true, "link": true, "linkat": true,
	"mkfifo": true, "mkfifoat": true, "mkfifo_extended": true, "mknod": true, "mknodat": true,
	"rename": true, "renameat": true, "renameatx_np": true, "exchangedata": true,
	"clonefileat": true, "fclonefileat": true, "bind": true,
}

var pathOpening = map[string]int{
	"open": 1, "openat": 2, "open_extended": 1, "open_dprotected_np": 1, "openat_dprotected_np": 2,
	"guarded_open_np": 3, "guarded_open_dprotected_np": 3,
}

// pathsNamed is a call that succeeded: launchd looks at its paths if the call may have made,
// removed or renamed a name.
func (m *Machine) pathsNamed(call string, a []uint64) {
	const create = 0x200 // O_CREAT
	if flags, opens := pathOpening[call]; pathNaming[call] || opens && flags < len(a) && a[flags]&create != 0 {
		m.checkKeepAlive(m.pathsHold)
	}
}

// loadPathJobs has launchd load the jobs it keeps alive by paths, once, as the first program
// starts, and start those whose paths are as said.
func (m *Machine) loadPathJobs() {
	if m.pathsLoaded || m.cfg.PathJobs == nil {
		return
	}
	m.pathsLoaded = true
	jobs, err := away(m.clock, m.cfg.PathJobs)
	if err != nil {
		stopf("looking for the build's jobs that paths keep alive: %v", err)
	}
	for _, job := range jobs {
		m.addPathJob(&pathJob{PathJob: job})
	}
	m.checkKeepAlive(m.conditionsHold)
}

func (m *Machine) addPathJob(j *pathJob) {
	m.pathJobs = append(m.pathJobs, j)
	m.watchPaths = m.watchPaths || len(j.WatchPaths) != 0
}

// WatchPaths is an event, not a condition at load or exit. On macOS
// 27.2.1, changing a file or a descendant (including chmod) woke an idle
// agent. Reads, siblings and changes during a running job did not.
// limit(unmeasured): WatchPaths uses macOS agent behavior on iOS and for daemons. It delivers guest changes synchronously without replaying recent events at load or modeling FSEvents batching.
func (m *Machine) pathsChanged(parts []fsePart) {
	m.checkKeepAlive(func(j *pathJob) bool {
		for _, part := range parts {
			if j.watches(part.path) {
				return true
			}
		}
		return false
	})
}

func (j *pathJob) watches(path string) bool {
	// FSEvents reports the physical data volume prefix on a Mac.
	logical, physical := strings.CutPrefix(path, dataMount)
	for _, watch := range j.WatchPaths {
		if watch == "/" || under(path, watch) || physical && under(logical, watch) {
			return true
		}
	}
	return false
}

// OtherJobActive is obsolete. On macOS 27.2.1 it was ignored even
// with the target running. OtherJobEnabled matches loaded labels,
// including idle jobs. Aqua and Background see one another but not
// system jobs. Both bootstrap and submit woke waiting jobs.
// limit(unmeasured): OtherJobEnabled for daemons and iOS follows the macOS launchd binary.
func (m *Machine) otherJobsHold(j *pathJob) bool {
	if j.afterDemand && m.jobStarts[j.key()] == 0 {
		return false
	}
	for label, want := range j.OtherJobEnabled {
		var loaded bool
		if j.User {
			loaded = m.jobLoadedIn(8, label) || m.jobLoadedIn(2, label)
		} else {
			loaded = m.jobLoadedIn(1, label)
		}
		if loaded == want {
			return true
		}
	}
	return false
}

func (m *Machine) conditionsHold(j *pathJob) bool {
	return m.otherJobsHold(j) || m.pathsHold(j)
}

func keepAliveFlags(v any) map[string]bool {
	raw, _ := v.(map[string]any)
	if len(raw) == 0 {
		return nil
	}
	flags := make(map[string]bool, len(raw))
	for name, value := range raw {
		if b, ok := value.(bool); ok {
			flags[name] = b
		}
	}
	return flags
}

func (m *Machine) checkKeepAlive(matches func(*pathJob) bool) {
	if len(m.pathJobs) == 0 {
		return
	}
	now := m.clock.now()
	for _, j := range m.pathJobs {
		if j.absent || j.starting || !j.due.IsZero() || m.pathJobRuns(j, nil) || !matches(j) {
			continue
		}
		j.due = m.pathJobNext(j, now)
	}
	m.startPathJobs(now)
}

// All triggers for a job share the same throttle, measured from process start.
func (m *Machine) pathJobNext(j *pathJob, now time.Time) time.Time {
	if last := m.lastJob(j.key(), nil); last != nil {
		if next := last.nextJobStart(); next.After(now) {
			return next
		}
	}
	return now
}

// pathJobRuns is whether a process of the job's is there, other than one that is ending.
func (m *Machine) pathJobRuns(j *pathJob, ending *Process) bool {
	if due, pending := m.activationDue[j.key()]; pending && due.IsZero() {
		return true
	}
	for _, p := range m.procs {
		if p != ending && !p.exited && p.isJob(j.key()) {
			return true
		}
	}
	return false
}

// pathsHold is whether one of a job's paths is as its plist says: there, or not there. launchd
// is root, so it is a root's process that looks if there is one.
func (m *Machine) pathsHold(j *pathJob) bool {
	if len(j.Paths) == 0 && len(j.QueueDirectories) == 0 {
		return false
	}
	var p *Process
	for _, q := range m.procs {
		if !q.exited && (p == nil || p.uid != 0 && q.uid == 0) {
			p = q
		}
	}
	if p == nil {
		return false
	}
	saved := p.pathWalk
	defer func() { p.pathWalk = saved }()
	for path, wanted := range j.Paths {
		if _, _, errno := p.describePath("stat", path, true); (errno == 0) == wanted {
			return true
		}
	}
	// On macOS 27.2.1 a single hidden file, subdirectory or dangling
	// symlink was enough. A symlink to the queue itself was followed.
	// limit(unmeasured): QueueDirectories on iOS follows native macOS agent measurements. Guest namespace changes are checked synchronously, without FSEvents delivery latency.
	for _, path := range j.QueueDirectories {
		t, info, errno := p.describePath("stat", path, true)
		if errno == 0 && info.mode&syscall.S_IFMT == syscall.S_IFDIR && p.dirEntryCount(t) > 0 {
			return true
		}
	}
	return false
}

// startPathJobs starts the jobs whose time has come, and gives the nearest time still ahead.
func (m *Machine) startPathJobs(now time.Time) (until time.Time) {
	for _, j := range m.pathJobs {
		switch {
		case j.due.IsZero():
			continue
		case j.due.After(now):
			until = earlier(until, j.due)
			continue
		}
		j.due = time.Time{}
		if m.pathJobRuns(j, nil) { // started meanwhile for a service of its own
			continue
		}
		g, err := away(m.clock, j.Start)
		if err != nil {
			stopf("looking for the build's %s: %v", j.Label, err)
		}
		if g == nil {
			j.absent = true
			continue
		}
		j.starting = true
		m.demand(nil, j.Label, g, j.User)
	}
	return until
}

// pathJobStarted is a job started from its plist, by its paths or otherwise.
func (m *Machine) pathJobStarted(key string) {
	for _, j := range m.pathJobs {
		if j.key() == key {
			j.due, j.starting = time.Time{}, false
		}
	}
}

// pathJobEnded is a process's end: if it was the job's last and a condition holds,
// the job is to be started again.
func (m *Machine) pathJobEnded(p *Process) {
	if p.plist == nil || p.plist.legacy || p.appInstance != "" || p.appClient != nil {
		return
	}
	for _, j := range m.pathJobs {
		if j.key() != jobKey(p.plist.Label, p.plist.Agent) || j.absent || j.starting || !j.due.IsZero() || m.pathJobRuns(j, p) || !m.conditionsHold(j) {
			continue
		}
		j.due = m.pathJobNext(j, m.clock.now())
	}
}
