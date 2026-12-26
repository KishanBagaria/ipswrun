package emulator

import (
	"crypto/rand"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The sockets launchd listens at for a job (the Sockets of its plist), which the job asks for
// by name (launch_activate_socket: routine 805 with flags 32). As measured in a virtual Mac
// (macOS 27.2, as root, of a daemon made for it): launchd makes each socket that has a path,
// root's and the group daemon's whatever the directory's, with what SockPathMode has of
// reading and writing (0666 with none; what it has of anything else is dropped, as nine
// values showed), a stream socket that listens or, of SockType dgram, a datagram socket. The
// job is answered with the name's descriptors in "port", those of a list last first; a second
// time it has them already (37), a name its plist has not is no such thing (3), as is any
// name to a process that is no job, and no name at all is EINVAL. The sockets stay launchd's
// when the job ends, and its next run is given them again.
//
// Launchd makes them when the job is loaded, which on a Mac is as it starts up, and starts the
// job when someone connects to one or sends to it (as measured there of a daemon made for it:
// the sockets are there before it has run, looking at one starts nothing, a connection does,
// and they stay when the job has ended). Here that is so of the jobs of the build's own
// that the machine was told to start on demand, by a pattern their label matches
// (Config.SocketJobs), from when the first program starts; of another job they are made when
// it starts. For how many
// launchd lets wait on a Unix socket was not measured, and is as many as may.
// Internet listeners use only the guest network stack.

// jobSocket describes a Unix path or a TCP or UDP service.
type jobSocket struct {
	service    string
	path       string
	secureKey  string
	mode       uint32
	six        bool
	dual       bool
	wildcard   bool
	packetInfo bool
	datagram   bool
}

// Reject an entire group if any entry has options we cannot reproduce.
func jobSocketsOf(declared any) (list []jobSocket, ok bool) {
	entries, many := declared.([]any)
	if !many {
		entries = []any{declared}
	}
	if len(entries) == 0 {
		return nil, false
	}
	for _, entry := range entries {
		keys, isDict := entry.(map[string]any)
		if !isDict {
			return nil, false
		}
		if _, internet := keys["SockServiceName"]; internet {
			sockets, ok := internetJobSockets(keys)
			if !ok {
				return nil, false
			}
			list = append(list, sockets...)
			continue
		}
		s := jobSocket{mode: 0o666}
		for key, value := range keys {
			switch text, _ := value.(string); {
			case key == "SecureSocketWithKey" && text != "" && !strings.ContainsAny(text, "=\x00"):
				s.secureKey = text
			case key == "SockPathName" && text != "":
				s.path = text
			case key == "SockFamily" && text == "Unix", key == "SockType" && text == "stream":
			case key == "SockType" && text == "dgram":
				s.datagram = true
			case key == "SockPathMode":
				switch n := value.(type) {
				case int64:
					s.mode = uint32(n) & 0o666
				case uint64:
					s.mode = uint32(n) & 0o666
				case int:
					s.mode = uint32(n) & 0o666
				default:
					return nil, false
				}
			case key == "Bonjour" && value == false:
			default:
				return nil, false
			}
		}
		if (s.path == "") == (s.secureKey == "") {
			return nil, false
		}
		list = append(list, s)
	}
	return list, true
}

// With no family specified, launch_activate_socket returned IPv6
// (V6ONLY) then IPv4 on macOS 27.2.1, both for localhost and when no
// node was specified. Each socket got a separate port for service "0".
// takeJobSockets reverses the whole list when returning descriptors.
func internetJobSockets(keys map[string]any) ([]jobSocket, bool) {
	var s jobSocket
	var family, node, protocol string
	for key, value := range keys {
		switch text, _ := value.(string); {
		case key == "SockServiceName" && text != "":
			s.service = text
		case key == "SockFamily" && (text == "IPv4" || text == "IPv6" || text == "IPv4v6"):
			family = text
		case key == "SockNodeName" && text != "":
			node = text
		case key == "SockType" && text == "dgram":
			s.datagram = true
		case key == "ReceivePacketInfo" && value == true:
			s.packetInfo = true
		case key == "SockProtocol" && (text == "TCP" || text == "UDP"):
			protocol = text
		case key == "SockType" && text == "stream", key == "SockPassive" && value == true:
		default:
			return nil, false
		}
	}
	if s.packetInfo && !s.datagram {
		return nil, false
	}
	// macOS 27.2.1 skipped conflicting entries, retaining the other
	// sockets in a group. A group with only conflicts returned zero FDs.
	if protocol != "" && (protocol == "UDP") != s.datagram {
		return nil, true
	}
	switch node {
	case "0.0.0.0", "127.0.0.1":
		if family == "IPv6" || family == "IPv4v6" {
			return nil, true
		}
		family = "IPv4"
	case "::", "::1":
		if family == "IPv4" {
			return nil, true
		}
		if family == "" {
			family = "IPv6"
		}
	case "", "localhost":
	default:
		return nil, false
	}
	s.wildcard = node == "" || node == "0.0.0.0" || node == "::"
	if family == "" {
		v6 := s
		v6.six = true
		return []jobSocket{s, v6}, true
	}
	// Explicit IPv4v6 gave a single IPv6 socket with IPV6_V6ONLY off
	// for both streams and datagrams on macOS 27.2.1.
	s.dual = family == "IPv4v6"
	s.six = family == "IPv6" || s.dual
	return []jobSocket{s}, true
}

// Labels are unique within a domain. Keep the existing daemon and
// snapshot keys. A launchd label cannot contain a NUL.
func jobKey(label string, agent bool) string {
	if agent {
		return "\x00" + label
	}
	return label
}

func aquaSockets(job *launchdJob, embedded bool) bool {
	return !embedded && (job.LimitLoadToSessionType == nil || isSession(job.LimitLoadToSessionType, "Aqua"))
}

// loadJobSockets has launchd listen for the jobs it starts by their sockets, once, as the
// first program starts.
func (m *Machine) loadJobSockets(p *Process) {
	if m.socketsLoaded || m.cfg.SocketJobs == nil {
		return
	}
	m.socketsLoaded = true
	jobs, err := away(m.clock, m.cfg.SocketJobs)
	if err != nil {
		stopf("looking for the build's jobs that have sockets: %v", err)
	}
	if m.jobSockets == nil {
		m.jobSockets = map[string]map[string][]*socketFD{}
	}
	if m.socketJobs == nil {
		m.socketJobs = map[*socket]*SocketJob{}
	}
	for i := range jobs {
		job := &jobs[i]
		key := jobKey(job.Label, job.Agent)
		for _, name := range slices.Sorted(maps.Keys(job.Sockets)) {
			files := m.makeJobSocketGroup(p, job.Label, job.Agent, name, job.Sockets[name])
			if files == nil {
				continue
			}
			if m.jobSockets[key] == nil {
				m.jobSockets[key] = map[string][]*socketFD{}
			}
			m.jobSockets[key][name] = files
			for _, f := range files {
				m.socketJobs[f.sock] = job
			}
		}
	}
}

// A job's listeners stay launchd's across exits. On macOS 27.2.1 a
// loopback UDP agent read one packet per process on the same port. Both
// an unread packet at exit and a later arrival triggered another launch,
// no sooner than ten seconds after the previous start (two seconds with
// ThrottleInterval=2). A successful exit also left the job available.
func (m *Machine) socketAsked(p *Process, s *socket) {
	job := m.socketJobs[s]
	if job == nil {
		return
	}
	key := jobKey(job.Label, job.Agent)
	if _, pending := m.activationDue[key]; pending {
		return
	}
	if m.jobStarts[key] != 0 {
		prev := m.lastJob(key, nil)
		if prev == nil || !prev.exited {
			return
		}
		// With SO_RCVLOWAT=128 on a Mac, one byte did not relaunch the
		// agent after the throttle expired. A further 140 bytes did.
		if s.cantReceive || !s.ready(false) {
			return
		}
		if due := prev.nextJobStart(); due.After(m.clock.now()) {
			m.scheduleActivation(key, due)
			return
		}
	}
	m.launchSocketJob(p, key, job)
}

func (p *Process) isJob(key string) bool {
	return p.plist != nil && !p.plist.legacy && p.appInstance == "" && p.appClient == nil &&
		p.plist.key() == key
}

// lastJob finds a plist job in its own domain, excluding legacy
// submissions and independently running instances.
func (m *Machine) lastJob(key string, skip *Process) *Process {
	for _, q := range slices.Backward(m.procs) {
		if q != skip && q.isJob(key) {
			return q
		}
	}
	return nil
}

func (p *Process) nextJobStart() time.Time {
	delay := pathJobThrottle
	if pl := p.plist.plist; pl != nil {
		if raw, has := pl.raw["ThrottleInterval"]; has {
			n, ok := plistInt(raw)
			if !ok {
				stopKind(StopUnimplemented, "launchd ThrottleInterval %v for %s", raw, p.plist.Label)
			}
			// launchd accepts unsigned 32-bit intervals. On macOS 27.2.1,
			// -1 and 2^32+2 both gave the default ten seconds. Zero gave one.
			if n >= 0 && n <= 1<<32-1 {
				delay = time.Duration(max(n, 1)) * time.Second
			}
		}
	}
	return p.began.Add(delay)
}

// A zero deadline reserves a launch until the deferred start runs.
func (m *Machine) scheduleActivation(key string, due time.Time) {
	if m.activationDue == nil {
		m.activationDue = make(map[string]time.Time)
	}
	m.activationDue[key] = due
}

func (m *Machine) readySocketJob(key string) *SocketJob {
	for _, files := range m.jobSockets[key] {
		for _, f := range files {
			if job := m.socketJobs[f.sock]; job != nil && !f.sock.cantReceive && f.sock.ready(false) {
				return job
			}
		}
	}
	return nil
}

func (m *Machine) socketJobEnded(p *Process) {
	if p.plist == nil || p.plist.legacy || p.appInstance != "" || p.appClient != nil || len(m.socketJobs) == 0 {
		return
	}
	key := p.plist.key()
	if m.readySocketJob(key) != nil {
		m.scheduleActivation(key, p.nextJobStart())
	}
}

func (m *Machine) startActivationJobs(now time.Time) (until time.Time) {
	if len(m.activationDue) == 0 {
		return
	}
	main := m.Main()
	if !m.warming && (main == nil || main.exited) {
		return
	}
	for _, key := range slices.Sorted(maps.Keys(m.activationDue)) {
		due := m.activationDue[key]
		if due.IsZero() {
			continue
		}
		if due.After(now) {
			until = earlier(until, due)
			continue
		}
		delete(m.activationDue, key)
		if match := m.pendingMatches[key]; match != nil {
			m.launchMatchJob(main, match)
		} else if job := m.readySocketJob(key); job != nil {
			m.launchSocketJob(main, key, job)
		} else {
			m.restartExitedJob(key)
		}
	}
	return
}

func (m *Machine) launchSocketJob(p *Process, key string, job *SocketJob) {
	g, err := away(m.clock, job.Start)
	if err != nil {
		stopf("looking for the build's %s: %v", job.Label, err)
	}
	if g == nil {
		if p == nil {
			stopKind(StopUnimplemented, "launchd could not resolve the socket job %s", job.Label)
		}
		p.unimplemented("launchd could not resolve the socket job "+job.Label, nil)
		return
	}
	if p != nil {
		p.note("  launchd starts %s for its socket", g.Executable)
	}
	m.scheduleActivation(key, time.Time{})
	m.demand(nil, job.Label, g, job.Agent)
}

// makeJobSockets supplies a newly started job with any groups that
// launchd did not already bind while loading the job.
func (m *Machine) makeJobSockets(p *Process) {
	if p.plist == nil || p.plist.plist == nil || p.plist.Agent && !aquaSockets(p.plist.plist, p.cache.Platform.Embedded()) {
		return
	}
	if m.jobSockets == nil {
		m.jobSockets = map[string]map[string][]*socketFD{}
	}
	key := p.plist.key()
	if m.jobSockets[key] == nil {
		m.jobSockets[key] = map[string][]*socketFD{}
	}
	for _, name := range slices.Sorted(maps.Keys(p.plist.plist.Sockets)) {
		if _, made := m.jobSockets[key][name]; made {
			continue
		}
		files := m.makeJobSocketGroup(p, p.plist.Label, p.plist.Agent, name, p.plist.plist.Sockets[name])
		if files != nil {
			m.jobSockets[key][name] = files
		}
	}
}

// A service name comes from the same release as the job. The host's
// resolver and networking stack are never consulted.
func (m *Machine) launchPort(service string, datagram bool) (uint16, bool) {
	if strings.Trim(service, "0123456789") == "" {
		port, err := strconv.ParseUint(service, 10, 16)
		return uint16(port), err == nil
	}
	if m.cfg.launchService == nil {
		return 0, false
	}
	protocol := "tcp"
	if datagram {
		protocol = "udp"
	}
	port, ok, err := away3(m.clock, func() (uint16, bool, error) { return m.cfg.launchService(service, protocol) })
	if err != nil {
		stopf("looking up %s service %s: %v", protocol, service, err)
	}
	return port, ok
}

func (m *Machine) makeJobSocketGroup(p *Process, label string, agent bool, name string, declared any) []*socketFD {
	list, ok := jobSocketsOf(declared)
	if !ok {
		return nil
	}
	// A temporary launch agent on macOS 27.2.1 received a Unix stream,
	// IPv4 localhost stream and Unix datagram in reverse declaration order.
	// Keep declaration order here. takeJobSockets reverses the whole group.
	files := make([]*socketFD, 0, len(list)) // nil signals failure, empty is a valid reply
	var cleanup []func()
	complete := false
	defer func() {
		if complete {
			return
		}
		for _, remove := range slices.Backward(cleanup) {
			remove()
		}
		for _, prev := range files {
			p.dropFD(prev)
		}
	}()
	var secure map[string]string
	for _, entry := range list {
		if key := entry.secureKey; key != "" {
			if !agent || secure[key] != "" || m.socketEnv[key] != "" {
				return nil
			}
			path, undo := p.secureSocketPath(name)
			if undo == nil {
				return nil
			}
			cleanup = append(cleanup, undo)
			entry.path = path
			if secure == nil {
				secure = make(map[string]string)
			}
			secure[key] = path
		}
		f, unlink := m.makeJobSocket(p, entry, label, agent)
		if f == nil {
			return nil
		}
		if unlink != nil {
			cleanup = append(cleanup, unlink)
		}
		files = append(files, f)
	}
	if len(secure) > 0 {
		if m.socketEnv == nil {
			m.socketEnv = make(map[string]string)
		}
		maps.Copy(m.socketEnv, secure)
	}
	complete = true
	return files
}

// A macOS 27.2.1 Aqua agent had a separate private directory per
// SecureSocketWithKey, with the group name as the socket basename.
// launchd uses mkdtemp below /var/run. Create it inside the guest mount.
func (p *Process) secureSocketPath(name string) (string, func()) {
	const prefix = "/var/run/com.apple.launchd."
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") || len(prefix)+10+1+len(name) > localAddress-3 {
		return "", nil
	}
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var suffix [10]byte
	for i := range suffix {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			stopf("launchd socket directory: %v", err)
		}
		suffix[i] = letters[n.Int64()]
	}
	dir := prefix + string(suffix[:])
	t, ok := p.writableTarget(dir)
	if !ok || t.ensureParentUpper(p) != nil {
		return "", nil
	}
	if _, err := t.lstat(); err == nil || t.root.Mkdir(t.rel, 0700) != nil {
		return "", nil
	}
	undo := func() {
		forget := p.forgetting(t)
		err := t.root.Remove(t.rel)
		forget(err == nil)
		if err != nil {
			stopf("removing incomplete launchd directory %s: %v", dir, err)
		}
	}
	var st syscall.Stat_t
	if err := t.statRaw(false, &st); err != nil {
		undo()
		return "", nil
	}
	p.created(t)
	p.m.own(hostFileOf(&st), Owner{p.m.user.uid, 0})
	p.m.recordOwner(t, hostFileOf(&st))
	return dir + "/" + name, undo
}

// Generated paths are inherited by the user domain before the agent
// starts. An explicit job environment entry wins, as measured in Aqua.
func (p *Process) socketEnvironment(env []string) []string {
	if !p.inUserDomain() || len(p.m.socketEnv) == 0 {
		return env
	}
	out := slices.Clip(env)
	for _, key := range slices.Sorted(maps.Keys(p.m.socketEnv)) {
		if !slices.ContainsFunc(env, func(entry string) bool { return strings.HasPrefix(entry, key+"=") }) {
			out = append(out, key+"="+p.m.socketEnv[key])
		}
	}
	return out
}

// Closing a Unix socket leaves its path behind. Return a way to undo
// the creation if a later member of the group cannot bind.
func (m *Machine) makeJobSocket(p *Process, s jobSocket, label string, agent bool) (*socketFD, func()) {
	if s.service != "" {
		port, ok := m.launchPort(s.service, s.datagram)
		if !ok {
			return nil, nil
		}
		if s.datagram {
			return m.makeJobUDP(p, port, s), nil
		}
		f, _ := m.makeJobTCP(p, port, s)
		return f, nil
	}
	t, ok := p.writableTarget(s.path)
	if !ok || len(s.path) > localAddress-3 {
		return nil, nil
	}
	if err := t.ensureParentUpper(p); err != nil {
		return nil, nil
	}
	if _, err := t.lstat(); err == nil {
		return nil, nil
	}
	h, err := openInRoot(t.root, t.rel, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0o600)
	if err != nil {
		p.note("  launchd could not make the socket %s: %v", s.path, err)
		return nil, nil
	}
	defer syscall.Close(h)
	wasHidden := t.mt.hasOverlay() && t.mt.whiteouts[cleanRel(t.rel)]
	unlink := func() {
		forget := p.forgetting(t)
		err := t.root.Remove(t.rel)
		forget(err == nil)
		if err != nil {
			stopf("removing incomplete launchd socket %s: %v", s.path, err)
		}
		if wasHidden {
			t.mt.setWhiteout(t.rel)
		}
	}
	if wasHidden {
		t.mt.clearWhiteout(t.rel)
	}
	var st syscall.Stat_t
	if syscall.Fstat(h, &st) != nil || syscall.Fchmod(h, s.mode) != nil {
		unlink()
		return nil, nil
	}
	m.pipes++
	pair := &socketPair{id: m.pipes}
	nobody := &socket{pair: pair, second: true}
	name := make([]byte, localAddress) // a whole sockaddr_un, as the job is told its name is
	name[0], name[1] = localAddress, domainLocal
	copy(name[2:], s.path)
	lb := localBase{name: name, bound: true}
	var one *socket
	if s.datagram {
		one = &socket{proto: &datagrams{localBase: lb}, pair: pair, lastPID: launchdPID}
	} else {
		// launchd is who listens: root, in the one group 0, as a connection to cupsd's socket
		// has it in a virtual machine (macOS 27.2).
		cred := make([]byte, 76)
		cred[8], cred[12] = 1, 0
		one = &socket{
			proto:   &localStream{localBase: lb, lone: true, listening: true, backlog: mostWaiting, listenCred: cred},
			pair:    pair,
			lastPID: launchdPID,
		}
	}
	one.peer, nobody.peer = nobody, one
	m.sockets[hostFileOf(&st)] = one
	p.created(t)
	// macOS 27.2.1 launchctl print and stat agree on the installed
	// FilesystemUI agent's listener: user:wheel, present with zero runs.
	// A hand-loaded agent instead got the user's primary group and ran
	// at setup. Both the daemon and user probes saw root peer credentials.
	owner := Owner{0, 1}
	if agent {
		owner = Owner{m.user.uid, 0}
	}
	m.own(hostFileOf(&st), owner)
	m.recordOwner(t, hostFileOf(&st))
	p.note("  launchd listens at %s for %s", s.path, label)
	const readWrite = 2 // O_RDWR
	return newSocketFD(one, readWrite), unlink
}

// activateSocket answers a process that asks launchd for its sockets of a name.
func (m *Machine) activateSocket(p *Process, request, reply *xpcDictionary) bool {
	name, named := request.values["name"].(string)
	if !named {
		reply.set("error", int64(eINVAL))
		return true
	}
	if p.plist == nil || p.plist.plist == nil {
		reply.set("error", int64(3))
		return true
	}
	declared, has := p.plist.plist.Sockets[name]
	switch {
	case !has:
		reply.set("error", int64(3))
		return true
	case p.plist.Agent && !aquaSockets(p.plist.plist, p.cache.Platform.Embedded()):
		p.unimplemented("launchd socket activation outside Aqua for agent "+p.plist.Label, nil)
		return false
	case p.socketsTaken[name]:
		reply.set("error", int64(37))
		return true
	}
	m.makeJobSockets(p)
	files := m.jobSockets[p.plist.key()][name]
	if _, ok := jobSocketsOf(declared); !ok || files == nil {
		p.unimplemented("launchd could not create the declared socket group "+p.plist.Label+"/"+name, nil)
		return false
	}
	reply.set("port", p.takeJobSockets(name, files))
	return true
}

// takeJobSockets transfers a reference to each socket via a fileport.
// Launchd keeps its own reference. Like duplicateFD for a socket, this
// cannot fail after validation because no host descriptor is opened.
func (p *Process) takeJobSockets(name string, files []*socketFD) []any {
	if p.socketsTaken[name] {
		return []any{}
	}
	ports := make([]any, 0, len(files))
	for _, f := range slices.Backward(files) {
		f.retain()
		ports = append(ports, xpcPort{xpcFD, p.sendRight(&port{m: p.m, object: &fileport{p: p, file: f}})})
	}
	if p.socketsTaken == nil {
		p.socketsTaken = map[string]bool{}
	}
	p.socketsTaken[name] = true
	return ports
}

// launch_socket_service_check_in (101) returns every socket group.
// On macOS 27.2.1 a temporary job with stream and datagram listeners
// received descriptors last first. A name already claimed by 805 or
// 101 remained in Sockets with an empty array. No MachServices came back.
// limit(unmeasured): Routine 101 was measured in Aqua. Daemons use their System session and the same socket transfer as the measured launch_activate_socket.
func (m *Machine) socketCheckIn(p *Process, reply *xpcDictionary) bool {
	response := m.jobCheckInResponse(p)
	if response == nil {
		return false
	}
	reply.set("response", response)
	return true
}

func (m *Machine) jobCheckInResponse(p *Process) *xpcDictionary {
	job := p.plist
	if job == nil || job.plist == nil || job.plist.xpcService || job.plist.submitted != nil || job.plist.ext != nil {
		return nil
	}
	last, ok := p.jobWaitStatus()
	if !ok {
		return nil
	}
	session := "System"
	switch {
	case job.Agent && len(job.plist.Sockets) != 0 && (p.domain != nil || !aquaSockets(job.plist, p.cache.Platform.Embedded())):
		p.unimplemented("launchd socket check-in outside Aqua for agent "+job.Label, nil)
		return nil
	case p.domain != nil:
		// Another user's domain is of the Background session, as an agent bootstrapped in user/55
		// is told of a plist naming Background alone or Aqua and Background (macOS 27.3).
		session = "Background"
	case job.Agent:
		session = "Aqua"
	}
	if job.Session != "" && job.Session != session {
		return nil
	}
	names := slices.Sorted(maps.Keys(job.plist.Sockets))
	// Validate the entire reply before handing out any fileports.
	for _, name := range names {
		if _, ok := jobSocketsOf(job.plist.Sockets[name]); !ok {
			p.unimplemented("launchd socket check-in for unsupported group "+job.Label+"/"+name, nil)
			return nil
		}
	}
	if len(names) > 0 {
		m.makeJobSockets(p)
	}
	files := m.jobSockets[job.key()]
	for _, name := range names {
		if files[name] == nil {
			p.unimplemented("launchd socket check-in for unavailable path group "+job.Label+"/"+name, nil)
			return nil
		}
	}
	sockets := &xpcDictionary{}
	for _, name := range names {
		sockets.set(name, p.takeJobSockets(name, files[name]))
	}
	response := p.checkInResponse(session, last).set("Sockets", sockets)
	for _, name := range []string{"StandardOutPath", "StandardErrorPath"} {
		if path, ok := job.plist.raw[name].(string); ok {
			response.set(name, path)
		}
	}
	return response
}

// A localhost dgram launch agent on macOS 27.2.1 received a blocking
// O_RDWR socket with SO_REUSEADDR, no SO_REUSEPORT, ordinary UDP buffers
// and the first datagram still queued. Both TCP and UDP on ::1 had IPV6_V6ONLY.
func (m *Machine) makeJobUDP(p *Process, port uint16, spec jobSocket) *socketFD {
	s := m.udpEnd(spec.six, true)
	s.lastPID = launchdPID
	u := s.udpProto()
	u.only, u.reuse = spec.six && !spec.dual, true
	// Measured on macOS 27.2.1. IPv4 uses IP_RECVDSTADDR and
	// IP_RECVIF separately. IPv6 uses IPV6_RECVPKTINFO.
	if spec.packetInfo {
		if spec.six {
			u.kept[[2]uint64{levelSix, 61}] = 1
		} else {
			u.kept[[2]uint64{0, 7}] = 1
			u.kept[[2]uint64{0, 20}] = 1
		}
	}
	u.info.Anonymous = port == 0
	u.ephemeral = spec.wildcard && port == 0
	if port == 0 {
		port = m.udpChosen()
		if port == 0 {
			return nil
		}
	} else if may, unmeasured := m.udpBindable(s, port, spec.wildcard, false); !may {
		if unmeasured != "" {
			p.unimplemented("launchd binding a UDP socket to "+unmeasured, []uint64{uint64(port)})
		}
		return nil
	}
	m.udpHold(s, port, spec.wildcard)
	p.nstatOpened(s, nstatUDP)
	const readWrite = 2 // O_RDWR
	return newSocketFD(s, readWrite)
}
