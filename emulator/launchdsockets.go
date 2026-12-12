package emulator

import (
	"maps"
	"slices"
	"syscall"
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
// and they stay when the job has ended). Here that is so of the daemons of the build's own
// that the machine was told to start on demand, by a pattern their label matches
// (Config.SocketJobs), from when the first program starts; of another job they are made when
// it starts. A job that has ended is not started a second time by its sockets. For how many
// launchd lets wait was not measured, and is as many as may. A socket with no path (of the
// Internet, by a port's name) is not made, and to ask for it stops.

// jobSocket is one socket of a job's plist that has a path.
type jobSocket struct {
	path     string
	mode     uint32
	datagram bool
}

// jobSocketsOf reads the sockets a plist has by a name: ok is false of one that is not a
// path's alone, or has a key that was not measured.
func jobSocketsOf(declared any) (list []jobSocket, ok bool) {
	entries, many := declared.([]any)
	if !many {
		entries = []any{declared}
	}
	for _, entry := range entries {
		keys, isDict := entry.(map[string]any)
		if !isDict {
			return nil, false
		}
		s := jobSocket{mode: 0o666}
		for key, value := range keys {
			switch text, _ := value.(string); {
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
		if s.path == "" {
			return nil, false
		}
		list = append(list, s)
	}
	return list, true
}

// loadJobSockets has launchd listen for the daemons it starts by their sockets, once, as the
// first program starts.
func (m *Machine) loadJobSockets(p *Process) {
	if m.socketsLoaded || m.cfg.SocketJobs == nil {
		return
	}
	m.socketsLoaded = true
	jobs, err := away(m.clock, m.cfg.SocketJobs)
	if err != nil {
		stopf("looking for the build's daemons that have sockets: %v", err)
	}
	if m.jobSockets == nil {
		m.jobSockets, m.socketJobs = map[string]map[string][]*socketFD{}, map[*socket]*SocketJob{}
	}
	for i := range jobs {
		job := &jobs[i]
		for _, name := range slices.Sorted(maps.Keys(job.Sockets)) {
			list, ok := jobSocketsOf(job.Sockets[name])
			if !ok {
				continue
			}
			var files []*socketFD
			for _, s := range list {
				f, ok := m.makeJobSocket(p, s, job.Label)
				if !ok {
					files = nil
					break
				}
				files = append(files, f)
			}
			if files == nil {
				continue
			}
			if m.jobSockets[job.Label] == nil {
				m.jobSockets[job.Label] = map[string][]*socketFD{}
			}
			m.jobSockets[job.Label][name] = files
			for _, f := range files {
				m.socketJobs[f.sock] = job
			}
		}
	}
}

// socketAsked is someone connecting or sending to a socket: launchd starts the job it listens
// there for, if it has not been started.
func (m *Machine) socketAsked(p *Process, s *socket) {
	job := m.socketJobs[s]
	if job == nil || m.jobStarts[job.Label] > 0 {
		return
	}
	delete(m.socketJobs, s)
	for other, whose := range m.socketJobs {
		if whose == job {
			delete(m.socketJobs, other)
		}
	}
	g, err := away(m.clock, job.Start)
	if err != nil {
		stopf("looking for the build's %s: %v", job.Label, err)
	}
	if g == nil {
		return
	}
	p.note("  launchd starts %s for its socket", g.Executable)
	m.deferred = append(m.deferred, func() {
		started, err := m.start(*g)
		if err != nil {
			stopf("starting %s for its socket: %v", g.Executable, err)
		}
		started.demanded = true
	})
}

// makeJobSockets makes the sockets of a job that has just started, those that have a path and
// are not there from an earlier run of it. One whose path cannot be had (something is there,
// or nothing can be made there) is not made, and to ask for it stops.
func (m *Machine) makeJobSockets(p *Process) {
	if p.plist == nil || p.plist.plist == nil {
		return
	}
	if m.jobSockets == nil {
		m.jobSockets = map[string]map[string][]*socketFD{}
	}
	label := p.plist.Label
	if m.jobSockets[label] == nil {
		m.jobSockets[label] = map[string][]*socketFD{}
	}
	for _, name := range slices.Sorted(maps.Keys(p.plist.plist.Sockets)) {
		if _, made := m.jobSockets[label][name]; made {
			continue
		}
		list, ok := jobSocketsOf(p.plist.plist.Sockets[name])
		if !ok {
			continue
		}
		var files []*socketFD
		for _, s := range list {
			f, ok := m.makeJobSocket(p, s, label)
			if !ok {
				files = nil
				break
			}
			files = append(files, f)
		}
		if files != nil {
			m.jobSockets[label][name] = files
		}
	}
}

// makeJobSocket makes one socket as launchd does: bound to its path and, a stream socket,
// listening, the file root's and the group daemon's with the mode asked.
func (m *Machine) makeJobSocket(p *Process, s jobSocket, label string) (*socketFD, bool) {
	t, ok := p.writableTarget(s.path)
	if !ok || len(s.path) > localAddress-3 {
		return nil, false
	}
	if err := t.ensureParentUpper(p); err != nil {
		return nil, false
	}
	if _, err := t.lstat(); err == nil {
		return nil, false
	}
	h, err := openInRoot(t.root, t.rel, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0o600)
	if err != nil {
		p.note("  launchd could not make the socket %s: %v", s.path, err)
		return nil, false
	}
	if t.mt.hasOverlay() {
		t.mt.clearWhiteout(t.rel)
	}
	defer syscall.Close(h)
	var st syscall.Stat_t
	if syscall.Fstat(h, &st) != nil || syscall.Fchmod(h, s.mode) != nil {
		return nil, false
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
	m.own(hostFileOf(&st), Owner{0, 1})
	p.note("  launchd listens at %s for %s", s.path, label)
	const readWrite = 2 // O_RDWR
	return newSocketFD(one, readWrite), true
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
	case p.socketsTaken[name]:
		reply.set("error", int64(37))
		return true
	}
	m.makeJobSockets(p)
	files := m.jobSockets[p.plist.Label][name]
	if _, ok := jobSocketsOf(declared); !ok || files == nil {
		p.unimplemented("a socket of a job's that launchd is to listen at and that has no path, or whose path could not be had: "+name, nil)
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
	if job == nil || job.plist == nil || job.plist.xpcService || job.plist.submitted != nil || job.plist.ext != nil || !job.legacy && m.jobStarts[job.Label] > 1 {
		return nil
	}
	session := "System"
	if job.Agent {
		if len(job.plist.Sockets) != 0 {
			p.unimplemented("launchd socket check-in for agent "+job.Label, nil)
			return nil
		}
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
	files := m.jobSockets[job.Label]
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
	response := p.checkInResponse(session).set("Sockets", sockets)
	for _, name := range []string{"StandardOutPath", "StandardErrorPath"} {
		if path, ok := job.plist.raw[name].(string); ok {
			response.set(name, path)
		}
	}
	return response
}
