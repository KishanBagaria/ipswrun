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
// Not as a Mac's: launchd makes them there when the job is loaded and starts the job when
// someone connects or sends; here they are made when the job starts, and nobody is started by
// them. For how many launchd lets wait was not measured, and is as many as may. A socket with
// no path (of the Internet, by a port's name) is not made, and to ask for it stops.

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

// makeJobSockets makes the sockets of a job that has just started, those that have a path and
// are not there from an earlier run of it. One whose path cannot be had (something is there,
// or nothing can be made there) is not made, and to ask for it stops.
func (m *Machine) makeJobSockets(p *Process) {
	if p.plist == nil || p.plist.plist == nil {
		return
	}
	if m.jobSockets == nil {
		m.jobSockets = map[string]map[string][]*fd{}
	}
	label := p.plist.Label
	if m.jobSockets[label] == nil {
		m.jobSockets[label] = map[string][]*fd{}
	}
	for _, name := range slices.Sorted(maps.Keys(p.plist.plist.Sockets)) {
		if _, made := m.jobSockets[label][name]; made {
			continue
		}
		list, ok := jobSocketsOf(p.plist.plist.Sockets[name])
		if !ok {
			continue
		}
		var files []*fd
		for _, s := range list {
			f, ok := m.makeJobSocket(p, s)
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
func (m *Machine) makeJobSocket(p *Process, s jobSocket) (*fd, bool) {
	t, ok := p.writableTarget(s.path)
	if !ok || len(s.path) > localAddress-3 {
		return nil, false
	}
	h, err := openInRoot(t.root, t.rel, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0o600)
	if err != nil {
		p.note("  launchd could not make the socket %s: %v", s.path, err)
		return nil, false
	}
	defer syscall.Close(h)
	var st syscall.Stat_t
	if syscall.Fstat(h, &st) != nil || syscall.Fchmod(h, s.mode) != nil {
		return nil, false
	}
	m.pipes++
	pair := &socketPair{id: m.pipes}
	one, nobody := &socket{pair: pair, lone: !s.datagram}, &socket{pair: pair, second: true}
	one.peer, nobody.peer = nobody, one
	if s.datagram {
		one.datagram = &datagrams{}
	} else {
		one.listening, one.backlog = true, mostWaiting
	}
	one.name = make([]byte, localAddress) // a whole sockaddr_un, as the job is told its name is
	one.name[0], one.name[1] = localAddress, domainLocal
	copy(one.name[2:], s.path)
	one.bound = true
	m.sockets[hostFileOf(&st)] = one
	p.created(t)
	m.own(hostFileOf(&st), Owner{0, 1})
	p.note("  launchd listens at %s for %s", s.path, p.plist.Label)
	const readWrite = 2 // O_RDWR
	return &fd{kind: socketFD, sock: one, flags: readWrite, refs: 1}, true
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
	var ports []any
	for _, f := range slices.Backward(files) {
		dup, err := f.duplicate()
		if err != nil {
			return false
		}
		ports = append(ports, xpcPort{xpcFD, p.sendRight(&port{m: m, object: &fileport{p: p, file: dup}})})
	}
	if p.socketsTaken == nil {
		p.socketsTaken = map[string]bool{}
	}
	p.socketsTaken[name] = true
	reply.set("port", ports)
	return true
}
