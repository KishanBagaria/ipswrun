package emulator

import (
	"fmt"
	"slices"
)

type bootstrapKind uint8

const (
	bootstrapSystem bootstrapKind = iota + 1
	bootstrapUser
)

// Select the domain before set-ID execution changes credentials.
func initialBootstrap(uid uint32, job *Job, systemSession bool) bootstrapKind {
	if systemSession || uid == 0 || job != nil && !job.Agent {
		return bootstrapSystem
	}
	return bootstrapUser
}

func (p *Process) inUserDomain() bool {
	return p.userSession || p.initialDomain == bootstrapUser
}

// A per-user bootstrap is shared by processes in that domain. The
// system domain is its own parent. Neither right belongs to a job.
func (m *Machine) userBootstrap(uid uint32) *port {
	if m.userBootstraps == nil {
		m.userBootstraps = make(map[uint32]*port)
	}
	if m.userBootstraps[uid] == nil {
		m.userBootstraps[uid] = &port{m: m}
	}
	return m.userBootstraps[uid]
}

func (m *Machine) bootstrapOwner(q *port) (uid uint32, system, known bool) {
	if q != nil && q.owner == nil {
		if q == m.systemBootstrap {
			return 0, true, true
		}
		for id, domain := range m.userBootstraps {
			if domain == q {
				return id, false, true
			}
		}
	}
	return 0, false, false
}

func (p *Process) bootstrapDomain(name uint32) (uid uint32, system, known bool) {
	if r := p.names[name]; r != nil && r.sends > 0 {
		return p.m.bootstrapOwner(r.port)
	}
	return 0, false, false
}

// macOS resolves an explicit user domain before dispatch. The login and
// root domains exist independently of whether anyone requested their ports.
// An absent domain returns a bare error, unlike a denied service lookup.
func (m *Machine) userDomainError(p *Process, request *xpcDictionary) int64 {
	handle, ok := request.values["handle"].(uint64)
	if !ok {
		return eINVAL
	}
	if handle <= 1<<32-1 && m.userSessions[uint32(handle)] {
		return m.sessionDomainAsked(p, uint32(handle))
	}
	if handle != 0 && handle != uint64(m.user.uid) && (handle > 1<<32-1 || m.userBootstraps[uint32(handle)] == nil) {
		return ePERM
	}
	return 0
}

// sessionDomainAsked stops the run at a call in the domain of a user that root made in a
// session (routine 839), whose agents are not loaded here, however the domain is named: by its
// user, or by its port.
func (m *Machine) sessionDomainAsked(p *Process, uid uint32) int64 {
	p.unimplemented(fmt.Sprintf("launchd asked of user %d's domain, which root had made in a session (routine 839) and which keeps none of its agents here", uid), nil)
	return eNOSYS
}

func (p *Process) canLookupUser(uid uint32) bool {
	return p.uid == 0 || p.uid == uid || p.hasBoolEntitlement("com.apple.private.xpc.launchd.per-user-lookup")
}

// Measured in tests/kernel/system/userbootstrap.c on macOS. The system
// domain validates the unsigned uid before checking the caller.
// limit(unmeasured): Root and entitled per-user lookups follow macOS launchd's policy. Only the logged-in user has an agent namespace.
func (p *Process) lookupUserBootstrap(request, reply *xpcDictionary) (bare bool) {
	kind, typed := request.values["type"].(uint64)
	handle, named := request.values["handle"].(uint64)
	uid, supplied := request.values["uid"].(uint64)
	switch {
	case !typed || !named:
		reply.set("error", int64(eINVAL))
		return true
	case kind == 2 && !p.cache.Platform.Embedded():
		if err := p.m.userDomainError(p, request); err != 0 {
			reply.set("error", err)
			return true
		}
		reply.set("error", int64(125))
	case kind == 7 || kind == 2 && handle == uint64(p.m.user.uid):
		reply.set("error", int64(125))
	case kind != 1 || handle != 0:
		p.unimplemented("launchd per-user lookup in an unmeasured domain", []uint64{kind, handle})
		reply.set("error", int64(eNOSYS))
	case !supplied:
		reply.set("error", int64(eINVAL))
	case !p.canLookupUser(uint32(uid)):
		reply.set("error", int64(144))
	case uint32(uid) == ^uint32(0):
		reply.set("error", int64(ePERM))
	default:
		reply.set("port", xpcPort{xpcSend, p.sendRight(p.m.userBootstrap(uint32(uid)))})
	}
	return false
}

func (p *Process) bootstrapParent(name uint32, reply *xpcDictionary) {
	m := p.m
	switch name {
	case 0:
		reply.set("error", int64(sendInvalidDest))
	case bootstrapPort:
		if !p.cache.Platform.Embedded() && p.inUserDomain() {
			reply.set("parent", xpcPort{xpcSend, p.sendRight(m.userBootstrap(m.user.uid))})
		} else {
			reply.set("parent", xpcPort{xpcSend, bootstrapPort})
		}
	default:
		if _, _, ok := p.bootstrapDomain(name); !ok {
			reply.set("error", int64(112))
			return
		}
		if m.systemBootstrap == nil {
			m.systemBootstrap = &port{m: m}
		}
		reply.set("parent", xpcPort{xpcSend, p.sendRight(m.systemBootstrap)})
	}
}

type jobLookup func(label string, bundles bool) (daemon, agent *Job, err error)

// Routine 811 looks up a job label, not a Mach service name. An idle job
// is loaded too. On macOS the user domain (2) holds Background agents,
// while the GUI domain (8) holds Aqua agents, including the default session.
// limit(unmeasured): Routine 811 uses macOS session selection on iOS and treats the caller's user bootstrap as Aqua outside Background agents.
func (m *Machine) jobLoaded(p *Process, domain uint64, label string) bool {
	if domain == 6 || domain == 7 {
		domain = 1
		if p.inUserDomain() {
			domain = 8
			if p.plist != nil && p.plist.inLaunchDomain(2) {
				domain = 2
			}
		}
	}
	return m.jobLoadedIn(domain, label)
}

func (m *Machine) jobLoadedIn(domain uint64, label string) bool {
	if label == "" {
		return false
	}
	if m.cfg.jobsByLabel != nil {
		daemon, agent, err := m.cfg.jobsByLabel(label, true)
		if err != nil {
			stopf("the build's launchd jobs: %v", err)
		}
		if daemon != nil && daemon.inLaunchDomain(domain) || agent != nil && agent.inLaunchDomain(domain) {
			return true
		}
	} else if domain == 1 && m.cfg.JobByLabel != nil {
		daemon, _, err := m.cfg.JobByLabel(label)
		if err != nil {
			stopf("the build's launchd jobs: %v", err)
		}
		if daemon != nil {
			return true
		}
	}
	if job := m.legacyIdle[jobKey(label, domain != 1)]; job != nil && job.inLaunchDomain(domain) {
		return true
	}
	if proc := m.legacyProcess(label, domain != 1); proc != nil && proc.plist.inLaunchDomain(domain) {
		return true
	}
	for _, proc := range m.procs {
		if j := proc.plist; !proc.exited && j != nil && !j.legacy && j.Label == label && j.inLaunchDomain(domain) {
			return true
		}
	}
	return false
}

func (j *Job) inLaunchDomain(domain uint64) bool {
	if j.plist != nil && j.plist.xpcService {
		return !j.plist.application && (j.Agent && domain == 2 || !j.Agent && domain == 1)
	}
	if !j.Agent {
		return domain == 1
	}
	var session any
	if j.plist != nil {
		session = j.plist.LimitLoadToSessionType
	} else if j.Session != "" {
		session = j.Session
	}
	switch domain {
	case 2:
		if list, ok := session.([]any); ok {
			return slices.Contains(list, any("Background"))
		}
		return session == "Background"
	case 8:
		return aquaEventAgent(session, false)
	}
	return false
}

// userContext answers launchd's routine 835, by which launchctl asuser asks what to start a
// program with in a user's context: the user's bootstrap ("bootstrap") and the number of the
// audit session the user is logged in to ("audit"), which launchctl joins by its port. As
// measured on macOS 27.2 (26B123, a virtual Mac with its user logged in at the screen,
// tests/kernel/system/usercontext.c): a user asking of themselves, and root of anyone, are
// answered; a user asking of another user, root among them, is refused (1).
//
// limit(divergence): launchd also gives the logged-in user's context a right to send to the exception port of its domain ("exception"), which launchctl sets on the program it starts; launchd keeps no such port here, and the program has none.
// limit(unmeasured): the machine's user is taken to be logged in, to the session the login window logs them in to; root asking of any other user, root among them, is answered on a Mac with a bootstrap and an audit session (the user's own, or a new one for a user with no login), which is not done here and stops the run, as does a request of another shape.
func (p *Process) userContext(request, reply *xpcDictionary) bool {
	m := p.m
	kind, typed := request.values["type"].(uint64)
	handle, named := request.values["handle"].(uint64)
	uid, supplied := request.values["uid"].(uint64)
	switch {
	case !typed || !named || !supplied || kind != 1 || handle != 0 || len(request.keys) != 3 || p.cache.Platform.Embedded():
		p.unimplemented(fmt.Sprintf("launchd 835 (a user's context) with %v: only a uid in the system's domain, on a Mac, was measured", request), nil)
		return false
	case p.uid != 0 && uint32(uid) != p.uid:
		reply.set("error", int64(ePERM))
	case uint32(uid) != m.user.uid:
		p.unimplemented(fmt.Sprintf("launchd 835 (a user's context) of uid %d, who is not logged in: a new audit session on a Mac, not measured", uid), nil)
		return false
	default:
		reply.set("bootstrap", xpcPort{xpcSend, p.sendRight(m.userBootstrap(uint32(uid)))})
		reply.set("audit", uint64(m.userAuditSession()))
	}
	return true
}

// userSession is routine 839: launchd asked by root, in the system's domain, to make a user's
// domain in a session ({type 1, handle 0, flags 0, properties: {type 2, handle uid, session}}),
// as cmio.registerassistantservice asks for user 262 in Background. As measured in a macOS 27.2
// virtual machine, a user without a domain has one made, whatever the session is called (empty
// answer); asked again, or of a user with a domain, in that session or another, 37 (EALREADY);
// asked by another user, 1 (EPERM). Neither answer says whose request it was.
//
// limit(diverge): the domain is only remembered: the agents of its session are not loaded for that user, as launchd loads them, and what is asked of it after stops the run.
func (m *Machine) userSession(p *Process, request, reply *xpcDictionary) bool {
	props, ok := request.values["properties"].(*xpcDictionary)
	if !ok || props == nil {
		return false
	}
	session, named := props.values["session"].(string)
	kind, typed := request.values["type"].(uint64)
	handle, handled := request.values["handle"].(uint64)
	flags, flagged := request.values["flags"].(uint64)
	userKind, userTyped := props.values["type"].(uint64)
	user, given := props.values["handle"].(uint64)
	if len(request.keys) != 4 || !typed || kind != 1 || !handled || handle != 0 || !flagged || flags != 0 ||
		len(props.keys) != 3 || !userTyped || userKind != 2 || !given || user > 1<<32-1 || !named || session == "" ||
		p.cache == nil || p.cache.Platform.Embedded() {
		return false
	}
	uid := uint32(user)
	switch {
	case p.uid != 0:
		reply.set("error", int64(ePERM))
	case uid == m.user.uid || m.userSessions[uid]:
		reply.set("error", int64(eALREADY))
	case uid == 0:
		return false // root's domain is there on a Mac running, but whether it is by then was not measured
	default:
		if m.userSessions == nil {
			m.userSessions = map[uint32]bool{}
		}
		m.userSessions[uid] = true
	}
	return true
}
