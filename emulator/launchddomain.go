package emulator

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type bootstrapKind uint8

const (
	bootstrapSystem bootstrapKind = iota + 1
	bootstrapUser
	bootstrapOtherUser // the domain of a user other than the run's (Process.domain)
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

// userDomain is the domain launchd keeps for a user other than the one the run is for: as
// measured in a macOS 27.3 virtual machine (launchctl print user/<uid>, and lookups of
// tests/kernel/system/otheruser.c), root looking up any name in the domain of a user (type 2,
// handle the uid) that has none yet has launchd make it, in the Background session: of the
// user's agents those whose LimitLoadToSessionType names Background are loaded (38 of a Mac's,
// mdbulkimport, the mdworkers, lsd and trustd's agent among them), in an audit session made for
// the domain, whose user is the domain's. A lookup there finds one of those agents' names, and
// else one of the system's: a daemon's name is found, an unknown one is not (1102, or 3 to
// bootstrap_look_up's routine). A message to an agent's name has launchd start the agent as
// that user, in that domain, with the user's environment (as of an agent of ours bootstrapped
// in user/55: its name, home, shell and folder of temporary files), and its own lookups are of
// that domain and then the system's. A user with no account has the domain and its names, and
// its agents never start (launchctl says each ended 78, EX_CONFIG, and starts it again). The
// domain stays when nothing of it runs, as it did for minutes in the machine.
type userDomain struct {
	uid      uint32
	audit    uint32              // the audit session its agents are started in
	services map[string]*service // the names of its agents launchd holds, as m.userServices are the run's user's
	asked    map[string]bool     // the names looked for in it among the build's agents, once each
}

// otherUserDomain is the domain of the user, which is not the run's own, made as root's lookup
// makes it if there is none.
func (m *Machine) otherUserDomain(uid uint32) *userDomain {
	if d := m.userDomains[uid]; d != nil {
		return d
	}
	if m.userDomains == nil {
		m.userDomains = map[uint32]*userDomain{}
	}
	d := &userDomain{uid: uid, services: map[string]*service{}, asked: map[string]bool{}}
	d.audit = m.newAuditSession(auditInfo{auid: uid, kind: 4})
	m.userDomains[uid] = d
	m.userBootstrap(uid) // the domain's own port, which bootstrap_parent and launchctl name it by
	return d
}

// userDomainExists is whether launchd has a domain for the user: the run's user's, root's, one a
// process had made, or one whose port was asked for (routine 209).
func (m *Machine) userDomainExists(uid uint32) bool {
	return uid == 0 || uid == m.user.uid || m.userDomains[uid] != nil || m.userBootstraps[uid] != nil
}

// serviceOf is what launchd has of a name looked for in another user's domain: the domain's, or
// the system's.
func (m *Machine) serviceOf(name string, d *userDomain) *service {
	if s := liveService(d.services, name); s != nil {
		return s
	}
	return liveService(m.services, name)
}

// onDemandIn is onDemand in another user's domain: the agent of the build's whose name it is is
// loaded there if its LimitLoadToSessionType names Background, and its names are held, to start
// it as the user when a message comes to one (see userDomain).
func (m *Machine) onDemandIn(name string, d *userDomain) {
	if m.cfg.Launch == nil || name == "" || d.asked[name] {
		return
	}
	d.asked[name] = true
	g, err := away(m.clock, func() (*Guest, error) { return m.cfg.Launch(name, false) })
	if err != nil {
		stopf("looking for the build's provider of %s: %v", name, err)
	}
	if g == nil || g.Job == nil || !g.Job.Agent || !g.Job.inLaunchDomain(2) {
		return
	}
	if g.Job.hides(name) && !g.Job.serviceOptions(name).quiet {
		return
	}
	m.ofDomain(g, d)
	m.reserveServices(g, false, name)
}

// ofDomain makes an agent launchd would start for the run's user one of another user's domain:
// run as that user, in the domain's audit session. If the user has no account to start it as,
// g is marked unstartable: the names are held all the same, and a message waits on them, as on a
// Mac whose launchd cannot start it (EX_CONFIG).
func (m *Machine) ofDomain(g *Guest, d *userDomain) {
	g.domain = d
	job := *g.Job
	job.domain = d
	g.Job = &job
	owner, ok, err := m.userOwner(d.uid)
	if err != nil {
		stopf("looking for user %d: %v", d.uid, err)
	}
	if !ok {
		g.unstartable = true
		return
	}
	g.Root, g.Owner = false, &owner
}

// cannotStart is whether g is an agent of another user's domain whose user has no account
// (see ofDomain), with a note of it, as launchctl says such an agent ended EX_CONFIG.
func (m *Machine) cannotStart(g *Guest, name string) bool {
	if !g.unstartable {
		return false
	}
	if m.running != nil {
		m.running.note("  launchd cannot start %s for %s: user %d has no account (EX_CONFIG)", g.Executable, name, g.domain.uid)
	}
	return true
}

// userOwner is the user and group of a uid, as the local directory has them, or the release's
// passwd where there is no data volume.
func (m *Machine) userOwner(uid uint32) (Owner, bool, error) {
	if a, ok, err := m.accountOf(uid); err != nil || ok {
		return Owner{uid, a.gid}, ok && a.hasGID, err
	}
	if m.cfg.Passwd == nil {
		return Owner{}, false, nil
	}
	data, err := m.cfg.Passwd(false)
	if err != nil || data == nil {
		return Owner{}, false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 || strings.HasPrefix(line, "#") {
			continue
		}
		// A number is written signed where it is one above 2^31 (nobody's is -2).
		u, err1 := strconv.ParseInt(fields[2], 10, 64)
		gid, err2 := strconv.ParseInt(fields[3], 10, 64)
		if err1 == nil && err2 == nil && u >= -1<<31 && u < 1<<32 && gid >= -1<<31 && gid < 1<<32 && uint32(u) == uid {
			return Owner{uid, uint32(gid)}, true, nil
		}
	}
	return Owner{}, false, nil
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
	if handle != 0 && handle != uint64(m.user.uid) && (handle > 1<<32-1 || !m.userDomainExists(uint32(handle))) {
		return ePERM
	}
	return 0
}

// lookupDomain is the domain a lookup on a Mac names by its user (type 2): nil for the run's
// user's, or another user's, which root's lookup makes if there is none (see userDomain). As
// measured in a macOS 27.3 virtual machine: a user other than root asking of another user's
// domain is refused, 144 if there is that domain and 1 alone if not; root asking of uid
// 4294967295 is refused 1 alone. err is the refusal, and bare whether it is said alone; known
// is false for what was not measured.
// limit(unmeasured): a process entitled to look up in other users' domains (com.apple.private.xpc.launchd.per-user-lookup) has launchd make one there is not, as root's lookup does
func (m *Machine) lookupDomain(p *Process, request *xpcDictionary) (d *userDomain, err int64, bare, known bool) {
	handle, named := request.values["handle"].(uint64)
	uid := uint32(handle)
	switch {
	case !named:
		return nil, eINVAL, true, true
	case handle <= 1<<32-1 && m.userSessions[uid]:
		return nil, m.sessionDomainAsked(p, uid), true, true
	case !p.canLookupUser(uid) && handle <= 1<<32-1 && m.userDomainExists(uid):
		return nil, 144, false, true // the run's user's too, as user 4325 was of 501's in the machine
	case !p.canLookupUser(uid):
		return nil, ePERM, true, true
	case handle == uint64(m.user.uid):
		return nil, 0, false, true
	case handle > 1<<32-1:
		// Root's lookup of an unknown name there was answered 1102 in the machine, and no domain
		// of the uid's low half was made; what it looked in was not found.
		p.unimplemented(fmt.Sprintf("launchd lookup in the domain of user %d, which is no uid", handle), nil)
		return nil, 0, false, false
	case uid == ^uint32(0):
		return nil, ePERM, true, true
	}
	return m.otherUserDomain(uid), 0, false, true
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
// limit(unmeasured): a process entitled to per-user lookups is answered as root is.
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
		// Root's request makes the user's domain if there is none, as its lookup does: a
		// lookup through the port finds the user's Background agents (measured in a macOS 27.3
		// virtual machine).
		if uint32(uid) != p.m.user.uid {
			p.m.otherUserDomain(uint32(uid))
		}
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
		switch {
		case !p.cache.Platform.Embedded() && p.inUserDomain():
			reply.set("parent", xpcPort{xpcSend, p.sendRight(m.userBootstrap(m.user.uid))})
		case p.domain != nil:
			// That of another user's domain is the system's: as measured of root in user 55's
			// (launchctl asuser), whose lookups through it find the system's names and not the
			// domain's agents. A process of the user's own still finds them (see launchd).
			if m.systemBootstrap == nil {
				m.systemBootstrap = &port{m: m}
			}
			reply.set("parent", xpcPort{xpcSend, p.sendRight(m.systemBootstrap)})
		default:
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
		if p.domain != nil {
			domain = 2 // the Background session's, which another user's domain is (see userDomain)
		} else if p.inUserDomain() {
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
// A domain made in the Background session is the one root's lookup makes (see userDomain).
//
// limit(diverge): a domain made in another session is only remembered: the agents of its session are not loaded for that user, as launchd loads them, and what is asked of it after stops the run.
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
	case uid != 0 && (m.userDomainExists(uid) || m.userSessions[uid]):
		reply.set("error", int64(eALREADY))
	case uid == 0:
		return false // root's domain is there on a Mac running, but whether it is by then was not measured
	case session == "Background":
		m.otherUserDomain(uid)
	default:
		if m.userSessions == nil {
			m.userSessions = map[uint32]bool{}
		}
		m.userSessions[uid] = true
	}
	return true
}
