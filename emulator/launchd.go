package emulator

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// launchd is what a process asks for the port of a service by its name, and what a service gets
// its own port from. There is none here: these are launchd's answers for the services the guests
// were started as the providers of (Guest.Services). The guest that provides a service can check
// it in, and any guest can look it up, the provider among them. Every other name is a service
// that does not exist.

// xpcBody splits a Mach message carrying an XPC object into the names in its port descriptors and
// the serialized object; false if it is not laid out as its header says.
func xpcBody(bits uint32, raw []byte) (ports []uint32, payload []byte, ok bool) {
	at := 24
	if bits&bitsComplex != 0 {
		at, ok = descriptors(raw, func(at int, kind byte) {
			if kind == 0 {
				ports = append(ports, le.Uint32(raw[at:]))
			}
		})
		if !ok {
			return nil, nil, false
		}
	}
	return ports, raw[at:], len(raw) >= 24
}

// xpcDisposition is how a message carries its right to the port a process names name: its
// descriptor's own word for it, and fallback if the message has no such descriptor.
func xpcDisposition(bits uint32, raw []byte, name, fallback uint32) uint32 {
	found := fallback
	if bits&bitsComplex != 0 {
		descriptors(raw, func(at int, kind byte) {
			if kind == 0 && le.Uint32(raw[at:]) == name {
				found = uint32(raw[at+10])
			}
		})
	}
	return found
}

const (
	xpcReply = 0x20000000 // the id of an answer

	// What is asked: in the low bits of a message's id, or in older releases in the message.
	routineLookUp            = 207
	routineLookUpLegacy      = 804 // the same question, as bootstrap_look_up asks it
	routineCheckIn           = 805
	routineCheckInMach       = 206  // a check-in as bootstrap_check_in asks it: how a daemon that is not an XPC listener gets its port
	routineOldCheckIn        = 100  // launch_msg, the way a daemon checked in before XPC: the request is a word (see launchdCheckIn)
	routineSocketCheckIn     = 101  // launch_socket_service_check_in: legacy socket-service check-in (113 for non-jobs)
	routineParent            = 203  // bootstrap_parent
	routineUserBootstrap     = 209  // per-user domain lookup
	routineUserContext       = 835  // a user's bootstrap and audit session, as launchctl asuser asks for them
	routineRegister          = 204  // bootstrap_register: a process gives a port of its own a name
	routineEventSet          = 400  // xpc_set_event: an event of a stream, set or taken away
	routineManaged           = 845  // in no source; asked by otherbsd and smd as they start
	routineNames             = 809  // in no source; asked with the labels of jobs
	routineServiceEnabled    = 811  // query service enabled/loaded state (xpc_domain_is_service_enabled)
	routineEventCopy         = 401  // a process asking for one event of a stream by its name (xpc_copy_event)
	routineEventName         = 402  // a publisher resolving a subscription token
	routineEventStream       = 403  // a daemon asking for the events launchd keeps for it (xpc_set_event_stream_handler)
	routineEventSession      = 407  // audit session of a subscription
	routineEventPoll         = 406  // a daemon that publishes events asking to be told when those who subscribe to them change (xpc_event_publisher_activate)
	routineJobValue          = 301  // a process asking for one of the values launchd keeps about its job, by number
	routineStarted           = 802  // libxpc of iOS 14 to 16.0 telling launchd of the process as it starts: its environment, where it is from
	routineUncork            = 803  // and then that launchd may start the services the process declares (_xpc_uncork_domain)
	routineSession           = 824  // a process asking to be moved to another of launchd's sessions, as nohup does to leave the console's (_vprocmgr_detach_from_console)
	routineUserSessions      = 904  // libxpc of iOS 16 and later asking whether user sessions are on and which user's session the process is in (xpc_user_sessions_enabled)
	routineStart             = 817  // a job started by its label, as the login window starts the Dock, the Finder and the rest once a user is logged in (_spawn_via_launchd)
	routineLoginPrompt       = 823  // the login window asking for a domain of its own and the jobs of its prompt (load_launchd_jobs_at_loginwindow_prompt)
	routineCoalitionInfo     = 829  // what launchd says of a coalition: the job it made it for (xpc_coalition_copy_info)
	routineServiceAttrs      = 712  // launchd service attributes by pid (xpc_domain/launch_copy_attributes_for_pid)
	routineServiceStatsUnreg = 906  // launchd service-stats monitor unregister (com.apple.private.xpc.launchd.service-stats)
	routineJobsOfManager     = 1004 // in no source; the handles of the jobs a manager gave launchd, as runningboardd asks as it starts
	routineJobOfHandle       = 1001 // in no source; a job by its handle, with a port that is told when it ends
	routineJobMonitorAgain   = 1002 // in no source; a job's monitor asking to be told of the job once more (OSLaunchdJob, after each time it is told)
	routineJobOfLabel        = 1005 // in no source; a job's handle by its label and domain (OSLaunchdJob copyJobWithLabel:domain:)
	routineJobStart          = 1006 // in no source; a job started by its handle (OSLaunchdJob start:)
	routineJobHandleKnown    = 1013 // in no source; a handle asked back by itself (OSLaunchdJob copyJobWithHandle:)
	routineJobOfEndpoint     = 1012 // in no source; the handle of the job a service's port is of (xpc_endpoint_get_bs_job_handle)
	routineJobRemove         = 1003 // in no source; a job taken away by its handle (OSLaunchdJob remove:)
	routineJobsOfCoalition   = 1016 // in no source; the handles of the jobs the processes of a coalition loaded (OSLaunchdJob copyJobsLoadedByCoalition:error:)
	routineJobAttrs          = 1009 // in no source; what 712 says of a job, asked by its handle (LASSProperties4RB propertiesForJob:)
	routineExtensionLive     = 716  // an app extension telling launchd it is up (launch_extension_check_in_live_4UIKit)
	routineSetBootstrap      = 710  // the dictionary a client gives its connection to a service of its own domain (xpc_connection_set_bootstrap), for the service to read (711)
	routineStartedWith       = 711  // what a service was started with: who had it started and the bootstrap they gave (xpc_copy_bootstrap)
	routineJobSubmit         = 1000 // in no source; an app's job given to launchd whole and started (OSLaunchdJob submitAndStart:)
	routineJobSubmitExt      = 1007 // in no source; an app extension given to launchd as a job of its host's domain (OSLaunchdJob submitExtension:overlay:domain:)
	routineJobInstance       = 1010 // in no source; an instance of such a job (OSLaunchdJob createInstance:properties:)
	routineJobOfPID          = 1008 // in no source; a job's handle by the pid of its process, as runningboardd asks of every process it is told of
	routineServiceBundle     = 718  // libxpc's xpc_main asking what the bundle of the service it is in says of it (see servicecheckin.c)
	routineServiceKill       = 812  // a signal for a service of the process's own domain (xpc_connection_kill), as WebKit asks for one that does not answer
	routineImages            = 800  // and, as it loads more (dlopen), the paths of those images, as 802 gives those it started with
	routineUserSession       = 839  // a user's domain made in a session, as cmio.registerassistantservice asks for its assistants' user in Background

	// The values a process asks for.
	jobManagerUID  = 3 // the user of the launchd domain the process is in
	jobManagerName = 6 // and the name of that domain
	jobManagerPID  = 4 // the launchd that manages it
	jobLastExit    = 1 // how its last run ended
	jobOther       = 9 // launchd returns a literal zero for this key

	noSuchService  = 3    // ESRCH, as launchd says it
	unknownService = 1102 // BOOTSTRAP_UNKNOWN_SERVICE, as it says of a name
	launchdPID     = 1
)

// service is a service launchd knows: the guest that provides it, and its port, which is made
// when it is first asked for. launchd holds the port, and what is sent to it, until the provider
// checks in.
type service struct {
	provider *Process
	demanded bool   // reserved for a job of the build's own
	first    string // name that selected an idle job awaiting its first message
	port     *port
	holder   *Process // of a name no job has: the program that checked it in (see checkInUnstarted)
	noPort   bool     // a name registered with no port, held for good (see registerName)
	given    bool     // its right to receive went to the job that checked in the old way (see launchdCheckIn)
	active   bool     // its job has checked it in: what launchd calls active (see jobAttrs)
	hidden   bool     // its plist hides it until the job checks it in (see hides)
	quiet    bool     // its plist says it is not launching: a message to it never starts the job (see onDemand)
	failing  string   // the job launchd could not start for it, whose first message is yet to be thrown away (see armFailing)
}

// registerName is bootstrap_register of a name by an agent of a user's or by a program launchd
// did not start, in the user's domain (user) or the system's: as measured of agents of ours in
// gui/501 and of a user's program and root's over ssh (macOS 27.2), launchd keeps a right to send to the port (the process's own receive right is
// not told there are no senders when it lets its own send right go), as a service by that name,
// which the process and any other process then find, and which launchctl lists as unmanaged
// (TextInputSwitcher gives com.apple.tiswitcher.fromuiserver so). The name is the process's while
// its port lives (see heldName): asked again by it, with that port or another, launchd says the
// name is taken (1101); by another, while a process that checked the name in lives, or of a name
// a plist of launchd's has, that it may not be had (1100); once the holder's port is gone, another
// has it. A dead name is no right to give (17). A right to receive or to send once, as libxpc
// carries one (xpc_mach_recv_create, xpc_mach_send_once_create), is not taken: launchd says there
// is no such service (1102), lets the right go, and keeps no name. libxpc carries a right to send
// as made, copied or moved alike (all answered 0), and will not carry another kind of right as one
// to send.
//
// No port at all (MACH_PORT_NULL) is taken as well (0), and the name is then held for good, since
// no port is there to go: by an agent and a program alike, and after either has ended, a lookup
// finds the name and is given no port (0, a right named 0), the lookup a connection makes is
// refused (1100), another process's check-in or registration of it is refused (1100), and the
// holder's own check-in is told the service is active (1103) and its registration again, with no
// port or one, that the name is taken (1101). Root's lookups over ssh, in the same domain, find it,
// and those of root's own domain (launchctl asuser 0) do not (1102), with a port or none; and
// there a name the user's domain holds may be registered (0).
// limit(unmeasured): of the null-port registration only an agent's and a program's in the user's domain were measured, of names no plist has and a program's of an agent's name (1100); one of another name a service has is refused (1100) as with a port
// limit(unmeasured): a program's registration with a port was measured over ssh, of names no plist has and of a daemon's and agents' names, and one of a dead name of those and of an agent's; one of a right to receive or to send once is answered as an agent's
func (m *Machine) registerName(p *Process, msg message, raw []byte, request, reply *xpcDictionary, user bool) bool {
	name, right := request.string("name"), request.port("port")
	held := m.heldName(name, user)
	taken := func() bool { return m.serviceIn(name, user) != nil || m.plistHas(name) }
	domain := m.services
	if user {
		domain = m.userServices
	}
	if right == 0 {
		switch {
		case held != nil && held.holder == p:
			reply.set("error", int64(1101))
		case taken():
			reply.set("error", int64(1100))
		default:
			domain[name] = &service{holder: p, noPort: true, active: true}
		}
		return true
	}
	kind, _ := request.values["port"].(xpcPort)
	disposition := xpcDisposition(msg.bits, raw, right, copySend)
	if kind.kind == xpcSend && disposition != copySend && disposition != makeSend && disposition != moveSend {
		p.unimplemented(fmt.Sprintf("bootstrap_register of a right to send carried by disposition %d, which libxpc does not make", disposition), nil)
		return false
	}
	c := p.takeIn(right, disposition)
	switch {
	case kind.kind != xpcSend:
		reply.set("error", int64(unknownService))
	case c.port == nil || c.port.dead:
		reply.set("error", int64(17))
	case held != nil && held.holder == p:
		// limit(unmeasured): bootstrap_register by an agent of a name it checked in (not registered) is answered as one it registered (1101)
		reply.set("error", int64(1101))
	case taken():
		reply.set("error", int64(1100))
	default:
		domain[name] = &service{port: c.port, holder: p, active: true}
		return true
	}
	discard(machMessage{rights: []carried{c}})
	return true
}

// heldName is the service of a name that no plist has and that a process holds, by
// bootstrap_register of an agent's or bootstrap_check_in, of the user's domain (user) or the
// system's, the user's first. As measured of agents of ours in gui/501, of their children and of
// a user's programs over ssh (macOS 27.2): the name is the first holder's while its port lives,
// whichever way it was had and whichever of them asks after it; once the port is gone the name
// is free, and a look-up finds none (1102) (see liveService).
func (m *Machine) heldName(name string, user bool) *service {
	domains := []map[string]*service{m.services}
	if user {
		domains = []map[string]*service{m.userServices, m.services}
	}
	for _, domain := range domains {
		if s := liveService(domain, name); s != nil && (s.holder != nil || s.noPort) && s.provider == nil {
			return s
		}
	}
	return nil
}

// liveService is the service of the name in domain, but none of a name a process held (see
// heldName) whose port is gone: that is forgotten, and launchd's right to send to the port let go.
func liveService(domain map[string]*service, name string) *service {
	s := domain[name]
	if s == nil || s.holder == nil || s.provider != nil || s.port == nil || !s.port.dead {
		return s
	}
	release(s.port)
	delete(domain, name)
	return nil
}

// plistHas is whether a plist of the build's launchd has a Mach service by the name.
func (m *Machine) plistHas(name string) bool {
	if m.cfg.ServiceOwner == nil {
		return false
	}
	owner, err := m.cfg.ServiceOwner(name)
	if err != nil {
		stopf("looking for the build's provider of %s: %v", name, err)
	}
	return owner != NoJobs
}

// Launchd retains a send right to a registered Mach service. On macOS
// 27.2.1 both ordinary and non-launching XPC listeners received queue
// limit six, even without a preceding lookup (serviceport.c).
func (m *Machine) newServicePort() *port {
	return &port{m: m, limit: 6, sends: 1}
}

// Service options are per name. Only restart services whose queue
// behavior is known for every option in the dictionary.
type machServiceOptions struct {
	hidden, reset, quiet, restart bool
}

func serviceOptions(value any) machServiceOptions {
	options, dictionary := value.(map[string]any)
	o := machServiceOptions{restart: value == true || dictionary}
	for key, v := range options {
		// On macOS 27.2.1 a second queued message survived SIGKILL
		// with DrainMessagesOnCrash=All. ResetAtClose still invalidated
		// the send right. This is separate from DrainMessagesOnFailedInit.
		if key == "DrainMessagesOnCrash" && v == "All" {
			continue
		}
		on, ok := v.(bool)
		if !ok {
			o.restart = false
			continue
		}
		switch {
		case strings.EqualFold(key, "HideUntilCheckIn"):
			o.hidden = o.hidden || on
		case strings.EqualFold(key, "ResetAtClose"):
			o.reset = o.reset || on
		case key == "_ExperimentalNonLaunching":
			o.quiet = on
			o.restart = false
		default:
			o.restart = false
		}
	}
	return o
}

func (j *Job) serviceOptions(name string) machServiceOptions {
	if j == nil || j.plist == nil {
		return machServiceOptions{}
	}
	return serviceOptions(j.plist.MachServices[name])
}

// HideUntilCheckIn refuses lookup until the job checks in. A non-launching
// name stays unavailable even after check-in (macOS 27.2.1), except to a
// lookup with flags 512 (see launchd).
func (j *Job) hides(name string) bool {
	o := j.serviceOptions(name)
	return o.hidden || o.quiet
}

// serviceGivenBack is a job giving up the receive right launchd gave it for a service of its
// when it checked in: launchd has the right again. As measured of a Mac's launchd (macOS 27.2,
// in a virtual machine, of a daemon that ends its right with mach_port_mod_refs): the send
// rights there are for the port still name it, the job and any other process still find the
// service, and the job is given the right again when it checks in again. WindowServer does so
// with the HID event system's port as it starts. What was sent to the port waits.
func (m *Machine) serviceGivenBack(p *Process, q *port) bool {
	for _, services := range append([]map[string]*service{p.eventPorts}, m.serviceDomains()...) {
		for name, s := range services {
			if s.port != q || s.provider != p || s.holder != nil || (!s.active && !s.given) || q.owner != p {
				continue
			}
			s.returnPort(p, name)
			return true
		}
	}
	return false
}

func (s *service) returnPort(p *Process, name string) {
	q := s.port
	if r := p.names[q.name]; r != nil && r.port == q {
		r.receive = false
		p.forget(q.name)
	}
	p.portGone(q)
	// A receive right that leaves a space is no longer guarded, and counts the rights
	// made of it and what was received from it anew (ipc_port_prepare_move).
	// limit(unmeasured): that a service's port given back to launchd loses its guard, its context and its counts is from the kernel's source
	q.context, q.guarded, q.strict, q.made, q.seqno = 0, false, false, 0, 0
	s.active, s.given = false, false
	if options := p.plist.serviceOptions(name); s != p.eventPorts[name] && options.restart && options.reset {
		s.port = p.m.newServicePort()
		destroy(q)
		return
	}
	p.note("  launchd has the port of %s again, its job having given it up", name)
}

// Attribute bootstrap dispatch to the server. Suspend only the caller's
// accounting interval while the handler runs, leaving other vCPUs alone.
// limit(diverge): PID 1 CPU time covers guest bootstrap request handling. There is no independently scheduled launchd task or address space.
func (m *Machine) beginLaunchd(p *Process) func() {
	since := &p.usage.since
	if m.multiCore() && p.current != nil {
		since = &p.current.since
	}
	start := m.clock.now()
	previous := *since
	*since = time.Time{}
	return func() {
		elapsed := m.clock.now().Sub(start)
		m.launchdCPU += elapsed
		if !previous.IsZero() {
			*since = previous.Add(elapsed)
		}
	}
}

// launchd answers a message a process sent to its bootstrap port; false if it has no answer.
func (m *Machine) launchd(p *Process, msg message, raw []byte) bool {
	ports, payload, ok := xpcBody(msg.bits, raw)
	if !ok {
		return false
	}
	if len(payload) == 0 && msg.bits&bitsComplex != 0 {
		// An object too long for the message is in memory the message points at (libxpc does
		// so from 16 KB): one descriptor of memory, {where, how, how long}, and nothing after.
		descriptors(raw, func(at int, kind byte) {
			if kind == 1 && len(raw) >= at+16 {
				payload = p.read(le.Uint64(raw[at:]), uint64(le.Uint32(raw[at+12:])))
			}
		})
	}
	request, err := xpcDecode(payload, ports)
	if err != nil {
		p.note("  to launchd: %v (message %d, % x)", err, msg.id, payload[:min(len(payload), 64)])
		return false
	}
	defer m.beginLaunchd(p)()
	routine := uint64(msg.id & 0xFFFF)
	if r := request.uint("routine"); r != 0 {
		routine = r
	}
	reply := &xpcDictionary{}
	bare := false
	// Whose services a name is looked for among: the user's and then the system's, or the
	// system's alone (see userDomain). A job that checks in has those of its own domain.
	name, user := request.string("name"), p.plist != nil && p.plist.Agent
	// Or another user's domain and then the system's: the one the process is in, or one a lookup
	// names (see userDomain).
	other := p.domain
	if routine == routineLookUpLegacy && request.uint("type") == 7 && request.uint("flags")&16 != 0 {
		channel, _, _ := p.eventTarget(name, request.uint("lookup-handle"))
		if p.plist == nil && !m.job(p) {
			reply.set("error", int64(113))
		} else if channel != nil && !channel.port.dead {
			reply.set("port", xpcPort{xpcSend, p.sendRight(channel.port)})
		} else {
			reply.set("error", int64(eSRCH))
		}
		p.answerLaunchd(msg, routine, request, reply, false)
		return true
	}
	macUserLookup := request.uint("type") == 2 && !p.cache.Platform.Embedded()
	if routine == routineLookUp || routine == routineLookUpLegacy {
		user = m.userDomain(p, request)
		if request.uint("type") == 1 {
			other = nil
		}
		if macUserLookup {
			d, err, isBare, known := m.lookupDomain(p, request)
			if !known {
				return false
			}
			if err != 0 {
				p.answerLaunchd(msg, routine, request, reply.set("error", err), isBare)
				return true
			}
			user, other = d == nil, d
		}
		if request.uint("type") == 7 {
			domain := request.port("domain-port")
			if domain == 0 {
				domain = msg.remote
			}
			// A lookup through the parent port still finds the caller's
			// agent. Only an explicit system lookup (type 1) excludes it.
			if uid, system, ok := p.bootstrapDomain(domain); ok && !system {
				if m.userSessions[uid] {
					p.answerLaunchd(msg, routine, request, reply.set("error", m.sessionDomainAsked(p, uid)), true)
					return true
				}
				user, other = uid == m.user.uid, nil
				if !user {
					other = m.otherUserDomain(uid)
				}
			}
		}
		switch {
		case other != nil:
			if liveService(other.services, name) == nil {
				m.onDemandIn(name, other)
			}
			if m.serviceOf(name, other) == nil {
				m.onDemand(name, false, false)
			}
		default:
			if at := m.serviceIn(name, user); at == nil || user && at.demanded && m.userServices[name] == nil {
				m.onDemand(name, user, false)
			}
		}
		if m.services[name] == nil && name == dnssdServiceName && m.cfg.Network {
			m.services[name] = &service{port: &port{m: m, dnssd: &dnssdPort{listener: true}}}
		}
	}
	s := m.serviceIn(name, user)
	if other != nil {
		s = m.serviceOf(name, other)
	}
	// A name its job's plist says is not launching is found only by bootstrap_look_up's routine
	// with flags 512, as BackBoardServices' endpoint provider asks for WindowServer's
	// com.apple.backboard.hid-services.xpc, whether or not the job has checked it in yet, and the
	// answer says so; routine 207 with flags 512 is told 1102 (macOS 27.2, measured of
	// WindowServer's, of running agents' and of an agent of a probe's that never checks in).
	lookUp := routine == routineLookUp || routine == routineLookUpLegacy
	flags := request.uint("flags")
	knowsQuiet := routine == routineLookUpLegacy && flags&512 != 0
	nonLaunching := false
	if s != nil && s.hidden && lookUp {
		switch {
		case s.quiet && knowsQuiet && flags != 512:
			p.unimplemented("launchd lookup of a non-launching name with flags 512 and others: not measured", []uint64{flags})
			return false
		case s.quiet && knowsQuiet:
			nonLaunching = true
		case !s.active || s.quiet:
			s = nil
		}
	}
	// The process's own domain (pid/<pid>), where the lookup a connection makes looks first:
	// the Application service bundles of the images it loaded (see serviceBundles). A process
	// started to provide one checks it in there.
	ofInstance := false
	if lookUp {
		if own := m.appService(p, name, request); own != nil {
			s, nonLaunching = own, false
		} else if ofInstance = namesInstance(routine, flags); ofInstance {
			of, err, known := m.instanceService(p, routine, name, request, s, user, other)
			if !known {
				return false
			}
			if err != 0 {
				p.answerLaunchd(msg, routine, request, reply.set("error", err), false)
				return true
			}
			if of != nil {
				s, nonLaunching = of, false
			}
		}
	}
	if c := p.appClient; c != nil && (routine == routineCheckIn || routine == routineCheckInMach) && c.appServices[name+p.appInstance] != nil {
		s = c.appServices[name+p.appInstance]
	}
	if p.appClient == nil && p.appInstance != "" && (routine == routineCheckIn || routine == routineCheckInMach) && m.instanceDomain(p)[name+p.appInstance] != nil {
		s = m.instanceDomain(p)[name+p.appInstance] // an instance of a job (see instanceService)
	}
	if s != nil && s.port == nil && !s.noPort {
		s.port = m.newServicePort()
	}
	checkIn := routine == routineCheckIn || routine == routineCheckInMach
	quiet := checkIn && p.plist.serviceOptions(name).quiet
	// A listener can claim the registered port without publishing it, by a check-in with flags
	// 512, 256 or both. Unflagged check-ins still receive independent ports. Of a name that
	// launches, flags 256 alone is given an independent port each time, before the name is
	// claimed and after (macOS 27.3, measured of an agent's names).
	checkInFlags := request.uint("flags")
	claimQuiet := quiet && routine == routineCheckIn && request.uint("type") == 6 &&
		request.uint("handle") == 0 && (checkInFlags == 256 || checkInFlags == 512 || checkInFlags == 768)
	detachedListener := !quiet && routine == routineCheckIn && request.uint("type") == 6 &&
		request.uint("handle") == 0 && checkInFlags == 256
	if routine == routineEventPoll || routine == routineEventStream {
		stream, ok := request.values["stream"].(string)
		switch {
		case p.plist == nil && !m.job(p):
			reply.set("error", int64(ePERM))
		case !ok || msg.local == 0:
			reply.set("error", int64(eINVAL))
		case !p.declaresStream(stream):
			reply.set("error", int64(eSRCH))
		case routine == routineEventPoll:
			p.pollEvents(stream, p.takeIn(msg.local, msg.bits>>8&0x1F))
			p.note("  to launchd, routine %d: %v", routine, request)
			return true
		default:
			if p.streamsAsked == nil {
				p.streamsAsked = map[string]bool{}
			}
			p.streamsAsked[stream] = true
			reply.set("events", p.streamEvents(stream)).set("initial-load-completed", true)
		}
		p.answerLaunchd(msg, routine, request, reply, false)
		return true
	}
	switch {
	case routine == routineEventName || routine == routineEventSession:
		stream := request.string("stream")
		token := request.uint("token")
		if p.plist == nil && !m.job(p) {
			reply.set("error", int64(ePERM))
		} else if stream == "" || token == 0 {
			reply.set("error", int64(eINVAL))
		} else if _, key, asid := p.eventTarget(stream, token); key != "" {
			if routine == routineEventName {
				reply.set("name", key)
			} else {
				reply.set("asid", int64(asid))
			}
		} else if p.eventDirty[stream] {
			reply.set("error", int64(132))
		} else {
			reply.set("error", int64(eSRCH))
		}
	case routine == routineStarted, routine == routineUncork, routine == routineImages:
		// An answer is all the process waits for, and it reads nothing in it. Without one it
		// stops, or, unanswered after it started, finds no service at all. What launchd keeps
		// is the images the process names, whose Application service bundles it may then
		// connect to (see appService).
		if paths, ok := request.values["paths"].(*xpcDictionary); ok {
			for _, image := range paths.keys {
				if !slices.Contains(p.images, image) {
					p.images = append(p.images, image)
				}
			}
		}
	case routine == routineJobValue:
		if !p.jobValue(request, reply) {
			p.note("  to launchd, routine %d: %v", routine, request)
			return false
		}
	case routine == routineSession:
		// As measured on macOS 27.2.1 and 27.2 (26B123, in a virtual machine, as a user and as
		// root, from the console's session and from a background one): asked for the session
		// of what runs in the background, launchd answers with a right to send to a port of
		// its own, named for exceptions, and a second time refuses (37, already done); for
		// any other session's name it refuses (125). What it then does for the process was
		// not seen from outside it: nothing is sent to that port here. The other kinds of
		// request this routine takes, and another name after the move, stop being answered.
		const already, noSession = 37, 125
		background := request.string("session") == "Background"
		switch {
		case request.uint("type") != 7 || request.uint("handle") != 0 || p.detached && !background:
			p.note("  to launchd, routine %d: %v", routine, request)
			return false
		case !background:
			reply.set("error", int64(noSession))
		case p.detached:
			reply.set("error", int64(already))
		default:
			if m.exceptions == nil {
				m.exceptions = &port{m: m}
			}
			p.detached = true
			reply.set("exc-port", xpcPort{xpcSend, p.sendRight(m.exceptions)})
		}
	case routine == routineOldCheckIn:
		g, known := m.legacyRequest(p, request, reply)
		if !known {
			p.note("  to launchd, routine %d: %v", routine, request)
			return false
		}
		if g != nil {
			// GetJob may follow immediately. Reply only once the PID exists.
			m.demandThen(p, g.Job.Label, g, g.Job.Agent, func(_ *Process) {
				m.checkKeepAlive(m.otherJobsHold)
				if !p.exited {
					p.answerLaunchd(msg, routine, request, reply, false)
				}
			})
			return true
		}
	case routine == routineSocketCheckIn && request.uint("type") == 6 && request.uint("handle") == 0:
		// launch_socket_service_check_in (routine 101, msg id 1073741925): a process launchd
		// did not start has no job or sockets to check in and receives error 113 (0x71), as
		// measured on macOS 27.2.1 (and verified in /sbin/launchd).
		if !m.job(p) && p.plist == nil {
			reply.set("error", int64(113))
		} else if !m.socketCheckIn(p, reply) {
			p.note("  to launchd, routine %d: %v", routine, request)
			return false
		}
	case routine == routineServiceBundle && request.uint("type") == 6 && request.uint("handle") == 0 && request.values["self"] == true:
		// What a process is told of the service bundle it is the program of, as measured (macOS
		// 27.2.1): the bundle's identifier and its Info.plist's XPCService dictionary as it is
		// written, the same each time it asks. A daemon of a plist's is told 113 (as its job in
		// a virtual machine was, macOS 27.2), and a process launchd did not start 135. The
		// answer has that and nothing else.
		bare = true
		switch {
		case p.plist == nil:
			reply.set("error", int64(135))
		case p.plist.plist == nil || !p.plist.plist.xpcService:
			reply.set("error", int64(113))
		default:
			said, ok := plistToXPC(p.plist.plist.service)
			if ext := p.plist.plist.ext; ok && ext != nil && ext.said != nil {
				// An extension's is its bundle's with what its manager submitted over it:
				// libxpc takes the endpoints an extension may listen on beside its own
				// (_AdditionalSubServices, which only the submission has) from this
				// dictionary, and stops the process on one that lacks them.
				// limit(unmeasured): what launchd says an extension's XPCService dictionary is (routine 718) is taken to be the bundle's with the whole of what its manager submitted over it; libxpc is seen to need the submission's _AdditionalSubServices there, and the rest was not measured
				merged := &xpcDictionary{}
				if of, isDict := said.(*xpcDictionary); isDict {
					for _, key := range of.keysOrNone() {
						merged.set(key, of.values[key])
					}
				}
				for _, key := range ext.said.keys {
					merged.set(key, ext.said.values[key])
				}
				said = merged
			}
			if !ok {
				p.unimplemented(fmt.Sprintf("launchd 718 with an XPCService dictionary of %q that has a value XPC has no kind for", p.plist.Label), nil)
				return false
			}
			reply.set("identifier", p.plist.Label)
			reply.set("xpcservice-dict", said)
		}
	case routine == routineExtensionLive && request.uint("type") == 5 && request.uint("handle") == uint64(p.pid) && request.values["self"] == true && len(request.keys) == 3:
		// An app extension telling launchd that it is up (launch_extension_check_in_live_4UIKit,
		// which reads nothing of the answer but that there was one): launchctl then has the
		// job as "extension alive" (macOS 27.2, of the aerials extension in a virtual Mac). A
		// process launchd did not start is told 135, and an app's own XPC service (which AppKit's
		// open and save panel service is, of the app it is started for) is told 137, each time it
		// asks, as measured natively (macOS 27.2, a service of type Application in an app's
		// bundle); so is a daemon or an agent of a plist's, which Finder is (macOS 27.2, of a
		// daemon and an agent of ours in gui/501, asking twice).
		// limit(unmeasured): launchd's answer to an extension's routine 716 is taken to be one with no error and nothing else, which is all libxpc looks for
		bare = true
		switch {
		case m.extensionProcs[p] != nil:
			m.extensionProcs[p].alive = true
		case p.plist == nil && p.appClient == nil:
			reply.set("error", int64(135))
		default:
			reply.set("error", int64(137))
		}
	case routine == routineSetBootstrap && request.uint("type") == 5:
		// As measured natively (macOS 27.3, a virtual Mac, asking as libxpc does): of a
		// service bundle of the process's own domain, looked up or not, launchd answers an
		// empty dictionary, with a bootstrap given or none; of a name of no such bundle 113; of
		// another process's domain 1. The dictionary is the service's to read (routine 711).
		bare = true
		name := request.string("name")
		switch {
		case request.uint("handle") != uint64(p.pid):
			reply.set("error", int64(1))
		case !m.ownBundle(p, name):
			reply.set("error", int64(113))
		default:
			// One for each instance the connection names, as the services are kept (appService).
			if id := request.uuid("instance"); id != nil {
				name += fmt.Sprintf(" %x", id)
			}
			if boot, ok := request.values["bootstrap"].(*xpcDictionary); ok {
				if _, ports := xpcEncode(boot); len(ports) > 0 {
					// Its rights would have to be taken from the client, kept and given to the
					// service when it asks (711); Safari's and WebKit's carry none.
					p.unimplemented(fmt.Sprintf("launchd 710 (xpc_connection_set_bootstrap) with a bootstrap that carries a port: %v", boot), nil)
					return false
				}
				if p.bootstraps == nil {
					p.bootstraps = map[string]*xpcDictionary{}
				}
				p.bootstraps[name] = boot
			} else {
				delete(p.bootstraps, name)
			}
		}
	case routine == routineSetBootstrap && request.uint("type") == 7 && request.uint("handle") == 0:
		bare = true
		reply.set("error", int64(113)) // as measured of a user's process asking in its own user's domain
	case routine == routineServiceKill && (request.uint("type") == 5 || request.uint("type") == 7 && request.uint("handle") == 0):
		err, known := p.serviceKill(request)
		if !known {
			p.unimplemented(fmt.Sprintf("launchd 812 (a signal for a service) with %v: only the build's own agents were measured, asked of from a user's session on a Mac", request), nil)
			return false
		}
		bare = true
		reply.set("error", err)
	case routine == routineStartedWith && request.values["self"] == true && (request.uint("type") == 5 && request.uint("handle") == uint64(p.pid) || request.uint("type") == 7 && request.uint("handle") == 0) && len(request.keys) == 3:
		// xpc_copy_bootstrap(): what a service was started with. As measured natively (macOS
		// 27.2) of an app's own XPC service, asking as libxpc does (its pid's domain) and of
		// the domain it is in: the audit token of the process that had it started ("creator"),
		// and the dictionary that one gave its connection (xpc_connection_set_bootstrap) if it
		// gave one ("bootstrap"; libxpc makes an empty one of none). A process launchd did not
		// start is told 135.
		bare = true
		switch {
		case p.plist == nil && p.appClient == nil:
			reply.set("error", int64(135))
		case p.appClient != nil:
			// limit(unmeasured): an app extension that asks what it was started with (routine 711) is told its host had it started, as an app's own service is told of its client; without an answer ViewBridge ends the extension, and launchd's was not measured of one
			c := p.appClient
			reply.set("creator", p.tokenOf(c))
			if p.plist != nil {
				for _, key := range []string{p.plist.Label + p.appInstance, p.plist.Label} {
					if boot := c.bootstraps[key]; boot != nil {
						reply.set("bootstrap", boot)
						break
					}
				}
			}
		case p.plist.Agent:
			// A user's agent that a client's look-up started is told 125, of its pid's domain
			// and of the one it is in, and xpc_copy_bootstrap gives none (measured of a plist
			// agent of ours in gui/501, macOS 27.2).
			// limit(unmeasured): a framework's service bundle of the user's (CursorUIViewService) is told 125 as a plist agent is; what launchd tells one was not measured
			reply.set("error", int64(125))
		default:
			p.unimplemented("launchd 711 (what a service was started with) of "+p.plist.Label+", which is no service of an app's own nor a user's agent: not measured", nil)
			return false
		}
	case routine == routineParent && request.uint("type") == 7 && request.uint("handle") == 0:
		p.bootstrapParent(request.port("port"), reply)
	case routine == routineUserBootstrap:
		bare = p.lookupUserBootstrap(request, reply)
	case routine == routineUserContext:
		if !p.userContext(request, reply) {
			return false
		}
		bare = true // as measured: neither the process nor its execution is named
	case routine == routineRegister && request.uint("type") == 7 && request.uint("handle") == 0 && request.string("name") != "" && request.uint("flags") <= 1:
		// bootstrap_register, a port of the process's own given a name. Of an agent of a user's,
		// and of a program launchd did not start, the name is held as registerName has it, in
		// the user's domain or the program's; a program is refused an agent's name (1100), as
		// over ssh (macOS 27.2) of com.apple.cfprefsd.agent, com.apple.dock.server and
		// com.apple.tccd, which a plist has (see registerName).
		if p.domain != nil {
			p.unimplemented(fmt.Sprintf("bootstrap_register of %s by a process of user %d's domain: not built", request.string("name"), p.domain.uid), nil)
			return false
		}
		agent := p.plist != nil && p.plist.Agent
		program := p.plist == nil && !m.job(p)
		if owner := m.nameOwner(request.string("name"), s); !p.cache.Platform.Embedded() && (agent || program && owner != Daemons && owner != QuietAgents) {
			if !m.registerName(p, msg, raw, request, reply, agent || p.inUserDomain()) {
				return false
			}
			break
		}
		// Of a daemon's name by a program, as measured on macOS 27.2 over ssh of
		// com.apple.cfprefsd.daemon, launchd takes it and says so with nothing.
		// limit(unmeasured): bootstrap_register of a daemon's name by a program, and any by a daemon or on iOS, is answered 0 and then 1103 by the same process, and its lookup finds the daemon's; what launchd does with the name after was not measured
		if p.bootstrapNames[request.string("name")] {
			reply.set("error", int64(1103))
		} else {
			if p.bootstrapNames == nil {
				p.bootstrapNames = map[string]bool{}
			}
			p.bootstrapNames[request.string("name")] = true
		}
	case routine == routineEventSet && !m.job(p) && p.plist == nil:
		// xpc_set_event by a process launchd did not start, with an event or with none: it has
		// no streams (113), as measured there of a user's program and of root's.
		reply.set("error", int64(113))
	case routine == routineEventSet:
		// xpc_set_event by a job of launchd's, as measured on macOS 27.2.1 of a user's agent: the
		// event is kept for the stream and name, or taken away given none, and xpc_copy_event
		// then reads it (or none), whatever the stream. The answer is a token from what publishes
		// the stream, or zero for removal or an unpublished stream.
		event, has := request.values["descriptor"]
		descriptor, isDictionary := event.(*xpcDictionary)
		switch {
		case request.uint("flags") != 0:
			p.unimplemented(fmt.Sprintf("launchd 400 (xpc_set_event) with flags %#x, which were not measured", request.uint("flags")), nil)
			return false
		case has && (!isDictionary || xpcHoldsRights(descriptor)):
			p.unimplemented("launchd 400 (xpc_set_event) of an event that is no dictionary, or holds a right", nil)
			return false
		}
		reply.set("token", p.setEvent(request.string("stream"), request.string("name"), descriptor))
	case routine == routineManaged && request.uint("type") == 7 && request.uint("handle") == 0:
		// What launchd is asked by routine 845 of the caller's own domain, which is in no
		// source: 144, as measured there of all three.
		reply.set("error", int64(144))
	case routine == routineNames && request.uint("type") == 6 && request.uint("handle") == 0:
		// Routine 809, {names: the labels of jobs}, of launchd's sixth kind of domain: answered
		// with nothing, as measured there of all three, for a label there is and for one there
		// is not.
	case routine == routineServiceEnabled:
		// Query service enabled/loaded state (routine 811, msg id 1073742635, called by
		// system_profiler SPFirewallDataType): verified in /sbin/launchd and measured natively on
		// macOS 27.2.1. Missing/non-string "name" -> EINVAL (22); unknown domain type -> 125;
		// non-root querying user domain handle 0 -> EPERM (1); otherwise returns {loaded, enabled}
		// where a persistent override takes precedence over "default-enabled".
		domType, handle := request.uint("type"), request.uint("handle")
		if domType == 0 || domType > 8 {
			reply.set("error", int64(125))
			break
		}
		if domType == 2 && handle == 0 && p.uid != 0 {
			reply.set("error", int64(ePERM))
			break
		}
		if domType != 1 && !((domType == 6 || domType == 7) && handle == 0) && !((domType == 2 || domType == 8) && handle == uint64(p.uid) && handle == uint64(m.user.uid)) {
			p.note("  to launchd, routine %d: %v", routine, request)
			return false
		}
		name, ok := request.values["name"].(string)
		if !ok {
			reply.set("error", int64(eINVAL))
			break
		}
		loaded := m.jobLoaded(p, domType, name)
		enabled := true
		user := domType == 8 || m.userDomain(p, request)
		if disabled, set := m.overrides.domain(user)[name]; set {
			enabled = !disabled
		} else if def, ok := request.values["default-enabled"].(bool); ok {
			enabled = def
		}
		reply.set("loaded", loaded).set("enabled", enabled)
	case routine == routineEventCopy:
		// xpc_copy_event (routine 401): a process launchd did not start has no streams and is told
		// 113 (measured on macOS 27.2.1, tests/kernel/system/eventcopy.c). A daemon started from
		// its plist asks for LaunchEvents[stream][name]: if present, reply with {event: <dict>};
		// if absent, reply {error: 3} (ESRCH, which libxpc silently treats as no event).
		// Malformed or unconvertible entries stop explicitly via p.unimplemented. What the job
		// set itself (routine 400), or took away, is read first.
		if event, set := p.events[request.string("stream")][request.string("name")]; set {
			if event == nil {
				reply.set("error", int64(noSuchService))
			} else {
				reply.set("event", event)
			}
			break
		}
		if !p.demanded || p.plist == nil {
			reply.set("error", int64(113))
			break
		}
		stream, name := request.string("stream"), request.string("name")
		rawStream, hasStream := p.plist.events[stream]
		if !hasStream {
			reply.set("error", int64(noSuchService))
			break
		}
		sm, ok := rawStream.(map[string]any)
		if !ok {
			p.unimplemented(fmt.Sprintf("launchd 401 non-dictionary LaunchEvents stream %q (%T)", stream, rawStream), nil)
			return false
		}
		rawEv, hasEv := sm[name]
		if !hasEv {
			reply.set("error", int64(noSuchService))
			break
		}
		evMap, ok := rawEv.(map[string]any)
		if !ok {
			p.unimplemented(fmt.Sprintf("launchd 401 non-dictionary LaunchEvents entry %q/%q (%T)", stream, name, rawEv), nil)
			return false
		}
		cv, ok := plistToXPC(evMap)
		if !ok {
			p.unimplemented(fmt.Sprintf("launchd 401 unsupported LaunchEvents value in %q/%q", stream, name), nil)
			return false
		}
		reply.set("event", cv.(*xpcDictionary))
	case routine == routineUserSessions:
		// As in launchd's own code: macOS refuses (ENOTSUP), and iOS 16 and later say user
		// sessions are on with the foreground user's uid and the caller's session's uid (0 for
		// a daemon limited to the System session, else the foreground user's). Without an
		// answer, libxpc treats the send error on the bootstrap port as launchd having gone
		// away and stops looking up or checking in any service for the rest of the process's
		// life.
		if p.cache.Platform.Embedded() {
			session := uint64(guestUID)
			if p.systemSession {
				session = 0
			}
			reply.set("enabled", true).set("foreground_uid", uint64(guestUID)).set("session_uid", session)
		} else {
			reply.set("error", int64(eNOTSUP))
		}
	case routine == routineJobOfPID:
		// The handle of the job a process is of (routine 1008, as AppServerSupport asks it for
		// runningboardd), as measured on macOS 27.2 in a virtual Mac whose protections are
		// off, as a user and as root: without the entitlement that manages jobs, whatever its
		// value, 144 before anything else; with no pid 22; of a process launchd started as a
		// job a UUID that is the same each time it is asked; and of any other, launchd, the
		// asker and a pid nobody has among them, 113.
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144))
			break
		}
		pid, ok := request.values["pid"].(int64)
		if !ok {
			reply.set("error", int64(eINVAL))
			break
		}
		var target *Process
		if pid > 0 && pid <= 0x7fffffff {
			target = m.process(uint32(pid))
		}
		if target == nil || (!m.job(target) && target.plist == nil) {
			reply.set("error", int64(113))
			break
		}
		reply.set("job-handle", m.jobHandle(target))
	case routine == routineJobsOfManager:
		// The handles of the jobs a manager gave launchd to run (routine 1004, as runningboardd
		// asks as it starts), measured where 1008 was: 144 without the entitlement, 22 with no
		// manager named, and else the handles of that manager's jobs, whatever the
		// entitlement's own value: none of a manager that gave launchd none. No manager gives
		// launchd a job here (the routine that would is not answered), so there are none.
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144))
			break
		}
		if _, ok := request.values["manager"].(string); !ok {
			reply.set("error", int64(eINVAL))
			break
		}
		reply.set("handles", []any{})
	case routine == routineJobOfHandle:
		// A job by its handle (routine 1001, as runningboardd asks of each handle it is given),
		// measured where 1008 was, of daemons, of an agent and of a daemon made for it: 144
		// without the entitlement; 22 with no handle or one that is no UUID; 3 of a handle
		// that is no job's; and of a job that runs its state (1), its program (the plist's
		// Program, or the first of its arguments), that it is not being removed, its pid, and
		// a port to receive from, where launchd says once how the job ended (see jobEnded).
		// Of a job that has ended already it says what its monitor would have been told, with a
		// port that waits for what is next: an app can end before its manager asks (Time Machine
		// does).
		// limit(unmeasured): what 1001 says of a job that has ended is launchd's own code's (/sbin/launchd, macOS 27.3), which fills its answer in as it does what a monitor is told
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144))
			break
		}
		handle := request.uuid("job-handle")
		if handle == nil {
			reply.set("error", int64(eINVAL))
			break
		}
		target := m.jobByHandle(handle)
		if target == nil {
			reply.set("error", int64(3))
			break
		}
		program := jobProgram(target)
		if target.exited && target.plist != nil && target.plist.legacy || !target.legacyKillAt.IsZero() || program == "" {
			p.unimplemented(fmt.Sprintf("launchd 1001 of the job of pid %d, which is being removed or has no plist: not measured", target.pid), nil)
			return false
		}
		monitor := &port{m: m, limit: 1, sends: 1, onces: 1}
		if m.jobMonitors == nil {
			m.jobMonitors = map[*Process][]*port{}
		}
		m.jobMonitors[target] = append(m.jobMonitors[target], monitor)
		reply.set("monitor", xpcPort{xpcReceive, p.giveOut(carried{port: monitor, disposition: moveReceive}, nil)})
		if target.exited {
			target.sayEnded(reply)
			break
		}
		reply.set("job-state", uint64(1)).set("program", program).set("removing", false).set("pid", int64(target.pid))
	case routine == routineJobSubmit:
		// An app a manager of processes has launchd run (OSLaunchdJob submitAndStart:, as
		// runningboardd does for an app the Dock opens): the job's whole description, for the
		// domain of the user at the screen (type 8, the handle the user's id), and whether a
		// monitor of it is wanted with the answer. The code that reads the answer takes the
		// job's handle and what 1006 says of a job it started; a Mac's log of it (macOS 27.2,
		// a virtual Mac, of Calculator) is "submitAndStart completed, info=running" with the
		// pid, and then the job's monitor asked for by the handle (1001).
		// limit(unmeasured): launchd's answer to routine 1000 is from the code that reads it and a Mac's log, not from the message; a job submitted with a monitor, for another domain than the user's at the screen, or by a label that runs was not seen and stops the run
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144))
			break
		}
		plist, _ := request.values["plist"].(*xpcDictionary)
		if plist != nil && plist.values["ProcessType"] == "Driver" {
			// A dext the kernel asked kernelmanagerd to launch for a service it matched, with
			// the kernel's token for it to check in with (_DextCheckInPort).
			p.unimplemented(fmt.Sprintf("launchd 1000 (a job submitted and started) of the driver extension %v: DriverKit programs are not run", plist.values["Label"]), nil)
			return false
		}
		monitor, isBool := request.values["monitor"].(bool)
		if plist == nil || !isBool || monitor || request.uint("type") != 8 || uint32(request.uint("handle")) != m.user.uid || m.user.uid == 0 || len(request.keys) != 4 || m.cfg.Submitted == nil {
			p.unimplemented(fmt.Sprintf("launchd 1000 (a job submitted and started) with %v: only an app's job for the user at the screen, with no monitor, was read", request), nil)
			return false
		}
		type found struct {
			g   *Guest
			why string
		}
		got, err := away(m.clock, func() (found, error) {
			g, why, err := m.cfg.Submitted(plist)
			return found{g, why}, err
		})
		if err != nil {
			stopf("looking for the app of the job %v: %v", plist.values["Label"], err)
		}
		if got.g == nil {
			p.unimplemented(fmt.Sprintf("launchd 1000 (a job submitted and started) of %v: %s", plist.values["Label"], got.why), nil)
			return false
		}
		label := got.g.Job.Label
		for _, q := range m.procs {
			if q.runsUserAgent(label) {
				p.unimplemented("launchd 1000 (a job submitted and started) of "+label+", which runs: not measured", nil)
				return false
			}
		}
		// The answer waits for the process, which is made between two stretches of emulation.
		m.demandThen(p, label, got.g, true, func(job *Process) {
			// limit(unmeasured): a submitted job whose program's code directory hash is none of those its SpawnConstraint lists stops the run: what a Mac's launchd and kernel then do (the spawn refused, or the process killed) was not measured
			if allowed := got.g.Job.plist.cdhashes; len(allowed) > 0 && !slices.Contains(allowed, job.cdhash) {
				stopKind(StopUnimplemented, "launchd 1000 (a job submitted and started) of %s: its program's code directory hash %q is none of those its SpawnConstraint allows (%v): not measured", label, job.cdhash, allowed)
			}
			handle := m.jobHandle(job)
			if p.exited {
				return
			}
			reply.set("job-handle", handle).set("job-state", uint64(1)).set("program", jobProgram(job)).set("removing", false).set("pid", int64(job.pid)).
				set("req_pid", uint64(p.pid)).set("rec_execcnt", uint64(p.version))
			p.note("  to launchd, routine %d: %v, answered %v", routine, request, reply)
			body, _ := xpcEncode(reply)
			p.answer(msg, xpcReply, migReply{body: body}, launchdPID)
		})
		return true
	case routine == routineJobSubmitExt || routine == routineJobInstance || routine == routineJobStart && m.extensionOf(request) != nil:
		// The app extensions runningboardd has launchd run (AppServerSupport's OSLaunchdJob:
		// submitExtension:overlay:domain:, createInstance:properties: and start:). A Mac's own
		// log of what that code read (macOS 27.2, 26B123, a virtual Mac at its desktop) has,
		// of an extension that is one process, "submitExtension created a job" and then its
		// start, "info=running" with its pid; and of one a host may have several of, a job
		// submitted, then "createInstance created a job" with a handle of its own, which is
		// the one started. launchctl has the submitted job in the domain of the process it was
		// submitted for (pid/<pid>), by the bundle's identifier, not running, and each
		// instance beside it by that and the instance's UUID.
		// limit(unmeasured): launchd's answers to routines 1007 and 1010, and to 1006 of an extension, are from the code that reads them and a Mac's log and launchctl's account of the jobs, not from the messages: no probe may hold the entitlement that manages jobs. An extension whose process has ended is kept as a job that does not run (launchctl, of the aerials extension killed in a virtual Mac), and its start then is taken to run it again, which was not seen. An instance with a profile, an environment or a constraint of its own, the start of a job that runs or that takes instances, and a host that has ended, were not seen and each stops the run
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144))
			break
		}
	jobs:
		switch routine {
		case routineJobSubmitExt:
			overlay, _ := request.values["overlay"].(*xpcDictionary)
			service, _ := overlay.valueOrNil("XPCService").(*xpcDictionary)
			var host *Process
			for _, q := range m.procs {
				if !q.exited && uint64(q.pid) == request.uint("handle") {
					host = q
				}
			}
			path := request.string("path")
			// A PlugInKit extension (NSExtension, its host connecting to its
			// apple-extension-service) is submitted with RunningBoard {Managed: true} beside
			// its service, as runningboardd submits corespotlightd's.
			// limit(unmeasured): what launchd makes of an extension's RunningBoard {Managed: true} is not known; its job is said of as an ExtensionKit one's, as routine 712 says natively of two PlugInKit extensions running (macOS 27.3)
			keys := 2
			if rb, _ := overlay.valueOrNil("RunningBoard").(*xpcDictionary); len(rb.keysOrNone()) == 1 && rb.valueOrNil("Managed") == true {
				keys = 3
			}
			if request.uint("type") != 5 || host == nil || path == "" || service == nil || len(request.keys) != 4 || len(overlay.keys) != keys ||
				overlay.string("CFBundlePackageType") != "XPC!" || m.cfg.Extension == nil {
				p.unimplemented(fmt.Sprintf("launchd 1007 (an extension submitted) with %v: only a bundle's service for a process that runs was read", request), nil)
				return false
			}
			type found struct {
				g   *Guest
				why string
			}
			got, err := away(m.clock, func() (found, error) {
				g, why, err := m.cfg.Extension(path, service)
				return found{g, why}, err
			})
			if err != nil {
				stopf("looking for the extension %s: %v", path, err)
			}
			if got.g == nil {
				p.unimplemented("launchd 1007 (an extension submitted) of "+path+": "+got.why, nil)
				return false
			}
			// An extension its host has already is the job it was: the same handle, as that
			// log has of the widgets chronod has started again (five times, of one).
			var e *extensionJob
			for _, had := range m.extensions {
				if had.host == host && had.of == nil && had.guest.Job.Label == got.g.Job.Label {
					e = had
				}
			}
			said, _ := xpcEncode(service)
			switch {
			case e == nil:
				e = &extensionJob{handle: newJobHandle(), host: host, guest: got.g, said: said}
				if m.extensions == nil {
					m.extensions = map[xpcUUIDValue]*extensionJob{}
				}
				m.extensions[e.handle] = e
			case !bytes.Equal(e.said, said):
				// limit(unmeasured): an extension submitted again with a service that says other than the first did is from then on started as the later says; whether launchd takes the later or keeps the first could not be measured
				e.guest, e.said = got.g, said
			}
			reply.set("job-handle", e.handle)
		case routineJobInstance:
			of := m.extensionOf(request)
			id := request.uuid("instance-uuid")
			// What runningboardd says of the instance beside its UUID is what it said of the
			// job: the profile "application", a container, and the job's own environment.
			if of == nil {
				p.unimplemented(fmt.Sprintf("launchd 1010 (an instance of a job) with %v, of a handle that is no extension's: not measured", request), nil)
				return false
			}
			same := true
			for _, key := range request.keys {
				switch v := request.values[key]; key {
				case "job-handle", "instance-uuid":
				case "sandbox-profile":
					same = same && v == "application"
				case "sandbox-container":
					_, is := v.(string)
					same = same && is
				case "envvars":
					vars, is := v.(*xpcDictionary)
					same = same && is
					for _, name := range vars.keysOrNone() {
						had, has := of.guest.Job.plist.EnvironmentVariables[name]
						same = same && has && vars.values[name] == had
					}
				default:
					same = false
				}
			}
			if !same || of.of != nil || !of.guest.instances || len(id) != 16 {
				p.unimplemented(fmt.Sprintf("launchd 1010 (an instance of a job) with %v: only an instance by its UUID, with the profile and the environment of its job, of an extension that takes instances, was read", request), nil)
				return false
			}
			// An instance by a UUID the job had an instance of before is a new job, with a
			// handle of its own, once that one's process has ended: as the log has of the
			// widgets, which chronod names by the one UUID each time.
			for _, e := range m.extensions {
				if e.of == of && bytes.Equal(e.instance, id) && (e.proc == nil || !e.proc.exited) {
					p.unimplemented("launchd 1010 (an instance of a job) of an instance "+of.guest.Job.Label+" has already, which has not ended: not measured", nil)
					return false
				}
			}
			e := &extensionJob{handle: newJobHandle(), host: of.host, guest: of.guest, of: of, instance: slices.Clone(id)}
			m.extensions[e.handle] = e
			reply.set("job-handle", e.handle)
		default:
			e := m.extensionOf(request)
			label := e.guest.Job.Label
			switch {
			case len(request.keys) != 1:
				p.unimplemented(fmt.Sprintf("launchd 1006 (a job's start) with %v", request), nil)
				return false
			case e.guest.instances && e.of == nil:
				p.unimplemented("launchd 1006 (a job's start) of "+label+", which takes instances and is none: not measured", nil)
				return false
			case e.proc != nil && !e.proc.exited:
				// runningboardd starts an extension twice when two of its host's requests
				// for it come together, the second while the first's process runs.
				// limit(unmeasured): the start of an extension that runs is answered as the start that ran it was, with the process it has: the code that reads the answer takes no error and a job that runs, and launchd's own answer could not be measured
				reply.set("job-state", uint64(1)).set("program", jobProgram(e.proc)).set("removing", false).set("pid", int64(e.proc.pid))
				break jobs
			case e.host.exited:
				p.unimplemented("launchd 1006 (a job's start) of the extension "+label+", whose host has ended: not measured", nil)
				return false
			}
			// It is its host's own, as an Application service bundle's process is (see
			// appService): of the host's domain and user, found there by its endpoints, and
			// by the instance's UUID if it is one.
			g := *e.guest
			g.client = e.host
			if g.Root = e.host.uid == 0; !g.Root {
				g.Owner = &Owner{UID: e.host.uid, GID: e.host.gid}
			}
			if e.of != nil {
				g.instance = fmt.Sprintf(" %x", e.instance)
			}
			if e.host.appServices == nil {
				e.host.appServices = map[string]*service{}
			}
			for _, provided := range g.Services {
				if at := e.host.appServices[provided+g.instance]; at != nil && at.provider != nil && !at.provider.exited {
					p.unimplemented("launchd 1006 (a job's start) of the extension "+label+", whose service "+provided+" its host has of another process", nil)
					return false
				}
				e.host.appServices[provided+g.instance] = &service{demanded: true}
			}
			p.note("  launchd starts %s for %s, the extension %s", g.Executable, e.host.name, label)
			// The answer waits for the process, which is made between two stretches of emulation.
			m.deferred = append(m.deferred, func() {
				started, err := m.start(g)
				if err != nil {
					stopf("starting the extension %s: %v", g.Executable, err)
				}
				e.proc, e.alive = started, false
				if m.jobHandles == nil {
					m.jobHandles = map[*Process]xpcUUIDValue{}
				}
				m.jobHandles[started] = e.handle
				if m.extensionProcs == nil {
					m.extensionProcs = map[*Process]*extensionJob{}
				}
				m.extensionProcs[started] = e
				if p.exited {
					return
				}
				reply.set("job-state", uint64(1)).set("program", jobProgram(started)).set("removing", false).set("pid", int64(started.pid)).
					set("req_pid", uint64(p.pid)).set("rec_execcnt", uint64(p.version))
				p.note("  to launchd, routine %d: %v, answered %v", routine, request, reply)
				body, _ := xpcEncode(reply)
				p.answer(msg, xpcReply, migReply{body: body}, launchdPID)
			})
			return true
		}
	case routine == routineJobOfLabel || routine == routineJobHandleKnown || routine == routineJobStart:
		// The jobs runningboardd finds by label and starts itself (AppServerSupport's
		// OSLaunchdJob: copyJobWithLabel:domain:, copyJobWithHandle: and start:). What is asked
		// is as runningboardd asks it here, and what each answer holds is what that code reads
		// of it: a handle for a label, the same handle for a handle, and for a start what 1001
		// says of a job that runs. A Mac's own log (macOS 27.2, 26B123, a virtual Mac at its
		// desktop) has runningboardd find com.apple.AccessibilityUIServer by its label among
		// the user's agents, ask its handle back, and start it: "start succeeded,
		// info=running", with its pid.
		// limit(unmeasured): launchd's answers to routines 1005, 1013 and 1006 are from the code that reads them and a Mac's log of what it read, not from the messages: no probe may hold the entitlement that manages jobs. What it says of a label that is no agent's, of a handle it does not have, of any domain but the user's at the screen, and of the start of a job that runs or was not found by its label, was not found, and each stops the run
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144)) // as measured of 1001, 1004 and 1008, before anything else
			break
		}
		label := request.string("label")
		if routine == routineJobOfLabel {
			if request.uint("type") != 8 || request.uint("handle") != uint64(m.user.uid) || label == "" || len(request.keys) != 3 || m.cfg.Agent == nil {
				p.unimplemented(fmt.Sprintf("launchd 1005 (a job by its label) with %v: only an agent of the user at the screen was read", request), nil)
				return false
			}
		} else {
			handle := request.uuid("job-handle")
			for l, h := range m.labelHandles {
				if bytes.Equal(h[:], handle) {
					label = l
				}
			}
			if routine == routineJobHandleKnown && len(handle) == 16 && len(request.keys) == 1 && label == "" {
				// The handle of a job that runs, as 1008 or 1012 gave it.
				for _, h := range m.jobHandles {
					if bytes.Equal(h[:], handle) {
						label = "\x00"
					}
				}
				if label != "" {
					reply.set("job-handle", xpcUUIDValue(handle))
					break
				}
			}
			if label == "" || len(request.keys) != 1 || m.cfg.Agent == nil {
				p.unimplemented(fmt.Sprintf("launchd %d of a handle that was not given for a label: not measured", routine), nil)
				return false
			}
		}
		g, known, err := away3(m.clock, func() (*Guest, bool, error) { return m.cfg.Agent(label) })
		if err != nil {
			stopf("looking for the build's agent %s: %v", label, err)
		}
		if !known {
			p.unimplemented("launchd 1005 of "+label+", which is no agent's label: launchd's answer was not measured", nil)
			return false
		}
		if routine != routineJobStart {
			reply.set("job-handle", m.labelHandle(label))
			break
		}
		if due, pending := m.activationDue[jobKey(label, true)]; pending && due.IsZero() {
			p.unimplemented("launchd 1006 of "+label+" while a start is pending: not measured", nil)
			return false
		}
		for _, q := range m.procs {
			if q.runsUserAgent(label) {
				p.unimplemented("launchd 1006 (a job's start) of "+label+", which runs: not measured", nil)
				return false
			}
		}
		if g == nil {
			p.unimplemented("launchd 1006 (a job's start) of the agent "+label+", which --on-demand does not name: launchd would start it", nil)
			return false
		}
		// The answer waits for the process, which is made between two stretches of emulation.
		m.demandThen(p, label, g, true, func(job *Process) {
			if p.exited {
				return
			}
			reply.set("job-state", uint64(1)).set("program", jobProgram(job)).set("removing", false).set("pid", int64(job.pid)).
				set("req_pid", uint64(p.pid)).set("rec_execcnt", uint64(p.version))
			p.note("  to launchd, routine %d: %v, answered %v", routine, request, reply)
			body, _ := xpcEncode(reply)
			p.answer(msg, xpcReply, migReply{body: body}, launchdPID)
		})
		return true
	case routine == routineJobOfEndpoint:
		// The job a service's port is of (routine 1012, xpc_endpoint_get_bs_job_handle, as
		// runningboardd asks of the endpoints it is given): a right to send to the port, and
		// the answer is the job's handle, or 113, the one error libxpc takes without a word.
		// limit(unmeasured): launchd's answer to routine 1012 is from libxpc's code, not measured: 113 of a port that is no service's of a job that runs is what that code expects of a port launchd has no job for
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144))
			break
		}
		var of *Process
		if at, ok := request.values["endpoint"].(xpcPort); ok && at.kind == xpcSend && len(request.keys) == 1 {
			if r := p.names[at.name]; r != nil {
				idle := false
				m.everyService(func(s *service) {
					if s.port == r.port && s.provider != nil && !s.provider.exited {
						of = s.provider
					} else if s.port == r.port {
						idle = true
					}
				})
				if of == nil && idle {
					// A name launchd holds for a user's agent that does not run, as a
					// non-launching one is from the job's load: the agent's handle, by which
					// runningboardd starts it (1013 and 1006), as a Mac's runningboardd was seen
					// to start com.apple.AccessibilityUIServer for universalaccessd, which holds
					// its non-launching name's port (macOS 27.2).
					// limit(unmeasured): launchd's answer to 1012 of an endpoint of a user's agent that does not run is taken to be the agent's handle, as a Mac's runningboardd starting the agent implies; the message was not read
					label := m.idleAgentOf(r.port)
					if label == "" {
						p.unimplemented("launchd 1012 (the job of an endpoint) of a service whose job does not run: its handle is not kept", nil)
						return false
					}
					reply.set("job-handle", m.labelHandle(label))
					break
				}
			}
		} else {
			p.unimplemented(fmt.Sprintf("launchd 1012 (the job of an endpoint) with %v", request), nil)
			return false
		}
		if of == nil {
			reply.set("error", int64(113))
			break
		}
		reply.set("job-handle", m.jobHandle(of))
	case routine == routineJobMonitorAgain:
		// A job's monitor asking to be told once more (routine 1002, which AppServerSupport's
		// OSLaunchdJob sends each time it has been told of its job, as its code reads: the
		// job's handle, a right to send to the port it was given by 1001, and a right to send
		// there once, by which launchd says what next becomes of the job). It is sent to be
		// answered by nothing but that, and so is answered by nothing here: the right is kept
		// with the job's others, and a job that has ended is one launchd has no more to say of
		// (see jobEnded).
		// limit(unmeasured): routine 1002 was read of its sender's code and not measured, for no probe may hold the entitlement that manages jobs but in a virtual Mac whose protections are off: a job started again, which is another process here, says nothing to the monitor of the one that ended.
		handle := request.uuid("job-handle")
		target := m.jobByHandle(handle)
		_, entitled := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager")
		once, _ := request.values["client-reply-port"].(xpcPort)
		again, _ := request.values["client-port"].(xpcPort)
		// A job that is there no more, as an app's is once its manager has had it removed, is
		// said to be so by that right: 113 and nothing else ("job not found, returning
		// ENOSERVICE to %d with manual pipe reply", in launchd's own code, macOS 27.3).
		known := target != nil || handle != nil && m.extensionOf(request) == nil && !m.knownLabelHandle(handle)
		if msg.id>>28 != 1 || !entitled || !known || once.kind != xpcSendOnce || again.kind != xpcSend {
			p.unimplemented("launchd 1002 (a job's monitor asking again) but of a job it has, with the entitlement and both rights: not measured", nil)
			return false
		}
		told := p.takeIn(once.name, moveSendOnce)
		// The right to the port comes as the message carries it. It is the port launchd was
		// given by 1001 and has a right to since, so this one is let go.
		if again := p.takeIn(again.name, xpcDisposition(msg.bits, raw, again.name, copySend)); again.port != nil {
			release(again.port)
		}
		if told.port == nil {
			p.unimplemented("launchd 1002 (a job's monitor asking again) with no right to send once", nil)
			return false
		}
		if target == nil {
			body, _ := xpcEncode((&xpcDictionary{}).set("error", int64(113)))
			enqueue(told.port, moveSendOnce<<8, xpcReply, body, launchdPID)
			p.note("  to launchd, routine %d: %v, answered that there is no such job", routine, request)
			return true
		}
		if m.jobMonitors == nil {
			m.jobMonitors = map[*Process][]*port{}
		}
		m.jobMonitors[target] = append(m.jobMonitors[target], told.port)
		p.note("  to launchd, routine %d: %v, answered by nothing", routine, request)
		return true
	case routine == routineServiceAttrs:
		// Launchd service attributes for a pid (routine 712, msg id 1073742536): as measured on
		// macOS 27.2.1, a missing, non-int64, or zero pid returns EINVAL (22); a non-existent pid,
		// negative pid, pid 1, or a process launchd did not start returns 113; a launchd-managed
		// job returns {attrs: ...} (see jobAttrs).
		pid, ok := request.values["pid"].(int64)
		if !ok || pid == 0 {
			reply.set("error", int64(eINVAL))
			break
		}
		if pid < 0 || pid > 0x7fffffff {
			reply.set("error", int64(113))
			break
		}
		target := m.process(uint32(pid))
		if target == nil || (!m.job(target) && target.plist == nil) {
			reply.set("error", int64(113))
			break
		}
		if target.plist != nil && target.plist.legacy && target.plist.Agent && target != p && p.uid == target.uid && p.uid != 0 && !jobManager(p) {
			// Both the submitter and an independent same-user process received 144.
			reply.set("error", int64(144))
			break
		}
		if target.plist != nil && target.plist.plist != nil && target.plist.plist.submitted != nil && !jobManager(p) {
			// An app its manager gave launchd whole is said of to the manager alone: 144 to
			// any other, as measured natively of four apps opened from the Dock (macOS 27.2.1).
			reply.set("error", int64(144))
			break
		}
		attrs, why := m.jobAttrs(target, p)
		if attrs == nil {
			p.unimplemented(fmt.Sprintf("launchd 712 attrs for launchd job pid %d (%s): %s", pid, target.name, why), nil)
			return false
		}
		reply.set("attrs", attrs)
	case routine == routineJobRemove:
		// A job taken away by its manager, as runningboardd does of an app that has ended
		// (routine 1003): 144 without the entitlement, 22 with no handle, 3 of a handle that is
		// no job's, and of an app's job that has ended an answer that says nothing more, the
		// job gone: launchctl finds it no more, and a Mac's log has "removing job: caller =
		// runningboardd" and then "Removed job" (macOS 27.3, a virtual Mac). Who waits to be told
		// of the job is told its state is now 4, with 113.
		// limit(unmeasured): launchd's answers to routine 1003 are from launchd's own code (/sbin/launchd, macOS 27.3) and a Mac's log, for no probe may hold the entitlement; the removal of a job that runs, or of any but an app its manager submitted, was not read and stops the run
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144))
			break
		}
		handle := request.uuid("job-handle")
		if handle == nil {
			reply.set("error", int64(eINVAL))
			break
		}
		target := m.jobByHandle(handle)
		if target == nil && m.extensionOf(request) == nil && !m.knownLabelHandle(handle) {
			reply.set("error", int64(eSRCH))
			break
		}
		if target == nil || !target.exited || target.plist == nil || target.plist.plist == nil || target.plist.plist.submitted == nil || !jobManager(p) {
			p.unimplemented("launchd 1003 (a job removed) of a job that runs, or is not an app's submitted by the one that asks: not read", nil)
			return false
		}
		delete(m.jobHandles, target)
		gone := (&xpcDictionary{}).set("job-state", uint64(4))
		if more := target.plist.plist.submitted.values["_AdditionalProperties"]; more != nil {
			gone.set("additional-properties", more)
		}
		body, _ := xpcEncode(gone.set("removing", true).set("program", jobProgram(target)).set("error", int64(113)))
		for _, q := range m.jobMonitors[target] {
			if !q.dead {
				enqueue(q, moveSendOnce<<8, xpcReply, body, launchdPID)
			}
		}
		delete(m.jobMonitors, target)
	case routine == routineJobsOfCoalition:
		// The jobs loaded by the processes of a coalition (routine 1016), which launchservicesd
		// and loginwindow ask of an app's as it ends, to know whether it left any: 144 without
		// the entitlement, and none of a coalition nothing is in, as launchd's log has of each
		// app that was quit or killed ("Queried 0 attributed services: caller=launchservicesd",
		// macOS 27.3, a virtual Mac), nor of one in which nothing was loaded: Finder's, which
		// launchd starts again in the coalition it was in, was asked of once it ran again, and
		// had none. A process's own service bundles and extensions are such jobs, and go as it
		// ends: each is there until it has ended itself. The coalition is looked for by the number
		// as it comes, which is 0 if the message has none: nothing is loaded by a coalition there
		// is not.
		// limit(unmeasured): launchd's answer to routine 1016 is launchd's own code's (/sbin/launchd, macOS 27.3) and its log's account of it, for no probe may hold the entitlement
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144))
			break
		}
		cid := request.uint("coalition-id")
		if len(m.legacyIdle) != 0 || slices.ContainsFunc(m.procs, func(q *Process) bool {
			own := q.appClient != nil && slices.Contains(q.appClient.coalitions[:], cid)
			return !q.exited && (own || q.plist != nil && q.plist.legacy)
		}) {
			p.unimplemented(fmt.Sprintf("launchd 1016 (the jobs a coalition loaded) of coalition %d, a process of which has service bundles of its own that run, or while there is a job a program submitted: not measured", cid), nil)
			return false
		}
		reply.set("handles", []any{})
	case routine == routineJobAttrs:
		// What launchd says of a job, by its handle (routine 1009, AppServerSupport's
		// propertiesForJob:, which reads of the answer what it reads of 712's: see jobAttrs).
		// A job that has ended is there until it is removed, and is said of as one that runs is;
		// of a handle that is no job's it is ESRCH (3), as of 1001, and with none 22: as
		// launchd's own code has it (/sbin/launchd, macOS 27.3).
		// limit(unmeasured): launchd's answer to routine 1009 is from the code that reads it, which reads 712's answer the same way, and from launchd's own. Only a process with the job-manager entitlement is answered (anyone else, root too, is told 144, as measured on macOS 27.2), which a probe of ours cannot have on a Mac with SIP on, so it cannot be measured there
		if _, ok := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager"); !ok {
			reply.set("error", int64(144))
			break
		}
		handle := request.uuid("job-handle")
		if handle == nil {
			reply.set("error", int64(eINVAL))
			break
		}
		target := m.jobByHandle(handle)
		if target != nil && target.exited && m.knownLabelHandle(handle) {
			target = nil // an agent that does not run now, said of by its label below
		} else if target != nil && target.exited && (target.plist == nil || target.plist.plist == nil || target.plist.plist.submitted == nil) {
			p.unimplemented(fmt.Sprintf("launchd 1009 of the job of pid %d, which has ended and is no app's: not read", target.pid), nil)
			return false
		}
		var attrs *xpcDictionary
		var why string
		if target == nil && len(request.keys) == 1 && m.cfg.Agent != nil {
			// An agent that was found by its label and does not run.
			for label, h := range m.labelHandles {
				if !bytes.Equal(h[:], handle) {
					continue
				}
				g, _, err := away3(m.clock, func() (*Guest, bool, error) { return m.cfg.Agent(label) })
				if err != nil {
					stopf("looking for the build's agent %s: %v", label, err)
				}
				if g == nil || g.Job == nil || g.Job.plist == nil {
					p.unimplemented("launchd 1009 (a job's attributes by its handle) of the agent "+label+", which --on-demand does not name", nil)
					return false
				}
				attrs, why = m.plistAttrs(g.Job.plist, nil)
				if attrs == nil {
					p.unimplemented(fmt.Sprintf("launchd 1009 attrs for the job %s: %s", label, why), nil)
					return false
				}
				reply.set("attrs", attrs)
			}
			if attrs != nil {
				break
			}
		}
		if target == nil && m.extensionOf(request) == nil && !m.knownLabelHandle(handle) {
			reply.set("error", int64(eSRCH))
			break
		}
		if target == nil || len(request.keys) != 1 {
			p.unimplemented(fmt.Sprintf("launchd 1009 (a job's attributes by its handle) with %v: of an extension that was not started, or with more than a handle: not read", request), nil)
			return false
		}
		attrs, why = m.jobAttrs(target, p)
		if attrs == nil {
			p.unimplemented(fmt.Sprintf("launchd 1009 attrs for the job of pid %d: %s", target.pid, why), nil)
			return false
		}
		reply.set("attrs", attrs)
	case routine == routineStart:
		// _spawn_via_launchd, as libxpc has it now: a label and nothing else (anything else it
		// was once given stops the caller), in the caller's domain (type 7, handle 0), answered
		// with an error, which the caller has as errno, or with the pid of the job. loginwindow
		// starts the programs of the desktop so once it has moved to the user's domain, and
		// logs the user out if too few of them start.
		// limit(unmeasured): launchd's answer to _spawn_via_launchd (routine 817) is read from libxpc's use of it, not measured: that a job already running is answered with its pid, and the answer for a label of no job or from any process but the login window after a login, were not found
		label := request.string("label")
		if !p.userSession || request.uint("type") != 7 || request.uint("handle") != 0 || label == "" || len(request.keys) != 3 || m.cfg.Agent == nil {
			p.unimplemented(fmt.Sprintf("launchd 817 asked by uid %d with %v: only the login window's own call, once it has logged the guests' user in, was read", p.uid, request), nil)
			return false
		}
		g, known, err := away3(m.clock, func() (*Guest, bool, error) { return m.cfg.Agent(label) })
		if err != nil {
			stopf("looking for the build's agent %s: %v", label, err)
		}
		if !known {
			p.unimplemented("launchd 817 of "+label+", which is no agent's label: launchd's answer was not measured", nil)
			return false
		}
		if g == nil {
			p.unimplemented("launchd 817 of the agent "+label+", which --on-demand does not name: launchd would start it", nil)
			return false
		}
		answer := func(job *Process) {
			if p.exited {
				return
			}
			reply.set("pid", int64(job.pid))
			p.note("  to launchd, routine %d: %v, answered %v", routine, request, reply)
			body, _ := xpcEncode(reply)
			p.answer(msg, xpcReply, migReply{body: body}, launchdPID)
		}
		for _, q := range m.procs {
			if q.runsUserAgent(label) {
				answer(q)
				return true
			}
		}
		// The answer waits for the process, which is made between two stretches of emulation.
		key := jobKey(label, true)
		if due, pending := m.activationDue[key]; pending && due.IsZero() {
			m.deferred = append(m.deferred, func() {
				job := m.lastJob(key, nil)
				if job == nil || job.exited {
					stopf("pending launch of %s produced no live process", label)
				}
				answer(job)
			})
			return true
		}
		m.demandThen(p, label, g, true, answer)
		return true
	case routine == routineLoginPrompt:
		// load_launchd_jobs_at_loginwindow_prompt, which loginwindow calls as it starts: launchd
		// makes a domain for the login window's prompt, loads the agents of the LoginWindow
		// session into it, and answers with the domain's port, which libxpc makes the process's
		// bootstrap port (as its code reads: the request is type 7, handle 0 and a uid of 0xffffffff,
		// and the answer is taken only if it has a port under "port"). The domain here is the
		// system's own, known by the same port: what is looked up in it is looked up among the
		// daemons' (see launchdpaths.go for the agents of the login window that a path starts).
		// limit(unmeasured): launchd's answer to load_launchd_jobs_at_loginwindow_prompt (routine 823) is read from libxpc's use of it, not measured: it takes root on a Mac that is at its login window
		// limit(divergence): the domain launchd makes for the login window's prompt is the system's here, with the same port: no agent of the LoginWindow session is loaded into it but those a path starts
		// create_and_switch_to_per_session_launchd, which loginwindow calls once it has logged a
		// user in, is the same routine asked another way: libxpc sends type 7, handle 0 and the
		// flags it was given (2 of loginwindow, which launchd's old header calls
		// LAUNCH_GLOBAL_ON_DEMAND) and no uid, the caller being the user by then, and takes an
		// answer without an error as done, reading nothing in it. launchd moves the caller to
		// the domain of the user at the screen and loads the agents of the Aqua session there.
		// Here that domain is the guests' user's, whose agents start on a message, and those of
		// them selected that launchd starts as it loads them start now (see Machine.load).
		// limit(unmeasured): launchd's answer to create_and_switch_to_per_session_launchd (routine 823 with flags) is read from libxpc's use of it, not measured: it takes a login at the screen
		// limit(divergence): a login loads no agent of the Aqua session into the user's domain but those --on-demand names: those that start as they are loaded start at the login, and the rest on a message, which before the login too finds them in the user's domain
		if request.uint("flags") == 2 && p.loginPrompt && p.uid == m.user.uid &&
			request.uint("type") == 7 && request.uint("handle") == 0 && request.values["uid"] == nil {
			p.loginPrompt, p.userSession = false, true
			m.loggedInAt(p)
			break
		}
		if p.uid != 0 || request.uint("type") != 7 || request.uint("handle") != 0 || request.uint("uid") != 0xffffffff || request.values["flags"] != nil {
			p.unimplemented(fmt.Sprintf("launchd 823 asked by uid %d with %v: only the login window's own calls, at its prompt and for the guests' user it logged in, were read", p.uid, request), nil)
			return false
		}
		p.loginPrompt = true
		reply.set("port", xpcPort{xpcSend, bootstrapPort})
	case routine == routineCoalitionInfo:
		// What launchd says of a coalition (routine 829, msg id 1073742653): as measured on
		// macOS 27.2 of a user's program, without a type or without a cid that is a uint64 and
		// not 0 it is EINVAL (22); asked of a domain other than the system's (type 7, and type 2
		// with the user) 125; of the kernel's own coalition (1) and of one there is not ESRCH
		// (3); and of a job's, of either kind, the pid launchd started for it, or -1 once that
		// has ended (macOS 27.3; see coalitionJob for how long the coalition is there), the
		// coalition, the job's label, with its instance's UUID after a point if it is one, and,
		// where the job says a bundle's identifier, that (see jobBundleID: Finder's plist has
		// one, the Dock's and the notification agent's, apps too, have none and none is said; a
		// service bundle's process that leads its coalition, as ViewBridgeAuxiliary's does, says
		// its own, and an app opened from the Dock what its manager gave of it). The answer has
		// that and nothing else.
		bare = true
		kind, typed := request.values["type"].(uint64)
		cid, ok := request.values["cid"].(uint64)
		switch {
		case !typed || !ok || cid == 0:
			reply.set("error", int64(eINVAL))
		case kind == 7 || kind == 2:
			reply.set("error", int64(125))
		case kind != 1 || request.uint("handle") != 0:
			p.unimplemented(fmt.Sprintf("launchd 829 asked of a domain of type %d and handle %d: not measured", kind, request.uint("handle")), nil)
			return false
		case cid == 1 || cid > 4+m.coalitions:
			reply.set("error", int64(eSRCH))
		default:
			leader, gone := m.coalitionJob(cid)
			if gone {
				reply.set("error", int64(eSRCH))
				break
			}
			if leader == nil {
				p.unimplemented(fmt.Sprintf("launchd 829 of coalition %d, which is the kernel's other, or of something launchd did not start from a plist: not measured", cid), nil)
				return false
			}
			pid := int64(leader.pid)
			if leader.exited {
				pid = -1
			}
			reply.set("leader-pid", pid).set("cid", cid).set("name", instanceLabel(leader))
			if id := jobBundleID(leader); id != "" {
				reply.set("bundle_identifier", id)
			}
		}
	case routine == routineUserSession:
		if !m.userSession(p, request, reply) {
			p.note("  to launchd, routine %d: %v", routine, request)
			return false
		}
		bare = true
	case routine == routineServiceStatsUnreg:
		// Service-stats monitor unregister (routine 906, msg id 1073742730, called by
		// hangtracerd): requires com.apple.private.xpc.launchd.service-stats entitlement
		// (144 if absent, measured on macOS 27.2.1); with the entitlement, missing monitor_id
		// is EINVAL (22) and an unregistered monitor_id is ENOENT (2) (from /sbin/launchd;
		// routine 905 registration is not implemented, so no monitor is registered).
		if !p.hasBoolEntitlement("com.apple.private.xpc.launchd.service-stats") {
			reply.set("error", int64(144))
		} else if _, ok := request.values["monitor_id"].(string); !ok {
			reply.set("error", int64(eINVAL))
		} else {
			reply.set("error", int64(eNOENT))
		}
	case !checkIn && routine != routineLookUp && routine != routineLookUpLegacy:
		p.note("  to launchd, routine %d: %v", routine, request)
		return false
	case routine == routineCheckIn && request.uint("flags") == 16:
		if request.uint("type") != 6 || request.uint("handle") != 0 || name == "" {
			p.unimplemented("launchd event stream check-in with unknown domain, handle or empty name", nil)
			return false
		}
		p.checkInStream(name, reply)
		bare = true
	case routine == routineCheckIn && request.uint("flags") == 32 && request.values["type"] == nil:
		reply.set("error", int64(eINVAL)) // asked of no domain, as measured
	case routine == routineCheckIn && request.uint("flags") == 32 && request.uint("type") == 6 && request.uint("handle") == 0:
		if !m.activateSocket(p, request, reply) { // launch_activate_socket (see launchdsockets.go)
			p.note("  to launchd, routine %d: %v", routine, request)
			return false
		}
	case quiet && !claimQuiet:
		if kind := request.uint("type"); (kind != 6 && kind != 7) || request.uint("handle") != 0 || request.uint("flags") != 0 {
			p.unimplemented("launchd non-launching service check-in (routine, domain, handle, flags)", []uint64{routine, kind, request.uint("handle"), request.uint("flags")})
			return false
		}
		// On macOS 27.2.1 both 206 and 805 returned a fresh receive
		// right each time, without activating the registered endpoint.
		p.detachedServicePort(reply)
		bare = true
	case routine == routineCheckInMach && p.domain != nil && (s == nil || s.provider != p):
		p.unimplemented(fmt.Sprintf("bootstrap_check_in of %s, which is not its job's, by a process of user %d's domain: not built", name, p.domain.uid), nil)
		return false
	case routine == routineCheckInMach && p.plist != nil && p.plist.Agent && !p.cache.Platform.Embedded() && (s == nil || s.provider == nil) && request.uint("type") == 7 && request.uint("handle") == 0 && request.uint("flags") == 0 && request.string("name") != "" && !m.plistHas(request.string("name")):
		if !m.checkInByAgent(p, request.string("name"), s, reply) {
			return false
		}
		bare = true // as of a program's (see checkInUnstarted)
	case routine == routineCheckInMach && (s == nil || s.provider != p) && !m.job(p) && p.plist == nil && request.uint("type") == 7 && request.uint("handle") == 0 && request.uint("flags") == 0 && request.string("name") != "":
		if !m.checkInUnstarted(p, request.string("name"), s, reply) {
			return false
		}
		bare = true // as read of launchd's own answers: the port or the error, and nothing else
	case !checkIn && s != nil && s.noPort && request.uint("flags")&8 != 0:
		reply.set("error", int64(1100)) // the lookup a connection makes, of a name with no port (see registerName)
	case !checkIn && s != nil && s.noPort:
		reply.set("port", xpcPort{xpcSend, 0})
	case s != nil && s.noPort:
		p.unimplemented("a check-in by a job of launchd's of "+name+", which a process registered with no port: not measured", nil)
		return false
	case !checkIn && (s == nil || s.port.dead):
		// A lookup of a name nobody has, as launchd's own answer was read on macOS 27.2.1 (the
		// lookup of bootstrap_look_up and the one a connection makes, flags 0 and 8): 1102,
		// which a connection goes on to call "No such process".
		m.recordMissingService(p, name, user || other != nil)
		if (macUserLookup || ofInstance) && routine == routineLookUpLegacy {
			reply.set("error", int64(eSRCH))
		} else {
			reply.set("error", int64(unknownService))
		}
	case s == nil || s.port.dead || checkIn && s.provider != p:
		reply.set("error", int64(noSuchService))
	case detachedListener:
		p.detachedServicePort(reply)
		bare = true
	case checkIn && s.active && s.port.owner == p:
		if routine == routineCheckIn {
			bare = true
			reply.set("error", int64(eALREADY))
		} else {
			reply.set("error", int64(1103)) // BOOTSTRAP_SERVICE_ACTIVE
		}
	case checkIn:
		bare = routine == routineCheckIn
		if claimQuiet {
			reply.set("non-launching", true)
		}
		s.active = true
		reply.set("port", xpcPort{xpcReceive, p.giveOut(carried{port: s.port, disposition: moveReceive}, nil)})
	default:
		if nonLaunching {
			reply.set("non-launching", true)
		}
		reply.set("port", xpcPort{xpcSend, p.sendRight(s.port)})
	}
	p.answerLaunchd(msg, routine, request, reply, bare)
	return true
}

func (p *Process) answerLaunchd(msg message, routine uint64, request, reply *xpcDictionary, bare bool) {
	// libxpc takes an answer only from launchd (root, pid 1, as the message's trailer says) and
	// only if it names the process that asked and which of its executions.
	// The answer to a move between sessions was measured to hold neither, and is taken without.
	if routine != routineSession && !bare {
		reply.set("req_pid", uint64(p.pid)).set("rec_execcnt", uint64(p.version))
	}
	p.note("  to launchd, routine %d: %v, answered %v", routine, request, reply)
	body, rights := xpcEncode(reply)
	if len(rights) > 0 {
		descriptors := le32(uint32(len(rights)))
		for _, right := range rights {
			disposition := byte(moveSend)
			if right.kind == xpcReceive {
				disposition = moveReceive
			}
			descriptors = append(descriptors, portDescriptor(right.name, disposition)...)
		}
		body = append(descriptors, body...)
	}
	p.answer(msg, xpcReply, migReply{body: body, complex: len(rights) > 0}, launchdPID)
}

// ServiceOwner is whose a Mach service is, by the launchd plists of a build that are loaded.
type ServiceOwner int

const (
	NoJobs      ServiceOwner = iota // no job's
	Daemons                         // a daemon's, of the system's domain
	Agents                          // an agent's, of a user's
	QuietAgents                     // an agent's that is never started for it (_ExperimentalNonLaunching)
)

func (p *Process) streamActive(name string) bool {
	if p == nil {
		return false
	}
	s := p.eventPorts[name]
	return p.streamsAsked[name] || s != nil && s.active && !s.port.dead
}

// On macOS 27.2.1 a job may check in even for an undeclared stream.
// The receive right is independent of any Mach service with the same name.
// limit(ios-unmeasured): Event stream check-in follows macOS on iOS.
// limit(diverge): Stream ports can be checked in immediately after return. Native launchd can still return EALREADY until it processes the loss.
func (p *Process) checkInStream(name string, reply *xpcDictionary) {
	if p.plist == nil && !p.m.job(p) {
		reply.set("error", int64(eNOTSUP))
		return
	}
	if p.eventPorts == nil {
		p.eventPorts = make(map[string]*service)
	}
	s := p.eventPorts[name]
	if s == nil || s.port.dead {
		s = &service{provider: p, port: p.m.newServicePort()}
		p.eventPorts[name] = s
	}
	if s.active {
		reply.set("error", int64(eALREADY))
		return
	}
	s.active = true
	reply.set("port", xpcPort{xpcReceive, p.giveOut(carried{port: s.port, disposition: moveReceive}, nil)})
}

// launchd holds one send right to the private port it gives the caller.
func (p *Process) detachedServicePort(reply *xpcDictionary) *port {
	q := &port{m: p.m, limit: 2, sends: 1}
	reply.set("port", xpcPort{xpcReceive, p.giveOut(carried{port: q, disposition: moveReceive}, nil)})
	return q
}

// checkInUnstarted answers bootstrap_check_in (routine 206) of a program launchd did not start,
// for a name that is not its own. As measured on macOS 27.2.1 of a user's program in the session
// of the screen, for every name in the Mach services of the Mac's own launchd plists, 2,017 of
// them (tests/kernel/system/checkin.c holds a few):
//
//   - A name of an agent that is loaded is refused (1100), whether or not a lookup finds it.
//   - A name of a daemon that is loaded, or of an agent that is never started for it, is
//     answered with a right to receive on a port that is nobody else's and that no lookup
//     finds, a new one each time it is asked: a lookup still finds the daemon's.
//   - Any other name, one of a job that is not loaded among them, becomes the process's own:
//     it is given the right to receive, it and every other process then find the port by a
//     lookup, the process is told the service is active if it checks in again (1103) and
//     another process is refused (1100), and the name is free again once the right to receive
//     is gone.
//
// A port launchd gives so has a queue of two and one right to send, launchd's. The same of root's
// (sudo) and a user's over the network was measured in a virtual machine (macOS 27.2), but that
// there a daemon's name became the process's own as a name of no job does; here it is as in the
// session of the screen. Not measured, and answered as on a Mac: iOS and its kin.
//
// A program that has put a sandbox profile on is refused (1100) any name its profile does not
// let it register (mach-register), as measured in the virtual machine with profiles that deny
// it, allow it and allow one name. The filter here is global-name (tests/kernel/system/sandboxregister.c).
//
// A name an agent of the user's holds (see heldName) is refused (1100) to a program of the user's
// domain while its port lives, as measured of an agent's child and of a user's program over ssh.
func (m *Machine) checkInUnstarted(p *Process, name string, s *service, reply *xpcDictionary) bool {
	if allowed, ok := p.mayRegister(name, reply); !allowed {
		return ok
	}
	switch m.nameOwner(name, s) {
	case Agents:
		reply.set("error", int64(1100))
	case Daemons, QuietAgents:
		p.detachedServicePort(reply)
	default:
		return m.checkInHeld(p, name, s, m.services, p.inUserDomain(), reply)
	}
	return true
}

// nameOwner is whose a Mach service is, of the job that provides s or of the build's plists.
func (m *Machine) nameOwner(name string, s *service) ServiceOwner {
	switch {
	case s != nil && s.provider != nil && s.provider.plist.serviceOptions(name).quiet:
		return QuietAgents
	case s != nil && s.provider != nil && s.provider.uid == 0:
		return Daemons
	case s != nil && s.provider != nil:
		return Agents
	case m.cfg.ServiceOwner != nil:
		owner, err := m.cfg.ServiceOwner(name)
		if err != nil {
			stopf("looking for the build's provider of %s: %v", name, err)
		}
		return owner
	}
	return NoJobs
}

// checkInHeld is bootstrap_check_in of a name no plist has, by a process that is not its job: the
// name is the process's own, in domain, unless another holds it (1100) or the process itself
// does (1103); see heldName. user is whether the user's names are seen.
func (m *Machine) checkInHeld(p *Process, name string, s *service, domain map[string]*service, user bool, reply *xpcDictionary) bool {
	h := m.heldName(name, user)
	if h == nil && s != nil && s.holder != nil && s.port != nil && !s.port.dead {
		h = s // one of an instance's (see instanceService)
	}
	if h != nil {
		if h.holder == p {
			reply.set("error", int64(1103))
		} else {
			reply.set("error", int64(1100))
		}
		return true
	}
	if s != nil && s.holder == nil && s.port != nil && !s.port.dead {
		// A name the run was given for a guest to provide, which is not this one.
		p.unimplemented("a check-in of the service "+name+", which is another guest's", nil)
		return false
	}
	domain[name] = &service{port: p.detachedServicePort(reply), holder: p}
	return true
}

// checkInByAgent is bootstrap_check_in (routine 206) by an agent of a user's of a name no plist
// has: as measured of agents of ours in gui/501 (macOS 27.2), the name becomes the agent's,
// which it and every other process then find, as a program's does (see checkInUnstarted); the
// agent asking again is told it is active (1103), as it is of a name it registered; another
// agent, an agent's child or a user's program over ssh is refused (1100) while its port lives,
// and has it once it is gone.
// limit(unmeasured): the port an agent is given for a name no plist has is taken to have a queue of two, as a program's has
func (m *Machine) checkInByAgent(p *Process, name string, s *service, reply *xpcDictionary) bool {
	if allowed, ok := p.mayRegister(name, reply); !allowed {
		return ok
	}
	return m.checkInHeld(p, name, s, m.userServices, true, reply)
}

// mayRegister is whether a sandbox profile the process put on lets it register the name
// (mach-register); a name it does not is refused (1100), as measured (see checkInUnstarted). ok
// is false where the profile could not be read.
func (p *Process) mayRegister(name string, reply *xpcDictionary) (allowed, ok bool) {
	if p.extensions == nil {
		return true, true
	}
	allowed, err := p.machRegister(name)
	if err != nil {
		p.unimplemented("sandbox mach-register for "+name+": "+err.Error(), nil)
		return false, false
	}
	if !allowed {
		reply.set("error", int64(1100))
	}
	return allowed, true
}

// launchdCheckIn is launch_msg, by which a daemon checked in with launchd before XPC and some
// still do (dirhelper of macOS 11, syslogd, nfsd): the request "CheckIn", answered with what
// launchd has of the job. As measured on macOS 27.2 (26B123, in a virtual machine, of daemons
// loaded there from plists shaped as the release's own, and of a program no plist started):
//
//   - A request that is not "CheckIn", or none, is 22.
//   - A process launchd did not start is told there is no such process (3), as measured on
//     macOS 27.2.1 of a user's program in the session of the screen
//     (tests/kernel/system/oldcheckin.c); one that came in over the network, which is in the
//     background's session, was refused (1) in the virtual machine, and that, and root's, are
//     not answered here.
//   - A daemon is answered with a response of its label, its program (the plist's, or the first
//     of its arguments) and its arguments as the plist has them, its pid, 0 for how it last
//     ended, "System" for the session it is limited to, that it runs on demand unless the plist
//     keeps it alive whatever happens (KeepAlive true; a dictionary of conditions is on demand),
//     that it has transactions where the plist says it does (and no word where it says not or
//     nothing), its sockets (none) and its Mach services, each by its name with the right to
//     receive, which it has from then on: asked again, there are none left.
//   - What else the plist says is not said back (its environment, when it runs, its type of
//     process, the user it runs as).
//
// Socket groups are shared with routine 101 (see socketCheckIn).
// Still unanswered: a job limited to another session, a plist job
// with no recorded previous status, a request in another of
// launchd's domains than the caller's own (type 7), and a job the run was given by a flag,
// whose plist was not read.
func (m *Machine) launchdCheckIn(p *Process, request, reply *xpcDictionary) bool {
	job := p.plist
	if asked, ok := request.values["request"].(*xpcDictionary); ok {
		if label, ok := asked.values["RemoveJob"].(string); ok && len(asked.keys) == 1 {
			return m.legacyRemove(p, request, label, reply)
		}
		return m.launchdGetJob(p, request, asked, reply)
	}
	switch {
	case request.uint("type") != 7:
		return false
	case request.string("request") != "CheckIn":
		reply.set("error", int64(eINVAL))
		return true
	case !m.job(p) && job == nil && p.uid != 0 && !p.detached:
		reply.set("error", int64(noSuchService))
		return true
	}
	response := m.jobCheckInResponse(p)
	if response == nil {
		return false
	}
	domain := m.services
	if job.Agent {
		domain = m.userServices
	}
	if p.domain != nil {
		domain = p.domain.services
	}
	services := &xpcDictionary{}
	for _, name := range slices.Sorted(maps.Keys(domain)) {
		// Legacy check-in omits non-launching names and makes hidden
		// services visible. After bootstrap_check_in, launch_msg returned
		// only the remaining sibling on macOS 27.2.1.
		if s := domain[name]; s.provider == p && !s.given && !s.active && !job.serviceOptions(name).quiet {
			if s.port == nil {
				s.port = m.newServicePort()
			}
			s.given, s.active = true, true
			services.set(name, xpcPort{xpcReceive, p.giveOut(carried{port: s.port, disposition: moveReceive}, nil)})
		}
	}
	response.set("MachServices", services)
	reply.set("response", response)
	return true
}

// A daemon got zero on its first run and wait status on its second
// (768 after exit 3 in a macOS 27.2 VM). A socket agent exiting with
// 7 got 1792 from routine 101 on macOS 27.2.1.
func (p *Process) jobWaitStatus() (int64, bool) {
	job := p.plist
	if job.legacy {
		return p.legacyStatus(), true
	}
	key := job.key()
	if p.m.jobStarts[key] <= 1 {
		return 0, true
	}
	prev := p.m.lastJob(key, p)
	if prev == nil || !prev.exited || p.appInstance != "" {
		return 0, false
	}
	return int64(prev.status()), true
}

func (job *Job) describeProgram(response *xpcDictionary) {
	response.set("Program", job.Program)
	if len(job.Arguments) > 0 {
		arguments := make([]any, len(job.Arguments))
		for i, argument := range job.Arguments {
			arguments[i] = argument
		}
		response.set("ProgramArguments", arguments)
	}
}

// The two legacy check-ins share job metadata. Only routine 100
// transfers the receive rights for Mach services.
func (p *Process) checkInResponse(session string, last int64) *xpcDictionary {
	job := p.plist
	response := &xpcDictionary{}
	if job.Transactions {
		response.set("EnableTransactions", true)
	}
	response.set("LimitLoadToSessionType", session)
	response.set("Label", job.Label).set("OnDemand", !job.KeepAlive).set("LastExitStatus", last).set("PID", int64(p.pid))
	job.describeProgram(response)
	return response
}

// launchdGetJob is launch_msg with the request {GetJob: label}, which mdmclient asks of its own
// job as it starts, and lockd and nfsd of statd's. As measured in a virtual machine (macOS 27.2)
// of daemons made for it and by hand, the job is looked for in the system's domain (type 1) or
// in the asker's own (type 7), which is the system's for a daemon and holds no daemon for a
// program launchd did not start, a user's or root's. A label that is no job's there is answered
// 3 (no such process), as the answer and not as an error. A job is answered as a check-in is
// (see launchdCheckIn), but with no word of sockets, each Mach service a right to send to no
// port, a pid only while it runs, and that it has transactions where the plist says so or says
// it may be ended under pressure (EnablePressuredExit) and does not say otherwise.
//
// What is not answered: an agent's asking, a label that is an agent's asked of by hand in the
// asker's own domain, a daemon limited to another session, and a job that was started before
// and ended or, when it is not the asker, that runs.
func (m *Machine) launchdGetJob(p *Process, request, asked, reply *xpcDictionary) bool {
	own := p.plist
	label, ok := asked.values["GetJob"].(string)
	kind := request.uint("type")
	byHand := !m.job(p) && own == nil && !p.detached
	switch {
	case !ok || len(asked.keys) != 1 || kind != 1 && kind != 7 || m.cfg.JobByLabel == nil:
		return false
	}
	if kind == 7 && request.uint("handle") == 0 {
		user := m.userDomain(p, request)
		if job := m.legacyIdle[jobKey(label, user)]; job != nil {
			reply.set("response", job.legacyInfo(0))
			return true
		}
		if proc := m.legacyProcess(label, user); proc != nil {
			return legacyGetJob(proc, reply)
		}
	}
	if !byHand && (own == nil || own.plist == nil || own.Agent) {
		return false
	}
	job, agent, err := m.cfg.JobByLabel(label)
	if err != nil {
		stopf("the build's launchd jobs: %v", err)
	}
	pid := int64(0)
	switch {
	case byHand && kind == 7 && agent:
		return false
	case byHand && kind == 7, job == nil:
		reply.set("response", uint64(noSuchService))
		return true
	case job.plist == nil || job.Session != "" && job.Session != "System":
		return false
	case !byHand && label == own.Label && m.jobStarts[label] == 1:
		pid = int64(p.pid)
	case m.jobStarts[label] != 0:
		return false
	}
	services := &xpcDictionary{}
	for _, name := range slices.Sorted(maps.Keys(job.plist.MachServices)) {
		services.set(name, xpcPort{xpcSend, 0})
	}
	transactions, _ := job.plist.raw["EnablePressuredExit"].(bool)
	if said, is := job.plist.raw["EnableTransactions"]; is {
		transactions, _ = said.(bool)
	}
	response := &xpcDictionary{}
	if transactions {
		response.set("EnableTransactions", true)
	}
	response.set("LimitLoadToSessionType", "System")
	if len(services.keys) > 0 {
		response.set("MachServices", services)
	}
	response.set("Label", job.Label).set("OnDemand", !job.KeepAlive).set("LastExitStatus", int64(0))
	if pid != 0 {
		response.set("PID", pid)
	}
	job.describeProgram(response)
	reply.set("response", response)
	return true
}

// onDemand reserves a selected job's services. Only startLoaded asks for
// an immediate start. On macOS 27.2.1 a Mach agent
// stayed idle for 1.2 seconds after bootstrap_look_up and started 13 ms
// after the first send. The message waits on the port for check-in.
func (m *Machine) onDemand(name string, user, atLoad bool) {
	if m.cfg.Launch == nil || name == "" {
		return
	}
	launch := func(system bool) *Guest {
		g, err := away(m.clock, func() (*Guest, error) { return m.cfg.Launch(name, system) })
		if err != nil {
			stopf("looking for the build's provider of %s: %v", name, err)
		}
		return g
	}
	var g *Guest
	// A job whose names a lookup has held (see reserveServices), and that has not started, is
	// started all the same when it is loaded to run at once: a non-launching name looked up
	// first would otherwise leave it never started.
	idle := atLoad && m.userServices[name] != nil && m.userServices[name].demanded && m.userServices[name].provider == nil
	if user && (!m.askedOfUser[name] || idle) {
		m.askedOfUser[name] = true
		if g = launch(false); g != nil && g.Job != nil && g.Job.Agent {
			// A name hidden until check-in, looked up, and not of a job started as it is loaded
			// (startLoaded), is left. A non-launching name's port is launchd's from the job's
			// load, as the job's other names are: a lookup of it holds the job's names, and
			// never starts the job (see reserveServices).
			if !atLoad && g.Job.hides(name) && !g.Job.serviceOptions(name).quiet {
				return
			}
			m.registerJob(name, g, true, atLoad)
			return
		}
	}
	if m.asked[name] {
		return
	}
	m.asked[name] = true
	if g == nil || g.Job != nil && g.Job.Agent {
		g = launch(true)
	}
	// limit(unmeasured): a lookup with flags 512 of a daemon's non-launching name before the daemon runs answers 1102 here, the name not being held
	if g != nil && (atLoad || !g.Job.hides(name)) {
		m.registerJob(name, g, false, atLoad)
	}
}

func (m *Machine) registerJob(name string, g *Guest, user, atLoad bool) {
	if atLoad {
		m.demand(nil, name, g, user)
		return
	}
	m.reserveServices(g, user, name)
}

// Reserving all names lets clients send to any service of the same job.
// A launch by any trigger disarms them together before the deferred start.
// A message to a non-launching name never starts the job: it waits on the port
// for the job, started for another name, to check the name in with flags 512
// (macOS 27.2, measured of an agent of a probe's, which also found that a
// check-in without them gets a port of its own and leaves the queue to the next).
func (m *Machine) reserveServices(g *Guest, user bool, first string) {
	services, asked := m.services, m.asked
	if user {
		services, asked = m.userServices, m.askedOfUser
	}
	if g.domain != nil {
		services, asked = g.domain.services, g.domain.asked
	}
	for _, provided := range g.Services {
		asked[provided] = true
		if at := services[provided]; at == nil || at.port != nil && at.port.dead {
			quiet := g.Job.serviceOptions(provided).quiet
			at = &service{demanded: true, hidden: g.Job.hides(provided), quiet: quiet}
			services[provided] = at
			if first != "" {
				at.first = first
				at.port = m.newServicePort()
				if !quiet {
					m.armFirstMessage(at, provided, user, g.domain, g)
				}
			}
		} else if first == "" && at.first != "" {
			at.first = ""
			at.port.onPost = nil
		}
	}
	g.userDomain = user
}

// A snapshot keeps the name that selected the job, not its executable.
// Resolve it on the first message. A sibling name need not match the
// original --on-demand pattern.
//
// d is the other user's domain the name is of, if it is of one (see userDomain): its agent is
// started as that user, and a user with no account has it never started.
func (m *Machine) armFirstMessage(s *service, name string, user bool, d *userDomain, g *Guest) {
	s.port.onPost = func() {
		if g == nil {
			find := m.cfg.restart
			if find == nil {
				find = m.cfg.Launch
			}
			if find == nil {
				stopKind(StopUnimplemented, "launchd has no loader for the first message to %s", name)
			}
			var err error
			g, err = away(m.clock, func() (*Guest, error) { return find(s.first, !user && d == nil) })
			if err != nil {
				stopf("looking for the provider of %s: %v", s.first, err)
			}
			if d != nil && g != nil && g.Job != nil {
				m.ofDomain(g, d)
			}
			if !m.sameReservation(g, user, s.first) {
				stopKind(StopUnimplemented, "launchd could not restore the provider of %s", name)
			}
		}
		if m.cannotStart(g, name) {
			return
		}
		m.demand(m.running, name, g, user)
	}
}

// A changed snapshot loader must not leave an old alias armed or
// claim a name that belongs to another job.
func (m *Machine) sameReservation(g *Guest, user bool, first string) bool {
	if g == nil || (g.Job != nil && g.Job.Agent) != (user || g.domain != nil) || !slices.Contains(g.Services, first) {
		return false
	}
	domain := m.services
	if user {
		domain = m.userServices
	}
	if g.domain != nil {
		domain = g.domain.services
	}
	count := 0
	for name, s := range domain {
		if s.first == first {
			if !slices.Contains(g.Services, name) {
				return false
			}
			count++
		}
	}
	return count == len(g.Services)
}

// demand has launchd hold the services of a job of the build's own, in the user's domain or
// the system's, and start the job.
func (m *Machine) demand(p *Process, name string, g *Guest, user bool) {
	m.demandThen(p, name, g, user, nil)
}

// demandThen is demand, and then, once the job's process is made, what is to be done with it.
func (m *Machine) demandThen(p *Process, name string, g *Guest, user bool, then func(*Process)) {
	if g.Job != nil && (g.Job.Sockets || len(g.Services) != 0) && !g.Job.legacy && g.instance == "" && g.client == nil {
		m.scheduleActivation(g.Job.key(), time.Time{})
	}
	m.reserveServices(g, user, "")
	if p != nil {
		p.note("  launchd starts %s for %s", g.Executable, name)
	}
	m.deferred = append(m.deferred, func() {
		started, err := m.start(*g)
		if err != nil {
			stopf("starting %s for the service %s: %v", g.Executable, name, err)
		}
		started.demanded = true
		m.makeJobSockets(started)
		if then != nil {
			then(started)
		}
	})
}

// A Mac's launchd has its services in domains: the system's, which are its daemons', and each
// user's, which are that user's agents'. The same name may be in both: lsd is a daemon and an
// agent, and the agent asks the daemon by the name they share. As measured natively (macOS
// 27.2.1) of a user's program: a name looked up in its own domain is an agent's, or else a
// daemon's; one looked up in the system's (a connection made privileged) is a daemon's or is
// not there, an agent's name too. Here the user's domain is the guests' user's, and holds the
// agents launchd starts on a message to their service; what a guest was given to provide by
// a flag is the system's, and so everyone's.
//
// userDomain is whether a lookup begins among the user's: one that names the user's domain, or
// names none and is a user's program's. Root's and the system's daemons' begin in the
// system's, as before.
func (m *Machine) userDomain(p *Process, request *xpcDictionary) bool {
	const system, ofUser = 1, 2
	switch kind := request.uint("type"); {
	case kind == system:
		return false
	case kind == ofUser && request.uint("handle") == uint64(m.user.uid):
		return true
	}
	return p.inUserDomain()
}

// serviceIn is what launchd has of a name: the user's if it is looked for there and the user
// has one, or the system's; a name held there whose port is gone is none (see liveService).
func (m *Machine) serviceIn(name string, user bool) *service {
	if user {
		if s := liveService(m.userServices, name); s != nil {
			return s
		}
	}
	return liveService(m.services, name)
}

// serviceDomains are the names of each of launchd's domains: the system's, the run's user's and
// other users', by uid.
func (m *Machine) serviceDomains() []map[string]*service {
	domains := []map[string]*service{m.services, m.userServices}
	for _, uid := range slices.Sorted(maps.Keys(m.userDomains)) {
		domains = append(domains, m.userDomains[uid].services)
	}
	return domains
}

// everyService is each service launchd has, the system's, the users' and those of each
// process's own domain.
func (m *Machine) everyService(each func(*service)) {
	for _, domain := range m.serviceDomains() {
		for _, s := range domain {
			each(s)
		}
	}
	for _, p := range m.procs {
		for _, s := range p.appServices {
			each(s)
		}
	}
}

// appService is the service of a process's own domain (pid/<pid>) that a lookup in that domain
// finds: an Application service bundle of an image the process told launchd it loaded (see
// serviceBundles), whose process launchd starts for it at the first lookup, as its own user,
// and again at the next lookup once that process has ended (as measured of one killed, in a
// virtual machine, macOS 27.2). nil for a lookup of another domain (bootstrap_look_up's finds none of them, as measured) and
// for a name of no such bundle.
func (m *Machine) appService(p *Process, name string, request *xpcDictionary) *service {
	const ofPID = 5
	if request.uint("type") != ofPID || request.uint("handle") != uint64(p.pid) || name == "" {
		return nil
	}
	// A bundle that says a process may have several of it (_MultipleInstances) has one for
	// each instance the connection names (xpc_connection_set_instance, a UUID), which is kept
	// here by the service's name and the instance's.
	// limit(unmeasured): a service bundle with _MultipleInstances is given a process for each instance a client's connections name and one more for those that name none, as xpc_connection_set_instance is documented; launchd was not measured doing it, nor what it does of an instance named to a bundle without the key (here: the one process)
	instance := ""
	if id := request.uuid("instance"); id != nil {
		instance = fmt.Sprintf(" %x", id)
	}
	for _, key := range []string{name + instance, name} {
		if s := p.appServices[key]; s != nil && (s.provider == nil || !s.provider.exited) {
			return s // started, or to be
		}
	}
	if m.cfg.AppService == nil || len(p.images) == 0 {
		return nil
	}
	images := slices.Clone(p.images)
	g, err := away(m.clock, func() (*Guest, error) { return m.cfg.AppService(images, name) })
	if err != nil {
		stopf("looking for the service bundle %s of %s: %v", name, p.path, err)
	}
	if g == nil {
		return nil
	}
	g.client = p
	if g.Root = p.uid == 0; !g.Root {
		g.Owner = &Owner{UID: p.uid, GID: p.gid}
	}
	if p.appServices == nil {
		p.appServices = map[string]*service{}
	}
	if g.instances {
		g.instance = instance
		if id := request.uuid("instance"); id != nil {
			// As launchctl print says of WebKit's web content's (macOS 27.3, a virtual Mac).
			g.Env = append(g.Env, "LaunchInstanceID="+uuidText(id))
		}
	}
	for _, provided := range g.Services {
		p.appServices[provided+g.instance] = &service{demanded: true}
	}
	p.note("  launchd starts %s for %s, of its own domain", g.Executable, name)
	m.deferred = append(m.deferred, func() {
		if p.exited {
			return
		}
		if _, err := m.start(*g); errors.Is(err, errOtherProcessor) {
			m.serviceNotSpawned(p, g)
		} else if err != nil {
			stopf("starting %s for the service %s: %v", g.Executable, name, err)
		}
	})
	return p.appServices[name+g.instance]
}

// serviceNotSpawned is an Application service bundle of p's whose program is another processor's
// alone (AudioToolbox's CarbonComponentScannerXPC, Intel's), which posix_spawn refuses
// (EBADARCH) on a Mac without Rosetta: at the first message, launchd throws away what was sent
// to it, so that the client is told its connection is interrupted, says its job ended EX_CONFIG,
// and does not start it again. The service stays, and what is sent to it from then on waits
// without end. As measured in a virtual machine (macOS 27.3, tests/kernel/system/intelservice.c).
//
// limit(divergence): launchd throws away once more what was sent within a millisecond or so of the first time, before its job is inactive; here that waits, as what is sent later does
func (m *Machine) serviceNotSpawned(p *Process, g *Guest) {
	p.note("  launchd cannot start %s: Bad CPU type in executable (EX_CONFIG)", g.Executable)
	var services []*service
	sent := false
	for _, provided := range g.Services {
		s := p.appServices[provided+g.instance]
		if s == nil {
			continue
		}
		if s.port == nil {
			s.port = m.newServicePort()
		}
		sent = sent || len(s.port.queue) != 0
		services = append(services, s)
	}
	for _, s := range services {
		if sent {
			s.port.throwAway()
			continue
		}
		s.failing = g.Executable + g.instance
		m.armFailing(p, s)
	}
}

// armFailing has the first message to a service whose job launchd cannot start thrown away, once
// for all the services of the job (see serviceNotSpawned).
func (m *Machine) armFailing(p *Process, s *service) {
	q := s.port
	q.onPost = func() {
		job := s.failing
		for _, other := range p.appServices {
			if other.failing == job {
				other.failing, other.port.onPost = "", nil
			}
		}
		m.deferred = append(m.deferred, q.throwAway)
	}
}

// throwAway discards every message that waits at a port.
func (q *port) throwAway() {
	for len(q.queue) != 0 {
		lost := q.queue[0]
		q.queue = q.queue[1:]
		q.taken(lost)
		if lost.moved {
			release(q)
		}
		discard(lost)
	}
}

// ownBundle is whether a name is of a service bundle of a process's own domain: one it has
// looked up, or one of the images it told launchd of.
func (m *Machine) ownBundle(p *Process, name string) bool {
	if name == "" {
		return false
	}
	for key := range p.appServices {
		if key == name || strings.HasPrefix(key, name+" ") {
			return true
		}
	}
	if m.cfg.AppService == nil || len(p.images) == 0 {
		return false
	}
	images := slices.Clone(p.images)
	g, err := away(m.clock, func() (*Guest, error) { return m.cfg.AppService(images, name) })
	if err != nil {
		stopf("looking for the service bundle %s of %s: %v", name, p.path, err)
	}
	return g != nil
}

// serviceKill is what launchd answers a process that has a signal sent to a service
// (xpc_connection_kill, routine 812) of its own domain or, of type 7, to a job of the domain it is
// in: always an error here, as they are Apple's, and a Mac lets nobody have launchd signal one
// that runs, not Safari its own GPU process either (1). Another process's domain is refused to
// root too, before the signal is looked at, though root is told of a missing name first. As measured (macOS 27.3 and 27.3.1,
// tests/kernel/system/servicekill.c). An instance is named by its UUID after the bundle's name.
// known is false for what was not measured.
// limit(unmeasured): what launchd answers a signal for a service of the process's own domain (routine 812, type 5) was measured on a Mac, and is taken to be the same on an iPhone
func (p *Process) serviceKill(request *xpcDictionary) (err int64, known bool) {
	name := request.string("name")
	sig, _ := request.values["signal"].(int64)
	switch {
	case request.uint("type") == 5 && request.uint("handle") != uint64(p.pid) && (p.uid != 0 || name != ""):
		return ePERM, true
	case name == "" || sig < 1 || sig >= numSignals:
		return eINVAL, true
	case request.uint("type") != 5:
		return p.m.jobKill(p, name)
	}
	key := name
	if at := len(name) - 37; at > 0 && name[at] == '.' {
		if id := parseUUID(name[at+1:]); id != nil {
			key = fmt.Sprintf("%s %x", name[:at], id)
		}
	}
	s := p.appServices[key]
	if s != nil && s.provider != nil && !s.provider.exited {
		return ePERM, true
	}
	if s != nil || p.m.ownBundle(p, name) {
		return eSRCH, true
	}
	return 113, true
}

// jobKill is serviceKill of a job by its label in the session the process is in (see jobLoaded):
// one of the build's agents that runs may not be signalled, one that does not is no process, and a
// label the session has no job of, a daemon's or an agent's of another session, is not found. An
// instance (see instanceService) is a job of its own, <label>.<UUID> in capitals: while one runs
// the agent itself still does not. As measured from the Aqua session (macOS 27.3.1, the instance of
// com.apple.neagent) and from the Background one (27.3), and root there of what is not found.
func (m *Machine) jobKill(p *Process, label string) (err int64, known bool) {
	if p.domain != nil || !p.inUserDomain() || p.cache != nil && p.cache.Platform.Embedded() ||
		m.legacyIdle[jobKey(label, true)] != nil || m.legacyProcess(label, true) != nil {
		return 0, false
	}
	job, err := label, int64(eSRCH) // the label of the agent it is of
	for _, proc := range m.procs {
		j := proc.plist
		if j == nil || j.legacy || !j.Agent || j.domain != nil {
			continue
		}
		name := j.Label
		if id, bad := hex.DecodeString(strings.TrimPrefix(proc.appInstance, " ")); bad == nil && len(id) == 16 {
			name += "." + uuidText(id)
		}
		switch {
		case name != label:
		case j.plist != nil && (j.plist.submitted != nil || j.plist.ext != nil):
			return 0, false // not the build's own job
		case proc.appClient != nil: // of its client's domain
		case !proc.exited:
			job, err = j.Label, ePERM
		case proc.appInstance != "":
			return 0, false
		}
	}
	switch {
	case !m.jobLoaded(p, 7, job):
		return 113, true
	case p.uid == 0:
		return 0, false
	}
	return err, true
}

// namesInstance is whether a lookup's flags say that the UUID it carries names an instance, which
// is not looked at otherwise (bootstrap_look_up3 sends one always). As measured (macOS 27.3): of
// a connection's lookup (routine 804, which libxpc makes with the flag 4) 4 or 32, and of
// bootstrap_look_up3's (routine 207) 32 or 256, where 4 says nothing.
// limit(unmeasured): the flags of a lookup that say it names an instance were measured of a Mac's launchd, and are taken to be the same on an iPhone's
// limit(diverge): a connection's lookup (routine 804) with the flag 256 of a name that is there is refused on a Mac (1), and finds the name here
func namesInstance(routine, flags uint64) bool {
	if routine == routineLookUp {
		return flags&(32|256) != 0
	}
	return flags&(4|32) != 0
}

// instanceService is the service a lookup that names an instance (xpc_connection_set_instance,
// bootstrap_look_up3; see namesInstance) finds of a job whose plist has MultipleInstances:
// launchd has a job of its own for each instance, <label>.<UUID> as launchctl lists it, with its
// own process, which a second connection that names the same instance reaches too, and whose
// check-in of the name is given that instance's port. As measured in a virtual machine (macOS
// 27.3) of daemons and agents of a probe's, in the domain of the user at the screen and in
// another's, by the user and by root: a process for each instance, the same one for an instance
// named again, and the job's own for lookups that name none, each told LaunchInstanceID=<UUID>
// and the job's XPC_SERVICE_NAME, run as root or as the domain's user. The lookup is of the
// caller's domain (type 7), a user's by its uid (2, xpc_connection_set_target_uid) or the
// system's (1, a privileged connection), and the handle of the first and the last changes
// nothing; the system's by bootstrap_look_up3's routine is root's alone (151 to a user). The
// name is that of the domain's agent if it has one, and else the system's daemon, whatever the
// instance: of a name that both have, one UUID is an instance of each, by the domain asked in.
// No UUID is EINVAL, whether the name is known or not; a name of a job without
// MultipleInstances, an agent's that hides a daemon's with it among them, and one a program
// checked in, is refused (137, and 1105 to bootstrap_look_up3). A name of the job's that is hidden
// until check-in is, of an instance, there only while a process of that instance has it checked
// in, whether or not the job's own process has, and is refused until then (145, and 1102 to
// bootstrap_look_up3) with no process started, where of a job without MultipleInstances it is
// refused as its other names are; a non-launching name is found as any other. authd names an
// instance for each audit session, so a screen that is unlocked has another than the login had.
// And an instance whose process has ended is started again when it is next asked for, as a daemon
// is (measured of ones that were killed: the name is still found, and the next message starts it).
//
// s is what the lookup finds without the instance, and user and other are the domain it is in
// (see userDomain). The service is nil, with no error, for a name nobody has; known is false for
// what was not measured, which stops the run.
// limit(diverge): an instance's process is started when its name is looked up, where launchd starts it at the first message to it
// limit(diverge): a connection's lookup (routine 804) that names no instance is refused on a Mac 145 of a name hidden until check-in and 3 of a non-launching one (macOS 27.3), and 1102 here where it is of the caller's own domain
// limit(diverge): a user's lookup in the system's domain by bootstrap_look_up3's routine (207, type 1) that names no instance is refused on a Mac (151), and finds the name here
func (m *Machine) instanceService(p *Process, routine uint64, name string, request *xpcDictionary, s *service, user bool, other *userDomain) (of *service, err int64, known bool) {
	kind, handle := request.uint("type"), request.uint("handle")
	embedded := p.cache != nil && p.cache.Platform.Embedded()
	if embedded && (kind != 7 || handle != 0) || kind != 1 && kind != 2 && kind != 7 {
		p.unimplemented("launchd lookup of an instance of "+name+" in this domain (type, handle)", []uint64{kind, handle})
		return nil, 0, false
	}
	id := request.uuid("instance")
	switch {
	case id == nil:
		return nil, eINVAL, true
	case kind == 1 && routine == routineLookUp && p.uid != 0:
		return nil, 151, true
	case name == "":
		return nil, 0, true
	}
	// The domain's job of the name: one that is loaded there already, whichever of its names or
	// what else had it loaded (see reserveServices), or one the run names.
	provider := func(system bool) *Guest {
		find, domain := m.cfg.Launch, m.services
		if !system {
			domain = m.userServices
			if other != nil {
				domain = other.services
			}
		}
		if at := liveService(domain, name); at != nil && at.demanded && m.cfg.restart != nil {
			find = m.cfg.restart
		}
		if find == nil {
			return nil
		}
		g, err := away(m.clock, func() (*Guest, error) { return find(name, system) })
		if err != nil {
			stopf("looking for the build's provider of %s: %v", name, err)
		}
		if g == nil || g.Job == nil || g.Job.plist == nil || g.Job.Agent == system {
			return nil
		}
		return g
	}
	// The domain's agent if it has one, or else the system's daemon.
	services := m.services
	var g *Guest
	if user || other != nil {
		g = provider(false)
		switch {
		case g == nil:
		case other == nil:
			services = m.userServices
		case g.Job.inLaunchDomain(2):
			services = other.services
			m.ofDomain(g, other)
		default:
			g = nil
		}
	}
	if g == nil {
		g = provider(true)
	}
	switch {
	case g == nil && s == nil:
		return nil, 0, true
	case g == nil && s.holder == nil:
		p.unimplemented("launchd lookup of an instance of "+name+", which is no job's of the build's", nil)
		return nil, 0, false
	case g == nil || g.Job.plist.raw["MultipleInstances"] != true:
		if routine == routineLookUp {
			return nil, 1105, true
		}
		return nil, 137, true
	}
	instance := fmt.Sprintf(" %x", id)
	at := services[name+instance]
	if at != nil && (at.provider != nil && at.provider.exited || at.port != nil && at.port.dead) {
		at = nil // its process has ended
	}
	switch {
	case g.Job.serviceOptions(name).hidden && (at == nil || !at.active):
		if routine == routineLookUp {
			return nil, unknownService, true
		}
		return nil, 145, true
	case at != nil:
		return at, 0, true // started, or to be
	}
	g.instance = instance
	g.userDomain = g.Job.Agent && other == nil
	g.Env = append(g.Env, "LaunchInstanceID="+uuidText(id))
	for _, provided := range g.Services {
		services[provided+instance] = &service{demanded: true}
	}
	if m.cannotStart(g, name) {
		return services[name+instance], 0, true
	}
	p.note("  launchd starts %s for %s, the instance%s", g.Executable, name, instance)
	m.deferred = append(m.deferred, func() {
		started, err := m.start(*g)
		if err != nil {
			stopf("starting %s for the service %s: %v", g.Executable, name, err)
		}
		started.demanded = true
	})
	return services[name+instance], 0, true
}

// instanceDomain is the names of the domain a process that is an instance of a job was started
// in (see instanceService): its user's, another user's, or the system's.
func (m *Machine) instanceDomain(p *Process) map[string]*service {
	switch {
	case p.domain != nil:
		return p.domain.services
	case p.plist != nil && p.plist.Agent:
		return m.userServices
	}
	return m.services
}

// endAppInstances ends each Application service bundle's process started for p with SIGKILL,
// as launchd does when its client ends (measured) or becomes another program.
// limit(unmeasured): ending a process's Application XPC service instances with SIGKILL on execve, as on exit, was not measured.
func (p *Process) endAppInstances() {
	for _, instance := range p.appInstances {
		if !instance.exited {
			instance.note("sent SIGKILL, as the process it was started for has ended")
			instance.sendSignal(pendingSignal{sig: sigKill, status: sigKill, pid: launchdPID})
		}
	}
	p.appInstances = nil
}

// xpcHoldsRights says whether an XPC object holds a port or a descriptor anywhere in it.
func xpcHoldsRights(v any) bool {
	switch v := v.(type) {
	case xpcPort:
		return true
	case *xpcDictionary:
		for _, k := range v.keys {
			if xpcHoldsRights(v.values[k]) {
				return true
			}
		}
	case []any:
		for _, e := range v {
			if xpcHoldsRights(e) {
				return true
			}
		}
	}
	return false
}

// jobProgram is the program launchd says a job runs: its plist's Program, or the first of its
// arguments. A process with no plist has none.
func jobProgram(p *Process) string {
	if p.plist == nil {
		return ""
	}
	return p.plist.Program
}

// jobEnded tells those who asked for a job by its handle (routine 1001) that it has ended, as
// launchd was measured to on macOS 27.2: one message to the port each was given, sent with a
// right to send once, that says why (nothing of an exit; of a signal that it was one, 2, and
// which), its status as wait4 has it, its program, its state now (3) and that it is not being
// removed. Measured of an exit with 0 and with 3, and of SIGTERM, SIGKILL and SIGABRT; nothing
// more came when the job was started again or taken away.
func (m *Machine) jobEnded(p *Process) {
	// An Aqua agent with KeepAlive=true and no RunAtLoad restarted after
	// exits 0 and 7, 2.02s between starts with ThrottleInterval=2 (macOS 27.2.1).
	// limit(unmeasured): KeepAlive restarts for daemons, Background agents and iOS follow the macOS Aqua measurement.
	if main := m.Main(); p.plist != nil && len(m.keepAlive) != 0 && (m.warming || main != nil && !main.exited) {
		key := p.plist.key()
		if _, keep := m.keepAlive[key]; keep && m.lastJob(key, nil) == p && p.matchesExitCondition() {
			if _, scheduled := m.activationDue[key]; !scheduled {
				m.scheduleActivation(key, p.nextJobStart())
			}
		}
	}
	if p.legacyStopping {
		p.legacyStopping = false
		p.legacyKillAt = time.Time{}
	}
	if main := m.Main(); p.plist != nil && p.plist.legacy && p.plist.KeepAlive && p.legacyKillAt.IsZero() && (m.warming || main != nil && !main.exited) {
		m.legacyRestarts = append(m.legacyRestarts, p)
	}
	monitors := m.jobMonitors[p]
	delete(m.jobMonitors, p)
	for _, q := range monitors {
		if q.dead {
			continue
		}
		body, _ := xpcEncode(p.sayEnded(&xpcDictionary{}))
		enqueue(q, moveSendOnce<<8, xpcReply, body, launchdPID)
	}
}

// sayEnded puts in a message what launchd says of a job whose process this was (see jobEnded).
func (p *Process) sayEnded(to *xpcDictionary) *xpcDictionary {
	namespace := uint64(0)
	if p.endSignal != 0 {
		namespace = 2
	}
	return to.set("os-reason-ns", namespace).set("os-reason-code", uint64(p.endSignal)).
		set("wait4-status", int64(p.status())).set("program", jobProgram(p)).set("job-state", uint64(3)).
		set("removing", false).set("os-reason-flags", uint64(0))
}

// extensionJob is a job a manager of processes gave launchd for an app extension (routine 1007),
// or an instance of one (1010): of the domain of the process that hosts it.
type extensionJob struct {
	handle   xpcUUIDValue
	host     *Process
	guest    *Guest        // as launchd starts it
	of       *extensionJob // of an instance: the job it is an instance of
	instance []byte        // and the UUID the instance is named by
	proc     *Process      // its process, once it was started
	alive    bool          // which has told launchd that it is up (routine 716)
	said     []byte        // what its service was submitted as
}

// extensionOf is the extension's job a request names by its handle; nil if it names none.
func (m *Machine) extensionOf(request *xpcDictionary) *extensionJob {
	handle := request.uuid("job-handle")
	if len(handle) != 16 {
		return nil
	}
	return m.extensions[xpcUUIDValue(handle)]
}

// jobHandle is the UUID launchd knows a job by: one made up when it is first asked for, as a
// Mac's are (of version 4, each job's its own).
func (m *Machine) jobHandle(p *Process) xpcUUIDValue {
	if h, ok := m.jobHandles[p]; ok {
		return h
	}
	h := newJobHandle()
	if p.plist != nil && p.plist.Agent && p.domain == nil {
		// An agent that was asked for by its label has its handle already.
		if known, ok := m.labelHandles[p.plist.Label]; ok {
			h = known
		}
	}
	if m.jobHandles == nil {
		m.jobHandles = map[*Process]xpcUUIDValue{}
	}
	m.jobHandles[p] = h
	return h
}

// jobByHandle is the process of the job a handle is of: of a job started again, the one that
// runs, or the last that ran; nil if there is none.
func (m *Machine) jobByHandle(handle []byte) (target *Process) {
	for job, h := range m.jobHandles {
		if bytes.Equal(h[:], handle) && (target == nil || target.exited && (!job.exited || job.pid > target.pid)) {
			target = job
		}
	}
	return target
}

// knownLabelHandle is whether a handle was given for an agent's label (see labelHandle).
func (m *Machine) knownLabelHandle(handle []byte) bool {
	for _, h := range m.labelHandles {
		if bytes.Equal(h[:], handle) {
			return true
		}
	}
	return false
}

// instanceLabel is the label launchd says a job by: its plist's, and of an instance the
// instance's UUID after it, as measured of loginwindow and of chronod's widgets (macOS 27.3).
func instanceLabel(p *Process) string {
	id, err := hex.DecodeString(strings.TrimPrefix(p.appInstance, " "))
	if err != nil || len(id) != 16 {
		return p.plist.Label
	}
	return fmt.Sprintf("%s.%X-%X-%X-%X-%X", p.plist.Label, id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func newJobHandle() (h xpcUUIDValue) {
	_, _ = rand.Read(h[:])
	h[6], h[8] = h[6]&0x0F|0x40, h[8]&0x3F|0x80
	return h
}

// idleAgentOf is the label of the user's agent whose name launchd holds by the port while the
// agent does not run, or "" if there is none.
func (m *Machine) idleAgentOf(q *port) string {
	for name, s := range m.userServices {
		if s.port != q || s.provider != nil && !s.provider.exited || m.cfg.Launch == nil {
			continue
		}
		if s.provider != nil && s.provider.plist != nil && s.provider.plist.Agent {
			return s.provider.plist.Label
		}
		g, err := away(m.clock, func() (*Guest, error) { return m.cfg.Launch(name, false) })
		if err != nil {
			stopf("looking for the build's provider of %s: %v", name, err)
		}
		if g != nil && g.Job != nil && g.Job.Agent {
			return g.Job.Label
		}
	}
	return ""
}

// runsUserAgent is whether p runs as the run's user's agent of the label: not one of another
// user's domain (see userDomain), which is that domain's job.
func (p *Process) runsUserAgent(label string) bool {
	return !p.exited && p.plist != nil && p.plist.Agent && p.plist.Label == label && p.domain == nil
}

// labelHandle is the handle of a user's agent by its label (routine 1005), which is the one its
// process has if it runs.
func (m *Machine) labelHandle(label string) xpcUUIDValue {
	if h, ok := m.labelHandles[label]; ok {
		return h
	}
	h := newJobHandle()
	for _, q := range m.procs {
		if q.runsUserAgent(label) {
			h = m.jobHandle(q)
		}
	}
	if m.labelHandles == nil {
		m.labelHandles = map[string]xpcUUIDValue{}
	}
	m.labelHandles[label] = h
	return h
}

// job says whether launchd started a process to provide a service: one of the daemons and agents
// given to the run, or started from a plist. A copy such a process makes
// of itself is none.
func (m *Machine) job(p *Process) bool {
	is := false
	m.everyService(func(s *service) { is = is || s.provider == p })
	return is
}

// jobAttrs is what launchd says of a job it started (routine 712), as measured on macOS 27.2.1 of
// 433 jobs of a Mac's own plists and of a daemon made for it in a virtual machine, which asked
// of itself as it checked its services in. From the job's plist: its label, the plist's path,
// its program (Program, or the first of ProgramArguments), whether it runs at load, is kept
// alive (KeepAlive that is true or says when) and has transactions (EnableTransactions, or
// EnablePressuredExit where that is not said); the kind of process it is (ProcessType, or
// POSIXSpawnType however that is spelt: 256 an app, 768 standard or unsaid, 1024 interactive,
// 1280 background, 1536 adaptive); a bundle's identifier where the plist has one; whether it is
// the system's (1) or a user's (2); and the priority the build's jetsam properties give it. Then
// an endpoint for each Mach service the plist does not say false of and for each stream of its
// LaunchEvents: active once the job has checked the service in or asked for the stream's events,
// in need of activation unless it is hidden until checked in, not launching if the plist says
// so, and an event if it is a stream.
//
// Not known, and so no answer: a kind of process spelt any other way, a job the plist does not
// describe, and iOS and its kin, where none of it was measured. Not as a Mac's: the endpoints come in the
// order of their names, where launchd has an order of its own; a stream an event has come by no
// longer needs activation on a Mac, and no event comes here; and one job in several hundred
// said it was kept alive, or had no transactions, where its plist said otherwise.
// xpcOfPlist is a plist's value as launchd says it in an answer: a dictionary of dictionaries,
// truths and strings; nil of anything else, which was not seen.
func xpcOfPlist(v any) any {
	switch v := v.(type) {
	case bool, string:
		return v
	case map[string]any:
		d := &xpcDictionary{}
		for _, key := range slices.Sorted(maps.Keys(v)) {
			each := xpcOfPlist(v[key])
			if each == nil {
				return nil
			}
			d.set(key, each)
		}
		return d
	}
	return nil
}

// kind is the kind of process a job's plist says it is (ProcessType, or POSIXSpawnType however
// that is spelt), as posix_spawn has the kinds and as launchd says them (see jobAttrs): 256 an
// app, 768 standard or unsaid, 1024 interactive, 1280 background, 1536 adaptive. Spelt any
// other way it is not known.
func (job *launchdJob) kind() (uint64, string, bool) {
	spelt := ""
	for key, v := range job.raw {
		if key == "ProcessType" || strings.EqualFold(key, "POSIXSpawnType") && spelt == "" {
			if name, ok := v.(string); ok && (key == "ProcessType" || job.raw["ProcessType"] == nil) {
				spelt = name
			}
		}
	}
	kind, known := map[string]uint64{"App": 256, "": 768, "Standard": 768, "Interactive": 1024, "Background": 1280, "Adaptive": 1536}[spelt]
	return kind, spelt, known
}

func (m *Machine) jobAttrs(target, asker *Process) (*xpcDictionary, string) {
	if target.plist == nil || target.plist.plist == nil {
		return nil, "a job with no plist to say it by"
	}
	if target.cache != nil && target.cache.Platform.Embedded() {
		return nil, "not measured on iOS"
	}
	if target.plist.legacy {
		if target.plist.Agent && target == asker {
			return target.legacyAttrs(), ""
		}
		return nil, "attributes of a legacy submission for this domain or caller were not measured"
	}
	if target.plist.plist.ext != nil {
		return m.extensionAttrs(target, asker)
	}
	if target.plist.plist.submitted != nil {
		return m.submittedAttrs(target, asker)
	}
	if target.plist.plist.xpcService {
		return m.serviceBundleAttrs(target.plist.plist, target)
	}
	return m.plistAttrs(target.plist.plist, target)
}

// jobManager is whether a process is the one entitled to manage jobs as runningboardd is: the
// manager of the apps and extensions that say they are managed by com.apple.runningboard.
func jobManager(p *Process) bool {
	if p == nil {
		return false
	}
	name, _ := p.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager")
	return name == "com.apple.runningboard"
}

// submittedAttrs is jobAttrs of an app its manager gave launchd whole (routine 1000), for the
// manager: no other is told (see routine 712). What is said is what launchctl says of such a
// job on a Mac (macOS 27.2, of System Settings in a virtual Mac and of four apps natively):
// its label and program as given, an app (spawn type app, 256), not run at load nor kept
// alive, at jetsam priority 100, with what it was given for those who manage processes.
// Its service type is 4: the manager's code (-[RBLaunchdProperties _initWithProperties:]) takes
// a job as an app's only by that, 1 and 2 being a daemon's or an agent's, 3 an angel's, 5 an XPC
// service's and 6 an extension's, as measured of those, and falls over one with none.
// limit(unmeasured): what launchd says to its manager of an app's job is launchctl's account of the job under the names the manager's code reads, and the service type that code takes an app by; its path, which that code reads too and uses of no app, is left out, and no probe may ask as the manager
func (m *Machine) submittedAttrs(target, asker *Process) (*xpcDictionary, string) {
	job := target.plist.plist
	if !jobManager(asker) {
		return nil, "an app's job asked of by other than its manager"
	}
	attrs := (&xpcDictionary{}).set("label", job.Label).set("program", job.Program).
		set("run-at-load", false).set("keep-alive", false).set("enable-transactions", job.EnableTransactions).
		set("process-type", uint64(256)).set("service-type", uint64(4)).set("jp-priority", int64(100))
	if more, ok := job.submitted.values["_AdditionalProperties"].(*xpcDictionary); ok {
		attrs.set("additional-properties", more)
	}
	return attrs, ""
}

// extensionAttrs is jobAttrs of an app extension's process, as measured natively (macOS 27.2) of
// two: WallpaperAgent's aerials extension, which is one process, and a widget of chronod's,
// which is an instance. Beside what every job has said of it: that it is an extension and an
// XPC bundle, the pid of its host, service type 6, its bundle's identifier, that it has
// transactions, what it was submitted with for those who manage processes, and its endpoints,
// none of them non-launching, with the event streams it has asked for. The one that is no
// instance had its bundle's version, and the instance its instance's UUID and no version. One
// whose bundle says no version is said to be of version 1.0.0, as a service bundle is: as
// measured natively (macOS 27.3) of linkd's PasswordSettingsAppIntentsExtension and
// VpnSettingsIntents, whose Info.plists have no CFBundleVersion.
// To the one that manages the extension's processes launchd also gives each endpoint's port, a
// right to send to the service (XPCServiceEndpointPort): runningboardd makes of each named
// endpoint that has one what it answers a launch with (-[RBLaunchdProperties
// _parseEndpoints:withAdditionalProperties:], which leaves out an endpoint with no port), and the
// host makes its connection to the extension of that (xpc_endpoint_create_bs_from_port). One
// that is not the manager gets none, as measured natively of a wallpaper extension (macOS 27.2).
//
// limit(unmeasured): launchd is said to give an extension's endpoints' ports to the one entitled to manage jobs as the extension's manager (com.apple.runningboard) and to no other, and of an extension that says which of its endpoints are managed only those (an assumption: one such, System Settings' panes, was seen and not measured): read from what runningboardd makes of the answer, the answer to it not measured
func (m *Machine) extensionAttrs(target, asker *Process) (*xpcDictionary, string) {
	e := m.extensionProcs[target]
	job := target.plist.plist
	if e == nil || job.ext.more == nil {
		return nil, "an extension launchd did not start, or one submitted with nothing for those who manage processes"
	}
	attrs := (&xpcDictionary{}).set("label", job.Label).set("path", job.path).set("program", job.Program).
		set("run-at-load", false).set("keep-alive", false).set("enable-transactions", true).
		set("process-type", job.ext.kind).set("service-type", uint64(6)).set("jp-priority", job.ext.priority).
		set("extension", true).set("XPCExtensionXPCBundle", true).set("XPCExtensionPID", int64(target.pid)).
		set("XPCExtensionHostPID", int64(e.host.pid)).set("bundle-id", job.Label).set("additional-properties", job.ext.more)
	if e.of != nil {
		attrs.set("instance", xpcUUIDValue(e.instance))
	} else if job.ext.version != "" {
		attrs.set("version", job.ext.version)
	} else {
		attrs.set("version", "1.0.0")
	}
	// The manager: the one entitled to manage jobs under the name the extension was submitted
	// as managed by (_ManagedBy, which is com.apple.runningboard of every one taken: see submit).
	manager := false
	if asker != nil {
		name, _ := asker.targetEntitlements().get("com.apple.private.xpc.launchd.job-manager")
		manager = name == "com.apple.runningboard"
	}
	var endpoints []any
	for _, name := range slices.Sorted(maps.Keys(job.MachServices)) {
		s := e.host.appServices[name+target.appInstance]
		endpoint := (&xpcDictionary{}).set("XPCServiceEndpointName", name).
			set("XPCServiceEndpointActive", s != nil && s.provider == target && s.active).
			set("XPCServiceEndpointNeedsActivation", true).set("XPCServiceEndpointNonLaunching", false).set("XPCServiceEndpointEvent", false)
		if s != nil && manager && (job.ext.managed == nil || slices.Contains(job.ext.managed, name)) {
			if s.port == nil {
				s.port = m.newServicePort()
			}
			endpoint.set("XPCServiceEndpointPort", xpcPort{xpcSend, asker.sendRight(s.port)})
		}
		endpoints = append(endpoints, endpoint)
	}
	streams := map[string]bool{}
	maps.Copy(streams, target.streamsAsked)
	for name := range target.eventPorts {
		if target.streamActive(name) {
			streams[name] = true
		}
	}
	for _, stream := range slices.Sorted(maps.Keys(streams)) {
		endpoints = append(endpoints, (&xpcDictionary{}).set("XPCServiceEndpointName", stream).
			set("XPCServiceEndpointActive", true).
			set("XPCServiceEndpointNeedsActivation", true).set("XPCServiceEndpointNonLaunching", false).set("XPCServiceEndpointEvent", true))
	}
	return attrs.set("XPCServiceEndpoints", endpoints), ""
}

// serviceBundleAttrs is jobAttrs of the process of a service bundle, as measured natively
// (macOS 27.2) of ViewBridgeAuxiliary, a user's and root's, and of the others such a Mac runs:
// named and identified as its bundle is, its path the bundle's, an XPC bundle and no extension,
// service type 5, with transactions, never run at load or kept alive, its one endpoint the
// service named as it is, and its bundle's version, which is 1.0.0 of a bundle that says none.
// It is an app (256) where the bundle says its run loop is an application's
// (_NSApplicationMain), as of Dock's, Quick Look's, CursorUIViewService's and Campo's
// services, and adaptive (1536) otherwise. Of a bundle that is an application's own (type
// Application) the process of the application it was started for is said too, as its host
// (XPCExtensionHostPID), and so is that process's bundle's identifier where its job has one:
// as measured of Finder's and CursorUIViewService's, which have, and of the Dock's,
// NotificationCenter's and TextInputMenuAgent's, whose plists say none, and of TextEdit's, which
// its manager gave launchd whole; and what RunningBoard is told of it, as its bundle says that.
// Of such a bundle's process that is an instance its client named (xpc_connection_set_instance)
// the instance is said in place of the version, and its endpoint needs no activation.
//
// limit(unmeasured): launchd is said to hold a service bundle's process at the priority it starts one at (what the jetsam properties give its label, or 40, as measured of most), where a real one's moves with what the system holds it at (140 was seen of two)
// limit(unmeasured): what launchd says of an instance of an application's own service bundle was measured of Metal's compiler service's alone, and is said so of every bundle's
func (m *Machine) serviceBundleAttrs(job *launchdJob, target *Process) (*xpcDictionary, string) {
	bundle, _, found := strings.Cut(job.Program, "/Contents/MacOS/")
	host := target.appClient
	switch {
	case !found:
		return nil, "a service bundle whose program is not in its bundle: not measured"
	case job.application && host == nil:
		return nil, "an application's own service bundle started for no application: not measured"
	}
	var instance []byte
	if job.application && target.appInstance != "" {
		var err error
		if instance, err = hex.DecodeString(strings.TrimPrefix(target.appInstance, " ")); err != nil || len(instance) != 16 {
			return nil, "an instance named by other than a UUID"
		}
	}
	version := job.bundleVersion
	if version == "" {
		version = "1.0.0"
	}
	kind := uint64(1536)
	if job.service["RunLoopType"] == "_NSApplicationMain" || job.service["_ProcessType"] == "App" {
		kind = 256
	}
	// The priority the build's jetsam properties give the bundle's label, or 40: 100 of WebKit's
	// web content, as they say and launchctl print says of it (macOS 27.3, a virtual Mac).
	priority := int64(40)
	if job.jetsam != nil {
		var err error
		if priority, err = job.jetsam(false); err != nil {
			return nil, err.Error()
		}
	}
	s := m.serviceIn(job.Label, job.agent)
	if job.application {
		s = host.appServices[job.Label+target.appInstance] // in the application's own domain, of its instance
	}
	endpoint := (&xpcDictionary{}).set("XPCServiceEndpointName", job.Label).
		set("XPCServiceEndpointActive", s != nil && s.provider == target && s.active).
		set("XPCServiceEndpointNeedsActivation", instance == nil).set("XPCServiceEndpointNonLaunching", false).set("XPCServiceEndpointEvent", false)
	attrs := (&xpcDictionary{}).set("label", job.Label).set("bundle-id", job.Label).set("path", bundle).set("program", job.Program).
		set("run-at-load", false).set("keep-alive", false).set("enable-transactions", true).
		set("process-type", kind).set("service-type", uint64(5)).set("jp-priority", priority).
		set("extension", false).set("XPCExtensionXPCBundle", true).set("XPCExtensionPID", int64(target.pid)).
		set("XPCServiceEndpoints", []any{endpoint})
	if instance == nil {
		attrs.set("version", version)
	} else {
		attrs.set("instance", xpcUUIDValue(instance))
	}
	if job.application {
		attrs.set("XPCExtensionHostPID", int64(host.pid))
		if id := jobBundleID(host); id != "" {
			attrs.set("XPCExtensionHostBundleIdentifier", id)
		}
		if raw, said := job.service["_AdditionalProperties"]; said {
			more, ok := plistToXPC(raw)
			if !ok {
				return nil, "a service bundle that tells RunningBoard what is no XPC object"
			}
			attrs.set("additional-properties", more)
		}
	}
	return attrs, ""
}

// jobBundleID is the bundle identifier a process's job says, "" if it says none: its plist's
// CFBundleIdentifier, what its manager gave of an app it submitted whole, or a service bundle's
// own.
func jobBundleID(p *Process) string {
	if p == nil || p.plist == nil || p.plist.plist == nil {
		return ""
	}
	job := p.plist.plist
	switch {
	case job.xpcService:
		return job.Label
	case job.submitted != nil:
		id, _ := job.submitted.values["CFBundleIdentifier"].(string)
		return id
	}
	id, _ := job.raw["CFBundleIdentifier"].(string)
	return id
}

// plistAttrs is jobAttrs by the job's plist: of a job that runs, or of one that does not
// (target nil), of which launchd is asked by its handle (routine 1009).
// limit(unmeasured): what launchd says of a job that does not run was not measured (it takes the entitlement that manages jobs): it is what the plist says, as of one that runs, with no process's number and no endpoint active
func (m *Machine) plistAttrs(job *launchdJob, target *Process) (*xpcDictionary, string) {
	if job.raw == nil || job.jetsam == nil || job.path == "" {
		return nil, "a job with no plist to say it by"
	}
	kind, spelt, known := job.kind()
	if !known {
		return nil, "a process of kind " + spelt
	}
	priority, err := job.jetsam(kind == 256)
	if err != nil {
		return nil, err.Error()
	}
	truth := func(key string) bool { b, _ := job.raw[key].(bool); return b }
	keepAlive := truth("KeepAlive")
	if _, when := job.raw["KeepAlive"].(map[string]any); when {
		keepAlive = true
	}
	transactions := truth("EnablePressuredExit")
	if _, said := job.raw["EnableTransactions"]; said {
		transactions = truth("EnableTransactions")
	}
	program := job.Program
	if program == "" && len(job.ProgramArguments) > 0 {
		program = job.ProgramArguments[0]
	}
	serviceType := uint64(1)
	if job.agent {
		serviceType = 2
	}
	if strings.Contains(job.path, "/LaunchAngels/") {
		serviceType = 3 // as measured natively of AccessibilityUIServer (macOS 27.2)
	}
	attrs := (&xpcDictionary{}).set("label", job.Label).set("path", job.path).set("program", program).
		set("run-at-load", truth("RunAtLoad")).set("keep-alive", keepAlive).set("enable-transactions", transactions).
		set("process-type", kind).set("service-type", serviceType).set("jp-priority", priority).
		set("extension", false).set("XPCExtensionXPCBundle", false)
	if target != nil {
		attrs.set("XPCExtensionPID", int64(target.pid))
	}
	// What the plist has for those who manage processes (_AdditionalProperties) is said as it
	// is: as measured natively (macOS 27.2) of loginwindow, a daemon, and of
	// AccessibilityUIServer, an angel, whose plists tell RunningBoard of them.
	if more, said := job.raw["_AdditionalProperties"]; said {
		as, ok := xpcOfPlist(more).(*xpcDictionary)
		if !ok {
			return nil, "a plist whose _AdditionalProperties are not known to say"
		}
		attrs.set("additional-properties", as)
	}
	if id, ok := job.raw["CFBundleIdentifier"].(string); ok {
		attrs.set("bundle-id", id)
	}
	var endpoints []any
	for _, name := range slices.Sorted(maps.Keys(job.MachServices)) {
		if job.MachServices[name] == false {
			continue
		}
		options := serviceOptions(job.MachServices[name])
		s := m.serviceIn(name, job.agent)
		endpoints = append(endpoints, (&xpcDictionary{}).set("XPCServiceEndpointName", name).
			set("XPCServiceEndpointActive", target != nil && s != nil && s.provider == target && s.active).
			set("XPCServiceEndpointNeedsActivation", !options.hidden).set("XPCServiceEndpointNonLaunching", options.quiet).set("XPCServiceEndpointEvent", false))
	}
	for _, stream := range slices.Sorted(maps.Keys(job.LaunchEvents)) {
		endpoints = append(endpoints, (&xpcDictionary{}).set("XPCServiceEndpointName", stream).
			set("XPCServiceEndpointActive", target.streamActive(stream)).
			set("XPCServiceEndpointNeedsActivation", true).set("XPCServiceEndpointNonLaunching", false).set("XPCServiceEndpointEvent", true))
	}
	if len(endpoints) > 0 {
		attrs.set("XPCServiceEndpoints", endpoints)
	}
	return attrs, ""
}
