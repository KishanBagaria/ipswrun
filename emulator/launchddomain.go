package emulator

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
	case kind == 7 || kind == 2 && handle == uint64(p.m.user.uid):
		reply.set("error", int64(125))
	case kind != 1 || handle != 0:
		p.unimplemented("launchd per-user lookup in an unmeasured domain", []uint64{kind, handle})
		reply.set("error", int64(eNOSYS))
	case !supplied:
		reply.set("error", int64(eINVAL))
	case p.uid != 0 && p.uid != uint32(uid) && !p.hasBoolEntitlement("com.apple.private.xpc.launchd.per-user-lookup"):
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
