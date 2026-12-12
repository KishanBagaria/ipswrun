package emulator

// The part of the kernel by which root's daemons say what serves the network
// (com.apple.net.netagent, bsd/net/network_agent.c): an agent is a name of 16 bytes, a domain,
// a type and a description, flags, and up to 4096 bytes of its own. A daemon connects, says
// with options of the control's own level what it registers, changes and takes back, and the
// kernel keeps the agents, tells the event sockets of each change, and gives one out by its
// name to whoever asks through NECP (necp_client_action, action 8).
//
// As measured as root in a virtual Mac of macOS 27.2 with SIP off (scratchpad na1.c, na2.c),
// only root connecting (EPERM to a user, there and on macOS 27.2.1):
//
//   - a connection has one agent, or, once it has said so with nothing registered (option 28;
//     EEXIST with one), any number of them, each then asked about by its name;
//   - registering (option 1) is EINVAL of no value, of fewer than 216 bytes, of more data
//     said than 4096 bytes and of a length that is not 216 and the data said; EINVAL of a
//     second agent on a connection of one; EEXIST of a name any connection has registered;
//   - changing one (option 3) is ENOENT with none, or none of the name; EINVAL of another
//     name, domain or type than it has; and the event is told even when nothing changed;
//   - taking one back (option 2) is nothing with none, EINVAL of no name or fewer than 16
//     bytes on a connection of many, and nothing of a name it has not; option 29 takes all
//     back, as the connection's closing does;
//   - how often it is used (option 16) is 8 bytes after the name on a connection of many:
//     EINVAL of another length, ENOENT with none or none of the name, kept as set;
//   - any other option is ENOPROTOOPT;
//   - an agent says of itself that it is registered (flag 1), and the two counts
//     (net.netagent.registered_count, net.netagent.active_count) are of all there are, a
//     Mac's own daemons' among them, which are not here.
//
// From the source and not measured: the lengths of a change are looked at as a
// registration's are. Not here: what an agent does for a connection being made (NECP is not
// told of them), an agent given to an interface, a nexus, and requests sent as messages,
// which stop. An agent's tokens are kept and counted as measured (agenttokens.c, as root in
// the same virtual Mac); a client taking one (necp_client_action 22) stops.
type netAgent struct {
	body     []byte // struct netagent and its data
	uses     uint64
	tokens   [][]byte // what its daemon gave for its clients to take, oldest first
	lowWater uint32   // the count of tokens below which the daemon is to be asked for more
}

const (
	agentHeader        = 216 // sizeof(struct netagent)
	agentMostData      = 4096
	agentMostTokens    = 256 // NETAGENT_MAX_TOKEN_COUNT
	agentRegistered    = 1
	agentActive        = 2
	agentUserActivated = 8
)

func (a *netAgent) name() [16]byte { return [16]byte(a.body[:16]) }
func (a *netAgent) active() bool   { return le.Uint32(a.body[208:])&agentActive != 0 }

// agentNamed is the agent of a name, of any connection's.
func (m *Machine) agentNamed(name [16]byte) *netAgent {
	_, a := m.agentRegistration(name)
	return a
}

func (m *Machine) agentRegistration(name [16]byte) (*kernControl, *netAgent) {
	for _, s := range m.agentSessions {
		for _, a := range s.agents {
			if a.name() == name {
				return s, a
			}
		}
	}
	return nil, nil
}

// agentCount is how many agents there are, or how many say they are active.
func (m *Machine) agentCount(active bool) uint32 {
	var n uint32
	for _, s := range m.agentSessions {
		for _, a := range s.agents {
			if !active || a.active() {
				n++
			}
		}
	}
	return n
}

// agentEvent tells the event sockets of an agent registered (1), taken back (2) or changed (3).
func (p *Process) agentEvent(code uint32, name [16]byte) {
	const network, agents = 1, 9 // KEV_NETWORK_CLASS, KEV_NETAGENT_SUBCLASS
	p.kernelEvent(network, agents, code, name[:])
}

// agentsDrop takes back the agents of a connection, all of them or the one of a name.
func (p *Process) agentsDrop(c *kernControl, all bool, name [16]byte) {
	var kept, gone []*netAgent
	for _, a := range c.agents {
		if all || a.name() == name {
			gone = append(gone, a)
		} else {
			kept = append(kept, a)
		}
	}
	c.agents = kept
	for _, a := range gone {
		p.agentEvent(2, a.name())
	}
}

// agentsClosed is a connection closing: its agents are taken back.
func (p *Process) agentsClosed(c *kernControl) {
	p.agentsDrop(c, true, [16]byte{})
	for i, s := range p.m.agentSessions {
		if s == c {
			p.m.agentSessions = append(p.m.agentSessions[:i:i], p.m.agentSessions[i+1:]...)
			break
		}
	}
}

// agentGiven reads an agent as a registration or a change gives it.
func (p *Process) agentGiven(at, length uint64) ([]byte, bool) {
	if at == 0 || length < agentHeader {
		return nil, false
	}
	if size := uint64(p.u32(at + 212)); size > agentMostData || length != agentHeader+size {
		return nil, false
	}
	body := p.read(at, length)
	le.PutUint32(body[208:], le.Uint32(body[208:])|agentRegistered)
	return body, true
}

// agentAsked is the agent of a connection that an option is about: the one it has, or of many
// the one named at the start of the value.
func (p *Process) agentAsked(c *kernControl, at uint64) *netAgent {
	if !c.manyAgents {
		if len(c.agents) == 0 {
			return nil
		}
		return c.agents[0]
	}
	name := [16]byte(p.read(at, 16))
	for _, a := range c.agents {
		if a.name() == name {
			return a
		}
	}
	return nil
}

// agentsSetOption is setsockopt of the control's own level.
func (p *Process) agentsSetOption(c *kernControl, a []uint64) int64 {
	option, at, length := uint32(a[2]), a[3], a[4]
	switch option {
	case 28: // NETAGENT_OPTION_TYPE_ENABLE_SESSION_MODE
		if len(c.agents) > 0 {
			return -eEXIST
		}
		c.manyAgents = true
	case 1: // NETAGENT_OPTION_TYPE_REGISTER
		body, ok := p.agentGiven(at, length)
		switch {
		case !ok, !c.manyAgents && len(c.agents) > 0:
			return -eINVAL
		case p.m.agentNamed([16]byte(body[:16])) != nil:
			return -eEXIST
		}
		c.agents = append(c.agents, &netAgent{body: body})
		p.agentEvent(1, [16]byte(body[:16]))
	case 3: // NETAGENT_OPTION_TYPE_UPDATE
		body, ok := p.agentGiven(at, length)
		if !ok {
			return -eINVAL
		}
		is := p.agentAsked(c, at)
		switch {
		case is == nil:
			return -eNOENT
		case string(is.body[:80]) != string(body[:80]): // its name, domain and type
			return -eINVAL
		}
		is.body = body
		p.agentEvent(3, is.name())
	case 2: // NETAGENT_OPTION_TYPE_UNREGISTER
		switch {
		case !c.manyAgents:
			p.agentsDrop(c, true, [16]byte{})
		case at == 0 || length < 16:
			return -eINVAL
		default:
			p.agentsDrop(c, false, [16]byte(p.read(at, 16)))
		}
	case 29: // NETAGENT_OPTION_TYPE_UNREGISTER_ALL
		p.agentsDrop(c, true, [16]byte{})
	case 16: // NETAGENT_OPTION_TYPE_USE_COUNT
		named := 16 * uint64(truth(c.manyAgents))
		if at == 0 || length != named+8 {
			return -eINVAL
		}
		is := p.agentAsked(c, at)
		if is == nil {
			return -eNOENT
		}
		is.uses = p.u64(at + named)
	case 21: // NETAGENT_OPTION_TYPE_ADD_TOKEN: a token's bytes, after the agent's name where there are many
		named := 16 * uint64(truth(c.manyAgents))
		if at == 0 || length == 0 || length < named || length > named+agentMostData {
			return -eINVAL
		}
		is := p.agentAsked(c, at)
		switch {
		case is == nil:
			return -eNOENT
		case len(is.tokens) >= agentMostTokens:
			return -eINVAL
		}
		is.tokens = append(is.tokens, p.read(at+named, length-named))
	case 22: // NETAGENT_OPTION_TYPE_FLUSH_TOKENS: whatever comes with it is not read, but for the name
		if c.manyAgents && (at == 0 || length != 16) {
			return -eINVAL
		}
		is := p.agentAsked(c, at)
		if is == nil {
			return -eNOENT
		}
		is.tokens = nil
	case 24: // NETAGENT_OPTION_TYPE_TOKEN_LOW_WATER
		named := 16 * uint64(truth(c.manyAgents))
		if at == 0 || length != named+4 {
			return -eINVAL
		}
		is := p.agentAsked(c, at)
		if is == nil {
			return -eNOENT
		}
		is.lowWater = p.u32(at + named)
	case 11, 20, 27: // a nexus, a group, an error to forget: by the source
		p.unimplemented("this option of the network's agents set, which was not measured", a)
		return -eNOSYS
	default:
		return -eNOPROTOOPT
	}
	return 0
}

// agentsGetOption is getsockopt of the control's own level.
func (p *Process) agentsGetOption(c *kernControl, a []uint64) int64 {
	option, at := uint32(a[2]), a[3]
	switch option {
	case 16:
		named := 16 * uint64(truth(c.manyAgents))
		if at == 0 || a[4] == 0 || uint64(p.u32(a[4])) != named+8 {
			return -eINVAL
		}
		is := p.agentAsked(c, at)
		if is == nil {
			return -eNOENT
		}
		p.write(at+named, le64(is.uses))
	case 23, 24: // NETAGENT_OPTION_TYPE_TOKEN_COUNT and _TOKEN_LOW_WATER: four bytes, after the agent's name
		named := 16 * uint64(truth(c.manyAgents))
		if at == 0 || a[4] == 0 || uint64(p.u32(a[4])) != named+4 {
			return -eINVAL
		}
		is := p.agentAsked(c, at)
		if is == nil {
			return -eNOENT
		}
		said := is.lowWater
		if option == 23 {
			said = uint32(len(is.tokens))
		}
		p.write(at+named, le.AppendUint32(nil, said))
	default:
		return -eNOPROTOOPT
	}
	return 0
}

// agentCopied is necp_client_action's action 8, an agent given out by its name: ENOENT of a
// name nobody registered and EINVAL of less room than it takes, as measured; EINVAL of no
// name, a name of another length and no room, by the source.
func (p *Process) agentCopied(name, nameLength, to, room uint64) int64 {
	if name == 0 || nameLength != 16 || to == 0 || room == 0 {
		return -eINVAL
	}
	is := p.m.agentNamed([16]byte(p.read(name, 16)))
	switch {
	case is == nil:
		return -eNOENT
	case room < uint64(len(is.body)):
		return -eINVAL
	}
	p.write(to, is.body)
	return 0
}

// sysNetagentTrigger asks an inactive agent's daemon to activate it. Only the
// daemon can change the active bit, so each request can produce a new message.
// limit(unmeasured): Trigger delivery to registered agents follows XNU network_agent.c, unmeasured as root.
func sysNetagentTrigger(p *Process, args []uint64) int64 {
	if args[0] == 0 {
		return -eINVAL
	}
	if args[1] != 16 {
		return -eRANGE
	}
	name := [16]byte(p.read(args[0], 16))
	if name == [16]byte{} {
		return -eINVAL
	}
	c, a := p.m.agentRegistration(name)
	switch {
	case a == nil:
		return -eNOENT
	case le.Uint32(a.body[208:])&agentUserActivated == 0:
		return -eNOTSUP
	case a.active():
		return 0
	}
	message := le32(5, 0, 0) // NETAGENT_MESSAGE_TYPE_TRIGGER, no flags, id or error
	if c.manyAgents {
		message = append(message, name[:]...)
	}
	message = append(message, le32(24, 1, p.pid)...) // payload length, NETAGENT_TRIGGER_FLAG_USER, pid
	message = append(message, p.lineage.uuid[:]...)
	if c.agentSocket.cantReceive || c.waiting()+len(message) > int(c.holds) {
		return -eNOBUFS
	}
	c.answers = append(c.answers, message)
	p.socketChanged(c.agentSocket)
	return 0
}
