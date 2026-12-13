package emulator

import (
	"maps"
	"slices"
)

// The part of the kernel that tells of the network's traffic (com.apple.network.statistics,
// the kernel's bsd/net/ntstat.c), which symptomsd and nettop ask over a control socket: anyone
// may ask its number and connect, as measured natively of a user and in a virtual machine of
// root (macOS 27.2). A request starts with {what the asker calls it (8 bytes), its kind, its
// length, flags}; one shorter than that is EINVAL. A length that is not the request's own is
// set right and the flags with it taken for none, as the source has it for older programs and
// as measured. What is refused is answered with a message: the same name, the kind 1 (an
// error), what went wrong, and the request after it.
//
// Answered here:
//   - to be told of the system's own numbers (NSTAT_MSG_TYPE_SUBSCRIBE_SYSINFO, 1008): a user
//     is refused (EPERM), and root is answered nothing, as measured. The kernel tells a
//     subscriber of them when it counts them up, which nothing does here, so none ever comes.
//     A program with the entitlement com.apple.private.network.statistics is taken as root is:
//     the privilege is the kernel's to grant by rules in no source, symptomsd has that
//     entitlement and is not root, and it was not measured, as no program made here can carry
//     the entitlement.
//   - watching guest TCP and UDP sources, removing them, and reporting
//     counts for loopback UDP and idle TCP. Live descriptions stop.
//   - a kind there is none of: EINVAL, as measured of 9999.
//
// Every other request stops.
func (p *Process) nstatSend(f *socketFD, data []byte) int64 {
	const subscribe, failed, least = 1008, 1, 16
	if len(data) < least {
		return -eINVAL
	}
	c := f.sock.proto.(*kernControl)
	request := append([]byte(nil), data...)
	if int(le.Uint16(request[12:])) != len(request) {
		le.PutUint16(request[12:], uint16(len(request)))
		le.PutUint16(request[14:], 0)
	}
	var errno uint32
	switch kind := le.Uint32(request[8:]); {
	case kind == subscribe && (p.uid == 0 || p.hasEntitlementAny("com.apple.private.network.statistics")):
		return int64(len(data))
	case kind == subscribe:
		errno = ePERM
	case kind == 1002:
		errno = p.nstatAddAll(f.sock, request)
	case kind == 1003 || kind == 1004 || kind == 1005 || kind == 1007 || kind == 1009:
		errno = p.nstatQuery(f.sock, request, kind)
	case kind == 1001:
		errno = p.nstatAdd(f.sock, request)
	default:
		errno = eINVAL
	}
	if errno == 0 {
		p.socketChanged(f.sock)
		return int64(len(data))
	}
	answer := append(append([]byte(nil), request[:8]...), le32(failed)...)
	answer = append(answer, le16(uint16(24+len(request)), 0)...)
	answer = append(append(answer, le32(errno, 0)...), request...)
	if c.waiting()+len(answer) > int(c.holds) {
		p.controlStops(f.sock, "more answers from the network's statistics than the socket holds", nil)
		return -eNOSYS
	}
	c.answers = append(c.answers, answer)
	p.socketChanged(f.sock)
	return int64(len(data))
}

const (
	nstatTCP = 2
	nstatUDP = 4
)

// Retain the live endpoint even when its only reference is queued for
// accept or in a message carrying descriptors. A snapshot reconnects the
// socket by pair ID.
type nstatSource struct {
	provider uint32
	sock     *socket
}

const (
	nstatByPID  = 1 << 32
	nstatByUUID = 1 << 34
)

type nstatOwnerFilter struct {
	Flags uint64
	PID   uint32
	UUID  [16]byte
}

// nstat_tcpudp_reporting_allowed tests the last socket user at report
// time. PID and executable UUID are alternatives, after interface checks.
// limit(unmeasured): Socket attribution follows XNU uipc_socket.c and ntstat.c without a native system-wide subscription.
func (p *Process) nstatAllowed(w *nstatWatch, src nstatSource) bool {
	if w.Excluded&(1<<src.provider) != 0 {
		return false
	}
	filter, ok := w.Owners[src.provider]
	if !ok {
		return true
	}
	s := src.sock
	if s == nil || s.lastPID == 0 {
		p.unimplemented("network statistics with no saved socket owner", nil)
		return false
	}
	if filter.Flags&nstatByPID != 0 && s.lastPID == filter.PID {
		return true
	}
	if filter.Flags&nstatByUUID == 0 {
		return false
	}
	if s.lastPID == launchdPID {
		owner, ok := p.launchdIdentity(nil)
		return ok && owner.uuid == filter.UUID
	}
	if s.lastUnique == 0 {
		p.unimplemented("network statistics with no saved executable identity", nil)
		return false
	}
	return s.lastUUID == filter.UUID
}

// Socket IDs are assigned in creation order and survive a snapshot. The
// reference numbers in the messages, in contrast, belong to one client.
type nstatWatch struct {
	Owners            map[uint32]nstatOwnerFilter
	Providers         uint32
	Excluded          uint32            // providers whose interface filter excludes all guest traffic
	Silent            uint32            // suppress SRC_ADDED, but still assign source references
	Nonzero           uint32            // providers that omit counts until bytes have moved
	Context, Sequence uint64            // shared across partial polls of this client
	Seen              map[uint64]uint64 // source reference -> last poll sequence
	Next              uint64
	Refs              map[uint64]uint64 // socket ID -> source reference
}

func (w nstatWatch) clone() nstatWatch {
	w.Owners = maps.Clone(w.Owners)
	w.Refs = maps.Clone(w.Refs)
	w.Seen = maps.Clone(w.Seen)
	return w
}

func (m *Machine) nstatWatch(s *socket) {
	if m.nstatWatchers == nil {
		m.nstatWatchers = make(map[*socket]bool)
	}
	m.nstatWatchers[s] = true
}

func (p *Process) nstatQueue(s *socket, msg []byte) {
	c := s.proto.(*kernControl)
	if c.waiting()+len(msg) > int(c.holds) {
		p.controlStops(s, "network statistics exceeding the receive buffer", nil)
		return
	}
	c.answers = append(c.answers, msg)
}

func (p *Process) nstatAddSource(s *socket, id uint64, provider uint32) {
	w := &s.proto.(*kernControl).nstat
	w.Next++
	w.Refs[id] = w.Next
	if w.Silent&(1<<provider) != 0 {
		return
	}
	msg := append(le64(0), le32(10001, 32)...)
	msg = append(msg, le64(w.Next)...)
	p.nstatQueue(s, append(msg, le32(provider, 0)...))
}

func (p *Process) nstatOpened(s *socket, provider uint32) {
	if p.m.nstatSources == nil {
		p.m.nstatSources = make(map[uint64]nstatSource)
	}
	p.m.nstatSources[s.pair.id] = nstatSource{provider, s}
	for client := range p.m.nstatWatchers {
		if client.proto.(*kernControl).nstat.Providers&(1<<provider) != 0 {
			p.nstatAddSource(client, s.pair.id, provider)
			p.socketChanged(client)
		}
	}
}

func (p *Process) nstatClosed(s *socket) {
	src := p.m.nstatSources[s.pair.id]
	delete(p.m.nstatSources, s.pair.id)
	delete(p.m.udpCounts, s.pair.id)
	if p.m.closing {
		return
	}
	for client := range p.m.nstatWatchers {
		w := &client.proto.(*kernControl).nstat
		if ref, ok := w.Refs[s.pair.id]; ok {
			delete(w.Refs, s.pair.id)
			if !p.nstatAllowed(w, src) {
				// nstat_client_send_goodbye omits counts and description
				// after filtering and sets CLOSED_AFTER_FILTER on removal.
				p.nstatRemoved(client, ref, 1<<4)
				p.socketChanged(client)
				continue
			}
			p.controlStops(client, "final network statistics for a closing source", nil)
		}
	}
}

func (p *Process) nstatRemoved(client *socket, ref uint64, flags uint16) {
	delete(client.proto.(*kernControl).nstat.Seen, ref)
	msg := append(le64(0), le32(10002)...)
	msg = append(msg, le16(24, flags)...)
	p.nstatQueue(client, append(msg, le64(ref)...))
}

// nstat_tcpudp_reporting_allowed tests for any common interface bit at
// report time. In an isolated guest the last outbound interface is either
// absent (unknown) or loopback. Neither carries traffic on an external
// interface. A filter that distinguishes the two needs per-PCB state.
func nstatInterfaceFilter(mask uint64, network bool) (excluded, known bool) {
	const (
		unknownOrLoopback = 1 | 2
		ifnetFlags        = 0x7ffff        // NSTAT_FILTER_IFNET_FLAGS
		locality          = 0x800 | 0x1000 // IS_LOCAL, IS_NON_LOCAL
	)
	switch {
	case mask == 0:
		return false, true
	case network || mask&^ifnetFlags != 0:
		return false, false
	case mask&unknownOrLoopback == unknownOrLoopback:
		return false, true
	case mask&(unknownOrLoopback|locality) == 0:
		return true, true
	default:
		return false, false
	}
}

// limit(unmeasured): Active statistics watches follow XNU ntstat.c, including the iOS privilege check. Native tests do not subscribe to host traffic.
func (p *Process) nstatAddAll(s *socket, req []byte) uint32 {
	if len(req) < 56 {
		return eINVAL
	}
	provider := le.Uint32(req[32:])
	switch provider {
	case 0, 7:
		return eNOENT
	case 6: // the interface provider has no watcher
		return eNOTSUP
	}
	if provider > 10 {
		return eNOENT
	}
	if (p.cache.Platform.Embedded() || provider == 9 || provider == 10) && p.uid != 0 && !p.hasEntitlementAny("com.apple.private.network.statistics") {
		return ePERM
	}
	w := &s.proto.(*kernControl).nstat
	if w.Providers&(1<<provider) != 0 {
		return eALREADY
	}
	// Providers 3, 5 and 8 watch userland TCP, UDP and QUIC statistics
	// registrations (necp_client.c), distinct from ordinary NECP flows.
	// limit(unmeasured): The guest has no registered userland statistics buffers. Only kernel TCP/UDP sockets produce source events.
	const suppressAdded = 0x100000 // NSTAT_FILTER_SUPPRESS_SRC_ADDED
	const noZeroBytes = 0x400000   // NSTAT_FILTER_PROVIDER_NOZEROBYTES
	filter, events := le.Uint64(req[16:]), le.Uint64(req[24:])
	ownerFlags := filter & (nstatByPID | nstatByUUID)
	excluded, known := nstatInterfaceFilter(filter&^(suppressAdded|noZeroBytes|ownerFlags), p.m.cfg.Network)
	kernelSocket := provider == nstatTCP || provider == nstatUDP
	if provider == 1 || provider >= 9 || (!kernelSocket && filter != 0) || !known || (events != 0 && !excluded) {
		p.controlStops(s, "network statistics for another provider, a filter or events", []uint64{uint64(provider), filter, events})
		return eNOSYS
	}
	if ownerFlags != 0 {
		if w.Owners == nil {
			w.Owners = make(map[uint32]nstatOwnerFilter)
		}
		w.Owners[provider] = nstatOwnerFilter{Flags: ownerFlags, PID: le.Uint32(req[36:]), UUID: [16]byte(req[40:56])}
	}
	if filter&suppressAdded != 0 {
		w.Silent |= 1 << provider
	}
	// nstat_pcb_event uses the same reporting filter. An excluded
	// provider still sends additions and removals, but never events.
	if excluded {
		w.Excluded |= 1 << provider
	}
	if filter&noZeroBytes != 0 {
		w.Nonzero |= 1 << provider
	}
	p.m.nstatWatch(s)
	w.Providers |= 1 << provider
	if w.Refs == nil {
		w.Refs = make(map[uint64]uint64)
	}
	// XNU inserts each PCB at the head of its provider's list.
	ids := slices.Sorted(maps.Keys(p.m.nstatSources))
	for _, id := range slices.Backward(ids) {
		if p.m.nstatSources[id].provider == provider {
			p.nstatAddSource(s, id, provider)
		}
	}
	p.nstatQueue(s, append(le64(le.Uint64(req)), le32(0, 16)...))
	return 0
}

func (p *Process) nstatQuery(s *socket, req []byte, kind uint32) uint32 {
	if len(req) < 24 {
		return eINVAL
	}
	ref := le.Uint64(req[16:])
	w := &s.proto.(*kernControl).nstat
	if kind == 1004 {
		return p.nstatCounts(s, ref, le.Uint64(req), le.Uint16(req[14:]))
	}
	partial := kind != 1003 && p.nstatBeginQuery(s, le.Uint64(req), le.Uint16(req[14:]))
	for id, source := range w.Refs {
		if ref != source && (ref != ^uint64(0) || kind == 1003) {
			continue
		}
		if kind == 1003 {
			delete(w.Refs, id)
			p.nstatRemoved(s, ref, 0)
			return 0
		}
		// Filtering applies to descriptions, updates and details as well
		// as counts. Removing an excluded source still works.
		if !p.nstatAllowed(w, p.m.nstatSources[id]) || (partial && ref == ^uint64(0) && w.Seen[source] == w.Sequence) {
			continue
		}
		p.controlStops(s, "network statistics for a live source", []uint64{uint64(kind), ref})
		return eNOSYS
	}
	if ref != ^uint64(0) || kind == 1003 {
		return eNOENT
	}
	w.Context = 0
	p.nstatQueue(s, append(le64(le.Uint64(req)), le32(0, 16)...))
	return 0
}

// nstat_client_handle_add_request and nstat_lookup_entry in ntstat.c.
// The TCP, UDP, QUIC and generic providers do not offer individual lookup.
func (p *Process) nstatAdd(s *socket, req []byte) uint32 {
	if len(req) < 24 || len(req)-24 > 2048 {
		return eINVAL
	}
	provider, param := le.Uint32(req[16:]), req[24:]
	switch provider {
	case 2, 3, 4, 5, 8, 9, 10:
		return eNOTSUP
	case 1:
		if len(param) < 60 || param[1] == 0 {
			return eINVAL
		}
	case 6:
		if len(param) < 16 || le.Uint64(param) < 1024*1024 {
			return eINVAL
		}
		if p.cache.Platform.Embedded() && p.uid != 0 && !p.hasEntitlementAny("com.apple.private.network.statistics") {
			return ePERM
		}
	default:
		return eNOENT
	}
	p.controlStops(s, "statistics for an individual route or interface", []uint64{uint64(provider)})
	return eNOSYS
}
