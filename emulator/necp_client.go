package emulator

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net"
)

// NECP client descriptors (necp_open, necp_client_action), as Network.framework (used by
// Apple's /usr/bin/ssh and other system programs) asks the kernel for network path evaluation
// and interface details. Wire formats and return values are from XNU bsd/net/necp.h and
// bsd/net/necp_client.c, measured on macOS 27.2.1.

const (
	necpOpenFlagObserver     = 0x01
	necpOpenFlagPushObserver = 0x04

	necpClientActionAdd                    = 1
	necpClientActionRemove                 = 2
	necpClientActionCopyParameters         = 3
	necpClientActionCopyResult             = 4
	necpClientActionCopyAgent              = 8
	necpClientActionCopyInterface          = 9
	necpClientActionCopyRouteStats         = 11
	necpClientActionMapSysctls             = 13
	necpClientActionCopyUpdatedResult      = 16
	necpClientActionAddFlow                = 17
	necpClientActionRemoveFlow             = 18
	necpClientActionGetSignedID            = 24
	necpClientActionSetSignedID            = 25
	necpClientActionCopyUpdatedResultFinal = 26

	necpClientParamRemoteAddr     = 13
	necpClientParamRemoteEndpoint = 201

	necpClientResultClientID       = 1
	necpClientResultPolicyResult   = 2
	necpClientResultPolicyParam    = 3
	necpClientResultInterfaceIndex = 5
	necpClientResultFlags          = 7
	necpClientResultInterface      = 8
	necpClientResultEffectiveMTU   = 10

	necpClientResultFlagIsLocal          = 0x0001
	necpClientResultFlagIsDirect         = 0x0002
	necpClientResultFlagHasIPv4          = 0x0004
	necpClientResultFlagHasIPv6          = 0x0008
	necpClientResultFlagSatisfied        = 0x0020
	necpClientResultFlagIsGlobalInternet = 0x100000

	necpPolicyResultPass = 1
	necpPolicyResultDrop = 3

	necpIfFlagTxStart           = 0x0002
	necpIfFlagNoAckPri          = 0x0004
	necpIfFlagHasNetmask        = 0x0080
	necpIfFlagHasBroadcast      = 0x0100
	necpIfFlagSupportsMulticast = 0x0200
	necpIfFlagHasDNS            = 0x0400
	necpIfFlagIPv4Routable      = 0x1000
	necpIfFlagIPv6Routable      = 0x2000

	necpIfDetailsSize = 116 // sizeof(struct necp_interface_details), measured on macOS 27.2.1
	necpMaxParamsSize = 16384
)

type necpClientEntry struct {
	id         [16]byte
	params     []byte
	result     []byte
	resultRead bool
}

type necpClientFD struct {
	fdBase
	openFlags   uint32
	nextID      uint64
	clients     map[[16]byte]*necpClientEntry
	flows       map[[16]byte]*necpClientEntry
	order       [][16]byte
	changes     uint64
	sysctlsAddr uint64
}

func (necpClientFD) watchable() bool               { return true }
func (necpClientFD) selectCheck(bool) (bool, bool) { return true, true }
func (nc *necpClientFD) filtered(filter int16, _ kevent) (int64, bool, int64, bool) {
	if filter == filterRead {
		return int64(nc.unread()), false, 1, true
	}
	return 0, false, 0, false
}
func (nc *necpClientFD) told(*Process, int16) uint64 { return nc.changes }
func (necpClientFD) polled(_ *Process, events uint16) (uint16, bool) {
	return events & (pollReading | pollWriting), true
}

func (nc *necpClientFD) newUUID(pid uint32, isFlow bool) [16]byte {
	nc.nextID++
	var id [16]byte
	copy(id[0:8], le64(uint64(pid)<<32|nc.nextID))
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	copy(id[9:16], le64(nc.nextID)[0:7])
	// XNU necp_generate_client_id marks flows with bit 0 of byte 9.
	if isFlow {
		id[9] |= 0x01
	} else {
		id[9] &^= 0x01
	}
	return id
}

func (nc *necpClientFD) unread() int {
	n := 0
	for _, c := range nc.clients {
		if !c.resultRead {
			n++
		}
	}
	return n
}

func appendNecpTLV(dst []byte, kind byte, val []byte) []byte {
	dst = append(dst, kind)
	dst = append(dst, le32(uint32(len(val)))...)
	return append(dst, val...)
}

// necpParamsAreLoopback reports whether the client's parameters name a loopback remote address,
// read as XNU necp_client_parse_parameters (bsd/net/necp_client.c:3150) reads them: the remote
// address (NECP_CLIENT_PARAMETER_REMOTE_ADDRESS, 13) is a struct necp_policy_condition_addr, a
// prefix byte and then the sockaddr, of 29 bytes or more; the remote endpoint
// (NECP_CLIENT_PARAMETER_REMOTE_ENDPOINT, 201) a struct necp_client_endpoint, the sockaddr at
// once, of 28 or more. A sockaddr counts only if its length is its family's; the last that counts
// is the one kept, and parsing stops at a parameter that runs past the end.
func necpParamsAreLoopback(params []byte) bool {
	remote := necpRemoteAddress(params)
	switch {
	case remote == nil:
		return false
	case remote[1] == domainInternet:
		return remote[4] == 127
	}
	return net.IP(remote[8:24]).IsLoopback()
}

// necpRemoteAddress is the remote sockaddr the client's parameters name, nil for none.
func necpRemoteAddress(params []byte) []byte {
	var remote []byte
	for at := 0; at+5 <= len(params); {
		kind := params[at]
		size := int(le.Uint32(params[at+1:]))
		if size < 0 || size > len(params)-(at+5) {
			break
		}
		val := params[at+5 : at+5+size]
		at += 5 + size
		var sa []byte
		switch {
		case kind == necpClientParamRemoteAddr && len(val) >= 29:
			sa = val[1:29]
		case kind == necpClientParamRemoteEndpoint && len(val) >= 28:
			sa = val[:28]
		default:
			continue
		}
		if sa[1] == domainInternet && sa[0] == 16 || sa[1] == domainSix && sa[0] == 28 {
			remote = sa
		}
	}
	return remote
}

// necpCardRoute is what necp_application_find_route_for_client says of the route a client's
// remote address goes by on a machine with the card (the older domain's default with none), and
// whether there is one: the machine's own address is local and direct, an address by a route of
// no gateway direct, and one by a route that may lead to the Internet (the default's) of the
// Internet. A client whose remote no route takes has no interface and is not satisfied
// (necp_update_client_result).
func (p *Process) necpCardRoute(remote []byte) (uint32, bool) {
	if remote != nil && remote[1] == domainSix {
		// The card's interface has its link-local address and no router's, so the newer domain
		// has no route but the link's own, scoped to it, and the groups'.
		a := remote[8:24]
		if a[0] == 0xfe && a[1]&0xc0 == 0x80 || a[0] == 0xff {
			// limit(unmeasured): a client's remote of the newer domain that is link-local or a group's, on a machine with the card, stops: which scoped route the kernel's lookup takes for it was not found
			p.unimplemented("NECP of a client whose remote is a link-local or group address of the newer domain, on a machine with the network card", nil)
		}
		return 0, false
	}
	var dst [4]byte
	if remote != nil {
		dst = [4]byte(remote[4:8])
	}
	if own, ok := p.m.leased4(); ok && remote != nil && dst == own {
		return necpClientResultFlagIsLocal | necpClientResultFlagIsDirect, true
	}
	r := p.m.lookupRoute4(dst)
	switch {
	case r == nil:
		return 0, false
	case r.flags&rtfGlobal != 0:
		return necpClientResultFlagIsGlobalInternet, true
	case r.flags&rtfGateway == 0:
		return necpClientResultFlagIsDirect, true
	}
	return 0, true
}

func (p *Process) necpBuildResult(cid [16]byte, params []byte) []byte {
	loopback := necpParamsAreLoopback(params)
	var flags uint32
	var policy uint32 = necpPolicyResultDrop
	var ifIndex, mtu uint32
	switch {
	case loopback:
		flags = necpClientResultFlagSatisfied | necpClientResultFlagIsLocal | necpClientResultFlagHasIPv4 | necpClientResultFlagHasIPv6
		policy = necpPolicyResultPass
		ifIndex, mtu = 1, 16384
	case p.m.outside() != nil: // by the host's own way out, with what the host has there
		o := p.m.outside()
		flags = necpClientResultFlagSatisfied | necpClientResultFlagIsGlobalInternet
		ifIndex, mtu = o.index, o.mtu
		four, six := o.four, o.six
		if o.card != nil {
			routed, ok := p.necpCardRoute(necpRemoteAddress(params))
			flags = routed
			if ok {
				flags |= necpClientResultFlagSatisfied
			} else {
				ifIndex, mtu = 0, 0
			}
			// Each domain is had by a default route of it (necp_application_find_policy_match_internal):
			// the older's once configd has made one, the newer's never (no router advertises one).
			four, six = p.m.lookupRoute4([4]byte{}) != nil, false
		}
		if four {
			flags |= necpClientResultFlagHasIPv4
		}
		if six {
			flags |= necpClientResultFlagHasIPv6
		}
		policy = necpPolicyResultPass
	}
	var out []byte
	out = appendNecpTLV(out, necpClientResultFlags, le32(flags))
	out = appendNecpTLV(out, necpClientResultClientID, cid[:])
	out = appendNecpTLV(out, necpClientResultPolicyResult, le32(policy))
	out = appendNecpTLV(out, necpClientResultPolicyParam, le32(1))
	if ifIndex != 0 {
		out = appendNecpTLV(out, necpClientResultInterfaceIndex, le32(ifIndex))
		out = appendNecpTLV(out, necpClientResultEffectiveMTU, le32(mtu))
		out = appendNecpTLV(out, necpClientResultInterface, le32(1, ifIndex))
	}
	return out
}

// necpUpdateAll is necp_update_all_clients, which the kernel does when a default route is
// added or deleted (rtrequest_common_locked): each client's result is made again, and one that
// changed is unread again and its descriptor woken (necp_update_client_fd_locked), so that a
// client added before the machine had a way out is told when it has one.
//
// limit(diverge): the kernel coalesces these updates and makes them 100 ms later (necp_timeout_microseconds); here they are made at once.
func (m *Machine) necpUpdateAll() {
	seen := map[*necpClientFD]bool{}
	changed := false
	for _, q := range m.procs {
		if q.exited {
			continue
		}
		for _, f := range q.fds {
			nc, ok := f.(*necpClientFD)
			if !ok || seen[nc] {
				continue
			}
			seen[nc] = true
			for _, id := range nc.order {
				c := nc.clients[id]
				if c == nil {
					continue
				}
				if result := q.necpBuildResult(c.id, c.params); !bytes.Equal(result, c.result) {
					c.result, c.resultRead = result, false
					nc.changes++
					changed = true
				}
			}
		}
	}
	if changed {
		m.streamChanged(0)
	}
}

func (p *Process) necpInterfaceDetails(ifIndex uint32) ([]byte, bool) {
	var b [necpIfDetailsSize]byte
	if i := p.m.cardIndexed(ifIndex); ifIndex > 1 && i != nil {
		return p.necpCardDetails(i), true
	}
	switch ifIndex {
	case 0:
	case 1:
		copy(b[0:24], "lo0")
		copy(b[24:28], le32(1))                                                                         // index
		copy(b[28:32], le32(1))                                                                         // generation
		copy(b[32:36], le32(1))                                                                         // IFRTYPE_FUNCTIONAL_LOOPBACK
		copy(b[40:44], le32(necpIfFlagSupportsMulticast|necpIfFlagIPv4Routable|necpIfFlagIPv6Routable)) // flags
		copy(b[44:48], le32(16384))                                                                     // mtu
		return b[:], true
	case p.m.outsideIndex():
		// What the host's kernel says of its own interface, where the host is a Mac, but for
		// the signatures of the network it is on.
		said := hostNecpInterface(ifIndex)
		if len(said) != necpIfDetailsSize {
			p.unimplemented("necp_client_action for the interface beyond the machine, which this host cannot be asked of", nil)
			return nil, false
		}
		clear(said[48:90]) // ipv4_signature, ipv6_signature
		return said, true
	}
	return nil, false
}

// sysNecpOpen is necp_open(flags). Opens a NECP client descriptor with CLOEXEC and CLOFORK,
// as XNU bsd/net/necp_client.c does. Observer flags require privilege (EACCES).
func sysNecpOpen(p *Process, a []uint64) int64 {
	flags := uint32(a[0])
	if flags&(necpOpenFlagObserver|necpOpenFlagPushObserver) != 0 && p.uid != 0 {
		return -eACCES
	}
	if p.full() {
		return -eMFILE
	}
	n := p.newFD(&necpClientFD{
		openFlags: flags,
		clients:   map[[16]byte]*necpClientEntry{},
		flows:     map[[16]byte]*necpClientEntry{},
	})
	p.cloexec[n] = true
	if p.clofork == nil {
		p.clofork = map[uint64]bool{}
	}
	p.clofork[n] = true
	return int64(n)
}

// The NECP application ID key belongs to one guest boot. Keep the same
// key for all processes and restored snapshots. The resolver uses a
// different key (XNU bsd/net/necp.c).
func (m *Machine) initNecpIDKey() {
	rand.Read(m.necpIDKey[:])
}

func (m *Machine) necpApplicationTag(uuid [16]byte) []byte {
	mac := hmac.New(sha256.New, m.necpIDKey[:])
	mac.Write(bytes.Repeat([]byte{' '}, 32))
	mac.Write([]byte("NECP Application ID\x00"))
	mac.Write(uuid[:])
	mac.Write(le32(1)) // NECP_CLIENT_SIGNED_CLIENT_ID_TYPE_UUID
	return mac.Sum(nil)
}

// GET reports the caller's executable, regardless of who opened the
// descriptor. SET changes only the network attribution UUID. See
// necp_client_{get,set}_signed_client_id and tests/kernel/sockets/necpid.c.
// limit(unmeasured): Privileged signed client ID delegation follows XNU. Only the unprivileged denial was measured on macOS.
func (p *Process) necpSignedID(set bool, kind, width, buf, size uint64) int64 {
	const auth = 80 // EAUTH
	const recordSize = 16 + 4 + sha256.Size
	if set && p.uid != 0 && !p.hasBoolEntitlement("com.apple.developer.web-browser-engine.networking") &&
		!p.hasBoolEntitlement("com.apple.private.network.socket-delegate") {
		return -auth
	}
	if kind == 0 || width != 4 || buf == 0 || size < recordSize {
		return -eINVAL
	}
	if !p.readableAll(kind, 4) {
		return -eFAULT
	}
	if p.u32(kind) != 1 {
		return -eNOENT
	}
	if set {
		if !p.readableAll(buf, recordSize) {
			return -eFAULT
		}
		record := p.read(buf, recordSize)
		id := [16]byte(record[:16])
		// The kernel validates the full tag array regardless of the
		// signature_length supplied in the record.
		if !hmac.Equal(record[20:], p.m.necpApplicationTag(id)) {
			return -auth
		}
		p.networkUUID = id
		return 0
	}
	var record [recordSize]byte
	copy(record[:16], p.uuid[:])
	le.PutUint32(record[16:], sha256.Size)
	copy(record[20:], p.m.necpApplicationTag(p.uuid))
	if !p.writes(buf, record[:]) {
		return -eFAULT
	}
	return 0
}

// sysNecpClientAction is necp_client_action(necp_fd, action, client_id, client_id_len, buffer, buffer_size).
// Invalid fd returns EBADF and an open non-NECP-client fd returns ENODEV, as measured on macOS 27.2.1.
func sysNecpClientAction(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	nc, ok := f.(*necpClientFD)
	if !ok {
		return -eNODEV
	}
	action := uint32(a[1])
	cidAddr, cidLen, bufAddr, bufLen := a[2], a[3], a[4], a[5]

	switch action {
	case necpClientActionGetSignedID, necpClientActionSetSignedID:
		return p.necpSignedID(action == necpClientActionSetSignedID, cidAddr, cidLen, bufAddr, bufLen)
	case necpClientActionAdd:
		if nc.openFlags&necpOpenFlagPushObserver != 0 || cidAddr == 0 || cidLen != 16 || bufAddr == 0 || bufLen == 0 || bufLen > necpMaxParamsSize {
			return -eINVAL
		}
		params := append([]byte(nil), p.read(bufAddr, bufLen)...)
		cid := nc.newUUID(p.pid, false)
		entry := &necpClientEntry{
			id:     cid,
			params: params,
			result: p.necpBuildResult(cid, params),
		}
		nc.clients[cid] = entry
		nc.order = append(nc.order, cid)
		nc.changes++
		p.write(cidAddr, cid[:])
		p.m.streamChanged(0)
		return 0

	case necpClientActionAddFlow:
		if cidAddr == 0 || cidLen != 16 || bufAddr == 0 || bufLen < 36 || bufLen > 4096 {
			return -eINVAL
		}
		var cid [16]byte
		copy(cid[:], p.read(cidAddr, 16))
		entry := nc.clients[cid]
		if entry == nil {
			return -eNOENT
		}
		req := append([]byte(nil), p.read(bufAddr, bufLen)...)
		fid := nc.newUUID(p.pid, true)
		copy(req[16:32], fid[:])
		nc.flows[fid] = entry
		p.write(bufAddr, req)
		return 0

	case necpClientActionRemoveFlow:
		if cidAddr == 0 || cidLen != 16 {
			return -eINVAL
		}
		var fid [16]byte
		copy(fid[:], p.read(cidAddr, 16))
		delete(nc.flows, fid)
		return 0

	case necpClientActionRemove:
		if cidAddr == 0 || cidLen != 16 {
			return -eINVAL
		}
		var cid [16]byte
		copy(cid[:], p.read(cidAddr, 16))
		if _, ok := nc.clients[cid]; !ok {
			return -eNOENT
		}
		delete(nc.clients, cid)
		nc.changes++
		return 0

	case necpClientActionCopyParameters, necpClientActionCopyResult, necpClientActionCopyUpdatedResult, necpClientActionCopyUpdatedResultFinal:
		if bufAddr == 0 || bufLen == 0 {
			return -eINVAL
		}
		var cid [16]byte
		if cidAddr != 0 {
			if cidLen != 16 {
				return -eRANGE
			}
			copy(cid[:], p.read(cidAddr, 16))
		}
		var entry *necpClientEntry
		if cid == ([16]byte{}) {
			if action != necpClientActionCopyParameters {
				for _, id := range nc.order {
					if c := nc.clients[id]; c != nil && !c.resultRead {
						entry = c
						break
					}
				}
			}
		} else {
			entry = nc.clients[cid]
		}
		if entry == nil {
			return -eNOENT
		}
		if action == necpClientActionCopyParameters {
			if bufLen < uint64(len(entry.params)) {
				return -eINVAL
			}
			p.write(bufAddr, entry.params)
			return int64(len(entry.params))
		}
		if (action == necpClientActionCopyUpdatedResult || action == necpClientActionCopyUpdatedResultFinal) && entry.resultRead {
			return 0
		}
		if bufLen < uint64(len(entry.result)) {
			if action == necpClientActionCopyUpdatedResultFinal {
				entry.resultRead = true
			}
			return -eINVAL
		}
		p.write(bufAddr, entry.result)
		entry.resultRead = true
		return int64(len(entry.result))

	case necpClientActionCopyAgent:
		return p.agentCopied(cidAddr, cidLen, bufAddr, bufLen)

	case necpClientActionCopyInterface:
		if cidAddr == 0 || cidLen != 4 || bufAddr == 0 || bufLen == 0 {
			return -eINVAL
		}
		ifIndex := le.Uint32(p.read(cidAddr, 4))
		if ifIndex == 0 {
			return -eNOENT
		}
		details, ok := p.necpInterfaceDetails(ifIndex)
		if !ok {
			return -eNOENT
		}
		n := min(int(bufLen), len(details))
		p.write(bufAddr, details[:n])
		return 0

	case necpClientActionCopyRouteStats:
		if cidAddr == 0 || cidLen != 16 || bufAddr == 0 || bufLen < 72 {
			return -eINVAL
		}
		var cid [16]byte
		copy(cid[:], p.read(cidAddr, 16))
		if nc.clients[cid] == nil {
			return -eNOENT
		}
		p.write(bufAddr, make([]byte, 72))
		return 0

	case necpClientActionMapSysctls:
		if bufAddr == 0 || bufLen != 8 {
			return -eINVAL
		}
		if nc.sysctlsAddr == 0 {
			addr, ok := p.alloc(pageSize, allocation{deny: denied(1), name: "necp-sysctls"})
			if !ok {
				return -eNOMEM
			}
			nc.sysctlsAddr = addr
		}
		p.write(bufAddr, le64(nc.sysctlsAddr))
		return 0
	}

	p.unimplemented(fmt.Sprintf("necp_client_action(%d)", action), a)
	return -eNOSYS
}
