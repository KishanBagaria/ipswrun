package emulator

import (
	"crypto/rand"
	"fmt"
	"slices"
)

// Skywalk's nexus controller (__nexus_open), the providers registered on it (__nexus_register,
// __nexus_deregister) and the instances made of them (__nexus_create, __nexus_destroy), as
// Network's nw_nexus_create uses them: identityservicesd registers a pipe for users so as it
// starts, for its channels to its clients. What each call checks and answers is from the
// kernel's source (bsd/skywalk/nexus) and was measured on macOS 27.2, without entitlements on a
// Mac and with identityservicesd's in a virtual Mac with SIP off (tests/kernel/system/nexus.c).
// Only pipes for users are made: switches of flows and network interfaces, provider metadata
// queries and channels stop the run.

// nexusController is what a controller's descriptor is of: the providers registered on it, by
// UUID. Its providers and their instances go with it, and nothing else can name them.
type nexusController struct {
	order    [][16]byte // instances in creation order
	bindings map[nexusPort]nexusBinding
	fdBase
	providers map[[16]byte]*nexusProvider
	instances map[[16]byte]*nexusProvider // of each instance, its provider
}

func (nexusController) selectCheck(bool) (bool, bool) { return true, true }

// sys_generic.c copies input and changes the open file flags before
// nxioctl checks traffic-rule permissions or rejects the command.
func (nc *nexusController) ioctl(p *Process, a []uint64) int64 {
	cmd := uint32(a[1])
	if cmd&0x80000000 != 0 && !p.readableAll(a[2], uint64(cmd>>16&0x1fff)) {
		return -eFAULT
	}
	var entitlement string
	switch cmd {
	case 0x20006601, 0x20006602: // FIOCLEX, FIONCLEX
		p.cloexec[a[0]] = cmd == 0x20006601
		return 0
	case 0x8004667e, 0x8004667d: // FIONBIO, FIOASYNC
		mask := uint32(flagNonblock)
		if cmd == 0x8004667d {
			mask = flagAsync
		}
		s := nc.status()
		if p.u32(a[2]) != 0 {
			s.flags |= mask
		} else {
			s.flags &^= mask
		}
		return -eNOTSUP
	case 0x8004667c: // FIOSETOWN looks up a positive PID before dispatch
		if pid := int32(p.u32(a[2])); pid > 1 && p.m.process(uint32(pid)) == nil {
			return -eSRCH
		}
		return -eNOTSUP
	case 0xc0606e01, 0x80106e02, 0xc0446e04:
		entitlement = "com.apple.private.skywalk.traffic_rule.write"
	case 0xc0186e03:
		entitlement = "com.apple.private.skywalk.traffic_rule.read"
	default:
		return -eNOTSUP
	}
	if p.uid != 0 && !p.hasEntitlementAny(entitlement) {
		return -ePERM
	}
	p.unimplemented("privileged Skywalk traffic-rule ioctl", a)
	return -eNOSYS
}

func (nexusController) polled(_ *Process, events uint16) (uint16, bool) {
	return events & (pollReading | pollWriting), true
}

// nexusProvider is a registered provider: its parameters as the kernel kept them, after it
// put its own bounds on what was asked.
type nexusProvider struct {
	params nexusParams
}

// nexusParams are the parts of a provider's parameters (struct nxprov_params) that are kept.
type nexusParams struct {
	name                                                   [64]byte
	namelen, typ, flags, format, ifindex, rejectOnClose    uint32
	txRings, rxRings, txSlots, rxSlots, bufSize, largeBuf  uint32
	statsSize, flowadvMax, nexusadvSize, pipes, extensions uint32
	mhints, capabilities, qmap, maxFrags                   uint32
}

const (
	nexusTypeUserPipe   = 0
	nexusTypeKernelPipe = 1
	nexusTypeNetIf      = 2
	nexusTypeFlowSwitch = 3

	nxctlInitSize  = 16  // struct nxctl_init
	nxprovRegSize  = 256 // struct nxprov_reg
	nxprovParamsAt = 64  // where in it its parameters are, aligned to 64 bytes

	nxpfMask        = 0x7 // NXPF_ANONYMOUS | NXPF_USER_CHANNEL | NXPF_NETIF_LLINK
	nxpfUserChannel = 0x2
	nxpcapUserChan  = 0x4
	nxpreqUserChan  = 1 << 18

	// GUARD_CLOSE | GUARD_DUP | GUARD_SOCKET_IPC | GUARD_FILEPORT | GUARD_WRITE, what a controller's
	// descriptor is guarded against.
	nexusGuards = 0x1 | 0x2 | 0x4 | guardFileport | 0x10
)

// nexusBound is one parameter of a pipe for users: the flag of nxpreg_requested that asks for it,
// where it is in nxprov_params, and the kernel's default, least and most (nx_upipe_dom_s).
type nexusBound struct {
	req           uint32
	at            int
	def, min, max uint32
	field         func(*nexusParams) *uint32
}

// In the order the kernel bounds them (nxprov_params_adjust).
var userPipeBounds = []nexusBound{
	{1 << 0, 88, 1, 1, 8, func(p *nexusParams) *uint32 { return &p.txRings }},
	{1 << 1, 92, 1, 1, 8, func(p *nexusParams) *uint32 { return &p.rxRings }},
	{1 << 2, 96, 128, 2, 4096, func(p *nexusParams) *uint32 { return &p.txSlots }},
	{1 << 3, 100, 128, 2, 4096, func(p *nexusParams) *uint32 { return &p.rxSlots }},
	{1 << 4, 104, 2048, 1024, 16384, func(p *nexusParams) *uint32 { return &p.bufSize }},
	{1 << 21, 156, 0, 0, 0, func(p *nexusParams) *uint32 { return &p.largeBuf }},
	{1 << 6, 112, 0, 0, 16384, func(p *nexusParams) *uint32 { return &p.statsSize }},
	{1 << 11, 132, 0, 0, 65536, func(p *nexusParams) *uint32 { return &p.flowadvMax }},
	{1 << 16, 144, 0, 0, 16384, func(p *nexusParams) *uint32 { return &p.nexusadvSize }},
	{1 << 8, 116, 0, 0, 64, func(p *nexusParams) *uint32 { return &p.pipes }},
	{1 << 9, 120, 0, 0, 0, func(p *nexusParams) *uint32 { return &p.extensions }},
	{1 << 10, 124, 0, 0, 0x7, func(p *nexusParams) *uint32 { return &p.mhints }},
	{1 << 15, 140, nxpcapUserChan, nxpcapUserChan, nxpcapUserChan, func(p *nexusParams) *uint32 { return &p.capabilities }},
	{1 << 12, 136, 0, 0, 0, func(p *nexusParams) *uint32 { return &p.qmap }},
	{1 << 19, 148, 1, 1, 1, func(p *nexusParams) *uint32 { return &p.maxFrags }},
}

// userPipeParams is what the kernel keeps of a registration of a pipe for users, or the error
// it refuses it with (nxdom_prov_validate_params, nx_upipe_prov_params). A parameter not asked
// for is the kernel's default; one asked for below the least is the default too, and one above
// the most is refused.
func userPipeParams(reg []byte) (nexusParams, int64) {
	requested := le.Uint32(reg[4:])
	given := reg[nxprovParamsAt:]
	var nxp nexusParams
	copy(nxp.name[:63], given[:63])
	nxp.namelen = le.Uint32(given[64:])
	nxp.typ = le.Uint32(given[68:])
	nxp.flags = le.Uint32(given[80:]) & nxpfMask
	nxp.format = le.Uint32(given[84:])
	nxp.ifindex = le.Uint32(given[128:])
	nxp.rejectOnClose = le.Uint32(given[152:])
	for _, b := range userPipeBounds {
		v := b.def
		if requested&b.req != 0 {
			v = le.Uint32(given[b.at:])
		}
		asked := v
		switch {
		case v < b.min:
			v = b.def
		case v > b.max:
			v = b.max
		}
		if v < asked {
			return nexusParams{}, -eNOMEM
		}
		*b.field(&nxp) = v
	}
	// Whether channels of users may be opened to it: the kernel's own say, unless asked.
	capabs := uint32(nxpcapUserChan)
	if requested&nxpreqUserChan != 0 {
		if nxp.flags&nxpfUserChannel == 0 {
			capabs &^= nxpcapUserChan
		}
	} else {
		nxp.flags |= nxpfUserChannel
	}
	if capabs&nxpcapUserChan == 0 {
		return nexusParams{}, -eINVAL
	}
	if nxp.txRings != nxp.rxRings { // rings of a pipe go in pairs
		return nexusParams{}, -eINVAL
	}
	return nxp, 0
}

// nexusUUID is a UUID the kernel makes at random (uuid_generate_random): of version 4.
func nexusUUID() [16]byte {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		panic(err)
	}
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return u
}

// sysNexusOpen is __nexus_open(init, init_len): a controller's descriptor, close-on-exec and
// close-on-fork and guarded, its guard written back into init. Anyone may open one: what is
// done with it is what is checked.
func sysNexusOpen(p *Process, a []uint64) int64 {
	at, size := a[0], uint32(a[1])
	if at == 0 || size < nxctlInitSize {
		return -eINVAL
	}
	if !p.readableAll(at, nxctlInitSize) {
		return -eFAULT
	}
	init := p.read(at, nxctlInitSize)
	if le.Uint32(init) != 1 { // NEXUSCTL_INIT_CURRENT_VERSION
		return -eNOTSUP
	}
	if p.full() {
		return -eMFILE
	}
	// The guard: two random bytes, the first two of the controller's UUID, then 'NX' and 'SK'
	// (sk_gen_guard_id).
	id, random := nexusUUID(), nexusUUID()
	guard := []byte{random[0], random[1], id[0], id[1], 0x58, 0x4e, 0x4b, 0x53}
	out := append(append([]byte(nil), init[:8]...), guard...)
	if !p.writes(at, out) {
		return -eFAULT
	}
	n := p.newFD(&nexusController{
		providers: map[[16]byte]*nexusProvider{},
		instances: map[[16]byte]*nexusProvider{},
	})
	p.cloexec[n] = true
	if p.clofork == nil {
		p.clofork = map[uint64]bool{}
	}
	p.clofork[n] = true
	p.guard(n, nexusGuards)
	return int64(n)
}

// nexusOf is the controller a descriptor is of, or the error asking it of another is.
func (p *Process) nexusOf(n uint64) (*nexusController, int64) {
	f := p.fds[n]
	if f == nil {
		return nil, -eBADF
	}
	c, ok := f.(*nexusController)
	if !ok {
		return nil, -eNODEV
	}
	return c, 0
}

// nexusUUIDArg is a UUID the call is given, or the error its being too short, not there or
// none is.
func (p *Process) nexusUUIDArg(at, size uint64) ([16]byte, int64) {
	var u [16]byte
	if uint32(size) < 16 {
		return u, -eINVAL
	}
	if !p.readableAll(at, 16) {
		return u, -eFAULT
	}
	copy(u[:], p.read(at, 16))
	if u == ([16]byte{}) {
		return u, -eINVAL
	}
	return u, 0
}

// sysNexusRegister is __nexus_register(ctl, reg, reg_len, prov_uuid, prov_uuid_len): a provider
// registered on the controller, its UUID written to prov_uuid.
func sysNexusRegister(p *Process, a []uint64) int64 {
	ctl, at, size, uuidAt, uuidSize := a[0], a[1], uint32(a[2]), a[3], uint32(a[4])
	if at == 0 || size < nxprovRegSize || uuidAt == 0 || uuidSize < 16 {
		return -eINVAL
	}
	if !p.readableAll(at, nxprovRegSize) {
		return -eFAULT
	}
	reg := p.read(at, nxprovRegSize)
	if le.Uint32(reg) != 1 { // NXPROV_REG_CURRENT_VERSION
		return -eINVAL
	}
	if namelen := le.Uint32(reg[nxprovParamsAt+64:]); namelen == 0 || namelen > 64 {
		return -eINVAL
	}
	nc, errno := p.nexusOf(ctl)
	if errno != 0 {
		return errno
	}
	// What may be registered from a program (nxprov_create), and who may.
	var entitlement string
	switch typ := le.Uint32(reg[nxprovParamsAt+68:]); typ {
	case nexusTypeUserPipe:
		entitlement = "com.apple.private.skywalk.register-user-pipe"
	case nexusTypeFlowSwitch:
		entitlement = "com.apple.private.skywalk.register-flow-switch"
	case nexusTypeNetIf:
		entitlement = "com.apple.private.skywalk.register-net-if"
	default: // a pipe for the kernel is only the kernel's
		return -eINVAL
	}
	if !p.hasEntitlementAny(entitlement) {
		if p.uid == 0 {
			p.unimplemented("__nexus_register by root without "+entitlement+", which was measured only of others", a)
			return -eNOSYS
		}
		return -ePERM
	}
	if le.Uint32(reg[nxprovParamsAt+68:]) != nexusTypeUserPipe {
		p.unimplemented(fmt.Sprintf("__nexus_register of a nexus of type %d, of which only pipes for users are made", le.Uint32(reg[nxprovParamsAt+68:])), a)
		return -eNOSYS
	}
	params, errno := userPipeParams(reg)
	if errno != 0 {
		return errno
	}
	id := nexusUUID()
	if !p.writes(uuidAt, id[:]) {
		return -eFAULT // and the provider is closed again
	}
	nc.providers[id] = &nexusProvider{params: params}
	return 0
}

// sysNexusDeregister is __nexus_deregister(ctl, prov_uuid, prov_uuid_len): the provider and its
// instances gone.
func sysNexusDeregister(p *Process, a []uint64) int64 {
	id, errno := p.nexusUUIDArg(a[1], a[2])
	if errno != 0 {
		return errno
	}
	nc, errno := p.nexusOf(a[0])
	if errno != 0 {
		return errno
	}
	prov := nc.providers[id]
	if prov == nil {
		return -eNOENT
	}
	delete(nc.providers, id)
	for nx, of := range nc.instances {
		if of == prov {
			nc.dropInstance(nx)
		}
	}
	nc.order = slices.DeleteFunc(nc.order, func(id [16]byte) bool { return nc.instances[id] == nil })
	return 0
}

// sysNexusCreate is __nexus_create(ctl, prov_uuid, prov_uuid_len, nx_uuid, nx_uuid_len): an
// instance of a provider registered on the controller, its UUID written to nx_uuid.
func sysNexusCreate(p *Process, a []uint64) int64 {
	if uint32(a[2]) < 16 || uint32(a[4]) < 16 || a[3] == 0 {
		return -eINVAL
	}
	id, errno := p.nexusUUIDArg(a[1], a[2])
	if errno != 0 {
		return errno
	}
	nc, errno := p.nexusOf(a[0])
	if errno != 0 {
		return errno
	}
	prov := nc.providers[id]
	if prov == nil {
		return -eNOENT
	}
	nx := nexusUUID()
	nc.order = append(nc.order, nx)
	nc.instances[nx] = prov // made before its UUID is written, and kept if it cannot be
	if !p.writes(a[3], nx[:]) {
		return -eFAULT
	}
	return 0
}

// sysNexusDestroy is __nexus_destroy(ctl, nx_uuid, nx_uuid_len): an instance made on the
// controller gone.
func sysNexusDestroy(p *Process, a []uint64) int64 {
	if a[1] == 0 {
		return -eINVAL
	}
	id, errno := p.nexusUUIDArg(a[1], a[2])
	if errno != 0 {
		return errno
	}
	nc, errno := p.nexusOf(a[0])
	if errno != 0 {
		return errno
	}
	if nc.instances[id] == nil {
		return -eNOENT
	}
	nc.dropInstance(id)
	if i := slices.Index(nc.order, id); i >= 0 {
		nc.order = slices.Delete(nc.order, i, i+1)
	}
	return 0
}

// The two ports of a user pipe have independent bindings. The key is
// immutable after copyin. A PID match refers to the process's unique ID.
type nexusPort struct {
	Instance [16]byte
	Port     uint16
}
type nexusBinding struct {
	Flags      uint32
	Unique     uint64
	Executable [16]byte
	Key        string
}

func (nc *nexusController) dropInstance(id [16]byte) {
	delete(nc.instances, id)
	for port := range uint16(2) {
		delete(nc.bindings, nexusPort{id, port})
	}
}

// XNU bsd/skywalk/nexus/nexus_syscalls.c and nexus.c. Check the descriptor
// before reading the length, and only copy out the length on success.
func sysNexusGetOpt(p *Process, a []uint64) int64 {
	nc, errno := p.nexusOf(uint64(uint32(a[0])))
	if errno != 0 {
		return errno
	}
	opt, at, length := uint32(a[1]), a[2], a[3]
	if length == 0 {
		return -eINVAL
	}
	var room uint32
	if at != 0 {
		room = p.u32(length)
	}
	var size uint32
	switch opt {
	case 1:
		size = 16 // nxprov_list_req
	case 2:
		size = nxprovRegSize // nxprov_reg_ent
	case 20, 30:
		size = 32 // nx_list_req, ch_list_req
	default:
		return -eNOPROTOOPT
	}
	if room < size {
		return -eINVAL
	}
	req := p.read(at, uint64(size))
	id := [16]byte(req[:16])
	if opt != 1 && id == [16]byte{} {
		return -eINVAL
	}
	switch opt {
	case 1, 2:
		if opt == 1 {
			if len(nc.providers) == 0 || le.Uint32(req) == 0 || le.Uint64(req[8:]) == 0 {
				return -eNOENT
			}
		} else if nc.providers[id] == nil {
			return -eNOENT
		}
		p.unimplemented("Skywalk provider parameters including packet metadata size", a)
		return -eNOSYS
	case 20, 30:
		var count uint32
		if opt == 30 {
			if nc.instances[id] == nil {
				return -eNOENT
			}
			// __channel_open is still a stop, so no channel exists on this pipe.
		} else {
			prov := nc.providers[id]
			if prov == nil {
				return -eNOENT
			}
			capacity := min(le.Uint32(req[16:]), 4096)
			dst := le.Uint64(req[24:])
			// Snapshots predating option support kept only the instance map.
			// Counting and a single UUID never depend on insertion order.
			order := nc.order
			if len(order) != len(nc.instances) {
				order = nil
				for nx, owner := range nc.instances {
					if owner == prov {
						order = append(order, nx)
					}
				}
				if len(order) > 1 && capacity > 0 && dst != 0 {
					p.unimplemented("nexus instance order missing from an older snapshot", a)
					return -eNOSYS
				}
			}
			var ids []byte
			for _, nx := range order {
				if nc.instances[nx] != prov {
					continue
				}
				if dst != 0 && count < capacity {
					ids = append(ids, nx[:]...)
				}
				count++
			}
			if len(ids) > 0 {
				p.write(dst, ids)
			}
		}
		le.PutUint32(req[16:], count)
	}
	p.write(at, req)
	p.write(length, le32(size))
	return 0
}

func sysNexusSetOpt(p *Process, a []uint64) int64 {
	var nc *nexusController
	if int32(a[0]) != -1 { // -1 names the shared user controller
		var errno int64
		nc, errno = p.nexusOf(uint64(uint32(a[0])))
		if errno != 0 {
			return errno
		}
	}
	opt, at := uint32(a[1]), a[2]
	var size uint32
	switch opt {
	case 21:
		size = 56 // nx_bind_req
	case 22:
		size = 18 // nx_unbind_req
	case 40:
		size = 32 // nx_cfg_req
	default:
		return -eNOPROTOOPT
	}
	if at == 0 || uint32(a[3]) < size {
		return -eINVAL
	}
	req := p.read(at, uint64(size))
	id := [16]byte(req[:16])
	if id == [16]byte{} {
		return -eINVAL
	}
	var binding nexusBinding
	if opt == 21 {
		var errno int64
		binding, errno = p.nexusBinding(req, a)
		if errno != 0 {
			return errno
		}
	}
	if nc == nil {
		if opt == 40 {
			for _, proc := range p.m.procs {
				for _, f := range proc.fds {
					if other, ok := f.(*nexusController); ok && other.instances[id] != nil {
						return -ePERM
					}
				}
			}
		}
		return -eNOENT
	}
	prov := nc.instances[id]
	if prov == nil {
		return -eNOENT
	}
	if opt == 40 {
		return -ePERM
	} // no configuration callback on a user pipe
	if prov.params.flags&1 != 0 {
		return -eNXIO
	} // NXPF_ANONYMOUS
	port := nexusPort{id, le.Uint16(req[16:])}
	if port.Port == 0xffff {
		if opt == 22 {
			return -eINVAL
		}
		return -ePERM
	}
	if port.Port >= 2 {
		return -eDOM
	}
	_, bound := nc.bindings[port]
	if opt == 22 {
		if !bound {
			return -eNOENT
		}
		delete(nc.bindings, port)
		return 0
	}
	if bound {
		return -eEXIST
	}
	if nc.bindings == nil {
		nc.bindings = make(map[nexusPort]nexusBinding)
	}
	nc.bindings[port] = binding
	return 0
}

func (p *Process) nexusBinding(req []byte, a []uint64) (nexusBinding, int64) {
	b := nexusBinding{Flags: le.Uint32(req[20:]) & 7}
	if b.Flags == 0 {
		return b, -eINVAL
	}
	exec := [16]byte(req[24:40])
	if b.Flags&1 != 0 || b.Flags&2 != 0 && exec == [16]byte{} {
		pid := le.Uint32(req[52:])
		var l lineage
		switch pid {
		case 0:
			return b, -eACCES
		case launchdPID:
			l = launchdLineage
			if b.Flags&2 != 0 {
				var ok bool
				l, ok = p.launchdIdentity(a)
				if !ok {
					return b, -eNOSYS
				}
			}
		default:
			proc := p.m.process(pid)
			if proc == nil {
				return b, -eSRCH
			}
			l = proc.lineage
		}
		exec = l.uuid
		if b.Flags&1 != 0 {
			b.Unique = l.unique
		}
	}
	if b.Flags&2 != 0 {
		b.Executable = exec
	}
	if b.Flags&4 != 0 {
		key, n := le.Uint64(req[40:]), le.Uint32(req[48:])
		if key == 0 || n == 0 || n > 1024 {
			return b, -eINVAL
		}
		b.Key = string(p.read(key, uint64(n)))
	}
	return b, 0
}
