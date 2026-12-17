package emulator

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// The ports the kernel itself answers on: a task's own, the host's, a clock's, a thread's and a
// voucher's. Each is a port like any other to the process that holds a right to it, named and
// counted as its other rights are, and each answers what is asked of its kind: a request of
// another kind is KERN_INVALID_ARGUMENT, as a Mac's kernel was measured to answer the time asked
// of a task and what a task holds asked of the host (tests/kernel/mach/machports.c).

type portKind int

const (
	kindTask portKind = iota + 1
	kindHost
	kindHostPriv // the host's port as root has it, which a user's process has no right to
	kindClock
	kindThread
	kindVoucher
	kindTaskName    // a task's port to those who may only name it (task_name_for_pid)
	kindTaskInspect // a task's port to those who may look at it and no more (see tasktoken.go)
	kindPsetName    // the default processor set's unprivileged name port (processor_set_default)
	kindPsetControl // the same set’s control port (host_processor_set_priv)
)

// kernelPort is what such a port stands for: its kind, whose it is, for a task's or a thread's,
// and where it is kept, if it is, to be made anew once the last right to it has gone.
type kernelPort struct {
	kind   portKind
	of     *Process
	at     **port
	thread *thread // of a thread's: which
}

// routineKind is the kind of port a request is for, by the subsystem its number is of.
func routineKind(id uint32) portKind {
	if id == 716200 {
		return kindTask
	}
	switch id / 100 {
	case 2:
		return kindHost
	case 4:
		return kindHostPriv
	case 10:
		return kindClock
	case 32, 34, 38, 48, 80: // a task's ports, the task itself, its memory, and its restartable ranges
		return kindTask
	case 36:
		return kindThread
	case 40:
		return kindPsetName
	}
	return 0
}

func (k kernelPort) request(p *Process, id uint32, body []byte) (migReply, bool) {
	// ipc_host.c accepts both ports as host_t. A host_priv_t must
	// also be the calling task's current privileged host port.
	host := k.kind == kindHost || k.kind == kindHostPriv
	privileged := k.kind == kindHostPriv && p.uid == 0
	// XNU's zalloc.c accepts either host port for mach_zone_info
	// and mach_memory_info, but requires the privileged one to query
	// a named zone or the largest zone (hostzones.c). A wrong port
	// is KERN_INVALID_HOST rather than the generic KERN_INVALID_ARGUMENT.
	if id == 220 || id == 227 || id >= 231 && id <= 234 {
		const kernInvalidHost = 22
		size := 24 // header only
		if id == 231 || id == 234 {
			size += 8 + 80 // NDR and mach_zone_name_t
		}
		if len(body) != size || le.Uint32(body)&bitsComplex != 0 {
			return migReply{}, false
		}
		if id == 233 || id == 234 {
			// zalloc_internal.h disables ZALLOC_ENABLE_LOGGING in release
			// kernels. Both zlog enumeration and BTLog reads then fail
			// before checking the port, as measured on macOS 27.2.1.
			if version, ok := p.m.kernelVersion(); ok && strings.Contains(version, "/RELEASE_") {
				return migCode(kernFailure), true
			}
			return migReply{}, false
		}
		if !host || (id == 231 || id == 232) && !privileged {
			return migCode(kernInvalidHost), true
		}
		if id == 220 || id == 227 {
			if p.m == nil {
				return migReply{}, false
			}
			line, ok := p.m.kernelVersion()
			major, _, _ := strings.Cut(strings.TrimPrefix(line, versionStart), ".")
			darwin, err := strconv.Atoi(major)
			if !ok || err != nil {
				return migReply{}, false
			}
			// limit(unmeasured): Before Darwin 23 mach_host.defs takes host_priv_t for both calls, without the redacted host_t fallback.
			if darwin < 23 {
				if !privileged {
					return migCode(kernInvalidHost), true
				}
				return migReply{}, false
			}
			// limit(ios-unmeasured): The memoryinfo entitlement check on release iOS follows XNU's mach_memory_info_security_check.
			if p.cache != nil && p.cache.Platform.Embedded() && !p.hasEntitlementAny("com.apple.private.memoryinfo") {
				return migCode(kernDenied), true
			}
			if !privileged {
				return p.hostMemoryInfo(id == 227)
			}
		}
		// Privileged queries need actual allocator high-water marks,
		// lifetime statistics and collectable page counts.
		return migReply{}, false
	}
	kind := routineKind(id)
	if id == 3421 && k.of != nil && (k.kind == kindTask || k.kind == kindTaskInspect || k.kind == kindTaskName) {
		// ipc_tt.c accepts inspect or stronger rights, and a task name
		// only for clients entitled to read policy through it.
		if k.kind == kindTaskName && !p.hasEntitlementAny("com.apple.private.task_policy") {
			return migCode(kernInvalidArg), true
		}
		return k.of.taskPolicyGet(p, body), true
	}
	if k.kind == kindTaskInspect || k.kind == kindTaskName {
		// What a port to look at a task by, or only to name it by, answers of it via task_info
		// (3405), as measured on macOS 27.2 of a process's own, of another of the same user's
		// and, as root, of a daemon's (tests/kernel/mach/inspectport.c, taskname.c): what the
		// task's own port answers, of every flavour but 17 (TASK_DYLD_INFO) and 34, which are
		// KERN_INVALID_ARGUMENT. Other requests except task_policy_get above stop.
		const taskInfo = 3405
		if id != taskInfo || len(body) < 36 {
			return migReply{}, false
		}
		if flavor := le.Uint32(body[32:]); flavor == 17 || flavor == 34 {
			return migCode(kernInvalidArg), true
		}
		return migRoutines[id](k.of, body), true
	}
	if id == 425 && host {
		return p.kextRequest(body, privileged)
	}
	if id == 3215 && k.kind == kindTask && k.of == p {
		return migPortExtractRight(p, body), true
	}
	if id == 412 { // host_get_special_port_from_user, XNU osfmk/kern/host.c
		if len(body) != 40 || (p.asked.bits|le.Uint32(body))&bitsComplex != 0 {
			return migCode(migBadArguments), true
		}
		which := le.Uint32(body[36:]) // node is unused
		p.note("  host_get_special_port %d", which)
		if !privileged || which == 0 || which > hostMaxSpecialPort {
			return migCode(kernInvalidArg), true
		}
		if q := p.m.hostSpecialPort(p, which); q != nil {
			return migPort(p.sendRight(q)), true
		}
		// Copying a null send right for an unregistered slot succeeds.
		return migPort(0), true
	}
	switch id {
	case 4005, 4010:
		// processor_set_tasks[_with_flavor] in XNU processor.c requires
		// the control right. A set name alone fails (psetpriv.c).
		var flavor uint32
		if id == 4010 {
			if len(body) != 36 {
				return migReply{}, false
			}
			flavor = le.Uint32(body[32:])
		} else if len(body) != 24 {
			return migReply{}, false
		}
		if k.kind != kindPsetControl || flavor > 3 {
			return migCode(kernInvalidArg), true
		}
		// limit(unmeasured): XNU filters active tasks through mac_task_check_expose_task. Only live guest tasks exist here, without that policy filter.
		var names []byte
		p.note("  processor_set_tasks flavor %d", flavor)
		for _, task := range p.m.live() {
			names = le.AppendUint32(names, p.taskRight(task, flavor))
		}
		return migPortArray(names), true
	case 420:
		// XNU host.c and ipc_host.c: either set port names the set,
		// but only a privileged host port can obtain the control right.
		if len(body) != 40 || (p.asked.bits|le.Uint32(body))&bitsComplex == 0 ||
			le.Uint32(body[24:]) != 1 || body[38] != copySend || body[39] != 0 {
			return migReply{}, false
		}
		var set *port
		if name := le.Uint32(body[28:]); name != 0 && name != portDead {
			r := p.names[name]
			if r == nil || r.sends == 0 {
				return migReply{refused: sendInvalidRight}, true
			}
			set = r.port
		}
		if !privileged || set == nil || set != p.m.pset && set != p.m.psetControl {
			return migCode(kernInvalidArg), true
		}
		return migPort(p.kernelSelf(&p.m.psetControl, kindPsetControl)), true
	case 419:
		// host_processor_sets(host_priv, &processor_sets, &count): requires privileged host
		// port (KERN_INVALID_ARGUMENT for non-root, as measured on macOS 27.2.1); for root,
		// returns an out-of-line port array with the single default processor set name port
		// (per XNU osfmk/kern/processor.c).
		if !privileged {
			return migCode(kernInvalidArg), true
		}
		names := le32(p.kernelSelf(&p.m.pset, kindPsetName))
		return migPortArray(names), true
	}
	if k.kind == kindPsetControl && kind == kindPsetName {
		kind = kindPsetControl
	}
	if k.of != nil && k.of != p {
		if id == 716200 {
			return migCode(kernInvalidArg), true
		}
		return k.read(p, id, body)
	}
	switch {
	case kind == kindHostPriv && !privileged:
		return migCode(kernInvalidArg), true
	case kind == 0, kind == kindHostPriv:
		return migReply{}, false
	case kind != k.kind && (id == 8000 || id == 8001):
		return migCode(kernFailure), true // restartable ranges are the asking task's own, as measured
	case kind != k.kind && !(kind == kindHost && host):
		return migCode(kernInvalidArg), true
	}
	routine := migRoutines[id]
	if routine == nil {
		return migReply{}, false
	}
	p.target = k.thread
	return routine(p, body), true
}

// read answers a request made of a port by which another process's task, or a thread of it, is
// read (task_read_for_pid, and task_threads of what that gives): what ps asks, each answered
// of the process the port is of as that process is answered of itself, which is the source's
// account of them (one routine for whoever asks). They are the task's times and sizes
// (task_info), a region of its memory (mach_vm_region), its threads (task_threads), each as a
// port to read that thread by and no more, and of such a thread what it is doing (thread_info).
// Anything else asked of them stops the run, and so does anything asked of a port to another
// process that is not one to read by. None of it could be measured on a Mac that keeps its
// protections, where only the system's own programs are given such a port.
func (k kernelPort) read(p *Process, id uint32, body []byte) (migReply, bool) {
	const taskThreads, taskInfo, threadInfo, vmRegion, vmMap = 3402, 3405, 3612, 4816, 4811
	switch {
	case k.kind == kindTask && k.at == &k.of.task && id == vmMap:
		// Memory mapped into another process by the port that controls its task, as measured; of
		// one that has ended it is KERN_INVALID_ARGUMENT.
		if k.of.exited {
			return migCode(kernInvalidArg), true
		}
		return p.vmMapInto(k.of, body), true
	case k.kind == kindTask && k.at == &k.of.taskRead && (id == taskInfo || id == vmRegion || id == 3235):
		return migRoutines[id](k.of, body), true
	case k.kind == kindTask && k.at == &k.of.taskRead && id == taskThreads:
		var names []byte
		for _, t := range k.of.threads {
			if t.state != dead {
				names = append(names, le32(p.kernelRightTo(&t.read, kernelPort{kind: kindThread, of: k.of, thread: t}))...)
			}
		}
		return migPortArray(names), true
	case k.kind == kindThread && k.at == &k.thread.read && id == threadInfo:
		k.of.target = k.thread
		return migThreadInfo(k.of, body), true
	}
	return migReply{}, false
}

func (k kernelPort) released() {
	if k.at != nil {
		*k.at = nil
	}
}

// kernelSelf gives the process one more right to send to a port of the kernel's kept at a
// place, under the name it already has for it if it has one.
func (p *Process) kernelSelf(at **port, kind portKind) uint32 {
	k := kernelPort{kind: kind}
	if kind == kindTask {
		k.of = p
	}
	return p.kernelRightTo(at, k)
}

// kernelRightTo is kernelSelf for what the port is to stand for, which is made if it is not there.
func (p *Process) kernelRightTo(at **port, k kernelPort) uint32 {
	return p.sendRight(p.m.kernelPortAt(at, k))
}

func (m *Machine) kernelPortAt(at **port, k kernelPort) *port {
	if *at == nil {
		k.at = at
		*at = &port{m: m, object: k}
	}
	return *at
}

// threadSelf gives the process one more right to a thread's port, which stands for that thread.
func (p *Process) threadSelf(t *thread) uint32 {
	return p.kernelRightTo(&t.self, kernelPort{kind: kindThread, of: p, thread: t})
}

// nameThread is threadSelf for the first thread, whose port the kernel names before the program
// runs and tells it of as it starts.
func (p *Process) nameThread(t *thread, name uint32) {
	old := p.threadSelf(t)
	p.names[name], p.named[t.self] = p.names[old], name
	delete(p.names, old)
}

// isTask is whether a name is the process's for its own task.
func (p *Process) isTask(name uint32) bool {
	r := p.names[name]
	return r != nil && p.task != nil && r.port == p.task
}

func machTaskSelf(p *Process, a []uint64) int64 { return int64(p.kernelSelf(&p.task, kindTask)) }
func machHostSelf(p *Process, a []uint64) int64 { return int64(p.hostSelf()) }

// kern_prot.c updates the task's host port with its effective uid.
// limit(unmeasured): Privileged host port selection follows XNU without MAC policy restrictions. Only slots 0, 1, 2 and 4 were measured as root on a virtual Mac.
func (p *Process) hostSelf() uint32 {
	if p.uid == 0 {
		return p.kernelSelf(&p.m.hostPriv, kindHostPriv)
	}
	return p.kernelSelf(&p.m.host, kindHost)
}

// machThreadSelf is the thread's name for itself, held once more each time it is asked for.
func machThreadSelf(p *Process, a []uint64) int64 {
	t := p.current
	t.port = p.threadSelf(t)
	return int64(t.port)
}

// migPortGetRefs is mach_port_get_refs(task, name, right, &refs): how often a name is held as a
// right of one kind, which is none for a kind it is not. Of a name that is nothing it is
// KERN_INVALID_NAME, as measured; of one whose port is gone, which was not, it stops.
func migPortGetRefs(p *Process, body []byte) migReply {
	name, kind := le.Uint32(body[32:]), le.Uint32(body[36:])
	if p.names[name] == nil && p.isSemaphore(name) && kind <= rightDeadName+1 {
		// A semaphore's name is one right to send and none of any other kind, as measured
		// (tests/kernel/mach/portnames.c).
		if kind == rightSend {
			return migData(le32(1))
		}
		return migData(le32(0))
	}
	if kind > rightDeadName+1 { // a kind there is not, whatever the name: as measured
		return migCode(kernInvalidValue)
	}
	r := p.held(name, "mach_port_get_refs")
	held := func(is bool) migReply {
		if is {
			return migData(le32(1))
		}
		return migData(le32(0))
	}
	switch {
	case r == nil:
		return migCode(kernInvalidName)
	case r.port.dead:
		// A name whose port is gone is a dead name held as many times as the rights to send
		// were, and no right of any other kind (tests/kernel/mach/deadrefs.c).
		if kind == rightDeadName {
			return migData(le32(uint32(r.sends)))
		}
		return migData(le32(0))
	case kind == rightSend:
		return migData(le32(uint32(r.sends)))
	case kind == rightReceive:
		return held(r.receive && !r.port.set)
	case kind == rightSendOnce:
		return held(r.once)
	case kind == rightPortSet:
		return held(r.port.set)
	}
	return migData(le32(0)) // a dead name, which a port that is there is not, or the kind after it
}

// migPortExtractRight is mach_port_extract_right(task, name, msgt_name, &poly, &polyPoly) (MIG 3215),
// matching XNU osfmk/ipc/mach_port.c and native macOS 27.2.1 measurements.
func migPortExtractRight(p *Process, body []byte) migReply {
	const (
		kernInvalidRight = 17
		kernInvalidValue = 18
	)
	if len(body) < 40 {
		return migCode(migBadArguments)
	}
	name, msgtName := le.Uint32(body[32:]), le.Uint32(body[36:])
	if msgtName < moveReceive || msgtName > makeSendOnce {
		return migCode(kernInvalidValue)
	}
	if name == 0 || name == portDead {
		return migCode(kernInvalidRight)
	}
	r := p.names[name]
	if r == nil {
		return migCode(kernInvalidName)
	}
	if r.port.dead {
		return migCode(kernInvalidRight)
	}
	switch msgtName {
	case moveReceive, makeSend, makeSendOnce:
		if !r.receive || r.port.set {
			return migCode(kernInvalidRight)
		}
	case moveSend, copySend:
		if r.sends == 0 {
			return migCode(kernInvalidRight)
		}
	case moveSendOnce:
		if !r.once {
			return migCode(kernInvalidRight)
		}
	}
	c := p.takeIn(name, msgtName)
	if c.port == nil {
		return migCode(kernInvalidRight)
	}
	outName := p.giveOut(c, nil)
	return migReply{body: append(le32(1), portDescriptor(outName, byte(c.disposition))...), complex: true}
}

// The three ports a task keeps for whoever asks, as a shell keeps the port it found launchd by
// (mach_ports_register and mach_ports_lookup), as the kernel's source has them and as measured
// (tests/kernel/mach/registered.c): what is kept replaces what was, and is given back as rights to send,
// one more each time, under the names the task has for them. A copy of the process is given
// its parent's. A library asks in one of two forms, and is answered in the one it asked in:
// three ports in the message itself, or (before macOS 14 and iOS 17) an array of up to three
// beside the message.

const (
	sendInvalidRight = 0x1000000a
	portsKept        = 3                       // TASK_PORT_REGISTER_MAX
	portArray        = 2                       // the kind of descriptor that is an array of ports beside the message
	lookupInMessage  = 24 + 4 + 3*12 + 8       // what the library that asks for three ports in the message receives into: a header, a count, three ports, a trailer
	lookupBeside     = 24 + 4 + 16 + 8 + 4 + 8 // and the one that asks for an array: a header, a count, the array, how its numbers are written, how many, a trailer
)

// migPortsRegister keeps three ports, each a right the message copies or moves, or none.
func migPortsRegister(p *Process, body []byte) migReply {
	const each = 12
	var names [portsKept]uint32
	how := uint32(copySend)
	switch {
	case len(body) >= 28+portsKept*each && le.Uint32(body)&bitsComplex != 0 && le.Uint32(body[24:]) == portsKept && body[28+11] == 0 && body[28+each+11] == 0 && body[28+2*each+11] == 0:
		for i := range names {
			names[i] = le.Uint32(body[28+i*each:])
		}
		how = uint32(body[28+10]) // the library gives all three the same way
		if uint32(body[28+each+10]) != how || uint32(body[28+2*each+10]) != how {
			return migReply{none: true}
		}
	case len(body) >= 28+16 && le.Uint32(body)&bitsComplex != 0 && le.Uint32(body[24:]) == 1 && body[28+11] == portArray:
		if le.Uint32(body[28+12:]) > portsKept { // more than it keeps, which the newer library refuses before it asks, the same way
			return migCode(kernInvalidArg)
		}
		how = uint32(body[28+10])
		for i, raw := 0, p.read(le.Uint64(body[28:]), 4*uint64(le.Uint32(body[28+12:]))); i < len(raw)/4; i++ {
			names[i] = le.Uint32(raw[4*i:])
		}
	default:
		return migReply{none: true}
	}
	// What may be kept is none, the port launchd is found by, or a right to send that the task
	// has. A port it can only receive from is no right to send (measured). What was not
	// measured stops: a name that is nothing, a right given another way, and a port of the
	// kernel's own, which the source refuses a task's and a thread's.
	for _, name := range names {
		r := p.names[name]
		kernels := false
		if r != nil {
			_, kernels = r.port.object.(kernelPort)
		}
		switch {
		case r == nil && (name == 0 || name == bootstrapPort):
		case r == nil, kernels, how != copySend && how != moveSend:
			return migReply{none: true}
		case r.sends == 0:
			return migReply{refused: sendInvalidRight}
		}
	}
	for i, name := range names {
		old := p.registered[i]
		p.registered[i] = p.takeIn(name, how)
		if old.port != nil {
			release(old.port)
		}
	}
	return migCode(0)
}

// migPortsLookup gives what is kept, in the form the caller has room for.
func migPortsLookup(p *Process, body []byte) migReply {
	if p.asked.rcvSize != lookupInMessage && p.asked.rcvSize != lookupBeside {
		return migReply{none: true}
	}
	var names []byte
	for _, c := range p.registered {
		name := c.name // of what is no port here (the port launchd is found by), its number
		if c.port != nil {
			c.port.sends++
			name = p.giveOut(carried{port: c.port, disposition: moveSend}, nil)
		}
		names = append(names, le32(name)...)
	}
	if p.asked.rcvSize == lookupInMessage {
		reply := le32(portsKept)
		for i := range portsKept {
			reply = append(reply, portDescriptor(le.Uint32(names[4*i:]), moveSend)...)
		}
		return migReply{body: reply, complex: true}
	}
	return migPortArray(names)
}

// migTaskThreads is task_threads(task, &list, &count) (Mach routine 3402): returns send rights
// for every live thread of the task in an out-of-line port array, as measured on macOS 27.2.1.
func migTaskThreads(p *Process, _ []byte) migReply {
	var names []byte
	for _, t := range p.threads {
		if t.state == dead {
			continue
		}
		name := p.threadSelf(t)
		t.port = name
		names = append(names, le32(name)...)
	}
	return migPortArray(names)
}

// migPortArray carries one out-of-line array of send rights and its count.
func migPortArray(names []byte) migReply {
	count := uint32(len(names) / 4)
	reply := slices.Concat(le32(1), le64(0), []byte{0, 1, moveSend, portArray}, le32(count), ndr, le32(count))
	var mem []outOfLine
	if len(names) > 0 {
		mem = []outOfLine{{at: 24 + 4, data: names}}
	}
	return migReply{body: reply, complex: true, memory: mem}
}

// forgetRegistered gives up what a process that has ended kept.
func (p *Process) forgetRegistered() {
	for i, c := range p.registered {
		if p.registered[i] = (carried{}); c.port != nil {
			release(c.port)
		}
	}
}

// inheritRegistered gives a copy of a process what its parent keeps.
func (p *Process) inheritRegistered(from *Process) {
	p.dispatchQOffset = from.dispatchQOffset
	p.registered = from.registered
	for _, c := range p.registered {
		if c.port != nil {
			c.port.sends++
		}
	}
	if len(from.excPorts) > 0 {
		p.excPorts = make(map[int]excAction, len(from.excPorts))
		for bit, a := range from.excPorts {
			if a.port != nil && !a.port.dead {
				a.port.sends++
				p.excPorts[bit] = a
			}
		}
	}
}

// migThreadInfo is thread_info(thread, kind, &info, &count), of a thread of the process: in
// short (THREAD_BASIC_INFO) and at length (THREAD_EXTENDED_INFO), as the kernel's source has
// them and as measured (tests/kernel/mach/threadinfo.c). The time is what the process used while the
// thread ran; a thread that waits says so (state 3, and the flag that it is swapped out) and
// any other is running (1); it is scheduled as a Mac schedules the threads of a program
// started plainly, by sharing time (policy 1) at priority 31 of at most 63, which is said and
// is not how threads take turns here. Its share of the processor, which a Mac works out over
// time, is not worked out here and is said to be none. Room for less than the record, and a
// kind there is none of, are KERN_INVALID_ARGUMENT; the other kinds stop.
//
// Scheduling queries check the caller's room before the thread's policy.
// Timesharing threads answer kind 10, fixed-priority threads kind 11.
// FIFO (kind 12) always returns KERN_INVALID_POLICY.
func migThreadInfo(p *Process, body []byte) migReply {
	const basic, identifier, extended, basicWords, identifierWords, extendedWords = 3, 4, 5, 10, 6, 28
	const running, waitingState, swapped, highest = 1, 3, 1, 63
	if len(body) < 40 {
		return migReply{none: true}
	}
	t, kind, room := p.target, le.Uint32(body[32:]), le.Uint32(body[36:])
	timeshare, priority := t.policy(), t.priority()
	p.note("  thread_info kind %d, room for %d words", kind, room)
	const timeshareInfo, roundRobinInfo, fifoInfo, kernInvalidPolicy = 10, 11, 12, 28
	switch {
	case kind == identifier:
		if room < identifierWords {
			return migCode(kernInvalidArg)
		}
		threadID := t.selfID()
		var dispatchQ uint64
		if t.tsd != 0 && p.dispatchQOffset != 0 {
			dispatchQ = t.tsd + p.dispatchQOffset
		}
		return counted(le64(threadID, t.tsd, dispatchQ))
	case kind == timeshareInfo && room < 5, kind == roundRobinInfo && room < 5, kind == fifoInfo && room < 4:
		return migCode(kernInvalidArg)
	case kind == timeshareInfo && t.fixed, kind == fifoInfo:
		return migCode(kernInvalidPolicy)
	case kind == timeshareInfo:
		return counted(le32(highest, priority, priority, 0, 0xffffffff))
	case kind == roundRobinInfo && t.fixed:
		// policy_rr_info uses the standard quantum in milliseconds,
		// measured in threadrr.c. XNU's default preemption rate is 100 Hz.
		return counted(le32(highest, priority, standardQuantumMS, 0, 0xffffffff))
	case kind == roundRobinInfo:
		return migCode(kernInvalidPolicy)
	}
	state, flags := uint32(running), uint32(0)
	switch {
	// As measured on macOS 27.2.1 of one suspended (running, waiting, or self-suspended), and of a
	// worker parked in its work queue (threadwaits.c).
	case t.suspendCount > 0, t.state == parked:
		state, flags = waitingState, swapped
	case t.state == waiting:
		// One that waits is said to wait, and of most calls to have its stack in the kernel put
		// away, as measured of each of these: for a lock of any kind, a condition, a child
		// (wait4), a time (sleep and usleep), a message, kevent, select and sigsuspend, with a time
		// to give up at or none. Not so in a send to a full port, pipe I/O, poll or sigwait.
		// A wait of any other kind was not measured.
		state = waitingState
		switch {
		case t.kind == waitUlock, t.kind == waitMutex, t.kind == waitRWLock, t.kind == waitCond, t.kind == waitChild, t.kind == waitSleep, t.kind == waitMachSleep, t.kind == waitSemaphore && t.sleeping, t.kind == waitPort, t.kind == waitKevent,
			t.kind == waitSelect && t.selecting != nil && t.polling == nil, t.kind == waitSignal && t.suspended != nil && t.sigwait == 0:
			flags = swapped
		case t.kind == waitSend, t.kind == waitPipe && t.pipeOp != nil && t.pipeOp.f != nil && isPipeOpID(t.pipeOp.f, t.key),
			t.kind == waitSelect && t.polling != nil && t.selecting == nil, t.kind == waitSignal && t.suspended == nil && t.sigwait != 0:
		default:
			return migReply{none: true}
		}
	case t != p.current && t.state != runnable:
		return migReply{none: true}
	}
	p.charge()
	micros := func(d time.Duration) uint64 { return uint64(d / time.Microsecond * time.Microsecond) } // the kernel has them in millionths
	switch {
	case kind == basic && room >= basicWords:
		return counted(slices.Concat(timeValue(t.user), timeValue(t.system), le32(0, timeshare, state, flags, t.suspendCount, 0)))
	case kind == extended && room >= extendedWords:
		return counted(slices.Concat(le64(micros(t.user), micros(t.system)), le32(0, timeshare, state, flags, 0, priority, priority, highest), fixed(t.name, 64)))
	case kind == basic, kind == extended:
		return migCode(kernInvalidArg)
	case kind != identifier && kind != 6: // the source lists no other
		return migCode(kernInvalidArg)
	}
	return migReply{none: true}
}
