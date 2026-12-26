package emulator

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sync/atomic"
	"time"
)

// Ports are real. A port is the kernel's: a queue of messages, with one process holding the right
// to receive from it. A process names the rights it holds, and a name means nothing in another
// process: a right sent in a message leaves its sender's names when the message is sent, and is
// given a name by whoever receives the message, which may be another process. As in Mach, a
// process has one name for a port's receive right and its send rights together, with a count of
// the send rights, and a name of its own for each right to send once. Everything else a message
// can be sent to is the kernel's (the task, the host, a clock) and is answered at once, as a MIG
// routine.

// port is a port, or a port set.
type port struct {
	m       *Machine
	owner   *Process // who holds its receive right: nobody while a message carries it, or launchd holds it
	name    uint32   // what the owner calls it
	set     bool
	sets    []*port       // the sets it is a member of: one message, for whichever is received from first
	queue   []machMessage // as they were sent
	line    []*port       // of a set: its members that had a message waiting, in the order it gives them (see next)
	due     time.Time     // of a timer (mk_timer) that is armed: when; zero otherwise
	context uint64        // what it was made or guarded with, which its owner reads back
	dead    bool          // its receive right is gone
	filled  uint64        // when, on the arrival clock, a message last came to it empty (see watched)
	memory  *span         // of a port that names memory (see migMakeMemoryEntry): which
	object  kernelObject  // of a port the kernel receives on: what it stands for (see iokit.go)
	dnssd   *dnssdPort    // of built-in com.apple.dnssd.service when --network is enabled (see dns.go)
	onPost  func()        // wakeup for kernel reply ports and waiting launchd services

	sends     int    // send rights there are, in every process and in messages not yet received
	made      uint32 // send rights ever made from the receive right
	armedSend bool   // a send-possible request may need delivery at the next receive
	noSenders *port  // told when the last send right goes, if anyone asked
	pdrequest *port  // told of its destruction, and given its receive right then, if anyone asked (see destroy)

	// What its owner can ask of it besides (mach_port_get_attributes).
	onces     int    // rights to send to it once: held, in a message, or kept by the kernel for a notification
	seqno     uint32 // messages received from it
	enqueued  uint64 // monotonic count of messages queued onto this port (for user kqueue EV_CLEAR)
	limit     uint32 // how many messages may wait in the queue
	zeroLimit bool   // explicitly set to zero
	guarded   bool   // only the holder of its context may give it up, or
	strict    bool   // change it at all
	flags     uint32 // what it was made as, as its status has it
}

// What a port's status says of how it was made.
const (
	statusTempOwner  = 0x1 // MACH_PORT_STATUS_FLAG_TEMPOWNER
	statusGuarded    = 0x2
	statusStrict     = 0x4
	statusImportance = 0x8 // it receives the importance of those who send to it

	queueLimit    = 5    // MACH_PORT_QLIMIT_DEFAULT
	queueLimitMax = 1024 // MACH_PORT_QLIMIT_MAX
)

// queueLimit is how many messages may wait in its queue.
func (q *port) queueLimit() uint32 {
	if q.limit != 0 || q.zeroLimit {
		return q.limit
	}
	return queueLimit
}

// right is what a name stands for in one process.
type right struct {
	port         *port
	receive      bool   // the receive right, or the set itself
	sends        int    // the send rights under this name
	once         bool   // a right to send once
	deadName     *port  // shared send-once right for dead-name and send-possible requests
	sendPossible uint32 // SPREQUEST and SPREQUEST_DELAYED bits
}

// carried is a right in a message on its way: the port, how the receiver gets it, and where in
// the message (or in the array of names sent beside it, memory[in]) its name goes.
type carried struct {
	port        *port
	disposition uint32
	at, in      int
	// name is what the sender called it, for a name that is no right the kernel keeps (a task, a
	// thread, a semaphore): it stays what it was inside one process, and is nothing in another.
	name uint32
}

// outOfLine is memory a message carries beside itself: what it holds, and where in the message
// its address goes once the receiver has it.
type outOfLine struct {
	at   int
	data []byte
}

// machMessage is a queued message, and who sent it: a guest, the kernel (pid 0) or launchd (1).
// A guest's message has its rights and memory still to be given to whoever receives it. What
// the kernel and launchd send is written for the process that holds the port already.
type machMessage struct {
	data    []byte
	reply   carried // the right to answer it with, if it came with one
	rights  []carried
	memory  []outOfLine
	aux     []byte // what was sent beside it, if anything
	sender  uint32
	version uint32   // of the sender's pid, as it was when the message was sent
	audit   [32]byte // guest's task token at send time (ipc_kmsg_init_trailer_and_sign)
	from    *Process
	moved   bool // holds a destination send right until received or discarded
	once    bool // it was sent with a right to send once, which ends when it is received
}

const (
	machSendMsg          = 0x1
	machRcvMsg           = 0x2
	machRcvLarge         = 0x4
	machRcvLargeIdentity = 0x8
	machRcvTimeout       = 0x100
	msgVector            = 1 << 32 // MACH64_MSG_VECTOR: the message is given as a vector of two

	rcvInvalidName = 0x10004002
	rcvTooLarge    = 0x10004004
	rcvInvalidData = 0x10004008
	rcvPortDied    = 0x10004009

	bitsComplex = 0x80000000
	portDead    = 0xFFFFFFFF // MACH_PORT_DEAD: the name of a right to a port that is gone

	// How a right is named in a message: what the sender does with its own, and what arrives.
	moveReceive  = 16
	moveSend     = 17
	moveSendOnce = 18
	copySend     = 19
	makeSend     = 20
	makeSendOnce = 21

	rightSend     = 0
	rightReceive  = 1
	rightSendOnce = 2
	rightPortSet  = 3
	rightDeadName = 4

	notifyPortDeleted   = 65
	notifySendPossible  = 66
	notifyPortDestroyed = 69
	notifyNoSenders     = 70
	notifySendOnce      = 71
	notifyDeadName      = 72

	insertSendRight = 0x10 // MPO_INSERT_SEND_RIGHT
)

// newReceive makes a port the process can receive from.
func (p *Process) newReceive() *port {
	q := &port{m: p.m, owner: p, name: p.newPort()}
	p.names[q.name] = &right{port: q, receive: true}
	p.named[q] = q.name
	return q
}

// owned is the port or set the process holds the receive right of under a name.
func (p *Process) owned(name uint32) *port {
	if r := p.names[name]; r != nil && r.receive {
		return r.port
	}
	return nil
}

// forget drops a name that no right is left under.
func (p *Process) forget(name uint32) {
	if r := p.names[name]; r != nil && !r.receive && r.sends == 0 && !r.once {
		delete(p.names, name)
		if p.named[r.port] == name {
			delete(p.named, r.port)
		}
		r.notifyDeleted(name)
	}
}

// readable is the port with the next message for a receive from q: itself, or for a set the
// member that is first in its line.
func (p *Process) readable(q *port) *port {
	return q.next(false)
}

// Checking for scheduler work must not change the order of a port set.
// Even next(false) removes empty members from the head of its line.
func (q *port) hasMessage() bool {
	return q != nil && (len(q.queue) != 0 || slices.ContainsFunc(q.line, func(member *port) bool {
		return len(member.queue) != 0
	}))
}

// next is the port a receive from q gets its message from: q itself, or of a set the first member
// in its line that has one. A set keeps its members in a line, as the kernel does (a wait queue
// set's preposts, osfmk/kern/waitq.c): a port joins the back when a message is left waiting in it
// and it is not in the line; it keeps its place when it is emptied, and is only dropped once it
// is found empty at the front; and the one a message is taken from through the set goes to the
// back. So a member that always has a message does not keep the others from being heard, and
// the order is by neither name nor age alone: all as measured (macOS 27.2, tests/kernel/mach's
// setorder). Asking without taking drops the empty ones at the front too, as the kernel's does.
func (q *port) next(take bool) *port {
	if !q.set {
		if len(q.queue) > 0 {
			return q
		}
		return nil
	}
	for len(q.line) > 0 {
		first := q.line[0]
		if len(first.queue) == 0 {
			q.line = q.line[1:]
			continue
		}
		if take {
			q.line = append(q.line[1:len(q.line):len(q.line)], first)
		}
		return first
	}
	return nil
}

// waits is q with a message left waiting in it: it joins the line of each set it is in.
func (q *port) waits() {
	for _, set := range q.sets {
		if len(q.queue) > 0 && !slices.Contains(set.line, q) {
			set.line = append(set.line, q)
		}
	}
}

// leaves is q taken out of sets: it is in their lines no more.
func (q *port) leaves(sets ...*port) {
	for _, set := range sets {
		set.line = slices.DeleteFunc(set.line, func(member *port) bool { return member == q })
	}
}

// destination is the port a message to name goes to, if the process has a right to send there.
// A right to send once is used up.
func (p *Process) destination(name, how uint32) *port {
	r := p.names[name]
	switch {
	case r == nil, r.sends == 0 && (how == copySend || how == moveSend): // or no right to send by, as measured of a port it can only receive from
		return nil
	case r.once:
		delete(p.names, name)
		r.notifyDeleted(name)
	}
	if r.port.set || r.port.dead {
		return nil
	}
	return r.port
}

// takeIn accounts for a right a process names in a message it sends, and returns it as it
// travels: what was moved is no longer the sender's.
func (p *Process) takeIn(name, disposition uint32) carried {
	c := carried{disposition: arriving(disposition), name: name, in: -1}
	r := p.names[name]
	if r == nil {
		return c
	}
	q := r.port
	switch {
	case disposition == moveSendOnce && r.once:
		delete(p.names, name)
		r.notifyDeleted(name)
	case disposition == makeSendOnce && r.receive:
		q.onces++
	case disposition == makeSend && r.receive:
		q.sends++
		q.made++
	case disposition == copySend && (r.sends > 0 || r.receive):
		q.sends++
	case disposition == moveSend && r.sends > 0:
		r.sends--
		p.forget(name)
	case disposition == moveReceive && r.receive && !q.set:
		r.receive = false
		p.forget(name)
		p.portGone(q)
	default:
		return c // not a right the process has to give
	}
	c.port = q
	return c
}

// giveOut gives the process a right that arrived for it, and returns the name it has there.
func (p *Process) giveOut(c carried, from *Process) uint32 {
	q := c.port
	switch {
	case q == nil && from == p:
		return c.name
	case q == nil:
		if c.name != 0 {
			p.note("  a right that is no port (%#x in the sender) arrives as nothing", c.name)
		}
		return 0
	case q.dead && c.disposition != moveReceive:
		return portDead
	case c.disposition == moveSendOnce:
		name := p.newPort()
		p.names[name] = &right{port: q, once: true}
		return name
	}
	name, ok := p.named[q]
	if !ok {
		name = p.newPort()
		p.names[name], p.named[q] = &right{port: q}, name
	}
	if r := p.names[name]; c.disposition == moveReceive {
		r.receive, q.owner, q.name = true, p, name
		if !q.due.IsZero() {
			p.armedTimer(q)
		}
	} else {
		r.sends++
	}
	return name
}

// sendRight makes a send right to q that is the process's from the start, and names it there.
func (p *Process) sendRight(q *port) uint32 {
	q.sends++
	q.made++
	return p.giveOut(carried{port: q, disposition: moveSend}, nil)
}

// enqueue queues on q a message that is not a guest's own: the kernel's (sender 0) or launchd's.
func enqueue(q *port, bits, id uint32, body []byte, sender uint32, memory ...outOfLine) {
	version := uint32(0) // the kernel's; launchd's is the first
	if sender == launchdPID {
		version = launchdLineage.version
	}
	post(q, machMessage{data: append(header(bits, uint32(24+len(body)), 0, id), body...), memory: memory, sender: sender, version: version, once: bits>>8&0x1F == moveSendOnce})
}

// notify sends q one of the kernel's notifications, if it is still there to be told.
func notify(q *port, id uint32, body []byte) {
	if q == nil || q.dead {
		return
	}
	if id == notifySendOnce {
		if er, ok := q.object.(*excReplyPort); ok {
			er.released()
			return
		}
	}
	enqueue(q, moveSendOnce<<8, id, body, 0)
}

// release ends one send right to q, and tells who asked to know when the last one has gone.
func release(q *port) {
	if q.sends > 0 {
		q.sends--
	}
	switch {
	case q.sends > 0 || q.dead:
	case q.object != nil:
		// ipc_voucher_no_senders gives up a reference, not the port.
		// A thread binding can still retain the voucher and its port.
		// With neither a binding nor a sender, both become unreachable.
		if k, ok := q.object.(kernelPort); !ok || k.kind != kindVoucher {
			q.dead = true
			q.object.released()
		}
	case q.memory != nil:
		q.dead = true
		q.memory.of.release()
	}
	if q.sends == 0 && q.noSenders != nil {
		to := q.noSenders
		q.noSenders = nil
		notify(to, notifyNoSenders, migCode(q.made).body)
	}
}

// releaseSend gives up one of the send rights the process has under a name.
func (p *Process) releaseSend(name uint32) {
	if r := p.names[name]; r != nil && r.sends > 0 {
		r.sends--
		p.forget(name)
		release(r.port)
	}
}

func (q *port) discardMessage(m machMessage) {
	if m.once {
		q.onces--
	}
	if m.moved {
		release(q)
	}
	discard(m)
}

// discard ends the rights a message carries that nobody will receive.
func discard(m machMessage) {
	for _, c := range append([]carried{m.reply}, m.rights...) {
		switch {
		case c.port == nil:
		case c.disposition == moveSend:
			release(c.port)
		case c.disposition == moveSendOnce:
			notify(c.port, notifySendOnce, nil)
		case c.disposition == moveReceive:
			destroy(c.port)
		}
	}
}

// giveUp is the process ending its receive right to q, as destroy has it, unless the port is
// one launchd has for a service of the process's job: launchd then has the right again.
func (p *Process) giveUp(q *port) {
	if q != nil && !q.dead && p.m.serviceGivenBack(p, q) {
		return
	}
	destroy(q)
}

// destroy ends a port's receive right: what was queued is gone, whoever waits on it is told, and
// so is every process that asked to know that its send rights now name nothing. A port someone
// asked to be told of the destruction of is not destroyed while that one's port is there: its
// receive right goes to them in a port-destroyed notification, with what was queued on it and
// every right to send to it as they were (ipc_port_destroy; as measured, macOS 27.2,
// tests/kernel/mach/portdestroyed.c). So it is when the receive right is given up, when its
// holder exits, and when a message that carries it is lost.
func destroy(q *port) {
	if q == nil || q.dead {
		return
	}
	if to := q.pdrequest; to != nil {
		q.pdrequest = nil
		if !to.dead {
			q.unhold()
			body := append(le32(1), portDescriptor(0, moveReceive)...)
			post(to, machMessage{
				data:   append(header(bitsComplex|moveSendOnce<<8, uint32(24+len(body)), 0, notifyPortDestroyed), body...),
				rights: []carried{{port: q, disposition: moveReceive, at: 28, in: -1}},
				once:   true,
			})
			return
		}
		to.onces-- // the right to send once to it that the kernel kept is spent with it
	}
	q.dead = true
	queue := q.queue
	q.queue = nil
	q.unhold()
	// The right to send once that a no-senders request holds is spent with the port, which its
	// port is told (ipc_port_destroy; as measured, tests/kernel/mach/notifyrights.c).
	if to := q.noSenders; to != nil {
		q.noSenders = nil
		notify(to, notifySendOnce, nil)
	}
	// Every right to send to it once is spent with it, and whoever asked is told that the name it
	// has for the port is now dead: in the order of the names, for a run to repeat.
	for _, other := range q.m.procs {
		var told []uint32
		for name, r := range other.names {
			if r.port != q {
				continue
			}
			if r.once {
				// A right to send to it once is a dead name from then on, held once: as
				// measured (tests/kernel/mach/deadrefs.c).
				r.once, r.sends = false, 1
				q.onces--
			}
			if r.deadName != nil {
				told = append(told, name)
			}
		}
		slices.Sort(told)
		for _, name := range told {
			other.names[name].notifyDead(name)
		}
	}
	for _, m := range queue {
		q.discardMessage(m)
	}
}

// unhold takes the receive right of q from whoever holds it: the name keeps what else it has.
func (q *port) unhold() {
	owner := q.owner
	if owner == nil {
		return
	}
	if r := owner.names[q.name]; r != nil && r.port == q {
		r.receive = false
		owner.forget(q.name)
	}
	owner.portGone(q)
}

// portGone is the process losing the receive right of q, to a message or for good: the port is
// no longer its own, nor in any set of its, and its threads that wait there are told.
func (p *Process) portGone(q *port) {
	if q.set {
		for _, r := range p.names {
			r.port.sets = slices.DeleteFunc(r.port.sets, func(set *port) bool { return set == q })
		}
		q.line = nil
	}
	for _, t := range p.waiters(waitPort, uint64(q.name)) {
		t.answer = &result{x0: rcvPortDied}
		t.wake()
	}
	q.leaves(q.sets...)
	q.owner, q.sets = nil, nil
	q.context, q.guarded, q.strict = 0, false, false // ipc_port_prepare_move; measured of the context (portdestroyed.c)
	// limit(diverge): a receive right that leaves its holder keeps its sequence number and make-send count, which ipc_port_prepare_move sets to 0 (from the source, not measured)
}

// reap ends every right of a process that has exited: its ports die, and the ports it could
// send to lose those senders.
func (p *Process) reap() {
	// A returned stream port has no receive right in the task's table.
	for _, name := range slices.Sorted(maps.Keys(p.eventPorts)) {
		if s := p.eventPorts[name]; !s.active {
			destroy(s.port)
		}
	}
	p.eventPorts = nil
	for _, t := range p.threads {
		t.abandonSend()
		t.exc, t.excFallback = nil, nil
		t.releaseExcPorts()
	}
	for _, k := range slices.Sorted(maps.Keys(p.excPorts)) { // in the same order every time: a release may send a notification
		if a := p.excPorts[k]; a.port != nil {
			release(a.port)
		}
		delete(p.excPorts, k)
	}
	// ipc_space_terminate deactivates the namespace before destroying
	// receive rights, then cleans up the remaining names. A dying port
	// must not deliver DEAD_NAME to the space being torn down.
	rights := p.names
	p.names, p.named = map[uint32]*right{}, map[*port]uint32{}
	names := slices.Sorted(maps.Keys(rights))
	for _, receives := range []bool{true, false} {
		for _, name := range names {
			r := rights[name]
			if r.receive != receives {
				continue
			}
			q := r.port
			for ; r.sends > 0; r.sends-- {
				release(q)
			}
			if r.receive {
				destroy(q)
			} else if r.once {
				notify(q, notifySendOnce, nil)
			}
			// ipc_right_terminate cancels a pending request and sends
			// PORT_DELETED with the name in the exiting task's space.
			r.notifyDeleted(name)
		}
	}
}

// ---- traps ----

func machPortAllocate(p *Process, a []uint64) int64 {
	var name uint32
	switch a[1] {
	case rightReceive:
		name = p.newReceive().name
	case rightPortSet:
		q := p.newReceive()
		q.set, name = true, q.name
	default: // a dead name: a right to a port that is gone, held once
		name = p.newPort()
		p.names[name] = &right{port: &port{m: p.m, dead: true}, sends: 1}
	}
	p.write(a[2], le32(name))
	return 0
}

// machPortConstruct makes a port, with a send right too if asked, and keeps the context it is given.
func machPortConstruct(p *Process, a []uint64) int64 {
	const contextAsGuard, withLimit, tempOwner, importance, strict = 0x1, 0x2, 0x4, 0x8, 0x20 // MPO_…
	options := p.u32(a[1])
	limit := p.u32(a[1] + 4)
	if options&withLimit != 0 && limit > queueLimitMax {
		return kernInvalidValue
	}
	q := p.newReceive()
	q.context = a[2]
	q.guarded = options&contextAsGuard != 0
	q.strict = q.guarded && options&strict != 0
	if options&withLimit != 0 {
		q.limit, q.zeroLimit = limit, limit == 0
	}
	if options&importance != 0 {
		q.flags |= statusImportance
	}
	if options&tempOwner != 0 { // which receives importance too, as a Mac's status has it
		q.flags |= statusTempOwner | statusImportance
	}
	if options&insertSendRight != 0 {
		p.giveOut(p.takeIn(q.name, makeSend), p)
	}
	p.write(a[3], le32(q.name))
	return 0
}

// machPortGuard guards a port with a value, which is also its context: once, until it is
// unguarded with the same value.
func machPortGuard(p *Process, a []uint64) int64 {
	q := p.owned(uint32(a[1]))
	switch {
	case q == nil:
		return 0
	case q.guarded:
		return kernInvalidArg
	}
	q.context, q.guarded, q.strict = a[2], true, a[3] != 0
	return 0
}

// machPortUnguard takes the guard off a port, for whoever has its value. With another value a
// Mac's kernel ends the process (a guard exception), which is not implemented.
func machPortUnguard(p *Process, a []uint64) int64 {
	q := p.owned(uint32(a[1]))
	switch {
	case q == nil || !q.guarded:
		return 0
	case q.context != a[2]:
		p.unimplemented("unguarding a port with a value that is not its guard", a)
		return kernInvalidArg
	}
	q.context, q.guarded, q.strict = 0, false, false
	return 0
}

// machPortGetAttributes is mach_port_get_attributes(task, name, flavor, info, &count) of a
// receive right: its queue's limit (1), or its status (2).
func machPortGetAttributes(p *Process, a []uint64) int64 {
	const limits, status, statusCount = 1, 2, 10
	name := uint32(a[1])
	r := p.held(name, "mach_port_get_attributes")
	switch {
	case r == nil:
		return kernInvalidName
	case !r.receive || r.port.set:
		return kernInvalidRight
	}
	q, room := r.port, p.u32(a[4])
	var info []uint32
	switch a[2] {
	case limits:
		info = []uint32{q.queueLimit()}
	case status:
		flags := q.flags
		if q.guarded {
			flags |= statusGuarded
		}
		if q.strict {
			flags |= statusStrict
		}
		var set uint32
		if len(q.sets) > 0 {
			set = q.sets[0].name
		}
		flag := func(b bool) uint32 {
			if b {
				return 1
			}
			return 0
		}
		info = []uint32{set, q.seqno, q.made, q.queueLimit(), uint32(len(q.queue)), uint32(q.onces), flag(q.sends > 0), flag(q.pdrequest != nil), flag(q.noSenders != nil), flags}
	case 3, 4, 5, 7, 8, 9: // the sizes of its tables, its owner, importance, more of its status, its guard, its throttling
		p.unimplemented(fmt.Sprintf("mach_port_get_attributes flavor %d", a[2]), a)
		return kernInvalidArg
	default:
		return kernInvalidArg
	}
	if room < uint32(len(info)) {
		return kernFailure
	}
	p.write(a[3], le32(info...))
	p.write(a[4], le32(uint32(len(info))))
	return 0
}

// migPortSetAttributes is mach_port_set_attributes: set the queue limit, including zero.
// What else can be set of a port (its importance, its owner) changes nothing here.
func migPortSetAttributes(p *Process, body []byte) migReply {
	r := ioReader{data: body, at: 32}
	name, flavor, count := r.u32(), r.u32(), r.u32()
	limit := r.u32()
	if flavor != 1 { // MACH_PORT_LIMITS_INFO
		return migCode(0)
	}
	q := p.owned(name)
	switch {
	case r.failed || count < 1:
		return migCode(migBadArguments)
	case q == nil || q.set:
		return migCode(kernInvalidRight)
	case limit > queueLimitMax:
		return migCode(kernInvalidValue)
	}
	q.limit, q.zeroLimit = limit, limit == 0
	return migCode(0)
}

// portContextTarget resolves a Mach port name for mach_port_get_context / mach_port_set_context,
// matching XNU ipc_port_translate_receive and macOS 27.2.1 measurements:
// MACH_PORT_NULL (0) and MACH_PORT_DEAD (0xffffffff) -> KERN_INVALID_RIGHT (17);
// unknown or dead names -> KERN_INVALID_NAME (15); port sets or non-receive rights -> KERN_INVALID_RIGHT (17).
func (p *Process) portContextTarget(name uint32) (*port, uint32) {
	if name == 0 || name == portDead {
		return nil, kernInvalidRight
	}
	r := p.names[name]
	if r == nil || r.port.dead {
		return nil, kernInvalidName
	}
	if !r.receive || r.port.set {
		return nil, kernInvalidRight
	}
	return r.port, 0
}

func migPortGetContext(p *Process, body []byte) migReply {
	if len(body) < 36 {
		return migCode(migBadArguments)
	}
	q, code := p.portContextTarget(le.Uint32(body[32:]))
	if code != 0 {
		return migCode(code)
	}
	// XNU osfmk/ipc/mach_port.c returns 0 for strictly guarded ports so the guard is not revealed
	// (measured on macOS 27.2.1).
	if q.guarded && q.strict {
		return migData(le64(0))
	}
	return migData(le64(q.context))
}

// migPortSetContext is mach_port_set_context(task, name, context) (MIG 3229), as in XNU
// osfmk/ipc/mach_port.c and measured on macOS 27.2.1. Setting the context of a strictly guarded
// port raises a fatal guard exception on macOS and stops here as unimplemented.
func migPortSetContext(p *Process, body []byte) migReply {
	if len(body) < 44 {
		return migCode(migBadArguments)
	}
	q, code := p.portContextTarget(le.Uint32(body[32:]))
	if code != 0 {
		return migCode(code)
	}
	if q.guarded && q.strict {
		p.unimplemented("mach_port_set_context of a strictly guarded port, which raises a fatal guard exception", nil)
		return migCode(kernInvalidArg)
	}
	q.context = le.Uint64(body[36:])
	return migCode(0)
}

// machPortDestruct ends a receive right, and with it some of the send rights that share its name.
func machPortDestruct(p *Process, a []uint64) int64 {
	name := uint32(a[1])
	q := p.owned(name)
	if q == nil {
		// A name that is no more is refused as one, and one held other than to receive as the wrong
		// right (tests/kernel/mach/deadrefs.c).
		if p.names[name] == nil {
			return kernInvalidName
		}
		return kernInvalidRight
	}
	for delta := int32(a[2]); delta < 0; delta++ {
		p.releaseSend(name)
	}
	p.giveUp(q)
	return 0
}

// migPortDestroy is mach_port_destroy(task, name): every right the process has under a name is
// given up, and the name is nothing after (tests/kernel/mach/machports.c). Of a name that is nothing
// already, and of a port that is guarded, which a Mac's kernel ends the process for, it stops.
func migPortDestroy(p *Process, body []byte) migReply {
	name := le.Uint32(body[32:])
	r := p.names[name]
	if r == nil || r.port.guarded {
		p.unimplemented("mach_port_destroy of a name that is nothing, or of a guarded port", nil)
		return migCode(kernInvalidName)
	}
	if !p.dropOnce(name) {
		for r.sends > 0 {
			p.releaseSend(name)
		}
		if r.receive {
			p.giveUp(r.port)
		}
	}
	return migCode(0)
}

// machPortInsertRight is how the holder of a receive right makes itself a send right.
func machPortInsertRight(p *Process, a []uint64) int64 {
	p.giveOut(p.takeIn(uint32(a[2]), uint32(a[3])), p)
	return 0
}

// machPortModRefs adds or takes away references to one kind of right under a name.
func machPortModRefs(p *Process, a []uint64) int64 {
	name, delta := uint32(a[1]), int32(a[3])
	r := p.names[name]
	switch {
	case a[2] == rightSendOnce && delta < 0:
		p.dropOnce(name)
	case r == nil:
	case a[2] == rightReceive && delta < 0 && r.receive:
		p.giveUp(r.port)
	case a[2] == rightSend && delta > 0:
		r.sends += int(delta)
		r.port.sends += int(delta)
	case a[2] == rightSend, a[2] == rightDeadName && r.port.dead:
		// A dead name's holds are let go as rights to send are (tests/kernel/mach/deadrefs.c).
		for ; delta < 0; delta++ {
			p.releaseSend(name)
		}
	}
	return 0
}

// dropOnce ends a right to send once that was never used, which its port is told.
func (p *Process) dropOnce(name uint32) bool {
	r := p.names[name]
	if r == nil || !r.once {
		return false
	}
	delete(p.names, name)
	r.notifyDeleted(name)
	notify(r.port, notifySendOnce, nil)
	return true
}

// machPortDeallocate gives up one send right, or a right to send once.
func machPortDeallocate(p *Process, a []uint64) int64 {
	if name := uint32(a[1]); !p.dropOnce(name) {
		p.releaseSend(name)
	}
	return 0
}

// machPortRequestNotification registers a send-once right for a port event. The right to be
// told with is the request's, copied in before anything else is looked at: a request that fails
// destroys it, which its port is told (MACH_NOTIFY_SEND_ONCE), and hands nothing back. The
// event and the count are 32-bit, the rest of their registers not looked at, and the earlier
// request's right handed back to a null address is left in the space and the call fails
// (KERN_MEMORY_ERROR), as measured natively (macOS 27.3) of each. A right to be told with that
// is not one to send once, of a name or of none, is refused before anything
// (MACH_SEND_INVALID_DEST), which has libsystem ask the Mach routine (migPortRequestNotification);
// its disposition is 32-bit too.
func machPortRequestNotification(p *Process, a []uint64) int64 {
	name, id, sync := uint32(a[1]), uint32(a[2]), uint32(a[3])
	to, kr := p.notifyRight(uint32(a[4]), uint32(a[5]))
	if kr != 0 {
		return kr
	}
	var previous uint32
	if id == notifySendPossible || id == notifyDeadName {
		previous, kr = p.requestNameNotification(name, id, sync, to)
	} else {
		previous, kr = p.requestPortNotification(name, id, sync, to)
	}
	if kr != 0 {
		notify(to, notifySendOnce, nil)
		return kr
	}
	if !p.writes(a[6], le32(previous)) {
		return kernMemoryError
	}
	return 0
}

// requestPortNotification is a request of a receive right's no-senders or destruction.
func (p *Process) requestPortNotification(name, id, sync uint32, to *port) (uint32, int64) {
	r := p.names[name]
	switch {
	case name == 0 || name == portDead:
		return 0, kernInvalidArg
	case id != notifyNoSenders && id != notifyPortDestroyed, id == notifyPortDestroyed && sync != 0:
		return 0, kernInvalidValue
	case r == nil:
		return 0, kernInvalidName
	case !r.receive || r.port.set:
		return 0, kernInvalidRight
	}
	q := r.port
	if id == notifyPortDestroyed {
		switch {
		case q.pdrequest != nil:
			// limit(divergence): a second request of a port's destruction raises a guard exception (ipc_allow_register_pd_notification), which is not raised here
			return 0, kernFailure
		case to == q:
			// One to be told on the port itself would put its receive right in its own queue.
			p.unimplemented("mach_port_request_notification of a port's destruction to be told on the port itself, which was not measured", nil)
			return 0, kernFailure
		}
		q.pdrequest = to
		return 0, 0
	}
	// An earlier request's right is handed back, as measured.
	var previous uint32
	if q.noSenders != nil {
		previous = p.giveOut(carried{port: q.noSenders, disposition: moveSendOnce}, nil)
	}
	q.noSenders = to
	if to != nil && q.sends == 0 && q.made >= sync {
		release(q) // there are none already
	}
	return previous, 0
}

// migPortRequestNotification is mach_port_request_notification's Mach routine (3213), which
// libsystem asks when the trap refuses the right to be told with as no right to send once. The
// kernel's routine takes only a right to send once: a right made, copied or moved to send, or a
// receive right moved, is refused as of the wrong type (MIG_TYPE_ERROR) and given up with the
// message, and so is a null or dead name, which is no right to take in. One the sender does not
// have is refused at the send (MACH_SEND_INVALID_RIGHT), and nothing of it is taken: a send right
// copied or moved of a name with none (a receive right alone, or a set), and one made of a set
// or a dead name. As measured natively of each (macOS 27.2, tests/kernel/mach/notifyrights.c).
func migPortRequestNotification(p *Process, body []byte) migReply {
	if len(body) < 60 || p.asked.bits&bitsComplex == 0 || le.Uint32(body[24:]) != 1 || body[39] != 0 {
		return migReply{none: true}
	}
	name, disposition := le.Uint32(body[28:]), uint32(body[38])
	if disposition != makeSend && disposition != copySend && disposition != moveSend && disposition != moveReceive {
		return migReply{none: true}
	}
	if name == 0 || name == portDead {
		return migCode(migTypeError)
	}
	r := p.names[name]
	switch {
	case r == nil,
		(disposition == makeSend || disposition == moveReceive) && (!r.receive || r.port.set),
		(disposition == copySend || disposition == moveSend) && r.sends == 0:
		return migReply{refused: sendInvalidRight}
	}
	discard(machMessage{rights: []carried{p.takeIn(name, disposition)}})
	return migCode(migTypeError)
}

// machNewReceive is a new port with nothing asked of it: a reply port, or a timer's.
func machNewReceive(p *Process, a []uint64) int64 { return int64(p.newReceive().name) }

// machSpecialReplyPort is the one port a thread waits on for the answer to a synchronous message.
func machSpecialReplyPort(p *Process, a []uint64) int64 {
	if t := p.current; p.owned(t.reply) == nil { // none yet, or the one it had was destroyed
		t.reply = p.newReceive().name
	}
	return int64(p.current.reply)
}

// member is a port and a set of the process's, by their names; false if they are not that.
func (p *Process) member(name, setName uint32) (q, set *port, ok bool) {
	q, set = p.owned(name), p.owned(setName)
	return q, set, q != nil && !q.set && set != nil && set.set
}

// wakePortSet delivers queued messages on q to threads waiting on set, or wakes kevent waiters.
func (p *Process) wakePortSet(q, set *port) {
	for len(q.queue) > 0 {
		t := p.firstWaiter(waitPort, uint64(set.name))
		if t == nil {
			p.serveKevents()
			return
		}
		into := handler{fn: func(p *Process, _ []uint64) int64 { return p.hand(q, *t.receiving) }}
		t.wake() // a notification generated by hand can target the same set
		kr := p.call(into, nil, rcvInvalidData)
		t.answer = &result{x0: uint64(kr)}
		if kr != 0 {
			return
		}
	}
}

// machPortInsertMember puts a port in a set, beside the sets it is in already.
func machPortInsertMember(p *Process, a []uint64) int64 {
	q, set, ok := p.member(uint32(a[1]), uint32(a[2]))
	switch {
	case !ok:
		return kernInvalidArg
	case slices.Contains(q.sets, set):
		return kernAlreadyInSet
	}
	q.sets = append(q.sets, set)
	p.wakePortSet(q, set)
	q.waits()
	return 0
}

// machPortMoveMember puts a port in a set and takes it out of every other, or with no set out
// of them all.
func machPortMoveMember(p *Process, a []uint64) int64 {
	q, set, ok := p.member(uint32(a[1]), uint32(a[2]))
	switch {
	case a[2] == 0 && q != nil && !q.set:
		q.leaves(q.sets...)
		q.sets = nil
	case !ok:
		return kernInvalidArg
	default:
		q.leaves(q.sets...) // the set it goes to among them: it joins anew, at the back
		q.sets = []*port{set}
		p.wakePortSet(q, set)
		q.waits()
	}
	return 0
}

// machPortExtractMember takes a port out of a set it is in.
func machPortExtractMember(p *Process, a []uint64) int64 {
	q, set, ok := p.member(uint32(a[1]), uint32(a[2]))
	switch {
	case !ok:
		return kernInvalidArg
	case !slices.Contains(q.sets, set):
		return kernNotInSet
	}
	q.sets = slices.DeleteFunc(q.sets, func(s *port) bool { return s == set })
	q.leaves(set)
	return 0
}

// ---- timers that send a message when they are due (mk_timer), which is how a run loop sleeps ----

func machTimerDestroy(p *Process, a []uint64) int64 {
	destroy(p.owned(uint32(a[0])))
	return 0
}

func (p *Process) armTimer(name uint32, ticks uint64) int64 {
	q := p.owned(name)
	if q == nil {
		return kernInvalidArg
	}
	q.due = p.m.clock.tickTime(ticks)
	p.armedTimer(q)
	return 0
}

// armedTimer notes that q, a timer whose receive right p holds, is armed.
func (p *Process) armedTimer(q *port) {
	if p.armed == nil {
		p.armed = map[*port]struct{}{}
	}
	p.armed[q] = struct{}{}
}

func machTimerArm(p *Process, a []uint64) int64       { return p.armTimer(uint32(a[0]), a[1]) }
func machTimerArmLeeway(p *Process, a []uint64) int64 { return p.armTimer(uint32(a[0]), a[2]) }

func machTimerCancel(p *Process, a []uint64) int64 {
	q := p.owned(uint32(a[0]))
	if q == nil {
		return kernInvalidArg
	}
	q.due = time.Time{}
	delete(p.armed, q)
	if a[1] != 0 {
		p.write(a[1], le64(0))
	}
	return 0
}

// fireTimers sends the message of every timer that is due, and reports when the next one is.
func (p *Process) fireTimers(now time.Time, still bool) (next time.Time) {
	var due []*port
	if !still { // the timers it has are found again: it may have made, set, stopped or given away some
		p.timerPorts = p.timerPorts[:0]
		for q := range p.armed { // every port it holds the receive right of that is armed is among them
			if q.due.IsZero() || q.owner != p {
				delete(p.armed, q)
				continue
			}
			if r := p.names[p.named[q]]; r != nil && r.receive && r.port == q {
				p.timerPorts = append(p.timerPorts, q)
			}
		}
	}
	for _, q := range p.timerPorts {
		switch {
		case q.due.IsZero() || q.owner != p:
		case !q.due.After(now):
			due = append(due, q)
		default:
			next = earlier(next, q.due)
		}
	}
	// Those due together send in the order of their names, the same every time.
	slices.SortFunc(due, func(a, b *port) int { return cmp.Or(a.due.Compare(b.due), cmp.Compare(p.named[a], p.named[b])) })
	for _, q := range due {
		q.due = time.Time{}
		delete(p.armed, q)
		enqueue(q, moveSend<<8, 0, make([]byte, 24), 0)
	}
	return next
}

// ---- sending ----

// arriving is how the right a sender names in a message is named to its receiver.
func arriving(disposition uint32) uint32 {
	switch disposition {
	case copySend, makeSend:
		return moveSend
	case makeSendOnce:
		return moveSendOnce
	}
	return disposition
}

// portDescriptor is a port right as a message carries it out of line.
func portDescriptor(name uint32, disposition byte) []byte {
	return append(le32(name, 0), 0, 0, disposition, 0)
}

// memoryDescriptor is memory as a message carries it out of line: where it is, which the receiver
// is told as it gets it, that it is a copy, and its size.
func memoryDescriptor(size int) []byte {
	return append(append(le64(0), 0, 1, 0, 1), le32(uint32(size))...)
}

// descriptors calls visit with the place and kind of each descriptor of a complex message: a port
// (0), memory (1), an array of ports (2) or a guarded port (3). It returns where the body after
// them starts; false for a message that ends before they do, or has one of another kind.
func descriptors(raw []byte, visit func(at int, kind byte)) (int, bool) {
	if len(raw) < 28 {
		return 0, false
	}
	at := 28
	for range le.Uint32(raw[24:]) {
		if len(raw) < at+12 {
			return 0, false
		}
		kind, size := raw[at+11], 16
		if kind == 0 {
			size = 12
		}
		if kind > 3 || len(raw) < at+size {
			return 0, false
		}
		visit(at, kind)
		at += size
	}
	return at, true
}

// outgoing turns a message as it was sent into what waits in the queue: the header turned around,
// and the rights and the memory it names taken from the sender, to be given to whoever receives
// it. False for a message that is not what its header says.
func (p *Process) outgoing(m message, out []byte) (machMessage, bool) {
	bits := m.bits&bitsComplex | arriving(m.bits>>8&0x1F) | arriving(m.bits&0x1F)<<8
	if m.local == 0 {
		bits &^= 0x1F
	}
	copy(out, header(bits, uint32(len(out)), 0, m.id))
	sent := machMessage{data: out, sender: p.pid, version: p.version, from: p}
	copy(sent.audit[:], p.tokenOf(p))
	if m.bits&bitsComplex != 0 {
		if _, ok := descriptors(out, func(int, byte) {}); !ok {
			return sent, false // before anything is taken from the sender
		}
	}
	sent.reply = p.takeIn(m.local, m.bits>>8&0x1F)
	if m.bits&bitsComplex == 0 {
		return sent, true
	}
	// right takes the right whose name is at a place in the message, or in memory sent beside it.
	right := func(name uint32, disposition byte, at, in int) {
		c := p.takeIn(name, uint32(disposition))
		c.at, c.in = at, in
		sent.rights = append(sent.rights, c)
	}
	descriptors(out, func(at int, kind byte) {
		switch kind {
		case 0:
			right(le.Uint32(out[at:]), out[at+10], at, -1)
		case 3:
			right(le.Uint32(out[at+12:]), out[at+10], at+12, -1)
		default:
			addr, n := le.Uint64(out[at:]), uint64(le.Uint32(out[at+12:]))
			if kind == 2 {
				n *= 4 // names
			}
			if n > 0 {
				data := p.read(addr, n)
				for i := 0; kind == 2 && i < len(data); i += 4 {
					right(le.Uint32(data[i:]), out[at+10], i, len(sent.memory))
				}
				sent.memory = append(sent.memory, outOfLine{at, data})
				if out[at+8] != 0 { // the sender gives its own away
					p.unmap(addr&^(pageSize-1), align(addr+n, pageSize))
				}
			}
			le.PutUint64(out[at:], 0)
			// XNU deflates port arrays as virtual copies and sets
			// deallocate for virtual copies of either kind.
			if kind == 2 {
				out[at+9] = 1
			}
			out[at+8] = 0
			if out[at+9] == 1 {
				out[at+8] = 1
			}
		}
		if kind != 1 {
			out[at+10] = byte(arriving(uint32(out[at+10])))
		}
	})
	return sent, true
}

// post queues a message on a port, and hands it to a thread that is waiting for one there.
func post(q *port, m machMessage) {
	if q.dead {
		q.discardMessage(m)
		return
	}
	if len(q.queue) == 0 {
		q.filled = arrivalClock.Add(1)
	}
	q.queue = append(q.queue, m)
	q.enqueued++
	if q.owner != nil {
		q.owner.stir()
	}
	defer q.waits() // if no receive that was waiting takes it
	if q.onPost != nil {
		q.onPost()
	}
	owner := q.owner
	if owner == nil || owner.exited {
		return // it waits for whoever gets the port, or goes with it as its holder's rights end
	}
	for _, at := range append([]*port{q}, q.sets...) {
		if t := owner.firstWaiter(waitPort, uint64(at.name)); t != nil {
			// The room it gave may not be memory it has: that is its receive failing, not this send.
			into := handler{fn: func(p *Process, _ []uint64) int64 { return p.hand(q, *t.receiving) }}
			t.wake()
			t.answer = &result{x0: uint64(owner.call(into, nil, rcvInvalidData))}
			return
		}
	}
	if !owner.exited {
		owner.serveKevents()
	}
}

// portEnqueued returns the cumulative enqueued message count for a receive port or port set, used
// by user kqueue EVFILT_MACHPORT notes with EV_CLEAR.
func (p *Process) portEnqueued(target *port) uint64 {
	if !target.set {
		return target.enqueued
	}
	var sum uint64
	for _, r := range p.names {
		if r.receive && !r.port.set && slices.Contains(r.port.sets, target) {
			sum += r.port.enqueued
		}
	}
	return sum
}

// taken is a message leaving q's queue, received or lost: the next has the next number, and a
// right to send once that it was sent with is used up.
func (q *port) taken(m machMessage) {
	q.seqno++
	if m.once {
		q.onces--
	}
}

// ---- receiving ----

// trailerSize is how much the kernel adds after a message, by how much the receiver asked to be
// told: nothing, the sequence number, the sender's user and group, its audit token, the port's
// context, or everything.
func trailerSize(option uint64) int {
	sizes := [...]int{8, 12, 20, 52, 60, 64}
	if asked := option >> 24 & 0xF; asked < uint64(len(sizes)) {
		return sizes[asked]
	}
	return 68
}

// hand gives the first message of q to a receive of the process, if it has the room: the rights
// it carries get their names here, and the memory a place.
func (p *Process) hand(q *port, m message) int64 {
	next := q.queue[0]
	trailer := trailerSize(m.option)
	if uint64(len(next.data)+trailer) > m.rcvSize {
		if m.option&machRcvLarge == 0 {
			q.queue = q.queue[1:] // lost, as the kernel loses it
			q.taken(next)
			if next.moved {
				release(q)
			}
			discard(next)
			return rcvTooLarge
		}
		// Told how large it is, and from which port of a set, to come back for it.
		if m.rcvSize >= 24 {
			p.write(m.rcvMsg+4, le32(uint32(len(next.data))))
			if m.option&machRcvLargeIdentity != 0 {
				p.write(m.rcvMsg+12, le32(q.name))
			}
		}
		return rcvTooLarge
	}
	p.ensure(m.rcvMsg, uint64(len(next.data)+trailer)) // before anything is given that could not be taken back
	switch {
	case uint64(len(next.aux)) <= m.auxRcvSize && len(next.aux) > 0:
		p.ensure(m.auxRcv, uint64(len(next.aux)))
	case m.auxRcvSize >= 8:
		p.ensure(m.auxRcv, 8)
	}
	q.queue = q.queue[1:]
	seqno := q.seqno
	q.taken(next)
	if q.armedSend {
		q.notifySenders()
	}
	if next.moved {
		defer release(q)
	}
	data := append(make([]byte, 0, len(next.data)+trailer), next.data...)
	le.PutUint32(data[12:], q.name)
	if next.from != nil || next.reply.port != nil {
		le.PutUint32(data[8:], p.giveOut(next.reply, next.from))
	}
	p.copyoutBody(next, data)
	// The effective IDs in the audit token are also the security token.
	// Kernel notifications use XNU's KERNEL_SECURITY_TOKEN_VALUE (0, 1)
	// and KERNEL_AUDIT_TOKEN_VALUE (all zeroes).
	uid, gid := uint32(0), uint32(1)
	token := next.audit[:]
	if next.sender != 0 {
		if next.audit == [32]byte{} {
			// launchd replies and guest messages from older snapshots
			// carry only the sender and its PID version.
			uid, gid = 0, 0
			if next.from != nil {
				uid, gid = next.from.uid, next.from.gid
			}
			token = p.auditToken(uid, gid, next.sender, next.version, p.m.auditSessionOf(next.sender))
		}
		uid, gid = le.Uint32(token[4:]), le.Uint32(token[8:])
	}
	// The format (0) and size; a sequence number; the sender's user and group; its audit token;
	// the port's context; and nothing of the access checks the last words are for.
	tail := append(append(le32(0, uint32(trailer), seqno, uid, gid), token...), le64(q.context, 0)...)
	p.write(m.rcvMsg, append(data, tail[:trailer]...))
	switch {
	case uint64(len(next.aux)) <= m.auxRcvSize && len(next.aux) > 0:
		p.write(m.auxRcv, next.aux)
	case m.auxRcvSize >= 8:
		p.write(m.auxRcv, make([]byte, 8)) // its header, saying there is none
	}
	p.usage.events.Received++
	p.noteInts("  mach_msg id %d received from port %#x: %d bytes", uint64(le.Uint32(next.data[20:])), uint64(q.name), uint64(len(next.data)))
	return 0
}

// receive takes the next message of a port or set, waiting for one if the caller will.
func (p *Process) receive(m message) int64 {
	return p.receiveOn(p.current, m)
}

func (p *Process) receiveOn(t *thread, m message) int64 {
	q := p.owned(m.rcvName)
	if q == nil {
		return rcvInvalidName
	}
	if from := q.next(true); from != nil {
		return p.hand(from, m)
	}
	var deadline time.Time
	if m.option&machRcvTimeout != 0 {
		if m.timeout == 0 {
			return rcvTimedOut
		}
		deadline = p.m.clock.now().Add(time.Duration(m.timeout) * time.Millisecond)
	}
	p.noteInts("  mach_msg waits for a message on %#x", uint64(m.rcvName))
	t.receiving = &m
	p.waitOn(t, waitPort, uint64(m.rcvName), deadline, result{x0: rcvTimedOut})
	return 0
}

// ---- telling libdispatch that a port has a message (EVFILT_MACHPORT) ----

// watchKey names a kqueue's interest in a port or set, which is kept as the event that asked for
// it: disabled while that has EV_DISABLE.
type watchKey struct{ ident, udata uint64 }

func (p *Process) changeMachport(q *kqueue, c kevent) {
	key := watchKey{c.ident, c.udata}
	// A delete of a note whose event is in a thread's hands, or that was disabled, leaves it
	// until it is enabled (as measured, tests/kernel/io/kqdefer.c).
	if settledIn(q, q.ports, key, c, false) {
		return
	}
	w, ok := q.ports[key]
	switch {
	case c.flags&evAdd != 0:
		// One that is there and enabled keeps its place: xnu's knote_enqueue leaves a note that
		// is queued where it is.
		// limit(unmeasured): the place of a note that is added again or enabled while enabled is from xnu's source; and a port put in a watched set with a message already in it takes the place of when the message came, not of when it was put in.
		if c.armed = w.armed; !ok || w.flags&evDisable != 0 {
			c.armed = arrivalClock.Add(1)
		}
		q.ports[key] = c
		if c.flags&evDisable != 0 {
			q.takeReady(filterMachport, c.ident, c.udata, false)
		}
	case ok && c.flags&evEnable != 0:
		if w.flags&evDisable != 0 {
			w.armed = arrivalClock.Add(1)
		}
		w.flags &^= evDisable
		q.ports[key] = w
	case ok && c.flags&evDisable != 0:
		w.flags |= evDisable
		q.ports[key] = w
		q.takeReady(filterMachport, c.ident, c.udata, false)
	}
}

// arrivalClock orders what happens to ports and to the notes that watch them: a port is stamped
// when a message comes to it empty, and a note when it is added or enabled.
var arrivalClock atomic.Uint64

// arrivedBy is a stamp of the arrival clock restored from a snapshot, which the clock is moved
// past so that what happens after comes after it.
func arrivedBy(stamp uint64) uint64 {
	for {
		now := arrivalClock.Load()
		if now >= stamp || arrivalClock.CompareAndSwap(now, stamp) {
			return stamp
		}
	}
}

// watched makes an event of every port a kqueue watches that has a message nobody waits for
// directly. One that asked for the message itself is told it is too large for the room it gave,
// which is none, and comes for it with a receive: libdispatch's own path for a large message.
// They are told in the order their notes became active, as xnu's kqueue queues a note at its
// tail when it does (knote_enqueue): when a message came to the port, or, of a note that was
// disabled with one there, when the note was enabled; not by the ports' names. So a reply that
// came before a message on another port is heard first, as measured natively (macOS 27.3,
// tests/kernel/io/kqorder.c).
func (p *Process) watched(q *kqueue) {
	type ready struct {
		key    watchKey
		active uint64
		from   *port
	}
	var found []ready
	for key, w := range q.ports {
		target := p.owned(uint32(key.ident))
		if w.flags&evDisable != 0 || target == nil {
			continue
		}
		from := p.readable(target)
		if from == nil || q.queued(filterMachport, key.ident, key.udata, false) {
			continue // nothing to tell, or told already and not yet heard
		}
		found = append(found, ready{key, max(from.filled, w.armed), from})
	}
	slices.SortFunc(found, func(a, b ready) int {
		return cmp.Or(cmp.Compare(a.active, b.active), cmp.Compare(a.key.ident, b.key.ident), cmp.Compare(a.key.udata, b.key.udata))
	})
	for _, r := range found {
		key, from := r.key, r.from
		w := q.ports[key]
		event := w
		event.flags &^= evAdd | evEnable | evVanished // what was asked for, not what happened
		event.data, event.fflags = int64(from.name), 0
		if w.fflags&machRcvMsg != 0 {
			// Where the message would be is a page that is never written: the event only has to
			// say that there is one.
			if p.eventData == 0 {
				p.eventData, _ = p.alloc(pageSize, allocation{name: "kevent data"})
			}
			event.fflags, event.ext = rcvTooLarge, [4]uint64{p.eventData, uint64(len(from.queue[0].data))}
		}
		q.ready = append(q.ready, event)
		w.armed = arrivalClock.Add(1) // one that stays enabled is queued again, behind those after it
		if handedOut(&w) {
			q.ports[key] = w
		} else {
			delete(q.ports, key)
		}
	}
}

// copyoutBody installs the rights and mappings for either a receive or
// a failed send returned to its sender.
func (p *Process) copyoutBody(next machMessage, data []byte) {
	for _, c := range next.rights {
		if c.in < 0 {
			le.PutUint32(data[c.at:], p.giveOut(c, next.from))
		} else {
			le.PutUint32(next.memory[c.in].data[c.at:], p.giveOut(c, next.from))
		}
	}
	for _, memory := range next.memory {
		addr, _ := p.alloc(uint64(len(memory.data)), allocation{kind: fileRegion, data: memory.data, name: "out-of-line"})
		le.PutUint64(data[memory.at:], addr)
	}
}
