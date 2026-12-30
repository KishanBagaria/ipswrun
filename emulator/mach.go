package emulator

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

var machNames = map[int64]string{
	10: "vm_allocate", 11: "vm_purgable_control", 12: "vm_deallocate", 13: "task_dyld_process_info_notify_get", 14: "vm_protect",
	15: "vm_map", 16: "port_allocate", 18: "port_deallocate", 19: "port_mod_refs", 20: "port_move_member", 21: "port_insert_right",
	22: "port_insert_member", 23: "port_extract_member", 24: "port_construct", 25: "port_destruct", 26: "reply_port",
	27: "thread_self", 28: "task_self", 29: "host_self", 31: "mach_msg", 32: "mach_msg_overwrite", 33: "semaphore_signal",
	34: "semaphore_signal_all", 36: "semaphore_wait", 37: "semaphore_wait_signal", 38: "semaphore_timedwait", 40: "port_get_attributes", 41: "port_guard", 42: "port_unguard", 43: "generate_activity_id",
	44: "task_name_for_pid", 46: "pid_for_task", 47: "mach_msg2", 50: "thread_get_special_reply_port", 59: "swtch_pri", 60: "swtch", 61: "thread_switch",
	63: "vm_reclaim_update_kernel_accounting",
	70: "host_create_mach_voucher", 76: "port_type", 77: "port_request_notification", 88: "exclaves_ctl_trap", 89: "timebase_info", 90: "mach_wait_until",
	91: "mk_timer_create", 92: "mk_timer_destroy", 93: "mk_timer_arm", 94: "mk_timer_cancel", 95: "mk_timer_arm_leeway",
	100: "iokit_user_client_trap",
}

// Kernel and message return codes.
const (
	kernInvalidAddress    = 1
	kernProtFailure       = 2
	kernNoSpace           = 3
	kernInvalidArg        = 4
	kernFailure           = 5
	kernMemoryError       = 10
	kernAlreadyInSet      = 11
	kernNotInSet          = 12
	kernInvalidName       = 15
	kernInvalidRight      = 17
	kernInvalidValue      = 18
	kernInvalidCapability = 20
	kernTerminated        = 37
	kernNotSupported      = 46
	sendInvalidDest       = 0x10000003
	sendInterrupted       = 0x10000007
	sendTooSmall          = 0x10000008
	rcvTimedOut           = 0x10004003
	rcvInterrupted        = 0x10004005
	bootstrapPort         = 0x707
)

var machHandlers map[string]handler

func init() {
	machHandlers = map[string]handler{
		"task_self": {0, machTaskSelf}, "thread_self": {0, machThreadSelf}, "host_self": {0, machHostSelf},
		"reply_port": {0, machNewReceive}, "thread_get_special_reply_port": {0, machSpecialReplyPort},
		"vm_allocate": {4, machVMAllocate}, "vm_map": {6, machVMMap}, "vm_deallocate": {3, machVMDeallocate},
		"vm_protect": {5, machVMProtect}, "vm_purgable_control": {4, machPurgableControl},
		"port_allocate": {3, machPortAllocate}, "port_construct": {4, machPortConstruct}, "port_deallocate": {2, machPortDeallocate},
		"port_mod_refs": {4, machPortModRefs}, "port_insert_right": {4, machPortInsertRight}, "port_destruct": {4, machPortDestruct},
		"port_guard": {4, machPortGuard}, "port_unguard": {3, machPortUnguard}, "port_get_attributes": {5, machPortGetAttributes}, "port_insert_member": {3, machPortInsertMember},
		"port_move_member": {3, machPortMoveMember}, "port_extract_member": {3, machPortExtractMember}, "port_type": {3, machPortType},
		"port_request_notification":         {7, machPortRequestNotification},
		"task_dyld_process_info_notify_get": {2, constant(kernFailure)}, // nobody is watching
		"timebase_info":                     {1, machTimebaseInfo}, "mach_wait_until": {1, machWaitUntil}, "generate_activity_id": {3, machGenerateActivityID},
		"host_create_mach_voucher": {4, machVoucher}, "swtch_pri": {1, sysYield}, "swtch": {0, sysYield}, "thread_switch": {3, sysYield},
		"exclaves_ctl_trap": {8, machExclaves}, "mk_timer_create": {0, machNewReceive}, "mk_timer_destroy": {1, machTimerDestroy}, "mk_timer_arm": {2, machTimerArm},
		"mk_timer_arm_leeway": {4, machTimerArmLeeway}, "mk_timer_cancel": {2, machTimerCancel}, "semaphore_signal": {1, machSemaphoreSignal},
		"semaphore_signal_all": {1, machSemaphoreSignalAll}, "semaphore_wait": {1, machSemaphoreWait},
		"semaphore_timedwait": {3, machSemaphoreTimedwait}, "semaphore_wait_signal": {2, machSemaphoreWaitSignal}, "pid_for_task": {2, machPidForTask}, "task_name_for_pid": {3, machTaskNameForPid},
		"mach_msg": {7, machMsg}, "mach_msg_overwrite": {8, machMsgOverwrite}, "mach_msg2": {8, machMsg2},
		"vm_reclaim_update_kernel_accounting": {3, machReclaimAccounting},
		"iokit_user_client_trap":              {8, machIOKitUserClientTrap},
	}
}

func (p *Process) machTrap(n int64) {
	defer p.timeCall("mach", n, machNames)()
	p.usage.events.Mach++
	p.current.sleeping = false // distinguish a Mach semaphore wait from __semwait_signal
	name, ok := machNames[n]
	if !ok {
		name = strconv.FormatInt(n, 10)
	}
	args := p.args()
	h, ok := machHandlers[name]
	if !ok && p.unimplemented(fmt.Sprintf("mach trap %d %s", n, name), args) {
		p.setX(0, kernInvalidArg) // what the kernel's own table gives a trap it does not have
		return
	}
	r := p.call(h, args, 1)
	p.setX(0, uint64(r))
	p.noteTrap(name, args[:h.args], r)
}

func (p *Process) newPort() uint32 {
	p.nextPort += 0x100
	return p.nextPort
}

// vmMap reserves memory for what, placed as the VM_FLAGS of vm_allocate, vm_map and vm_remap ask;
// false when it cannot.
func (p *Process) vmMap(addr, size, mask, flags uint64, what allocation) (uint64, bool) {
	what.addr, what.mask, what.fixed, what.keepOther = addr, mask, flags&1 == 0, flags&0x4000 == 0
	return p.alloc(size, what)
}

// VM_FLAGS_OVERWRITE cannot replace a permanent entry. Without
// overwrite a fixed allocation simply finds the address occupied.
func vmMapError(addr, size, flags uint64) uint32 {
	if flags&0x4001 == 0x4000 && fixedInReservation(addr, size) {
		return kernProtFailure
	}
	return kernNoSpace
}

func (p *Process) vmAllocate(addrp, size, mask, flags uint64, prot uint32, name string) int64 {
	addr := p.u64(addrp)
	start, ok := p.vmMap(addr, size, mask, flags, allocation{name: name, deny: denied(prot)})
	if !ok {
		return int64(vmMapError(addr, size, flags))
	}
	if r := p.findRegion(start); r != nil { // of vm_allocate and of mach_vm_map of nothing alike, as measured (macOS 27.2)
		r.purgeable = flags&2 != 0
		if r.purgeable {
			p.m.vmObject(r)
		}
		r.tag = uint8(flags >> 24)
	}
	p.write(addrp, le64(start))
	return 0
}

func machVMAllocate(p *Process, a []uint64) int64 {
	return p.vmAllocate(a[1], a[2], 0, a[3], vmProtDefault, "vm_allocate")
}

// machVMMap is the mach_vm_map trap; memory of no size is refused, as measured on macOS 27.2.1.
func machVMMap(p *Process, a []uint64) int64 {
	if a[2] == 0 {
		return kernInvalidArg
	}
	return p.vmAllocate(a[1], a[2], a[3], a[4], uint32(a[5]&protAll), "vm_map")
}

const (
	vmProtDefault = 3    // VM_PROT_DEFAULT: read and write
	vmProtCopy    = 0x10 // VM_PROT_COPY: copy-on-write private copy when raising write protection
)

// machVMDeallocate gives memory back; none at all is given back with success, as measured on
// macOS 27.2.1.
func machVMDeallocate(p *Process, a []uint64) int64 {
	if a[2] == 0 {
		return 0
	}
	return sysMunmap(p, a[1:])
}

// vmProtect implements mach_vm_protect (both Mach trap 14 and MIG 4802) of whole pages. Setting
// the maximum protection lowers max_protection and clamps current protection; VM_PROT_COPY (0x10)
// creates a private copy-on-write copy of read-only memory (anonymous, shared, or mapped file)
// so it can be granted VM_PROT_WRITE without mutating the backing object, as measured on macOS 27.2.1.
func (p *Process) vmProtect(addr, size uint64, setMax bool, rawProt uint32) int64 {
	if size == 0 {
		return 0
	}
	base := addr & tbiMask
	if base+size < base {
		return kernInvalidAddress
	}
	start := base &^ (pageSize - 1)
	end := align(base+size, pageSize)
	prot := rawProt & protAll
	wantCopy := rawProt&vmProtCopy != 0

	if wantCopy {
		for a := start; a < end; {
			r := p.findRegion(a)
			if r == nil {
				return kernInvalidAddress
			}
			// VM_PROT_COPY requires readable max_protection and only lifts the write restriction
			// (never execute); as measured on macOS 27.2.1.
			maxP := r.maxProt()
			if maxP&protRead == 0 || (prot&^protWrite)&^maxP != 0 {
				return kernProtFailure
			}
			a = r.end
		}
		p.split(start)
		p.split(end)
		for _, r := range p.overlaps(start, end) {
			if r.readOnly && prot&protWrite != 0 {
				if r.kind == sharedRegion {
					data := make([]byte, r.end-r.start)
					limit := uint64(len(r.shared.data))
					if mf := p.m.mappedOwner(r.shared); mf != nil {
						limit = mf.valid()
					}
					if r.off < limit {
						copy(data, r.shared.data[r.off:min(r.off+uint64(len(data)), limit)])
					}
					for a := r.start; a < r.end; a += pageSize {
						if p.isMapped(a) {
							p.uc.memUnmap(a, pageSize)
							p.removePage(a / pageSize)
						}
						delete(p.along, a/pageSize)
					}
					p.uc.forgetTranslations()
					r.shared.releaseBy(p)
					if r.inherits == 0 {
						r.inherits = inheritShare + 1 // preserve MAP_SHARED inheritance across VM_PROT_COPY, as measured
					}
					r.kind = fileRegion
					r.shared = nil
					r.data = data
					r.off = 0
					r.copied = false
					r.forked = false
				}
				r.readOnly = false
			}
			if setMax {
				newMax := r.maxProt() & prot
				r.setMaxProt(newMax)
				p.protect(r.start, r.end, newMax&r.prot())
			} else {
				p.protect(r.start, r.end, prot)
			}
		}
		return 0
	}

	switch p.forbidden(start, end, prot) {
	case 1:
		return kernInvalidAddress
	case 2:
		return kernProtFailure // KERN_PROTECTION_FAILURE: what was opened to read only is not made writable, as measured
	}
	if !setMax {
		p.protect(start, end, prot)
		return 0
	}
	p.split(start)
	p.split(end)
	for _, r := range p.overlaps(start, end) {
		r.noRead = r.noRead || prot&1 == 0
		r.readOnly = r.readOnly || prot&2 == 0
		r.noRun = r.noRun || prot&4 == 0
		p.protect(r.start, r.end, prot&r.prot())
	}
	return 0
}

func machVMProtect(p *Process, a []uint64) int64 {
	return p.vmProtect(a[1], a[2], a[3] != 0, uint32(a[4]))
}

func migVMProtect(p *Process, body []byte) migReply {
	if len(body) < 56 {
		return migCode(kernInvalidArg)
	}
	addr, size := le.Uint64(body[32:]), le.Uint64(body[40:])
	setMax, rawProt := le.Uint32(body[48:]) != 0, le.Uint32(body[52:])
	return migCode(uint32(p.vmProtect(addr, size, setMax, rawProt)))
}

// machPortType is mach_port_type(task, name, &type): what rights a name is, as a Mac's kernel
// says them (tests/kernel/mach/taskport.c). The bootstrap port is a right to send; a name that is
// nothing is no name; and a semaphore's is a right to send too (tests/kernel/mach/portnames.c).
func machPortType(p *Process, a []uint64) int64 {
	name := uint32(a[1])
	is := uint32(portSend)
	switch r := p.names[name]; {
	case r != nil:
		is = r.kind() &^ (portSPRequest | portSPDelayed)
	case name == bootstrapPort, p.isSemaphore(name): // a semaphore's name is a right to send, as measured
	default:
		return kernInvalidName
	}
	p.write(a[2], le32(is))
	return 0
}

// migPortNames is mach_port_names(task, &names, &how many, &kinds, &how many): every name the
// task has for a right, in the order of their places in its table, and what kind each is, in
// memory the caller is given (tests/kernel/mach/portnames.c, the same natively). Which names a
// process has here is not what the same program has on a Mac, whose libraries and kernel give
// it others besides.
func migPortNames(p *Process, body []byte) migReply {
	held := p.portNameTypes()
	all := slices.Sorted(maps.Keys(held))
	slices.SortStableFunc(all, func(a, b uint32) int { return cmp.Compare(a>>8, b>>8) })
	var names, kinds []byte
	for _, name := range all {
		names, kinds = append(names, le32(name)...), append(kinds, le32(held[name])...)
	}
	n := uint32(len(all))
	reply := migReply{complex: true, memory: []outOfLine{{at: 24 + 4, data: names}, {at: 24 + 4 + 16, data: kinds}}}
	reply.body = append(le32(2), memoryDescriptor(len(names))...)
	reply.body = append(reply.body, memoryDescriptor(len(kinds))...)
	reply.body = append(append(append(reply.body, ndr...), le32(n)...), le32(n)...)
	return reply
}

// The kinds of right a name is, as mach_port_type says them.
const portSend, portReceive, portSendOnce, portSet, portDeadName = 0x10000, 0x20000, 0x40000, 0x80000, 0x100000

func (r *right) kind() uint32 {
	kind := r.rightsType()
	if r.deadName != nil && !r.port.dead {
		kind |= portDNRequest | r.sendPossible
	}
	return kind
}

func (r *right) rightsType() uint32 {
	switch {
	case r.port.dead:
		return portDeadName
	case r.port.set:
		return portSet
	case r.once:
		return portSendOnce
	case r.receive && r.sends > 0:
		return portReceive | portSend
	case r.receive:
		return portReceive
	}
	return portSend
}

func machTimebaseInfo(p *Process, a []uint64) int64 {
	p.write(a[0], le32(125, 3))
	return 0
}

// machWaitUntil is mach_wait_until(deadline) (Mach trap 90), as in XNU osfmk/kern/clock.c and
// measured on macOS 27.2.1: deadline == 0 sleeps indefinitely until interrupted by a signal
// (returning KERN_ABORTED = 14); a non-zero deadline at or before now returns KERN_SUCCESS (0)
// immediately; a future deadline sleeps until reached (KERN_SUCCESS) or interrupted (KERN_ABORTED).
func machWaitUntil(p *Process, a []uint64) int64 {
	deadline := a[0]
	if deadline == 0 {
		p.wait(waitMachSleep, 0, time.Time{}, result{})
		return 0
	}
	nowTicks := p.m.clock.ticks()
	if deadline <= nowTicks {
		return 0
	}
	diff := deadline - nowTicks
	const maxDiffTicks = math.MaxInt64 / 125
	var due time.Time
	if diff <= maxDiffTicks {
		due = p.m.clock.now().Add(tickDuration(int64(diff)))
	}
	p.wait(waitMachSleep, 0, due, result{})
	return 0
}

func machGenerateActivityID(p *Process, a []uint64) int64 {
	p.write(a[2], le64(0x1000))
	return 0
}

// machPidForTask is pid_for_task(task, &pid): of the process's own task, by its port or by the
// one it may be read by. Of anything else it fails, and the pid is -1, as measured.
func machPidForTask(p *Process, a []uint64) int64 {
	name := uint32(a[0])
	if r := p.names[name]; r != nil { // a task named and no more says whose it is too, as does another's task by any of its ports, as measured
		if k, ok := r.port.object.(kernelPort); ok && (k.kind == kindTaskName || k.kind == kindTaskInspect || k.kind == kindTask && k.of != nil && k.of != p) && !k.of.exited {
			p.write(a[1], le32(k.of.pid))
			return 0
		}
	}
	if r := p.names[name]; !p.isTask(name) && (r == nil || p.taskRead == nil || r.port != p.taskRead) {
		p.write(a[1], le32(0xFFFFFFFF))
		return kernFailure
	}
	p.write(a[1], le32(p.pid))
	return 0
}

// machTaskNameForPid is task_name_for_pid(the caller's task, pid, &name): a right to send to a
// process's task that only names it, the same right each time, as the kernel's source has it
// (bsd/kern/kern_proc.c) and as measured on macOS 27.2.1: of the process itself, of another of
// the same user and of any for root; of no process, of one that has ended, of another user's,
// and when the first argument is no task of the caller's, it fails and the name is none.
// launchd, which is no process of the machine's, is refused a user as measured, and asked by
// root stops.
func machTaskNameForPid(p *Process, a []uint64) int64 {
	pid, out := uint32(a[1]), a[2]
	about := p.m.process(pid)
	switch {
	case !p.isTask(uint32(a[0])):
	case pid == launchdPID && p.uid == 0:
		p.unimplemented("task_name_for_pid of launchd, by root", a)
	case about != nil && (about == p || p.uid == 0 || about.uid == p.uid):
		p.write(out, le32(p.kernelRightTo(&about.taskName, kernelPort{kind: kindTaskName, of: about})))
		return 0
	}
	p.write(out, le32(0))
	return kernFailure
}

// message is one mach_msg call in the form all three traps reduce to.
type message struct {
	msg, option, sendSize, rcvSize, rcvMsg uint64
	rcvName                                uint32
	timeout                                uint32 // milliseconds
	inline                                 bool   // mach_msg2 passes the header fields in registers
	bits, remote, local, id                uint32
	// Of a message given as a vector: where the data beside it is sent from and received to.
	aux, auxSendSize, auxRcv, auxRcvSize uint64
}

func machMsg(p *Process, a []uint64) int64 {
	return p.doMsg(message{msg: a[0], option: a[1] & 0xFFFFFFFF, sendSize: a[2], rcvSize: a[3], rcvMsg: a[0], rcvName: uint32(a[4]), timeout: uint32(a[5])})
}

func machMsgOverwrite(p *Process, a []uint64) int64 {
	m := message{msg: a[0], option: a[1] & 0xFFFFFFFF, sendSize: a[2], rcvSize: a[3], rcvMsg: a[7], rcvName: uint32(a[4]), timeout: uint32(a[5])}
	if m.rcvMsg == 0 {
		m.rcvMsg = m.msg
	}
	return p.doMsg(m)
}

// machMsg2: x2 = msgh_bits | send_size<<32; x3 = remote | local<<32; x4 = voucher | id<<32;
// x5 = desc_count | rcv_name<<32; x6 = rcv_size | priority<<32; x7 = timeout
//
// With MACH64_MSG_VECTOR x0 is not the message but a vector of two (address to send from, address
// to receive to if not the same, and the size of each): the message, and data that travels beside
// it. The sizes in the registers are then how many of the two there are.
func machMsg2(p *Process, a []uint64) int64 {
	m := message{msg: a[0], option: a[1] & 0xFFFFFFFF, sendSize: a[2] >> 32, rcvSize: a[6] & 0xFFFFFFFF, rcvMsg: a[0],
		rcvName: uint32(a[5] >> 32), timeout: uint32(a[7]), inline: true, bits: uint32(a[2]), remote: uint32(a[3]), local: uint32(a[3] >> 32), id: uint32(a[4] >> 32)}
	if a[1]&msgVector != 0 {
		count := m.rcvSize
		if m.option&machSendMsg != 0 {
			count = m.sendSize
		}
		part := func(i uint64) (data, rcv, sendSize, rcvSize uint64) {
			v := p.read(a[0]+24*i, 24)
			data, rcv = le.Uint64(v), le.Uint64(v[8:])
			if rcv == 0 {
				rcv = data
			}
			return data, rcv, uint64(le.Uint32(v[16:])), uint64(le.Uint32(v[20:]))
		}
		m.msg, m.rcvMsg, m.sendSize, m.rcvSize = part(0)
		if count > 1 {
			m.aux, m.auxRcv, m.auxSendSize, m.auxRcvSize = part(1)
		}
	}
	return p.doMsg(m)
}

func header(bits, size, local, id uint32) []byte { return le32(bits, size, 0, local, 0, id) }

// doMsg sends, receives, or does one and then the other.
func (p *Process) doMsg(m message) int64 {
	if m.option&machSendMsg != 0 {
		if failed := p.send(m); failed != 0 {
			return failed
		}
		if p.current.sending != nil {
			return 0 // resumeSends completes the send before starting any receive
		}
		p.usage.events.Sent++
	}
	if m.option&machRcvMsg != 0 {
		return p.receive(m)
	}
	return 0
}

// send delivers a message: to the queue of a port, whichever process receives from it, or to the
// kernel, whose answer is queued on the reply port at once.
func (p *Process) send(m message) int64 {
	if m.sendSize < 24 || m.sendSize&3 != 0 {
		return sendTooSmall // no header, or not a whole number of words
	}
	body := p.read(m.msg, m.sendSize)
	if !m.inline {
		m.bits, m.remote, m.local, m.id = le.Uint32(body), le.Uint32(body[8:]), le.Uint32(body[12:]), le.Uint32(body[20:])
	}
	q := p.destination(m.remote, m.bits&0x1F)
	if q != nil && (q.object != nil || q.memory != nil) {
		// A port of the kernel's: it answers at once, and a request it does not know is one
		// nothing implements.
		p.asked = m
		var reply migReply
		var ok bool
		if q.memory != nil {
			switch m.id {
			case 4900:
				reply, ok = p.entryPurgeable(q.memory, body), true
			case 4903:
				reply, ok = p.entryCounts(q.memory, body), true
			case 4902:
				reply, ok = p.memoryOwnership(q.memory, body), true
			default:
				p.unknown[unknownMIG{m.id, m.remote, p.uc.reg(regLR)}]++
				p.unimplemented(fmt.Sprintf("Mach request %d to a memory entry", m.id), []uint64{uint64(m.remote), uint64(m.sendSize)})
				return sendInvalidDest
			}
		} else if m.id == 2878 || m.id == 2879 {
			reply, ok = p.registryBinWithoutBuffer(q.object, m.id, body)
		} else {
			reply, ok = q.object.request(p, m.id, body)
		}
		p.noteInts("  mach_msg id %d to the kernel's port %#x send %d rcv %d", uint64(m.id), uint64(m.remote), m.sendSize, m.rcvSize)
		if reply.refused != 0 {
			return reply.refused
		}
		if !ok || reply.none {
			// What the kernel is asked that is not answered here stops the run and names
			// itself, as a system call does: a Mac's kernel knows the request, and whatever was
			// answered instead would be made up. A survey goes on, with the message refused.
			p.unimplemented(fmt.Sprintf("Mach request %d to the kernel (a port of kind %T)", m.id, q.object), []uint64{uint64(m.remote), uint64(m.sendSize)})
			p.unknown[unknownMIG{m.id, m.remote, p.uc.reg(regLR)}]++
			return sendInvalidDest
		}
		if reply.later != nil {
			// A request with no port to answer on is never answered, and nothing waits.
			if c, id := p.takeIn(m.local, m.bits>>8&0x1F), m.id+100; c.port != nil {
				reply.later(func(r migReply) { answerRight(c, id, r, 0) })
			}
		} else {
			p.answer(m, m.id+100, reply, 0)
		}
		if m.bits&0x1F == moveSend {
			p.releaseSend(m.remote)
		}
		return 0
	}
	if _, _, ok := p.m.bootstrapOwner(q); ok {
		if !p.m.launchd(p, m, body) {
			return sendInvalidDest
		}
		if m.bits&0x1F == moveSend {
			p.releaseSend(m.remote)
		}
		return 0
	}
	if q != nil && q.dnssd != nil {
		return p.dnssdSend(q, m, body)
	}
	if q != nil {
		said := ""
		if p.traceActive("mach", "xpc", "launchd") { // what the message says, read before its rights are taken out of it
			ports, payload, ok := xpcBody(m.bits, body)
			if d, err := xpcDecode(payload, ports); ok && err == nil {
				said = ": " + d.String()
			} else { // not XPC: how it starts, as it is
				said = fmt.Sprintf(": %x", body[24:min(len(body), 24+64)])
			}
		}
		return p.queueMessage(q, m, body, p.read(m.aux, m.auxSendSize), said)
	}
	if m.remote == bootstrapPort && p.m.launchd(p, m, body) {
		return 0
	}
	if m.remote != bootstrapPort && !p.isSemaphore(m.remote) {
		// To a name that is no right to send: none at all, as a program sends when what it
		// looked up was not there, one never given, or one whose port is gone. A Mac's kernel
		// refuses each the same way, whatever the message is.
		p.note("  mach_msg id %d to %#x, which is no port", m.id, m.remote)
		return sendInvalidDest
	}
	// To launchd, which had no answer, or to a semaphore, which is no port here.
	p.note("  mach_msg id %d to port %#x send %d rcv %d (unhandled)", m.id, m.remote, m.sendSize, m.rcvSize)
	p.unknown[unknownMIG{m.id, m.remote, p.uc.reg(regLR)}]++ // symbolized only if the run fails
	return sendInvalidDest
}

func (p *Process) queueMessage(q *port, m message, body, aux []byte, said string) int64 {
	voucher := le.Uint32(body[16:])
	sent, ok := p.outgoing(m, body)
	if !ok {
		return sendTooSmall // shorter than what it says it carries
	}
	sent.aux = aux
	full := q.full(m.bits)
	r := p.names[m.remote]
	if full && m.option&machSendNotify != 0 && arriving(m.bits&31) != moveSendOnce && r != nil && r.sendPossible != 0 {
		r.armSend()
	}
	// The destination right travels with the message, including while
	// the sender waits. Only MOVE_SEND_ONCE was taken by destination.
	switch m.bits & 31 {
	case makeSendOnce:
		q.onces++
		sent.once = true
	case moveSendOnce:
		sent.once = true
	case copySend, makeSend:
		if m.bits&31 == makeSend {
			q.made++
		}
		q.sends++
		sent.moved = true
	case moveSend:
		if r != nil && r.sends > 0 {
			r.sends--
			p.forget(m.remote)
			sent.moved = true
		}
	}
	if full {
		// Preserve the original voucher name only for pseudo-copyout.
		le.PutUint32(sent.data[16:], voucher)
		return p.waitToSend(&pendingSend{port: q, call: m, sent: sent})
	}
	p.noteIntsThen("  mach_msg id %d to port %#x: %d bytes queued", said, uint64(m.id), uint64(m.remote), uint64(len(sent.data)))
	post(q, sent)
	return 0
}

// ---- MIG routines ----

type migReply struct {
	body    []byte
	complex bool        // it starts with descriptors
	memory  []outOfLine // what its memory descriptors hold, each by where in the message it is
	none    bool        // the request is in a form that is not answered here: it stops, as one with no routine does
	refused int64       // the message could not be sent at all, and why (a right it names is none it has)
	// later, where it is set, is the kernel's answer given when it comes: it is called with what
	// answers the request, once, and the sender's thread waits for that as it would on a Mac.
	later func(answer func(migReply))
}

var ndr = []byte{0, 0, 0, 0, 1, 0, 0, 0}

// migCode is a reply carrying only a return code.
func migCode(code uint32) migReply {
	return migReply{body: append(append([]byte{}, ndr...), le32(code)...)}
}

// migData is a successful reply with out-parameters.
func migData(out []byte) migReply { return migReply{body: append(migCode(0).body, out...)} }

// machVoucher (host_create_mach_voucher) gives out a right to a voucher, which answers nothing.
func machVoucher(p *Process, a []uint64) int64 {
	p.write(a[3], le32(p.kernelRight(kernelPort{kind: kindVoucher})))
	return 0
}

// migPort is a reply moving one port right.
func migPort(name uint32) migReply {
	return migReply{body: append(le32(1), portDescriptor(name, moveSend)...), complex: true}
}

// migMemory is a reply of memory out of line, which may be none, and data after it.
func migMemory(memory, data []byte) migReply {
	reply := migReply{body: append(append(append(le32(1), memoryDescriptor(len(memory))...), ndr...), data...), complex: true}
	if len(memory) > 0 {
		reply.memory = []outOfLine{{at: 24 + 4, data: memory}} // after the header and the count of descriptors
	}
	return reply
}

// migPortData is a reply of a port and data after it.
func migPortData(name uint32, data []byte) migReply {
	return migReply{body: append(append(migPort(name).body, ndr...), data...), complex: true}
}

// answer queues the reply to a message on the port its sender gave for one, if it gave one.
func (p *Process) answer(m message, id uint32, reply migReply, sender uint32) {
	c := p.takeIn(m.local, m.bits>>8&0x1F)
	to := c.port
	if to == nil {
		if m.local != 0 {
			p.note("  no port %#x to answer on", m.local)
		}
		return
	}
	answerRight(c, id, reply, sender)
}

func answerRight(c carried, id uint32, reply migReply, sender uint32) {
	to := c.port
	// It arrives through the right it was given to answer with, which that uses up: a right to
	// send once, as a rule.
	bits := c.disposition << 8
	if reply.complex {
		bits |= bitsComplex
	}
	var ver uint32
	if sender == launchdPID {
		ver = launchdLineage.version
	}
	post(to, machMessage{data: append(header(bits, uint32(24+len(reply.body)), 0, id), reply.body...), memory: reply.memory, sender: sender, version: ver,
		once: c.disposition == moveSendOnce, moved: c.disposition == moveSend})
}

var migRoutines map[uint32]func(p *Process, body []byte) migReply

func init() {
	ok := func(*Process, []byte) migReply { return migCode(0) }
	migRoutines = map[uint32]func(*Process, []byte) migReply{
		200:  migHostInfo,
		201:  migHostKernelVersion,
		202:  func(*Process, []byte) migReply { return migData(le64(pageSize)) }, // host_page_size
		204:  migHostProcessorInfo,
		205:  migHostGetIOMain,
		213:  migHostProcessorSetDefault,
		216:  migHostStatistics,
		217:  ok, // host_request_notification: of the calendar changing, which it does not
		219:  migHostStatistics64,
		225:  migHostSetDiagnosticFlag,
		206:  func(p *Process, _ []byte) migReply { return migPort(p.kernelSelf(&p.m.clocks, kindClock)) }, // host_get_clock_service: the one clock there is, whichever is asked for
		1000: migClockGetTime,
		3235: migPortSpaceBasicInfo,
		3403: migPortsRegister,
		3404: migPortsLookup,
		3402: migTaskThreads,
		3405: migTaskInfo,
		3420: migTaskPolicySet,
		3421: migTaskPolicyGet,
		3603: migThreadGetState,
		3604: migThreadSetState,
		3605: migThreadSuspend,
		3606: migThreadResume,
		3612: migThreadInfo,
		3613: migThreadSetExceptionPorts,
		3614: migThreadGetExceptionPorts,
		3615: migThreadSwapExceptionPorts,
		3616: migThreadPolicy,
		3617: migThreadPolicySet,
		3618: migThreadPolicyGet,
		3624: migThreadSetPolicy,
		3625: migThreadGetVoucher,
		3626: migThreadSetVoucher,
		3627: migThreadSwapVoucher,
		4000: migProcessorSetStatistics,
		4009: migProcessorSetInfo,
		3457: migTaskCreateIdentityToken,
		3458: func(*Process, []byte) migReply { return migCode(kernInvalidArg) }, // task_identity_token_get_task_port, asked of a task and not of a token: as measured
		3200: migPortNames,
		3205: migPortDestroy,
		3207: migPortGetRefs,
		3213: migPortRequestNotification,
		3218: migPortSetAttributes,
		3228: migPortGetContext,
		3229: migPortSetContext,
		3240: func(*Process, []byte) migReply { return migData(le64(0)) }, // mach_port_is_connection_for_service: it is, under no sandbox filter
		3409: migTaskGetSpecialPort,
		3410: migTaskSetSpecialPort,
		3413: migTaskSetExceptionPorts,
		3414: migTaskGetExceptionPorts,
		3415: migTaskSwapExceptionPorts,

		716200: migEventlinkCreate,

		3418: migSemaphoreCreate,
		3419: migSemaphoreDestroy,
		4802: migVMProtect,
		4804: migVMRead,
		4807: migVMCopy,
		4811: migVMMap,
		4815: migVMRegionRecurse,
		4816: migVMRegion,
		4817: migMakeMemoryEntry,
		4813: migVMRemap,
		4822: migReclaimAllocate, 4823: migReclaimFlush, 4826: migReclaimResize, 4828: migReclaimQuery, 4829: migVMReallocate, 4803: migVMInherit, 4820: migVMPageRangeQuery, // the ring for memory to be given back later (see reclaim.go)
		8000: migRestartableRegister, 8001: migRestartableSynchronize,
	}
}

// migTaskSetExceptionPorts is task_set_exception_ports (3413), migTaskGetExceptionPorts is
// task_get_exception_ports (3414), and migTaskSwapExceptionPorts is task_swap_exception_ports (3415).
func migTaskSetExceptionPorts(p *Process, body []byte) migReply {
	return p.setExceptionPorts(&p.excPorts, body)
}

func migTaskGetExceptionPorts(p *Process, body []byte) migReply {
	return p.getExceptionPorts(p.excPorts, body)
}

func migTaskSwapExceptionPorts(p *Process, body []byte) migReply {
	return p.swapExceptionPorts(&p.excPorts, body)
}

// migHostKernelVersion is host_kernel_version (Mach routine 201): returns the release's kernel
// version string from its kernelcache (identical to kern.version, as measured on macOS 27.2.1),
// encoded as MIG c_string[*:512] (offset=0, count=len+1, NUL-terminated and 4-byte padded).
func migHostKernelVersion(p *Process, _ []byte) migReply {
	ver, ok := p.m.kernelVersion()
	if !ok {
		return migReply{none: true}
	}
	if len(ver) >= maxVersion {
		ver = ver[:maxVersion-1]
	}
	raw := append([]byte(ver), 0)
	padded := append(raw, make([]byte, (4-len(raw)&3)&3)...)
	return migData(append(le32(0, uint32(len(raw))), padded...))
}

// migHostProcessorInfo is host_processor_info (Mach routine 204): returns per-CPU info for the
// machine's processors as an out-of-line array (XNU osfmk/kern/processor.c and
// measurements on macOS 27.2.1 and 27.3.1). CPU load is sampled at one instant.
func migHostProcessorInfo(p *Process, body []byte) migReply {
	if len(body) < 36 {
		return migReply{none: true}
	}
	ncpu := uint32(p.cpuCount())
	switch int32(le.Uint32(body[32:])) {
	case 1: // PROCESSOR_BASIC_INFO
		info := make([]byte, 0, int(ncpu)*20)
		for i := range ncpu {
			isMaster := uint32(0)
			if i == 0 {
				isMaster = 1
			}
			info = append(info, le32(cpuARM64, p.cpuSubtype(), 1, i, isMaster)...)
		}
		return migMemory(info, le32(ncpu, ncpu*5))
	case 2: // PROCESSOR_CPU_LOAD_INFO
		info := make([]byte, 0, int(ncpu)*16)
		for _, u := range p.m.processorTimes(p.m.clock.now()) {
			ticks := u.ticks()
			info = append(info, le32(ticks[:]...)...)
		}
		return migMemory(info, le32(ncpu, ncpu*4))
	case 3: // unprivileged access returns KERN_NO_ACCESS (measured on macOS 27.2.1)
		return migCode(kernNoAccess)
	case 0x10000001, 0x10000002, 0x10000003, 0x10000004: // PM regs / temperature / PROCESSOR_CPU_STAT / STAT64: not implemented
		return migReply{none: true}
	default:
		return migCode(kernFailure)
	}
}

// migHostProcessorSetDefault is processor_set_default (Mach routine 213): returns a send right to
// the host's unprivileged default processor set name port (processor_set_name_t).
func migHostProcessorSetDefault(p *Process, _ []byte) migReply {
	return migPort(p.kernelSelf(&p.m.pset, kindPsetName))
}

// migProcessorSetStatistics is processor_set_statistics (Mach routine 4000) on a
// processor_set_name_t port, as measured on macOS 27.2.1: PROCESSOR_SET_LOAD_INFO (4) returns
// {task_count, thread_count, load_average=0, mach_factor=1000} (KERN_FAILURE if count < 4); any
// other flavor returns KERN_INVALID_ARGUMENT.
func migProcessorSetStatistics(p *Process, body []byte) migReply {
	if len(body) < 40 {
		return migReply{none: true}
	}
	flavor, count := int32(le.Uint32(body[32:])), le.Uint32(body[36:])
	if flavor != 4 { // PROCESSOR_SET_LOAD_INFO
		return migCode(kernInvalidArg)
	}
	if count < 4 {
		return migCode(kernFailure)
	}
	var tasks, threads uint32
	for _, proc := range p.m.live() {
		tasks++
		for _, t := range proc.threads {
			if t.state != dead {
				threads++
			}
		}
	}
	return counted(le32(tasks, threads, 0, 1000))
}

// migProcessorSetInfo is processor_set_info (Mach routine 4009) on a processor_set_name_t port,
// as in XNU osfmk/kern/processor.c:1355-1455 and measured across all flavors on macOS 27.2.1.
func migProcessorSetInfo(p *Process, body []byte) migReply {
	if len(body) < 40 {
		return migReply{none: true}
	}
	flavor, count := int32(le.Uint32(body[32:])), le.Uint32(body[36:])
	var words []uint32
	switch flavor {
	case 3: // PROCESSOR_SET_ENABLED_POLICIES: POLICY_TIMESHARE | POLICY_RR | POLICY_FIFO
		words = []uint32{7}
	case 5: // PROCESSOR_SET_BASIC_INFO: processor_count, default_policy=POLICY_TIMESHARE(1)
		words = []uint32{uint32(p.cpuCount()), 1}
	case 10, 30: // PROCESSOR_SET_TIMESHARE_DEFAULT, PROCESSOR_SET_FIFO_DEFAULT: BASEPRI_DEFAULT(31)
		words = []uint32{31}
	case 11, 21, 31: // PROCESSOR_SET_TIMESHARE_LIMITS, RR_LIMITS, FIFO_LIMITS: MAXPRI_KERNEL(95)
		words = []uint32{95}
	case 20: // PROCESSOR_SET_RR_DEFAULT: base_priority=31, quantum=1
		words = []uint32{31, 1}
	default:
		return migCode(kernInvalidArg)
	}
	if count < uint32(len(words)) {
		return migCode(kernFailure)
	}
	return migPortData(p.kernelSelf(&p.m.host, kindHost), le32(append([]uint32{uint32(len(words))}, words...)...))
}

// validARM64ThreadStateFlavor matches VALID_THREAD_STATE_FLAVOR in XNU osfmk/mach/arm/thread_status.h
// (0 means no flavor when clearing or not requesting state).
func validARM64ThreadStateFlavor(flavor uint32) bool {
	switch flavor {
	case 0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 14, 15, 16, 17, 27:
		return true
	}
	return false
}

// supportedExcStateFlavor reports whether flavor can be serialized/deserialized in Mach exception
// state messages and thread_get_state/thread_set_state.
func supportedExcStateFlavor(flavor uint32) bool {
	switch flavor {
	case 0, threadStateNone, armThreadState64, armExceptionState64, armExceptionState64V2, armNeonState64:
		return true
	}
	return false
}

// validateSetExceptionPorts validates a {thread,task}_{set,swap}_exception_ports request per XNU
// set_exception_ports_validation (osfmk/kern/ipc_tt.c) and macOS 27.2.1 measurements.
func (p *Process) validateSetExceptionPorts(body []byte) (portName, how, kinds, behavior, flavor uint32, targetPort *port, fail *migReply) {
	if len(body) < 60 || (p.asked.bits|le.Uint32(body))&bitsComplex == 0 || le.Uint32(body[24:]) != 1 || body[28+11] != 0 {
		p.note("  set_exception_ports bad shape: len=%d bits=%#x/%#x desc=%d type=%d", len(body), p.asked.bits, le.Uint32(body), le.Uint32(body[24:]), body[28+11])
		return 0, 0, 0, 0, 0, nil, &migReply{none: true}
	}
	portName, how = le.Uint32(body[28:]), uint32(body[28+10])
	kinds, behavior, flavor = le.Uint32(body[48:]), le.Uint32(body[52:]), le.Uint32(body[56:])
	p.note("  set_exception_ports port=%#x how=%d mask=%#x behavior=%#x flavor=%d", portName, how, kinds, behavior, flavor)
	if kinds&^excMaskValid != 0 {
		r := migCode(kernInvalidArg)
		return 0, 0, 0, 0, 0, nil, &r
	}
	if portName != 0 && portName != portDead {
		baseBeh := behavior &^ (excCodes | excBacktracePreferred)
		if baseBeh < excDefault || baseBeh > excStateIdentityProtected {
			r := migCode(kernInvalidArg)
			return 0, 0, 0, 0, 0, nil, &r
		}
		r := p.names[portName]
		switch {
		case r == nil:
			res := migCode(kernInvalidRight)
			return 0, 0, 0, 0, 0, nil, &res
		case r.port.dead:
			// IP_VALID(IP_DEAD) is false in XNU: treated as clearing
		case r.port.object != nil:
			// Kernel ports (host/task/thread/clock/pset) are not valid exception ports (KERN_INVALID_RIGHT).
			res := migCode(kernInvalidRight)
			return 0, 0, 0, 0, 0, nil, &res
		default:
			targetPort = r.port
		}
	}
	if !validARM64ThreadStateFlavor(flavor) {
		r := migCode(kernInvalidArg)
		return 0, 0, 0, 0, 0, nil, &r
	}
	if ((behavior&^(excCodes|excBacktracePreferred)) == excIdentityProtected || behavior&excBacktracePreferred != 0) && behavior&excCodes == 0 {
		r := migCode(kernInvalidArg)
		return 0, 0, 0, 0, 0, nil, &r
	}
	if targetPort != nil {
		if kinds&^(excMaskFault|excMaskNonFault) != 0 {
			return 0, 0, 0, 0, 0, nil, &migReply{none: true}
		}
		if kinds&excMaskFault != 0 {
			baseBeh := behavior &^ (excCodes | excBacktracePreferred)
			if behavior&excBacktracePreferred != 0 {
				return 0, 0, 0, 0, 0, nil, &migReply{none: true}
			}
			if (baseBeh == excState || baseBeh == excStateIdentity || baseBeh == excStateIdentityProtected) && !supportedExcStateFlavor(flavor) {
				return 0, 0, 0, 0, 0, nil, &migReply{none: true}
			}
		}
	}
	return portName, how, kinds, behavior, flavor, targetPort, nil
}

// applyExceptionPorts updates *table for mask kinds with targetPort (or clears if targetPort == nil).
func (p *Process) applyExceptionPorts(table *map[int]excAction, portName, how, kinds, behavior, flavor uint32, targetPort *port) uint32 {
	if targetPort != nil {
		if how == 0 {
			how = copySend
		}
		c := p.takeIn(portName, how)
		if c.port == nil {
			return kernInvalidRight
		}
		targetPort = c.port
		// takeIn acquired 1 send ref; we will hold 1 ref per bit set and release the initial 1 after.
		if *table == nil {
			*table = map[int]excAction{}
		}
		for bit := 1; bit <= 13; bit++ {
			if kinds&(1<<bit) == 0 {
				continue
			}
			if old, ok := (*table)[bit]; ok && old.port != nil {
				release(old.port)
			}
			targetPort.sends++
			(*table)[bit] = excAction{port: targetPort, behavior: behavior, flavor: flavor}
		}
		release(targetPort)
		return 0
	}
	for bit := 1; bit <= 13; bit++ {
		if kinds&(1<<bit) == 0 {
			continue
		}
		if old, ok := (*table)[bit]; ok {
			if old.port != nil {
				release(old.port)
			}
			delete(*table, bit)
		}
	}
	return 0
}

// setExceptionPorts implements {thread,task}_set_exception_ports.
func (p *Process) setExceptionPorts(table *map[int]excAction, body []byte) migReply {
	portName, how, kinds, behavior, flavor, targetPort, fail := p.validateSetExceptionPorts(body)
	if fail != nil {
		return *fail
	}
	return migCode(p.applyExceptionPorts(table, portName, how, kinds, behavior, flavor, targetPort))
}

// packExceptionPorts encodes stored handlers matching mask into the 32-port complex MIG reply
// shared by {thread,task}_{get,swap}_exception_ports.
func (p *Process) packExceptionPorts(table map[int]excAction, mask uint32) migReply {
	type group struct {
		mask     uint32
		port     *port
		behavior uint32
		flavor   uint32
	}
	var groups []group
	for bit := 1; bit <= 13; bit++ {
		if mask&(1<<bit) == 0 {
			continue
		}
		a, ok := table[bit]
		if !ok || a.port == nil || a.port.dead {
			continue
		}
		merged := false
		for i := range groups {
			if groups[i].port == a.port && groups[i].behavior == a.behavior && groups[i].flavor == a.flavor {
				groups[i].mask |= 1 << bit
				merged = true
				break
			}
		}
		if !merged {
			groups = append(groups, group{mask: 1 << bit, port: a.port, behavior: a.behavior, flavor: a.flavor})
		}
	}
	out := make([]byte, 0, 4+32*12+8+4+12*len(groups))
	out = append(out, le32(32)...) // msgh_body.msgh_descriptor_count = 32
	for i := range 32 {
		if i < len(groups) {
			groups[i].port.sends++
			name := p.giveOut(carried{port: groups[i].port, disposition: moveSend}, nil)
			out = append(out, portDescriptor(name, moveSend)...)
		} else {
			out = append(out, make([]byte, 12)...)
		}
	}
	out = append(out, ndr...)
	out = append(out, le32(uint32(len(groups)))...)
	for _, g := range groups {
		out = append(out, le32(g.mask)...)
	}
	for _, g := range groups {
		out = append(out, le32(g.behavior)...)
	}
	for _, g := range groups {
		out = append(out, le32(g.flavor)...)
	}
	return migReply{body: out, complex: true}
}

// getExceptionPorts implements {thread,task}_get_exception_ports.
func (p *Process) getExceptionPorts(table map[int]excAction, body []byte) migReply {
	if len(body) < 36 {
		return migCode(kernInvalidArg)
	}
	mask := le.Uint32(body[32:])
	if mask&^excMaskValid != 0 {
		return migCode(kernInvalidArg)
	}
	return p.packExceptionPorts(table, mask)
}

// swapExceptionPorts implements {thread,task}_swap_exception_ports: validates, captures prior
// handlers matching mask, applies the new handler, and returns the prior handlers.
func (p *Process) swapExceptionPorts(table *map[int]excAction, body []byte) migReply {
	portName, how, kinds, behavior, flavor, targetPort, fail := p.validateSetExceptionPorts(body)
	if fail != nil {
		return *fail
	}
	// Verify takeIn will succeed before capturing/giving out old send rights.
	if targetPort != nil {
		r := p.names[portName]
		useHow := how
		if useHow == 0 {
			useHow = copySend
		}
		validRight := r != nil && (useHow == copySend && (r.sends > 0 || r.receive) ||
			useHow == moveSend && r.sends > 0 ||
			useHow == makeSend && r.receive)
		if !validRight {
			return migCode(kernInvalidRight)
		}
	}
	old := p.packExceptionPorts(*table, kinds)
	p.applyExceptionPorts(table, portName, how, kinds, behavior, flavor, targetPort)
	return old
}

func (p *Process) targetThread() *thread {
	if p.target != nil {
		return p.target
	}
	return p.current
}

// migThreadSetExceptionPorts is thread_set_exception_ports (Mach routine 3613).
func migThreadSetExceptionPorts(p *Process, body []byte) migReply {
	return p.setExceptionPorts(&p.targetThread().excPorts, body)
}

// migThreadGetExceptionPorts is thread_get_exception_ports (Mach routine 3614).
func migThreadGetExceptionPorts(p *Process, body []byte) migReply {
	return p.getExceptionPorts(p.targetThread().excPorts, body)
}

// migThreadSwapExceptionPorts is thread_swap_exception_ports (Mach routine 3615).
func migThreadSwapExceptionPorts(p *Process, body []byte) migReply {
	return p.swapExceptionPorts(&p.targetThread().excPorts, body)
}

// migThreadGetState is thread_get_state (Mach routine 3603), as measured on macOS 27.2.1.
func migThreadGetState(p *Process, body []byte) migReply {
	if len(body) < 40 {
		return migCode(kernInvalidArg)
	}
	flavor, room := le.Uint32(body[32:]), le.Uint32(body[36:])
	if flavor == 0 {
		// THREAD_STATE_FLAVOR_LIST returns the flavor list on XNU; not implemented here.
		return migReply{none: true}
	}
	if flavor == threadStateNone || !validARM64ThreadStateFlavor(flavor) {
		return migCode(kernInvalidArg)
	}
	state, ok := p.getThreadState(p.targetThread(), flavor)
	if !ok {
		return migReply{none: true}
	}
	if uint32(len(state)/4) > room {
		return migCode(kernInvalidArg)
	}
	return counted(state)
}

// migThreadSetState is thread_set_state (Mach routine 3604), as measured on macOS 27.2.1.
func migThreadSetState(p *Process, body []byte) migReply {
	if len(body) < 40 {
		return migCode(kernInvalidArg)
	}
	flavor, count := le.Uint32(body[32:]), le.Uint32(body[36:])
	if flavor == 0 || flavor == threadStateNone || !validARM64ThreadStateFlavor(flavor) {
		return migCode(kernInvalidArg)
	}
	if !supportedExcStateFlavor(flavor) {
		return migReply{none: true}
	}
	if uint64(len(body)) < 40+uint64(count)*4 {
		return migCode(kernInvalidArg)
	}
	if !p.setThreadState(p.targetThread(), flavor, body[40:40+uint64(count)*4]) {
		return migCode(kernInvalidArg)
	}
	return migCode(0)
}

// migThreadSuspend is thread_suspend (Mach routine 3605), matching XNU osfmk/kern/thread_act.c
// and native macOS 27.2.1 measurements: increments the thread's user_stop_count so it cannot be
// scheduled until balanced by thread_resume (including self-suspend).
func migThreadSuspend(p *Process, _ []byte) migReply {
	t := p.targetThread()
	if t == nil || t.state == dead {
		return migCode(kernTerminated)
	}
	if t.suspendCount >= math.MaxInt32 {
		return migCode(kernResourceShortage)
	}
	t.suspendCount++
	if t.of != nil {
		t.of.quiet = false
	}
	p.syncThread(t)
	p.note("  thread_suspend thread %d -> count %d", t.id, t.suspendCount)
	return migCode(0)
}

// migThreadResume is thread_resume (Mach routine 3606), matching XNU osfmk/kern/thread_act.c
// and native macOS 27.2.1 measurements: decrements user_stop_count, returning KERN_FAILURE when 0.
func migThreadResume(p *Process, _ []byte) migReply {
	t := p.targetThread()
	if t == nil || t.state == dead {
		return migCode(kernTerminated)
	}
	if t.suspendCount == 0 {
		return migCode(kernFailure)
	}
	t.suspendCount--
	if t.of != nil {
		t.of.quiet = false
	}
	p.note("  thread_resume thread %d -> count %d", t.id, t.suspendCount)
	if t.suspendCount == 0 && t.state == waiting {
		for _, s := range p.pending {
			if s.takes(t) && p.interrupt4(t, s.sig) {
				break
			}
		}
	}
	return migCode(0)
}

// migVMCopy is mach_vm_copy(task, from, size, to): so many bytes of the task's memory copied to
// another place in it, as measured (tests/kernel/memory/vmcopy.c). No bytes is no error, wherever from.
// Memory that is not there, or that may not be read where it is read from or written where it
// is written to, is KERN_INVALID_ADDRESS, and nothing is copied. Where the two overlap, what
// is copied is what was there before.
func migVMCopy(p *Process, body []byte) migReply {
	from, size, to := le.Uint64(body[32:]), le.Uint64(body[40:]), le.Uint64(body[48:])
	if size == 0 {
		return migCode(0)
	}
	if !p.may(from, size, 1) || !p.may(to, size, 2) { // VM_PROT_READ, VM_PROT_WRITE
		return migCode(kernInvalidAddress)
	}
	if !p.copyWithin(to, from, size) {
		p.write(to, p.read(from, size))
	}
	return migCode(0)
}

// migVMRead is mach_vm_read(task, address, size): so many bytes of the task's memory, given as
// memory of the message's own, as measured (tests/kernel/memory/vmread.c). No bytes is no error
// and no memory. Memory that is not there, or that may not be read, is KERN_INVALID_ADDRESS, and
// a size that is more than the count of the answer can say is KERN_INVALID_ARGUMENT.
func migVMRead(p *Process, body []byte) migReply {
	if len(body) < 48 {
		return migCode(migBadArguments)
	}
	from, size := le.Uint64(body[32:]), le.Uint64(body[40:])
	if size > math.MaxUint32 {
		return migCode(kernInvalidArg)
	}
	if size == 0 {
		return migMemory(nil, le32(0))
	}
	if !p.may(from, size, 1) { // VM_PROT_READ
		return migCode(kernInvalidAddress)
	}
	return migMemory(p.read(from, size), le32(uint32(size)))
}

// may is whether all of a stretch of memory is there and may be accessed so.
func (p *Process) may(start, size uint64, prot uint32) bool {
	end := start + size
	if end < start {
		return false
	}
	for _, r := range p.overlaps(start, end) { // in the order they are in
		if r.start > start || r.accessProt(start)&prot == 0 {
			return false
		}
		if r.kind == reservedRegion {
			// A data page is surrounded by inaccessible guards.
			return end <= start&^(pageSize-1)+pageSize
		}
		start = r.end
	}
	return start >= end
}

// How mach_make_memory_entry is asked for memory that is not the caller's own as it stands.
const (
	memLedgerTagged = 0x002000
	memPurgeable    = 0x040000
	memNamedCreate  = 0x020000 // new memory, of no address
	memCopy         = 0x200000 // a copy of the caller's, made now
	protIsMask      = 0x40     // VM_PROT_IS_MASK: as much of what is asked as the memory allows
)

// migMakeMemoryEntry (mach_make_memory_entry_64) names a stretch of memory with a port, by which
// it can be mapped again, here or in a process the port is sent to: how large data is passed
// along without copying it into a message. Unless a copy is asked for, the port names the
// caller's memory itself, and a mapping of it that is not a copy is the same memory.
// What is asked must be what the memory allows as it stands, its protection now and not the most
// it may be given: more is KERN_PROTECTION_FAILURE. Asked as a mask (VM_PROT_IS_MASK, as
// launchservicesd asks of the page it gives the window server to read), the entry is of as much
// of what was asked as the memory allows, and fails so only if that is nothing. The entry holds
// what it was made with, so mach_vm_map cannot go beyond it. As measured on macOS 27.2: of
// memory held to reading by its maximum or by its protection alone, asked for reading and
// writing, the failure, and with the mask an entry that maps for reading only; of memory that
// allows nothing, and of a mask of nothing, the failure; and asked for nothing, with no mask,
// an entry that maps for nothing.
func migMakeMemoryEntry(p *Process, body []byte) migReply {
	if len(body) < 68 {
		return migCode(kernInvalidArg)
	}
	size, offset, how := le.Uint64(body[48:]), le.Uint64(body[56:]), le.Uint32(body[64:])
	if size == 0 || align(size, pageSize) == 0 {
		return migCode(kernInvalidArg)
	}
	var start uint64
	if how&memNamedCreate != 0 {
		size = align(size, pageSize)
	} else {
		if offset+size < offset || align(offset+size, pageSize) == 0 {
			return migCode(kernInvalidArg)
		}
		start = offset &^ (pageSize - 1)
		size = align(offset+size, pageSize) - start
	}
	reqProt := how & protAll
	var entry *span
	switch {
	case how&(memNamedCreate|memCopy) == 0:
		srcNow := uint32(protAll)
		for at := start; at < start+size; {
			r := p.findRegion(at)
			if r == nil {
				p.note("  mach_make_memory_entry(%#x, %#x, %#x): no memory at %#x", offset, size, how, at)
				return migCode(kernInvalidArg)
			}
			srcNow &= r.prot()
			at = r.end
		}
		if how&protIsMask != 0 {
			if reqProt &= srcNow; reqProt == 0 {
				p.note("  mach_make_memory_entry(%#x, %#x, %#x): nothing of what was asked is allowed (%#x)", offset, size, how, srcNow)
				return migCode(kernProtFailure)
			}
		}
		if reqProt&^srcNow != 0 {
			p.note("  mach_make_memory_entry(%#x, %#x, %#x): more than the memory allows (%#x)", offset, size, how, srcNow)
			return migCode(kernProtFailure)
		}
		entry = p.share(start, size)
		if entry != nil {
			// Asked for nothing it is made, and maps for nothing (measured).
			entry.maxProt = reqProt
		}
	case how&memNamedCreate != 0:
		if how&memPurgeable != 0 && reqProt&protWrite == 0 {
			return migCode(kernInvalidArg)
		}
		if s := p.m.newShared(size); s != nil {
			s.owner = &memoryOwner{}
			if how&(memLedgerTagged|memPurgeable) != 0 {
				s.owner.task = p
				s.owner.purgeable = how&memPurgeable != 0
				if how&memLedgerTagged != 0 {
					s.owner.tag = ledgerDefault
				}
			}
			maxP := reqProt
			if maxP == 0 {
				maxP = protAll
			}
			entry = &span{s, 0, size, maxP}
		}
	default: // memCopy: copy-on-write snapshot; requires source to be readable, grants reqProt
		for at := start; at < start+size; {
			r := p.findRegion(at)
			if r == nil {
				return migCode(kernInvalidArg)
			}
			if r.prot()&protRead == 0 {
				return migCode(kernProtFailure)
			}
			at = r.end
		}
		if s := p.m.newShared(size); s != nil {
			p.readInto(s.data[:size], start)
			maxP := reqProt
			if maxP == 0 {
				maxP = protAll
			}
			entry = &span{s, 0, size, maxP}
		}
	}
	if entry == nil {
		p.note("  mach_make_memory_entry(%#x, %#x, %#x): memory that cannot be shared", offset, size, how)
		return migCode(kernInvalidArg)
	}
	entry.of.retain()
	name := p.sendRight(&port{m: p.m, memory: entry})
	p.note("  mach_make_memory_entry(%#x, %#x, %#x) = %#x", offset, size, how, name)
	return migPortData(name, le64(size))
}

func migVMMap(p *Process, body []byte) migReply { return p.vmMapInto(p, body) } // mach_vm_map

// vmMapInto is mach_vm_map asked by one process of a task, its own or another's by that task's
// port: the memory is the task's, and the entry of memory it is of is a name of the asker's
// (tests/kernel/mach/mapother.c, the same natively).
func (asker *Process) vmMapInto(p *Process, body []byte) migReply {
	if len(body) < 100 {
		return migCode(kernInvalidArg)
	}
	addr, size, mask, flags := le.Uint64(body[48:]), le.Uint64(body[56:]), le.Uint64(body[64:]), uint64(le.Uint32(body[72:]))
	if size == 0 || align(size, pageSize) == 0 || (flags&1 == 0 && (addr+size < addr || align(addr+size, pageSize) == 0)) {
		return migCode(kernInvalidArg)
	}
	curProt := le.Uint32(body[88:]) & protAll
	maxProt := le.Uint32(body[92:]) & protAll
	inherit := le.Uint32(body[96:])
	what := allocation{name: "vm_map"}
	if r := asker.names[le.Uint32(body[28:])]; r != nil && r.port.memory != nil {
		entry, from, copied := r.port.memory, le.Uint64(body[76:]), le.Uint32(body[84:]) != 0
		if from > entry.size || align(size, pageSize) > entry.size-from || !entry.of.window(entry.off+from, size) {
			asker.note("  mach_vm_map(%#x, %#x, flags %#x, prot %d/%d) of an entry of %#x from %#x: more than the entry has", addr, size, flags, curProt, maxProt, entry.size, from)
			return migCode(kernInvalidArg)
		}
		// A protection asked as a mask (VM_PROT_IS_MASK, as the window server maps the page
		// launchservicesd gives it) is as much of it as the entry allows; asked outright, more
		// than the entry allows is KERN_INVALID_RIGHT. Each of the two is its own: as measured
		// natively (macOS 27.2) of entries for reading, for reading and writing and for
		// nothing, each mapped with and without the mask in either.
		if le.Uint32(body[88:])&protIsMask != 0 {
			curProt &= entry.maxProt
		}
		if le.Uint32(body[92:])&protIsMask != 0 {
			maxProt &= entry.maxProt
		}
		if curProt&^entry.maxProt != 0 || maxProt&^entry.maxProt != 0 {
			asker.note("  mach_vm_map(%#x, %#x, flags %#x, prot %d/%d) of an entry: more than the entry allows (%d)", addr, size, flags, curProt, maxProt, entry.maxProt)
			return migCode(kernInvalidRight)
		}
		what = allocation{kind: sharedRegion, shared: entry.of, off: entry.off + from, name: "memory entry"}
		if copied {
			what = allocation{kind: fileRegion, data: slices.Clone(entry.of.data[what.off : what.off+align(size, pageSize)]), name: "memory entry"}
		}
	}
	// XNU vm_map_enter clamps cur_protection to max_protection (measured on macOS 27.2.1).
	curProt &= maxProt
	what.deny = denied(curProt)
	start, ok := p.vmMap(addr, size, mask, flags, what)
	if !ok {
		asker.note("  mach_vm_map(%#x, %#x, flags %#x, prot %d/%d): no room", addr, size, flags, curProt, maxProt)
		return migCode(vmMapError(addr, size, flags))
	}
	if mapped := p.findRegion(start); mapped != nil {
		mapped.setMaxProt(maxProt)
		// The tag is the mapping's to be known by, and memory of nothing that is asked to be let
		// be emptied (VM_FLAGS_PURGABLE) may be, as vm_allocate's: as measured (macOS 27.2).
		mapped.tag = uint8(flags >> 24)
		if mapped.shared != nil && mapped.shared.owner != nil {
			o := mapped.shared.owner
			mapped.purgeable, mapped.volatile, mapped.debugEmpty = o.purgeable, o.state, o.debug
		}
		if what.name == "vm_map" {
			mapped.purgeable = flags&2 != 0
			if mapped.purgeable {
				p.m.vmObject(mapped)
			}
		}
		if inherit <= inheritNone {
			mapped.inherits = uint8(inherit + 1)
		}
	}
	asker.note("  mach_vm_map(%#x, %#x, flags %#x, prot %d/%d) = %#x", addr, size, flags, curProt, maxProt, start)
	return migData(le64(start))
}

// migVMRemap (mach_vm_remap) gives the caller a second mapping of memory it has, preserving exact
// per-region current and maximum protections and inheritance as measured on macOS 27.2.1.
func migVMRemap(p *Process, body []byte) migReply {
	if len(body) < 92 {
		return migCode(kernInvalidArg)
	}
	addr, size, mask, flags := le.Uint64(body[48:]), le.Uint64(body[56:]), le.Uint64(body[64:]), uint64(le.Uint32(body[72:]))
	source, copied := le.Uint64(body[76:]), le.Uint32(body[84:]) != 0
	if size == 0 || align(size, pageSize) == 0 || source+size < source || align(source+size, pageSize) == 0 {
		return migCode(kernInvalidArg)
	}
	// The range is the pages from the one source is in, as many as size rounds up to, as of old;
	// those that source and size cover, with the address of source's byte in the new mapping
	// answered, when VM_FLAGS_RETURN_DATA_ADDR asks (xnu's vm_map_remap_sanitize, and measured on
	// macOS 27.2 of a page's worth from within a page: tests/kernel/memory/remapgrow.c).
	srcStart := source &^ (pageSize - 1)
	srcEnd, within := srcStart+align(size, pageSize), uint64(0)
	if flags&vmFlagsReturnDataAddr != 0 {
		srcEnd, within = align(source+size, pageSize), source-srcStart
	}
	length := srcEnd - srcStart
	r := p.findRegion(srcStart)
	if r == nil {
		p.note("  mach_vm_remap of %#x size %#x: not memory the process has", source, size)
		return migCode(kernInvalidArg)
	}
	// Compute exact current and maximum protections across the entire source range.
	curProt, maxProt := uint32(protAll), uint32(protAll)
	for at := srcStart; at < srcEnd; {
		sr := p.findRegion(at)
		if sr == nil {
			p.note("  mach_vm_remap: %#x is not memory the process has", at)
			return migCode(kernInvalidArg)
		}
		if sr.kind == reservedRegion {
			p.unimplemented("mach_vm_remap from a permanent VM reservation", []uint64{source, size})
			return migCode(kernInvalidArg)
		}
		curProt &= sr.prot()
		maxProt &= sr.maxProt()
		at = sr.end
	}
	// Sharing the source can replace its backing. Reject a permanent
	// destination before making any changes to the source.
	if flags&1 == 0 && fixedInReservation(addr, length) {
		return migCode(vmMapError(addr, length, flags))
	}
	what := allocation{name: "vm_remap:" + r.name, deny: denied(curProt)}
	var pieces []remapPiece // of memory that is shared, a piece of each mapping it spans
	if copied || r.kind == fileRegion || r.kind == cacheRegion {
		if r.end < srcEnd {
			p.note("  mach_vm_remap of %#x size %#x: a copy past the mapping %s", source, size, r.name)
			return migCode(kernInvalidArg)
		}
		what.kind, what.data = fileRegion, p.read(srcStart, length)
	} else if shared := p.share(srcStart, length); shared != nil {
		what.kind, what.shared, what.off = sharedRegion, shared.of, shared.off
	} else if pieces = p.remapPieces(srcStart, srcEnd); pieces == nil {
		p.note("  mach_vm_remap of %#x size %#x: memory that cannot be shared (%s, kind %d)", source, size, r.name, r.kind)
		return migCode(kernInvalidArg)
	}
	// The pieces are held while the new mapping is made, as the kernel holds the objects it
	// extracted: a mapping put over the range they are of (VM_FLAGS_OVERWRITE) takes away the
	// only mapping that held them before they are mapped in it.
	for _, piece := range pieces {
		defer piece.of.retain().release()
	}
	start, ok := p.vmMap(addr, length, mask, flags, what)
	if !ok {
		return migCode(vmMapError(addr, length, flags))
	}
	// Memory of more than one mapping, one shared and the next not (as AttributeGraph grows a
	// table it has remapped into the start of a larger one): each piece is the memory it was,
	// in the place it has in the new mapping, as the kernel shares each entry of the range.
	for _, piece := range pieces {
		if _, ok := p.vmMap(start+piece.at, piece.size, 0, 0x4000, allocation{name: what.name, deny: what.deny, kind: sharedRegion, shared: piece.of, off: piece.off}); !ok {
			stopf("mach_vm_remap: the piece at %#x of %#x could not be put in the mapping made for it", piece.at, start)
		}
	}
	if pieces != nil {
		what.kind = sharedRegion
	}
	p.note("  mach_vm_remap(%#x, %#x, prot %d/%d) = %#x (%s, kind %d, copy asked %v, shared %v)", source, size, curProt, maxProt, start, r.name, r.kind, copied, what.kind == sharedRegion)
	for _, second := range p.overlaps(start, start+length) {
		second.setMaxProt(maxProt)
		if inh := le.Uint32(body[88:]); inh <= inheritNone {
			second.inherits = uint8(inh + 1)
		}
		if what.kind == sharedRegion {
			second.copied = true
		}
	}
	if what.kind == sharedRegion {
		for _, first := range p.overlaps(srcStart, srcEnd) {
			first.copied = true // mach_vm_region says of both that they are shared: measured of System V shared memory
		}
	}
	return migData(append(le64(start+within), le32(curProt, maxProt)...))
}

// vmFlagsReturnDataAddr is VM_FLAGS_RETURN_DATA_ADDR: the address answered is that of the data
// asked for, within its page, and every page it is in is mapped.
const vmFlagsReturnDataAddr = 0x100000

// remapPiece is a stretch of a remapped range that is one mapping's: where it is in the range,
// and the shared memory it is.
type remapPiece struct {
	at, size uint64
	*span
}

// remapPieces shares the memory of a range of pages with no hole in it mapping by mapping, nil if
// a mapping of it cannot be (the shared cache's, looked for before any is made shared).
func (p *Process) remapPieces(start, end uint64) []remapPiece {
	for at := start; at < end; at = p.findRegion(at).end {
		if p.findRegion(at).kind == cacheRegion {
			return nil
		}
	}
	var pieces []remapPiece
	for at := start; at < end; {
		r := p.findRegion(at)
		stop := min(r.end, end)
		shared := p.share(at, stop-at)
		if shared == nil {
			return nil
		}
		pieces = append(pieces, remapPiece{at - start, stop - at, shared})
		at = stop
	}
	return pieces
}

// migClockGetTime is clock_get_time: the time of day (see wall).
//
// limit(divergence): host_get_clock_service gives the one clock port for SYSTEM_CLOCK and CALENDAR_CLOCK, and clock_get_time on it says the time of day, where a SYSTEM_CLOCK says the time since boot
func migClockGetTime(p *Process, _ []byte) migReply {
	now := p.m.clock.wall()
	return migData(le32(uint32(now.Unix()), uint32(now.Nanosecond())))
}

// counted is a MIG variable-length array of 32-bit words: its count, then the words.
func counted(info []byte) migReply { return migData(append(le32(uint32(len(info)/4)), info...)) }

// hostFlavor answers a host_info-shaped request, a flavor and how many words the caller has room
// for, with what info says for the flavor; nil from info is a flavor it does not know. A flavor
// that grew over the years has revisions, the word counts it has had, oldest first: the caller is
// given the newest it has room for, and KERN_FAILURE with room for none (xnu's host.c, and
// measured on macOS 27.2.1). One without revisions is cut to fit.
func hostFlavor(p *Process, body []byte, call string, info func(flavor int32) (out []byte, revisions []uint64)) migReply {
	flavor, count := int32(le.Uint32(body[32:])), uint64(le.Uint32(body[36:]))
	p.note("  %s flavor %d", call, flavor)
	out, revisions := info(flavor)
	if out == nil {
		return migCode(kernInvalidArg)
	}
	if revisions == nil {
		return counted(out[:min(count*4, uint64(len(out)))])
	}
	if len(revisions) == 2 && revisions[0] > 0 && revisions[1] == 0 {
		// Minimum word count only (HOST_VM_INFO64 on macOS 27.2.1 accepts any count >= 24,
		// returning min(count, len(out)/4) words).
		if count < revisions[0] {
			return migCode(kernFailure)
		}
		return counted(out[:min(count*4, uint64(len(out)))])
	}
	if count < revisions[0] {
		return migCode(kernFailure)
	}
	words := revisions[0]
	for _, r := range revisions {
		if r <= count {
			words = r
		}
	}
	return counted(out[:words*4])
}

func migHostInfo(p *Process, body []byte) migReply {
	return hostFlavor(p, body, "host_info", func(flavor int32) ([]byte, []uint64) {
		switch flavor {
		case 1: // HOST_BASIC_INFO: max_cpus, avail_cpus, memory_size (low 32 bits), cpu_type, cpu_subtype, cpu_threadtype, physical_cpu, physical_cpu_max, logical_cpu, logical_cpu_max, max_mem
			ncpu := uint32(p.cpuCount())
			return append(le32(ncpu, ncpu, guestMemory&0xffffffff, cpuARM64, p.cpuSubtype(), 0, ncpu, ncpu, ncpu, ncpu), le64(guestMemory)...), nil
		case 5: // HOST_PRIORITY_INFO
			return le32(0, 31, 31, 31, 0, 31, 0, 127), nil
		}
		return nil, nil
	})
}

// The pages of guestMemory as host_statistics tells them: half free, as kern.memorystatus_level
// says, and of the rest, what is in use split between active, inactive and wired. They and the
// counters are the same on every run, so that a guest that prints them prints the same thing.
const (
	pagesFree     = guestMemory / pageSize / 2
	pagesActive   = guestMemory / pageSize / 4
	pagesInactive = guestMemory / pageSize / 8
	pagesWired    = guestMemory/pageSize - pagesFree - pagesActive - pagesInactive
)

// vmCounters is what the pager has done since boot, as vm_statistics has it: zero fills,
// reactivations, pageins, pageouts, faults, copy-on-write faults, lookups, hits and purges.
var vmCounters = []uint64{100000, 0, 2000, 0, 300000, 5000, 0, 0, 0}

// hostStatistics is what host_statistics (wide false) and host_statistics64 answer for a flavor,
// with the word counts the flavor has had, or nil for one they do not know. host_statistics64
// answers host_statistics's flavors too, and only it the 64-bit memory numbers.
func hostStatistics(p *Process, body []byte, wide bool) func(flavor int32) ([]byte, []uint64) {
	return func(flavor int32) ([]byte, []uint64) {
		pages := le32(pagesFree, pagesActive, pagesInactive, pagesWired)
		switch {
		case flavor == 1: // HOST_LOAD_INFO: load averages and Mach factors, in fixed point of 1000
			return le32(0, 0, 0, 1000, 1000, 1000), []uint64{6}
		case flavor == 2: // HOST_VM_INFO: the counters cut to 32 bits, and no purgeable or speculative pages
			for _, c := range vmCounters {
				pages = append(pages, le32(uint32(c))...)
			}
			return append(pages, le32(0, 0)...), []uint64{12, 14, 15}
		case flavor == 3: // HOST_CPU_LOAD_INFO: ticks spent in user, system, idle and nice
			var ticks [4]uint32
			if le.Uint32(body[36:]) >= 4 { // short requests don't consume a sample
				ticks = p.cpuLoad()
			}
			return le32(ticks[:]...), []uint64{4}
		case flavor == 4 && wide: // HOST_VM_INFO64 (rev0..rev6, 24..104 words on macOS 27.2.1)
			// limit(diverge): HOST_VM_INFO64 reuses macOS 27.2.1's 24..104 word count behavior across releases, and fields above word 38 other than active_internal_count/inactive_external_count/max_mem_count are zeroed.
			b := make([]byte, 104*4)
			head := append(pages, le64(vmCounters...)...)
			head = append(head, le32(0, 0)...)                             // purgeable, speculative
			head = append(head, le64(0, 0, 0, 0)...)                       // decompressions, compressions, swapins, swapouts
			head = append(head, le32(0, 0, pagesInactive, pagesActive)...) // compressor, throttled, file-backed and anonymous pages
			copy(b, head)
			le.PutUint64(b[312:], pagesActive)          // active_internal_count
			le.PutUint64(b[336:], pagesInactive)        // inactive_external_count
			le.PutUint64(b[392:], guestMemory/pageSize) // max_mem_count
			return b, []uint64{24, 0}
		}
		return nil, nil
	}
}

// migHostStatistics (host_statistics) and migHostStatistics64 (host_statistics64) are how vm_stat
// and top see memory and load.
func migHostStatistics(p *Process, body []byte) migReply {
	return hostFlavor(p, body, "host_statistics", hostStatistics(p, body, false))
}

func migHostStatistics64(p *Process, body []byte) migReply {
	return hostFlavor(p, body, "host_statistics64", hostStatistics(p, body, true))
}

// proc_calc_audit_token (XNU kern_prot.c) takes the audit user and
// session ID from the same record, independently of the effective UID.
// This is the token of one who really is whom it acts as.
func (p *Process) auditToken(uid, gid, pid, version, session uint32) []byte {
	return p.auditTokenIDs(uid, gid, uid, gid, pid, version, session)
}

// tokenOf is the audit token of a process: whom it acts as (the effective user and group), then
// whom it really is, apart (measured on macOS 27.3, tests/kernel/system/tokenids.c). A root
// daemon acting as a user (seteuid) is still really root in it, which coreservicesd lets ask
// for any user's FileID tree.
func (p *Process) tokenOf(of *Process) []byte {
	// The process's own, not what the thread now in a BSD call has taken on (settid).
	uid, gid, o := of.uid, of.gid, of.ownIDs()
	if of.itself != nil {
		uid, gid = of.itself.uid, of.itself.gid
	}
	return p.auditTokenIDs(uid, gid, o.ruid, o.rgid, of.pid, of.version, of.auditSessionOf())
}

func (p *Process) auditTokenIDs(uid, gid, ruid, rgid, pid, version, session uint32) []byte {
	var auid uint32
	if pid != 0 && (p.cache == nil || !p.cache.Platform.Embedded()) {
		auid = p.m.auditInfoOf(session).auid
	}
	return le32(auid, uid, gid, ruid, rgid, pid, session, version)
}

// auditSession is the audit session launchd and the system's daemons are in: the first number
// a Mac gives one, as measured on two. loginSession is the one the user logged in to, which
// the kernel numbers as it is made: on a Mac that depends on what was started before it
// (100002 on one just started, as measured), and here it is the next.
const auditSession, loginSession = 100000, 100002

// auditSessionOf is the number of the audit session a process is in.
func (p *Process) auditSessionOf() uint32 {
	if p.auditAsid != 0 {
		return p.auditAsid
	}
	if p.systemAudit {
		return auditSession
	}
	return p.m.userAuditSession()
}

func (m *Machine) userAuditSession() uint32 {
	if m.loginAudit != 0 {
		return m.loginAudit
	}
	return loginSession
}

// loggedInAt has the user's domain be of the audit session the login window is in as it moves
// to it: launchd starts the user's agents in that session. As measured in a virtual Mac (macOS
// 27.2, launchctl procinfo and launchctl print gui/501), loginwindow, the Finder, the Dock and
// the user's other agents are in one session, the domain's own. Launch Services keeps its
// applications and which is in front by that session, and the window server asks it of the
// login window's: in two sessions, no application of the user's is ever in front. What of the
// user's was started before the login stays in the session it was in.
func (m *Machine) loggedInAt(p *Process) {
	for _, q := range m.procs {
		if q.auditAsid == 0 && !q.systemAudit {
			q.auditAsid = loginSession
		}
	}
	m.loginAudit = p.auditSessionOf()
	if jobs := m.atLogin; len(jobs) > 0 {
		m.atLogin = nil
		m.load(func() ([]LoadedJob, error) { return jobs, nil })
	}
}

// auditSessionOf is the same by a process's number: the kernel's, launchd's and one that is
// gone are said to be in the system's, which of one that is gone is not known.
func (m *Machine) auditSessionOf(pid uint32) uint32 {
	if q := m.process(pid); q != nil {
		return q.auditSessionOf()
	}
	return auditSession
}

func migTaskInfo(p *Process, body []byte) migReply {
	if len(body) < 40 {
		return migCode(kernInvalidArg)
	}
	flavor := int32(le.Uint32(body[32:]))
	p.note("  task_info flavor %d", flavor)
	switch flavor {
	case 17: // TASK_DYLD_INFO
		return counted(append(le64(p.imageInfo[:]...), le32(1)...))
	case 15: // TASK_AUDIT_TOKEN
		return counted(p.tokenOf(p))
	case 10: // TASK_SCHED_TIMESHARE_INFO, of which a Mac's kernel gives one word: the task's priority, 31 less how nice it is (measured at 0 and at 5)
		if le.Uint32(body[36:]) < 1 {
			return migCode(kernInvalidArg)
		}
		return counted(le32(uint32(31 - p.nice)))
	case 2: // TASK_EVENTS_INFO
		if le.Uint32(body[36:]) < 8 {
			return migCode(kernInvalidArg)
		}
		return counted(p.eventInfo())
	case 7: // TASK_KERNELMEMORY_INFO
		if le.Uint32(body[36:]) < 8 {
			return migCode(kernInvalidArg)
		}
		private, shared := p.taskKernelMemory()
		return counted(le64(private, 0, shared, 0))
	case 21: // TASK_POWER_INFO
		room := le.Uint32(body[36:])
		if room < 12 {
			return migCode(kernInvalidArg)
		}
		// XNU leaves the count unchanged within the MIG reply array
		// (task.h). Wakeups include those by threads already gone.
		p.charge()
		out := make([]byte, 4*min(room, 94))
		w := p.usage.wakes
		copy(out, le64(durationTicks(p.charged[0]), durationTicks(p.charged[1]), w.Interrupt, w.Idle, w.Short, w.Medium))
		return counted(out)
	case 1, 3, 18, 20: // TASK_ABSOLUTETIME_INFO, TASK_THREAD_TIMES_INFO and TASK_BASIC_INFO_64_2, as ps asks, and MACH_TASK_BASIC_INFO
		// The memory it has mapped, and of it what it has touched, now and at the most; the time
		// its threads have used, as the user and in the kernel: those that have ended in the
		// basic records, and those that still run in the other, as a Mac's kernel was measured
		// to part them; a timesharing task, not suspended.
		const timeshare = 1 // POLICY_TIMESHARE
		var mapped uint64
		for _, r := range p.regions {
			mapped += r.end - r.start
		}
		p.charge()
		var running [2]time.Duration
		for _, t := range p.threads {
			if t.state != dead {
				running[0], running[1] = running[0]+t.user, running[1]+t.system
			}
		}
		ended := [2]time.Duration{p.charged[0] - running[0], p.charged[1] - running[1]} // the rest of what was used
		times := func(of [2]time.Duration) []byte { return append(timeValue(of[0]), timeValue(of[1])...) }
		resident := uint64(len(p.mapped)) * pageSize
		room := le.Uint32(body[36:]) // how many words the caller has room for
		switch {
		case flavor == 1 && room >= 8:
			return counted(le64(durationTicks(p.charged[0]), durationTicks(p.charged[1]), durationTicks(running[0]), durationTicks(running[1])))
		case flavor == 3 && room >= 4:
			return counted(times(running))
		case flavor == 18 && room >= 10:
			return counted(slices.Concat(le32(0), le64(mapped, resident), times(ended), le32(timeshare)))
		case flavor == 20 && room >= 12:
			return counted(slices.Concat(le64(mapped, resident, p.used().most), times(ended), le32(timeshare, 0)))
		}
		return migCode(kernInvalidArg)
	case 22, 23: // TASK_VM_INFO and TASK_VM_INFO_PURGEABLE (rev0..rev7, 36..93 words), as measured on macOS 27.2.1
		room := le.Uint32(body[36:])
		var words uint32
		switch {
		case room < 36:
			return migCode(kernInvalidArg)
		case room >= 93:
			words = 93 // TASK_VM_INFO_REV7_COUNT
		case room >= 89:
			words = 89 // TASK_VM_INFO_REV6_COUNT
		case room >= 87:
			words = 87 // TASK_VM_INFO_REV5_COUNT
		case room >= 86:
			words = 86 // TASK_VM_INFO_REV4_COUNT
		case room >= 84:
			words = 84 // TASK_VM_INFO_REV3_COUNT
		case room >= 42:
			words = 42 // TASK_VM_INFO_REV2_COUNT
		case room >= 38:
			words = 38 // TASK_VM_INFO_REV1_COUNT
		default:
			words = 36 // TASK_VM_INFO_REV0_COUNT
		}
		var mapped, minAddr, maxAddr uint64
		for i, r := range p.regions {
			mapped += r.end - r.start
			if i == 0 || r.start < minAddr {
				minAddr = r.start
			}
			if r.end > maxAddr {
				maxAddr = r.end
			}
		}
		resident := uint64(len(p.mapped)) * pageSize
		peak := max(p.used().most, resident)
		var out [93 * 4]byte
		le.PutUint64(out[0:], mapped)                     // virtual_size
		le.PutUint32(out[8:], uint32(len(p.regions)))     // region_count
		le.PutUint32(out[12:], pageSize)                  // page_size
		le.PutUint64(out[16:], resident)                  // resident_size
		le.PutUint64(out[24:], peak)                      // resident_size_peak
		le.PutUint64(out[48:], p.internalPages.balance()) // internal
		le.PutUint64(out[56:], p.internalPages.Peak)      // internal_peak
		le.PutUint64(out[64:], p.externalPages.balance()) // external
		le.PutUint64(out[72:], p.externalPages.Peak)      // external_peak
		le.PutUint64(out[80:], p.reusablePages.balance())
		le.PutUint64(out[88:], p.reusablePages.Peak)
		if flavor == 23 {
			p.purgeableInfo(out[96:120])
		}
		le.PutUint64(out[144:], p.footprint.Total.balance()) // phys_footprint (rev1)
		le.PutUint64(out[152:], minAddr)                     // min_address (rev2)
		le.PutUint64(out[160:], maxAddr)                     // max_address (rev2)
		le.PutUint64(out[168:], p.footprint.Total.Peak)      // ledger_phys_footprint_peak (rev3)
		p.footprint.putTags(out[:])
		return counted(out[:words*4])
	case 0, 8, 9, 14, 24: // no flavours of a Mac's, as measured, and nor is any from 36 on
		return migCode(kernInvalidArg)
	}
	if flavor >= 36 {
		return migCode(kernInvalidArg)
	}
	p.unimplemented(fmt.Sprintf("task_info flavor %d", flavor), nil)
	return migCode(kernInvalidArg)
}

// timeValue is a time_value_t: seconds and microseconds.
func timeValue(d time.Duration) []byte {
	return le32(uint32(d/time.Second), uint32(d%time.Second/time.Microsecond))
}

// migHostSetDiagnosticFlag is host_set_atm_diagnostic_flag, by which diagnosticd says what the
// system's programs are to log for it: a word every process reads in the commpage. As measured
// (macOS 27.2, and with the entitlement in a virtual machine, 26B123): a program without the
// entitlement for it is refused (KERN_NO_ACCESS); one with it, root or not, is answered 0, and
// the word is then what it gave, in every process.
func migHostSetDiagnosticFlag(p *Process, body []byte) migReply {
	const noAccess = 8
	if len(body) < 36 {
		return migCode(migBadArguments)
	}
	if !strings.Contains(p.entitlements, "<key>com.apple.private.set-atm-diagnostic-flag</key>") {
		return migCode(noAccess)
	}
	flag := le.Uint32(body[32:])
	p.m.diagnostic = &flag
	for _, each := range p.m.live() {
		each.uc.memWrite(commPage+commPageDiagnostic, le32(flag))
	}
	return migCode(0)
}
