package emulator

import "fmt"

// Kernel-to-userland Mach RPC and kernel VM copy KPIs for the EL0 kext host.

// The 27.2 SDK adds HOST_DISKIMAGESIOD_PORT after HOST_DOUBLEAGENTD_PORT.
// limit(diverge): Host special port lookup uses the current SDK range even on earlier releases.
const hostMaxSpecialPort = 36

// Kernel slots and launchd registrations are shared by MIG and kext callers.
func (m *Machine) hostSpecialPort(p *Process, which uint32) *port {
	switch which {
	case 1:
		return m.kernelPortAt(&m.host, kernelPort{kind: kindHost})
	case 2:
		return m.kernelPortAt(&m.hostPriv, kernelPort{kind: kindHostPriv})
	case 3:
		return m.ioMainPort()
	}
	if which <= 7 || which > hostMaxSpecialPort || m.cfg.HostSpecialPort == nil {
		return nil
	}
	name, err := away(m.clock, func() (string, error) { return m.cfg.HostSpecialPort(which) })
	if err != nil {
		stopf("resolving HostSpecialPort %d: %v", which, err)
	}
	if name == "" {
		return nil
	}
	if m.services[name] == nil {
		m.onDemand(name, false, false)
	}
	s := m.services[name]
	if s == nil {
		return nil
	}
	if s.port == nil {
		s.port = &port{m: m}
	}
	return s.port
}

// runUntilPortReply runs other processes on the machine's scheduler while caller is blocked inside
// a synchronous kext->userland Mach RPC, returning once a reply message arrives on replyPort.
func (m *Machine) runUntilPortReply(caller *Process, replyPort *port) (machMessage, bool) {
	if m.multiCore() {
		return m.mcWaitKextReply(caller, replyPort)
	}
	savedRunning := m.running
	wasStepping := m.stepping
	m.stepping = false
	var wasActive, wasKernel bool
	if caller != nil {
		caller.inKextRPC = true
		wasActive = !caller.usage.since.IsZero()
		wasKernel = caller.usage.kernel
		if wasActive {
			m.releaseCPU(0, caller.usage.stop(m.clock))
		}
	}
	replyPort.onPost = func() {
		if m.running != nil {
			m.running.yield = true
		}
	}
	defer func() {
		replyPort.onPost = nil
		if caller != nil {
			if wasActive {
				caller.usage.since, caller.usage.kernel = m.clock.now(), wasKernel
				m.dispatchCPU(0, caller, caller.current, caller.usage.since)
			}
			caller.inKextRPC = false
		}
		m.running = savedRunning
		m.stepping = wasStepping
	}()

	for len(replyPort.queue) == 0 && !replyPort.dead {
		if !m.schedule() {
			stopf("deadlock: waiting for kext Mach RPC reply")
		}
		if len(replyPort.queue) > 0 || replyPort.dead {
			break
		}
		p := m.running
		if t := p.current; t.leaving != nil && t.state == runnable {
			p.exitCode, p.exited = *t.leaving, true
		} else if !p.step() {
			// Settling deadline expired after the main guest exited; terminate cleanly.
			stopKind(StopTimeout, "settling expired while waiting for kext Mach RPC reply")
		}
		if p.exited {
			m.exitWith(p)
		}
	}
	if len(replyPort.queue) == 0 {
		return machMessage{}, false
	}
	msg := replyPort.queue[0]
	replyPort.queue = replyPort.queue[1:]
	replyPort.taken(msg)
	return msg, true
}

func (k *kextHost) installRPCKPITraps() error {
	requirePatch := func(name string, handler kextKPIHandler) error {
		if !k.patchSymbol(name, handler) {
			return fmt.Errorf("missing required RPC KPI symbol %s", name)
		}
		return nil
	}

	if err := requirePatch("_host_priv_self", kpiHostPrivSelf); err != nil {
		return err
	}
	if err := requirePatch("_host_get_special_port", kpiHostGetSpecialPort); err != nil {
		return err
	}
	if !k.isIOS {
		if err := requirePatch("_mach_msg_rpc_from_kernel_proper", kpiMachMsgRPCFromKernelProper); err != nil {
			return err
		}
	} else {
		k.patchAny([]string{"_mach_msg_rpc_from_kernel_proper"}, kpiMachMsgRPCFromKernelProper)
	}
	k.patchAny([]string{"_ipc_port_release_send"}, kpiIPCPortReleaseSend)
	k.patchAny([]string{"_mach_msg_send_from_kernel_proper"}, kpiMachMsgSendFromKernelProper)
	k.patchAny([]string{"_mach_msg_send_from_kernel_with_options"}, kpiMachMsgSendFromKernel)
	if b := k.symByName["_kernel_mach_msg_send_with_builder"]; b != 0 {
		if inner := k.tailBranchTarget(b, 8); inner != 0 {
			k.patchAddr(inner, "_kernel_mach_msg_send_with_builder_options", kpiKernelMachMsgSendWithBuilderOptions)
		}
	}
	if k.symByName["_mach_msg_send_from_kernel_with_options"] == 0 {
		// A kernel that keeps the call to itself has it where its data queue's notification,
		// which makes no other call, calls it (IODataQueue.cpp).
		if notify := k.symByName["__ZN11IODataQueue29sendDataAvailableNotificationEv"]; notify != 0 {
			if send := k.firstBL(notify, 24); send != 0 && k.symByAddr[send] == "" {
				k.patchAddr(send, "_mach_msg_send_from_kernel_with_options", kpiMachMsgSendFromKernel)
			}
		}
	}
	k.patchAny([]string{"_mach_msg_destroy_from_kernel_proper"}, kpiMachMsgDestroyFromKernelProper)

	k.patchAny([]string{"_vm_map_copyin"}, kpiVMMapCopyin)
	k.patchAny([]string{"_vm_map_copyout"}, kpiVMMapCopyout)
	k.patchAny([]string{"_vm_map_copy_discard"}, kpiVMMapCopyDiscard)
	k.patchAny([]string{"_vm_deallocate"}, kpiVMDeallocate)

	if addr, ok := k.symByName["_NDR_record"]; ok {
		k.write(addr, []byte{0, 0, 0, 0, 1, 0, 0, 0})
	}
	if addr, ok := k.symByName["_ipc_kernel_map"]; ok {
		if cur := k.u64(addr); cur == 0 {
			k.ipcKernelMapAddr = k.mallocZero(256)
			k.write(addr, le64(k.ipcKernelMapAddr))
		} else {
			k.ipcKernelMapAddr = cur
		}
	}
	return nil
}

func (k *kextHost) ipcPortFor(q *port) uint64 {
	if q == nil || q.dead {
		return 0
	}
	if addr, ok := k.portToIPC[q]; ok {
		return addr
	}
	// Synthetic ipc_port_t stubs are never freed/reused so stale pointers held by kexts
	// always resolve to a dead *port (-> MACH_SEND_INVALID_DEST) rather than aliasing a new port.
	addr := k.mallocZero(64)
	k.ipcPorts[addr] = q
	k.portToIPC[q] = addr
	return addr
}

func kpiHostPrivSelf(k *kextHost) {
	k.setX(0, kextHostPrivAddr)
}

func kpiHostGetSpecialPort(k *kextHost) {
	// host_get_special_port(host_priv_t host, int node, int which, ipc_port_t *port) -> kern_return_t
	// XNU osfmk/kern/host.c reserves HOST_SECURITY_PORT (0). Any host but none is the one host
	// there is: the kernel's own code passes its realhost where it inlines host_priv_self (as
	// OSKext::pingIOKitDaemon does), and a kext the host_priv_self it was given.
	host := k.x(0)
	which := int32(k.x(2))
	outPort := k.x(3)
	if host == 0 || which <= 0 || which > hostMaxSpecialPort {
		k.setX(0, kernInvalidArg)
		return
	}
	q := k.m.hostSpecialPort(k.caller, uint32(which))
	if outPort != 0 {
		k.write(outPort, le64(k.sendRightFor(q)))
	}
	k.setX(0, 0)
}

// sendRightFor is q as the kernel's ipc_port, with a send right to it that the kexts hold and
// give up with ipc_port_release_send; 0 for no port.
func (k *kextHost) sendRightFor(q *port) uint64 {
	ipc := k.ipcPortFor(q)
	if ipc != 0 {
		if k.ipcSends == nil {
			k.ipcSends = make(map[uint64]uint64)
		}
		k.ipcSends[ipc]++
		q.sends++
	}
	return ipc
}

// ipc_port_release_send drops a copied right, independently of any
// rights still held by user tasks. IP_NULL and IP_DEAD are ignored.
func kpiIPCPortReleaseSend(k *kextHost) {
	if ipc := k.x(0); ipc != 0 && ipc != ^uint64(0) {
		k.releaseSendRight(ipc)
	}
}

// releaseSendRight gives up a send right the kexts hold (sendRightFor); one they do not hold
// stops the run.
func (k *kextHost) releaseSendRight(ipc uint64) {
	if k.ipcSends[ipc] == 0 || k.ipcPorts[ipc] == nil {
		stopKind(StopUnimplemented, "kext ipc_port_release_send without a tracked send right\n%s", k.backtrace())
	}
	k.ipcSends[ipc]--
	if k.ipcSends[ipc] == 0 {
		delete(k.ipcSends, ipc)
	}
	release(k.ipcPorts[ipc])
}

func (k *kextHost) isKernelVMMap(vmMap uint64) bool {
	return vmMap == 0 || vmMap == kextTaskAddr || (k.ipcKernelMapAddr != 0 && vmMap == k.ipcKernelMapAddr)
}

func kpiVMMapCopyin(k *kextHost) {
	// vm_map_copyin(vm_map_t src_map, vm_map_address_t src_addr, vm_map_size_t len, boolean_t src_destroy, vm_map_copy_t *copy_result)
	srcMap, srcAddr, length, outPtr := k.x(0), k.x(1), k.x(2), k.x(4)
	if length > 64<<20 {
		k.setX(0, kernInvalidArg)
		return
	}
	var data []byte
	if length > 0 {
		if k.isKernelVMMap(srcMap) {
			data = k.read(srcAddr, length)
		} else if proc := k.procForTask(srcMap); proc != nil {
			var ok bool
			data, ok = guardedGuestRead(proc, srcAddr, length)
			if !ok {
				k.setX(0, kernInvalidAddress)
				return
			}
		} else {
			stopKind(StopUnimplemented, "kext vm_map_copyin: unrecognized vm_map_t %#x", srcMap)
		}
	}
	handle := k.mallocZero(32)
	k.vmCopies[handle] = append([]byte(nil), data...)
	if outPtr != 0 {
		k.write(outPtr, le64(handle))
	}
	k.setX(0, 0)
}

func kpiVMMapCopyout(k *kextHost) {
	// vm_map_copyout(vm_map_t dst_map, vm_map_address_t *dst_addr, vm_map_copy_t copy)
	dstMap, outAddr, handle := k.x(0), k.x(1), k.x(2)
	if !k.isKernelVMMap(dstMap) {
		stopKind(StopUnimplemented, "kext vm_map_copyout: non-kernel dst_map %#x", dstMap)
	}
	data, ok := k.vmCopies[handle]
	if !ok {
		k.setX(0, kernInvalidArg)
		return
	}
	delete(k.vmCopies, handle)
	k.free(handle)
	buf := k.malloc(uint64(max(len(data), 16)))
	if len(data) > 0 {
		k.write(buf, data)
	}
	if outAddr != 0 {
		k.write(outAddr, le64(buf))
	}
	k.setX(0, 0)
}

func kpiVMMapCopyDiscard(k *kextHost) {
	handle := k.x(0)
	if _, ok := k.vmCopies[handle]; ok {
		delete(k.vmCopies, handle)
		k.free(handle)
	}
	k.setX(0, 0)
}

func kpiVMDeallocate(k *kextHost) {
	dstMap, addr := k.x(0), k.x(1)
	if !k.isKernelVMMap(dstMap) {
		stopKind(StopUnimplemented, "kext vm_deallocate: non-kernel vm_map_t %#x", dstMap)
	}
	if addr != 0 {
		_, inCopies := k.vmCopies[addr]
		_, inAllocs := k.allocs[addr]
		if !inCopies && !inAllocs {
			stopKind(StopUnimplemented, "kext vm_deallocate: unknown address %#x", addr)
		}
		delete(k.vmCopies, addr)
		if inAllocs {
			k.free(addr)
		}
	}
	k.setX(0, 0)
}

func kpiMachMsgDestroyFromKernelProper(k *kextHost) {
	// mach_msg_destroy_from_kernel_proper(mach_msg_header_t *msg): release any OOL buffers /
	// vm_map_copy_t handles carried in descriptors of an unconsumed 32-byte kernel message.
	msgAddr := k.x(0)
	if msgAddr != 0 {
		hdr := k.read(msgAddr, 32)
		bits := le.Uint32(hdr[0:4])
		size := uint64(le.Uint32(hdr[4:8]))
		if bits&bitsComplex != 0 && size >= 36 && size <= 1<<20 {
			body := k.read(msgAddr+32, size-32)
			descCount := int(le.Uint32(body[0:4]))
			at := 4
			for range descCount {
				if at+16 > len(body) {
					break
				}
				if body[at+11] == 1 { // MACH_MSG_OOL_DESCRIPTOR
					ptr := le.Uint64(body[at : at+8])
					delete(k.vmCopies, ptr)
					if _, ok := k.allocs[ptr]; ok {
						k.free(ptr)
					}
				}
				at += 16
			}
		}
	}
	k.setX(0, 0)
}

func kpiMachMsgRPCFromKernelProper(k *kextHost) {
	// mach_msg_rpc_from_kernel_proper(mach_msg_header_t *msg, mach_msg_size_t send_size, mach_msg_size_t rcv_size) -> mach_msg_return_t
	const (
		sendInvalidDest = 0x10000003
		sendInvalidData = 0x10000002
	)
	msgAddr := k.x(0)
	sendSize := uint64(uint32(k.x(1)))
	rcvSize := uint64(uint32(k.x(2)))
	if msgAddr == 0 || sendSize < 32 || sendSize > 1<<20 || rcvSize < 32 || rcvSize > 1<<20 {
		k.setX(0, sendInvalidData)
		return
	}

	// Read 32-byte kernel mach_msg_header_t.
	kHdr := k.read(msgAddr, 32)
	bits := le.Uint32(kHdr[0:4])
	remoteIPC := le.Uint64(kHdr[8:16])
	msgID := le.Uint32(kHdr[28:32])

	remotePort := k.ipcPorts[remoteIPC]
	if remotePort == nil || remotePort.dead {
		k.setX(0, sendInvalidDest)
		return
	}

	// Convert kernel message (32-byte header) to userland Mach message (24-byte header).
	kBody := k.read(msgAddr+32, sendSize-32)
	var uBody []byte
	var ools []outOfLine
	if bits&bitsComplex == 0 {
		uBody = kBody
	} else {
		if len(kBody) < 4 {
			k.setX(0, sendInvalidData)
			return
		}
		descCount := int(le.Uint32(kBody[0:4]))
		uBody = append(uBody, kBody[0:4]...)
		at := 4
		for range descCount {
			if at+12 > len(kBody) {
				k.setX(0, sendInvalidData)
				return
			}
			// Both kernel mach_msg_ool_descriptor_t and mach_msg_port_descriptor_t are 16 bytes on arm64:
			// OOL:  void *address (+0, 8), boolean_t deallocate (+8, 1), copy (+9, 1), pad1 (+10, 1), type (+11, 1), mach_msg_size_t size (+12, 4)
			// Check descriptor type byte at offset +11 (OOL).
			descType11 := kBody[at+11]
			if descType11 == 1 { // MACH_MSG_OOL_DESCRIPTOR (type=1 at offset +11, size=16)
				if at+16 > len(kBody) {
					k.setX(0, sendInvalidData)
					return
				}
				srcPtr := le.Uint64(kBody[at : at+8])
				dealloc := kBody[at+8]
				copyOpt := kBody[at+9]
				oolSize := le.Uint32(kBody[at+12 : at+16])
				var payload []byte
				if vmc, ok := k.vmCopies[srcPtr]; ok {
					payload = append([]byte(nil), vmc...)
					delete(k.vmCopies, srcPtr)
					k.free(srcPtr)
				} else if oolSize > 0 {
					stopKind(StopUnimplemented, "kext mach_msg_rpc_from_kernel_proper: OOL descriptor %#x (size %d) is not a vm_map_copy_t", srcPtr, oolSize)
				}
				if len(payload) > 0 {
					oolOff := 24 + len(uBody)
					ools = append(ools, outOfLine{at: oolOff, data: payload})
				}
				var desc [16]byte
				desc[8] = dealloc
				desc[9] = copyOpt
				desc[11] = 1
				le.PutUint32(desc[12:16], uint32(len(payload)))
				uBody = append(uBody, desc[:]...)
				at += 16
			} else {
				stopKind(StopUnimplemented, "kext mach_msg_rpc_from_kernel_proper: unsupported descriptor type (byte+11=%d) in msg id %d", descType11, msgID)
			}
		}
		uBody = append(uBody, kBody[at:]...)
	}

	// Build 24-byte userland header with remote/local swapped for receiver:
	// receiver sees msgh_remote_port = send-once reply port, msgh_local_port = its receive port.
	remoteDisp := bits & 0x1F
	uBits := (bits & bitsComplex) | arriving(moveSendOnce) | (arriving(remoteDisp) << 8)
	uSize := uint32(24 + len(uBody))
	uData := make([]byte, 0, uSize)
	uData = append(uData, le32(uBits, uSize, 0, 0, 0, msgID)...)
	uData = append(uData, uBody...)

	replyPort := &port{m: k.m}
	replyPort.onces = 1
	post(remotePort, machMessage{
		data:   uData,
		reply:  carried{port: replyPort, disposition: moveSendOnce},
		memory: ools,
	})

	replyMsg, ok := k.m.runUntilPortReply(k.caller, replyPort)
	if !ok || len(replyMsg.data) < 24 {
		k.setX(0, sendInvalidDest)
		return
	}

	// Convert 24-byte userland reply back into 32-byte kernel mach_msg_header_t at msgAddr.
	rBits := le.Uint32(replyMsg.data[0:4])
	rVoucher := le.Uint32(replyMsg.data[16:20])
	rID := le.Uint32(replyMsg.data[20:24])
	rBody := replyMsg.data[24:]

	// Validate total kernel reply size BEFORE allocating any reply OOL buffers.
	// Userland and kernel OOL descriptors are both 16 bytes, so len(kReplyBody) == len(rBody).
	totalKernelSize := uint64(32 + len(rBody))
	if totalKernelSize > rcvSize {
		k.setX(0, rcvTooLarge)
		return
	}

	var kReplyBody []byte
	var allocatedReplyBufs []uint64
	rollbackReplyBufs := func() {
		for _, buf := range allocatedReplyBufs {
			delete(k.vmCopies, buf)
			k.free(buf)
		}
	}
	if rBits&bitsComplex == 0 {
		kReplyBody = rBody
	} else {
		if len(rBody) < 4 {
			k.setX(0, sendInvalidData)
			return
		}
		descCount := int(le.Uint32(rBody[0:4]))
		kReplyBody = append(kReplyBody, rBody[0:4]...)
		at := 4
		for range descCount {
			if at+12 > len(rBody) {
				rollbackReplyBufs()
				k.setX(0, sendInvalidData)
				return
			}
			descType := rBody[at+11]
			if descType == 1 { // MACH_MSG_OOL_DESCRIPTOR (16 bytes)
				if at+16 > len(rBody) {
					rollbackReplyBufs()
					k.setX(0, sendInvalidData)
					return
				}
				var payload []byte
				for _, mem := range replyMsg.memory {
					if mem.at == 24+at {
						payload = mem.data
						break
					}
				}
				var buf uint64
				if len(payload) > 0 {
					buf = k.malloc(uint64(max(len(payload), 16)))
					k.write(buf, payload)
					k.vmCopies[buf] = append([]byte(nil), payload...)
					allocatedReplyBufs = append(allocatedReplyBufs, buf)
				}
				var desc [16]byte
				le.PutUint64(desc[0:8], buf)
				desc[8] = rBody[at+8]
				desc[9] = rBody[at+9]
				desc[11] = 1
				le.PutUint32(desc[12:16], uint32(len(payload)))
				kReplyBody = append(kReplyBody, desc[:]...)
				at += 16
			} else {
				rollbackReplyBufs()
				stopKind(StopUnimplemented, "kext mach_msg_rpc_from_kernel_proper: unsupported reply descriptor type %d in msg id %d", descType, rID)
			}
		}
		kReplyBody = append(kReplyBody, rBody[at:]...)
	}

	kReplyHdr := make([]byte, 32)
	le.PutUint32(kReplyHdr[0:4], rBits)
	le.PutUint32(kReplyHdr[4:8], uint32(totalKernelSize))
	le.PutUint64(kReplyHdr[8:16], 0)
	le.PutUint64(kReplyHdr[16:24], 0)
	le.PutUint32(kReplyHdr[24:28], rVoucher)
	le.PutUint32(kReplyHdr[28:32], rID)

	k.write(msgAddr, kReplyHdr)
	if len(kReplyBody) > 0 {
		k.write(msgAddr+32, kReplyBody)
	}
	k.setX(0, 0)
}

// kpiMachMsgSendFromKernel is mach_msg_send_from_kernel_with_options(msg, size, option,
// timeout): a message the kernel sends and waits for no answer to, as a data queue's that
// tells whoever reads it that there is something in it (IODataQueue). Only a message of
// nothing but its header and bytes is sent, with a send right the kernel keeps
// (MACH_MSG_TYPE_COPY_SEND) and no port to answer to; any other stops the run. A port that is
// gone is MACH_SEND_INVALID_DEST. One whose queue is full, where the sender will not wait
// (MACH_SEND_TIMEOUT, and no time), is MACH_SEND_TIMED_OUT, as ipc_mqueue_send has it; where
// it would wait, the run stops.
func kpiMachMsgSendFromKernel(k *kextHost) {
	k.sendFromKernel(k.x(0), uint64(uint32(k.x(1))), k.x(2), uint32(k.x(3)))
}

// kpiMachMsgSendFromKernelProper is mach_msg_send_from_kernel_proper(msg, send_size): the same
// send with the kernel's own options (MACH_SEND_KERNEL_DEFAULT, osfmk/kern/ipc_mig.c), which
// queue it past the port's limit.
func kpiMachMsgSendFromKernelProper(k *kextHost) {
	k.sendFromKernel(k.x(0), uint64(uint32(k.x(1))), sendAlways, 0)
}

// sendAlways is MACH_SEND_ALWAYS, the kernel's own option to queue a message past the port's
// limit, up to the most any queue holds (queueLimitKernel): ipc_mqueue_send.
const sendAlways = 0x10000

// kpiKernelMachMsgSendWithBuilderOptions is kernel_mach_msg_send_with_builder_internal(
// desc_count, payload_size, option, timeout, message_moved, builder), which
// kernel_mach_msg_send_with_builder goes on to (osfmk/kern/ipc_mig.c): the kernel makes the
// message, a header and after it the payload, has the block fill it in, and sends it.
// message_moved is made false and left so, as the kernel leaves it. A message with descriptors
// stops the run.
func kpiKernelMachMsgSendWithBuilderOptions(k *kextHost) {
	const header = 32 // mach_msg_header_t as the kernel has it, its ports pointers
	descCount, payloadSize, option, timeout, moved, block := uint64(uint32(k.x(0))), uint64(uint32(k.x(1))), k.x(2), uint32(k.x(3)), k.x(4), k.x(5)
	if moved != 0 {
		k.write(moved, le32(0))
	}
	if descCount != 0 || block == 0 || payloadSize > 1<<20 {
		stopKind(StopUnimplemented, "kext kernel_mach_msg_send_with_builder: %d descriptors, a payload of %d bytes, block %#x\n%s", descCount, payloadSize, block, k.backtrace())
	}
	size := header + payloadSize
	buf := k.mallocZero(size)
	defer k.free(buf)
	var payload uint64
	if payloadSize != 0 {
		payload = buf + header
	}
	// The block's invoke pointer is signed where the kernel is; kexts run with nothing checking
	// signatures, and what is left above an address is taken off.
	invoke := k.u64(block+16) & 0xFFFFFFFFFFFF
	k.call(invoke, block, buf, 0, payload)
	k.write(buf, le32(k.u32(buf)&^bitsComplex))
	k.sendFromKernel(buf, size, option, timeout)
}

func (k *kextHost) sendFromKernel(msg, size, option uint64, timeout uint32) {
	const (
		sendInvalidData = 0x10000002
		sendInvalidDest = 0x10000003
	)
	if msg == 0 || size < 32 || size > 1<<20 {
		k.setX(0, sendInvalidData)
		return
	}
	header := k.read(msg, 32)
	bits, remote, local, id := le.Uint32(header), le.Uint64(header[8:]), le.Uint64(header[16:]), le.Uint32(header[28:])
	if bits&bitsComplex != 0 || bits&0x1f != copySend || bits>>8&0x1f != 0 || local != 0 {
		stopKind(StopUnimplemented, "kext mach_msg_send_from_kernel_with_options: a message of bits %#x (id %d) with a port to answer to %#x\n%s", bits, id, local, k.backtrace())
	}
	q := k.ipcPorts[remote]
	if q == nil || q.dead {
		k.setX(0, sendInvalidDest)
		return
	}
	// As ipc_mqueue_send has it: past the limit only with MACH_SEND_ALWAYS, and never past the
	// most a queue holds; a send that would wait for room times out at once if asked to, and
	// waits otherwise.
	if n := uint32(len(q.queue)); n >= queueLimitKernel || n >= q.queueLimit() && option&sendAlways == 0 {
		switch {
		case option&machSendTimeout != 0 && timeout == 0:
			k.setX(0, sendTimedOut)
			return
		case n >= queueLimitKernel:
			k.setX(0, sendNoBuffer)
			return
		}
		stopKind(StopUnimplemented, "kext mach_msg_send_from_kernel_with_options: the port's queue is full and the kernel would wait (options %#x, %d ms)\n%s", option, timeout, k.backtrace())
	}
	data := append(le32(arriving(copySend)<<8, uint32(size-8), 0, 0, 0, id), k.read(msg+32, size-32)...)
	post(q, machMessage{data: data})
	k.setX(0, 0)
}
