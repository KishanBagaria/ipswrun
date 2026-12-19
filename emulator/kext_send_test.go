package emulator

import "testing"

// A kext's message to a port whose queue is full: the kernel's own send
// (mach_msg_send_from_kernel_proper, MACH_SEND_ALWAYS) is queued past the limit, up to the most a
// queue holds; one with MACH_SEND_TIMEOUT and no time times out; past the most, no buffer.
func TestKextSendPastQueueLimit(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		q := &port{m: p.m, limit: 1}
		ipc := k.ipcPortFor(q)
		msg := k.mallocZero(32)
		k.write(msg, le32(copySend, 32))
		k.write(msg+8, le64(ipc))
		send := func(option uint64) uint64 {
			k.sendFromKernel(msg, 32, option, 0)
			return k.x(0)
		}
		if r := send(0); r != 0 || len(q.queue) != 1 {
			t.Fatalf("first send: %#x, %d queued", r, len(q.queue))
		}
		if r := send(machSendTimeout); r != sendTimedOut || len(q.queue) != 1 {
			t.Fatalf("send with a timeout of 0 to a full queue: %#x, %d queued", r, len(q.queue))
		}
		k.setX(0, msg)
		k.setX(1, 32)
		kpiMachMsgSendFromKernelProper(k)
		if k.x(0) != 0 || len(q.queue) != 2 {
			t.Fatalf("the kernel's own send to a full queue: %#x, %d queued", k.x(0), len(q.queue))
		}
		q.queue = make([]machMessage, queueLimitKernel)
		if r := send(sendAlways); r != sendNoBuffer || len(q.queue) != queueLimitKernel {
			t.Fatalf("a send past the most a queue holds: %#x, %d queued", r, len(q.queue))
		}
	})
}

// The port a user client is given for its notifications is a send right of the kernel's, which
// the client gives up (releaseNotificationPort, ipc_port_release_send) when another replaces it.
func TestKextNotificationPortRight(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	onMain(func() {
		q := &port{m: p.m, sends: 1}
		ipc := k.sendRightFor(q)
		if ipc == 0 || q.sends != 2 || k.ipcSends[ipc] != 1 {
			t.Fatalf("a right given: ipc %#x, %d sends, %d the kernel's", ipc, q.sends, k.ipcSends[ipc])
		}
		k.setX(0, ipc)
		kpiIPCPortReleaseSend(k)
		if q.sends != 1 || k.ipcSends[ipc] != 0 || q.dead {
			t.Fatalf("the right given up: %d sends, %d the kernel's, dead %v", q.sends, k.ipcSends[ipc], q.dead)
		}
	})
}

// An asynchronous call (io_connect_async_method) gives the driver the wake port as a right of the
// kernel's and the caller's reference with its first word the port, marked as a 64-bit task's;
// the right stays the driver's when the method succeeds and is given up when it fails.
func TestKextAsyncMethodReference(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)

	const base = kextImageBase + 0x74000
	k.mapZero(base, pageSize, protAll)
	const (
		metaAddr     = base + 0x400
		uc22MetaAddr = base + 0x420
		uc22VT       = base + 0x600
		clientVT     = base + 0x700
	)
	off := uint64(0)
	reg := func(sym string, h kextKPIHandler) uint64 {
		addr := base + off
		off += 4
		k.registerSymbol(sym, addr)
		k.patchAddr(addr, sym, h)
		return addr
	}
	fnGetMeta := reg("__ZNK8OSObject12getMetaClassEv", func(k *kextHost) { k.setX(0, metaAddr) })
	k.metaClasses = map[string]*kextMetaClass{
		"IOUserClient2022": {name: "IOUserClient2022", metaAddr: uc22MetaAddr},
		"TestUserClient":   {name: "TestUserClient", metaAddr: metaAddr, superAddr: uc22MetaAddr},
	}
	k.metaByAddr = map[uint64]*kextMetaClass{
		metaAddr:     k.metaClasses["TestUserClient"],
		uc22MetaAddr: k.metaClasses["IOUserClient2022"],
	}
	pureVirt := reg("___cxa_pure_virtual", func(k *kextHost) { k.setX(0, 0) })
	k.registerSymbol("__ZTV16IOUserClient2022", uc22VT)
	k.registerSymbol("__ZN16IOUserClient202214externalMethodEjP31IOExternalMethodArgumentsOpaque", pureVirt)
	k.write(uc22VT+3*8, le64(pureVirt))

	var wakePort, refCount uint64
	var ref []uint64
	var code uint64
	ext := reg("__ZN14TestUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque", func(k *kextHost) {
		args := k.x(2)
		wakePort, refCount = k.u64(args+0x08), uint64(k.u32(args+0x18))
		raw := k.read(k.u64(args+0x10), ioAsyncRefMax*8)
		ref = nil
		for i := range ioAsyncRefMax {
			ref = append(ref, le.Uint64(raw[i*8:]))
		}
		k.setX(0, code)
	})
	k.write(clientVT+2*8, le64(fnGetMeta))
	k.write(clientVT+3*8, le64(ext))

	onMain(func() {
		client := k.mallocZero(32)
		k.write(client, le64(clientVT+0x10))
		q := &port{m: p.m, sends: 1}
		uc := &kextUserClient{k: k, ptr: client, proc: p}

		res := uc.CallAsync(p, Call{Selector: 7}, q, []uint64{0xdead, 0x1111, 0x2222})
		ipc := k.ipcPortFor(q)
		switch {
		case res.Code != 0:
			t.Fatalf("the method's code %#x, want 0", res.Code)
		case wakePort != ipc || refCount != 3:
			t.Fatalf("the driver was given port %#x and %d words, want %#x and 3", wakePort, refCount, ipc)
		case ref[0] != ipc|1 || ref[1] != 0x1111 || ref[2] != 0x2222 || ref[3] != 0:
			t.Fatalf("the reference %#x, want the port marked 64-bit and then the caller's words", ref)
		case k.ipcSends[ipc] != 1 || q.made != 1:
			t.Fatalf("after success the kernel holds %d rights (%d made), want 1", k.ipcSends[ipc], q.made)
		}

		code = ioReturnBadArgument
		if res := uc.CallAsync(p, Call{Selector: 7}, q, []uint64{0}); res.Code != ioReturnBadArgument {
			t.Fatalf("the failing method's code %#x", res.Code)
		}
		if k.ipcSends[ipc] != 1 {
			t.Fatalf("after a failure the kernel holds %d rights, want the first call's 1", k.ipcSends[ipc])
		}
	})
}
