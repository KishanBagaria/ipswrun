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
