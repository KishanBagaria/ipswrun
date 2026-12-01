package emulator

import (
	"testing"
)

func TestMachExceptionPortsAndDelivery(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		excPort := p.newReceive()
		p.names[excPort.name].sends++
		excPort.sends++
		taskPort := p.newReceive()
		p.names[taskPort.name].sends++
		taskPort.sends++

		threadKP := kernelPort{kind: kindThread, of: p, thread: p.current}
		taskKP := kernelPort{kind: kindTask, of: p}

		mkSet := func(portName, mask, beh, flav uint32) []byte {
			b := make([]byte, 60)
			le.PutUint32(b[0:4], bitsComplex)
			le.PutUint32(b[24:28], 1)
			copy(b[28:40], portDescriptor(portName, copySend))
			le.PutUint32(b[48:52], mask)
			le.PutUint32(b[52:56], beh)
			le.PutUint32(b[56:60], flav)
			return b
		}

		// Register thread & task exception ports for EXC_MASK_BAD_ACCESS and swap on task.
		const behStateID = excStateIdentity | excCodes
		if r, ok := threadKP.request(p, 3613, mkSet(excPort.name, 1<<excBadAccess, behStateID, armThreadState64)); !ok || r.none || le.Uint32(r.body[8:12]) != 0 {
			t.Fatalf("thread_set_exception_ports(BAD_ACCESS) = ok:%v none:%v body:%x", ok, r.none, r.body)
		}
		if r, ok := taskKP.request(p, 3413, mkSet(taskPort.name, 1<<excBadAccess, excState|excCodes, armThreadState64)); !ok || r.none || le.Uint32(r.body[8:12]) != 0 {
			t.Fatalf("task_set_exception_ports(BAD_ACCESS) = ok:%v none:%v body:%x", ok, r.none, r.body)
		}

		// task_get_exception_ports (3414) round-trips the task port.
		rGet, ok := taskKP.request(p, 3414, append(make([]byte, 32), le32(1<<excBadAccess)...))
		if !ok || !rGet.complex || le.Uint32(rGet.body[396:400]) != 1 || le.Uint32(rGet.body[4:8]) != taskPort.name {
			t.Fatalf("task_get_exception_ports bad reply: ok=%v complex=%v len=%d", ok, rGet.complex, len(rGet.body))
		}

		// task_swap_exception_ports (3415) returns old handler and installs new one.
		rSwap, ok := taskKP.request(p, 3415, mkSet(taskPort.name, 1<<excBadAccess, excDefault|excCodes, threadStateNone))
		if !ok || !rSwap.complex || le.Uint32(rSwap.body[396:400]) != 1 || le.Uint32(rSwap.body[404:408]) != excState|excCodes {
			t.Fatalf("task_swap_exception_ports bad reply: ok=%v body=%x", ok, rSwap.body)
		}

		// Deliver a simulated EXC_BAD_ACCESS fault; thread handler gets 2407 first.
		p.uc.setReg(regX0, 0x11223344)
		p.uc.setReg(regPC, 0x100001000)
		s := pendingSignal{sig: sigSegv, code: codeNotMapped, addr: 0xbad, excCode: kernInvalidAddress, fault: true}
		if !p.deliverException(s, 0x100001000) {
			t.Fatalf("deliverException returned false")
		}
		if p.current.state != waiting || p.current.kind != waitException {
			t.Fatalf("faulting thread state=%d kind=%d, want waiting/waitException", p.current.state, p.current.kind)
		}
		if len(excPort.queue) != 1 {
			t.Fatalf("excPort queue len=%d, want 1", len(excPort.queue))
		}
		msg := excPort.queue[0]
		if gotID := le.Uint32(msg.data[20:24]); gotID != 2407 {
			t.Fatalf("thread exc msg id=%d, want 2407", gotID)
		}
		if len(msg.data) != 364 {
			t.Fatalf("thread exc msg size=%d, want 364", len(msg.data))
		}
		if gotExc, gotC0, gotC1 := le.Uint32(msg.data[60:64]), le.Uint64(msg.data[68:76]), le.Uint64(msg.data[76:84]); gotExc != excBadAccess || gotC0 != kernInvalidAddress || gotC1 != 0xbad {
			t.Fatalf("exc=(%d,%#x,%#x), want (1,1,0xbad)", gotExc, gotC0, gotC1)
		}

		// Reply KERN_FAILURE on the thread exception reply port -> cascades to task exception port (2405)!
		replyPort := msg.reply.port
		failReply := append(header(moveSendOnce, 36, 0, 2507), append(ndr, le32(kernFailure)...)...)
		if _, ok := replyPort.object.request(p, 2507, failReply); !ok {
			t.Fatalf("excReplyPort.request failed")
		}
		if len(taskPort.queue) != 1 {
			t.Fatalf("taskPort queue len=%d after thread KERN_FAILURE, want 1", len(taskPort.queue))
		}
		taskMsg := taskPort.queue[0]
		if gotID := le.Uint32(taskMsg.data[20:24]); gotID != 2405 {
			t.Fatalf("task exc msg id=%d, want 2405", gotID)
		}

		// thread_get_state (3603) & thread_set_state (3604) inspect and advance PC while suspended.
		rGS, ok := threadKP.request(p, 3603, append(make([]byte, 32), le32(armThreadState64, armThreadState64Words)...))
		if !ok || le.Uint32(rGS.body[8:12]) != 0 || le.Uint32(rGS.body[12:16]) != armThreadState64Words {
			t.Fatalf("thread_get_state failed: ok=%v body=%x", ok, rGS.body[:min(len(rGS.body), 20)])
		}
		stateBytes := append([]byte(nil), rGS.body[16:16+armThreadState64Words*4]...)
		if gotPC := le.Uint64(stateBytes[256:264]); gotPC != 0x100001000 {
			t.Fatalf("thread_get_state pc=%#x, want 0x100001000", gotPC)
		}
		le.PutUint64(stateBytes[256:264], 0x100001004)
		setReq := append(append(make([]byte, 32), le32(armThreadState64, armThreadState64Words)...), stateBytes...)
		if rSS, ok := threadKP.request(p, 3604, setReq); !ok || le.Uint32(rSS.body[8:12]) != 0 {
			t.Fatalf("thread_set_state failed: ok=%v body=%x", ok, rSS.body)
		}

		// Reply KERN_SUCCESS on the task exception reply port -> wakes thread at updated PC!
		okReply := append(header(moveSendOnce, 36, 0, 2505), append(ndr, le32(0)...)...)
		if _, ok := taskMsg.reply.port.object.request(p, 2505, okReply); !ok {
			t.Fatalf("task excReplyPort.request failed")
		}
		if p.current.state != runnable || p.current.pc != 0x100001004 {
			t.Fatalf("after KERN_SUCCESS: state=%d pc=%#x, want runnable/0x100001004", p.current.state, p.current.pc)
		}

		// Test dropped send-once reply port (notifySendOnce) cleanly falls back to POSIX signal handler.
		p.sigactions[sigSegv] = sigAction{handler: 0x100002000, tramp: 0x100003000}
		taskPort.queue = nil
		excPort.queue = nil
		if !p.deliverException(s, 0x100001000) {
			t.Fatalf("second deliverException returned false")
		}
		// Drop thread reply port -> falls to task port; drop task reply port -> falls to POSIX excFallback!
		notify(excPort.queue[0].reply.port, notifySendOnce, nil)
		if len(taskPort.queue) != 1 {
			t.Fatalf("dropping thread reply port did not cascade to task port")
		}
		notify(taskPort.queue[0].reply.port, notifySendOnce, nil)
		if p.current.state != runnable || p.current.excFallback == nil || p.current.excFallback.sig != sigSegv {
			t.Fatalf("dropping task reply port did not fall back to SIGSEGV: state=%d fb=%v", p.current.state, p.current.excFallback)
		}
		p.current.excFallback = nil

		// Review edge cases: flavor 0 / THREAD_STATE_NONE, oversized counts, and truncated STATE reply.
		if r, _ := threadKP.request(p, 3603, append(make([]byte, 32), le32(0, 64)...)); !r.none {
			t.Errorf("thread_get_state(0) should stop (none=true), got %+v", r)
		}
		if r, _ := threadKP.request(p, 3603, append(make([]byte, 32), le32(threadStateNone, 64)...)); le.Uint32(r.body[8:12]) != kernInvalidArg {
			t.Errorf("thread_get_state(THREAD_STATE_NONE) = %d, want KERN_INVALID_ARGUMENT", le.Uint32(r.body[8:12]))
		}
		for _, flav := range []uint32{0, threadStateNone} {
			if r, _ := threadKP.request(p, 3604, append(make([]byte, 32), le32(flav, 0)...)); le.Uint32(r.body[8:12]) != kernInvalidArg {
				t.Errorf("thread_set_state(%d) = %d, want KERN_INVALID_ARGUMENT", flav, le.Uint32(r.body[8:12]))
			}
		}
		for _, tc := range []struct {
			flav, cnt uint32
		}{
			{armThreadState64, armThreadState64Words + 1},
			{armExceptionState64, armExceptionState64Words + 1},
			{armNeonState64, armNeonState64Words + 1},
		} {
			req := append(append(make([]byte, 32), le32(tc.flav, tc.cnt)...), make([]byte, tc.cnt*4)...)
			if r, _ := threadKP.request(p, 3604, req); le.Uint32(r.body[8:12]) != kernInvalidArg {
				t.Errorf("thread_set_state(flav=%d, cnt=%d) = %d, want KERN_INVALID_ARGUMENT", tc.flav, tc.cnt, le.Uint32(r.body[8:12]))
			}
		}

		// Truncated/invalid STATE reply (only 36 bytes, missing new_state) must cascade rather than resume blindly.
		taskPort.queue = nil
		excPort.queue = nil
		if !p.deliverException(s, 0x100001000) {
			t.Fatalf("third deliverException returned false")
		}
		truncReply := append(header(moveSendOnce, 36, 0, 2507), append(ndr, le32(0)...)...)
		excPort.queue[0].reply.port.object.request(p, 2507, truncReply)
		if len(taskPort.queue) != 1 {
			t.Fatalf("truncated STATE reply did not cascade to task exception port")
		}
		// Clean up in-flight task exception.
		taskPort.queue[0].reply.port.object.request(p, 2505, okReply)
	})
}
