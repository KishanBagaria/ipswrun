package emulator

import (
	"testing"
	"time"
)

func TestBlockedSendBeforeReceive(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, reply := p.newReceive(), p.newReceive()
		q.zeroLimit = true
		call := message{msg: dataAddr, sendSize: 24, inline: true, bits: copySend, remote: p.sendRight(q), id: 12,
			option: machSendMsg | machRcvMsg, rcvName: reply.name, rcvMsg: dataAddr + 128, rcvSize: 128}
		p.write(call.msg, header(copySend, 24, 0, 12))
		if r := p.doMsg(call); r != 0 || p.current.kind != waitSend || p.current.state != waiting {
			t.Fatalf("expected send wait, got %#x state %d kind %d", r, p.current.state, p.current.kind)
		}
		q.zeroLimit = false
		p.m.resumeSends(p.m.clock.now())
		if len(q.queue) != 1 || p.current.kind != waitPort || p.current.state != waiting || p.current.sending != nil {
			t.Fatal("combined receive did not begin after the send")
		}
		post(reply, machMessage{data: header(0, 24, 0, 77)})
		if p.current.state != runnable || p.u32(call.rcvMsg+20) != 77 {
			t.Fatal("reply not delivered")
		}
	})
}

func TestFullQueueSendTimeout(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q := p.newReceive()
		q.limit = 1
		post(q, machMessage{data: header(0, 24, 0, 1)})
		name := p.sendRight(q)
		call := message{msg: dataAddr, sendSize: 24, inline: true, bits: moveSend, remote: name, id: 2,
			option: machSendMsg | machSendTimeout | machRcvMsg, rcvName: q.name, rcvMsg: dataAddr, rcvSize: 128}
		p.write(call.msg, header(moveSend, 24, 0, 2))
		if r := p.doMsg(call); r != sendTimedOut || p.names[name].sends != 1 || len(q.queue) != 1 {
			t.Fatalf("immediate timeout %#x changed rights or ran receive", r)
		}
		call.timeout = 1
		if r := p.doMsg(call); r != 0 || p.current.kind != waitSend {
			t.Fatalf("timed send %#x did not wait", r)
		}
		p.m.sweep(p.current.deadline.Add(time.Millisecond))
		if p.current.sending != nil || p.current.answer == nil || p.current.answer.x0 != sendTimedOut ||
			p.names[name].sends != 1 || len(q.queue) != 1 {
			t.Fatal("timed out send mutated queue, lost a right or failed to return timeout")
		}
	})
}

func TestMachMessageInterrupted(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, reply := p.newReceive(), p.newReceive()
		q.zeroLimit = true
		name := p.sendRight(q)
		call := message{msg: dataAddr, sendSize: 24, inline: true, bits: moveSend, remote: name, id: 12,
			option: machSendMsg | machRcvMsg, rcvName: reply.name, rcvMsg: dataAddr + 128, rcvSize: 128}
		p.write(call.msg, header(moveSend, 24, 0, 12))
		th := p.current
		p.sigactions[sigAlarm].flags = saRestart
		if r := p.doMsg(call); r != 0 || th.kind != waitSend || p.m.sendWaiters != 1 {
			t.Fatal("send did not block")
		}
		if p.interrupt4(th, 0) || !p.interrupt4(th, sigAlarm) || th.state != runnable ||
			th.answer == nil || th.answer.x0 != sendInterrupted || th.answer.carry {
			t.Fatal("send must ignore cancellation and return MACH_SEND_INTERRUPTED on signal")
		}
		if p.m.sendWaiters != 0 || th.sending != nil || p.names[name].sends != 1 ||
			p.u32(call.msg+8) != name || len(q.queue) != 0 {
			t.Fatal("interruption lost a moved right, queued the message or left a blocked sender")
		}
		q.zeroLimit = false
		th.answer = nil
		if r := p.doMsg(call); r != 0 || th.kind != waitPort || len(q.queue) != 1 {
			t.Fatal("second try did not reach the receive")
		}
		if p.interrupt4(th, 0) || !p.interrupt4(th, sigAlarm) || th.state != runnable ||
			th.answer == nil || th.answer.x0 != rcvInterrupted || th.answer.carry || th.receiving != nil {
			t.Fatal("receive must ignore cancellation and return MACH_RCV_INTERRUPTED on signal")
		}
		post(reply, machMessage{data: header(0, 24, 0, 77)})
		if len(q.queue) != 1 || len(reply.queue) != 1 || th.answer.x0 != rcvInterrupted {
			t.Fatal("late reply consumed or completed send undone")
		}
	})
}

func TestMachSendTimeoutPseudoCopyout(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, reply := p.newReceive(), p.newReceive()
		q.zeroLimit = true
		name := p.sendRight(q)
		call := message{msg: dataAddr, sendSize: 24, inline: true, remote: name, id: 123, option: machSendMsg | machSendTimeout}
		for i, how := range []uint32{copySend, makeSend, moveSend} {
			call.bits = how
			p.write(call.msg, header(how, 24, 0, 123))
			if got := p.doMsg(call); got != sendTimedOut {
				t.Fatalf("send %d: %#x", how, got)
			}
			want := []int{2, 3, 3}[i]
			if p.names[name].sends != want || q.sends != want || p.u32(call.msg) != moveSend || p.u32(call.msg+8) != name {
				t.Fatalf("send %d: refs %d, sends %d, header %x", how, p.names[name].sends, q.sends, p.read(call.msg, 24))
			}
		}
		call.bits, call.local, call.timeout = copySend|makeSendOnce<<8, reply.name, 2
		if got := p.doMsg(call); got != 0 || p.current.kind != waitSend {
			t.Fatalf("expected timeout wait: %#x", got)
		}
		p.m.sweep(p.current.deadline.Add(time.Millisecond))
		once := p.names[p.u32(call.msg+12)]
		if p.names[name].sends != 4 || p.u32(call.msg) != moveSend|moveSendOnce<<8 || once == nil || !once.once || once.port != reply || reply.onces != 1 {
			t.Fatalf("timed pseudo-copyout: refs %d, header %x, reply %+v", p.names[name].sends, p.read(call.msg, 24), once)
		}
	})
}

func TestMachSendNotificationDuringKevent(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, events := p.newReceive(), p.newReceive()
		kq := &userKqueue{eventSize: keventSize64}
		for i, dst := range []*port{q, events} {
			if rc := p.changeNote(kq, kevent{ident: uint64(dst.name), filter: filterMachport, flags: evAdd,
				fflags: machRcvMsg, ext: [4]uint64{dataAddr + uint64(i)*128, 128}}); rc != 0 {
				t.Fatalf("watch %d: %d", i, rc)
			}
		}
		q.noSenders, q.sends, events.onces = events, 1, 1
		p.current.kevent = &keventWait{q: kq, events: dataAddr + 256, room: 1}
		p.wait(waitKevent, 0, time.Time{}, result{})
		post(q, machMessage{data: header(0, 24, 0, 123), moved: true})
		if p.current.state != runnable || p.u32(dataAddr+20) != 123 || len(events.queue) != 1 {
			t.Fatal("nested notification consumed a second event from a single-event wait")
		}
	})
}

func TestAbandonBlockedMachSend(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q, reply := p.newReceive(), p.newReceive()
		q.zeroLimit = true
		call := message{msg: dataAddr, sendSize: 24, inline: true, bits: copySend | makeSendOnce<<8,
			remote: p.sendRight(q), local: reply.name, option: machSendMsg}
		p.write(call.msg, header(call.bits, 24, 0, 1))
		if code := p.doMsg(call); code != 0 || p.current.sending == nil || q.sends != 2 || reply.onces != 1 {
			t.Fatalf("blocked send did not retain both rights: %#x", code)
		}
		p.current.abandonSend()
		if q.sends != 1 || len(reply.queue) != 1 || le.Uint32(reply.queue[0].data[20:]) != notifySendOnce {
			t.Fatal("abandoned send did not release destination and reply rights")
		}
	})
}

func TestReapMachNameRequests(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		child, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		events, live := p.newReceive(), p.newReceive()
		send := child.sendRight(live)
		owned := child.newReceive()
		child.sendRight(owned)
		parentName := p.sendRight(owned)
		for _, r := range []*right{child.names[send], child.names[owned.name], p.names[parentName]} {
			r.deadName = events
			events.onces++
		}
		child.exited = true
		child.reap()
		if len(events.queue) != 3 || live.dead || !owned.dead || live.sends != 0 {
			t.Fatalf("notifications %d, live dead %t sends %d, owned dead %t", len(events.queue), live.dead, live.sends, owned.dead)
		}
		// The parent sees the death of the child's port. The two
		// requests held by the child report deletion, receive first.
		for i, want := range [][2]uint32{{notifyDeadName, parentName}, {notifyPortDeleted, owned.name}, {notifyPortDeleted, send}} {
			if code := p.hand(events, message{rcvMsg: dataAddr, rcvSize: 128}); code != 0 {
				t.Fatalf("event %d: %#x", i, code)
			}
			if got := [2]uint32{p.u32(dataAddr + 20), p.u32(dataAddr + 32)}; got != want {
				t.Fatalf("event %d: got %#x want %#x", i, got, want)
			}
		}
		if events.onces != 0 {
			t.Fatalf("leaked %d notification rights", events.onces)
		}
	})
}
