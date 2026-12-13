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
