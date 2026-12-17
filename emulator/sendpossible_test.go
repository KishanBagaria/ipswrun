package emulator

import "testing"

func TestSendPossiblePerName(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		client := siblingProcess(t, p, p.uid)
		q := p.newReceive()
		q.limit = 1
		post(q, machMessage{data: header(0, 24, 0, 9)})
		register := func(who *Process, sync uint64) (uint32, *port) {
			name := who.sendRight(q)
			to := who.newReceive()
			if kr := machPortRequestNotification(who, []uint64{0, uint64(name), notifySendPossible, sync, uint64(to.name), makeSendOnce, dataAddr}); kr != 0 {
				t.Fatalf("request: %#x", kr)
			}
			return name, to
		}
		_, delayed := register(p, 0)
		name, armed := register(client, 1)
		destroy(p.newReceive())
		if len(armed.queue) != 0 || len(delayed.queue) != 0 {
			t.Fatal("destroying an unrelated port consumed a request")
		}
		if kr := p.hand(q, message{rcvMsg: dataAddr, rcvSize: 128}); kr != 0 {
			t.Fatalf("receive: %#x", kr)
		}
		if len(armed.queue) != 1 || le.Uint32(armed.queue[0].data[20:]) != notifySendPossible || le.Uint32(armed.queue[0].data[32:]) != name {
			t.Fatal("missing send-possible event in the sender's namespace")
		}
		if len(delayed.queue) != 0 || p.names[q.name].deadName != delayed {
			t.Fatal("another sender's delayed request fired")
		}
		destroy(q)
		if len(armed.queue) != 1 || len(delayed.queue) != 1 || le.Uint32(delayed.queue[0].data[20:]) != notifyDeadName {
			t.Fatal("destruction must notify only outstanding requests")
		}
	})
}
