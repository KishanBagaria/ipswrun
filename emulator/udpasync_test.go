package emulator

import "testing"

func TestUDPClearWakesOnlyChangedBuffer(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		recv := uint64(sysSocket(p, []uint64{domainInternet, 2, 0}))
		send := uint64(sysSocket(p, []uint64{domainInternet, 2, 0}))
		kq := p.fds[uint64(sysKqueue(p, nil))].(*userKqueue)
		r := p.fds[recv].(*socketFD)
		w := p.fds[send].(*socketFD)
		p.write(dataAddr, tcpName(false, 50001))
		if got := r.sock.proto.bind(p, r.sock, []uint64{recv, dataAddr, 16}); got != 0 {
			t.Errorf("bind = %d", got)
			return
		}
		for _, filter := range []int16{filterRead, filterWrite} {
			if got := p.changeNote(kq, kevent{ident: recv, filter: filter, flags: evAdd | evClear}); got != 0 {
				t.Errorf("changeNote(%d) = %d", filter, got)
				return
			}
		}
		check := func(step string, filter int16, data int64) {
			if events := p.pollNotes(kq, 2); len(events) != 1 || events[0].filter != filter || events[0].data != data {
				t.Errorf("%s: events = %+v, want only filter %d with data %d", step, events, filter, data)
			}
		}
		deliver := func() {
			if got := p.udpSend(w, []byte("xx"), 0, dataAddr, 16, nil); got != 2 {
				t.Errorf("sendto = %d", got)
			}
		}
		p.write(dataAddr+16, le32(1))
		setLow := func(option uint64) {
			if got := p.udpSetsockopt(r, []uint64{recv, levelSocket, option, dataAddr + 16, 4}); got != 0 {
				t.Errorf("setsockopt(%d) = %d", option, got)
			}
		}

		// Native loopback leaves both directions ready after the first
		// packet. Each SO_*LOWAT re-arms only its own EV_CLEAR filter.
		check("initial", filterWrite, udpSends)
		deliver()
		check("first packet", filterRead, 2)
		setLow(optionReceiveLeast)
		check("SO_RCVLOWAT", filterRead, 2)
		setLow(optionSendLeast)
		check("SO_SNDLOWAT", filterWrite, udpSends)
		deliver()
		check("second packet", filterRead, 4)
	})
}
