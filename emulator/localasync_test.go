package emulator

import "testing"

func TestLocalStreamLowWaterWake(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.m.mbufs = layoutFor(288, 288)
		if sysSocketpair(p, []uint64{domainLocal, socketStream, 0, dataAddr}) != 0 {
			t.Error("socketpair failed")
			return
		}
		w, r := uint64(p.u32(dataAddr)), uint64(p.u32(dataAddr+4))
		f := p.fds[w].(*socketFD)
		p.sigactions[sigIO].handler = dataAddr
		p.current.sigmask |= 1 << (sigIO - 1)
		f.fcntlSpecial(p, 6, uint64(p.pid))
		f.fcntlSpecial(p, 4, flagAsync)
		q := p.fds[uint64(sysKqueue(p, nil))].(*userKqueue)
		if err := p.changeNote(q, kevent{ident: w, filter: filterWrite, flags: evAdd | evClear}); err != 0 {
			t.Errorf("changeNote = %d", err)
			return
		}
		p.pollNotes(q, 1)
		set := func(fd, opt uint64, value uint32, want int64) {
			s := p.fds[fd].(*socketFD)
			p.write(dataAddr, le32(value))
			if got := s.sock.proto.setsockopt(p, s, []uint64{fd, levelSocket, opt, dataAddr, 4}); got != 0 {
				t.Errorf("setsockopt(%d, %d) = %d", opt, value, got)
			}
			ev := p.pollNotes(q, 1)
			if want == 0 {
				if len(p.pending) != 0 || len(ev) != 0 {
					t.Errorf("opt %d value %d: unexpected wake %+v %+v", opt, value, p.pending, ev)
				}
			} else if len(p.pending) != 1 || p.pending[0].sig != 23 || len(ev) != 1 || ev[0].data != want {
				t.Errorf("opt %d value %d: got %+v %+v, want SIGIO and write %d", opt, value, p.pending, ev, want)
			}
			p.pending = nil
		}
		set(w, optionSendLeast, 1, 8192)
		set(w, optionSendLeast, 1, 8192)
		set(w, optionReceiveLeast, 1, 0)
		set(r, optionReceiveSize, 1024, 0)
		set(w, optionSendLeast, 1025, 0)
		set(w, optionSendLeast, 1024, 1024)
		if n := p.socketSend(f, []byte("x"), 0, true); n != 1 {
			t.Errorf("send = %d", n)
		}
		set(w, optionSendLeast, 1024, 0)
		set(w, optionSendLeast, 1023, 1023)
		// A single 512-byte mbuf leaves 8 bytes of a 65*8 budget.
		set(r, optionReceiveSize, 65, 0)
		set(w, optionSendLeast, 9, 0)
		set(w, optionSendLeast, 8, 8)
	})
}
