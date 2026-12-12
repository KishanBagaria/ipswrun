package emulator

import "testing"

// A kqueue watched by another queue must agree with reading the inner
// queue directly. Checking a count must not consume an edge.
func TestLocalDatagramQueueCount(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		if r := p.datagramPair(dataAddr); r != 0 {
			t.Fatalf("socketpair: %d", r)
		}
		fd, peer := uint64(p.u32(dataAddr)), uint64(p.u32(dataAddr+4))
		q := &userKqueue{}
		watch := func() {
			t.Helper()
			if e := p.changeNote(q, kevent{ident: fd, filter: filterRead, flags: evAdd | evClear}); e != 0 {
				t.Fatalf("watch: %d", e)
			}
		}
		check := func(want int64) {
			t.Helper()
			count, _ := p.userKqueueReadyCount(q, p.m.clock.now())
			events := p.pollNotes(q, 1)
			if count != want || int64(len(events)) != want {
				t.Fatalf("ready %d, events %+v, want %d", count, events, want)
			}
		}
		watch()
		p.closeFD(peer)
		check(0) // unp_drop does not notify a dormant watch
		watch()
		check(1) // refreshing the watch observes the pending error
		check(0) // EV_CLEAR
		p.closeFD(fd)
	})
}
