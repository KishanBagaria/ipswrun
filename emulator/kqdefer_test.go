package emulator

import (
	"testing"
	"time"
)

// On a workloop, a note of libdispatch's kind (EV_DISPATCH|EV_UDATA_SPECIFIC) whose event was
// handed out is not taken away by a delete without EV_ENABLE: EINPROGRESS, and it stays until it
// is taken away and enabled together, or enabled, which gives its last event (as
// tests/kernel/io/kqdefer.c measures of a kqueue of a program's own). Before its event is
// handed out it goes at once, with the event; one that is not there is ENOENT.
func TestWorkloopDeferredDelete(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.write(dataAddr, le32(0))
		if kr := machPortAllocate(p, []uint64{0, rightReceive, dataAddr}); kr != 0 {
			t.Fatalf("machPortAllocate receive: %d", kr)
		}
		rp := uint64(p.u32(dataAddr))
		data := make([]byte, 24)
		le.PutUint32(data[4:], 24)
		post(p.owned(uint32(rp)), machMessage{data: data})

		const udata = 0x5150
		q := p.kqueue(0x7000)
		answer := func(c kevent) int64 {
			q.errors = nil
			p.change(q, []kevent{c})
			if len(q.errors) == 0 {
				return 0
			}
			return q.errors[0].data
		}
		kinds := []struct {
			name   string
			filter int16
			ident  uint64
			fflags uint32
			data   int64
			happen func()
		}{
			{"port", filterMachport, rp, 0, 0, func() { p.watched(q) }},
			{"user", filterUser, 9, 0, 0, func() {
				p.change(q, []kevent{{ident: 9, filter: filterUser, flags: evSpecific, fflags: noteTrigger, udata: udata}})
			}},
			{"timer", filterTimer, 10, 0, 0, func() { p.kqueueTimers(q, p.m.clock.now().Add(time.Second)) }},
		}
		for _, k := range kinds {
			c := func(flags uint16) kevent {
				return kevent{ident: k.ident, filter: k.filter, flags: flags | evSpecific, fflags: k.fflags, data: k.data, udata: udata}
			}
			for _, once := range []uint16{0, evOneshot} {
				if errno := answer(c(evAdd | dispatched | once)); errno != 0 {
					t.Fatalf("%s %#x: added: %d", k.name, once, errno)
				}
				k.happen()
				if len(q.ready) != 1 {
					t.Fatalf("%s %#x: %d ready, want 1", k.name, once, len(q.ready))
				}
				q.ready = nil // handed out
				if errno := answer(c(evDelete)); errno != eINPROGRESS {
					t.Fatalf("%s %#x: handed out, taken away: %d, want EINPROGRESS", k.name, once, errno)
				}
				if errno := answer(c(evDelete)); errno != eINPROGRESS {
					t.Fatalf("%s %#x: taken away again: %d, want EINPROGRESS", k.name, once, errno)
				}
				if k.happen(); len(q.ready) != 0 {
					t.Fatalf("%s %#x: told while disabled: %+v", k.name, once, q.ready)
				}
				if once == 0 {
					if errno := answer(c(evDelete | evEnable)); errno != 0 {
						t.Fatalf("%s: taken away and enabled: %d", k.name, errno)
					}
					if len(q.ready) != 0 {
						t.Fatalf("%s: taken away and enabled: told %+v", k.name, q.ready)
					}
				} else {
					if errno := answer(c(evEnable)); errno != 0 || len(q.ready) != 1 || q.ready[0].flags&evDelete == 0 {
						t.Fatalf("%s once: enabled: %d %+v, want its last event", k.name, errno, q.ready)
					}
					q.ready = nil
				}
				if errno := answer(c(evDelete)); errno != eNOENT {
					t.Fatalf("%s %#x: gone, taken away: %d, want ENOENT", k.name, once, errno)
				}
			}

			// Ready and not yet handed out: it goes, with its event.
			answer(c(evAdd | dispatched))
			k.happen()
			if errno := answer(c(evDelete)); errno != 0 || len(q.ready) != 0 {
				t.Fatalf("%s: ready, taken away: %d, %d ready, want 0 and none", k.name, errno, len(q.ready))
			}
			// EV_DISPATCH alone: it goes at once.
			answer(kevent{ident: k.ident, filter: k.filter, flags: evAdd | evDispatch, fflags: k.fflags, data: k.data, udata: udata})
			k.happen()
			q.ready = nil
			if errno := answer(kevent{ident: k.ident, filter: k.filter, flags: evDelete, udata: udata}); errno != 0 {
				t.Fatalf("%s: EV_DISPATCH alone, taken away: %d", k.name, errno)
			}
			// Disabled with its event ready: the event is taken back, and told once enabled.
			answer(c(evAdd | dispatched))
			k.happen()
			answer(c(evDisable))
			if len(q.ready) != 0 {
				t.Fatalf("%s: disabled: still ready %+v", k.name, q.ready)
			}
			answer(c(evEnable))
			if k.happen(); len(q.ready) != 1 {
				t.Fatalf("%s: enabled: %d ready, want 1", k.name, len(q.ready))
			}
			answer(c(evDelete))
			if len(q.ready) != 0 {
				t.Fatalf("%s: taken away: still ready %+v", k.name, q.ready)
			}
		}
		// A delete of one that is not there that adds it as well is no error on a workloop.
		if errno := answer(kevent{ident: 11, filter: filterUser, flags: evAdd | evDelete}); errno != 0 {
			t.Fatalf("soft delete: %d", errno)
		}
		// EV_VANISHED other than as libdispatch adds a note is EINVAL.
		if errno := answer(kevent{ident: 11, filter: filterUser, flags: evAdd | evVanished}); errno != eINVAL {
			t.Fatalf("EV_VANISHED without EV_DISPATCH2: %d", errno)
		}
	})
}

// A note taken away takes with it its event that was ready and not yet handed out, of every
// filter: what the event names (its udata) the process may have freed (libdispatch's cancelled
// source); a process watch's too.
func TestDeleteTakesReadyProcEvent(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q := p.kqueue(0x7100)
		const udata = 0x6160
		p.change(q, []kevent{{ident: uint64(p.pid), filter: filterProc, flags: evAdd, fflags: noteExit | noteFork, udata: udata}})
		p.m.forkWatched(uint32(p.pid))
		if len(q.ready) != 1 {
			t.Fatalf("%d ready, want 1", len(q.ready))
		}
		p.change(q, []kevent{{ident: uint64(p.pid), filter: filterProc, flags: evDelete, udata: udata}})
		if len(q.ready) != 0 {
			t.Errorf("taken away, and still ready: %+v", q.ready)
		}
	})
}

// Timers of a kqueue that are due together are told in the order of their idents, and those
// due earlier first, the same every time, whatever the order of the map they are kept in.
func TestDueTimersInOrder(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q := p.kqueue(0x7200)
		now := p.m.clock.now()
		for i := range 40 {
			ident := uint64(40 - i)
			p.change(q, []kevent{{ident: ident, filter: filterTimer, flags: evAdd | evOneshot, data: 1000}})
			q.timers[ident].deadline = now.Add(time.Second) // due together
			if ident == 7 {
				q.timers[ident].deadline = now // due before the rest
			}
		}
		p.kqueueTimers(q, now.Add(2*time.Second))
		if len(q.ready) != 40 || q.ready[0].ident != 7 {
			t.Fatalf("%d told, the first %d, want 40, 7 first", len(q.ready), q.ready[0].ident)
		}
		for i := 2; i < len(q.ready); i++ {
			if q.ready[i-1].ident == 7 || q.ready[i].ident <= q.ready[i-1].ident {
				t.Fatalf("told out of order: %d after %d", q.ready[i].ident, q.ready[i-1].ident)
			}
		}
	})
}

// A repeating timer of a workloop disabled after it fired, with its event taken back, and enabled
// after it was due again gives one event of every time it fired (xnu's filt_timerprocess), and
// is due next a period on from when it was last due; a time it is due while its event is not
// out yet is counted in that event.
func TestRepeatingTimerDisabledThenEnabledLate(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q := p.kqueue(0x7300)
		const ident = 3
		p.change(q, []kevent{{ident: ident, filter: filterTimer, flags: evAdd, fflags: noteSeconds, data: 1}})
		start := q.timers[ident].deadline
		p.kqueueTimers(q, start)
		if len(q.ready) != 1 || q.ready[0].data != 1 {
			t.Fatalf("first firing: %+v, want one event of 1", q.ready)
		}
		p.kqueueTimers(q, start.Add(1500*time.Millisecond))
		if len(q.ready) != 1 || q.ready[0].data != 2 {
			t.Fatalf("due again before its event is out: %+v, want one event of 2", q.ready)
		}
		p.change(q, []kevent{{ident: ident, filter: filterTimer, flags: evDisable}})
		if len(q.ready) != 0 {
			t.Fatalf("disabled: %d ready, want none", len(q.ready))
		}
		late := start.Add(3500 * time.Millisecond) // due at +2 and +3 while disabled
		p.kqueueTimers(q, late)
		p.change(q, []kevent{{ident: ident, filter: filterTimer, flags: evEnable}})
		p.kqueueTimers(q, late)
		p.kqueueTimers(q, late)
		if len(q.ready) != 1 || q.ready[0].data != 4 {
			t.Fatalf("enabled late: %+v, want one event of 4", q.ready)
		}
		if got, want := q.timers[ident].deadline, start.Add(4*time.Second); !got.Equal(want) {
			t.Errorf("due next at %v, want %v", got.Sub(start), want.Sub(start))
		}
	})
}

// EV_ENABLE with EV_DISABLE disables (xnu's kevent_register), on a workloop and on a kqueue of a
// program's own.
func TestEnableWithDisableDisables(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		q := p.kqueue(0x7400)
		p.change(q, []kevent{{ident: 5, filter: filterUser, flags: evAdd | evClear}})
		p.change(q, []kevent{{ident: 5, filter: filterUser, flags: evEnable | evDisable}})
		p.change(q, []kevent{{ident: 5, filter: filterUser, fflags: noteTrigger}})
		if len(q.ready) != 0 || q.users[5].flags&evDisable == 0 {
			t.Errorf("workloop: %d ready, flags %#x; want none, disabled", len(q.ready), q.users[5].flags)
		}
		uq := &userKqueue{}
		if errno := p.registerNote(uq, kevent{ident: 5, filter: filterUser, flags: evAdd | evClear}); errno != 0 {
			t.Fatalf("added: %d", errno)
		}
		if errno := p.registerNote(uq, kevent{ident: 5, filter: filterUser, flags: evEnable | evDisable}); errno != 0 || !uq.notes[0].disabled {
			t.Errorf("kqueue: %d, disabled %v; want 0, disabled", errno, uq.notes[0].disabled)
		}
	})
}
