package emulator

import (
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestKeventRoundTrip(t *testing.T) {
	k := kevent{ident: 0x1122334455667788, filter: filterWorkloop, flags: evAdd | evEnable, qos: 0x800008ff, udata: 0xAABB,
		fflags: noteThreadRequest, xflags: 7, data: -5, ext: [4]uint64{1, 2, 3, 4}}
	b := k.bytes()
	if len(b) != keventSize {
		t.Fatalf("a kevent is %d bytes, want %d", len(b), keventSize)
	}
	// The fields at the offsets of struct kevent_qos_s.
	if le.Uint64(b) != k.ident || int16(le.Uint16(b[8:])) != k.filter || le.Uint16(b[10:]) != k.flags || le.Uint32(b[12:]) != k.qos ||
		le.Uint64(b[16:]) != k.udata || le.Uint32(b[24:]) != k.fflags || le.Uint32(b[28:]) != k.xflags || int64(le.Uint64(b[32:])) != k.data ||
		le.Uint64(b[40:]) != 1 || le.Uint64(b[64:]) != 4 {
		t.Errorf("fields are not where struct kevent_qos_s has them: % x", b)
	}
}

func TestThreads(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const lock, sem = dataAddr + 0x400, 0x5503
		wait, wake := number(t, "ulock_wait"), number(t, "ulock_wake")
		schedule := p.scheduleFrom

		// A lock word that is not what the caller expects is not waited for.
		p.write(lock, le32(7))
		if x0, carry, _ := p.trap(wait, 1, lock, 8, 0); x0 != 0 || carry || p.current.state != runnable {
			t.Errorf("ulock_wait on a changed word: x0 %d carry %v state %d", x0, carry, p.current.state)
		}
		// Nobody to wake is ENOENT: as an errno, or as the result itself when asked.
		if x0, carry, _ := p.trap(wake, 1, lock, 0); x0 != eNOENT || !carry {
			t.Errorf("ulock_wake with no waiter: x0 %d carry %v", x0, carry)
		}
		if x0, carry, _ := p.trap(wake, 1|ulockNoErrno, lock, 0); int64(x0) != -eNOENT || carry {
			t.Errorf("ulock_wake with no waiter, no errno: x0 %d carry %v", int64(x0), carry)
		}
		// A semaphore keeps the signals nobody was waiting for.
		p.trap(-33, sem)
		if x0, _, _ := p.trap(-36, sem); x0 != 0 || p.current.state != runnable {
			t.Errorf("semaphore_wait after a signal: x0 %d state %d", x0, p.current.state)
		}
		if x0, _, _ := p.trap(-38, sem, 0, 0); x0 != kernTimedOut {
			t.Errorf("semaphore_timedwait for no time on an empty semaphore: x0 %d", x0)
		}

		// A second thread: the first waits on the lock word, the scheduler brings in the second
		// with the registers it was launched with, and its wake lets the first go on.
		main, other := p.current, p.newThread()
		other.tsd = 0x7700
		p.launch(other, codeAddr+0x100, dataAddr+0x800, 11, 22)
		p.trap(wait, 1, lock, 7, 0)
		if main.state != waiting || !p.reschedule() {
			t.Fatalf("ulock_wait on the expected word: state %d, reschedule %v", main.state, p.reschedule())
		}
		p.setX(19, 0x1919) // a register no call touches: it has to come back with the thread
		if pc := schedule(codeAddr + 4); pc != codeAddr+0x100 || p.current != other {
			t.Fatalf("scheduled thread %d at %#x, want the new thread at its entry", p.current.id, pc)
		}
		if p.x(0) != 11 || p.x(1) != 22 || p.uc.reg(regSP) != dataAddr+0x800 || p.uc.reg(regTPIDRRO) != 0x7700 || p.x(19) != 0 {
			t.Errorf("the new thread has x0 %d x1 %d sp %#x thread data %#x x19 %#x", p.x(0), p.x(1), p.uc.reg(regSP), p.uc.reg(regTPIDRRO), p.x(19))
		}
		if x0, _, _ := p.trap(-27); x0 != uint64(other.port) || other.port == mainThreadPort {
			t.Errorf("thread_self on the new thread is %#x, its port %#x", x0, other.port)
		}
		if x0, carry, _ := p.trap(wake, 1, lock, 0); x0 != 0 || carry || main.state != runnable {
			t.Errorf("ulock_wake: x0 %d carry %v, waiter state %d", x0, carry, main.state)
		}
		p.end(other)
		if pc := schedule(0); pc != codeAddr+4 || p.current != main || p.x(19) != 0x1919 || len(p.threads) != 1 {
			t.Errorf("after the new thread ended: thread %d at %#x, x19 %#x, %d threads", p.current.id, pc, p.x(19), len(p.threads))
		}

		// A wait with a deadline ends with the timeout's result once nothing else can run.
		started := time.Now()
		p.trap(-38, sem, 0, 30_000_000) // 30 ms
		if main.state != waiting {
			t.Fatalf("semaphore_timedwait on an empty semaphore: state %d", main.state)
		}
		schedule(codeAddr + 4)
		if waited := time.Since(started); p.x(0) != kernTimedOut || main.state != runnable || waited < 25*time.Millisecond {
			t.Errorf("after the deadline: x0 %d state %d, waited %v", p.x(0), main.state, waited)
		}

		// A timer on the work queue's kqueue is due when its deadline on the guest's clock is.
		q := p.kqueue(0)
		p.changeTimer(q, kevent{ident: 1, filter: filterTimer, flags: evAdd | evOneshot, fflags: noteAbsolute | noteMachTime,
			data: int64(p.m.clock.ticks() + 24_000_000)})
		if due := q.timers[1].deadline.Sub(p.m.clock.now()); due < 900*time.Millisecond || due > 1100*time.Millisecond {
			t.Errorf("a timer a second of ticks away is due in %v", due)
		}
		// A signal that is watched for is an event when it is sent, and one that is not is nothing.
		p.change(q, []kevent{{ident: sigTERM, filter: filterSignal, flags: evAdd | evEnable, udata: 9}})
		if p.signalled(3) || !p.signalled(sigTERM) || len(q.ready) != 1 || q.ready[0].udata != 9 || q.ready[0].data != 1 || q.ready[0].flags&evAdd != 0 {
			t.Errorf("after SIGTERM: %+v", q.ready)
		}
		q.ready = nil
		if next := p.serve(p.m.clock.now()); next.IsZero() || len(q.ready) != 0 {
			t.Errorf("a timer that is not due: next %v, %d events ready", next, len(q.ready))
		}
	})
}

func TestUlockRemainingWaiters(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const (
			lock1 = dataAddr + 0x500
			lock2 = dataAddr + 0x508
			lock3 = dataAddr + 0x510
			opUnf = 2 | ulockNoErrno // UL_UNFAIR_LOCK | ULF_NO_ERRNO
			opCmp = 1 | ulockNoErrno // UL_COMPARE_AND_WAIT | ULF_NO_ERRNO
		)
		wait, wake := number(t, "ulock_wait"), number(t, "ulock_wake")
		schedule := p.scheduleFrom

		// Helper to spawn a thread at a distinct PC so scheduleFrom can identify it.
		spawn := func(pc uint64) *thread {
			th := p.newThread()
			p.launch(th, pc, dataAddr+0x900)
			return th
		}

		// 1. Two waiters on lock1: mismatch returns 2; single wake returns 1 to the first
		//    woken waiter (so os_unfair_lock preserves its waiters bit) and 0 to the second.
		p.write(lock1, le32(0x102))
		main := p.current
		w1 := spawn(codeAddr + 0x100)
		w2 := spawn(codeAddr + 0x200)

		// Switch to w1 and block on lock1.
		p.switchTo(w1)
		p.trap(wait, opUnf, lock1, 0x102, 0)
		if w1.state != waiting || w1.ulockAddr != lock1 {
			t.Fatalf("w1 did not block on lock1: state=%d ulockAddr=%#x", w1.state, w1.ulockAddr)
		}
		// Switch to w2 and block on lock1.
		p.switchTo(w2)
		p.trap(wait, opUnf, lock1, 0x102, 0)
		if w2.state != waiting || w2.ulockAddr != lock1 {
			t.Fatalf("w2 did not block on lock1: state=%d ulockAddr=%#x", w2.state, w2.ulockAddr)
		}
		// Switch back to main: mismatch must report 2 remaining waiters.
		p.switchTo(main)
		if x0, carry, _ := p.trap(wait, opUnf, lock1, 0x999, 0); x0 != 2 || carry {
			t.Fatalf("ulock_wait mismatch with 2 waiters: x0=%d carry=%v, want 2", x0, carry)
		}

		// Single wake wakes w1 (oldest waiter); w1 resumes with x0 == 1.
		if x0, carry, _ := p.trap(wake, opUnf, lock1, 0); x0 != 0 || carry || w1.state != runnable || w2.state != waiting {
			t.Fatalf("first ulock_wake: x0=%d carry=%v w1=%d w2=%d", x0, carry, w1.state, w2.state)
		}
		// Before w1 resumes, mismatch still sees both w1 and w2 (XNU ull_nwaiters == 2).
		if x0, carry, _ := p.trap(wait, opUnf, lock1, 0x999, 0); x0 != 2 || carry {
			t.Fatalf("ulock_wait mismatch before w1 resumes: x0=%d carry=%v, want 2", x0, carry)
		}
		p.switchTo(w1)
		if p.x(0) != 1 || w1.ulockAddr != 0 {
			t.Fatalf("w1 resumed with x0=%d ulockAddr=%#x, want x0=1 ulockAddr=0", p.x(0), w1.ulockAddr)
		}
		// The first wake handed ownership to w1. A late wake from the
		// previous owner succeeds without releasing the second waiter.
		p.switchTo(main)
		if x0, carry, _ := p.trap(wake, opUnf, lock1, 0); x0 != 0 || carry || w2.state != waiting {
			t.Fatalf("late ulock_wake: x0=%d carry=%v w2=%d", x0, carry, w2.state)
		}
		p.switchTo(w1)
		if x0, carry, _ := p.trap(wake, opUnf, lock1, 0); x0 != 0 || carry || w2.state != runnable {
			t.Fatalf("second ulock_wake: x0=%d carry=%v w2=%d", x0, carry, w2.state)
		}
		p.end(w1)
		p.switchTo(w2)
		if p.x(0) != 0 || w2.ulockAddr != 0 {
			t.Fatalf("w2 resumed with x0=%d ulockAddr=%#x, want x0=0 ulockAddr=0", p.x(0), w2.ulockAddr)
		}
		p.end(w2)
		p.switchTo(main)

		// 2. ULF_WAKE_ALL with 2 waiters: first resumed gets 1, second gets 0.
		p.write(lock2, le32(1))
		a1 := spawn(codeAddr + 0x300)
		a2 := spawn(codeAddr + 0x400)
		p.switchTo(a1)
		p.trap(wait, opCmp, lock2, 1, 0)
		p.switchTo(a2)
		p.trap(wait, opCmp, lock2, 1, 0)
		p.switchTo(main)
		if x0, carry, _ := p.trap(wake, opCmp|ulockWakeAll, lock2, 0); x0 != 0 || carry {
			t.Fatalf("ULF_WAKE_ALL: x0=%d carry=%v", x0, carry)
		}
		p.switchTo(a1)
		r1 := p.x(0)
		p.end(a1)
		p.switchTo(a2)
		r2 := p.x(0)
		p.end(a2)
		p.switchTo(main)
		if r1 != 1 || r2 != 0 {
			t.Errorf("ULF_WAKE_ALL remaining counts: r1=%d r2=%d, want 1, 0", r1, r2)
		}

		// 3. ULF_WAKE_THREAD: bad/self port -> -ESRCH, wrong addr -> -ENOENT, specific waiter -> wakes it.
		if x0, carry, _ := p.trap(wake, opCmp|ulockWakeThread, lock3, 0xdead03); int64(x0) != -eSRCH || carry {
			t.Errorf("ULF_WAKE_THREAD unknown port: x0=%d carry=%v, want -ESRCH", int64(x0), carry)
		}
		if x0, carry, _ := p.trap(wake, opCmp|ulockWakeThread, lock3, uint64(main.port)); int64(x0) != -eSRCH || carry {
			t.Errorf("ULF_WAKE_THREAD self port: x0=%d carry=%v, want -ESRCH", int64(x0), carry)
		}
		p.write(lock3, le32(5))
		t1 := spawn(codeAddr + 0x500)
		t2 := spawn(codeAddr + 0x600)
		p.switchTo(t1)
		p.trap(wait, opCmp, lock3, 5, 0)
		p.switchTo(t2)
		p.trap(wait, opCmp, lock3, 5, 0)
		p.switchTo(main)
		if x0, carry, _ := p.trap(wake, opCmp|ulockWakeThread, lock1, uint64(t2.port)); int64(x0) != -eNOENT || carry {
			t.Errorf("ULF_WAKE_THREAD wrong addr: x0=%d carry=%v, want -ENOENT", int64(x0), carry)
		}
		if x0, carry, _ := p.trap(wake, opCmp|ulockWakeThread, lock3, uint64(t2.port)); x0 != 0 || carry || t1.state != waiting || t2.state != runnable {
			t.Fatalf("ULF_WAKE_THREAD t2: x0=%d carry=%v t1=%d t2=%d", x0, carry, t1.state, t2.state)
		}
		p.switchTo(t2)
		if p.x(0) != 1 {
			t.Errorf("t2 woken with t1 still waiting: x0=%d, want 1", p.x(0))
		}
		p.end(t2)
		p.switchTo(main)
		// Timeout of a second waiter clears its ulockAddr without leaking count.
		t3 := spawn(codeAddr + 0x700)
		p.switchTo(t3)
		p.trap(wait, opCmp, lock3, 5, 5_000) // 5 ms timeout
		// Run scheduler so t3 times out while t1 remains blocked on lock3.
		p.switchTo(main)
		p.trap(wait, opCmp, lock2, 1, 20_000) // main sleeps 20ms so t3's 5ms deadline fires
		schedule(codeAddr + 4)
		if p.current == t3 {
			if int64(p.x(0)) != -eTIMEDOUT || t3.ulockAddr != 0 {
				t.Errorf("timed-out ulock waiter: x0=%d ulockAddr=%#x, want -ETIMEDOUT, 0", int64(p.x(0)), t3.ulockAddr)
			}
			p.end(t3)
			schedule(0)
		}
		p.switchTo(main)
		if p.ulockWaiters(lock3, nil) != 1 {
			t.Errorf("ulockWaiters after t3 timeout: %d, want 1", p.ulockWaiters(lock3, nil))
		}
		p.trap(wake, opCmp, lock3, 0)
		p.switchTo(t1)
		if p.x(0) != 0 {
			t.Errorf("last waiter t1: x0=%d, want 0", p.x(0))
		}
		p.end(t1)
		p.switchTo(main)
	})
}

func TestKqueueTimerPeriodAndImmediateWake(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// 1. Repeating timer period must equal the exact requested duration, not be shrunk
		//    or zeroed by calling clock.now() twice.
		n := &knote{event: kevent{ident: 2, filter: filterTimer, flags: evAdd | evClear, data: 10}}
		p.armNote(n)
		if n.period != 10*time.Millisecond {
			t.Fatalf("repeating 10ms timer period=%v, want 10ms", n.period)
		}
		if n.once {
			t.Fatalf("repeating timer unexpectedly marked once")
		}
		// Simulate two firings well past the initial deadline: repeating timer must stay armed.
		q := &userKqueue{notes: []*knote{n}}
		n.deadline = p.m.clock.now().Add(-25 * time.Millisecond)
		ev1 := p.pollNotes(q, 1)
		if len(ev1) != 1 || ev1[0].data < 3 || n.once {
			t.Fatalf("first repeating poll: len=%d data=%d once=%v", len(ev1), ev1[0].data, n.once)
		}
		n.deadline = p.m.clock.now().Add(-1 * time.Millisecond)
		ev2 := p.pollNotes(q, 1)
		if len(ev2) != 1 || ev2[0].data < 1 || n.once {
			t.Fatalf("second repeating poll: len=%d data=%d once=%v", len(ev2), ev2[0].data, n.once)
		}

		// One-shot timer must have period 0 and mark n.once on first firing.
		one := &knote{event: kevent{ident: 3, filter: filterTimer, flags: evAdd | evOneshot | evClear, fflags: noteUseconds, data: 15000}}
		p.armNote(one)
		if one.period != 0 {
			t.Errorf("oneshot timer period=%v, want 0", one.period)
		}

		// 2. Triggering EVFILT_USER with room==0 immediately wakes a peer thread blocked in kevent.
		kqFD := sysKqueue(p, nil)
		if kqFD < 0 {
			t.Fatalf("kqueue failed: %d", kqFD)
		}
		main := p.current
		waiter := p.newThread()
		p.launch(waiter, codeAddr+0x100, dataAddr+0x900)

		// Add EVFILT_USER ident=9.
		const (
			evAddBuf uint64 = dataAddr + 0x600
			evOutBuf uint64 = dataAddr + 0x680
		)
		writeKev := func(addr, ident uint64, filter int16, flags uint16, fflags uint32) {
			b := le64(ident, 0, 0, 0)
			le.PutUint16(b[8:], uint16(filter))
			le.PutUint16(b[10:], flags)
			le.PutUint32(b[12:], fflags)
			p.write(addr, b[:keventSize32])
		}
		writeKev(evAddBuf, 9, filterUser, evAdd|evClear, 0)
		if rc := sysKevent(p, []uint64{uint64(kqFD), evAddBuf, 1, 0, 0, 0}); rc != 0 {
			t.Fatalf("kevent add EVFILT_USER: %d", rc)
		}
		// Block waiter on the kqueue.
		p.switchTo(waiter)
		sysKevent(p, []uint64{uint64(kqFD), 0, 0, evOutBuf, 1, 0})
		if waiter.state != waiting || waiter.kind != waitKevent {
			t.Fatalf("waiter not blocked in waitKevent: state=%d kind=%d", waiter.state, waiter.kind)
		}
		// Trigger from main with room=0: waiter must become runnable immediately.
		p.switchTo(main)
		writeKev(evAddBuf, 9, filterUser, 0, noteTrigger)
		if rc := sysKevent(p, []uint64{uint64(kqFD), evAddBuf, 1, 0, 0, 0}); rc != 0 {
			t.Fatalf("kevent trigger EVFILT_USER: %d", rc)
		}
		if waiter.state != runnable || waiter.answer == nil || waiter.answer.x0 != 1 {
			t.Errorf("waiter not immediately woken by NOTE_TRIGGER: state=%d answer=%+v", waiter.state, waiter.answer)
		}
		p.end(waiter)
	})
}

func TestMachPortSetWakeAndDisable(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// 1. Inserting a port with a queued message into a port set wakes a thread waiting on the set.
		set := p.newReceive()
		set.set = true
		member := p.newReceive()
		enqueue(member, moveSend<<8, 42, le32(0x12345678), 0)

		main := p.current
		waiter := p.newThread()
		p.launch(waiter, codeAddr+0x100, dataAddr+0x900)
		p.switchTo(waiter)
		const rcvBuf uint64 = dataAddr + 0x700
		p.receive(message{option: machRcvMsg, rcvMsg: rcvBuf, rcvSize: 128, rcvName: set.name})
		if waiter.state != waiting || waiter.kind != waitPort {
			t.Fatalf("waiter not blocked on port set: state=%d kind=%d", waiter.state, waiter.kind)
		}
		p.switchTo(main)
		if kr := machPortInsertMember(p, []uint64{0, uint64(member.name), uint64(set.name)}); kr != 0 {
			t.Fatalf("mach_port_insert_member: %d", kr)
		}
		if waiter.state != runnable || waiter.answer == nil || waiter.answer.x0 != 0 {
			t.Fatalf("waiter not woken by machPortInsertMember: state=%d answer=%+v", waiter.state, waiter.answer)
		}
		if gotID := le.Uint32(p.read(rcvBuf+20, 4)); gotID != 42 {
			t.Errorf("delivered message id=%d, want 42", gotID)
		}
		p.end(waiter)

		// 2. EV_DISABLE / EV_DELETE on EVFILT_MACHPORT drops stale ready events from q.ready.
		kq := p.kqueue(0)
		c := kevent{ident: uint64(member.name), filter: filterMachport, flags: evAdd | evEnable, udata: 0x55}
		p.changeMachport(kq, c)
		enqueue(member, moveSend<<8, 43, nil, 0)
		if !p.m.wanted(p) || len(kq.ready) != 0 {
			t.Fatal("queued message must invite a worker without delivering its event")
		}
		p.watched(kq)
		if len(kq.ready) != 1 {
			t.Fatalf("expected 1 ready machport event, got %d", len(kq.ready))
		}
		p.changeMachport(kq, kevent{ident: uint64(member.name), filter: filterMachport, flags: evDisable, udata: 0x55})
		if len(kq.ready) != 0 {
			t.Errorf("EV_DISABLE left %d stale ready machport events", len(kq.ready))
		}
		if p.m.wanted(p) {
			t.Fatal("disabled port watch should not end the sender's turn")
		}
		p.changeMachport(kq, kevent{ident: uint64(member.name), filter: filterMachport, flags: evEnable, udata: 0x55})
		p.watched(kq)
		if len(kq.ready) != 1 {
			t.Fatalf("expected 1 ready machport event after re-enable, got %d", len(kq.ready))
		}
		p.changeMachport(kq, kevent{ident: uint64(member.name), filter: filterMachport, flags: evDelete, udata: 0x55})
		if len(kq.ready) != 0 {
			t.Errorf("EV_DELETE left %d stale ready machport events", len(kq.ready))
		}

		// Polling for a worker must leave even the empty preposts in place.
		c.ident = uint64(set.name)
		p.changeMachport(kq, c)
		empty := p.newReceive()
		set.line = []*port{empty, member}
		if !p.m.wanted(p) || !slices.Equal(set.line, []*port{empty, member}) {
			t.Fatal("missed work or reordered the set while checking for it")
		}
		member.queue = nil
		if p.m.wanted(p) {
			t.Fatal("stale preposts invited a worker")
		}
	})
}

func TestMaterializeResetsSpinCountAndEndClearsOwner(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// 1. Materializing a new page resets p.cpu.spun, while re-touching a mapped page does not.
		addr, ok := p.alloc(pageSize, allocation{name: "test-demand"})
		if !ok {
			t.Fatalf("alloc failed")
		}
		p.cpu.spun = 20
		if !p.materialize(addr) {
			t.Fatalf("materialize failed for %#x", addr)
		}
		if p.cpu.spun != 0 {
			t.Errorf("p.cpu.spun after new-page materialize = %d, want 0", p.cpu.spun)
		}
		p.cpu.spun = 17
		if !p.materialize(addr) {
			t.Fatalf("materialize failed on already-mapped page %#x", addr)
		}
		if p.cpu.spun != 17 {
			t.Errorf("p.cpu.spun after already-mapped materialize = %d, want 17", p.cpu.spun)
		}

		// 2. Ending a thread clears workloop ownership and ulock accounting.
		wl := p.kqueue(0x1234)
		worker := p.newThread()
		p.launch(worker, codeAddr+0x100, dataAddr+0x900)
		wl.owner = worker
		worker.ulockAddr = dataAddr + 0x500
		p.end(worker)
		if wl.owner != nil {
			t.Errorf("workloop owner still set after thread ended: %v", wl.owner)
		}
		if worker.ulockAddr != 0 {
			t.Errorf("ulockAddr still set after thread ended: %#x", worker.ulockAddr)
		}
	})
}

func TestTimerDurationAndDeadlineOverflow(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// Non-positive counts clamp to 0; positive overflows saturate to math.MaxInt64 instead of wrapping negative.
		cases := []struct {
			name   string
			fflags uint32
			data   int64
			want   time.Duration
		}{
			{"neg_ms", 0, -5, 0},
			{"min_int64_sec", noteSeconds, math.MinInt64, 0},
			{"zero_mach", noteMachTime, 0, 0},
			{"neg_mach", noteMachTime, -100, 0},
			{"overflow_sec", noteSeconds, math.MaxInt64/int64(time.Second) + 1, math.MaxInt64},
			{"max_sec", noteSeconds, math.MaxInt64, math.MaxInt64},
			{"overflow_usec", noteUseconds, math.MaxInt64/int64(time.Microsecond) + 1, math.MaxInt64},
			{"overflow_ms", 0, math.MaxInt64/int64(time.Millisecond) + 1, math.MaxInt64},
			{"large_mach_no_wrap", noteMachTime, math.MaxInt64/125 + 1, time.Duration(uint64(math.MaxInt64/125+1)/3*125 + uint64(math.MaxInt64/125+1)%3*125/3)},
			{"max_mach", noteMachTime, math.MaxInt64, math.MaxInt64},
			{"max_nsec", noteNseconds, math.MaxInt64, math.MaxInt64},
		}
		for _, tc := range cases {
			got := timerDuration(kevent{filter: filterTimer, fflags: tc.fflags, data: tc.data})
			if got != tc.want {
				t.Errorf("%s: timerDuration = %v, want %v", tc.name, got, tc.want)
			}
		}

		// armNote with an overflowing relative interval sets a distant-future deadline and does not fire immediately.
		kqFD := uint64(sysKqueue(p, nil))
		uq := p.fds[kqFD].(*userKqueue)
		if errno := p.changeNote(uq, kevent{ident: 1, filter: filterTimer, flags: evAdd, fflags: noteSeconds, data: math.MaxInt64/int64(time.Second) + 100}); errno != 0 {
			t.Fatalf("add huge NOTE_SECONDS timer: %d", errno)
		}
		if errno := p.changeNote(uq, kevent{ident: 2, filter: filterTimer, flags: evAdd, fflags: noteMachTime, data: math.MaxInt64}); errno != 0 {
			t.Fatalf("add huge NOTE_MACHTIME timer: %d", errno)
		}
		now := p.m.clock.now()
		for _, n := range uq.notes {
			if !n.deadline.After(now) || n.period <= 0 {
				t.Errorf("timer ident %d wrapped: deadline=%v now=%v period=%v", n.event.ident, n.deadline, now, n.period)
			}
		}
		if ev := p.pollNotes(uq, 4); len(ev) != 0 {
			t.Errorf("distant-future timers fired immediately: %+v", ev)
		}

		// timerDeadline handles relative and NOTE_ABSOLUTE overflows without wrapping into the past.
		for _, c := range []kevent{
			{filter: filterTimer, fflags: noteSeconds, data: math.MaxInt64},
			{filter: filterTimer, fflags: noteMachTime, data: math.MaxInt64},
			{filter: filterTimer, fflags: noteAbsolute | noteSeconds, data: math.MaxInt64},
			{filter: filterTimer, fflags: noteAbsolute | noteMachTime, data: math.MaxInt64},
			{filter: filterTimer, fflags: noteAbsolute | noteMachTime, data: math.MaxInt64/125 + 1},
		} {
			if dl := p.timerDeadline(c); !dl.After(now) {
				t.Errorf("timerDeadline(%+v) = %v, want after %v", c, dl, now)
			}
		}
		if dl := p.timerDeadline(kevent{filter: filterTimer, fflags: noteAbsolute | noteSeconds, data: -1}); dl.After(now) {
			t.Errorf("negative NOTE_ABSOLUTE deadline = %v, want <= %v", dl, now)
		}
	})
}

func TestKqueueFDReuseAndSchedulerWantedContended(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		kq1 := uint64(sysKqueue(p, nil))
		wl := p.kqueue(0x4321)
		p.change(wl, []kevent{{ident: kq1, filter: filterRead, flags: evAdd | evEnable, udata: 0x1111}})
		if wl.idle() {
			t.Fatalf("workloop unexpectedly idle while watching kq1")
		}

		// contended() sees q.kqs even when kq1 has no notes yet; wanted() stays false until armed timer or ready event.
		if !p.contended() {
			t.Errorf("contended() = false with q.kqs watch, want true")
		}
		if p.m.wanted(p) {
			t.Errorf("wanted() = true for idle watched user kqueue, want false")
		}

		// Arming a future EVFILT_TIMER on watched kq1 makes wanted() true.
		uq1 := p.fds[kq1].(*userKqueue)
		if errno := p.changeNote(uq1, kevent{ident: 10, filter: filterTimer, flags: evAdd, fflags: noteSeconds, data: 60}); errno != 0 {
			t.Fatalf("add timer on kq1: %d", errno)
		}
		if !p.m.wanted(p) {
			t.Errorf("wanted() = false with armed timer on watched user kqueue, want true")
		}
		// Disabling the workloop's watch suppresses wanted().
		p.change(wl, []kevent{{ident: kq1, filter: filterRead, flags: evDisable, udata: 0x1111}})
		if p.m.wanted(p) {
			t.Errorf("wanted() = true while workloop kq watch is disabled, want false")
		}
		p.change(wl, []kevent{{ident: kq1, filter: filterRead, flags: evEnable, udata: 0x1111}})
		// Replacing timer with an active EVFILT_USER also makes wanted() true.
		p.changeNote(uq1, kevent{ident: 10, filter: filterTimer, flags: evDelete})
		p.changeNote(uq1, kevent{ident: 11, filter: filterUser, flags: evAdd | evClear})
		if p.m.wanted(p) {
			t.Errorf("wanted() = true for untriggered EVFILT_USER on watched kq, want false")
		}
		p.changeNote(uq1, kevent{ident: 11, filter: filterUser, fflags: noteTrigger})
		if !p.m.wanted(p) {
			t.Errorf("wanted() = false for ready EVFILT_USER on watched kq, want true")
		}

		// Closing kq1 immediately deletes the q.kqs watch before serve() runs, making wl idle and
		// preventing fd reuse from inheriting the stale watch or udata.
		if errno := sysClose(p, []uint64{kq1}); errno != 0 {
			t.Fatalf("close(kq1): %d", errno)
		}
		if len(wl.kqs) != 0 || !wl.idle() {
			t.Fatalf("after close(kq1): len(wl.kqs)=%d idle=%v, want 0 and true", len(wl.kqs), wl.idle())
		}
		kq2 := uint64(sysKqueue(p, nil))
		if kq2 != kq1 {
			t.Fatalf("expected kqueue() to reuse fd %d, got %d", kq1, kq2)
		}
		p.changeNote(p.fds[kq2].(*userKqueue), kevent{ident: 99, filter: filterUser, flags: evAdd | evClear, fflags: noteTrigger})
		p.watchedKQs(wl, p.m.clock.now())
		if len(wl.ready) != 0 {
			t.Errorf("stale q.kqs watch attached to reused kq fd %d: ready=%+v", kq2, wl.ready)
		}
	})
}

func TestThreadSuspendAndResume(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		main := p.current
		worker := p.newThread()
		p.launch(worker, codeAddr+0x100, dataAddr+0x900)
		p.m.running = p

		req := make([]byte, 24)
		codeOf := func(r migReply) uint32 { return le.Uint32(r.body[8:12]) }
		threadKP := func(th *thread) kernelPort { return kernelPort{kind: kindThread, of: p, thread: th} }

		// Wrong port kind (task port) returns KERN_INVALID_ARGUMENT (measured on macOS 27.2.1).
		taskKP := kernelPort{kind: kindTask, of: p}
		if r, ok := taskKP.request(p, 3605, req); !ok || codeOf(r) != kernInvalidArg {
			t.Fatalf("thread_suspend(task) = ok:%v code:%d, want KERN_INVALID_ARGUMENT", ok, codeOf(r))
		}
		if r, ok := taskKP.request(p, 3606, req); !ok || codeOf(r) != kernInvalidArg {
			t.Fatalf("thread_resume(task) = ok:%v code:%d, want KERN_INVALID_ARGUMENT", ok, codeOf(r))
		}

		// thread_resume when suspend_count == 0 returns KERN_FAILURE (5).
		if r, ok := threadKP(worker).request(p, 3606, req); !ok || codeOf(r) != kernFailure {
			t.Fatalf("thread_resume(cnt=0) = ok:%v code:%d, want KERN_FAILURE", ok, codeOf(r))
		}

		// Nested suspend (x2): worker becomes unschedulable, contended() ignores it, thread_info reports count.
		if r, ok := threadKP(worker).request(p, 3605, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_suspend #1 = ok:%v code:%d", ok, codeOf(r))
		}
		if worker.canRun() || worker.suspendCount != 1 {
			t.Fatalf("after suspend #1: canRun=%v suspendCount=%d", worker.canRun(), worker.suspendCount)
		}
		if _, next := p.m.next(); next != main {
			t.Errorf("m.next() with worker suspended = thread %v, want main", next)
		}
		if p.contended() {
			t.Errorf("contended() = true when only other thread is suspended")
		}
		if r, ok := threadKP(worker).request(p, 3605, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_suspend #2 = ok:%v code:%d", ok, codeOf(r))
		}

		// THREAD_BASIC_INFO (flavor 3) reports run_state=3 (WAITING), flags=1 (SWAPPED), suspend_count=2.
		basicReq := append(make([]byte, 32), le32(3, 10)...)
		if r, ok := threadKP(worker).request(p, 3612, basicReq); !ok || r.none || codeOf(r) != 0 {
			t.Fatalf("thread_info(BASIC) on suspended thread failed: ok=%v none=%v body=%x", ok, r.none, r.body)
		} else {
			// body layout: NDR(8) + retcode(4) + count(4) + user(8) + sys(8) + cpu(4) + policy(4) + run_state(4) + flags(4) + suspend_count(4) + sleep(4)
			runState := le.Uint32(r.body[40:44])
			flags := le.Uint32(r.body[44:48])
			suspCnt := le.Uint32(r.body[48:52])
			if runState != 3 || flags != 1 || suspCnt != 2 {
				t.Errorf("THREAD_BASIC_INFO suspended x2: run_state=%d flags=%d suspend_count=%d, want 3/1/2", runState, flags, suspCnt)
			}
		}
		// THREAD_EXTENDED_INFO (flavor 5) also succeeds with run_state=3, flags=1.
		extReq := append(make([]byte, 32), le32(5, 28)...)
		if r, ok := threadKP(worker).request(p, 3612, extReq); !ok || r.none || codeOf(r) != 0 {
			t.Fatalf("thread_info(EXTENDED) on suspended thread failed: ok=%v none=%v", ok, r.none)
		} else {
			runState := le.Uint32(r.body[40:44])
			flags := le.Uint32(r.body[44:48])
			if runState != 3 || flags != 1 {
				t.Errorf("THREAD_EXTENDED_INFO suspended x2: run_state=%d flags=%d, want 3/1", runState, flags)
			}
		}

		// task_threads still lists both main and suspended worker.
		if r, ok := taskKP.request(p, 3402, req); !ok || len(r.memory) != 1 || len(r.memory[0].data) != 8 {
			t.Fatalf("task_threads with suspended worker: ok=%v mem=%+v", ok, r.memory)
		}

		// thread_get_state / thread_set_state work cleanly while worker is suspended.
		if r, ok := threadKP(worker).request(p, 3603, append(make([]byte, 32), le32(armThreadState64, armThreadState64Words)...)); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_get_state(suspended) failed: ok=%v code=%d", ok, codeOf(r))
		} else {
			state := append([]byte(nil), r.body[16:16+armThreadState64Words*4]...)
			if gotPC := le.Uint64(state[256:264]); gotPC != codeAddr+0x100 {
				t.Errorf("suspended worker pc=%#x, want %#x", gotPC, codeAddr+0x100)
			}
			le.PutUint64(state[0:8], 0xCAFEBABE)
			le.PutUint64(state[256:264], codeAddr+0x104)
			setReq := append(append(make([]byte, 32), le32(armThreadState64, armThreadState64Words)...), state...)
			if rSet, ok := threadKP(worker).request(p, 3604, setReq); !ok || codeOf(rSet) != 0 {
				t.Fatalf("thread_set_state(suspended) failed: ok=%v code=%d", ok, codeOf(rSet))
			}
			if worker.pc != codeAddr+0x104 || p.uc.contextReg(worker.ctx, regX0) != 0xCAFEBABE {
				t.Errorf("after thread_set_state: pc=%#x x0=%#x", worker.pc, p.uc.contextReg(worker.ctx, regX0))
			}
		}

		// Resume #1 (2 -> 1): worker stays suspended.
		if r, ok := threadKP(worker).request(p, 3606, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_resume #1 = ok:%v code:%d", ok, codeOf(r))
		}
		if worker.canRun() || worker.suspendCount != 1 {
			t.Fatalf("after resume #1: canRun=%v suspendCount=%d", worker.canRun(), worker.suspendCount)
		}
		if _, next := p.m.next(); next != main {
			t.Errorf("m.next() at suspendCount=1 = thread %v, want main", next)
		}

		// Resume #2 (1 -> 0): worker becomes runnable again.
		if r, ok := threadKP(worker).request(p, 3606, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_resume #2 = ok:%v code:%d", ok, codeOf(r))
		}
		if !worker.canRun() || worker.suspendCount != 0 {
			t.Fatalf("after resume #2: canRun=%v suspendCount=%d", worker.canRun(), worker.suspendCount)
		}
		if _, next := p.m.next(); next != worker {
			t.Errorf("m.next() after resume #2 = thread %v, want worker", next)
		}
		// Resume #3 (0): KERN_FAILURE.
		if r, ok := threadKP(worker).request(p, 3606, req); !ok || codeOf(r) != kernFailure {
			t.Fatalf("thread_resume #3 = ok:%v code:%d, want KERN_FAILURE", ok, codeOf(r))
		}

		// Suspending a waiting thread: waking it keeps it suspended until resumed.
		p.switchTo(worker)
		p.wait(waitCond, dataAddr+0x400, time.Time{}, result{})
		p.switchTo(main)
		if r, ok := threadKP(worker).request(p, 3605, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_suspend(waiting) = ok:%v code:%d", ok, codeOf(r))
		}
		worker.wake()
		if worker.state != runnable || worker.canRun() {
			t.Fatalf("woken suspended worker: state=%d canRun=%v, want runnable/false", worker.state, worker.canRun())
		}
		if _, next := p.m.next(); next != main {
			t.Errorf("m.next() picked woken-but-suspended worker")
		}
		if r, ok := threadKP(worker).request(p, 3606, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_resume(woken worker) = ok:%v code:%d", ok, codeOf(r))
		}
		if !worker.canRun() {
			t.Fatalf("woken worker still cannot run after resume")
		}

		// Self-suspend: marks current thread unschedulable (reschedule()=true) until resumed by peer.
		p.switchTo(worker)
		if r, ok := threadKP(worker).request(p, 3605, req); !ok || codeOf(r) != 0 {
			t.Fatalf("self thread_suspend = ok:%v code:%d", ok, codeOf(r))
		}
		if !p.reschedule() || worker.canRun() {
			t.Fatalf("self-suspend: reschedule=%v canRun=%v, want true/false", p.reschedule(), worker.canRun())
		}
		if _, next := p.m.next(); next != main {
			t.Fatalf("m.next() after self-suspend = thread %v, want main", next)
		}
		p.switchTo(main)
		if r, ok := threadKP(worker).request(p, 3606, req); !ok || codeOf(r) != 0 {
			t.Fatalf("resume self-suspended worker = ok:%v code:%d", ok, codeOf(r))
		}
		if !worker.canRun() {
			t.Fatalf("self-suspended worker did not become runnable on resume")
		}

		// Overflow guard and dead thread handling.
		worker.suspendCount = math.MaxInt32
		if r, ok := threadKP(worker).request(p, 3605, req); !ok || codeOf(r) != kernResourceShortage {
			t.Errorf("thread_suspend at INT_MAX = ok:%v code:%d, want KERN_RESOURCE_SHORTAGE", ok, codeOf(r))
		}
		worker.suspendCount = 0

		// Pending signal queued while a waiting thread is suspended interrupts the wait upon resume.
		const sigUsr1 = 30
		p.sigactions[sigUsr1] = sigAction{handler: codeAddr + 0x200}
		p.switchTo(worker)
		p.wait(waitSleep, 0, p.m.clock.now().Add(time.Minute), timedOut)
		p.switchTo(main)
		if r, ok := threadKP(worker).request(p, 3605, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_suspend(sleeping) = ok:%v code:%d", ok, codeOf(r))
		}
		p.pending = append(p.pending, pendingSignal{sig: sigUsr1, to: worker})
		p.nudge(p.pending[len(p.pending)-1])
		if worker.state != waiting {
			t.Fatalf("nudge interrupted suspended worker: state=%d, want waiting", worker.state)
		}
		if r, ok := threadKP(worker).request(p, 3606, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_resume(sleeping+pending signal) = ok:%v code:%d", ok, codeOf(r))
		}
		if worker.state != runnable || worker.answer == nil || worker.answer.x0 != eINTR || !worker.answer.carry {
			t.Errorf("after resume with pending signal: state=%d answer=%+v, want runnable/EINTR", worker.state, worker.answer)
		}
		p.pending = nil
		worker.answer = nil

		// thread_set_state(ARM_THREAD_STATE64) on a thread woken from ulock_wait clears ulockAddr/answer
		// so deliver() does not clobber x0 on resume.
		worker.ulockAddr = dataAddr + 0x400
		if r, ok := threadKP(worker).request(p, 3605, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_suspend(ulock) = ok:%v code:%d", ok, codeOf(r))
		}
		if rGS, ok := threadKP(worker).request(p, 3603, append(make([]byte, 32), le32(armThreadState64, armThreadState64Words)...)); !ok || codeOf(rGS) != 0 {
			t.Fatalf("thread_get_state(ulock) = ok:%v code:%d", ok, codeOf(rGS))
		} else {
			state := append([]byte(nil), rGS.body[16:16+armThreadState64Words*4]...)
			le.PutUint64(state[0:8], 0xDEADBEEF)
			setReq := append(append(make([]byte, 32), le32(armThreadState64, armThreadState64Words)...), state...)
			if rSS, ok := threadKP(worker).request(p, 3604, setReq); !ok || codeOf(rSS) != 0 {
				t.Fatalf("thread_set_state(ulock) = ok:%v code:%d", ok, codeOf(rSS))
			}
		}
		if worker.ulockAddr != 0 || worker.answer != nil {
			t.Errorf("setThreadState did not clear ulockAddr/answer: ulockAddr=%#x answer=%+v", worker.ulockAddr, worker.answer)
		}
		if r, ok := threadKP(worker).request(p, 3606, req); !ok || codeOf(r) != 0 {
			t.Fatalf("thread_resume(ulock) = ok:%v code:%d", ok, codeOf(r))
		}
		p.switchTo(worker)
		if got := p.x(0); got != 0xDEADBEEF {
			t.Errorf("after switchTo(worker) x0=%#x, want 0xDEADBEEF (deliver clobbered x0)", got)
		}
		p.switchTo(main)

		p.end(worker)
		if r, ok := threadKP(worker).request(p, 3605, req); !ok || codeOf(r) != kernTerminated {
			t.Errorf("thread_suspend(dead) = ok:%v code:%d, want KERN_TERMINATED", ok, codeOf(r))
		}
		if r, ok := threadKP(worker).request(p, 3606, req); !ok || codeOf(r) != kernTerminated {
			t.Errorf("thread_resume(dead) = ok:%v code:%d, want KERN_TERMINATED", ok, codeOf(r))
		}
	})
}

func TestMachWaitUntil(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// Past and current deadlines return KERN_SUCCESS (0) immediately without sleeping.
		if x0, _, stopped := p.trap(-90, 1); x0 != 0 || stopped != "" {
			t.Fatalf("mach_wait_until(1) = %#x %q, want 0", x0, stopped)
		}
		if x0, _, stopped := p.trap(-90, p.m.clock.ticks()); x0 != 0 || stopped != "" {
			t.Fatalf("mach_wait_until(now) = %#x %q, want 0", x0, stopped)
		}

		// Deadline 0 waits indefinitely until interrupted by a signal -> KERN_ABORTED (14).
		p.current.state = runnable
		if x0, _, stopped := p.trap(-90, 0); x0 != 0 || stopped != "" {
			t.Fatalf("mach_wait_until(0) trap = %#x %q", x0, stopped)
		}
		if p.current.state != waiting || p.current.kind != waitMachSleep || !p.current.deadline.IsZero() {
			t.Fatalf("mach_wait_until(0) state=%v kind=%v deadline=%v", p.current.state, p.current.kind, p.current.deadline)
		}
		if !p.interrupt4(p.current, 30) { // SIGUSR1
			t.Fatalf("interrupt4 did not wake waitMachSleep")
		}
		if p.current.answer == nil || p.current.answer.x0 != kernAborted || p.current.answer.carry {
			t.Fatalf("interrupted mach_wait_until(0) answer = %+v, want {x0:%d carry:false}", p.current.answer, kernAborted)
		}

		// Future deadline sets a non-zero deadline and wakes cleanly.
		p.current.answer = nil
		future := p.m.clock.ticks() + 240000 // ~10ms at 24 MHz
		if x0, _, stopped := p.trap(-90, future); x0 != 0 || stopped != "" {
			t.Fatalf("mach_wait_until(future) = %#x %q", x0, stopped)
		}
		if p.current.state != waiting || p.current.kind != waitMachSleep || p.current.deadline.IsZero() {
			t.Fatalf("mach_wait_until(future) state=%v kind=%v deadline=%v", p.current.state, p.current.kind, p.current.deadline)
		}
		if d := p.current.deadline.Sub(p.m.clock.now()); d <= 0 || d > time.Second {
			t.Fatalf("unexpected deadline delta %v", d)
		}
		p.current.wake()
		p.current.answer = nil
	})
}

// Threads take their turns in the order they came to be able to run, and the one that gives
// its turn up while it still can goes behind the rest.
func TestNextIsFirstInFirstOut(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		main := p.current
		a, b := p.newThread(), p.newThread()
		p.launch(a, codeAddr+0x100, dataAddr+0x900)
		p.launch(b, codeAddr+0x100, dataAddr+0xa00)
		p.m.running = p
		// b is made to wait and woken again: it is now behind a, which came before it.
		b.state = waiting
		b.wake()
		for i, want := range []*thread{a, b, main, a} {
			_, next := p.m.next()
			if next != want {
				t.Fatalf("turn %d went to thread %d, want %d", i, slices.Index(p.threads, next), slices.Index(p.threads, want))
			}
			p.current = next
		}
		a.state = waiting
		if _, next := p.m.next(); next != b {
			t.Errorf("with a waiting the turn went to thread %d, want b", slices.Index(p.threads, next))
		}
	})
}

// A pending mark is checked before copying arguments. Once a ulock
// blocks, ULF_NO_ERRNO determines how the interruption is returned.
func TestCancellationPoints(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		main := p.current
		const lock = dataAddr + 0x500
		p.write(lock, le32(17))
		for _, op := range []uint64{1, 1 | ulockCancelPoint, 1 | ulockCancelPoint | ulockNoErrno} {
			worker := p.newThread()
			p.launch(worker, codeAddr+0x100, dataAddr+0x900)
			p.switchTo(worker)
			p.trap(number(t, "ulock_wait2"), op, lock, 17, 0)
			if worker.state != waiting {
				t.Fatal("worker didn't enter ulock_wait2")
			}
			p.switchTo(main)
			if got := p.result(t, "__pthread_markcancel", uint64(worker.port)); got != 0 {
				t.Fatalf("mark: %d", got)
			}
			if op&ulockCancelPoint == 0 {
				if worker.state != waiting {
					t.Fatal("ordinary wait was cancelled")
				}
				if got := p.result(t, "ulock_wake", 1, lock, 0); got != 0 {
					t.Fatalf("wake: %d", got)
				}
			} else if worker.state != runnable || worker.answer == nil || *worker.answer != ulockError(op, eINTR) {
				t.Fatalf("op %#x: worker state %d, answer %+v", op, worker.state, worker.answer)
			}
			p.switchTo(worker)
			if got := p.result(t, "read_nocancel", math.MaxUint64, 0, 0); got != -eBADF {
				t.Fatalf("read_nocancel: %d", got)
			}
			if got := p.result(t, "read", math.MaxUint64, 0, 0); got != -eINTR {
				t.Fatalf("pending read: %d", got)
			}
			if last := p.log.last(1)[0]; !strings.Contains(last, "read(") || !strings.HasSuffix(last, "errno 4") {
				t.Fatalf("missing cancelled read trace: %s", last)
			}
			if got := p.result(t, "__pthread_canceled", 0); got != 0 {
				t.Fatalf("consume: %d", got)
			}
			if got := p.result(t, "__pthread_canceled", 0); got != -eINVAL {
				t.Fatalf("consume twice: %d", got)
			}
			p.end(worker)
			p.switchTo(main)
		}
	})
}

func TestSharedUlockOrderAcrossProcesses(t *testing.T) {
	// Older waiter belongs to the process with more previous waits and
	// appears last in the process table. Neither fact should change priority.
	m := &Machine{}
	obj := &sharedMemory{}
	const addr = 0x4000
	waiter := func(previous uint64) *Process {
		th := &thread{ulockAddr: addr, ulockOp: 3, ulockObject: obj}
		p := &Process{m: m, waits: previous, current: th, threads: []*thread{th}}
		p.wait(waitUlock, addr, time.Time{}, result{})
		if p.waits != previous {
			t.Fatal("ulock charged as a BSD sleep")
		}
		return p
	}
	first, second := waiter(20), waiter(1)
	m.procs = []*Process{second, first}
	waker := &Process{m: m, regions: []*region{{start: addr, end: addr + pageSize, shared: obj}}}
	if got := sysUlockWake(waker, []uint64{3, addr, 0}); got != 0 || first.current.state != runnable || second.current.state != waiting {
		t.Fatalf("wake = %d, first %d, second %d", got, first.current.state, second.current.state)
	}
}

// Leave a signal pending to model repeated posts between every turn.
// The signal should get through a long queue, and every ordinary
// thread should still advance in FIFO order.
func TestHandlerUnderContention(t *testing.T) {
	const sig = 30
	m := &Machine{}
	a, b := &Process{m: m}, &Process{m: m}
	m.procs = []*Process{a, b}
	for range 24 {
		a.threads = append(a.threads, &thread{of: a, ready: runnableSeq.Add(1)})
	}
	target := &thread{of: b, ready: runnableSeq.Add(1)}
	b.threads = []*thread{target}
	b.sigactions[sig].handler = codeAddr
	b.sendSignal(pendingSignal{sig: sig})
	for i, ordinary := range a.threads {
		p, th := m.next()
		if p != b || th != target {
			t.Fatalf("turn %d: signal delayed behind ordinary threads", i)
		}
		m.running, b.current = b, target
		p, th = m.next()
		if p != a || th != ordinary {
			t.Fatalf("turn %d: signal skipped ordinary thread", i)
		}
		m.running, a.current = a, th
	}
}

func TestHandlerRequiresRunnableRecipient(t *testing.T) {
	const sig = 30
	m := &Machine{}
	p := &Process{m: m}
	m.procs = []*Process{p}
	ordinary := &thread{of: p}
	target := &thread{of: p, ready: 1, darwinBG: true}
	p.threads = []*thread{ordinary, target}
	p.pending = []pendingSignal{{sig: sig, to: target}}
	p.sigactions[sig].handler = codeAddr
	check := func(reason string) {
		t.Helper()
		if _, got := m.next(); got != ordinary {
			t.Fatalf("scheduled a %s recipient", reason)
		}
	}
	target.suspendCount = 1
	check("suspended")
	target.suspendCount = 0
	target.state = parked
	check("parked")
	target.state = runnable
	target.deaf = true
	check("deaf")
	target.deaf = false
	target.sigmask = 1 << (sig - 1)
	check("masked")
	target.sigmask = 0
	m.sfi.Paused, m.sfi.Resume[1] = true, time.Second
	check("forced idle")
	m.sfi = forcedIdle{}
	if _, got := m.next(); got != target {
		t.Fatal("eligible recipient was skipped")
	}
}

func TestSignalAdvancesBlockedReader(t *testing.T) {
	const sig = 30
	m := &Machine{stepping: true}
	p := &Process{m: m}
	m.procs, m.running = []*Process{p}, p
	p.current = &thread{of: p}
	p.threads = []*thread{p.current}
	for range 24 {
		p.threads = append(p.threads, &thread{of: p, ready: runnableSeq.Add(1)})
	}
	reader := &thread{of: p, port: 7}
	p.threads = append(p.threads, reader)
	p.waitOn(reader, waitPipe, 0, time.Time{}, result{})
	p.sigactions[sig].handler = codeAddr
	if rc := sysPthreadKill(p, []uint64{uint64(reader.port), sig}); rc != 0 {
		t.Fatalf("pthread_kill: %d", rc)
	}
	if !p.yield || reader.answer == nil || *reader.answer != (result{x0: eINTR, carry: true}) {
		t.Fatalf("sender yielded %v, reader result %+v", p.yield, reader.answer)
	}
	if _, next := m.next(); next != reader {
		t.Fatal("the interrupted reader waited behind the CPU-bound threads")
	}
}
