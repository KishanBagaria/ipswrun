package emulator

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestUserKqueueSignal(t *testing.T) {
	p := newProcess(t)
	kqFD := uint64(sysKqueue(p, nil))
	q := p.fds[kqFD].(*userKqueue)
	const sigUSR1 = 30

	// Range checks: macOS accepts any ident (0, 32, SIGKILL, SIGSTOP, -1) and sets EV_CLEAR.
	for _, ident := range []uint64{0, 32, sigKill, sigStop, ^uint64(0)} {
		if errno := p.changeNote(q, kevent{ident: ident, filter: filterSignal, flags: evAdd}); errno != 0 {
			t.Fatalf("EV_ADD signal ident %d: errno %d, want 0", ident, errno)
		}
		if errno := p.changeNote(q, kevent{ident: ident, filter: filterSignal, flags: evDelete}); errno != 0 {
			t.Fatalf("EV_DELETE signal ident %d: errno %d, want 0", ident, errno)
		}
	}

	// Ignore SIGUSR1 so sendSignal doesn't terminate p.
	p.sigactions[sigUSR1].handler = sigIgnore
	if errno := p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evAdd, udata: 0x111}); errno != 0 {
		t.Fatalf("EV_ADD SIGUSR1: %d", errno)
	}
	if got := p.pollNotes(q, 4); len(got) != 0 {
		t.Fatalf("before signal: %+v", got)
	}
	// Coalesce 3 process-directed signals; threadOnly (pthread_kill) must NOT trigger EVFILT_SIGNAL.
	p.sendSignal(pendingSignal{sig: sigUSR1})
	p.sendSignal(pendingSignal{sig: sigUSR1})
	p.sendSignal(pendingSignal{sig: sigUSR1})
	p.sendSignal(pendingSignal{sig: sigUSR1, to: p.current, threadOnly: true})
	got := p.pollNotes(q, 4)
	if len(got) != 1 || got[0].ident != sigUSR1 || got[0].filter != filterSignal || got[0].flags != evAdd|evClear || got[0].data != 3 || got[0].udata != 0x111 {
		t.Fatalf("after 3x kill + 1x pthread_kill: %+v", got)
	}
	// Auto-cleared on delivery.
	if got := p.pollNotes(q, 4); len(got) != 0 {
		t.Fatalf("after auto-clear: %+v", got)
	}

	// Disabled note accumulates signals; EV_ADD alone does not re-enable; EV_ENABLE delivers them.
	if errno := p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evDisable}); errno != 0 {
		t.Fatalf("EV_DISABLE: %d", errno)
	}
	p.sendSignal(pendingSignal{sig: sigUSR1})
	p.sendSignal(pendingSignal{sig: sigUSR1})
	if errno := p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evAdd, udata: 0x222}); errno != 0 {
		t.Fatalf("re-add while disabled: %d", errno)
	}
	if got := p.pollNotes(q, 4); len(got) != 0 {
		t.Fatalf("while disabled: %+v", got)
	}
	if errno := p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evEnable, udata: 0x333}); errno != 0 {
		t.Fatalf("EV_ENABLE: %d", errno)
	}
	got = p.pollNotes(q, 4)
	if len(got) != 1 || got[0].data != 2 || got[0].udata != 0x333 {
		t.Fatalf("after EV_ENABLE: %+v", got)
	}

	// EV_DISPATCH disables after delivery, accumulates while disabled, and delivers on EV_ENABLE.
	p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evDelete})
	p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evAdd | evDispatch, udata: 0x444})
	p.sendSignal(pendingSignal{sig: sigUSR1})
	got = p.pollNotes(q, 4)
	if len(got) != 1 || got[0].flags != evAdd|evClear|evDispatch || got[0].data != 1 {
		t.Fatalf("EV_DISPATCH 1: %+v", got)
	}
	p.sendSignal(pendingSignal{sig: sigUSR1})
	if got := p.pollNotes(q, 4); len(got) != 0 {
		t.Fatalf("EV_DISPATCH while disabled: %+v", got)
	}
	p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evEnable, udata: 0x444})
	got = p.pollNotes(q, 4)
	if len(got) != 1 || got[0].data != 1 {
		t.Fatalf("EV_DISPATCH re-enabled: %+v", got)
	}

	// EV_ONESHOT removes note on delivery.
	p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evDelete})
	p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evAdd | evOneshot, udata: 0x555})
	p.sendSignal(pendingSignal{sig: sigUSR1})
	got = p.pollNotes(q, 4)
	if len(got) != 1 || got[0].flags != evAdd|evClear|evOneshot || got[0].data != 1 {
		t.Fatalf("EV_ONESHOT: %+v", got)
	}
	if errno := p.changeNote(q, kevent{ident: sigUSR1, filter: filterSignal, flags: evDelete}); errno != -eNOENT {
		t.Fatalf("EV_DELETE after EV_ONESHOT: %d, want -ENOENT", errno)
	}

	// brokenPipe triggers EVFILT_SIGNAL for SIGPIPE even when SIGPIPE is SIG_IGN.
	p.sigactions[sigPipe].handler = sigIgnore
	p.changeNote(q, kevent{ident: sigPipe, filter: filterSignal, flags: evAdd, udata: 0x666})
	if r := p.brokenPipe(&pipeFD{}, false); r != -ePIPE {
		t.Fatalf("brokenPipe: %d, want -EPIPE", r)
	}
	got = p.pollNotes(q, 4)
	if len(got) != 1 || got[0].ident != sigPipe || got[0].data != 1 {
		t.Fatalf("after brokenPipe SIGPIPE: %+v", got)
	}
}

func TestLibdispatchKqueueSignalCoalescing(t *testing.T) {
	p := newProcess(t)
	q := p.kqueue(0)
	const sigUSR1 = 30

	// EV_ADD | EV_ENABLE | EV_CLEAR | EV_DISPATCH (as libdispatch installs).
	p.change(q, []kevent{{ident: sigUSR1, filter: filterSignal, flags: evAdd | evEnable | evClear | evDispatch, udata: 0x10}})
	// Three signals arriving before a worker drains q.ready coalesce into data == 3.
	if !p.signalled(sigUSR1) || !p.signalled(sigUSR1) || !p.signalled(sigUSR1) {
		t.Fatalf("signalled returned false")
	}
	if len(q.ready) != 1 || q.ready[0].data != 3 || q.ready[0].udata != 0x10 {
		t.Fatalf("coalesced ready = %+v, want 1 event with data=3", q.ready)
	}
	// Drain ready; note is now disabled by EV_DISPATCH.
	q.ready = nil
	p.signalled(sigUSR1)
	p.signalled(sigUSR1)
	if len(q.ready) != 0 {
		t.Fatalf("while EV_DISPATCH disabled, ready = %+v, want empty", q.ready)
	}
	// Re-enabling delivers the 2 accumulated signals.
	p.change(q, []kevent{{ident: sigUSR1, filter: filterSignal, flags: evEnable, udata: 0x10}})
	if len(q.ready) != 1 || q.ready[0].data != 2 {
		t.Fatalf("after EV_ENABLE, ready = %+v, want data=2", q.ready)
	}
	// Disabling pulls undelivered count back out of q.ready; re-enabling delivers it again.
	p.change(q, []kevent{{ident: sigUSR1, filter: filterSignal, flags: evDisable, udata: 0x10}})
	if len(q.ready) != 0 {
		t.Fatalf("after EV_DISABLE, ready = %+v, want empty", q.ready)
	}
	p.signalled(sigUSR1)
	p.change(q, []kevent{{ident: sigUSR1, filter: filterSignal, flags: evEnable, udata: 0x10}})
	if len(q.ready) != 1 || q.ready[0].data != 3 {
		t.Fatalf("after disable+signal+enable, ready = %+v, want data=3", q.ready)
	}
	// EV_ADD|EV_DISABLE on an existing watch also pulls any undelivered event out of q.ready.
	p.change(q, []kevent{{ident: sigUSR1, filter: filterSignal, flags: evAdd | evDisable, udata: 0x10}})
	if len(q.ready) != 0 {
		t.Fatalf("after EV_ADD|EV_DISABLE, ready = %+v, want empty", q.ready)
	}
	p.change(q, []kevent{{ident: sigUSR1, filter: filterSignal, flags: evEnable, udata: 0x10}})
	if len(q.ready) != 1 || q.ready[0].data != 3 {
		t.Fatalf("after re-enable following EV_ADD|EV_DISABLE, ready = %+v, want data=3", q.ready)
	}
	// Delete clears both registration and ready queue.
	p.change(q, []kevent{{ident: sigUSR1, filter: filterSignal, flags: evDelete, udata: 0x10}})
	if len(q.ready) != 0 || p.signalled(sigUSR1) {
		t.Fatalf("after EV_DELETE: ready=%+v", q.ready)
	}
}

func TestUserKqueueRegularFile(t *testing.T) {
	p := newProcess(t)
	kqFD := uint64(sysKqueue(p, nil))
	q := p.fds[kqFD].(*userKqueue)

	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	h1, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(h1)
	h2, err := syscall.Open(path, syscall.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(h2)

	fd1 := p.newFD(&hostFileFD{fdBase: fdBase{path: "/Users/emu/file.txt"}, host: h1})
	fd2 := p.newFD(&hostFileFD{fdBase: fdBase{path: "/Users/emu/file.txt"}, host: h2})

	// Empty file: EVFILT_READ not ready, EVFILT_WRITE ready with data=1.
	if errno := p.changeNote(q, kevent{ident: fd1, filter: filterRead, flags: evAdd, udata: 1}); errno != 0 {
		t.Fatalf("EV_ADD read empty: %d", errno)
	}
	if errno := p.changeNote(q, kevent{ident: fd1, filter: filterWrite, flags: evAdd, udata: 2}); errno != 0 {
		t.Fatalf("EV_ADD write empty: %d", errno)
	}
	got := p.pollNotes(q, 4)
	if len(got) != 1 || got[0].filter != filterWrite || got[0].data != 1 {
		t.Fatalf("empty file: %+v", got)
	}
	p.changeNote(q, kevent{ident: fd1, filter: filterWrite, flags: evDelete})

	// Write 10 bytes via fd2; test offsets 0, 4, 10 (EOF), 15 (past EOF), and NOTE_LOWAT ignored.
	if _, err := syscall.Write(h2, []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	p.m.fileChangedHost(h2)
	if got := p.pollNotes(q, 4); len(got) != 1 || got[0].data != 10 {
		t.Fatalf("off=0: %+v", got)
	}
	sysLseek(p, []uint64{fd1, 4, 0})
	if got := p.pollNotes(q, 4); len(got) != 1 || got[0].data != 6 {
		t.Fatalf("off=4: %+v", got)
	}
	sysLseek(p, []uint64{fd1, 10, 0})
	if got := p.pollNotes(q, 4); len(got) != 0 {
		t.Fatalf("off=10 (eof): %+v", got)
	}
	sysLseek(p, []uint64{fd1, 15, 0})
	if got := p.pollNotes(q, 4); len(got) != 1 || got[0].data != -5 {
		t.Fatalf("off=15 (past eof): %+v, want data=-5", got)
	}
	sysLseek(p, []uint64{fd1, 0, 0})
	p.changeNote(q, kevent{ident: fd1, filter: filterRead, flags: evDelete})
	p.changeNote(q, kevent{ident: fd1, filter: filterRead, flags: evAdd, fflags: noteLowWater, data: 12, udata: 3})
	if got := p.pollNotes(q, 4); len(got) != 1 || got[0].data != 10 {
		t.Fatalf("NOTE_LOWAT ignored on regular file: %+v", got)
	}

	// EV_CLEAR: fires initially, not on repeat, DOES re-arm on lseek and write via fd2.
	p.changeNote(q, kevent{ident: fd1, filter: filterRead, flags: evDelete})
	p.changeNote(q, kevent{ident: fd1, filter: filterRead, flags: evAdd | evClear, udata: 4})
	if got := p.pollNotes(q, 4); len(got) != 1 || got[0].data != 10 {
		t.Fatalf("EV_CLEAR init: %+v", got)
	}
	if got := p.pollNotes(q, 4); len(got) != 0 {
		t.Fatalf("EV_CLEAR repeat: %+v", got)
	}
	sysLseek(p, []uint64{fd1, 0, 0}) // same offset still re-arms EV_CLEAR as measured
	if got := p.pollNotes(q, 4); len(got) != 1 || got[0].data != 10 {
		t.Fatalf("EV_CLEAR after lseek 0: %+v", got)
	}
	if _, err := syscall.Write(h2, []byte("AB")); err != nil {
		t.Fatal(err)
	}
	p.m.fileChangedHost(h2)
	if got := p.pollNotes(q, 4); len(got) != 1 || got[0].data != 12 {
		t.Fatalf("EV_CLEAR after write via fd2: %+v", got)
	}

	// Directories and /dev/null return -EINVAL.
	dirFD := p.newFD(&dirFile{fdBase: fdBase{path: "/tmp"}})
	if errno := p.changeNote(q, kevent{ident: dirFD, filter: filterRead, flags: evAdd}); errno != -eINVAL {
		t.Fatalf("directory EVFILT_READ: %d, want -EINVAL", errno)
	}
	if errno := p.changeNote(q, kevent{ident: dirFD, filter: filterWrite, flags: evAdd}); errno != -eINVAL {
		t.Fatalf("directory EVFILT_WRITE: %d, want -EINVAL", errno)
	}
	nullH, err := syscall.Open("/dev/null", syscall.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(nullH)
	nullFD := p.newFD(&hostFileFD{fdBase: fdBase{path: "/dev/null"}, host: nullH})
	if errno := p.changeNote(q, kevent{ident: nullFD, filter: filterRead, flags: evAdd}); errno != -eINVAL {
		t.Fatalf("/dev/null EVFILT_READ: %d, want -EINVAL", errno)
	}

	// Closing a watched descriptor removes its knote immediately so fd reuse does not inherit it.
	p.changeNote(q, kevent{ident: fd1, filter: filterRead, flags: evDelete})
	p.changeNote(q, kevent{ident: fd1, filter: filterRead, flags: evAdd, udata: 5})
	delete(p.fds, fd1)
	p.fdClosedKevents(fd1)
	p.fds[fd1] = &dataFile{data: []byte("reused")}
	if got := p.pollNotes(q, 4); len(got) != 0 {
		t.Fatalf("after close+reuse same fd: %+v, want empty", got)
	}
	_ = fd2
}

func TestUserKqueueMachport(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		kqFD := uint64(sysKqueue(p, nil))
		q := p.fds[kqFD].(*userKqueue)

		// Invalid ports -> ENOENT; send-only port -> ENOTSUP.
		if errno := p.changeNote(q, kevent{ident: 0, filter: filterMachport, flags: evAdd}); errno != -eNOENT {
			t.Fatalf("port 0: errno=%d, want -ENOENT", errno)
		}
		if errno := p.changeNote(q, kevent{ident: 0x9999, filter: filterMachport, flags: evAdd}); errno != -eNOENT {
			t.Fatalf("invalid port: errno=%d, want -ENOENT", errno)
		}
		hostPort := uint64(machHostSelf(p, nil))
		if errno := p.changeNote(q, kevent{ident: hostPort, filter: filterMachport, flags: evAdd}); errno != -eNOTSUP {
			t.Fatalf("send-only port: errno=%d, want -ENOTSUP", errno)
		}

		// Allocate receive port (rightReceive=1) and port set (rightPortSet=3).
		p.write(dataAddr, le32(0))
		if kr := machPortAllocate(p, []uint64{0, rightReceive, dataAddr}); kr != 0 {
			t.Fatalf("machPortAllocate receive: %d", kr)
		}
		rp := uint64(p.u32(dataAddr))
		if kr := machPortAllocate(p, []uint64{0, rightPortSet, dataAddr}); kr != 0 {
			t.Fatalf("machPortAllocate pset: %d", kr)
		}
		ps := uint64(p.u32(dataAddr))
		if kr := machPortInsertMember(p, []uint64{0, rp, ps}); kr != 0 {
			t.Fatalf("machPortInsertMember: %d", kr)
		}

		// Notification mode on direct receive port: high 32 bits are truncated (mach_port_name_t is 32-bit).
		if errno := p.changeNote(q, kevent{ident: (1 << 32) | rp, filter: filterMachport, flags: evAdd, udata: 0x10}); errno != 0 {
			t.Fatalf("EV_ADD receive port high32: %d", errno)
		}
		if errno := p.changeNote(q, kevent{ident: rp, filter: filterMachport, flags: evAdd, udata: 0x11}); errno != 0 || len(q.notes) != 1 {
			t.Fatalf("EV_ADD receive port update: errno=%d notes=%d", errno, len(q.notes))
		}
		if got := p.pollNotes(q, 4); len(got) != 0 {
			t.Fatalf("empty port: %+v", got)
		}
		msgData := make([]byte, 28)
		le.PutUint32(msgData[4:], 28)
		le.PutUint32(msgData[20:], 300)
		le.PutUint32(msgData[24:], 0x12345678)
		post(p.owned(uint32(rp)), machMessage{data: msgData})
		got := p.pollNotes(q, 4)
		if len(got) != 1 || got[0].ident != rp || got[0].data != int64(rp) || got[0].fflags != 0 || got[0].udata != 0x11 {
			t.Fatalf("direct port notify: %+v", got)
		}
		// Repeats while still queued.
		if got := p.pollNotes(q, 4); len(got) != 1 || got[0].data != int64(rp) {
			t.Fatalf("direct port repeat: %+v", got)
		}

		// EV_CLEAR does not repeat until another message arrives.
		p.changeNote(q, kevent{ident: rp, filter: filterMachport, flags: evDelete})
		p.changeNote(q, kevent{ident: rp, filter: filterMachport, flags: evAdd | evClear, udata: 0x12})
		if got := p.pollNotes(q, 4); len(got) != 1 || got[0].flags != evAdd|evClear {
			t.Fatalf("EV_CLEAR 1: %+v", got)
		}
		if got := p.pollNotes(q, 4); len(got) != 0 {
			t.Fatalf("EV_CLEAR 2 while queued: %+v", got)
		}
		p.changeNote(q, kevent{ident: rp, filter: filterMachport, flags: evDelete})

		// Port set reports member receive port name in data.
		if errno := p.changeNote(q, kevent{ident: ps, filter: filterMachport, flags: evAdd, udata: 0x22}); errno != 0 {
			t.Fatalf("EV_ADD pset: %d", errno)
		}
		got = p.pollNotes(q, 4)
		if len(got) != 1 || got[0].ident != ps || got[0].data != int64(rp) {
			t.Fatalf("pset notify: %+v, want ident=%d data=%d", got, ps, rp)
		}
		p.changeNote(q, kevent{ident: ps, filter: filterMachport, flags: evDelete})

		// Inline MACH_RCV_MSG: too-small non-zero buffer, zero-length buffer, unmapped buffer, and large buffer.
		const msgBuf = dataAddr + 0x200
		p.changeNote(q, kevent{ident: rp, filter: filterMachport, flags: evAdd, fflags: machRcvMsg | machRcvLarge, ext: [4]uint64{msgBuf, 8}})
		got = p.pollNotes(q, 4)
		if len(got) != 1 || got[0].fflags != rcvTooLarge || got[0].data != 0 || got[0].ext[0] != msgBuf || got[0].ext[1] != 28 {
			t.Fatalf("too small inline rcv: %+v", got)
		}
		p.changeNote(q, kevent{ident: rp, filter: filterMachport, flags: evAdd, fflags: machRcvMsg | machRcvLarge, ext: [4]uint64{0, 0}})
		got = p.pollNotes(q, 4)
		if len(got) != 1 || got[0].fflags != rcvTooLarge || got[0].data != int64(rp) || got[0].ext[1] != 28 {
			t.Fatalf("zero-len inline rcv: %+v", got)
		}
		p.changeNote(q, kevent{ident: rp, filter: filterMachport, flags: evAdd, fflags: machRcvMsg | machRcvLarge, ext: [4]uint64{0xdead0000, 256}})
		got = p.pollNotes(q, 4)
		if len(got) != 1 || got[0].fflags != rcvInvalidData || len(p.owned(uint32(rp)).queue) != 1 {
			t.Fatalf("unmapped inline rcv: %+v queue=%d", got, len(p.owned(uint32(rp)).queue))
		}
		p.changeNote(q, kevent{ident: rp, filter: filterMachport, flags: evAdd, fflags: machRcvMsg | machRcvLarge, ext: [4]uint64{msgBuf, 256}})
		got = p.pollNotes(q, 4)
		if len(got) != 1 || got[0].fflags != 0 || got[0].data != 0 || got[0].ext[0] != msgBuf || got[0].ext[1] != 36 {
			t.Fatalf("inline rcv success: %+v", got)
		}
		if le.Uint32(p.read(msgBuf+24, 4)) != 0x12345678 || len(p.owned(uint32(rp)).queue) != 0 {
			t.Fatalf("inline rcv payload mismatch or message not consumed")
		}
		// Destroying the watched port is told once, as ended, and the note is gone (as
		// tests/kernel/io/kqport.c measures of a Mac).
		destroy(p.owned(uint32(rp)))
		if got := p.pollNotes(q, 4); len(got) != 1 || got[0].flags&(evEOF|evOneshot) != evEOF|evOneshot || got[0].data != 0 || len(q.notes) != 0 {
			t.Fatalf("after port destroy: got=%+v notes=%d", got, len(q.notes))
		}
		if got := p.pollNotes(q, 4); len(got) != 0 {
			t.Fatalf("told twice of a destroyed port: %+v", got)
		}
	})
}

func TestKevent64FlagsAndKeventQosUserKqueue(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// 1. kevent64 with KEVENT_FLAG_IMMEDIATE and KEVENT_FLAG_ERROR_EVENTS.
		kq64 := uint64(sysKqueue(p, nil))
		const chAddr, evAddr = dataAddr, dataAddr + 0x200
		if got := sysKevent64(p, []uint64{kq64, 0, 0, evAddr, 2, keventFlagImmediate, 0}); got != 0 {
			t.Fatalf("kevent64 IMMEDIATE empty: %d, want 0", got)
		}
		// Add a triggered EVFILT_USER.
		c1 := make([]byte, keventSize64)
		le.PutUint64(c1[0:], 1)
		le.PutUint16(c1[8:], uint16(0x10000+filterUser))
		le.PutUint16(c1[10:], evAdd)
		le.PutUint32(c1[12:], noteTrigger)
		p.write(chAddr, c1)
		if got := sysKevent64(p, []uint64{kq64, chAddr, 1, 0, 0, 0, 0}); got != 0 {
			t.Fatalf("kevent64 add user: %d", got)
		}
		// KEVENT_FLAG_ERROR_EVENTS with a valid add returns 0 (does not return ready user event).
		le.PutUint64(c1[0:], 2)
		le.PutUint32(c1[12:], 0)
		p.write(chAddr, c1)
		if got := sysKevent64(p, []uint64{kq64, chAddr, 1, evAddr, 2, keventFlagErrorEvents, 0}); got != 0 {
			t.Fatalf("kevent64 ERROR_EVENTS valid: %d, want 0", got)
		}
		// KEVENT_FLAG_ERROR_EVENTS with failing EV_DELETE returns 1 error event (ENOENT).
		le.PutUint64(c1[0:], 99)
		le.PutUint16(c1[10:], evDelete)
		p.write(chAddr, c1)
		if got := sysKevent64(p, []uint64{kq64, chAddr, 1, evAddr, 2, keventFlagErrorEvents, 0}); got != 1 {
			t.Fatalf("kevent64 ERROR_EVENTS ENOENT: %d, want 1", got)
		}
		if e := p.readKevent(evAddr, keventSize64); e.flags != evDelete|evError || e.data != eNOENT {
			t.Fatalf("kevent64 ERROR_EVENTS event: %+v", e)
		}
		// Normal KEVENT_FLAG_IMMEDIATE now returns ready user event 1.
		if got := sysKevent64(p, []uint64{kq64, 0, 0, evAddr, 2, keventFlagImmediate, 0}); got != 1 {
			t.Fatalf("kevent64 IMMEDIATE ready: %d, want 1", got)
		}

		// 2. kevent_qos on a user kqueue descriptor.
		kqQos := uint64(sysKqueue(p, nil))
		qEv := kevent{ident: 7, filter: filterUser, flags: evAdd | evClear, udata: 0x77, fflags: noteTrigger | noteCopy | 5}
		p.write(chAddr, qEv.bytes())
		if got := sysKeventQos(p, []uint64{kqQos, chAddr, 1, evAddr, 1, 0, 0, keventFlagImmediate}); got != 1 {
			t.Fatalf("kevent_qos user kq: %d, want 1", got)
		}
		if e := p.readKevent(evAddr, keventSize); e.ident != 7 || e.filter != filterUser || e.flags != evAdd|evClear || e.udata != 0x77 {
			t.Fatalf("kevent_qos event: %+v", e)
		}
		// Mixing 32-byte kevent on the same kqueue returns -EINVAL; fd=-1 without WORKQ returns -EBADF.
		if got := sysKevent(p, []uint64{kqQos, 0, 0, evAddr, 1, 0}); got != -eINVAL {
			t.Fatalf("kevent32 after kevent_qos: %d, want -EINVAL", got)
		}
		if got := sysKeventQos(p, []uint64{^uint64(0), 0, 0, evAddr, 1, 0, 0, keventFlagImmediate}); got != -eBADF {
			t.Fatalf("kevent_qos fd=-1 no WORKQ: %d, want -EBADF", got)
		}
	})
}

// sigwait consumes SIGCONT and stop signals (SIGTSTP/SIGTTIN/SIGTTOU) even under SIG_DFL in an
// orphaned process group, as measured on macOS 27.2.1.
func TestSigwaitStopAndContinue(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const maskAddr, gotSigAddr = dataAddr + 0x100, dataAddr + 0x110
		for _, sig := range []uint64{18, 19, 21, 22} { // SIGTSTP, SIGCONT, SIGTTIN, SIGTTOU
			p.write(maskAddr, le32(1<<(sig-1)))
			p.write(gotSigAddr, le32(0))
			p.current.state = runnable
			if got := p.result(t, "__sigwait", maskAddr, gotSigAddr); got != 0 {
				t.Fatalf("sigwait(%d) setup = %d", sig, got)
			}
			p.sendSignal(pendingSignal{sig: sig})
			if p.current.state != runnable || p.u32(gotSigAddr) != uint32(sig) {
				t.Errorf("sigwait(%d): state=%v got=%d", sig, p.current.state, p.u32(gotSigAddr))
			}
			p.current.answer = nil
		}

		// Sending SIGCONT to a stopped process wakes it once without duplicating continued events.
		p.stopped = true
		p.continued = false
		p.sendSignal(pendingSignal{sig: 19}) // SIGCONT
		if p.stopped || !p.continued {
			t.Errorf("SIGCONT to stopped process: stopped=%v continued=%v", p.stopped, p.continued)
		}
	})
}
