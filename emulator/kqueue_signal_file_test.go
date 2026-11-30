package emulator

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestUserKqueueSignal(t *testing.T) {
	p := newProcess(t)
	kqFD := uint64(sysKqueue(p, nil))
	q := p.fds[kqFD].kq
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
	if r := p.brokenPipe(&fd{kind: pipeFD}, false); r != -ePIPE {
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
	q := p.fds[kqFD].kq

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

	fd1 := p.newFD(&fd{kind: hostFD, host: h1, path: "/Users/emu/file.txt"})
	fd2 := p.newFD(&fd{kind: hostFD, host: h2, path: "/Users/emu/file.txt"})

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
	dirFD := p.newFD(&fd{kind: dirFD, path: "/tmp"})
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
	nullFD := p.newFD(&fd{kind: hostFD, host: nullH, path: "/dev/null"})
	if errno := p.changeNote(q, kevent{ident: nullFD, filter: filterRead, flags: evAdd}); errno != -eINVAL {
		t.Fatalf("/dev/null EVFILT_READ: %d, want -EINVAL", errno)
	}

	// Closing a watched descriptor removes its knote immediately so fd reuse does not inherit it.
	p.changeNote(q, kevent{ident: fd1, filter: filterRead, flags: evDelete})
	p.changeNote(q, kevent{ident: fd1, filter: filterRead, flags: evAdd, udata: 5})
	delete(p.fds, fd1)
	p.fdClosedKevents(fd1)
	p.fds[fd1] = &fd{kind: dataFD, data: []byte("reused")}
	if got := p.pollNotes(q, 4); len(got) != 0 {
		t.Fatalf("after close+reuse same fd: %+v, want empty", got)
	}
	_ = fd2
}
