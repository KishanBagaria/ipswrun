package emulator

import (
	"slices"
	"testing"
	"time"
)

func TestProcRecords(t *testing.T) {
	// The processes ps is told of (tests/kernel/proc/procs.c prints the same natively): the newest first,
	// those that have ended and are still to be waited for among them as zombies, those that
	// were waited for not, and launchd last.
	m := &Machine{clock: &clock{boot: time.Unix(1000, 0)}}
	first := &Process{m: m, pid: 10, ppid: launchdPID, uid: 501, gid: 20, name: "first", began: time.Unix(2000, 5000), startedAt: time.Unix(2000, 5000)}
	m.procs = []*Process{
		first,
		{m: m, pid: 11, uid: 501, gid: 20, name: "copy", parent: first, ppid: 10, pgroup: 10},
		{m: m, pid: 12, uid: 501, gid: 20, name: "ended", parent: first, ppid: 10, exited: true},
		{m: m, pid: 13, uid: 501, gid: 20, name: "waited-for", parent: first, ppid: 10, exited: true, reaped: true},
		{m: m, pid: 14, uid: 501, gid: 20, name: "a-program-with-a-long-name", parent: first, ppid: 10, execed: true},
	}
	records := m.procRecords()
	var pids []uint32
	for _, r := range records {
		pids = append(pids, r.pid)
	}
	if want := []uint32{14, 12, 11, 10, launchdPID}; !slices.Equal(pids, want) {
		t.Fatalf("the processes listed: %v, want %v", pids, want)
	}
	if records[1].state != procZombie || records[2].state != procRunning || records[2].execed || !records[0].execed || !records[3].execed || le.Uint32(records[3].bytes()[32:]) != procLP64|procExeced {
		t.Errorf("states and flags: %+v", records)
	}
	b := records[3].bytes()
	if len(b) != kinfoProcSize || le.Uint64(b) != 2000 || le.Uint32(b[8:]) != 5 || le.Uint32(b[40:]) != 10 || le.Uint32(b[560:]) != launchdPID || le.Uint32(b[564:]) != 10 || le.Uint32(b[420:]) != 501 || string(b[243:248]) != "first" {
		t.Errorf("the first process's record: % x", b[:64])
	}
	if long := records[0].bytes(); long[243+16] != 0 || string(long[243:243+16]) != "a-program-with-a" {
		t.Errorf("a long name: %q", long[243:243+17])
	}
}

func TestDurationTicksAndTaskInfo(t *testing.T) {
	// 125 ns = 3 ticks at 24 MHz (125/3 ns per tick), matching clock.ticks().
	if got := durationTicks(125 * time.Nanosecond); got != 3 {
		t.Errorf("durationTicks(125ns) = %d, want 3", got)
	}
	if got := durationTicks(-time.Second); got != 0 {
		t.Errorf("durationTicks(-1s) = %d, want 0", got)
	}
	if got := durationTicks(time.Second); got != 24_000_000 {
		t.Errorf("durationTicks(1s) = %d, want 24000000", got)
	}
	p := newProcess(t)
	p.usage.user = 50 * time.Millisecond
	p.usage.system = 10 * time.Millisecond
	ti := p.taskInfo()
	if len(ti) != 96 {
		t.Fatalf("len(taskInfo) = %d, want 96", len(ti))
	}
	if got := le.Uint64(ti[16:]); got != durationTicks(50*time.Millisecond) {
		t.Errorf("pti_total_user = %d, want %d ticks", got, durationTicks(50*time.Millisecond))
	}
	if got := le.Uint64(ti[24:]); got != durationTicks(10*time.Millisecond) {
		t.Errorf("pti_total_system = %d, want %d ticks", got, durationTicks(10*time.Millisecond))
	}
	if got := le.Uint32(ti[84:]); got < 1 {
		t.Errorf("pti_threadnum = %d, want >= 1", got)
	}
}

func TestVnodeCloseAndModify(t *testing.T) {
	p := newProcess(t)
	p.m.vnodeWatched = true
	q := p.kqueue(0)
	q.vnodes = map[pipeWatch]*vnodeSource{}

	// 1. One of libdispatch's kind that asked to be told when what it watches is gone
	// (EV_VANISHED) and is enabled says so at its descriptor's close, in place of an event of
	// its that waits, and is kept until it is enabled, when it goes with its last event (as
	// measured, tests/kernel/io/kqlater.c).
	k1 := pipeWatch{filterVnode, 7, 0x111}
	q.vnodes[k1] = &vnodeSource{
		event: kevent{ident: 7, filter: filterVnode, flags: evAdd | evEnable | dispatched | evVanished, fflags: noteWrite, udata: 0x111},
		watch: &vnodeWatch{ident: 7, want: noteWrite},
	}
	q.ready = append(q.ready, kevent{ident: 7, filter: filterVnode, fflags: noteWrite, udata: 0x111})
	p.vnodeClosed(7)
	if len(q.ready) != 1 || q.ready[0].flags != evVanished|evOneshot|dispatched || q.ready[0].fflags != 0 || q.vnodes[k1] == nil {
		t.Fatalf("close of an enabled watch that asked: ready %+v, kept %v; want that it is gone told, and kept", q.ready, q.vnodes[k1] != nil)
	}
	q.ready = nil
	p.changeVnode(q, kevent{ident: 7, filter: filterVnode, flags: evDelete | dispatched, udata: 0x111})
	if len(q.errors) != 1 || q.errors[0].data != eINPROGRESS {
		t.Fatalf("taking it away after that: %+v, want EINPROGRESS", q.errors)
	}
	q.errors = nil
	p.changeVnode(q, kevent{ident: 7, filter: filterVnode, flags: evEnable | dispatched, udata: 0x111})
	if q.vnodes[k1] != nil || len(q.ready) != 1 || q.ready[0].flags != evDelete|evOneshot|dispatched {
		t.Fatalf("enabling it after that: kept %v, ready %+v; want it gone with its last event", q.vnodes[k1] != nil, q.ready)
	}

	// 2. One that is disabled, as one is whose event is out, says nothing at the close and that
	// it is gone once it is enabled; one that did not ask goes at the close.
	q.ready = nil
	k2 := pipeWatch{filterVnode, 8, 0x222}
	q.vnodes[k2] = &vnodeSource{
		event: kevent{ident: 8, filter: filterVnode, flags: evAdd | evDisable | dispatched | evVanished, fflags: noteWrite, udata: 0x222},
		watch: &vnodeWatch{ident: 8, want: noteWrite},
	}
	k2b := pipeWatch{filterVnode, 8, 0x223}
	q.vnodes[k2b] = &vnodeSource{
		event: kevent{ident: 8, filter: filterVnode, flags: evAdd | evDisable | dispatched, fflags: noteWrite, udata: 0x223},
		watch: &vnodeWatch{ident: 8, want: noteWrite}, deferred: true,
	}
	p.vnodeClosed(8)
	if q.vnodes[k2] == nil || q.vnodes[k2b] != nil || len(q.ready) != 0 {
		t.Fatalf("close of disabled watches: asked kept %v, not asked kept %v, ready %+v", q.vnodes[k2] != nil, q.vnodes[k2b] != nil, q.ready)
	}
	p.changeVnode(q, kevent{ident: 8, filter: filterVnode, flags: evEnable | dispatched, udata: 0x222})
	if len(q.ready) != 1 || q.ready[0].flags != evVanished|evOneshot|dispatched || q.vnodes[k2] == nil {
		t.Fatalf("enabling one whose descriptor is gone: ready %+v, kept %v", q.ready, q.vnodes[k2] != nil)
	}
	p.changeVnode(q, kevent{ident: 8, filter: filterVnode, flags: evDelete | evEnable | dispatched, udata: 0x222})
	if q.vnodes[k2] != nil || len(q.errors) != 0 {
		t.Fatalf("taking it away and enabling it at once: kept %v, errors %+v", q.vnodes[k2] != nil, q.errors)
	}
	q.ready = nil

	// 3. Modifying or deleting an unwatched vnode records ENOENT in q.errors when EV_RECEIPT is
	// set, and is silently ignored without EV_RECEIPT (as libdispatch sends on workq return after
	// EV_VANISHED).
	p.changeVnode(q, kevent{ident: 8, filter: filterVnode, flags: evDelete | evDispatch, udata: 0x222})
	if len(q.errors) != 0 {
		t.Fatalf("missing watch without EV_RECEIPT recorded errors: %+v", q.errors)
	}
	p.changeVnode(q, kevent{ident: 8, filter: filterVnode, flags: evDelete | evReceipt, udata: 0x222})
	if len(q.errors) != 1 || q.errors[0].flags&evError == 0 || q.errors[0].data != eNOENT {
		t.Fatalf("missing watch error = %+v, want EV_ERROR ENOENT", q.errors)
	}

	// 4. One of libdispatch's kind whose event was given out is kept when taken away (EINPROGRESS),
	// stays through its descriptor's close, and goes with its last event when enabled, as xnu's
	// kevent_register, knote_fdclose and knote_process keep a note in KN_DEFERDELETE.
	q.errors, q.ready = nil, nil
	k4 := pipeWatch{filterVnode, 9, 0x444}
	q.vnodes[k4] = &vnodeSource{
		event: kevent{ident: 9, filter: filterVnode, flags: evAdd | evEnable | evClear | dispatched | evVanished, fflags: noteWrite, udata: 0x444},
		watch: &vnodeWatch{ident: 9, want: noteWrite, got: noteWrite},
	}
	p.watchedVnodes(q)
	q.ready = nil // in a thread's hands
	p.changeVnode(q, kevent{ident: 9, filter: filterVnode, flags: evDelete | evClear | dispatched, udata: 0x444})
	if len(q.errors) != 1 || q.errors[0].data != eINPROGRESS || q.vnodes[k4] == nil {
		t.Fatalf("taking away a given-out watch: errors %+v, kept %v; want EINPROGRESS and kept", q.errors, q.vnodes[k4] != nil)
	}
	p.vnodeClosed(9)
	if q.vnodes[k4] == nil || len(q.ready) != 0 {
		t.Fatalf("a watch kept to be taken away went or told something at its descriptor's close: ready %+v", q.ready)
	}
	p.changeVnode(q, kevent{ident: 9, filter: filterVnode, flags: evEnable | dispatched, udata: 0x444})
	if q.vnodes[k4] != nil || len(q.ready) != 1 || q.ready[0].flags != evDelete|evOneshot|dispatched {
		t.Fatalf("enabling a kept watch: kept %v, ready %+v; want it gone with its last event", q.vnodes[k4] != nil, q.ready)
	}
}

func TestListDynKqueues(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		list := func(buf, size uint64) int64 {
			return p.result(t, "proc_info", 2, uint64(p.pid), pidListDynKqueues, 0, buf, size)
		}
		// Workqueue id 0 is excluded; only active dynamic kqueues (id != 0) are counted.
		p.kqueue(0).made = true
		if got := list(0, 0); got != 0 {
			t.Fatalf("with only id=0: got %d, want 0", got)
		}
		if got := list(dataAddr, 4); got != -eNOMEM {
			t.Fatalf("with only id=0 4-byte buf: got %d, want -ENOMEM", got)
		}
		p.kqueue(0x2222).made = true
		p.kqueue(0x1111).made = true
		if got := list(0, 0); got != 2 {
			t.Fatalf("NULL/0: got %d, want 2", got)
		}
		if got := list(dataAddr, 0); got != -eNOMEM {
			t.Fatalf("non-null 0-byte buf: got %d, want -ENOMEM", got)
		}
		if got := list(dataAddr, 4); got != -eNOMEM {
			t.Fatalf("4-byte buf: got %d, want -ENOMEM", got)
		}
		if got := list(dataAddr, 8); got != 2 || p.u64(dataAddr) != 0x1111 {
			t.Fatalf("8-byte buf: got %d id0=%#x, want 2 and 0x1111", got, p.u64(dataAddr))
		}
		if got := list(dataAddr, 16); got != 2 || p.u64(dataAddr) != 0x1111 || p.u64(dataAddr+8) != 0x2222 {
			t.Fatalf("16-byte buf: got %d ids=%#x,%#x", got, p.u64(dataAddr), p.u64(dataAddr+8))
		}
	})
}

// A link opened itself (O_SYMLINK), as notifyd opens /etc and /etc/localtime to watch them, can
// be watched for its changes: one of the system volume is never told anything, and one of the
// home is told by the link's own file, so that removing its name tells it so.
func TestVnodeWatchOfSymlink(t *testing.T) {
	p := newProcess(t)
	p.fds[20] = &symlinkFD{fdBase: fdBase{path: "/etc"}, target: "private/etc", system: true}
	w, errno := p.watchVnode(kevent{ident: 20, filter: filterVnode, fflags: noteWrite})
	if errno != 0 || w == nil || w.path != "/etc" {
		t.Fatalf("watch of /etc: %+v, errno %d; want a watch of its path", w, errno)
	}
	onMain(func() {
		const target, link = dataAddr, dataAddr + 0x100
		p.write(target, str("elsewhere"))
		p.write(link, str(GuestHome+"/sym"))
		p.result(t, "symlink", target, link)
		lfd := uint64(p.result(t, "open", link, 0x8000|0x200000, 0)) // O_EVTONLY|O_SYMLINK
		w, errno := p.watchVnode(kevent{ident: lfd, filter: filterVnode, fflags: noteDelete})
		if errno != 0 || w == nil || w.path != "" {
			t.Fatalf("watch of a link of the home: %+v, errno %d; want a watch of its file", w, errno)
		}
		p.m.vnodeWatched = true
		p.kqueue(0).vnodes = map[pipeWatch]*vnodeSource{{filterVnode, lfd, 0}: {event: kevent{ident: lfd, filter: filterVnode, fflags: noteDelete}, watch: w}}
		p.result(t, "unlink", link)
		if w.got&noteDelete == 0 {
			t.Errorf("the link's name removed: told %#x, want NOTE_DELETE", w.got)
		}
	})
}

// On macOS 27.2.1 the destination directory gets NOTE_WRITE and only
// the inode that gained a name gets NOTE_LINK, including the symlink
// itself for linkat without AT_SYMLINK_FOLLOW.
func TestHardLinkVnodeEvents(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const home, file, link, dest = dataAddr, dataAddr + 64, dataAddr + 128, dataAddr + 192
		const cwd = ^uint64(1) // AT_FDCWD
		p.write(home, str(GuestHome))
		p.write(file, str(GuestHome+"/f"))
		p.write(link, str(GuestHome+"/s"))
		p.write(dest, str("f"))
		fd := p.result(t, "open", file, oCreate|2, 0600)
		if fd < 0 || p.result(t, "symlink", dest, link) != 0 {
			t.Fatal("creating file and symlink")
		}
		q := p.kqueue(0)
		watch := func(fd int64) *vnodeWatch {
			t.Helper()
			c := kevent{ident: uint64(fd), filter: filterVnode, flags: evAdd, fflags: vnodeMeasured}
			p.changeVnode(q, c)
			s := q.vnodes[pipeWatch{filterVnode, c.ident, 0}]
			if s == nil || s.watch == nil {
				t.Fatalf("watching descriptor %d", fd)
			}
			return s.watch
		}
		f := watch(fd)
		s := watch(p.result(t, "open", link, oSymlink, 0))
		dir := watch(p.result(t, "open", home, 0, 0))
		for _, tc := range []struct {
			name, call string
			args       []uint64
			file, sym  uint32
		}{
			{"plain", "link", []uint64{link, dest}, noteLink, 0},
			{"nofollow", "linkat", []uint64{cwd, link, cwd, dest, 0}, 0, noteLink},
			{"follow", "linkat", []uint64{cwd, link, cwd, dest, 0x40}, noteLink, 0},
		} {
			p.write(dest, str(GuestHome+"/"+tc.name))
			f.got, s.got, dir.got = 0, 0, 0
			if r := p.result(t, tc.call, tc.args...); r != 0 || f.got != tc.file || s.got != tc.sym || dir.got != noteWrite {
				t.Errorf("%s: result %d, file %#x, symlink %#x, parent %#x", tc.name, r, f.got, s.got, dir.got)
			}
		}
	})
}

func TestEndAppInstances(t *testing.T) {
	p := newProcess(t)
	inst := newProcess(t)
	inst.m = p.m
	p.appInstances = []*Process{inst}
	p.endAppInstances()
	if len(p.appInstances) != 0 {
		t.Errorf("appInstances not cleared: %d", len(p.appInstances))
	}
	if inst.endSignal != sigKill {
		t.Errorf("instance endSignal = %d, want SIGKILL (%d)", inst.endSignal, sigKill)
	}
}

// An fsctl that only asks tells a watch of the file nothing, and is no unmeasured change to it
// (measured of FSIOC_FD_ONLY_OPEN_ONCE and APFS's volume UUID on macOS 27.3).
func TestFsctlQueryTellsNoWatch(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const file, arg = dataAddr, dataAddr + 64
		p.write(file, str(GuestHome+"/q"))
		fd := p.result(t, "open", file, oCreate|2, 0600)
		if fd < 0 {
			t.Fatal("creating the file")
		}
		q := p.kqueue(0)
		c := kevent{ident: uint64(fd), filter: filterVnode, flags: evAdd, fflags: vnodeMeasured}
		p.changeVnode(q, c)
		s := q.vnodes[pipeWatch{filterVnode, c.ident, 0}]
		if s == nil || s.watch == nil {
			t.Fatal("watching the file")
		}
		for _, cmd := range []uint64{fsctlOnlyOpenOnce, fsctlVolumeUUID} {
			if r := p.result(t, "ffsctl", uint64(fd), cmd, arg, 0); r != 0 || s.watch.got != 0 {
				t.Errorf("ffsctl %#x: result %d, told %#x; want 0 and nothing", cmd, r, s.watch.got)
			}
			if r := p.result(t, "fsctl", file, cmd, arg, 0); cmd != fsctlOnlyOpenOnce && r != 0 || s.watch.got != 0 {
				t.Errorf("fsctl %#x: result %d, told %#x; want nothing", cmd, r, s.watch.got)
			}
		}
	})
}
