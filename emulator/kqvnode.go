package emulator

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	pathpkg "path"
	"slices"
	"syscall"
)

// A kqueue's watch of a file for its changes (EVFILT_VNODE): of the file a descriptor is of,
// whatever it is called, for as long as the descriptor is open. Each change is told to the
// file's watches as the bits that say what happened (bsd/vfs/vfs_vnops.c, filt_vnode_common):
// a watch that asked for any of them is given all of them, and keeps what it was given until it
// is taken, for good if it is not only for what is new (EV_CLEAR). Which call tells what is
// the file system's to say as much as the kernel's, and is as measured on macOS 27.2.1
// (tests/kernel/io/kqvnode.c); a call that changes a watched file and was not measured stops
// the run. The files a guest can change are those under the home or a mount, which the host
// knows by a number of its own; the rest are watched and never change.

const (
	noteDelete  = 0x1   // it lost a name
	noteWrite   = 0x2   // it was written, or a directory had a name made or removed in it
	noteExtend  = 0x4   // it grew
	noteAttrib  = 0x8   // what is said of it changed
	noteLink    = 0x10  // how many names it has changed, or a directory's directories
	noteRename  = 0x20  // it was renamed
	noteRevoke  = 0x40  // it was taken from those who had it open, which nothing here does
	noteFunlock = 0x100 // a lock on the whole of it, or an open file's on a part, was given up

	vnodeMeasured = noteDelete | noteWrite | noteExtend | noteAttrib | noteLink | noteRename | noteRevoke | noteFunlock
)

// vnodeWatch is a watch of a file: which file, what it is to be told of, and what has happened
// that it has not been given yet.
type vnodeWatch struct {
	file       hostFile // of a file under the home or a mount, or /dev/null
	path       string   // of any other: nothing here changes it
	ident      uint64   // the descriptor it was asked by, with which it goes
	want, got  uint32
	dispatched bool // EV_DISPATCH delivered the retained flags, with no subsequent post
}

// vnodeSource is such a watch in a kqueue of the work queue's or a workloop's, kept with the
// event that asked for it.
type vnodeSource struct {
	event    kevent
	watch    *vnodeWatch // nil once its descriptor is closed while it is kept (deferred, vanished)
	deferred bool        // taken away while its event was in a thread's hands (see takenAwayLater)
	vanished bool        // its descriptor was closed, which it is to tell once it is enabled (see vnodeClosed)
}

// watchVnode makes the watch an event asks for, or says why not: of what is no descriptor EBADF,
// and of a pipe, a socket and a kqueue EINVAL, as measured.
func (p *Process) watchVnode(c kevent) (*vnodeWatch, int64) {
	f := p.fds[c.ident]
	switch {
	case f == nil:
		return nil, -eBADF
	case isNoFileFD(f):
		return nil, -eINVAL
	case c.fflags&^vnodeMeasured != 0:
		p.unimplemented(fmt.Sprintf("a kqueue's watch of a file for changes that were not measured (fflags %#x)", c.fflags), nil)
		return nil, -eNOSYS
	}
	w := &vnodeWatch{ident: c.ident, want: c.fflags}
	if sf, ok := f.(*symlinkFD); ok {
		// A link opened itself (O_SYMLINK), as notifyd opens /etc and /etc/localtime to watch
		// them. One of the system volume nothing changes, so its watch, like one of a system
		// file's, is never told anything; one of the home, a mount or the data volume is the
		// host's link, which a call that removes or renames its name tells by the link's own
		// file and not what it leads to.
		switch {
		case sf.system:
			w.path = sf.path
		case sf.root != nil && sf.lockID != (hostFile{}):
			// The name may now refer to another link or live only in the base layer.
			w.file = sf.lockID
			p.m.watchedFile(w.file)
		default:
			p.unimplemented("a kqueue's watch of the changes (EVFILT_VNODE) of a link that is no file of the system volume, the home or a mount: "+sf.path, nil)
			return nil, -eNOSYS
		}
		p.m.vnodeWatched, p.m.vnodesMade = true, p.m.vnodesMade+1
		return w, 0
	}
	switch k, path := fdKindOf(f), f.base().path; {
	case k == specialFD:
	case k == hostFD:
		hf := f.(*hostFileFD)
		var st syscall.Stat_t
		if err := syscall.Fstat(hf.host, &st); err != nil {
			return nil, hostErrno(err)
		}
		kind := st.Mode & syscall.S_IFMT
		if kind == syscall.S_IFREG && !p.m.fifos[hostFileOf(&st)] || kind == syscall.S_IFDIR || path == "/dev/null" {
			w.file = hostFileOf(&st)
			p.m.watchedFile(w.file)
			p.m.vnodeWatched, p.m.vnodesMade = true, p.m.vnodesMade+1
			return w, 0
		}
	case (k == dirFD || k == cacheFD || k == dataFD) && path != "":
		w.path = path
		p.m.vnodeWatched, p.m.vnodesMade = true, p.m.vnodesMade+1
		return w, 0
	}
	p.unimplemented("a kqueue's watch of the changes (EVFILT_VNODE) of what is no file or directory of the home, a mount or the system volume: "+f.base().path, nil)
	return nil, -eNOSYS
}

// touchVnode is a change to a watch that is there: what it is to be told of is what the change
// says, whatever else the change is for, and what it has not been given yet it keeps, as measured.
func (p *Process) touchVnode(w *vnodeWatch, c kevent) {
	if c.fflags&^vnodeMeasured != 0 {
		p.unimplemented(fmt.Sprintf("a kqueue's watch of a file for changes that were not measured (fflags %#x)", c.fflags), nil)
	}
	w.want = c.fflags
	w.dispatched = false // filt_vntouch reactivates retained notifications
}

// vnodeWatches calls each for every watch there is, of every process that runs.
func (m *Machine) vnodeWatches(each func(w *vnodeWatch)) {
	if !m.vnodeWatched {
		return
	}
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		// poll watches last for a single wait, independently of the cached kqueues.
		for _, t := range p.threads {
			if t.state == waiting && t.polling != nil {
				for _, w := range t.polling.vnodes {
					got := w.got
					if each(w); w.got != got {
						p.quiet = false
					}
				}
			}
		}
		// A process's watches are its own to make and to end, so they are looked for again
		// only once it has done something (see stir).
		if !p.vnodesKnown || p.vnodesMade != m.vnodesMade { // or a watch was made since, which may be in a queue it shares
			p.vnodes = p.vnodes[:0]
			for _, f := range p.fds {
				uq, ok := f.(*userKqueue)
				if !ok {
					continue
				}
				for _, n := range uq.notes {
					if n.vnode != nil {
						p.vnodes = append(p.vnodes, n.vnode)
					}
				}
			}
			for _, q := range p.kqueues {
				for _, s := range q.vnodes {
					if s.watch != nil {
						p.vnodes = append(p.vnodes, s.watch)
					}
				}
			}
			p.vnodesKnown, p.vnodesMade = true, m.vnodesMade
		}
		for _, w := range p.vnodes {
			got := w.got
			if each(w); w.got != got {
				p.quiet = false // it has an event to be given (watchedVnodes)
			}
		}
	}
}

// everWatched says whether a watch was ever made of a host file. A write through a descriptor of
// one that never was tells no watch anything, and is not looked at further (see vnodeChanging).
// The files are known again from the watches there are where they are not known, as after a
// machine is restored from a snapshot.
func (m *Machine) everWatched(id hostFile) bool {
	if m.vnodeFiles == nil {
		m.vnodeFiles = map[hostFile]bool{}
		m.vnodeWatches(func(w *vnodeWatch) {
			if w.path == "" {
				m.vnodeFiles[w.file] = true
			}
		})
	}
	return m.vnodeFiles[id]
}

func (m *Machine) watchedFile(id hostFile) {
	m.everWatched(id)
	m.vnodeFiles[id] = true
}

// vnodeCheck has every write that the watches are not looked at for checked against them, and
// the run stopped where one would have been told: IPSWRUN_VNODECHECK=1.
var vnodeCheck = os.Getenv("IPSWRUN_VNODECHECK") == "1"

// vnodeTold tells the watches of a file what happened to it.
func (m *Machine) vnodeTold(id hostFile, hint uint32) {
	m.vnodeWatches(func(w *vnodeWatch) {
		if w.path == "" && w.file == id && w.want&hint != 0 {
			w.got |= hint
			w.dispatched = false
		}
	})
}

// vnodeWatching says whether a file under the home or a mount is watched.
func (m *Machine) vnodeWatching(id hostFile) (is bool) {
	m.vnodeWatches(func(w *vnodeWatch) { is = is || w.path == "" && w.file == id })
	return is
}

// vnodeUnmeasured stops the run if a descriptor's file is watched, for something that happened
// to it that a watch would be told of in a way that was not measured.
func (p *Process) vnodeUnmeasured(f fd, what string) {
	if f == nil || !p.m.vnodeWatched {
		return
	}
	watched := false
	if id, _, ok := p.vnodeOf(f); ok {
		watched = p.m.vnodeWatching(id)
	} else if _, isHost := f.(*hostFileFD); !isHost {
		if path := f.base().path; path != "" {
			p.m.vnodeWatches(func(w *vnodeWatch) { watched = watched || w.path == path })
		}
	}
	if watched {
		p.unimplemented(what+", of a file a kqueue watches for its changes (EVFILT_VNODE): what the watch is told was not measured", nil)
	}
}

// vnodeOf is the host's file of a descriptor, and how long it is.
func (p *Process) vnodeOf(f fd) (hostFile, int64, bool) {
	hf, ok := f.(*hostFileFD)
	var st syscall.Stat_t
	if !ok || syscall.Fstat(hf.host, &st) != nil {
		return hostFile{}, 0, false
	}
	return hostFileOf(&st), st.Size, true
}

// vnodeClosed is a descriptor of a process closed: the watches that were asked by it go with
// it, even where another descriptor of the same open file stays, as measured, but for one of
// libdispatch's kind that asked to be told when what it watches is gone (EV_VANISHED), which
// is kept, as measured on macOS 27.2 on a kqueue of a program's own
// (tests/kernel/io/kqlater.c) and as xnu's knote_fdclose has it of every kqueue:
//
//   - one taken away with its event out, or that was to happen once and has, stays as it is,
//     to go with its last event when it is enabled;
//   - one that is enabled says at once that what it watched is gone (vanishedEvent), in place
//     of an event of its that waits, and is kept from then on as one taken away with its event
//     out is;
//   - one that is disabled, as one is whose event is out, says so once it is enabled.
//
// One that did not ask goes, whatever it was kept for. What has happened to the file is no
// longer any of theirs. A process that has ended tells nothing.
func (p *Process) vnodeClosed(n uint64) {
	if !p.m.vnodeWatched {
		return
	}
	for _, f := range p.fds {
		if uq, ok := f.(*userKqueue); ok {
			uq.notes = slices.DeleteFunc(uq.notes, func(note *knote) bool {
				if note.event.filter != filterVnode || note.event.ident != n || note.vnode == nil {
					return false
				}
				if !note.vanish || p.exited {
					return true
				}
				// The detached knote retains both flag words for proc_info.
				note.event.fflags, note.flags = note.vnode.want, note.vnode.got
				note.vnode, note.vanished = nil, true
				uq.changes++
				return false
			})
		}
	}
	for _, q := range p.kqueues {
		keys := slices.SortedFunc(maps.Keys(q.vnodes), func(a, b pipeWatch) int {
			return cmp.Or(cmp.Compare(a.ident, b.ident), cmp.Compare(a.udata, b.udata))
		})
		for _, key := range keys {
			s := q.vnodes[key]
			if key.ident != n || s.watch == nil {
				continue
			}
			same := func(e kevent) bool { return e.filter == key.filter && e.ident == key.ident && e.udata == key.udata }
			if s.event.flags&evVanished == 0 || s.event.flags&dispatched != dispatched || p.exited {
				delete(q.vnodes, key)
				q.ready = slices.DeleteFunc(q.ready, same)
				continue
			}
			s.watch = nil
			if s.deferred {
				continue
			}
			if waiting := slices.ContainsFunc(q.ready, same); waiting || s.event.flags&evDisable == 0 {
				q.ready = append(slices.DeleteFunc(q.ready, same), vanishedEvent(s.event))
				s.event.flags |= evDisable
				s.deferred = true
				continue
			}
			s.vanished = true
		}
	}
}

// changeVnode takes a change to a watch of a file in a kqueue of the work queue's or a
// workloop's, where libdispatch keeps the watches of its sources: errors on EV_ADD (EBADF,
// EINVAL) and missing watches (ENOENT) are reported in q.errors as measured on macOS 27.2.1.
func (p *Process) changeVnode(q *kqueue, c kevent) {
	key := pipeWatch{c.filter, c.ident, c.udata}
	s := q.vnodes[key]
	waiting := slices.ContainsFunc(q.ready, func(e kevent) bool {
		return e.filter == key.filter && e.ident == key.ident && e.udata == key.udata
	})
	switch {
	case s != nil && c.flags&evDelete != 0 && !waiting && takenAwayLater(s.event, c, s.event.flags&evDisable != 0):
		// Its event is in a thread's hands, or it was disabled: it stays until enabled.
		s.deferred = true
		refused := c
		refused.flags, refused.data = c.flags|evError, eINPROGRESS
		q.errors = append(q.errors, refused)
	case s != nil && c.flags&evDelete != 0:
		delete(q.vnodes, key)
		q.ready = slices.DeleteFunc(q.ready, func(e kevent) bool {
			return e.filter == key.filter && e.ident == key.ident && e.udata == key.udata
		})
	case s != nil && s.deferred:
		if c.flags&evEnable != 0 {
			q.ready = append(q.ready, lastEvent(s.event))
			delete(q.vnodes, key)
		}
	case s != nil && s.vanished:
		// Its descriptor is gone, which it says now that it is enabled, and is kept for its
		// last event from then on (see vnodeClosed).
		if c.flags&evEnable != 0 {
			q.ready = append(q.ready, vanishedEvent(s.event))
			s.vanished, s.deferred = false, true
		}
	case s == nil && c.flags&evAdd == 0:
		// Callers requesting a receipt (EV_RECEIPT) receive EV_ERROR with ENOENT; workqueue
		// thread return (WQOPS_THREAD_WORKLOOP_RETURN) cleans up vanished sources with EV_DELETE
		// without EV_RECEIPT and expects no refused-change error.
		if c.flags&evReceipt != 0 {
			refused := c
			refused.flags, refused.data = c.flags|evError, eNOENT
			q.errors = append(q.errors, refused)
		}
	case s == nil:
		w, errno := p.watchVnode(c)
		if errno != 0 {
			if errno != -eNOSYS {
				refused := c
				refused.flags, refused.data = c.flags|evError, -errno
				q.errors = append(q.errors, refused)
			}
			return
		}
		if q.vnodes == nil {
			q.vnodes = map[pipeWatch]*vnodeSource{}
		}
		q.vnodes[key] = &vnodeSource{event: c, watch: w}
	default:
		p.touchVnode(s.watch, c)
		switch {
		case c.flags&evEnable != 0:
			s.event.flags &^= evDisable
		case c.flags&evDisable != 0:
			// What it had waiting is taken off the queue and told again once it is enabled
			// (xnu's knote_disable, from the source and not measured).
			s.event.flags |= evDisable
			if s.watch != nil {
				for _, e := range q.ready {
					if e.filter == key.filter && e.ident == key.ident && e.udata == key.udata {
						s.watch.got |= e.fflags
					}
				}
			}
			q.unready(key.filter, key.ident, key.udata, false)
		}
	}
}

// watchedVnodes makes an event of every file a kqueue watches that something has happened to.
func (p *Process) watchedVnodes(q *kqueue) {
	if len(q.vnodes) == 0 {
		return
	}
	keys := slices.SortedFunc(maps.Keys(q.vnodes), func(a, b pipeWatch) int {
		return cmp.Or(cmp.Compare(a.ident, b.ident), cmp.Compare(a.udata, b.udata))
	})
	for _, key := range keys {
		s := q.vnodes[key]
		if s.deferred || s.watch == nil || s.watch.got == 0 || s.event.flags&evDisable != 0 || slices.ContainsFunc(q.ready, func(e kevent) bool { return e.filter == key.filter && e.ident == key.ident && e.udata == key.udata }) {
			continue
		}
		event := s.event
		event.flags &^= evAdd | evEnable | evVanished // what was asked for, not what happened
		event.fflags, event.data = s.watch.got, 0
		if s.event.flags&evClear != 0 {
			s.watch.got = 0
		}
		q.ready = append(q.ready, event)
		switch {
		case s.event.flags&evOneshot != 0 && s.event.flags&dispatched == dispatched:
			s.event.flags |= evDisable
			s.deferred = true // kept until its event is answered (see takenAwayLater)
		case s.event.flags&evOneshot != 0:
			delete(q.vnodes, key)
		case s.event.flags&evDispatch != 0:
			s.event.flags |= evDisable
		}
	}
}

// vnodeTeller tells the watches of what a call did, or, for a call that was not measured,
// stops the run if a watch would be told of it.
type vnodeTeller struct {
	p          *Process
	unmeasured string // the call, if what it tells was not measured
}

func (v vnodeTeller) told(id hostFile, hint uint32) {
	if v.unmeasured == "" {
		v.p.m.vnodeTold(id, hint)
	} else if v.p.m.vnodeWatching(id) {
		v.stop()
	}
}

func (v vnodeTeller) stop() {
	what := v.unmeasured
	if what == "" {
		what = "a change"
	}
	v.p.unimplemented(what+" to a file or a directory that a kqueue watches for its changes (EVFILT_VNODE), in a way that was not measured", nil)
}

// stopIfWatched stops for a change of a kind that was not measured, if it is to a watched file.
func (v vnodeTeller) stopIfWatched(ids ...hostFile) bool {
	if slices.ContainsFunc(ids, v.p.m.vnodeWatching) {
		v.stop()
		return true
	}
	return false
}

// vnodeNamed is what a path names under the home or a mount, as the host has it.
func (p *Process) vnodeNamed(path string, follow bool) (syscall.Stat_t, hostFile, bool) {
	var st syscall.Stat_t
	if path == "" {
		return st, hostFile{}, false
	}
	t, id, errno := p.changeable(path, follow)
	if errno != 0 || t.statRaw(follow, &st) != nil {
		return st, hostFile{}, false
	}
	return st, id, true
}

// vnodeParent is the directory a path's last name is in, if that is under the home or a mount.
func (p *Process) vnodeParent(path string) (hostFile, bool) {
	if path == "" {
		return hostFile{}, false
	}
	_, id, ok := p.vnodeNamed(pathpkg.Dir(p.absolute(path)), true)
	return id, ok
}

func isDir(st *syscall.Stat_t) bool { return st.Mode&syscall.S_IFMT == syscall.S_IFDIR }

// vnodeChanging is a call about to be made while a kqueue watches a file: what is to be done
// once it has been, to tell the watches of what it did. What looking at the names costs the
// call (see blockedAt) is put back as it was.
func (p *Process) vnodeChanging(name string, a []uint64) (after func(r int64)) {
	change := vnodeChanges[name]
	if !p.m.vnodeWatched || change == nil {
		return nil
	}
	if vnodeWrites[name] {
		// A write through a descriptor tells the watches of its file only, which is looked at
		// once (see identity), and not at all past here if no watch was ever made of it.
		hf, ok := p.fds[a[0]].(*hostFileFD)
		if !ok {
			return nil
		}
		id, ok := hf.identity()
		if !ok {
			return nil
		}
		if !p.m.everWatched(id) {
			if vnodeCheck {
				if now, _, ok := p.vnodeOf(hf); !ok || now != id {
					stopf("IPSWRUN_VNODECHECK: descriptor %d of %s is of %v, but was known as of %v", a[0], hf.path, now, id)
				}
				if p.m.vnodeWatching(id) {
					stopf("IPSWRUN_VNODECHECK: %s of %s, which a watch is of, was not to be told", name, hf.path)
				}
			}
			return nil
		}
	}
	any := false
	p.m.vnodeWatches(func(*vnodeWatch) { any = true })
	if !any {
		return nil
	}
	saved := p.pathWalk
	restore := func() { p.pathWalk = saved }
	defer restore()
	defer func() { // an argument that is nowhere, or a name that cannot be read, is the call's to refuse
		if r := recover(); r != nil {
			if !callsOwn(r) {
				panic(r)
			}
			after = nil
		}
	}()
	then := change(vnodeCall{p: p, a: a, v: vnodeTeller{p: p}, other: vnodeTeller{p: p, unmeasured: name}})
	if then == nil {
		return nil
	}
	return func(r int64) {
		saved = p.pathWalk
		defer restore()
		then(r)
	}
}

// vnodeCall is a call that may change a file, as its entry in vnodeChanges sees it: v tells the
// watches as measured, and other stops the run where a watch would be told of a way of changing
// a file that was not measured.
type vnodeCall struct {
	p        *Process
	a        []uint64
	v, other vnodeTeller
}

func (c vnodeCall) path(i int) string { return c.p.cstr(c.a[i]) }
func (c vnodeCall) at(i int) string   { return c.p.pathAt(c.a[i], c.a[i+1]) }

// vnodeChanges is what each call that changes a file tells the watches, as measured, by the
// call's name; a call it has no entry for tells them nothing, and is not looked at (see
// vnodeChanging). The calls that do the same by another way and were not measured stop if a
// watch would be told.
var vnodeChanges = map[string]func(c vnodeCall) func(r int64){}

func vnodeChange(do func(c vnodeCall) func(r int64), names ...string) {
	for _, name := range names {
		if vnodeChanges[name] != nil {
			panic("two entries for " + name + " in vnodeChanges")
		}
		vnodeChanges[name] = do
	}
}

// vnodeWrites are the calls of vnodeChanges that tell the watches of the file of the descriptor
// that is their first argument, and of nothing else (see written).
var vnodeWrites = map[string]bool{}

func vnodeWrite(do func(c vnodeCall) func(r int64), names ...string) {
	vnodeChange(do, names...)
	for _, name := range names {
		vnodeWrites[name] = true
	}
}

func init() {
	const noFollow, removeDir = 0x20, 0x80 // AT_SYMLINK_NOFOLLOW, AT_REMOVEDIR
	// a guarded write is told of as a write is: as measured
	vnodeWrite(func(c vnodeCall) func(int64) { return c.v.written(c.a[0], noteWrite) },
		"write", "pwrite", "writev", "guarded_write_np", "guarded_pwrite_np", "guarded_writev_np")
	vnodeWrite(func(c vnodeCall) func(int64) { return c.other.written(c.a[0], noteWrite) }, "pwritev")
	vnodeChange(func(c vnodeCall) func(int64) {
		// A Mac tells of a write when msync writes out a page that was written through a mapping
		// shared with the file, and of nothing when none was: as measured (see sysMsync).
		return func(r int64) {
			for _, id := range c.p.msynced {
				if r == 0 {
					c.v.told(id, noteWrite)
				}
			}
		}
	}, "msync")
	vnodeWrite(func(c vnodeCall) func(int64) { return c.v.written(c.a[0], noteAttrib) }, "ftruncate", "guarded_ftruncate_np")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.resized(c.path(0)) }, "truncate")
	// guarded_open_np was measured identical to open on macOS 27.2.1, and the opens that give a
	// class of protection too as well (tests/kernel/io/kqopens.c)
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.opened(c.path(0), c.a[1]) }, "open", "open_dprotected_np")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.opened(c.at(0), c.a[2]) }, "openat", "openat_dprotected_np")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.opened(c.path(0), c.a[3]) }, "guarded_open_np", "guarded_open_dprotected_np")
	vnodeChange(func(c vnodeCall) func(int64) { return c.other.opened(c.path(0), c.a[1]) }, "open_extended")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.touched(c.path(0), true) }, "chmod", "chown", "utimes", "chflags")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.touched(c.path(0), false) }, "lchown")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.touched(c.at(0), c.a[3]&(noFollow|atNoFollowAny) == 0) }, "fchmodat", "fchflagsat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.touched(c.at(0), c.a[4]&(noFollow|atNoFollowAny) == 0) }, "fchownat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.touched(c.path(0), c.a[5]&1 == 0) }, "setxattr")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.touched(c.path(0), c.a[2]&1 == 0) }, "removexattr")
	vnodeChange(func(c vnodeCall) func(int64) {
		return c.v.touched(c.path(0), c.a[4]&(optNoFollow|optNoFollowAny) == 0)
	}, "setattrlist")
	vnodeChange(func(c vnodeCall) func(int64) {
		return c.v.touched(c.at(0), c.a[5]&(optNoFollow|optNoFollowAny) == 0)
	}, "setattrlistat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.other.touched(c.path(0), true) }, "chmod_extended")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.touchedFD(c.a[0]) },
		"fchmod", "fchown", "futimes", "fchflags", "fsetxattr", "fremovexattr", "fsetattrlist")
	vnodeChange(func(c vnodeCall) func(int64) { return c.other.touchedFD(c.a[0]) }, "fchmod_extended", "fcopyfile")
	vnodeChange(func(c vnodeCall) func(int64) {
		if fsctlTellsNothing[c.a[1]] {
			return nil
		}
		return c.other.touchedFD(c.a[0])
	}, "ffsctl")
	vnodeChange(func(c vnodeCall) func(int64) {
		if fsctlTellsNothing[c.a[1]] {
			return nil
		}
		return c.other.touched(c.path(0), c.a[3]&1 == 0)
	}, "fsctl")
	vnodeChange(func(c vnodeCall) func(int64) {
		if fsctlTellsNothing[c.a[2]] {
			return nil
		}
		return c.other.touched(c.at(0), c.a[4]&1 == 0)
	}, "fsctlat")
	vnodeChange(func(c vnodeCall) func(int64) {
		one, two := c.other.touched(c.path(0), true), c.other.touched(c.path(1), true)
		return func(r int64) { one(r); two(r) }
	}, "exchangedata")
	vnodeChange(func(c vnodeCall) func(int64) {
		if c.a[1] == 42 || c.a[1] == 43 || c.a[1] == 100 { // F_PREALLOCATE, F_SETSIZE, F_TRIM_ACTIVE_FILE
			return vnodeTeller{p: c.p, unmeasured: fmt.Sprintf("fcntl %d", c.a[1])}.touchedFD(c.a[0])
		}
		return nil
	}, "fcntl")
	vnodeChange(func(c vnodeCall) func(int64) {
		if c.a[3]&0x1000 == 0 { // of a file
			return c.v.mapped(c.a[4], c.a[3]&1 != 0)
		}
		return nil
	}, "mmap")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.removed(c.path(0), false) }, "unlink")
	vnodeChange(func(c vnodeCall) func(int64) { return c.other.removed(c.path(0), false) }, "delete")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.removed(c.path(0), true) }, "rmdir")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.removed(c.at(0), c.a[2]&removeDir != 0) }, "unlinkat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.made(c.path(0), noteWrite|noteLink) }, "mkdir")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.made(c.at(0), noteWrite|noteLink) }, "mkdirat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.made(c.path(1), noteWrite) }, "symlink")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.made(c.at(1), noteWrite) }, "symlinkat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.made(c.path(0), noteWrite) }, "mkfifo")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.made(c.at(0), noteWrite) }, "mkfifoat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.made(c.at(2), noteWrite) }, "clonefileat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.other.made(c.at(1), noteWrite) }, "fclonefileat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.other.made(c.path(0), noteWrite) }, "mknod", "mkdir_extended", "mkfifo_extended")
	vnodeChange(func(c vnodeCall) func(int64) { return c.other.made(c.at(0), noteWrite) }, "mknodat")
	vnodeChange(func(c vnodeCall) func(int64) {
		if f := c.p.fds[c.a[0]]; f != nil && c.a[2] > 2 && c.a[2] <= 256 {
			if _, ok := f.(*socketFD); ok {
				if name := c.p.read(c.a[1], c.a[2]); name[1] == 1 { // of the local domain: a name in a directory
					at, _, _ := bytesCut(name[2:])
					return c.v.made(at, noteWrite)
				}
			}
		}
		return nil
	}, "bind")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.linked(c.path(1)) }, "link")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.linked(c.at(2)) }, "linkat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.renamed(c.path(0), c.path(1), 0) }, "rename")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.renamed(c.at(0), c.at(2), 0) }, "renameat")
	vnodeChange(func(c vnodeCall) func(int64) { return c.v.renamed(c.at(0), c.at(2), c.a[4]) }, "renameatx_np")
	vnodeChange(func(c vnodeCall) func(int64) {
		// told of as an open of its path is, as measured as root in a virtual machine (macOS 27.2)
		if file, errno := c.p.fileByID(c.a[0], c.a[1]); errno == 0 && c.p.mayOpenByID() {
			return c.v.opened(file, c.a[2])
		}
		return nil
	}, "openbyid_np")
	vnodeChange(func(c vnodeCall) func(int64) {
		return func(r int64) {
			if r >= 0 {
				c.other.stop()
			}
		}
	}, "copyfile")
}

// fsctlTellsNothing are the fsctl requests that only ask, of which a watch of the file is told
// nothing: as measured of a user's file and directory on macOS 27.3 with every note asked for,
// each request that succeeded there (FSIOC_FD_ONLY_OPEN_ONCE, which XNU answers itself, by the
// source changing nothing, vfs_syscalls.c:13369; the rest APFS's).
var fsctlTellsNothing = map[uint64]bool{
	fsctlOnlyOpenOnce: true, fsctlVolumeUUID: true, fsctlInternalFlags: true,
	fsctlGetDirSize: true, fsctlGetDirSizeExt: true, fsctlDirStats: true,
	fsctlGetVeryLowDisk: true, fsctlGetLowDisk: true, fsctlGetNearLowDisk: true, fsctlGetDesiredDisk: true, fsctlVolumeStatus: true,
}

// bytesCut is the string before the first zero byte.
func bytesCut(b []byte) (string, []byte, bool) {
	if at := slices.Index(b, 0); at >= 0 {
		return string(b[:at]), b[at+1:], true
	}
	return string(b), nil, false
}

// written is a write through a descriptor, of however many bytes and of none (write), or its
// file cut or grown (attrib): and if the file is longer for it, that it grew, which is told
// apart, as measured.
func (v vnodeTeller) written(n uint64, hint uint32) func(int64) {
	f := v.p.fds[n]
	id, before, ok := v.p.vnodeOf(f)
	if !ok {
		return nil
	}
	return func(r int64) {
		if r < 0 {
			return
		}
		v.told(id, hint)
		if _, now, ok := v.p.vnodeOf(f); ok && now > before {
			v.told(id, noteExtend)
		}
	}
}

// resized is a file cut or grown by its name.
func (v vnodeTeller) resized(path string) func(int64) {
	st, id, ok := v.p.vnodeNamed(path, true)
	if !ok {
		return nil
	}
	return func(r int64) {
		if r != 0 {
			return
		}
		v.told(id, noteAttrib)
		if now, _, ok := v.p.vnodeNamed(path, true); ok && now.Size > st.Size {
			v.told(id, noteExtend)
		}
	}
}

// opened is an open: of a file it makes, the directory is told that it was written; of a file
// that is there and that it empties, the file that what is said of it changed, emptied or not,
// whether it is opened to write or only to read.
func (v vnodeTeller) opened(path string, flags uint64) func(int64) {
	const create, truncate = 0x200, 0x400
	if flags&(create|truncate) == 0 || path == "" {
		return nil
	}
	// The name as it is, and, only if it is a link that is followed, what it leads to: of any
	// other name, which is there or not whether it is followed or not, the two are the same,
	// and each is a walk of the whole path.
	st, id, link := v.p.vnodeNamed(path, false)
	there := link
	if link && st.Mode&syscall.S_IFMT == syscall.S_IFLNK && openFollows(path, flags) {
		st, id, there = v.p.vnodeNamed(path, true)
	}
	parent, ok := v.p.vnodeParent(path)
	return func(r int64) {
		switch {
		case r < 0:
		case !there && link: // made where a link leads, in a directory that was not looked for
			v.stop()
		case !there && ok && flags&create != 0:
			v.told(parent, noteWrite)
		case there && flags&truncate != 0 && st.Mode&syscall.S_IFMT == syscall.S_IFREG: // to read or to write, as measured
			v.told(id, noteAttrib)
		}
	}
}

// touched is a change to what is said of a file, by its name: who may use it, whose it is, its
// times, its flags and its attributes, whether or not it is other for it.
func (v vnodeTeller) touched(path string, follow bool) func(int64) {
	_, id, ok := v.p.vnodeNamed(path, follow)
	if !ok {
		return nil
	}
	return func(r int64) {
		if r >= 0 {
			v.told(id, noteAttrib)
		}
	}
}

func (v vnodeTeller) touchedFD(n uint64) func(int64) {
	id, _, ok := v.p.vnodeOf(v.p.fds[n])
	if !ok {
		return nil
	}
	return func(r int64) {
		if r >= 0 {
			v.told(id, noteAttrib)
		}
	}
}

// mapped is a file mapped into memory, which says that what is said of it changed, as
// measured of mappings to read, of one to write for the process alone and of one shared with
// the file to be written through. What is written through a shared mapping a Mac tells of
// nothing until it writes it out (msync was measured to; when else it does was not).
func (v vnodeTeller) mapped(n uint64, shared bool) func(int64) {
	f := v.p.fds[n]
	if f == nil {
		return nil
	}
	return func(r int64) {
		if r < 0 {
			return
		}
		id, _, ok := v.p.vnodeOf(f)
		switch {
		case !ok || f.base().path == "/dev/null":
			v.p.vnodeUnmeasured(f, "mmap")
		default: // one shared with the file to be written through too, as measured; what is written through it is told of at msync
			v.told(id, noteAttrib)
		}
	}
}

// removed is a name removed: the file is told that it lost a name, the last or not, and the
// directory that it was written, and that it has a directory less if that is what went.
func (v vnodeTeller) removed(path string, directory bool) func(int64) {
	_, id, ok := v.p.vnodeNamed(path, false)
	parent, in := v.p.vnodeParent(path)
	return func(r int64) {
		if r != 0 {
			return
		}
		if ok {
			v.told(id, noteDelete|noteLink)
		}
		if in && directory {
			v.told(parent, noteWrite|noteLink)
		} else if in {
			v.told(parent, noteWrite)
		}
	}
}

// made is a name made in a directory: a directory (which is one more for the directory it is
// in), a link by name, a named pipe, a socket's name, a copy that shares its content.
func (v vnodeTeller) made(path string, hint uint32) func(int64) {
	parent, ok := v.p.vnodeParent(path)
	if !ok {
		return nil
	}
	return func(r int64) {
		if r == 0 {
			v.told(parent, hint)
		}
	}
}

// VNOP_LINK posts NOTE_LINK to the inode that gained a name and NOTE_WRITE
// to its new parent. Looking up the new name without following it identifies
// that inode for both link and either mode of linkat (macOS 27.2.1).
func (v vnodeTeller) linked(to string) func(int64) {
	parent, in := v.p.vnodeParent(to)
	return func(r int64) {
		if r != 0 {
			return
		}
		if _, id, ok := v.p.vnodeNamed(to, false); ok {
			v.told(id, noteLink)
		}
		if in {
			v.told(parent, noteWrite)
		}
	}
}

// renamed is a rename. What was renamed is told so; the directories it left and came to are
// told that they were written, and, where a directory went from one to another, that they have
// one less and one more; what was at the new name is told that it lost a name, and no more
// than that. Two files of one directory renamed each for the other are told of as the first
// renamed over the second. All as measured, and as post_rename has it in bsd/vfs/kpi_vfs.c.
// Not measured, and stopping if any of them is watched: a directory renamed over another, a
// file renamed over one with other names, two exchanged that are directories or in two
// directories, and a rename told how in any other way.
func (v vnodeTeller) renamed(from, to string, how uint64) func(int64) {
	const swap, exclusive = 2, 4
	fst, fid, fok := v.p.vnodeNamed(from, false)
	tst, tid, tok := v.p.vnodeNamed(to, false)
	fp, fin := v.p.vnodeParent(from)
	tp, tin := v.p.vnodeParent(to)
	return func(r int64) {
		if r != 0 || !fok || !fin || !tin || tok && tid == fid {
			return
		}
		hint := uint32(noteWrite)
		switch {
		case how != 0 && how != swap && how != exclusive,
			how == swap && (!tok || isDir(&fst) || isDir(&tst) || fp != tp || fst.Nlink > 1 || tst.Nlink > 1),
			tok && (isDir(&fst) || isDir(&tst) || tst.Nlink > 1):
			if !v.stopIfWatched(fid, fp, tp) && tok {
				v.stopIfWatched(tid)
			}
			return
		case isDir(&fst) && fp != tp:
			hint |= noteLink
		}
		v.told(fp, hint)
		if tp != fp {
			v.told(tp, hint)
		}
		if tok {
			v.told(tid, noteDelete)
		}
		v.told(fid, noteRename)
	}
}
