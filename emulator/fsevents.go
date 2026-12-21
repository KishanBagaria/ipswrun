package emulator

import (
	"bytes"
	"fmt"
	"math/bits"
	pathpkg "path"
	"slices"
	"strings"
	"syscall"

	"time"
)

// /dev/fsevents is the device by which the kernel tells of every change to a file: root opens
// it and asks it for a descriptor of its own (FSEVENTS_CLONE), from which it then reads a
// record for each change, of whichever process. fseventsd, coreservicesd and mds read it. It
// is here as bsd/vfs/vfs_fsevents.c has it and as measured as root on macOS 27.2
// (tests/kernel/files/fsevents.c). Which calls tell what is measured, since it is the file
// system's to say as much as the kernel's: see changes. An iPhone's could not be measured,
// and there is none on one here.
const fseventsDevice = "/dev/fsevents"

// The kinds of change, and the kinds of what a record says of one.
const (
	fseCreateFile, fseDelete, fseStatChanged, fseRename, fseContentModified  = 0, 1, 2, 3, 4
	fseFinderInfo, fseCreateDir, fseChown, fseXattrModified, fseXattrRemoved = 6, 7, 8, 9, 10
	fseModeLinked                                                            = 0x80000000 // in a file's mode: it has, or has had, more than one name (FSE_MODE_HLINK)
	fseCloned, fseKinds, fseDropped                                          = 14, 16, 999

	fseString, fseInt64, fseIno, fseUID, fseDev, fseMode, fseGID, fseFinfo, fseDone = 2, 5, 7, 8, 9, 0xa, 0xb, 0xc, 0xb33f

	fseClone, fseDeviceFilter, fseCompact, fseExtended, fseCurrentID = 0x80187301, 0x800c7364, 0x20007365, 0x20007366, 0x40087367
	fseWatchers, fseDefaultDepth, fseLeastRoom                       = 8, 4096, 2048
)

// fseInfo is what a record says of a file beside its path.
type fseInfo struct {
	dev  uint32
	ino  uint64
	mode uint32
	uid  uint32
}

// fsePart is a file a change is of: a rename is of two, and what it is renamed to has nothing
// said of it if nothing was there.
type fsePart struct {
	path string
	info *fseInfo
}

type fsEvent struct {
	kind  int32
	pid   int32
	parts []fsePart
	time  uint64
}

// fseWatcher is a descriptor of the device's giving: the kinds it wants, and the changes
// that it has not read yet.
type fseWatcher struct {
	refFD
	want     []int8
	depth    int
	queue    []*fsEvent
	dropped  bool
	compact  bool
	entitled bool // an Apple service, which is not held to keeping up and is told of every directory
	skip     []uint32
	latest   uint64
	reader   *fseReader
}

func (fseWatcher) sendable() bool { return false }
func (w *fseWatcher) selectCheck(writing bool) (bool, bool) {
	return true, !writing && len(w.queue) > 0
}
func (w *fseWatcher) drop(p *Process) { p.fseventsClosed(w) }
func (w *fseWatcher) read(p *Process, a []uint64) int64 {
	return p.fseventsRead(w, a[1], a[2])
}
func (w *fseWatcher) ioctl(p *Process, a []uint64) int64 {
	return p.fseventsIoctl(w, a)
}
func (w *fseWatcher) polled(_ *Process, events uint16) (uint16, bool) {
	if len(w.queue) > 0 {
		return events & pollIn, true
	}
	return 0, true
}

// fseDeviceFD is an open descriptor for /dev/fsevents itself.
type fseDeviceFD struct {
	refFD
}

func (fseDeviceFD) selectCheck(writing bool) (bool, bool) { return true, !writing }
func (fseDeviceFD) polled(_ *Process, events uint16) (uint16, bool) {
	return events & (pollReading | pollWriting), true
}
func (fseDeviceFD) fsync(*Process) int64 { return 0 }
func (fseDeviceFD) read(*Process, []uint64) int64 {
	return -eIO
}
func (f *fseDeviceFD) write(p *Process, a []uint64) int64 {
	if f.flags&3 == 0 {
		return -eBADF
	}
	p.unimplemented("a write to /dev/fsevents, which tells the kernel of changes it is to tell of", a)
	return -eNOSYS
}
func (fseDeviceFD) lseek(p *Process, off int64, whence int32, a []uint64) int64 {
	if off != 0 || whence != 1 {
		p.unimplemented("lseek of /dev/fsevents to anywhere but where it is", a)
	}
	return 0
}
func (fseDeviceFD) fstat(*Process) ([]byte, int64) { return fseventsStat(), 0 }
func (f *fseDeviceFD) ioctl(p *Process, a []uint64) int64 {
	return p.fseventsIoctl(f, a)
}

// fseReader is a thread that waits in read for a change.
type fseReader struct {
	p     *Process
	t     *thread
	order uint64
	buf   uint64
	room  uint64
}

// fsEvents is what the machine keeps of the device: who watches, and the last change that
// may stand for one like it that follows (see tell).
type fsEvents struct {
	watchers []*fseWatcher
	last     struct {
		kind  int32
		pid   int32
		path  string
		time  time.Time
		event *fsEvent
	}
	mapped bool // a file open to be written to was mapped shared before anything watched
	// linked are the files that have had more than one name, by device and number: a Mac
	// says so of every change to one from then on, though it has one name again. anyName is
	// set while a change is told that was measured of a file with several names.
	linked  map[[2]uint64]bool
	anyName bool
}

func (m *Machine) filesWatched() bool { return m.watchPaths || len(m.fse.watchers) != 0 }

// A WatchPaths job needs events only in its own subtree. Avoid applying
// the device's restrictions to unrelated files when no reader has it open.
func (m *Machine) needsFileEvent(path string) bool {
	return len(m.fse.watchers) != 0 || m.watchPaths && slices.ContainsFunc(m.pathJobs, func(j *pathJob) bool { return j.watches(path) })
}

// fseventsInfo describes the device: a device of characters, root's, for
// anybody to read, of kind 14, as measured on macOS 27.2 (the kernel gives the kinds out as it
// starts, so another release may have another).
func fseventsInfo() fileInfo {
	return devfsChar(fseventsDevice, 0o644, Owner{}, 14<<24)
}

func fseventsStat() []byte { return statBuf(fseventsInfo(), user{}) }

// fseventsNamed says whether a path names the device, which only a Mac has here.
func (p *Process) fseventsNamed(path string) bool {
	return !p.cache.Platform.Embedded() && p.absolute(path) == fseventsDevice
}

// openFsevents opens the device: root's alone, as its driver has it (EPERM), after the file's
// own mode has refused a user who would write (EACCES), as measured.
func (p *Process) openFsevents(path string, flags uint64) (int64, bool) {
	if !p.fseventsNamed(path) {
		return 0, false
	}
	switch {
	case p.uid != 0 && flags&3 != 0:
		return -eACCES, true
	case p.uid != 0:
		return -ePERM, true
	}
	n := p.newFD(&fseDeviceFD{refFD: refFD{fdBase: fdBase{path: fseventsDevice, flags: uint32(flags) & 3}, refs: 1}})
	if flags&0x1000000 != 0 { // O_CLOEXEC
		p.cloexec[n] = true
	}
	return int64(n), true
}

// fseventsIoctl is ioctl of the device and of a watcher's descriptor.
func (p *Process) fseventsIoctl(f fd, a []uint64) int64 {
	cmd, arg := uint32(a[1]), a[2]
	if _, isDev := f.(*fseDeviceFD); isDev {
		if cmd != fseClone {
			return -eINVAL
		}
		return p.fseventsClone(arg)
	}
	w := f.(*fseWatcher)
	switch cmd {
	case 0x8004667e, 0x8004667d: // FIONBIO, FIOASYNC: taken, by the source
	case fseCompact:
		w.compact = true
	case fseExtended: // what kind a record says then has, above it, whether changes were put together or lost: neither happens to one here
	case fseCurrentID:
		p.write(arg, le64(w.latest))
	case fseDeviceFilter:
		b := p.read(arg, 12)
		count, list := le.Uint32(b), le.Uint64(b[4:])
		if count > 256 {
			return -eINVAL
		}
		w.skip = nil
		for i := uint64(0); i < uint64(count); i++ {
			w.skip = append(w.skip, p.u32(list+4*i))
		}
	default:
		return -eINVAL
	}
	return 0
}

// fseventsClone is FSEVENTS_CLONE, {a list of bytes, one for each kind of change: whether it
// is wanted; how many; how deep the queue is; where the descriptor goes}. With nowhere for the
// descriptor to go the call fails (EFAULT) and the watcher and its descriptor are there all
// the same, as measured by the number of the next.
func (p *Process) fseventsClone(arg uint64) int64 {
	b := p.read(arg, 24)
	list, count, depth, out := le.Uint64(b), int32(le.Uint32(b[8:])), int32(le.Uint32(b[12:])), le.Uint64(b[16:])
	if count <= 0 || count > 4096 {
		return -eINVAL
	}
	want := p.read(list, uint64(count))
	if depth <= 0 || depth > 100*fseDefaultDepth {
		depth = fseDefaultDepth
	}
	if p.m.fse.mapped {
		p.unimplemented("a watcher of the files' changes (/dev/fsevents) after a file open to be written to was mapped shared, whose unmapping a Mac tells of", nil)
		return -eNOSYS
	}
	if len(p.m.fse.watchers) >= fseWatchers { // by the source: a Mac's own daemons hold some of them
		return -eNOSPC
	}
	w := &fseWatcher{
		refFD:    refFD{fdBase: fdBase{flags: 2, state: &status{flags: 2}}, refs: 1},
		depth:    int(depth),
		entitled: strings.Contains(p.entitlements, "<key>com.apple.private.vfs.fsevents-"),
	}
	for _, wanted := range want {
		w.want = append(w.want, int8(wanted))
	}
	p.m.fse.watchers = append(p.m.fse.watchers, w)
	n := p.newFD(w)
	p.write(out, le32(uint32(n)))
	p.note("  a watcher of the files' changes, as descriptor %d", n)
	return 0
}

// fseventsClosed is the last descriptor of a watcher closed: it watches no more, and a read
// that waits on it ends with nothing, by the source.
func (p *Process) fseventsClosed(w *fseWatcher) {
	if w.refs--; w.refs > 0 {
		return
	}
	p.m.fse.watchers = slices.DeleteFunc(p.m.fse.watchers, func(o *fseWatcher) bool { return o == w })
	if r := w.waiting(); r != nil {
		r.t.answer = &result{}
		r.t.wake()
	}
	w.reader = nil
}

// waiting is the thread that waits in read for the watcher's changes, if it still does.
func (w *fseWatcher) waiting() *fseReader {
	r := w.reader
	if r == nil || r.p.m.closing || r.p.exited || r.p.becoming || r.t.state != waiting || r.t.kind != waitFsevents || r.t.order != r.order {
		return nil
	}
	return r
}

// fseventsRead is read of a watcher's descriptor: the records of the changes it has not read,
// as many as fit whole; it waits if there are none. Room for less than 2048 bytes is EINVAL
// (measured), and a second read while one waits EAGAIN (by the source).
func (p *Process) fseventsRead(w *fseWatcher, buf, room uint64) int64 {
	switch {
	case room < fseLeastRoom:
		return -eINVAL
	case w.waiting() != nil:
		return -eAGAIN
	}
	if len(w.queue) > 0 { // changes that were lost are told with the next there is, by the source
		out := p.m.fse.records(w, room)
		if len(out) > 0 || len(w.queue) > 0 { // none fits: nothing is read, by the source
			p.write(buf, out)
			return int64(len(out))
		}
	}
	if w.status().flags&flagNonblock != 0 {
		p.unimplemented("a read of the files' changes that is not to wait, with none to read", nil)
		return -eNOSYS
	}
	p.wait(waitFsevents, 0, time.Time{}, result{})
	w.reader = &fseReader{p, p.current, p.current.order, buf, room}
	return 0
}

// records takes from a watcher's queue the records that fit in so much room.
func (s *fsEvents) records(w *fseWatcher, room uint64) []byte {
	var out []byte
	if w.dropped && len(w.queue) > 0 { // changes were lost: a record of a kind of its own, of no process, says so first
		out, w.dropped = append(le32(fseDropped, 0), le16(fseDone)...), false
	}
	for len(w.queue) > 0 {
		e := w.queue[0]
		record := e.record(w.compact)
		if uint64(len(out)+len(record)) > room {
			break
		}
		w.queue = w.queue[1:]
		if s.last.event == e { // once the last change told is read, none stands for a change like it
			s.last.event, s.last.kind, s.last.time = nil, -1, time.Time{}
		}
		if !w.entitled && e.hidden() {
			continue
		}
		out = append(out, record...)
	}
	return out
}

// hidden says whether a change is under one of the directories that only Apple's services
// are told of, by the source.
func (e *fsEvent) hidden() bool {
	return slices.ContainsFunc([]string{"/.Spotlight-V100/", "/.MobileBackups/", "/Backups.backupdb/"}, func(dir string) bool { return strings.Contains(e.parts[0].path, dir) })
}

// record is a change as read: its kind, the process, then of each file its path and what it
// was (as five things, or in one if the watcher asked for that), a time, and the end.
func (e *fsEvent) record(compact bool) []byte {
	out := le32(uint32(e.kind), uint32(e.pid))
	arg := func(kind uint16, value []byte) {
		out = append(append(append(out, le16(kind)...), le16(uint16(len(value)))...), value...)
	}
	for _, part := range e.parts {
		arg(fseString, str(part.path))
		switch i := part.info; {
		case i == nil:
		case compact:
			arg(fseFinfo, slices.Concat(le64(i.ino), le32(i.dev, i.mode, i.uid, 0)))
		default:
			arg(fseDev, le32(i.dev))
			arg(fseIno, le64(i.ino))
			arg(fseMode, le32(i.mode))
			arg(fseUID, le32(i.uid))
			arg(fseGID, le32(0)) // not the group: a number of the document's, which no file here has
		}
	}
	arg(fseInt64, le64(e.time))
	return append(out, le16(fseDone)...)
}

// alike are the kinds of change of which one may stand for the next.
var alike = []int32{fseStatChanged, fseContentModified, fseFinderInfo, fseCreateDir, fseXattrModified, fseXattrRemoved}

// tell puts a change before those who watch for its kind; one that nobody watches for is as
// if it had not been. A change of the kinds that can be alike (a file's status, its content,
// its attributes, a directory made) is not told again if the last of those kinds was the same,
// of the same file and process, less than a second ago, and the last change told has not
// been read, as the source has it and as measured. The file is known here by its path, so
// that its removal or renaming ends that: what has the name next is another file. A watcher
// whose queue is full is told that changes were lost; one that is no service of Apple's and
// has three quarters of its queue unread loses all of it, by the source.
func (p *Process) tell(kind int32, parts ...fsePart) {
	m := p.m
	if m.watchPaths {
		m.pathsChanged(parts)
	}
	if !slices.ContainsFunc(m.fse.watchers, func(w *fseWatcher) bool { return int(kind) < len(w.want) && w.want[kind] == 1 }) {
		return
	}
	now, s := m.clock.now(), &m.fse.last
	if slices.Contains(alike, kind) {
		if s.kind == kind && s.pid == int32(p.pid) && s.path == parts[0].path && now.Sub(s.time) < time.Second {
			return
		}
		s.kind, s.pid, s.path, s.time = kind, int32(p.pid), parts[0].path, now
	} else if (kind == fseDelete || kind == fseRename) && under(s.path, parts[0].path) {
		s.kind, s.path, s.time = -1, "", time.Time{}
	}
	e := &fsEvent{kind: kind, pid: int32(p.pid), parts: parts, time: m.clock.ticks()}
	s.event = e
	p.note("  a change of kind %d to %s is told", kind, parts[0].path)
	for _, w := range m.fse.watchers {
		if int(kind) >= len(w.want) || w.want[kind] != 1 {
			continue
		}
		if i := parts[0].info; i != nil && slices.Contains(w.skip, i.dev) {
			continue
		}
		w.latest = max(w.latest, e.time)
		if len(w.queue)+1 >= w.depth {
			w.dropped = true
		} else if w.queue = append(w.queue, e); len(w.queue) > w.depth*3/4 && !w.entitled {
			w.queue, w.dropped = nil, true
		}
		if r := w.waiting(); r != nil && len(w.queue) > 0 {
			if out := m.fse.records(w, r.room); len(out) > 0 || len(w.queue) > 0 {
				r.t.answer = &result{x0: uint64(len(out))}
				if !r.p.wrote(r.buf, out) {
					r.t.answer = &result{x0: eFAULT, carry: true}
				}
				r.t.wake()
				w.reader = nil
			}
		}
	}
	m.streamChanged(0) // those who wait in select or poll for a watcher look again
	if !slices.ContainsFunc(m.fse.watchers, func(w *fseWatcher) bool { return slices.Contains(w.queue, s.event) }) {
		s.event, s.kind, s.time = nil, -1, time.Time{} // nobody holds the last change told: none stands for one like it
	}
}

// wrote writes to a process's memory and says whether it could.
func (p *Process) wrote(addr uint64, data []byte) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, is := r.(fault); !is {
				panic(r)
			}
			ok = false
		}
	}()
	p.write(addr, data)
	return true
}

// part is a file as a change tells of it: its path on its volume, and what it is now.
func (p *Process) part(path string, follow bool) (fsePart, bool) {
	for links := 0; ; links++ {
		t, info, errno := p.describePath("lstat", path, false)
		if errno != 0 || t.root == nil {
			return fsePart{}, false
		}
		path = p.absolute(path)
		if !follow || info.mode&syscall.S_IFMT != syscall.S_IFLNK || links == 8 {
			if p.m.needsFileEvent(path) && !spelled(t) {
				p.unimplemented("a change to a file named by way of a link or in other letters than its name has, while the files' changes are watched (/dev/fsevents): a Mac tells it by the file's own path: "+path, nil)
			}
			return p.partOf(path, info), true
		}
		to, err := t.readlink() // it is what the link leads to that is told of, by its own name
		if err != nil {
			return fsePart{}, false
		}
		if !strings.HasPrefix(to, "/") {
			to = pathpkg.Dir(path) + "/" + to
		}
		path = to
	}
}

// spelled says whether a file under the home or a mount is named as it is: by no link on the
// way to it, and each step in the very letters the directory has for it.
func spelled(t target) bool {
	for step := t.rel; step != "." && step != "/" && step != ""; step = pathpkg.Dir(step) {
		if step != t.rel {
			var st syscall.Stat_t
			stTarget := target{root: t.root, mt: t.mt, rel: step}
			if stTarget.statRaw(false, &st) != nil || st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
				return false
			}
		}
		var (
			names []string
			err   error
		)
		dirRel := pathpkg.Dir(step)
		if t.mt.hasOverlay() {
			names, _, err = t.mt.readDir(dirRel, nil)
		} else {
			dir, openErr := beneathOpen(t.root, dirRel)
			if openErr != nil {
				return false
			}
			names, err = dir.Readdirnames(-1)
			dir.Close()
		}
		if err != nil || !slices.Contains(names, pathpkg.Base(step)) {
			return false
		}
	}
	return true
}

func (p *Process) partOf(path string, info fileInfo) fsePart {
	several := info.links > 1 && info.mode&syscall.S_IFMT != syscall.S_IFDIR
	if several && p.m.needsFileEvent(path) && !p.m.fse.anyName {
		p.unimplemented("a change to a file that has more than one name while the files' changes are watched (/dev/fsevents), which a Mac tells of oddly: "+path, nil)
	}
	mode := uint32(info.mode)
	if several || p.m.fse.linked[[2]uint64{uint64(info.dev), uint64(info.ino)}] {
		mode |= fseModeLinked
	}
	uid := p.m.user.uid
	if info.owner != nil {
		uid = info.owner.UID
	}
	return fsePart{p.onVolume(path), &fseInfo{info.dev, info.ino, mode, uid}}
}

// onVolume is a path as it is on its volume: under the volume's mount, as a Mac tells of it.
func (p *Process) onVolume(path string) string {
	if v := p.volumeAt(path); v.mount != "/" && !under(path, v.mount) {
		return v.mount + path
	}
	return path
}

// cloned tells of a copy made at to that shares its content with the file source gives (or, if
// it is not told of, only its name, if it has one), once the copy is made: as measured, of a file. A directory or a symbolic link copied so, or a
// descriptor's file not told by its name, was not, and stops the run while anything watches the copy
// or what it is of.
func (p *Process) cloned(source func() (fsePart, bool), to string, a []uint64) {
	made, there := p.part(to, false)
	if !there {
		return
	}
	from, ok := source()
	if !ok || made.info != nil && made.info.mode&syscall.S_IFMT != syscall.S_IFREG {
		if p.m.needsFileEvent(p.absolute(to)) || from.path != "" && p.m.needsFileEvent(from.path) {
			p.unimplemented("a copy that shares its content of what is not a file, or of a file not told by its name, while the files' changes are watched (/dev/fsevents): not measured: "+made.path, a)
		}
		return
	}
	p.tell(fseCloned, from, made)
	p.tell(fseCreateFile, made)
}

// partFD is the file of a descriptor, by the name it was opened by or has been given since.
func (p *Process) partFD(n uint64) (fsePart, bool) {
	f, ok := p.fds[n].(*hostFileFD)
	if !ok || f.path == "" || under(f.path, "/dev") {
		return fsePart{}, false
	}
	info, errno := p.describeFD(f)
	if errno != 0 || info.mode&syscall.S_IFMT == syscall.S_IFCHR {
		return fsePart{}, false
	}
	return p.partOf(f.path, info), true
}

// changes are the calls that change a file, and what each tells those who watch, as measured:
// each is given the call's arguments before it is made and answers with what to do once it
// has been, if anything. A call that changes a file and is not among them, or is in a way
// that was not measured, stops the run while anything watches (see unmeasuredChanges).
var changes = map[string]func(p *Process, a []uint64) func(r int64){
	"renameatx_np": func(p *Process, a []uint64) func(int64) { // a rename that says how: only if nothing is there, told as any; or each for the other, told each way
		from, to := p.pathAt(a[0], a[1]), p.pathAt(a[2], a[3])
		switch a[4] {
		case 0, 4:
			return p.renaming(from, to)
		case 2:
			return p.swapping(from, to)
		}
		return nil
	},
	"clonefileat": func(p *Process, a []uint64) func(int64) { // a copy that shares its content: told as that (14), of both, and then as a file made
		from, to := p.pathAt(a[0], a[1]), p.pathAt(a[2], a[3])
		return func(r int64) {
			if r == 0 {
				p.cloned(func() (fsePart, bool) { return p.part(from, a[4]&1 == 0) }, to, a)
			}
		}
	},
	// The same of a file open to be read, by its descriptor (fclonefileat), as measured as root in
	// a virtual machine (macOS 27.2; tests/kernel/files/fsevents.c).
	"fclonefileat": func(p *Process, a []uint64) func(int64) {
		to := p.pathAt(a[1], a[2])
		return func(r int64) {
			if r == 0 {
				p.cloned(func() (fsePart, bool) {
					part, ok := p.partFD(a[0])
					if f := p.fds[a[0]]; !ok && f != nil {
						part.path = f.base().path // what is not told of by its name is still watched by it
					}
					return part, ok
				}, to, a)
			}
		}
	},
	"open":   func(p *Process, a []uint64) func(int64) { return p.opening(p.cstr(a[0]), a[1]) },
	"openat": func(p *Process, a []uint64) func(int64) { return p.opening(p.pathAt(a[0], a[1]), a[2]) },
	"mkdir":  func(p *Process, a []uint64) func(int64) { return p.making(p.cstr(a[0]), fseCreateDir) },
	"mkdirat": func(p *Process, a []uint64) func(int64) {
		return p.making(p.pathAt(a[0], a[1]), fseCreateDir)
	},
	"symlink":   func(p *Process, a []uint64) func(int64) { return p.making(p.cstr(a[1]), fseCreateFile) },
	"symlinkat": func(p *Process, a []uint64) func(int64) { return p.making(p.pathAt(a[1], a[2]), fseCreateFile) },
	"unlink":    func(p *Process, a []uint64) func(int64) { return p.removing(p.cstr(a[0])) },
	"link":      func(p *Process, a []uint64) func(int64) { return p.linking(p.cstr(a[0]), p.cstr(a[1]), a) },
	"linkat": func(p *Process, a []uint64) func(int64) {
		return p.linking(p.pathAt(a[0], a[1]), p.pathAt(a[2], a[3]), a)
	},
	"rmdir":    func(p *Process, a []uint64) func(int64) { return p.removing(p.cstr(a[0])) },
	"unlinkat": func(p *Process, a []uint64) func(int64) { return p.removing(p.pathAt(a[0], a[1])) },
	"rename":   func(p *Process, a []uint64) func(int64) { return p.renaming(p.cstr(a[0]), p.cstr(a[1])) },
	"renameat": func(p *Process, a []uint64) func(int64) {
		return p.renaming(p.pathAt(a[0], a[1]), p.pathAt(a[2], a[3]))
	},
	"chmod": func(p *Process, a []uint64) func(int64) { return p.touching(p.cstr(a[0]), true, fseChown) },
	"fchmodat": func(p *Process, a []uint64) func(int64) {
		return p.touching(p.pathAt(a[0], a[1]), a[3]&0x20 == 0, fseChown)
	},
	"chown":  func(p *Process, a []uint64) func(int64) { return p.touching(p.cstr(a[0]), true, fseChown) },
	"lchown": func(p *Process, a []uint64) func(int64) { return p.touching(p.cstr(a[0]), false, fseChown) },
	"fchownat": func(p *Process, a []uint64) func(int64) {
		return p.touching(p.pathAt(a[0], a[1]), a[4]&0x20 == 0, fseChown)
	},
	"truncate": func(p *Process, a []uint64) func(int64) { return p.touching(p.cstr(a[0]), true, fseStatChanged) },
	"utimes":   func(p *Process, a []uint64) func(int64) { return p.touching(p.cstr(a[0]), true, fseStatChanged) },
	"chflags":  func(p *Process, a []uint64) func(int64) { return p.touching(p.cstr(a[0]), true, fseStatChanged) },
	"setxattr": func(p *Process, a []uint64) func(int64) {
		return p.touching(p.cstr(a[0]), a[5]&1 == 0, fseXattrModified)
	},
	"removexattr": func(p *Process, a []uint64) func(int64) {
		return p.touching(p.cstr(a[0]), a[2]&1 == 0, fseXattrRemoved)
	},
	"fchmod": func(p *Process, a []uint64) func(int64) { return p.touchingFD(a[0], fseChown) },
	// A mode and an owner set together, or a list of who may do what (which the library's copy
	// of a file's security and its acl_set_fd ask): told once, as an owner set is, whatever of
	// them is other and though none is, as measured.
	"chmod_extended":  func(p *Process, a []uint64) func(int64) { return p.touching(p.cstr(a[0]), true, fseChown) },
	"fchmod_extended": func(p *Process, a []uint64) func(int64) { return p.touchingFD(a[0], fseChown) },

	"fchown":       func(p *Process, a []uint64) func(int64) { return p.touchingFD(a[0], fseChown) },
	"futimes":      func(p *Process, a []uint64) func(int64) { return p.touchingFD(a[0], fseStatChanged) },
	"fchflags":     func(p *Process, a []uint64) func(int64) { return p.touchingFD(a[0], fseStatChanged) },
	"fsetxattr":    func(p *Process, a []uint64) func(int64) { return p.touchingFD(a[0], fseXattrModified) },
	"fremovexattr": func(p *Process, a []uint64) func(int64) { return p.touchingFD(a[0], fseXattrRemoved) },
	"ftruncate": func(p *Process, a []uint64) func(int64) { // and its content is other, which is told when it is closed
		return func(r int64) {
			f, ok := p.fds[a[0]].(*hostFileFD)
			if r != 0 || !ok {
				return
			}
			f.status().written = true
			if part, ok := p.partFD(a[0]); ok && p.m.filesWatched() {
				p.tell(fseStatChanged, part)
			}
		}
	},
	"write":  func(p *Process, a []uint64) func(int64) { return p.writing(a[0]) },
	"pwrite": func(p *Process, a []uint64) func(int64) { return p.writing(a[0]) },
	"writev": func(p *Process, a []uint64) func(int64) { return p.writing(a[0]) },
	// By a guarded descriptor a file is made and written as by any other, and told the same: as
	// measured as root in a virtual machine (macOS 27.2; tests/kernel/files/fsevents.c).
	"guarded_open_np": func(p *Process, a []uint64) func(int64) { return p.opening(p.cstr(a[0]), a[3]) },
	// Nor that it is opened by its number, as measured as root in a virtual machine.
	"openbyid_np": func(p *Process, a []uint64) func(int64) {
		if path, errno := p.fileByID(a[0], a[1]); errno == 0 && p.mayOpenByID() {
			return p.opening(path, a[2])
		}
		return nil
	},
	// Nor does it matter that an open says how the file is protected (the same measurement).
	"open_dprotected_np":         func(p *Process, a []uint64) func(int64) { return p.opening(p.cstr(a[0]), a[1]) },
	"openat_dprotected_np":       func(p *Process, a []uint64) func(int64) { return p.opening(p.pathAt(a[0], a[1]), a[2]) },
	"guarded_open_dprotected_np": func(p *Process, a []uint64) func(int64) { return p.opening(p.cstr(a[0]), a[3]) },
	"guarded_write_np":           func(p *Process, a []uint64) func(int64) { return p.writing(a[0]) },
	"guarded_pwrite_np":          func(p *Process, a []uint64) func(int64) { return p.writing(a[0]) },
	"setattrlist":                func(p *Process, a []uint64) func(int64) { return p.settingAttributes(a, false) },
	"fsetattrlist":               func(p *Process, a []uint64) func(int64) { return p.settingAttributes(a, true) },
	"mkfifo":                     func(p *Process, a []uint64) func(int64) { return nil }, // a pipe with a name is made and nothing told, as measured
	"mkfifoat":                   func(p *Process, a []uint64) func(int64) { return nil },
}

// unmeasuredChanges are calls that change a file in ways that were not measured, or that
// were and are not built yet: a name for a file (link, which a Mac tells oddly of), a rename
// that says how, attributes set together, a file written through memory.
var unmeasuredChanges = []string{"setattrlistat", "exchangedata", "copyfile", "fcopyfile",
	"open_extended", "mkdir_extended", "mkfifo_extended", "mknod", "mknodat", "delete",
	"pwritev", "guarded_writev_np", "guarded_ftruncate_np", "fchflagsat", "fsctl", "ffsctl", "fsctlat"}

// settingAttributes is setattrlist(path, list, values, size, options) and fsetattrlist of a
// descriptor, which the library's lchmod and lchflags are made of: of the one attribute set, a
// mode is told of as chmod's is, and flags or the time it was written as chflags' and utimes'
// are, of the link itself where it is not to be followed, as measured as root in a virtual
// machine (macOS 27.2; tests/kernel/files/fsevents.c), and so are its times together, but for
// the time it was read alone, of which nothing is told. Several at once are told of as the
// kernel's source has it (vnode_setattr, bsd/vfs/kpi_vfs.c), which is one telling for them all:
// as chown's if an owner, a group, a mode or an access list is among them, and else as a
// changed status.
// Finder info is told of in a way of its own, after the others if there are any (see below).
//
// limit(unmeasured): what a watcher of the files' changes (/dev/fsevents) is told of a setattrlist of several attributes at once that are not all times (an owner, a group, a mode, flags, an access list) is from the kernel's source, one telling for them all and one more for Finder info, and was not measured
func (p *Process) settingAttributes(a []uint64, descriptor bool) func(int64) {
	const noFollow = 1 // FSOPT_NOFOLLOW
	// ATTR_CMN_CRTIME, MODTIME, ACCTIME, FNDRINFO, OWNERID, GRPID, ACCESSMASK, FLAGS, EXTENDED_SECURITY
	const made, written, read, finder, owner, group, mode, flags, security = 0x200, 0x400, 0x1000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x400000
	list := p.read(a[1], 24)
	common := le.Uint32(list[4:])
	if common == 0 && le.Uint32(list[8:])&^0x80000000 == 0 && bytes.Equal(list[12:], make([]byte, 12)) {
		// No attributes (ATTR_VOL_INFO alone among them is none): the kernel's source returns
		// before it sets any (setattrlist_internal), so nothing is told. adid asks it of its
		// provisioning file.
		// limit(unmeasured): that a setattrlist of no attributes tells a watcher of the files' changes nothing is from the kernel's source, and was not measured
		return func(int64) {}
	}
	if common == 0 && le.Uint32(list[8:]) != 0 {
		// A volume's name alone is the volume's to keep, and nothing is told of it: the kernel's
		// source sets no file's attributes for it (setattrlist_internal).
		// limit(unmeasured): that renaming a volume tells a watcher of the files' changes nothing is from the kernel's source, and was not measured of APFS
		return func(int64) {}
	}
	if common == 0 || common&^(made|written|read|finder|owner|group|mode|flags|security) != 0 || !bytes.Equal(list[8:], make([]byte, 16)) || a[4]&^noFollow != 0 {
		return func(r int64) {
			if r >= 0 {
				p.unimplemented(fmt.Sprintf("setattrlist of other than an owner, a mode, flags, an access list, Finder info or a file's times (attributes %#x), while the files' changes are watched (/dev/fsevents)", list[4:]), a)
			}
		}
	}
	var kinds []int32
	switch others := common &^ finder; {
	case others&(owner|group|mode|security) != 0:
		kinds = append(kinds, fseChown)
	case others != 0 && others != read:
		kinds = append(kinds, fseStatChanged)
	}
	if common&finder != 0 {
		kinds = append(kinds, fseFinderInfo)
		// A mode that takes the owner's leave to write away is set after it.
		at := a[2] + 16*uint64(bits.OnesCount32(common&(made|written|read))) + 32 + 4*uint64(bits.OnesCount32(common&(owner|group)))
		if common&mode != 0 && p.u32(at)&0o200 == 0 {
			slices.Reverse(kinds)
		}
	}
	if descriptor {
		return p.touchingFD(a[0], kinds...)
	}
	return p.touching(p.cstr(a[0]), a[4]&noFollow == 0, kinds...)
}

// changing is a call about to be made while something watches the files' changes: what is
// to be done once it has been.
func (p *Process) changing(name string, a []uint64) (after func(r int64)) {
	defer func() { // an argument that is nowhere, or a name that cannot be read, is the call's to refuse
		if r := recover(); r != nil {
			if !callsOwn(r) {
				panic(r)
			}
			after = nil
		}
	}()
	watched := p.m.filesWatched()
	if before := changes[name]; before != nil && (watched || slices.Contains(alwaysNoted, name)) {
		return before(p, a)
	}
	if name == "mmap" && a[3]&1 != 0 { // shared: what is written through it is the file's, which is told when it is unmapped
		if f, ok := p.fds[a[4]].(*hostFileFD); ok && f.status().flags&3 != 0 && !under(f.path, "/dev") {
			if p.m.needsFileEvent(f.path) {
				return func(r int64) {
					if r >= 0 {
						p.unimplemented("a file open to be written to mapped shared while the files' changes are watched (/dev/fsevents)", a)
					}
				}
			}
			p.m.fse.mapped = true
		}
		return nil
	}
	if !watched {
		return nil
	}
	if name == "fcntl" && a[1] == 42 { // F_PREALLOCATE: the file's status is other, whatever room is asked, even none, as measured
		return p.touchingFD(a[0], fseStatChanged)
	}
	if name == "fsctl" || name == "ffsctl" || name == "fsctlat" {
		cmd, dataArg := a[1], a[2]
		if name == "fsctlat" {
			cmd, dataArg = a[2], a[3]
		}
		switch cmd {
		case fsctlVolumeUUID, fsctlGraftInfo, fsctlSnapshotInfo, fsctlSetPackageExts, fsctlMountTime, fsctlUnmountTime, fsctlBulkAccess, fsctlPrevLink:
			return nil // volume queries and the package table change no files
		case fsctlMarkPurgeable, 0xc004682f: // HFSIOC_SET_HOTFILE_STATE
			return nil // no events observed on macOS
		case fsctlFastPromote, fsctlDirStats, fsctlSetVeryLowDisk, fsctlSetLowDisk, fsctlSetNearLowDisk, fsctlSetDesiredDisk,
			fsctlGetVeryLowDisk, fsctlGetLowDisk, fsctlGetNearLowDisk, fsctlGetDesiredDisk:
			// marking a file to be made fast, asking or keeping a directory's statistics, and asking
			// and setting the volume's thresholds of little room: none, as measured on macOS 27.3
			return nil
		}
		if cmd != fsctlCASFlags || dataArg == 0 {
			return p.unmeasuredChange(name, a)
		}
		// Flags set only if they are what the caller thinks: where they were, the file's status
		// is other, though the flags be the same; where they were not, nothing is told. As measured.
		var tell func(int64)
		switch name {
		case "ffsctl":
			tell = p.touchingFD(a[0], fseStatChanged)
		case "fsctl":
			tell = p.touching(p.cstr(a[0]), a[3]&1 == 0, fseStatChanged)
		case "fsctlat":
			tell = p.touching(p.pathAt(a[0], a[1]), a[4]&1 == 0, fseStatChanged)
		}
		expected := le.Uint32(p.read(dataArg, 4))
		return func(r int64) {
			if r == 0 && le.Uint32(p.read(dataArg+8, 4)) == expected {
				tell(r)
			}
		}
	}
	if slices.Contains(unmeasuredChanges, name) {
		return p.unmeasuredChange(name, a)
	}
	return nil
}

// alwaysNoted are the calls of changes that leave something to be told later, when the file
// is closed, whether or not anything watches yet: that a file was written to, what it is
// called now, what it was when it lost its name.
var alwaysNoted = []string{"open", "openat", "openbyid_np", "guarded_open_np", "open_dprotected_np", "openat_dprotected_np", "guarded_open_dprotected_np", "write", "pwrite", "writev", "guarded_write_np", "guarded_pwrite_np", "ftruncate", "rename", "renameat", "renameatx_np", "unlink", "unlinkat", "link", "linkat"}

// unmeasuredChange stops the run once a call that changes a file has been made while the
// files' changes are watched, what a Mac tells of it not being known or built.
func (p *Process) unmeasuredChange(name string, a []uint64) func(int64) {
	if !p.m.filesWatched() {
		return nil
	}
	return func(r int64) {
		if r >= 0 {
			p.unimplemented(name+" while the files' changes are watched (/dev/fsevents), which tells of it in a way that is not built", a)
		}
	}
}

func (p *Process) pathAt(dirfd, path uint64) string {
	s, errno := p.at(dirfd, path)
	if errno != 0 {
		return ""
	}
	return s
}

// opening is open: a file it makes is told of (0); one that is there and that it empties has
// its status told as changed (2), and its content when it is closed (4).
func (p *Process) opening(path string, flags uint64) func(int64) {
	watched := p.m.filesWatched()
	if !watched && flags&0x400 == 0 {
		return nil
	}
	_, _, errno := p.describePath("lstat", path, openFollows(path, flags))
	there := errno == 0
	return func(r int64) {
		if r < 0 {
			return
		}
		f, ok := p.fds[uint64(r)].(*hostFileFD)
		if !ok || under(f.path, "/dev") {
			return
		}
		if there && flags&0x400 != 0 && flags&3 == 0 && p.m.needsFileEvent(f.path) {
			p.unimplemented("a file emptied by an open that is only to read, while the files' changes are watched (/dev/fsevents)", nil)
		}
		if there && flags&0x400 != 0 && flags&3 != 0 {
			f.status().written = true
		}
		part, ok := p.partFD(uint64(r))
		switch {
		case !ok || !watched:
		case !there && flags&0x200 != 0:
			p.tell(fseCreateFile, part)
		case there && flags&0x400 != 0 && flags&3 != 0:
			p.tell(fseStatChanged, part)
		}
	}
}

// making is a directory (7) or a link by a name (0) made.
func (p *Process) making(path string, kind int32) func(int64) {
	return func(r int64) {
		if part, ok := p.part(path, false); ok && r == 0 {
			p.tell(kind, part)
		}
	}
}

// removing is unlink and rmdir: what was there is told as gone (1), with what it was.
func (p *Process) removing(path string) func(int64) {
	if path == "" {
		return nil
	}
	whole := p.absolute(path)
	var open []*hostFileFD // one that is open and written to is told of by this name when it is closed, as it was
	for _, q := range p.m.procs {
		for _, fdEntry := range q.fds {
			if f, ok := fdEntry.(*hostFileFD); ok && f.path == whole && f.fseGone == nil {
				open = append(open, f)
			}
		}
	}
	var key [2]uint64
	last := false
	if _, info, errno := p.describePath("lstat", path, false); errno == 0 && info.mode&syscall.S_IFMT != syscall.S_IFDIR {
		key = [2]uint64{uint64(info.dev), uint64(info.ino)}
		if info.links > 1 { // what is left of it has had several names
			if p.m.fse.linked == nil {
				p.m.fse.linked = map[[2]uint64]bool{}
			}
			p.m.fse.linked[key] = true
		} else {
			last = p.m.fse.linked[key]
		}
	}
	if !p.m.filesWatched() && len(open) == 0 {
		if last {
			return func(r int64) {
				if r == 0 {
					delete(p.m.fse.linked, key)
				}
			}
		}
		return nil
	}
	p.m.fse.anyName = true
	part, ok := p.part(path, false)
	p.m.fse.anyName = false
	return func(r int64) {
		if !ok || r != 0 {
			return
		}
		if last {
			// The last name of a file that had several: only its path is told, as measured.
			delete(p.m.fse.linked, key)
			if len(open) > 0 && p.m.needsFileEvent(whole) {
				p.unimplemented("the last name of a file that had several removed while it is open and written to, while the files' changes are watched (/dev/fsevents): "+whole, nil)
			}
			part.info = nil
		}
		for _, f := range open {
			f.fseGone = &part
		}
		p.tell(fseDelete, part)
	}
}

// linking is link and linkat, a second name given a file: the new name is told as a file
// made (0), with the mark of a file that has several names, and then the directory the file
// was in as changed (2), as measured as root in a virtual machine (macOS 27.2) and as the
// source has it, which says the directory is the one the file was last found in: of a file
// that had several names already that is not known here, and it stops, as does a link to a
// symbolic link, which was not measured.
func (p *Process) linking(from, to string, a []uint64) func(int64) {
	if from == "" || to == "" {
		return nil
	}
	_, was, errno := p.describePath("lstat", from, false)
	if errno != 0 {
		return nil
	}
	watched := p.m.filesWatched()
	if watched && was.mode&syscall.S_IFMT == syscall.S_IFLNK {
		return p.unmeasuredChange("a link to a symbolic link", a)
	}
	if watched && was.links > 1 {
		return p.unmeasuredChange("another name for a file that has several", a)
	}
	dir := pathpkg.Dir(p.absolute(from))
	return func(r int64) {
		if r != 0 {
			return
		}
		// Looking up the destination for event metadata must not change
		// the preferred name left by link.
		id, known := p.m.seenAt[p.absolute(to)]
		if known && !watched {
			p.noteLinked(id)
			return
		}
		if name := p.m.seen[id]; known && name != "" {
			defer func() { p.m.seen[id] = name }()
		}
		_, now, errno := p.describePath("lstat", to, false)
		if errno != 0 {
			return
		}
		p.noteLinked(fileID{now.dev, now.ino})
		if !watched {
			return
		}
		p.m.fse.anyName = true
		part, ok := p.part(to, false)
		p.m.fse.anyName = false
		if ok {
			p.tell(fseCreateFile, part)
		}
		if part, ok := p.part(dir, false); ok {
			p.tell(fseStatChanged, part)
		}
	}
}

func (p *Process) noteLinked(id fileID) {
	if p.m.fse.linked == nil {
		p.m.fse.linked = map[[2]uint64]bool{}
	}
	p.m.fse.linked[[2]uint64{uint64(id.dev), id.ino}] = true
}

// renaming is rename (3): what was renamed, as it was, and the new path, with what was there
// if anything was. The descriptors that are open of it are of the new name from then on,
// which is the name the close of one written to tells. One open of what was renamed over is
// told of, if it was written to, as what that was, by the name it had, as one unlinked is, as
// measured on macOS 27.3 (tests/kernel/files/fsevents.c).
func (p *Process) renaming(from, to string) func(int64) {
	if from == "" || to == "" {
		return nil
	}
	watched := p.m.filesWatched()
	was, now := p.absolute(from), p.absolute(to)
	var over []*hostFileFD // open of what is there
	for _, q := range p.m.procs {
		for _, fdEntry := range q.fds {
			if f, ok := fdEntry.(*hostFileFD); ok && f.path == now && f.fseGone == nil && was != now {
				over = append(over, f)
			}
		}
	}
	if len(over) > 0 {
		// A rename between two names of one file does nothing (the source), so what is open of
		// it is not of a file that is gone.
		_, info, errno := p.describePath("lstat", to, false)
		_, moved, movedErr := p.describePath("lstat", from, false)
		if errno == 0 && movedErr == 0 && moved.dev == info.dev && moved.ino == info.ino {
			over = nil
		}
	}
	var old, there fsePart
	var ok, replaced bool
	if watched {
		old, ok = p.part(from, false)
	}
	if watched || len(over) > 0 {
		there, replaced = p.part(to, false)
	}
	// A file that had several names and whose last is renamed over is gone, and its number is
	// not to mark the next file given it (as a Linux host gives it at once).
	var gone [2]uint64
	if len(p.m.fse.linked) != 0 {
		_, info, errno := p.describePath("lstat", to, false)
		_, moved, movedErr := p.describePath("lstat", from, false)
		if errno == 0 && info.mode&syscall.S_IFMT != syscall.S_IFDIR && info.links == 1 && (movedErr != 0 || moved.dev != info.dev || moved.ino != info.ino) {
			gone = [2]uint64{uint64(info.dev), uint64(info.ino)}
		}
	}
	return func(r int64) {
		if r != 0 || was == now { // a file renamed to itself is not told of, by the source
			return
		}
		if gone != ([2]uint64{}) {
			if p.m.fse.linked[gone] && replaced && len(over) > 0 && p.m.needsFileEvent(now) {
				p.unimplemented("the last name of a file that had several renamed over while it is open and written to, while the files' changes are watched (/dev/fsevents): "+now, nil)
			}
			delete(p.m.fse.linked, gone)
		}
		if replaced {
			for _, f := range over {
				what := there
				f.fseGone = &what
			}
		}
		for _, q := range p.m.procs {
			for _, fdEntry := range q.fds {
				// What is open of a file that is gone keeps the name it had.
				if f, ok := fdEntry.(*hostFileFD); ok && f.fseGone == nil && under(f.path, was) {
					f.path = now + f.path[len(was):]
				}
			}
		}
		if !ok {
			return
		}
		if !replaced {
			there = fsePart{path: strings.TrimSuffix(old.path, was) + now}
			if v := p.volumeAt(now); v.mount != "/" {
				there.path = p.onVolume(now)
			}
		}
		p.tell(fseRename, old, there)
	}
}

// swapping is two files renamed each for the other: told as two renames (3), one each way,
// each with what the two were before, as measured. The descriptors open of either are of
// the other name from then on.
func (p *Process) swapping(from, to string) func(int64) {
	if from == "" || to == "" {
		return nil
	}
	one, two := p.absolute(from), p.absolute(to)
	var first, second fsePart
	var ok bool
	if p.m.filesWatched() {
		var both bool
		first, ok = p.part(from, false)
		second, both = p.part(to, false)
		ok = ok && both
	}
	return func(r int64) {
		if r != 0 || one == two {
			return
		}
		for _, q := range p.m.procs {
			for _, fdEntry := range q.fds {
				f, ok := fdEntry.(*hostFileFD)
				switch {
				case !ok || f.fseGone != nil: // of a file that is gone, which keeps the name it had
				case under(f.path, one):
					f.path = two + f.path[len(one):]
				case under(f.path, two):
					f.path = one + f.path[len(two):]
				}
			}
		}
		if ok {
			p.tell(fseRename, first, second)
			p.tell(fseRename, second, first)
		}
	}
}

// touching is a change to what is said of a file by its path: who may use it and whose it is
// (8), its size, times and flags (2), an attribute it is given (9) or loses (10).
func (p *Process) touching(path string, follow bool, kinds ...int32) func(int64) {
	return func(r int64) {
		if part, ok := p.part(path, follow); ok && r == 0 {
			for _, kind := range kinds {
				p.tell(kind, part)
			}
		}
	}
}

func (p *Process) touchingFD(n uint64, kinds ...int32) func(int64) {
	return func(r int64) {
		if part, ok := p.partFD(n); ok && r == 0 {
			for _, kind := range kinds {
				p.tell(kind, part)
			}
		}
	}
}

// writing is a write to a file, of at least a byte: its content is other, which is told when
// the last descriptor of that opening is closed (see fseventsWritten).
func (p *Process) writing(n uint64) func(int64) {
	f, ok := p.fds[n].(*hostFileFD)
	if !ok || f.status().written || under(f.path, "/dev") {
		return nil
	}
	return func(r int64) {
		if r > 0 {
			f.status().written = true
		}
	}
}

// fseventsWritten is the last descriptor of an opening closed, of a file that was written
// through it: its content is told as changed (4), by the name it has now, or had when it lost it.
func (p *Process) fseventsWritten(f *hostFileFD, info fileInfo) {
	if !p.m.filesWatched() {
		return
	}
	if f.fseGone != nil {
		p.tell(fseContentModified, *f.fseGone)
		return
	}
	p.tell(fseContentModified, p.partOf(f.path, info))
}
