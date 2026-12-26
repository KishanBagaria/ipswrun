package emulator

import (
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"maps"
	"math"
	"os"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// Guest errno values (Darwin's).
const (
	ePERM     = 1
	eINTR     = 4
	eNOENT    = 2
	eSRCH     = 3
	eBUSY     = 16
	eIO       = 5
	eBADF     = 9
	eNOMEM    = 12
	eACCES    = 13
	e2BIG     = 7
	eFAULT    = 14
	eEXIST    = 17
	eMFILE    = 24
	eNOSPC    = 28
	eXDEV     = 18
	eNOTDIR   = 20
	eISDIR    = 21
	eINVAL    = 22
	eNOTTY    = 25
	eSPIPE    = 29
	eLOOP     = 62
	eRANGE    = 34
	eAGAIN    = 35
	eALREADY  = 37
	ePIPE     = 32
	eNOTSUP   = 45
	eTIMEDOUT = 60
	eNOSYS    = 78
	eIDRM     = 90
	eNOATTR   = 93
)

type fdKind uint8

const (
	hostFD    fdKind = iota // a real descriptor: a file under the home or a mount, the guest exe, or a device
	stdioFD                 // guest stdin (0), stdout (1) or stderr (2), even when duplicated
	dirFD                   // a directory that exists only as a name, or on the system volume
	dataFD                  // read-only bytes, or a system file
	cacheFD                 // a file of the build read by range: of the dyld shared cache or the system volume
	specialFD               // descriptors with no backing volume entry (pipes, sockets, terminals, semaphores, kqueues, etc.)
)

// fd is an open entry in a Process's descriptor table. Concrete implementations are pointers so
// interface equality identifies shared open descriptors across duplicates and forks.
type fd interface {
	retain()
	release()
	base() *fdBase
	accessMode() uint64
	isRegularFile() bool
	isDirectory() bool
	watchable() bool
	drop(p *Process)

	// Content & syscalls
	size() int64
	pread(p *Process, off, n uint64) ([]byte, int64)
	read(p *Process, a []uint64) int64
	readv(p *Process, into []stretch) (int64, bool)
	write(p *Process, a []uint64) int64
	writev(p *Process, iovAddr, iovcnt uint64) (int64, bool)
	pwrite(p *Process, a []uint64) int64
	lseek(p *Process, off int64, whence int32, a []uint64) int64
	fsync(p *Process) int64
	ftruncate(p *Process, length uint64) int64
	ioctl(p *Process, a []uint64) int64
	fcntlSpecial(p *Process, cmd, arg uint64) (int64, bool)

	// Event readiness
	filtered(filter int16, asked kevent) (data int64, ended bool, least int64, applies bool)
	told(p *Process, filter int16) uint64
	polled(p *Process, events uint16) (uint16, bool)
	selectCheck(writing bool) (supported, ready bool)
}

// customStatter is implemented by descriptors whose fstat(2) writes custom stat bytes rather than
// describing the underlying file via describeFD.
type customStatter interface {
	fstat(p *Process) ([]byte, int64)
}

func fdKindOf(f fd) fdKind {
	switch f.(type) {
	case *hostFileFD:
		return hostFD
	case *stdioFile:
		return stdioFD
	case *dirFile:
		return dirFD
	case *dataFile:
		return dataFD
	case *cacheFile:
		return cacheFD
	default:
		return specialFD
	}
}

func isStreamFD(f fd) bool {
	switch f.(type) {
	case *pipeFD, *socketFD:
		return true
	}
	return false
}

func isNoFileFD(f fd) bool {
	switch f.(type) {
	case *pipeFD, *socketFD, *userKqueue:
		return true
	}
	return false
}

// noVnode covers the non-vnode descriptors measured for file controls and
// asynchronous I/O in tests/kernel/files/advice.c, including POSIX shm.
func noVnode(f fd) bool {
	_, shm := f.(*shmFile)
	return shm || isNoFileFD(f)
}

func isPlainFD(f fd) bool {
	switch f.(type) {
	case *hostFileFD, *dataFile, *cacheFile:
		return true
	}
	return false
}

// fdBase holds common descriptor state and default fd behaviors shared across descriptor kinds.
type fdBase struct {
	path      string // canonical; stdio and anonymous descriptors have none
	pos       int64
	flags     uint32
	noSigpipe bool
	state     *status // what fcntl reads and sets of an open file (see fileflags.go)
}

func (b *fdBase) base() *fdBase    { return b }
func (fdBase) accessMode() uint64  { return 0 }
func (fdBase) isRegularFile() bool { return false }
func (fdBase) isDirectory() bool   { return false }
func (fdBase) watchable() bool     { return false }

// The first reference is implicit until a file is duplicated. Host
// files, shared memory and refFDs have their own reference lifetimes.
func (b *fdBase) retain() {
	s := b.status()
	s.descriptors = max(1, s.descriptors) + 1
}
func (b *fdBase) release() {
	if b.state != nil && b.state.descriptors > 0 {
		b.state.descriptors--
	}
}
func (b *fdBase) drop(*Process) { b.release() }

func (fdBase) size() int64                      { return 0 }
func (fdBase) pwrite(*Process, []uint64) int64  { return -eBADF }
func (fdBase) fsync(*Process) int64             { return -eINVAL }
func (fdBase) ftruncate(*Process, uint64) int64 { return -eINVAL }
func (fdBase) ioctl(*Process, []uint64) int64   { return -eNOTTY }
func (fdBase) pread(*Process, uint64, uint64) ([]byte, int64) {
	return nil, -eISDIR
}
func (fdBase) read(*Process, []uint64) int64                 { return -eNXIO }
func (fdBase) readv(*Process, []stretch) (int64, bool)       { return 0, false }
func (fdBase) write(*Process, []uint64) int64                { return -eNXIO }
func (fdBase) writev(*Process, uint64, uint64) (int64, bool) { return 0, false }
func (fdBase) lseek(*Process, int64, int32, []uint64) int64  { return -eSPIPE }
func (fdBase) fcntlSpecial(*Process, uint64, uint64) (int64, bool) {
	return 0, false
}
func (fdBase) filtered(int16, kevent) (int64, bool, int64, bool) {
	return 0, false, 0, false
}
func (fdBase) told(*Process, int16) uint64            { return 0 }
func (fdBase) polled(*Process, uint16) (uint16, bool) { return 0, false }
func (fdBase) selectCheck(bool) (bool, bool)          { return false, false }

// seeks returns the open file's seek count for EV_CLEAR regular-file watches.
func (b *fdBase) seeks() uint64 {
	if b.state != nil {
		return b.state.seeks
	}
	return 0
}

// setNonblock updates the descriptor's O_NONBLOCK flag from a guest FIONBIO int pointer.
func (b *fdBase) setNonblock(p *Process, addr uint64) {
	if p.u32(addr) != 0 {
		b.flags |= flagNonblock
	} else {
		b.flags &^= flagNonblock
	}
}

// refFD is embedded in reference-counted descriptors whose ends share a count across duplicates
// and child processes (pipes, sockets, terminals, semaphores, fsevents).
type refFD struct {
	fdBase
	refs int
}

func (r *refFD) retain()        { r.refs++ }
func (r *refFD) release()       { r.refs-- }
func (r *refFD) drop(*Process)  { r.refs-- }
func (r *refFD) isShared() bool { return r.refs > 1 }

// A directory entry supplies these even without permission to look up the child.
type listedEntry struct {
	Ino  uint64
	Kind byte
}

// dirCursor caches listed directory entries across getdirentries64 / getattrlistbulk calls.
type dirCursor struct {
	names   []string
	entries map[string]listedEntry
	// at, of a directory under the home or a mount, is what it was found to be when it was
	// listed: where the names in it are, without each being looked for from the root again.
	at target
	// listed, of such a directory that may be searched, is the inode and kind the host's
	// listing has by each name (see listedKind).
	listed map[string]listedEntry
}

// dirCheck (IPSWRUN_DIRCHECK=1) has getdirentries64 look at every name it takes from its host
// listing (listedKind), and getattrlistbulk find by its path every name it finds in the
// directory (inListed), all the same, and stop the run where the two differ.
var dirCheck = os.Getenv("IPSWRUN_DIRCHECK") == "1"

// listedKind is the inode and kind of a name in a listed directory, by what the host's listing
// of it had, where that is what looking at the name would say: of a name found in the directory
// (inListed), that is a directory, a symbolic link, or a regular file while the machine has made
// no FIFO or socket of a host file, which it keeps as regular files.
func (c *dirCursor) listedKind(p *Process, name string) (listedEntry, bool) {
	e, ok := c.listed[name]
	switch {
	case !ok || e.Ino == 0:
		return e, false
	case e.Kind == syscall.DT_DIR, e.Kind == syscall.DT_LNK:
		return e, true
	case e.Kind == syscall.DT_REG:
		return e, len(p.m.fifos)+len(p.m.sockets) == 0
	}
	return e, false
}

func (c *dirCursor) list(p *Process, path string, load func() (target, bool)) int64 {
	if path != "" {
		p.from(path) // what is in it is looked for from it, whatever leads to it now (see blockedAt)
	}
	if c.names != nil {
		return 0
	}
	if path == devFDs {
		// The process's descriptors by their numbers, this one among them, and no names for
		// the directory itself or the one above: as measured.
		numbers := slices.Sorted(maps.Keys(p.fds))
		c.names = make([]string, 0, len(numbers))
		for _, n := range numbers {
			if p.fds[n] != nil {
				c.names = append(c.names, strconv.FormatUint(n, 10))
			}
		}
		return 0
	}
	t, isDirFD := load()
	names, kinds, listed, ok := p.dirNames(t)
	if !ok {
		return -eNOTDIR
	}
	if t.mt.isPreboot() && t.rel == "." && !slices.Contains(names, "Cryptexes") {
		names = append(names, "Cryptexes")
		slices.Sort(names)
	}
	c.entries, c.listed = kinds, nil
	c.at = target{}
	if t.root != nil && t.mt != nil && t.leads == "" && pathpkg.Join(t.mt.guest, t.rel) == pathpkg.Clean(path) {
		c.at, c.listed = t, listed
	}
	dir := pathpkg.Clean(path)
	for _, m := range p.mounts { // include the next component of each mounted path
		at := m.guest
		if isDirFD && under(dir, dataMount) && !under(at, dir) {
			at = m.firmlinkTarget()
		}
		if (isDirFD || t.mt != nil) && at != dir && under(at, dir) {
			name, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(at, dir), "/"), "/")
			if !slices.Contains(names, name) {
				names = append(names, name)
				slices.Sort(names)
			}
		}
	}
	c.names = append([]string{".", ".."}, names...)
	if pathpkg.Clean(path) == "/dev" {
		// The devices that are answered here, of the hundreds a Mac has, and the terminals.
		for _, name := range p.deviceNames() {
			if !slices.Contains(c.names, name) {
				c.names = append(c.names, name)
			}
		}
	}
	return 0
}

func (c *dirCursor) seek(f fd, resetOnZero bool, p *Process, off int64, whence int32) int64 {
	b := f.base()
	var size int64
	if whence == 2 {
		info, errno := p.describeFD(f)
		if errno != 0 {
			return errno
		}
		size = info.size
	}
	pos := seekOffset(b.pos, size, off, whence, true)
	if pos < 0 {
		return pos
	}
	// Rewind rereads a mutable directory, but querying its position does not.
	if pos == 0 && resetOnZero && !(whence == 1 && off == 0) {
		c.names = nil
	}
	b.pos = pos
	return pos
}

type dirLister interface {
	fd
	dir() *dirCursor
	listDir(p *Process) int64
}

// hostFileFD is an open descriptor backed by a host OS descriptor: a home/mount file or directory,
// the guest exe, or a character device (/dev/null, /dev/zero, /dev/random, /dev/urandom).
type hostFileFD struct {
	fdBase
	dirCursor
	host      int
	cutWriter *os.File // only while an O_RDONLY | O_TRUNC open waits for its lock
	fseGone   *fsePart // of a file unlinked or renamed over while it was open: what it was, which its close tells of (see fsevents.go)

	// The host's file the descriptor is of, once asked (see identity): an open descriptor's file
	// is the same for as long as it is open, but for the copy of a base's file made when it is
	// first changed, put in its place (see migrateHostFile), which forgets it.
	id      hostFile
	idKnown bool
}

// identity is the host's file a descriptor is of, or the errno of asking.
func (f *hostFileFD) identity() (hostFile, int64) {
	if !f.idKnown {
		var st syscall.Stat_t
		if err := syscall.Fstat(f.host, &st); err != nil {
			return hostFile{}, hostErrno(err)
		}
		f.id, f.idKnown = hostFileOf(&st), true
	}
	return f.id, 0
}

func (f *hostFileFD) accessMode() uint64 { return hostAccessMode(f.host) }
func (f *hostFileFD) watchable() bool    { return f.isRegularFile() }
func (f *hostFileFD) input() hostInput   { return hostInputOf(f.host, false, false) }
func (f *hostFileFD) selectCheck(writing bool) (bool, bool) {
	if f.isRegularFile() {
		return true, true
	}
	if k := f.input(); k != inputOther {
		return true, hostFDInput(f.host, k).inputReady(writing)
	}
	return false, false
}
func (f *hostFileFD) dir() *dirCursor { return &f.dirCursor }
func (f *hostFileFD) listDir(p *Process) int64 {
	return f.dirCursor.list(p, f.path, func() (target, bool) {
		t, _ := p.writableTarget(f.path)
		return t, false
	})
}

func (f *hostFileFD) isRegularFile() bool {
	var st syscall.Stat_t
	return syscall.Fstat(f.host, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG
}

func (f *hostFileFD) isDirectory() bool {
	var st syscall.Stat_t
	return syscall.Fstat(f.host, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFDIR
}

func (f *hostFileFD) device() bool { return hostDevice(f.path) }

// devfsUsed tells the machine's devfs of a read, or a write of n bytes, of what a descriptor is
// open on, where it is a device node the host answers for (devfsspec_read, devfsspec_write): once
// a call however many pieces it has, and only past the check of the descriptor's mode
// (preparefileread, preparefilewrite); a read of nothing moves the time of access and a write
// of nothing moves none, as measured of /dev/null and /dev/zero on macOS 27.2
// (tests/kernel/dev/devnodetimes.c).
func (p *Process) devfsUsed(f fd, write bool, n uint64) {
	hf, ok := f.(*hostFileFD)
	if !ok || !hf.device() || write && n == 0 {
		return
	}
	if mode := hf.accessMode(); write && mode == syscall.O_RDONLY || !write && mode == syscall.O_WRONLY {
		return
	}
	p.m.deviceUsed(hf.path, p.m.clock.wall(), write)
}

func (f *hostFileFD) drop(p *Process) { p.hostClose(f) }
func (f *hostFileFD) unlockOnClose(p *Process) {
	if len(p.m.ranges) == 0 {
		return
	}
	// The process's own locks on the file go with any descriptor of it that it closes.
	var st syscall.Stat_t
	if syscall.Fstat(f.host, &st) == nil && !p.keeps(hostFileOf(&st)) {
		p.m.unlockOwner(hostFileOf(&st), lockOwner{pid: p.pid})
	}
}

func (f *hostFileFD) pread(p *Process, off, n uint64) ([]byte, int64) {
	mf := p.m.beforeRead(f.host)
	data := hostBuffer(n)
	got, err := syscall.Pread(f.host, data, int64(off))
	if err != nil {
		return nil, hostErrno(err)
	}
	mf.cacheRead(f, off, got)
	return data[:got], 0
}

func (f *hostFileFD) read(p *Process, a []uint64) int64 {
	mf := p.m.beforeRead(f.host)
	data := hostBuffer(a[2])
	n, err := syscall.Read(f.host, data)
	if err != nil {
		return hostErrno(err)
	}
	data = data[:n]
	if mf != nil && n > 0 {
		if end, err := syscall.Seek(f.host, 0, 1); err == nil && end >= int64(n) {
			mf.cacheRead(f, uint64(end)-uint64(n), n)
		}
	}
	if len(data) > 0 {
		written := false
		defer func() {
			if !written {
				_, _ = syscall.Seek(f.host, -int64(len(data)), 1)
			}
		}()
		p.write(a[1], data)
		written = true
		if f.device() {
			f.status().at += int64(len(data))
		}
	}
	return int64(len(data))
}

func (f *hostFileFD) write(p *Process, a []uint64) int64 {
	// Held to the limit from where the descriptor is, though one that adds to the file's end
	// writes there: as measured.
	at, _ := syscall.Seek(f.host, 0, 1)
	room, errno := p.fileRoom(f.host, at, a[2])
	if errno != 0 {
		return errno
	}
	return p.hostWrite(f, a[1], room)
}

func (f *hostFileFD) writev(p *Process, iovAddr, iovcnt uint64) (int64, bool) {
	at, _ := syscall.Seek(f.host, 0, 1)
	room, errno := p.fileRoom(f.host, at, p.iovLength(iovAddr, iovcnt))
	if errno != 0 {
		return errno, true
	}
	var written int64
	for i := uint64(0); i < iovcnt; i++ {
		base, length := p.u64(iovAddr+16*i), p.u64(iovAddr+16*i+8)
		length = min(length, room)
		n := p.hostWrite(f, base, length)
		room -= uint64(max(n, 0))
		switch {
		case n < 0 && written == 0:
			return n, true
		case n < 0:
			return written, true
		}
		if written += n; uint64(n) < length {
			break
		}
	}
	return written, true
}

func (f *hostFileFD) pwrite(p *Process, a []uint64) int64 {
	if f.path == "/dev/urandom" && f.device() { // as a write where it is; by the source, not measured
		return -ePERM
	}
	room, errno := p.fileRoom(f.host, int64(a[3]), a[2])
	if errno != 0 {
		return errno
	}
	mf := p.m.beforeRead(f.host)
	id, oldSize, regular := fileOf(f.host)
	n, err := syscall.Pwrite(f.host, p.read(a[1], room), int64(a[3]))
	p.m.afterWrite(mf, int64(a[3]), int64(a[3])+int64(max(n, 0)))
	if err != nil {
		return hostErrno(err)
	}
	if n > 0 {
		if regular {
			p.wroteRegular(f, id)
			p.grabWrittenPages(id, oldSize, f.host, int64(a[3]), n)
		}
		f.wrote()
	}
	p.m.fileChangedHost(f.host)
	return int64(n)
}

func (f *hostFileFD) lseek(p *Process, off int64, whence int32, _ []uint64) int64 {
	if f.isDirectory() {
		return f.dirCursor.seek(f, true, p, off, whence)
	}
	if f.device() {
		return f.deviceSeek(off, whence)
	}
	pos, err := syscall.Seek(f.host, off, hostWhence(int(whence)))
	if err != nil {
		return hostErrno(err)
	}
	f.status().seeks++
	if p.m.fileWatched {
		p.serveKevents()
	}
	return pos
}

func (f *hostFileFD) fsync(p *Process) int64 {
	if f.device() { // as measured
		return 0
	}
	p.m.synced(f.host)
	if err := syscall.Fsync(f.host); err != nil {
		return hostErrno(err)
	}
	p.flushWrittenPages(f.host)
	return 0
}

func (f *hostFileFD) ftruncate(p *Process, length uint64) int64 {
	if f.device() { // nothing is cut, and it is no error where it may be written: as measured
		if f.accessMode() == 0 {
			return -eINVAL
		}
		return 0
	}
	return f.truncateWith(p, f.host, length)
}

func (f *hostFileFD) truncateWith(p *Process, writer int, length uint64) int64 {
	mf := p.m.beforeRead(f.host)
	r := hostCall(syscall.Ftruncate(writer, int64(length)))
	p.m.afterWrite(mf, 0, wholeFile)
	if r == 0 {
		p.m.openedForWrite(f.path, f.host)
		p.trimWrittenPages(f.host)
		f.wrote()
		p.m.fileChangedHost(f.host)
	}
	return r
}

func (f *hostFileFD) ioctl(p *Process, a []uint64) int64 {
	switch f.path {
	case "/dev/null", "/dev/zero":
		return p.devIoctl(f, 2, a)
	case "/dev/random", "/dev/urandom":
		return p.devIoctl(f, 0, a)
	}
	return p.fileIoctl(f, a)
}

func (f *hostFileFD) filtered(filter int16, _ kevent) (int64, bool, int64, bool) {
	var st syscall.Stat_t
	if syscall.Fstat(f.host, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return 0, false, 0, false
	}
	var pos, size int64
	if filter == filterRead {
		if cur, err := syscall.Seek(f.host, 0, 1); err == nil { // SEEK_CUR
			pos, size = cur, st.Size
		}
	}
	// Regular files report ready whenever size != offset (even negative when past EOF),
	// ignoring NOTE_LOWAT, as measured on macOS 27.2.1.
	return filterRegularSize(pos, size, filter)
}

func (f *hostFileFD) told(p *Process, _ int16) uint64 {
	var changes uint64
	if p.m.fileChanges != nil {
		var st syscall.Stat_t
		if syscall.Fstat(f.host, &st) == nil {
			changes = p.m.fileChanges[hostFileOf(&st)]
		}
	}
	return changes + f.seeks()
}

func (f *hostFileFD) polled(p *Process, events uint16) (uint16, bool) {
	if f.isRegularFile() {
		return events & (pollReading | pollWriting), true
	}
	if k := f.input(); k != inputOther {
		return hostFDInput(f.host, k).inputPolled(events)
	}
	return 0, false
}

// stdioFile represents guest stdin (0), stdout (1) or stderr (2), even when duplicated.
type stdioFile struct {
	fdBase
	host  int  // the host's descriptor: 1 and 2 are the guest's output, which the run is given or keeps
	stdin bool // host is what the run was given to read
}

func (f *stdioFile) accessMode() uint64 { return hostAccessMode(f.host) }
func (f *stdioFile) input() hostInput   { return hostInputOf(f.host, true, f.stdin) }
func (f *stdioFile) pread(*Process, uint64, uint64) ([]byte, int64) {
	return nil, -eSPIPE
}
func (f *stdioFile) ftruncate(*Process, uint64) int64 { return -eBADF }
func (f *stdioFile) watchable() bool {
	k := f.input()
	return k != inputOther && k != inputNothing
}
func (f *stdioFile) selectCheck(writing bool) (bool, bool) {
	if k := f.input(); k != inputOther {
		return true, hostFDInput(f.host, k).inputReady(writing)
	}
	return false, false
}
func (f *stdioFile) read(p *Process, a []uint64) int64 {
	if !f.stdin {
		return -eBADF
	}
	if f.isWaitableHostStdin() {
		return p.hostStdinRead(f, []stretch{{a[1], a[2]}})
	}
	p.m.beforeRead(f.host)
	data := hostBuffer(a[2])
	n, err := syscall.Read(f.host, data)
	if err != nil {
		return hostErrno(err)
	}
	p.m.stdinChanges++
	data = data[:n]
	p.write(a[1], data)
	return int64(len(data))
}
func (f *stdioFile) readv(p *Process, into []stretch) (int64, bool) {
	if !f.stdin || !f.isWaitableHostStdin() {
		return 0, false
	}
	return p.hostStdinRead(f, into), true
}
func (f *stdioFile) tryOp(p *Process, op *pipeOp) (int64, bool) { return p.tryHostStdinRead(op) }
func (f *stdioFile) write(p *Process, a []uint64) int64 {
	if f.stdin || f.host != 1 && f.host != 2 {
		return -eBADF
	}
	data := p.read(a[1], a[2])
	// A process started by another writes where that one does, unless it was given somewhere
	// else to.
	owner := p.stdio
	kept, live := &owner.stdout, p.m.cfg.Stdout
	if f.host == 2 {
		kept, live = &owner.stderr, p.m.cfg.Stderr
	}
	if live != nil && owner == p.m.procs[0].stdio {
		// As it is written, and as it is: whoever reads it is the guest's own reader.
		if _, err := live.Write(data); err != nil {
			stopf("the guest's output could not be written: %v", err)
		}
		if p.m.stopWatch != nil && p.m.stopWatch.onLogRe != nil {
			p.m.checkLogStop(p, strings.ToValidUTF8(string(data), "\uFFFD"))
		}
		return int64(a[2])
	}
	text := strings.ToValidUTF8(string(data), "\uFFFD")
	if owner.stdout.Len()+owner.stderr.Len()+len(text) > maxKeptOutput {
		stopf("%s wrote more than %d MB, and what a guest writes is kept until the run ends, unless it is the one guest of a run against one release, whose output is passed on as it is written", p.Label(), maxKeptOutput>>20)
	}
	kept.WriteString(text)
	if p.m.TraceStreamedStdio(p) {
		syscall.Write(2, []byte(text))
	}
	p.m.checkLogStop(p, text)
	return int64(a[2])
}
func (f *stdioFile) fsync(p *Process) int64 {
	p.m.synced(f.host)
	if err := syscall.Fsync(f.host); err != nil {
		return hostErrno(err)
	}
	return 0
}
func (f *stdioFile) ioctl(p *Process, a []uint64) int64 {
	if f.input() == inputNothing {
		return p.devIoctl(f, 2, a)
	}
	return -eNOTTY
}
func (f *stdioFile) filtered(filter int16, asked kevent) (int64, bool, int64, bool) {
	least := readLeast(filter, asked)
	return hostFDInput(f.host, f.input()).inputFiltered(filter, least)
}
func (f *stdioFile) told(p *Process, _ int16) uint64 { return p.m.stdinChanges }
func (f *stdioFile) polled(_ *Process, events uint16) (uint16, bool) {
	if k := f.input(); k != inputOther {
		return hostFDInput(f.host, k).inputPolled(events)
	}
	return 0, false
}

// dirFile represents a synthetic or system-volume directory descriptor (/dev, /dev/fd, build dirs).
type dirFile struct {
	fdBase
	dirCursor
	readDir func() ([]string, error)
	inode   *Inode
}

func (f *dirFile) isDirectory() bool              { return true }
func (f *dirFile) write(*Process, []uint64) int64 { return -eBADF }
func (f *dirFile) ftruncate(*Process, uint64) int64 {
	return -eBADF
}
func (f *dirFile) dir() *dirCursor { return &f.dirCursor }
func (f *dirFile) listDir(p *Process) int64 {
	return f.dirCursor.list(p, f.path, func() (target, bool) {
		return target{kind: dirFD, path: f.path, readDir: f.readDir}, true
	})
}
func (f *dirFile) read(p *Process, a []uint64) int64 { return -eISDIR }
func (f *dirFile) lseek(p *Process, off int64, whence int32, a []uint64) int64 {
	return f.dirCursor.seek(f, f.path == devFDs, p, off, whence)
}
func (f *dirFile) fsync(*Process) int64 {
	if f.path != "" {
		return 0
	}
	return -eINVAL
}

// memFile is shared implementation for read-only in-memory / build-image files (dataFile, cacheFile).
type memFile struct {
	fdBase
	inode *Inode
}

func (memFile) isRegularFile() bool            { return true }
func (memFile) watchable() bool                { return true }
func (memFile) write(*Process, []uint64) int64 { return -eBADF }
func (memFile) selectCheck(bool) (bool, bool)  { return true, true }
func (m *memFile) told(*Process, int16) uint64 { return m.seeks() }
func (m *memFile) fsync(*Process) int64 {
	if m.path != "" {
		return 0
	}
	return -eINVAL
}
func (memFile) polled(_ *Process, events uint16) (uint16, bool) {
	return events & (pollReading | pollWriting), true
}

func readAtPos(f fd, p *Process, a []uint64) int64 {
	b := f.base()
	data, errno := f.pread(p, uint64(max(b.pos, 0)), a[2])
	if errno != 0 {
		return errno
	}
	p.write(a[1], data)
	b.pos += int64(len(data))
	return int64(len(data))
}

// XNU lseek distinguishes overflow of a positive increment from a negative
// result. SEEK_HOLE and SEEK_DATA errors measured on APFS (seekimage.c).
func seekOffset(current, size, off int64, whence int32, directory bool) int64 {
	pos := off
	switch whence {
	case 0:
	case 1:
		pos += current
	case 2:
		pos += size
	case 3, 4:
		if off < 0 {
			return -eINVAL
		}
		if directory || off >= size {
			return -eNXIO
		}
		// limit(diverge): SEEK_HOLE and SEEK_DATA see a contiguous system file because the image reader does not expose sparse extents.
		if whence == 3 {
			return size
		}
	default:
		return -eINVAL
	}
	if pos < 0 {
		if off > 0 {
			return -eOVERFLOW
		}
		return -eINVAL
	}
	return pos
}

func seekInMemory(b *fdBase, size int64, p *Process, off int64, whence int32) int64 {
	pos := seekOffset(b.pos, size, off, whence, false)
	if pos < 0 {
		return pos
	}
	b.pos = pos
	b.status().seeks++
	if p.m.fileWatched {
		p.serveKevents()
	}
	return b.pos
}

func filterRegularSize(pos, size int64, filter int16) (int64, bool, int64, bool) {
	if filter == filterWrite {
		return 1, false, 1, true
	}
	if filter != filterRead {
		return 0, false, 0, false
	}
	if data := size - pos; data != 0 {
		return data, false, data, true
	}
	return 0, false, 1, true
}

// dataFile holds fixed read-only bytes (synthetic /etc files, guest binary, or embedded data).
type dataFile struct {
	memFile
	data []byte
}

func (f *dataFile) size() int64                       { return int64(len(f.data)) }
func (f *dataFile) read(p *Process, a []uint64) int64 { return readAtPos(f, p, a) }
func (f *dataFile) pread(_ *Process, off, n uint64) ([]byte, int64) {
	off = min(off, uint64(len(f.data)))
	return f.data[off:min(off+min(n, 1<<40), uint64(len(f.data)))], 0
}
func (f *dataFile) lseek(p *Process, off int64, whence int32, _ []uint64) int64 {
	return seekInMemory(&f.fdBase, f.size(), p, off, whence)
}
func (f *dataFile) filtered(filter int16, _ kevent) (int64, bool, int64, bool) {
	return filterRegularSize(f.pos, f.size(), filter)
}

// cacheFile reads pages on demand from a dyld shared cache or system-volume range-backed file.
type cacheFile struct {
	memFile
	cache dyldcache.File
}

func (f *cacheFile) size() int64                       { return f.cache.Size() }
func (f *cacheFile) read(p *Process, a []uint64) int64 { return readAtPos(f, p, a) }
func (f *cacheFile) pread(p *Process, off, n uint64) ([]byte, int64) {
	data, err := away(p.m.clock, func() ([]byte, error) {
		return f.cache.Pread(int64(min(off, 1<<62)), int64(min(n, 1<<40)))
	})
	if err != nil {
		p.readFailed(fmt.Sprintf("read %s: %v", f.path, err), "EIO")
		return nil, -eIO
	}
	return data, 0
}
func (f *cacheFile) lseek(p *Process, off int64, whence int32, _ []uint64) int64 {
	return seekInMemory(&f.fdBase, f.size(), p, off, whence)
}
func (f *cacheFile) filtered(filter int16, _ kevent) (int64, bool, int64, bool) {
	return filterRegularSize(f.pos, f.size(), filter)
}

// symlinkFD is an open descriptor to a symbolic link itself (opened with O_SYMLINK),
// supporting fstat, fchflags, and freadlink on both macOS and Linux hosts.
type symlinkFD struct {
	fdBase
	target string
	lockID hostFile
	root   *os.Root
	rel    string
	inode  *Inode
	system bool // a link of the system volume, which nothing changes
}

func (f *symlinkFD) size() int64        { return int64(len(f.target)) }
func (f *symlinkFD) accessMode() uint64 { return uint64(f.flags & 3) }

// target is what a guest path resolves to.
type target struct {
	kind    fdKind
	path    string // canonical
	host    string
	root    *os.Root // under the home or a mount: every host access stays inside it, and the guest may change it
	mt      *mounted // backing mount entry when kind == hostFD and under the home or a mount
	dataOn  uint64   // and that is the home or a path of the data volume: the host's device it is kept on, plus one (see volume.go)
	rel     string   // relative path inside root ("." for the mount root itself)
	data    []byte
	cache   dyldcache.File
	readDir func() ([]string, error)
	link    string // of a symbolic link on the system volume to the directory it is (see SystemFile.Link)
	// Of what the system volume has: its owner and permissions there, and those of the link.
	inode, linkInode *Inode
	// leads, of a symbolic link under the home or a mount to a path that is not in the same host
	// directory, is the guest path it leads to (see leadsOut).
	leads string
}

// size returns the content byte length of cache and data targets.
func (t target) size() int64 {
	if t.kind == cacheFD {
		return t.cache.Size()
	}
	return int64(len(t.data))
}

// fd is the open descriptor for a target that is not a host file.
func (t target) fd() fd {
	switch t.kind {
	case dirFD:
		return &dirFile{fdBase: fdBase{path: t.path}, readDir: t.readDir, inode: t.inode}
	case cacheFD:
		return &cacheFile{memFile: memFile{fdBase: fdBase{path: t.path}, inode: t.inode}, cache: t.cache}
	default:
		return &dataFile{memFile: memFile{fdBase: fdBase{path: t.path}, inode: t.inode}, data: t.data}
	}
}

// hostErrno is the negated errno of a failed host call.
func hostErrno(err error) int64 {
	var errno syscall.Errno
	if errors.As(err, &errno) && errno != 0 {
		return -guestErrno(errno)
	}
	// An overlay whiteout has no host syscall to supply an errno.
	if errors.Is(err, fs.ErrNotExist) {
		return -eNOENT
	}
	if err != nil && strings.Contains(err.Error(), "escapes") {
		return -eACCES
	}
	return -eINVAL
}

// mounted is an open host directory mounted at a canonical guest directory.
type mounted struct {
	guest  string
	root   *os.Root
	dataOn uint64 // of the home or a path of the data volume: the host's device it is kept on, plus one
	// Optional CoW overlay state: read-only base root, whiteouts, opaque dirs, hardlink aliases.
	base         *os.Root
	baseDir      string
	upperDir     string
	baseRecord   string
	baseRootID   hostFile
	upperRootID  hostFile
	whiteouts    map[string]bool
	opaque       map[string]bool
	upperAliases map[hostFile]string
	overlayPath  string
	// Of a path of the data volume (see data.go): what the release's template has there, the
	// directories that have been given it, and the file that is kept of which.
	template   func(rel string) (TemplateEntry, error)
	templateAt string
	populated  map[string]bool
	deferred   map[uint64]deferredFile
	record     *os.File
	// kept is who the template says owns what earlier runs filled in, by path, with the host's
	// number for the file it was said of.
	kept       map[string]kept
	ownerLines int // how many lines of the record say an owner of this mount's files
}

func openMounts(mounts []Mount) ([]mounted, error) {
	out := make([]mounted, 0, len(mounts))
	for _, m := range mounts {
		host, err := filepath.EvalSymlinks(m.Host)
		if err != nil {
			closeMounts(out)
			return nil, err
		}
		root, err := os.OpenRoot(host)
		if err != nil {
			closeMounts(out)
			return nil, err
		}
		holdBeneath(root)
		mt := mounted{
			guest:      canonical(m.Guest),
			root:       root,
			upperDir:   host,
			baseDir:    m.Base,
			baseRecord: m.BaseRecord,
			template:   m.Template,
			templateAt: m.TemplateAt,
		}
		if m.Data {
			var st syscall.Stat_t
			if err := syscall.Stat(host, &st); err != nil {
				closeRoot(root)
				closeMounts(out)
				return nil, err
			}
			mt.dataOn = uint64(st.Dev) + 1
		}
		if m.Base != "" {
			baseHost, err := filepath.EvalSymlinks(m.Base)
			if err != nil {
				closeRoot(root)
				closeMounts(out)
				return nil, err
			}
			baseRoot, err := os.OpenRoot(baseHost)
			if err != nil {
				closeRoot(root)
				closeMounts(out)
				return nil, err
			}
			holdBeneath(baseRoot)
			mt.base = baseRoot
			mt.baseDir = baseHost
			var bSt, uSt syscall.Stat_t
			if statInRoot(baseRoot, ".", false, &bSt) == nil {
				mt.baseRootID = hostFileOf(&bSt)
			}
			if statInRoot(root, ".", false, &uSt) == nil {
				mt.upperRootID = hostFileOf(&uSt)
			}
			if m.Record != "" {
				mt.overlayPath = filepath.Join(filepath.Dir(m.Record), overlayFileName)
			} else {
				mt.overlayPath = filepath.Join(host, ".ipswrun-"+overlayFileName)
			}
			if err := mt.loadOverlay(); err != nil {
				closeRoot(baseRoot)
				closeRoot(root)
				closeMounts(out)
				return nil, err
			}
		}
		if err := mt.openRecord(m.Record); err != nil {
			if mt.base != nil {
				closeRoot(mt.base)
			}
			closeRoot(root)
			closeMounts(out)
			return nil, err
		}
		out = append(out, mt)
	}
	slices.SortStableFunc(out, func(a, b mounted) int { return len(b.guest) - len(a.guest) })
	return out, nil
}

// closeRoot closes a root a mount held, and what was kept for its lookups.
func closeRoot(r *os.Root) {
	dropBeneath(r)
	r.Close()
}

func closeMounts(mounts []mounted) {
	for _, m := range mounts {
		if m.root != nil {
			closeRoot(m.root)
		}
		if m.base != nil {
			closeRoot(m.base)
		}
		if m.record != nil {
			m.record.Close()
		}
	}
}

// leadsOut finds, on the way to a path of a mount, the symbolic link that leads out of the
// mount's host directory, if there is one: a link to a path from the root, as a new Mac's
// /var/db/timezone/zoneinfo is to /usr/share/zoneinfo.default, or one that climbs out. The host
// follows no such link, as the path is the guest's and not its own. It says the guest path the
// whole leads to, and whether the link is the path's last part. A link that stays inside is the
// host's to follow, and is written out here too only when another after it leads out.
func (m mounted) leadsOut(rel string) (to string, last, ok bool) {
	if !m.hasOverlay() {
		if _, err := beneathStatInfo(m.root, rel); err == nil || errors.Is(err, fs.ErrNotExist) {
			return "", false, false
		}
	} else {
		var st syscall.Stat_t
		if err := m.statRaw(rel, true, &st); err == nil || errors.Is(err, fs.ErrNotExist) {
			return "", false, false
		}
	}
	parts := strings.Split(rel, "/")
	for i := range parts {
		at := pathpkg.Join(parts[:i+1]...)
		fi, err := m.lstat(at)
		if err != nil {
			return "", false, false
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			continue
		}
		text, err := m.readlink(at)
		if err != nil {
			return "", false, false
		}
		if !strings.HasPrefix(text, "/") {
			text = pathpkg.Join(m.guest, pathpkg.Dir(at), text)
		}
		if !m.hasOverlay() || strings.HasPrefix(text, "/") && !under(canonical(text), m.guest) {
			return pathpkg.Join(append([]string{text}, parts[i+1:]...)...), i == len(parts)-1, true
		}
		// Inside an overlay, relative/self links stay within the mount across base and upper layers.
		return pathpkg.Join(append([]string{text}, parts[i+1:]...)...), i == len(parts)-1, true
	}
	return "", false, false
}

// linkedFrom is, of a path of a mount with a base under it, the guest path that the first link
// on the way to it leads to, if a directory on the way is a link. The two layers are one tree,
// whose parts are known by where they are: the host, which follows a link in the layer it is
// in, does not find what it leads to in the other. The steps up a link begins with are taken
// here, from the directory it is in, which no link leads to; any after a name are left in the
// path (see upward).
func (m *mounted) linkedFrom(rel string) (string, bool) {
	if !m.hasOverlay() {
		return "", false
	}
	for end, r := range rel {
		if r != '/' {
			continue
		}
		fi, err := m.lstat(rel[:end])
		if err != nil {
			return "", false
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			continue
		}
		text, err := m.readlink(rel[:end])
		if err != nil {
			return "", false
		}
		if !strings.HasPrefix(text, "/") {
			dir := pathpkg.Join(m.guest, pathpkg.Dir(rel[:end]))
			for text == ".." || strings.HasPrefix(text, "../") {
				dir, text = pathpkg.Dir(dir), strings.TrimPrefix(text[2:], "/")
			}
			text = dir + "/" + text
		}
		return text + rel[end:], true
	}
	return "", false
}

// followed is what a path resolves to with a last link that leads out of its mount followed.
func (p *Process) followed(t target, ok bool) (target, bool) {
	return p.followedMode(t, ok, true)
}

func (p *Process) followedMeta(t target, ok bool) (target, bool) {
	return p.followedMode(t, ok, false)
}

func (p *Process) followedMode(t target, ok, materialize bool) (target, bool) {
	const maxSymlinks = 32 // MAXSYMLINKS in Darwin <sys/param.h>
	for links := 0; ok && t.leads != "" && links < maxSymlinks; links++ {
		t, ok = p.resolveMode(t.leads, materialize)
	}
	if ok && t.leads != "" {
		p.block(eLOOP)
		return target{}, false
	}
	// A link under the home or a mount, which the host follows with nothing said: what it
	// leads to, and what that leads to if it is a link too, is reached by the way to it, which
	// may be closed, as measured (a link to a file in a directory since closed). Asked only
	// where some file's mode or owner is not the host's own.
	if ok && t.root != nil && len(p.m.said)+len(p.m.owners) != 0 && p.uid != 0 {
		for link, at, links := t.path, t, 0; links < 8 && at.root != nil; links++ {
			text, err := at.readlink()
			if err != nil {
				break
			}
			to, closed := p.leadsBehind(link, text)
			if closed {
				p.block(eACCES)
				return t, false
			}
			var there bool
			link = to
			if at, there = p.lookupThrough(to, 0, materialize); !there {
				break
			}
		}
	}
	return t, ok
}

// An explicit host mount at this path retains ordinary mount semantics.
func (m *mounted) isPreboot() bool {
	return m != nil && m.guest == preboot && m.templateAt == preboot
}

func (m mounted) rel(path string) string {
	if path == m.guest {
		return "."
	}
	return strings.TrimPrefix(path[len(m.guest):], "/")
}

func openInRoot(root *os.Root, rel string, flags int, mode uint32) (int, error) {
	return beneathOpenHost(root, rel, flags, mode)
}

func statInRoot(root *os.Root, rel string, follow bool, st *syscall.Stat_t) error {
	return beneathStat(root, rel, follow, st)
}

// readDirInRoot is a host directory's names, in the host's order, and the inode and kind
// (DT_*) the host's listing has by each. searched says whether it may be searched: of one that
// may not, the listing is all that can be known of what is inside, as nothing in it can be
// looked at.
func readDirInRoot(root *os.Root, rel string, said map[hostFile]uint16) (names []string, listed map[string]listedEntry, searched bool, err error) {
	f, err := beneathOpen(root, rel)
	if err != nil {
		return nil, nil, false, err
	}
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return nil, nil, false, err
	}
	names, listed, err = hostDirList(f)
	mode, odd := said[hostFileOf(&st)]
	return names, listed, st.Mode&0o100 != 0 && (!odd || mode&0o100 != 0), err
}

// dirListBuffers are hostDirList's buffers, which a listing fills from the host anew before it
// reads them.
var dirListBuffers = sync.Pool{New: func() any { b := make([]byte, 1<<16); return &b }}

func closeHost(fd int) { syscall.Close(fd) }

// canonical is the normalized guest path with the cryptex symlinks of a real system followed, so a
// file has one identity (and one inode number) however the guest names it.
func canonical(path string) string {
	path = grafted(pathpkg.Clean(path))
	if under(path, "/etc") || under(path, "/var") || under(path, "/tmp") { // links to the same under /private
		path = "/private" + path
	}
	return path
}

// The users the machine has, as the files a process falls back on when no directory service
// answers: root, and the one every other guest runs as. Root reads the second file, which has
// three more fields.
const (
	passwdFile       = "/private/etc/passwd"
	masterPasswdFile = "/private/etc/master.passwd"
)

func passwd(u user, master bool) string {
	return passwdWithTemplate(nil, u, master)
}

func passwdWithTemplate(tmpl []byte, u user, master bool) string {
	id := strconv.Itoa(int(u.uid)) + ":" + strconv.Itoa(int(u.gid))
	var entry string
	if master {
		entry = u.name + ":*:" + id + "::0:0:" + u.name + ":" + u.home + ":" + u.shell + "\n"
	} else {
		entry = u.name + ":*:" + id + ":" + u.name + ":" + u.home + ":" + u.shell + "\n"
	}
	if len(tmpl) == 0 {
		if master {
			return "root:*:0:0::0:0:System Administrator:/var/root:/bin/sh\n" + entry
		}
		return "root:*:0:0:System Administrator:/var/root:/bin/sh\n" + entry
	}
	base := string(tmpl)
	prefix := u.name + ":"
	for _, line := range strings.Split(base, "\n") {
		if strings.HasPrefix(line, prefix) {
			return base
		}
	}
	if !strings.HasSuffix(base, "\n") {
		base += "\n"
	}
	return base + entry
}

// The guest account is added to the release's file. Retain its metadata
// without reusing the template inode number for the generated copy.
func (p *Process) passwdTarget(path string) target {
	master := path == masterPasswdFile
	var tmpl []byte
	if p.m != nil && p.m.cfg.Passwd != nil {
		data, err := away(p.m.clock, func() ([]byte, error) { return p.m.cfg.Passwd(master) })
		if err != nil {
			stopf("reading release passwd template: %v", err)
		}
		tmpl = data
	}
	t := target{kind: dataFD, data: []byte(passwdWithTemplate(tmpl, p.m.user, master))}
	if len(tmpl) != 0 {
		for _, name := range []string{dataTemplate + path, path} {
			if inode := p.systemInode(name); inode != nil {
				copy := *inode
				copy.ObjectID, copy.Links = 0, 0
				t.inode = &copy
				return t
			}
		}
	}
	if master {
		t.inode = p.madeUp(0o600)
	} else {
		t.inode = p.madeUp(0o644)
	}
	return t
}

func crcInode(path string) uint64 { return uint64(crc32.ChecksumIEEE([]byte(path)) & 0xFFFFFF) }

// Mount is a host directory the guest sees, and may change, at a guest directory. The home is one.
type Mount struct {
	Guest, Host string
	// Base is an optional read-only base host directory layered underneath Host as a
	// copy-on-write overlay (mutations copy up into Host and leave Base untouched).
	Base string
	// Data says the mount is the home or a path of the data volume, which are one volume to a
	// guest. Any other mount is a volume of its own.
	Data bool
	// Template, of a path of the data volume, is what the release's template of one has at a
	// path under it, Record the host file kept of the directories given that (see data.go),
	// and BaseRecord an optional read-only filled record inside Base.
	Template   func(rel string) (TemplateEntry, error)
	TemplateAt string // optional image path prefix for lazy template reattachment across snapshots
	Record     string
	BaseRecord string
}

// CheckMounts says what is wrong with the mounts a guest is given besides its home (GuestHome or
// GuestHomeIOS): each is at an absolute guest directory of its own, and neither the root nor the
// home.
func CheckMounts(mounts []Mount, home string) error {
	seen := map[string]bool{canonical(home): true}
	for _, m := range mounts {
		guest := canonical(m.Guest)
		switch {
		case !strings.HasPrefix(m.Guest, "/") || guest == "/":
			return fmt.Errorf("a mount at %q: it has to be at an absolute guest directory other than the root", m.Guest)
		case guest == canonical(home):
			return fmt.Errorf("a mount at %s: that is the guest's home, which is given as the home", guest)
		case seen[guest]:
			return fmt.Errorf("two mounts at %s", guest)
		}
		seen[guest] = true
	}
	return nil
}

// under reports whether a path is a directory or something below it.
func under(path, dir string) bool { return path == dir || strings.HasPrefix(path, dir+"/") }

// resolve maps a guest path to what backs it. Only the home, the mounts, the guest executable and
// three device nodes ever name host files; everything else is served from memory or does not exist.
func (p *Process) resolve(path string) (target, bool) {
	return p.resolveMode(path, true)
}

// resolveMeta is resolve for read-only metadata queries (stat, lstat, getattrlist, access,
// readlink, readdir, statfs) that do not read a deferred template file's bytes.
func (p *Process) resolveMeta(path string) (target, bool) {
	return p.resolveMode(path, false)
}

func (p *Process) resolveMode(path string, materialize bool) (target, bool) {
	if path == "" {
		return target{}, false
	}
	slashed := p.slashedFile(path)
	path = p.absolute(path)
	if slashed {
		p.block(eNOTDIR)
		return target{path: path}, false
	}
	if errno := p.refusals[path]; errno != 0 { // a step up in it could not be taken (see upward)
		p.block(errno)
		return target{path: path}, false
	}
	if p.blockedAt(path) {
		p.block(eACCES)
		return target{path: path}, false
	}
	if len(p.pathsGiven) < 8 && !slices.Contains(p.pathsGiven, path) {
		p.pathsGiven = append(p.pathsGiven, path)
	}
	t, ok := p.lookupThrough(path, 0, materialize)
	if t.path == "" {
		t.path = path
	}
	return t, ok
}

// block is the call being answered having come upon what refuses it: the first such is what it
// is answered with, as measured of a call given two names.
func (p *Process) block(errno int64) {
	if p.blocked == 0 {
		p.blocked = errno
	}
}

// lastLinkClosed says whether a path names a link that leads behind a directory which may
// not be searched: for the calls that leave following the last link to the host.
func (p *Process) lastLinkClosed(path string) bool {
	t, ok := p.resolveMeta(path)
	if !ok {
		return false
	}
	was := p.blocked
	_, ok = p.followedMeta(t, true)
	return !ok && p.blocked != was
}

// blockedAt says whether a directory on the way to a path may not be searched by who asks, so
// that nothing can be said or done of the name: EACCES, whatever the call, whether or not the
// name is there, as measured of names under root's home (tests/kernel/files/sysvolume.c). The
// call that came upon it is answered so when it has ended (see bsd). From the source and not
// measured: root passes any directory.
//
// A name given from a directory, the one the process is in or a descriptor's, is looked for
// from there: what leads to that directory is not asked again, so a process goes on in a
// directory whose parent has since been closed to it, as measured
// (tests/kernel/files/relsearch.c). Not as a Mac has it: a name that goes up from there
// through a closed directory and down again by another way is let through.
func (p *Process) blockedAt(path string) bool {
	if p.uid == 0 || path == "/" || slices.Contains(p.starts, path) {
		return false
	}
	for dir := pathpkg.Dir(path); ; dir = pathpkg.Dir(dir) {
		if !p.searchable(dir) {
			return true
		}
		if dir == "/" || slices.Contains(p.starts, dir) {
			return false
		}
	}
}

// slashedFile says whether a name as it was given ends as a directory ("/" or "/.") and is of
// what is there and is no directory, links followed: any call is ENOTDIR of one that is not, as
// measured (tests/kernel/files/underfile.c).
func (p *Process) slashedFile(path string) bool {
	if !asDirectory(path) {
		return false
	}
	saved := p.pathWalk
	defer func() { p.pathWalk = saved }()
	p.pathWalk.reset()
	p.starts = saved.starts // the directory a name was given from is still where it starts
	_, info, errno := p.describePath("search", p.absolute(path), true)
	return errno == 0 && info.mode&syscall.S_IFMT != syscall.S_IFDIR
}

// underNoDirectory says whether a name the call being answered was given is under what is there
// and is no directory: a call that failed is then answered ENOTDIR, whatever it was to do and
// whoever asks, as measured of names under a file of the home, a link to one, a file of the
// system and a device (tests/kernel/files/underfile.c). It is looked for only once the call
// has failed, from the name upward to the first thing that is there.
func (p *Process) underNoDirectory() bool {
	named, saved := p.pathsGiven, p.pathWalk
	defer func() { p.pathWalk = saved }()
	for _, path := range named {
		for dir := pathpkg.Dir(path); dir != "/" && dir != "."; dir = pathpkg.Dir(dir) {
			p.pathWalk.reset()
			p.starts = saved.starts // the directory a name was given from is still where it starts
			_, info, errno := p.describePath("search", dir, true)
			if errno == -eNOENT || errno == -eNOTDIR {
				continue // nothing of that name: what is above it says
			}
			if errno == 0 && info.mode&syscall.S_IFMT != syscall.S_IFDIR {
				return true
			}
			break
		}
	}
	return false
}

// from is a name of the call being answered having been given from a directory: it is looked
// for from there (see blockedAt). A call may be given names from more than one.
func (p *Process) from(dir string) {
	if dir = canonical(dir); !slices.Contains(p.starts, dir) {
		p.starts = append(p.starts, dir)
	}
}

// leadsBehind is where the text of a link at a path leads, and whether that is behind a
// directory that may not be searched: text that is no whole path is walked from the directory
// the link is in, which is where that leads if it is reached by a link itself, as measured.
func (p *Process) leadsBehind(link, text string) (string, bool) {
	starts := p.starts
	defer func() { p.starts = starts }()
	p.starts = nil
	to, dir := text, ""
	if !strings.HasPrefix(text, "/") {
		dir = p.physical(pathpkg.Dir(link))
		p.starts = []string{dir}
		to = dir + "/" + text
	}
	if goesUp(to) {
		p.starts = nil // the walk says where it is looked for from
		to = p.upward(to, dir)
	}
	to = canonical(to)
	return to, p.refusals[to] != 0 || p.blockedAt(to)
}

// passKey is a directory and who would pass it.
type passKey struct {
	uid, gid uint32
	groups   string // the others it is in
	dir      string
}

// searchable says whether a directory's mode lets who asks search it. What was found is kept
// until a directory's mode or owner changes or a name is made, moved or taken away that could
// be one (Machine.changed). A name that is no directory, or is not there, is not what stands
// in the way: the call finds that out for itself.
func (p *Process) searchable(dir string) bool {
	m := p.m
	if m.passSeen != m.passChanges {
		clear(m.pass)
		clear(m.passFragile)
		m.passSeen = m.passChanges
	}
	key := passKey{p.uid, p.gid, string(le32(p.groups...)), dir}
	if ok, known := m.pass[key]; known {
		if passCheck && p.searching == 0 {
			p.checkPass(dir, ok)
		}
		return ok
	}
	if m.pass == nil {
		m.pass, m.passFragile = map[passKey]bool{}, map[passKey]bool{}
	}
	// Taken to be passable while it is looked at, which may come back here, and where looking
	// has led through several links already: a link that leads under itself, or two that
	// lead to each other, which the call finds out for itself.
	if p.searching >= 4 {
		return true
	}
	m.pass[key] = true
	was, starts := p.blocked, p.starts
	p.blocked = 0
	p.searching++
	// Its own mode and nothing of what leads to it, which each call asks for itself: what is
	// kept here is the same whoever asks from wherever.
	p.starts = []string{dir}
	_, info, errno := p.describePath("search", dir, true)
	p.starts = starts
	// A link on the way is passed by the way to what it leads to: one under the home or a
	// mount, which the host follows with nothing said, as measured, and one that leads out of
	// there.
	beyond, linked := false, false
	if t, ok := p.lookup(dir); ok && t.leads != "" {
		_, beyond = p.leadsBehind(dir, t.leads)
		linked = true
	} else if ok && t.root != nil {
		if text, err := t.readlink(); err == nil {
			_, beyond = p.leadsBehind(dir, text)
			linked = true
		}
	}
	p.searching--
	p.blocked = was
	passes := !beyond && (errno != 0 || info.mode&syscall.S_IFMT != syscall.S_IFDIR || p.permits(info, 1))
	m.pass[key] = passes
	// What a directory or a link made since could change is let go when one is made
	// (changedLinks): what was found of a link, which leads where one may be made, and of a name
	// that is not there or is no directory, which may become one.
	if linked || errno != 0 || info.mode&syscall.S_IFMT != syscall.S_IFDIR {
		m.passFragile[key] = true
	}
	return passes
}

// passCheck (IPSWRUN_PASSCHECK=1) has searchable find anew, beside each answer it kept, what it
// would find with nothing kept, and stop the run where the two differ.
var passCheck = os.Getenv("IPSWRUN_PASSCHECK") == "1"

func (p *Process) checkPass(dir string, kept bool) {
	m := p.m
	pass, fragile := m.pass, m.passFragile
	m.pass, m.passFragile = map[passKey]bool{}, map[passKey]bool{}
	fresh := p.searchable(dir)
	m.pass, m.passFragile = pass, fragile
	if fresh != kept {
		stopf("IPSWRUN_PASSCHECK: pid %d (uid %d) may pass %s: %v as kept, %v as found anew", p.pid, p.uid, dir, kept, fresh)
	}
}

// changed is what decides who may pass a directory having changed, by xnu's lookup: a
// directory's search bits, owner or access control list, or its flags here (see flagVault), or
// a directory or a link removed or moved: what was found of which directories may be passed
// is found anew.
func (m *Machine) changed() { m.passChanges++ }

// changedLinks is a directory or a link made, or a name given a file: of what was found, only
// what was of links and of names that were no directory or not there may differ (see
// searchable).
func (m *Machine) changedLinks() {
	for key := range m.passFragile {
		delete(m.pass, key)
	}
	clear(m.passFragile)
}

// place is where a path leads, for the calls that make and move names: whether something is
// there, whether its directory is, whether that is the system volume, and if so why it is not
// written (see systemRefusal), by what is there or else by the directory.
type place struct {
	there, dirThere, system bool
	refusal                 int64
}

func (p *Process) placeOf(path string) place {
	var pl place
	t, ok := p.resolve(path)
	if ok && t.root != nil { // a name under the home or a mount, which may name nothing
		defer p.aclParentSearch(t)()
		var st syscall.Stat_t
		ok = t.statRaw(false, &st) == nil
	}
	if pl.there, pl.dirThere = ok, ok; ok {
		if pl.system = p.onSystem(t); pl.system {
			pl.refusal = systemRefusal(t)
		}
		return pl
	}
	dir, there := p.followed(p.resolve(pathpkg.Dir(p.absolute(path))))
	if pl.dirThere = there; there && p.onSystem(dir) {
		pl.system, pl.refusal = true, systemRefusal(dir)
	}
	return pl
}

// notMade is why a name is not made where nothing of the guest's is kept, by a call that
// makes a link, a pipe or the like: ENOENT where its directory is not; exists where something
// is there already, unless that carries the flag that it is restricted and the call is one
// that says so first (restrictedFirst: symlink and link, as measured); and where nothing is,
// the system volume's refusal. Elsewhere EACCES, which was not measured.
func (p *Process) notMade(path string, exists int64, restrictedFirst bool) int64 {
	switch pl := p.placeOf(path); {
	case !pl.dirThere:
		return -eNOENT
	case pl.there && restrictedFirst && pl.refusal == -ePERM:
		return -ePERM
	case pl.there:
		return exists
	case pl.refusal != 0:
		return pl.refusal
	}
	return -eACCES
}

// rootLinks are the names in the root directory that every release has as symbolic links to
// the same under /private, which canonical follows.
var rootLinks = map[string]string{"/etc": "private/etc", "/tmp": "private/tmp", "/var": "private/var"}

// rootLink is the text of the link a path names, if it names one of those itself.
func (p *Process) rootLink(path string) string {
	if path == "" {
		return ""
	}
	return rootLinks[p.absoluteLink(path)]
}

// absoluteLink is a guest path from the root, with no link in it followed.
func (p *Process) absoluteLink(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = p.workingDirectory() + "/" + path
	}
	// A step up is from where a link leads, not from where it is (see upward): the name that
	// is left is looked for in the directory the steps before it come to, so /etc/../var is
	// /private/var, a directory, and no link (as measured of lstat and readlink).
	if dir, name := pathpkg.Split(strings.TrimRight(path, "/")); goesUp(dir) && name != ".." && name != "." && name != "" {
		return pathpkg.Join(p.absolute(dir), name)
	}
	return pathpkg.Clean(path)
}

// asDirectory says whether a path is written to name a directory: it ends in a slash, or in a
// dot after one. Such a path is of what a link leads to and never of the link, is ENOTDIR of
// what is no directory, and of nothing is ENOENT even where something was to be made: as
// measured of lstat, stat, readlink, open and access (macOS 27.2.1, by hand).
func asDirectory(path string) bool {
	path = strings.TrimSuffix(path, ".")
	return strings.HasSuffix(path, "/") && strings.Trim(path, "/") != ""
}

// absolute is the canonical form of a guest path, relative to the working directory or not.
func (p *Process) absolute(path string) string {
	from := ""
	if !strings.HasPrefix(path, "/") {
		from = p.workingDirectory()
		path = from + "/" + path
	}
	switch {
	case goesUp(path):
		path = p.upward(path, from)
	case from != "":
		p.from(from) // the name is looked for from here (see blockedAt)
	}
	return p.mergedPath(canonical(path))
}

// goesUp says whether a path has a step up in it ("..").
func goesUp(path string) bool {
	return strings.Contains(path, "/../") || strings.HasSuffix(path, "/..")
}

// upward is a whole path with steps up in it, walked as the kernel walks it and not as it is
// written: a step up is from a directory that is there and may be searched (ENOENT, ENOTDIR
// or EACCES of the whole path otherwise, which the call is answered with when it has ended;
// see bsd), and from where a link leads, not from where the link is. As measured
// (tests/commands/paths.list, tests/kernel/files/relsearch.c). from is the directory the name
// was given from, if it was given from one: what is looked for is then looked for from the
// highest directory the steps reach, and what leads to that is not asked (see blockedAt).
func (p *Process) upward(path, from string) string {
	key := from + "\x00" + path
	if w, ok := p.walks[key]; ok { // walked before for this call, which asks of one path many times
		if w.top != "" {
			p.from(w.top)
		}
		return w.to
	}
	cur, top := "/", ""
	if from != "" {
		top = canonical(from)
	}
	done := func(to string) string {
		if p.walks[key] = (walk{to, top}); top != "" {
			p.from(top) // what is looked for is looked for from the highest directory reached
		}
		return to
	}
	// What is walked again before its own walk is done leads to itself, by links.
	loop := pathpkg.Clean(path) + "/\x00\x00"
	if p.refusals == nil {
		p.refusals = map[string]int64{}
	}
	p.refusals[p.mergedPath(canonical(loop))] = eLOOP
	if p.walks == nil {
		p.walks = map[string]walk{}
	}
	p.walks[key] = walk{to: loop}
	parts := strings.Split(path, "/")
	for i, c := range parts {
		switch c {
		case "", ".":
		case "..":
			was, starts := p.blocked, p.starts
			if p.blocked = 0; top != "" { // this far it has been looked for from here
				p.starts = append(slices.Clone(starts), top)
			}
			_, info, errno := p.describePath("search", cur, true)
			if p.blocked != 0 { // what leads to it may not be searched: that, and not that nothing is there
				errno = -p.blocked
			}
			p.blocked, p.starts = was, starts
			switch {
			case errno != 0:
			case info.mode&syscall.S_IFMT != syscall.S_IFDIR:
				errno = -eNOTDIR
			case p.uid != 0 && !p.permits(info, 1):
				errno = -eACCES
			}
			if errno != 0 {
				// A name nothing has, so that what is refused is this path as it was given and
				// not the file its steps would come to if they were only read.
				whole := pathpkg.Clean(cur+"/"+strings.Join(parts[i:], "/")) + "/\x00"
				p.refusals[p.mergedPath(canonical(whole))] = -errno
				return done(whole)
			}
			if cur = canonical(pathpkg.Dir(p.physical(cur))); top != "" && !under(cur, top) {
				top = cur
			}
		default:
			cur = pathpkg.Join(cur, c)
		}
	}
	return done(cur)
}

// walk is a path with steps up as it was walked: where it came to, and the highest directory
// it reached if it was given from one.
type walk struct{ to, top string }

// pathWalk is what the system call being answered has found as it walked its paths: cleared before
// each call and kept aside while another walk is made within one (see blockedAt, upward).
type pathWalk struct {
	blocked       int64             // the call being answered came upon a directory it may not search, or could not take a step up: the error (see blockedAt, upward)
	refusals      map[string]int64  // the paths of the call being answered in which a step up could not be taken, and why (see upward)
	walks         map[string]walk   // and the paths with steps up it has walked, by how they were given
	starts        []string          // the directories names of the call being answered were given from (see blockedAt)
	pathsGiven    []string          // the names it was given, as far as they were looked for (see underNoDirectory)
	prefixed      map[string]string // the paths it was given with a prefix that says how they are looked for, and what each is looked for as (see resolveprefix.go)
	prefixRefused int64             // and the error of one such prefix refused its path with
}

// reset clears what a call found as it walked its paths, ready for the next call or a nested walk.
func (w *pathWalk) reset() { *w = pathWalk{} }

// physical is the directory a path names when the path is a link to one: where it leads.
func (p *Process) physical(dir string) string {
	dir = p.mergedPath(canonical(dir)) // /tmp, /var and /etc are links to the same under /private
	for links := 0; links < 16; links++ {
		t, ok := p.lookup(dir)
		if !ok {
			return dir
		}
		to := t.leads
		switch {
		case to != "":
		case t.root != nil:
			to, _ = t.readlink()
		case t.kind == dirFD && t.path != "" && canonical(t.path) != dir: // a link of the system volume
			return canonical(t.path)
		}
		if to == "" {
			return dir
		}
		if !strings.HasPrefix(to, "/") { // from the directory the link is in, which is where that leads
			to = p.physical(pathpkg.Dir(dir)) + "/" + to
		}
		if goesUp(to) {
			to = p.upward(to, "")
		}
		dir = p.mergedPath(canonical(to))
	}
	return dir
}

func (p *Process) lookup(path string) (target, bool) { return p.lookupThrough(path, 0, true) }

// lookupThrough is lookup, having followed so many links of the system volume that lead off it.
func (p *Process) lookupThrough(path string, links int, materialize bool) (target, bool) {
	switch {
	case path == GuestExe && p.path == GuestExe: // a file of the host's
		return target{kind: hostFD, host: p.exePath}, true
	case path == GuestExe:
		// Other processes (including logd_helper, which reads format strings)
		// can read the main executable without reopening a host path.
		if main := p.m.Main(); main != nil && main.path == GuestExe && main.exe != nil {
			return target{kind: dataFD, data: main.exe}, true
		}
	case strings.HasPrefix(path, GuestHooks):
		if hook := p.m.hookAt(path); hook != nil {
			return target{kind: hostFD, host: hook.Library}, true
		}
	case path == p.path: // one of the build's
		return target{kind: dataFD, data: p.exe, inode: p.systemInode(path)}, true
	case path == guestDyld:
		return target{kind: dataFD, data: p.dyld, inode: p.systemInode(path)}, true
	case path == passwdFile || path == masterPasswdFile:
		return p.passwdTarget(path), true
	}
	if f, ok := p.cachePaths[path]; ok {
		return target{kind: cacheFD, cache: f}, true
	}
	// A directory on the way to a mount is the one of the mount it is in (the home in the data
	// volume's /Users lists the users beside it), which makes it if it has none (makeWay), and
	// made up when no mount has it.
	onTheWay := p.mountWithin(path)
	for i, m := range p.mounts {
		switch {
		case m.isPreboot() && under(path, preboot+"/Cryptexes"):
			continue // the image and dyld cache supply the graft
		case under(path, m.guest):
			rel := m.rel(path)
			p.m.populate(&p.mounts[i], rel, materialize)
			p.makeWay(&p.mounts[i], rel)
			t := target{kind: hostFD, root: m.root, mt: &p.mounts[i], rel: rel, dataOn: m.dataOn}
			if onTheWay {
				if st := (syscall.Stat_t{}); hostErrno(t.statRaw(false, &st)) == -eNOENT {
					return p.onTheWay(path), true
				}
			}
			if to, ok := p.mounts[i].linkedFrom(rel); ok {
				if links >= 32 { // MAXSYMLINKS in Darwin <sys/param.h>
					p.block(eLOOP)
					return target{}, false
				}
				if goesUp(to) {
					to = p.upward(to, "")
				}
				to = p.mergedPath(canonical(to))
				if errno := p.refusals[to]; errno != 0 { // a step up in the link could not be taken
					p.block(errno)
					return target{path: to}, false
				}
				t, ok := p.lookupThrough(to, links+1, materialize)
				if t.path == "" {
					t.path = to
				}
				return t, ok
			}
			if to, last, ok := m.leadsOut(rel); ok {
				if links >= 32 { // as above
					p.block(eLOOP)
					return target{}, false
				}
				if !last {
					to = p.mergedPath(canonical(to))
					t, ok := p.lookupThrough(to, links+1, materialize)
					if t.path == "" { // what is there is where the link led, not under the link
						t.path = to
					}
					return t, ok
				}
				t.leads = to // the link itself is what is named: where it leads is for whoever follows it
			}
			return t, true
		}
	}
	if onTheWay {
		return p.onTheWay(path), true
	}
	// Between Data's root and a firmlink target the directories belong
	// to Data alone. Use the template's metadata, never its system inode.
	if strings.HasPrefix(path, dataMount+"/") {
		for _, mt := range p.mounts {
			if under(mt.firmlinkTarget(), path) {
				t := target{kind: dirFD}
				if inode := p.systemFile(dataTemplate + path[len(dataMount):]).Inode; inode != nil {
					copy := *inode
					copy.ObjectID = 0
					t.inode = &copy
				}
				return t, true
			}
		}
	}
	switch {
	case hostDevice(path):
		return target{kind: hostFD, host: path}, true
	case under(p.cacheDir, path):
		return p.onTheWay(path), true
	}
	switch path {
	case devFDs: // a directory of root's that nobody writes, as measured
		return target{kind: dirFD, inode: p.madeUp(0o555)}, true
	case "/", "/System/Volumes", dataMount, "/System", "/System/Library", "/usr", "/usr/lib", "/private", "/private/var", "/private/etc", "/var", "/var/root", "/private/var/root", "/tmp", "/private/tmp", "/emu":
		return p.onTheWay(path), true
	}
	switch f := p.systemFile(path); {
	case f.Dir:
		return target{kind: dirFD, path: f.Real, readDir: f.ReadDir, link: f.Link, inode: f.Inode, linkInode: f.LinkInode}, true
	case f.File != nil:
		return target{kind: cacheFD, path: f.Real, cache: f.File, link: f.Link, inode: f.Inode, linkInode: f.LinkInode}, true
	case f.Leads != "" && links < 16:
		// A link of the system volume to what is not on it (/usr/share/zoneinfo is one into the
		// data volume): what is there, by the guest's own paths.
		to := p.mergedPath(canonical(f.Leads))
		if t, ok := p.lookupThrough(to, links+1, materialize); ok {
			// A followed link uses the target volume and inode, even if
			// the target has no path override of its own (cryptex grafts).
			if t.path == "" {
				t.path = to
			}
			t.link, t.linkInode = f.Link, f.LinkInode
			return t, true
		}
	}
	if under(pathpkg.Dir(p.path), path) { // on the way to its own executable
		return target{kind: dirFD}, true
	}
	return target{}, false
}

// covered is, of a path another volume is mounted at (the data volume, Preboot, /dev) or a firmlink
// leads from (/Users), a Mac's system volume's own empty directory there, which a listing of the
// directory it is in gives and nothing else does: as measured of the numbers getdirentries64 and
// getattrlistbulk give (macOS 27.2 and 27.3). It is nil of any other path.
func (p *Process) covered(path string) *Inode {
	if p.cache.Platform.Embedded() || path == "/" {
		return nil
	}
	if path != dataMount && path != "/dev" && volumeOf(path).mount != path && !p.firmlinked(path) {
		return nil
	}
	if inode := p.systemInode(path); inode != nil && !inode.Cryptex && inode.ObjectID != 0 {
		return inode
	}
	return nil
}

// firmlinked is whether a firmlink leads from a path to the data volume.
func (p *Process) firmlinked(path string) bool {
	return slices.ContainsFunc(p.mounts, func(mt mounted) bool { return mt.guest == path && mt.firmlinkTarget() != "" })
}

// makeWay makes the directories of a mount that are on the way from it to a mount within it, as
// far as rel goes into it, where the mount has none: as a Mac's volume has the directory another
// is mounted on and those on the way there, so that what is made in them is made (a home with a
// mount two levels within it that has no directory between them).
func (p *Process) makeWay(mt *mounted, rel string) {
	if rel == "." || !p.mountWithin(mt.guest) {
		return
	}
	dir := ""
	for name := range strings.SplitSeq(rel, "/") {
		dir = pathpkg.Join(dir, name)
		path := pathpkg.Join(mt.guest, dir)
		if !p.mountWithin(path) {
			return
		}
		t := target{kind: hostFD, root: mt.root, mt: mt, rel: dir}
		if st := (syscall.Stat_t{}); hostErrno(t.statRaw(false, &st)) != -eNOENT {
			continue
		}
		if t.ensureParentUpper(p) != nil || mt.root.Mkdir(dir, modeDir&0o777) != nil {
			return // what is there is made up (see onTheWay)
		}
		if mt.hasOverlay() {
			mt.setOpaque(dir)
		}
	}
}

// mountWithin is whether a mount is within a directory, not on it.
func (p *Process) mountWithin(path string) bool {
	return slices.ContainsFunc(p.mounts, func(o mounted) bool { return o.guest != path && under(o.guest, path) })
}

// onTheWay is a directory that is answered here without the system volume being asked whether
// it is there (the root, the directories every release has, those on the way to a mount or to
// the shared cache): with the owner and permissions the volume has for it, and its names there
// if the volume has it, so that it lists what a Mac's does.
func (p *Process) onTheWay(path string) target {
	f := p.systemFile(path)
	t := target{kind: dirFD, inode: f.Inode}
	if path == dataMount && !p.cache.Platform.Embedded() {
		// What is there is the data volume's root, not the system volume's directory beneath
		// it: as the release's template of it has it, with the number imageInode gives it.
		if inode := p.systemInode(dataTemplate); inode != nil {
			copy := *inode
			copy.ObjectID = 0
			t.inode = &copy
		}
	}
	if path == preboot+"/Cryptexes" && t.inode == nil {
		t.inode = p.madeUp(0o777)
	}
	if f.Dir {
		t.readDir = f.ReadDir
	}
	return t
}

// systemFile is what the release's system volume has at a path, if a guest may read it there.
func (p *Process) systemFile(path string) SystemFile {
	if p.system == nil {
		return SystemFile{}
	}
	f, err := away(p.m.clock, func() (SystemFile, error) { return p.system(path) })
	if err != nil {
		readFails(eIO, "%v", err)
	}
	return f
}

// madeUp is the owner and permissions of a file that is made up here and that a Mac was
// measured to have as root's, with that mode (macOS 27.2.1). What an iPhone has is not known,
// and left out there: the file is the guest's own.
func (p *Process) madeUp(mode uint16) *Inode {
	if p.cache.Platform.Embedded() {
		return nil
	}
	return &Inode{Mode: mode}
}

// systemTime is when the files of the system volume were last written, as the image has it of
// one every release has; none if it has none.
func (p *Process) systemTime() int64 {
	if p.m.systemWritten == 0 {
		p.m.systemWritten = -1
		if inode := p.systemInode("/System/Library/CoreServices/SystemVersion.plist"); inode != nil && inode.Times[1] != 0 {
			p.m.systemWritten = inode.Times[1]
		}
	}
	return max(p.m.systemWritten, 0)
}

// systemInode is the owner and permissions the system volume has for a path that is answered
// here without it (the root, the directories every release has, a guest's own program), if it
// has the path.
func (p *Process) systemInode(path string) *Inode { return p.systemFile(path).Inode }

// statBuf is a struct stat64 of a file the user owns.
func statBuf(i fileInfo, owner user) []byte {
	b := make([]byte, 144)
	le.PutUint32(b[0:], i.dev)
	le.PutUint16(b[4:], i.mode)
	// limit(unmeasured): stat clamps link counts above 65535 per XNU vfs_vnops.c. Only lower counts were measured.
	le.PutUint16(b[6:], uint16(min(i.linkCount(), 65535)))
	le.PutUint64(b[8:], i.ino)
	if i.owner != nil {
		owner.uid, owner.gid = i.owner.UID, i.owner.GID
	}
	le.PutUint32(b[16:], owner.uid)
	le.PutUint32(b[20:], owner.gid)
	for n, at := 0, 32; at < 96; n, at = n+1, at+16 { // access, modification, change and birth times
		if le.PutUint64(b[at:], uint64(i.mtime)); i.timed {
			seconds, nanos := timespec(i.times[n])
			le.PutUint64(b[at:], seconds)
			le.PutUint64(b[at+8:], nanos)
		}
	}
	le.PutUint64(b[96:], uint64(i.size))
	if i.mode&syscall.S_IFMT != syscall.S_IFDIR { // a directory's names take no blocks of its own
		if le.PutUint64(b[104:], align(uint64(i.size), volumeBlockSize)/512); i.counted {
			le.PutUint64(b[104:], uint64(i.blocks)) // what the host has set aside for it, which is less for a file with a hole
		}
	}
	le.PutUint32(b[112:], volumeBlockSize)
	if kind := i.mode & syscall.S_IFMT; i.dev == devfsID && (kind == syscall.S_IFCHR || kind == syscall.S_IFBLK) {
		le.PutUint32(b[24:], i.rdev)
		size := uint32(65536) // devfs_getattr: MAXPHYSIO
		if kind == syscall.S_IFBLK {
			size = 2048 // BLKDEV_IOSIZE
		}
		le.PutUint32(b[112:], size)
	}
	le.PutUint32(b[116:], i.flags)
	return b
}

const (
	fixedMtime = 1700000000
	modeDir    = syscall.S_IFDIR | 0o755
	modeFile   = syscall.S_IFREG | 0o755
	modeLink   = syscall.S_IFLNK | 0o755
)

// statOf is the struct stat64 of what a path names, the link itself if it is one that is not to
// be followed.
func (p *Process) statOf(path string, follow bool) ([]byte, int64) {
	described := func(call string, follow bool) ([]byte, int64) {
		t, info, errno := p.describePath(call, path, follow)
		if errno != 0 {
			return nil, errno
		}
		p.imageDirStat(t, &info)
		return statBuf(info, p.m.user), 0
	}
	if _, link := standardLink(p.absoluteLink(path)); link && !follow && !asDirectory(path) { // the link itself
		return described("lstat", false)
	}
	if n, ok := p.descriptorAt(path); ok { // what the descriptor is, followed or not
		b, errno := p.fstatOf(n)
		if errno != 0 {
			return nil, errno
		}
		// On Darwin, stat/lstat/fstatat on /dev/fd/N clears execute bits and any read/write
		// bits not granted by the descriptor's open access mode (fdesc_getattr, measured on
		// macOS 27.2.1 for regular files, pipes, and directories), and is of the device /dev
		// is (measured on macOS 27.3 for files, pipes, sockets and devices, statflags.c).
		if f := p.fds[n]; f != nil {
			b = slices.Clone(b)
			le.PutUint32(b[0:], devfsID)
			mode := le.Uint16(b[4:]) &^ 0o111
			switch f.accessMode() {
			case 0: // O_RDONLY
				mode &^= 0o222
			case 1: // O_WRONLY
				mode &^= 0o444
			}
			le.PutUint16(b[4:], mode)
		}
		return b, 0
	}
	return described("stat", follow)
}

// found writes what a call found where the caller wants it, if it found it.
func (p *Process) found(buf uint64, b []byte, errno int64) int64 {
	if errno == 0 {
		p.write(buf, b)
	}
	return errno
}

func (p *Process) doStat(path string, buf uint64, follow bool) int64 {
	b, errno := p.statOf(path, follow)
	return p.found(buf, b, errno)
}

func sysStat64(p *Process, a []uint64) int64  { return p.doStat(p.cstr(a[0]), a[1], true) }
func sysLstat64(p *Process, a []uint64) int64 { return p.doStat(p.cstr(a[0]), a[1], false) }

// sysFstatat64 is fstatat(fd, path, buf, flags) (see fstatat).
func sysFstatat64(p *Process, a []uint64) int64 {
	b, errno := p.fstatat(a)
	return p.found(a[2], b, errno)
}

// fstatat is the struct stat64 fstatat and fstatat64 find, whose flags are, besides how links
// are taken (AT_SYMLINK_NOFOLLOW, AT_SYMLINK_NOFOLLOW_ANY) and AT_RESOLVE_BENEATH, AT_FDONLY,
// which leaves the path unread and is of what the descriptor has open, and AT_REALDEV, which
// says of a file of a Mac's system volume that it is on that volume, by its own id, and not on
// the device the system and data volumes are one of. As the kernel's source has it and as
// measured (tests/kernel/files/statflags.c, macOS 27.3): another flag is EINVAL; with
// AT_FDONLY a descriptor that is not open is EBADF, AT_FDCWD among them, and one of what is no
// file (a pipe, a socket) ENOTSUP, while a named pipe, which is one, is stat'd.
func (p *Process) fstatat(a []uint64) ([]byte, int64) {
	const noFollow, noLinks, realDev, fdOnly, beneath = 0x20, atNoFollowAny, 0x200, 0x400, 0x2000
	flags := a[3]
	if flags&^(noFollow|noLinks|realDev|fdOnly|beneath) != 0 {
		return nil, -eINVAL
	}
	if flags&fdOnly != 0 {
		n := a[0] & 0xFFFFFFFF
		f := p.fds[n]
		path := ""
		switch ff := f.(type) {
		case nil:
			return nil, -eBADF
		case *pipeFD:
			if !ff.pipe.fifo {
				return nil, -eNOTSUP
			}
			path = ff.pipe.path
		default:
			if noVnode(f) {
				return nil, -eNOTSUP
			}
			path = f.base().path
		}
		b, errno := p.fstatOf(n)
		if errno == -eBADF { // open, but of what is no file: a semaphore, a policy session
			errno = -eNOTSUP
		}
		if errno == 0 && flags&realDev != 0 {
			b = p.onRealDevice(b, p.volumeAt(path))
		}
		return b, errno
	}
	var b []byte
	stat := func(path string, follow bool) int64 {
		var errno int64
		b, errno = p.statReal(path, follow, flags&realDev != 0)
		return errno
	}
	if flags&(noLinks|beneath) != 0 {
		path, followed, errno := p.metadataPath(a[0], a[1], flags&noFollow != 0, flags&noLinks != 0, flags&beneath != 0)
		if errno != 0 {
			return nil, errno
		}
		errno = stat(path, followed)
		return b, errno
	}
	errno := p.atPath(a[0], a[1], func(path string) int64 { return stat(path, flags&(noFollow|noLinks) == 0) })
	return b, errno
}

// statReal is stat of a path, with the id of the volume it is really on where real says so.
// What a path ends in a slash, a dot or a step up names is where a link before it leads, not
// the link, whether links are followed or not (measured, statflags.c).
func (p *Process) statReal(path string, follow, real bool) ([]byte, int64) {
	b, errno := p.statOf(path, follow)
	if errno == 0 && real {
		at := p.absoluteLink(path) // the link itself, where it is not followed
		if name := pathpkg.Base(path); follow || asDirectory(path) || name == "." || name == ".." {
			at = p.physical(p.absolute(path))
		} else if dir, name := pathpkg.Split(at); dir != "/" {
			at = pathpkg.Join(p.physical(dir), name)
		}
		b = p.onRealDevice(b, p.volumeAt(at))
	}
	return b, errno
}

// onRealDevice is a struct stat64 of a file of a Mac's system or data volume, which say they
// are on one device, with the id of the volume it is on instead, and its number there (VA_REALFSID).
// limit(unmeasured): an iPhone's volumes are not one device, and what AT_REALDEV and FSOPT_RETURN_REALDEV say there was not measured: they change nothing.
func (p *Process) onRealDevice(b []byte, v volume) []byte {
	if p.cache.Platform.Embedded() || le.Uint32(b[0:]) != deviceID {
		return b
	}
	b = slices.Clone(b)
	le.PutUint32(b[0:], v.fsid)
	le.PutUint64(b[8:], realInode(le.Uint64(b[8:])))
	return b
}

// The stat calls that also tell of a file's security (stat64_extended and the like, which
// mkdir -p, ls -l and cp use): {path or descriptor, where the status goes, where the security
// goes, and how much room there is for it, then how much it takes}. Of a file that has no access
// control list a Mac's kernel was measured to say 44 bytes, which are a mark, no owner's and no
// group's identifier, and that there is no list; of one that has, the list follows (see
// acls.go). With less room nothing is written but how much it takes; of a pipe or a socket it
// takes none. The file is named by what the host calls it, if it is one of the host's.
func (p *Process) statExtended(a []uint64, stat func() int64, record func() []byte) int64 {
	security, size := a[2], a[3]
	if errno := stat(); errno != 0 || security == 0 {
		return errno
	}
	if size == 0 { // nowhere to say how much it takes: after the file is found, as measured
		return -eFAULT
	}
	var said []byte
	if record != nil {
		said = record()
		if p.u64(size) >= uint64(len(said)) {
			p.write(security, said)
		}
	}
	p.write(size, le64(uint64(len(said))))
	return 0
}

// pathFilesec is the security record of the file a path names.
func (p *Process) pathFilesec(path string, follow bool) func() []byte {
	return func() []byte {
		_, id, errno := p.changeableMeta(path, follow)
		return p.m.filesec(id, errno == 0)
	}
}

// fdFilesec is the security record of what a descriptor is open on: none of a pipe or a socket,
// and a named pipe's of the vnode it is open on, by its name or once it has none.
func (p *Process) fdFilesec(n uint64) func() []byte {
	switch f := p.fds[n].(type) {
	case *pipeFD:
		if q := f.pipe; q.fifo {
			return func() []byte { return filesecOf(p.fifoACL(q)) }
		}
		return nil
	case *socketFD:
		return nil
	}
	return func() []byte {
		_, id, errno := p.changeableFD(n)
		return p.m.filesec(id, errno == 0)
	}
}

func sysStat64Extended(p *Process, a []uint64) int64 {
	path := p.cstr(a[0])
	return p.statExtended(a, func() int64 { return p.doStat(path, a[1], true) }, p.pathFilesec(path, true))
}

func sysLstat64Extended(p *Process, a []uint64) int64 {
	path := p.cstr(a[0])
	return p.statExtended(a, func() int64 { return p.doStat(path, a[1], false) }, p.pathFilesec(path, false))
}

func sysFstat64Extended(p *Process, a []uint64) int64 {
	return p.statExtended(a, func() int64 { return sysFstat64(p, a) }, p.fdFilesec(a[0]))
}

// fstatOf is the struct stat64 of what a descriptor has open.
func (p *Process) fstatOf(n uint64) ([]byte, int64) {
	f := p.fds[n]
	switch f.(type) {
	case nil, *semFD, *necpSession, *necpClientFD, *nexusController, *fseWatcher:
		return nil, -eBADF
	}
	if st, ok := f.(customStatter); ok {
		return st.fstat(p)
	}
	info, errno := p.describeFD(f)
	if errno != 0 {
		return nil, errno
	}
	return statBuf(info, p.m.user), 0
}

func sysFstat64(p *Process, a []uint64) int64 {
	b, errno := p.fstatOf(a[0])
	return p.found(a[1], b, errno)
}

// noFork marks a descriptor as one that a copy of the process (fork) and a program it starts
// (posix_spawn) do not get, or takes the mark off. The program the process itself becomes
// (execve) keeps it, and a duplicate is not marked. As measured on macOS 27.2.1
// (tests/kernel/io/clofork.c); SQLite opens its files so.
func (p *Process) noFork(n uint64, marked bool) {
	if !marked {
		delete(p.clofork, n)
		return
	}
	if p.clofork == nil {
		p.clofork = map[uint64]bool{}
	}
	p.clofork[n] = true
}

// XNU vn_open_auth looks up an exclusive creation without following the
// final symlink. Metadata and event lookups must stop there too, or a
// permission error on the target can overwrite EEXIST.
func openFollows(path string, flags uint64) bool {
	return flags&(oCreate|oExcl) != oCreate|oExcl && (flags&(oNoFollow|oSymlink) == 0 || asDirectory(path))
}

// doOpen opens a path, and marks the descriptor as one a program the process starts is not to
// have, if the flags say so.
func (p *Process) doOpen(path string, flags, mode uint64) int64 {
	if p.uid != 0 { // a user opens no data vault, whatever for: as measured (see describe)
		if _, id, errno := p.changeableMeta(path, openFollows(path, flags)); errno == 0 && p.m.flags[id]&flagVault != 0 && !p.keepsVault(path) {
			return -ePERM
		}
	}
	locks := flags&(oSharedLock|oExclusiveLock) != 0
	if _, descriptor := p.descriptorAt(path); descriptor {
		locks = false // one more of an open file, which is neither locked nor cut: from the source (dupfdopen)
	}
	n := p.openPath(path, flags, mode)
	if n >= 0 && flags&oCloexec != 0 && p.current.state == runnable { // one that waits to open a named pipe has marked its own
		p.cloexec[uint64(n)] = true
	}
	if n >= 0 && flags&oClofork != 0 && p.current.state == runnable {
		p.noFork(uint64(n), true)
	}
	if n >= 0 && locks && p.current.state == runnable { // a waiting FIFO checks its lock on wake
		return p.openLocked(uint64(n), flags)
	}
	return n
}

const (
	oSharedLock    = 0x10     // O_SHLOCK
	oExclusiveLock = 0x20     // O_EXLOCK
	oNoFollow      = 0x100    // O_NOFOLLOW
	oSymlink       = 0x200000 // O_SYMLINK
)

// openLocked is the end of an open that asked for a lock on the whole of what it opens
// (O_SHLOCK, O_EXLOCK), as measured on macOS 27.2.1 (tests/kernel/files/openlock.c) and as the
// source has it (open1 in bsd/vfs/vfs_syscalls.c): the lock is flock's, exclusive if both are
// asked for; an open told not to wait is EAGAIN where another has it, and nothing is open; one
// that waits is given its descriptor when it has the lock; and a file to be cut to nothing is
// cut only then, the file that was opened whatever has its name by then. As measured by lockcut.c,
// O_RDONLY still requires permission to truncate but grants no write access afterwards.
func (p *Process) openLocked(n, flags uint64) int64 {
	cuts := flags&oTruncate != 0
	if cuts {
		hf, host := p.fds[n].(*hostFileFD)
		sf, link := p.fds[n].(*symlinkFD)
		switch {
		case host && hf.isRegularFile():
			// A new read-only file was created empty. Existing ones have a writer.
			cuts = hf.cutWriter != nil || hf.accessMode() != 0
		case host && (hf.path == "/dev/null" || hf.path == "/dev/zero"):
			cuts = false
		case link && sf.root != nil:
			cuts = false // O_SYMLINK changes neither the link nor its target
		default:
			p.closeFD(n)
			p.unimplemented("O_TRUNC with a lock on an unmeasured device or synthetic file", []uint64{flags})
			return -eNOSYS
		}
	}
	how := uint64(lockShared)
	if flags&oExclusiveLock != 0 {
		how = lockExclusive
	}
	r := p.lockWhole([]uint64{n, how | lockNonblock}, true)
	switch {
	case r == -eAGAIN && flags&flagNonblock != 0:
		p.closeFD(n)
		return r
	case r == -eAGAIN:
		if r = p.lockWhole([]uint64{n, how}, true); r < 0 {
			p.closeFD(n)
			return r
		}
		if w := p.current.rangeWait; w != nil && cuts {
			w.cut = p
		}
		return int64(n)
	case r < 0:
		p.closeFD(n)
		return r
	case cuts:
		return p.cutOpen(n, p.fds[n].base().status())
	}
	return int64(n)
}

func (p *Process) cutOpen(n uint64, owner *status) int64 {
	hf, ok := p.fds[n].(*hostFileFD)
	if !ok || hf.state != owner {
		return -eBADF
	}
	writer := hf.host
	if f := hf.cutWriter; f != nil {
		writer = int(f.Fd())
		hf.cutWriter = nil
		defer f.Close()
	}
	if r := hf.truncateWith(p, writer, 0); r < 0 {
		p.closeFD(n)
		return r
	}
	return int64(n)
}

// Pin the same file for truncation even if it is unlinked while waiting.
// Never give the guest this second descriptor.
func openCutWriter(root *os.Root, rel string, h int) (*os.File, error) {
	writer, err := root.OpenFile(rel, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var read, write syscall.Stat_t
	if err = syscall.Fstat(h, &read); err == nil {
		err = syscall.Fstat(int(writer.Fd()), &write)
	}
	if err == nil && hostFileOf(&read) != hostFileOf(&write) {
		err = syscall.EAGAIN
	}
	if err != nil {
		writer.Close()
		return nil, err
	}
	return writer, nil
}

func (p *Process) openPath(path string, flags, mode uint64) int64 {
	if p.full() {
		// During startup dyld opens the cache files to populate the empty
		// shared region. A Mac already has it mapped, spending no descriptors.
		// Spawn file actions run before the child gets a turn. Those opens
		// and all opens after mapping still cost a slot (nofilelimit.c).
		if _, cache := p.cachePaths[p.absolute(path)]; p.m.running != p || p.slideSet || !cache {
			return -eMFILE
		}
	}
	if n, ok := p.descriptorAt(path); ok {
		return p.openDescriptor(n, flags)
	}
	if n, ok := p.openFsevents(path, flags); ok {
		return n
	}
	if n, ok := p.openTerminal(path, flags); ok {
		return n
	}
	if n, ok := p.openBPF(path, flags); ok {
		return n
	}
	if n, ok := p.openDisk(path, flags); ok {
		return n
	}
	delayed := flags&oTruncate != 0 && flags&(oSharedLock|oExclusiveLock) != 0
	if flags&oSymlink != 0 && !asDirectory(path) {
		if sf, errno, matched := p.openSymlink(path, flags); matched {
			if errno != 0 {
				return errno
			}
			sf.base().opened(flags)
			n := p.newFD(sf)
			p.note("  open(O_SYMLINK) %s -> %d", path, n)
			return int64(n)
		}
	}
	t, ok := p.resolve(path)
	if openFollows(path, flags) {
		t, ok = p.followed(t, ok)
	}
	if asDirectory(path) {
		if _, info, errno := p.describePath("open", path, true); errno != 0 {
			return errno
		} else if info.mode&syscall.S_IFMT != syscall.S_IFDIR {
			return -eNOTDIR
		}
	}
	if !ok {
		if flags&0x200 != 0 { // to be made, where nothing is made: in a directory of the system volume, or of the devices
			if errno := p.unwritable(path, true); errno != 0 {
				return errno
			}
		}
		p.note("  ENOENT open %s", path)
		return -eNOENT
	}
	if (t.path == GuestExe || strings.HasPrefix(t.path, GuestHooks)) && flags&(3|0x200|0x400) != 0 { // the user's file: not written, created or truncated
		return -eACCES
	}
	if t.kind != hostFD {
		if errno := p.mayOpen(t, flags); errno != 0 {
			return errno
		}
	}
	opened := t.fd()
	switch t.kind {
	case hostFD:
		if mf := p.m.mappedAt(t); mf != nil && flags&0x400 != 0 && !delayed { // O_TRUNC of a file that is mapped
			defer p.m.reload(mf)
		}
		hostFlags := int(flags & 3)
		for _, m := range []struct {
			guest uint64
			host  int
		}{{0x200, syscall.O_CREAT}, {0x400, syscall.O_TRUNC}, {0x800, syscall.O_EXCL}, {0x8, syscall.O_APPEND}, {0x100000, syscall.O_DIRECTORY}, {0x100, syscall.O_NOFOLLOW}} {
			if flags&m.guest != 0 {
				hostFlags |= m.host
			}
		}
		if delayed {
			hostFlags &^= syscall.O_TRUNC
		}
		var (
			h      int
			err    error
			writer *os.File
		)
		if t.root != nil {
			defer p.aclParentSearch(t)()
			// A file it creates has the mode asked for less the guest's umask, not the host's.
			var st syscall.Stat_t
			missing := t.statRaw(false, &st) != nil
			created := flags&0x200 != 0 && missing
			if !missing && flags&0xA00 == 0xA00 { // to be made only if it is not there: said before what its mode lets be done, as measured
				return -eEXIST
			}
			if flags&oNoFollow != 0 && !missing && st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
				return -eLOOP // told not to follow, and it is a link
			}
			if !missing {
				// What its mode, as the guest sees it, does not let who asks do is refused: the
				// host's own mode is not the guest's for a file that is another's here.
				want := [4]uint16{4, 2, 6, 6}[flags&3]
				if flags&0x400 != 0 {
					want |= 2
				}
				info, errno := p.describe(hostFD, t.path, 0, nil, func(is *syscall.Stat_t) error {
					return t.statRaw(flags&(oNoFollow|oSymlink) == 0, is)
				})
				if errno == 0 && info.mode&syscall.S_IFMT == syscall.S_IFDIR && flags&oTruncate != 0 {
					return -eISDIR
				}
				if errno == 0 && info.mode&syscall.S_IFMT != syscall.S_IFDIR && info.mode&syscall.S_IFMT != syscall.S_IFLNK && !p.permits(info, want) {
					return -eACCES
				}
				// A directory is opened to be read by who may read it, and to be searched only
				// (O_SEARCH) by who may search it, as measured.
				if need := uint16(4); errno == 0 && info.mode&syscall.S_IFMT == syscall.S_IFDIR && flags&3 == 0 {
					if flags&openExec != 0 {
						need = 1
					}
					if !p.permits(info, need) {
						return -eACCES
					}
				}
			}
			if len(p.m.fifos)+len(p.m.sockets) != 0 && !missing {
				is := st // what is opened: the file a link leads to, if there is one
				if st.Mode&syscall.S_IFMT != syscall.S_IFLNK || t.statRaw(true, &is) == nil {
					if p.m.fifos[hostFileOf(&is)] {
						return p.openFifo(hostFileOf(&is), uint16(is.Mode&0o7777), flags, p.absolute(path))
					}
					if p.m.sockets[hostFileOf(&is)] != nil { // a socket's name is connected to, not opened, as measured
						if flags&0xA00 == 0xA00 { // to be made, and only if it is not there
							return -eEXIST
						}
						return -eOPNOTSUPP
					}
				}
			}
			if created {
				if errno := p.mayAdd(t, t.path, false); errno != 0 {
					return errno
				}
				defer p.aclParentWrite(t)()
			}
			if !missing && hostFlags&syscall.O_CREAT != 0 && hostFlags&syscall.O_ACCMODE == syscall.O_RDONLY {
				// A directory that is there is opened to be read whatever O_CREAT says, as
				// measured on a Mac; Linux says EISDIR, so the host is not asked to make it.
				var is syscall.Stat_t
				if t.statRaw(flags&(oNoFollow|oSymlink) == 0, &is) == nil && is.Mode&syscall.S_IFMT == syscall.S_IFDIR {
					hostFlags &^= syscall.O_CREAT
				}
			}
			needsUpper := flags&(3|0x200|0x400|0x8) != 0
			if t.mt.hasOverlay() {
				if needsUpper {
					if err = t.ensureUpper(p); err == nil {
						h, err = openInRoot(t.root, t.rel, hostFlags, uint32(mode&0o777))
						if err == nil && created {
							t.mt.clearWhiteout(t.rel)
						}
					}
				} else {
					h, err = t.mt.overlayOpenRead(t.rel, hostFlags)
				}
			} else {
				h, err = openInRoot(t.root, t.rel, hostFlags, uint32(mode&0o777))
			}
			if err == nil && created {
				if err = syscall.Fchmod(h, uint32(mode&0o777)&^p.umask()); err != nil {
					syscall.Close(h)
				}
				p.created(t)
			}
			if err == nil && delayed && !created && flags&3 == 0 {
				writer, err = openCutWriter(t.root, t.rel, h)
				if err != nil {
					syscall.Close(h)
				}
			}
		} else {
			h, err = syscall.Open(t.host, hostFlags|syscall.O_CLOEXEC, uint32(mode&0o777))
		}
		if err != nil {
			p.note("  open %s failed: %v", path, err)
			return hostErrno(err)
		}
		hf := &hostFileFD{fdBase: fdBase{path: t.path}, host: h, cutWriter: writer}
		if delayed && t.root == nil && !hf.device() {
			syscall.Close(h)
			p.unimplemented("O_TRUNC with a lock on a host file outside a writable mount", []uint64{flags})
			return -eNOSYS
		}
		if t.root != nil && (flags&3 != 0 || !delayed && flags&oTruncate != 0) {
			p.m.openedForWrite(t.path, h)
		}
		if t.root != nil {
			p.m.retainRegular(hf, flags)
		}
		opened = hf
		opened.base().status().descriptors = 1
		if delayed {
			flags &^= oTruncate
		}
		if flags&0x400 != 0 {
			p.trimWrittenPages(h)
			p.m.fileChangedHost(h)
		}
	}
	if !isStreamFD(opened) {
		opened.base().opened(flags)
	}
	n := p.newFD(opened)
	p.note("  open %s -> %d", path, n)
	return int64(n)
}

// timespec is a time in nanoseconds as seconds and the nanoseconds past them, which are never
// below zero, whatever the time.
func timespec(ns int64) (seconds, nanos uint64) {
	s, n := ns/1e9, ns%1e9
	if n < 0 {
		s, n = s-1, n+1e9
	}
	return uint64(s), uint64(n)
}

const (
	eFBIG       = 27
	sigXFSZ     = 25
	rlimitFsize = 1 // RLIMIT_FSIZE
)

// fileRoom is how many of the bytes a process would write at a place in a host file its
// limit on a file's size lets it (RLIMIT_FSIZE): all of them, those up to the limit of a
// write that would pass it, or none (EFBIG) of one that starts at or past it, for which the
// process is sent SIGXFSZ. Of a file and nothing else: a device, a pipe and a socket are not
// held to it. As measured (tests/kernel/files/fsizelimit.c) and as the source has it.
func (p *Process) fileRoom(host int, at int64, size uint64) (uint64, int64) {
	limit := p.rlimit(rlimitFsize)[0]
	if limit >= rlimInfinity || at < 0 || size <= limit && uint64(at) <= limit-size {
		return size, 0
	}
	var st syscall.Stat_t
	if syscall.Fstat(host, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return size, 0
	}
	if uint64(at) >= limit {
		p.sendSignal(pendingSignal{sig: sigXFSZ, status: sigXFSZ, pid: p.pid, uid: p.uid}) // to the process, as the source has it
		return 0, -eFBIG
	}
	return limit - uint64(at), 0
}

// tooLarge refuses a length a file is to be given that is past the limit (EFBIG, and
// SIGXFSZ), as measured of truncate and ftruncate.
func (p *Process) tooLarge(length uint64) int64 {
	if limit := p.rlimit(rlimitFsize)[0]; limit < rlimInfinity && int64(length) >= 0 && length > limit {
		p.sendSignal(pendingSignal{sig: sigXFSZ, status: sigXFSZ, pid: p.pid, uid: p.uid}) // to the process, as the source has it
		return -eFBIG
	}
	return 0
}

// XNU starts maxfilesperproc at OPEN_MAX. bsd_scale_setup changes it
// only at scales above 2, and the guest's 8 GiB gives a scale of 2.
// limit(unmeasured): kern.maxfilesperproc uses XNU's normal boot defaults. The 8 GiB ceiling was measured on macOS, not on iOS or older releases.
const maxFD = 10240

const openExec = 0x40000000 // O_EXEC: with O_DIRECTORY, to search a directory and not read it (O_SEARCH)

// umask is the process's file mode creation mask: 022, as launchd gives, until it changes it.
func (p *Process) umask() uint32 {
	if !p.cmaskSet {
		return 0o22
	}
	return p.cmask
}

func sysUmask(p *Process, a []uint64) int64 {
	old := p.umask()
	p.cmask, p.cmaskSet = uint32(a[0])&0o777, true
	return int64(old)
}

// sysUmaskExtended is umask_extended(newmask, xsecurity) (syscall 278): XNU ignores xsecurity
// (even an invalid pointer, as measured on macOS 27.2.1) and updates the process umask.
func sysUmaskExtended(p *Process, a []uint64) int64 { return sysUmask(p, a) }

// sysGetumask is getumask() (syscall 215, macOS/iOS 27+): returns the current file mode
// creation mask without modifying it, as measured on macOS 27.2.1.
func sysGetumask(p *Process, _ []uint64) int64 { return int64(p.umask()) }

// sysFdatasync is fdatasync(fd) (syscall 187), measured identical to fsync on macOS 27.2.1
// across regular files, directories, /dev/null, system-volume files, pipes, sockets, and bad fds.
func sysFdatasync(p *Process, a []uint64) int64 { return sysFsync(p, a) }

// sysFsync writes a host file's data out, through the host's fsync, which also answers for the
// standard descriptors (EINVAL for a pipe, as here). What is read from the system volume has
// nothing to write. Of a pipe, a socket and a kqueue it is EINVAL, as measured; of shared memory, what a
// kernel answers is not known here.
// limit(diverge): fsync always returns 0 on system-volume files without touching host storage.
func sysFsync(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	return f.fsync(p)
}

// sysSync flushes what the guests wrote, which is the host's to write: through the host's sync.
func sysSync(p *Process, a []uint64) int64 {
	syscall.Sync()
	return 0
}

// fdLimit is the first descriptor number a process may not allocate.
// Lowering RLIMIT_NOFILE leaves existing descriptors usable.
func (p *Process) fdLimit() uint64 { return min(p.rlimit(rlimitNofile)[0], maxFD) }

// full says whether the process has as many descriptors as its limit lets it (EMFILE).
func (p *Process) full() bool { return p.allocFD(0) >= p.fdLimit() }

// allocFD returns the lowest unused file descriptor number at or above minFD.
func (p *Process) allocFD(minFD uint64) uint64 {
	for n := minFD; ; n++ {
		if p.fds[n] == nil {
			return n
		}
	}
}

// newFD gives a descriptor the lowest unused number.
func (p *Process) newFD(f fd) uint64 {
	n := p.allocFD(0)
	p.fds[n] = f
	p.holds(n)
	return n
}

const atFDCWD = -2 // AT_FDCWD on Darwin

// at resolves a path argument relative to a directory descriptor (or cwd for AT_FDCWD).
func (p *Process) at(dirfd, path uint64) (string, int64) {
	s := p.cstr(path)
	if s == "" {
		return "", -eNOENT
	}
	if strings.HasPrefix(s, "/") {
		return s, 0
	}
	dir := p.workingDirectory()
	if int32(dirfd) != atFDCWD {
		var errno int64
		if dir, errno = p.descriptorDirectory(dirfd & 0xFFFFFFFF); errno != 0 {
			return "", errno
		}
	}
	if !strings.HasSuffix(dir, "/") {
		dir += "/"
	}
	if !goesUp(dir + s) {
		p.from(dir) // the name is looked for from here (see blockedAt)
	}
	if goesUp(dir + s) { // walked from the directory, with how it ends kept for what asks of that
		walked := p.upward(dir+s, strings.TrimSuffix(dir, "/"))
		switch {
		case walked == "/":
		case strings.HasSuffix(s, "/."):
			walked += "/."
		case strings.HasSuffix(s, "/"):
			walked += "/"
		}
		return walked, 0
	}
	return dir + s, 0
}

// atPath calls f with a path argument resolved relative to a directory descriptor.
func (p *Process) atPath(dirfd, path uint64, f func(string) int64) int64 {
	s, errno := p.at(dirfd, path)
	if errno != 0 {
		return errno
	}
	return f(s)
}

func sysOpen(p *Process, a []uint64) int64 { return p.doOpen(p.cstr(a[0]), a[1], a[2]) }
func sysOpenat(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 { return p.doOpen(path, a[2], a[3]) })
}

const kauthGIDNone = kauthUIDNone // KAUTH_GID_NONE (-101)

// applyCreateExtended sets explicit owner (for root) and ACL on a newly created host file.
func (p *Process) applyCreateExtended(id hostFile, uid, gid uint32, list *acl) {
	if p.uid == 0 && (uid != kauthUIDNone || gid != kauthGIDNone) {
		owner := p.m.owned(id)
		if uid != kauthUIDNone {
			owner.UID = uid
		}
		if gid != kauthGIDNone {
			owner.GID = gid
		}
		p.m.owners[id] = owner
	}
	if list != nil {
		p.m.setACL(id, list)
	}
}

// sysOpenExtended is open_extended(path, flags, uid, gid, mode, xsecurity) (syscall 277), as
// measured on macOS 27.2.1. Validates xsecurity upfront; when creating a new file, checks
// non-root uid/gid permissions (EPERM) and applies explicit uid/gid (root) and ACL.
func sysOpenExtended(p *Process, a []uint64) int64 {
	list, errno := p.readCreateFilesec(a[5])
	if errno != 0 {
		return errno
	}
	path, flags, uid, gid, mode := p.cstr(a[0]), a[1], uint32(a[2]), uint32(a[3]), a[4]
	creating := false
	if flags&oCreate != 0 {
		_, _, err := p.describePath("lstat", path, openFollows(path, flags))
		creating = err != 0
		if creating && p.uid != 0 && ((uid != kauthUIDNone && uid != p.uid) || (gid != kauthGIDNone && !p.inGroup(gid))) {
			// XNU resolves the parent directory before checking non-root uid/gid (measured
			// ENOENT on missing parent on macOS 27.2.1).
			if _, pinfo, perr := p.describePath("stat", pathpkg.Dir(p.absolute(path)), true); perr != 0 {
				return perr
			} else if pinfo.mode&syscall.S_IFMT != syscall.S_IFDIR {
				return -eNOTDIR
			}
			return -ePERM
		}
	}
	n := p.doOpen(path, flags, mode)
	if n < 0 {
		return n
	}
	if creating {
		if _, id, err := p.changeableFD(uint64(n)); err == 0 {
			p.applyCreateExtended(id, uid, gid, list)
		}
	}
	return n
}

func sysGuardedOpen(p *Process, a []uint64) int64 {
	return p.guarded(p.doOpen(p.cstr(a[0]), a[3], a[4]), a[1], a[2])
}

// guarded records the guard flags and identifier value on a newly opened guarded descriptor.
func (p *Process) guarded(r int64, guard, flags uint64) int64 {
	if r >= 0 && guard != 0 {
		p.guard(uint64(r), uint32(flags))
		p.noFork(uint64(r), true) // guarded_open_np and its dprotected variant force O_CLOFORK
		p.setGuardVal(uint64(r), p.u64(guard))
	}
	return r
}

func (p *Process) guard(n uint64, flags uint32) {
	if p.guards == nil {
		p.guards = map[uint64]uint32{}
	}
	p.guards[n] = flags
}

func (p *Process) setGuardVal(n, val uint64) {
	if p.guardVals == nil {
		p.guardVals = map[uint64]uint64{}
	}
	p.guardVals[n] = val
}

// checkGuard validates a guarded descriptor operation's guard pointer and identifier value:
// EFAULT on bad/NULL guard pointer, EBADF on closed fd, EINVAL on unguarded fd, and EPERM on
// guard mismatch (as measured on macOS 27.2.1).
func (p *Process) checkGuard(n, guardAddr uint64) int64 {
	if guardAddr == 0 {
		return -eFAULT
	}
	want := p.u64(guardAddr)
	if p.fds[n] == nil {
		return -eBADF
	}
	have, ok := p.guardVals[n]
	if !ok {
		return -eINVAL
	}
	if have != want {
		return -ePERM
	}
	return 0
}

// sysOpenDprotected (open_dprotected_np) opens a file with a class of protection, which only a
// device with a passcode enforces: here the class is kept (see openProtected). dyld of iOS 15
// to 17.0 creates files this way. Its arguments are the path, the flags, the class, flags of
// its own and the mode.
func sysOpenDprotected(p *Process, a []uint64) int64 {
	return p.openProtected(p.cstr(a[0]), a[1], a[2], a[3], a[4], a)
}

// sysOpenatDprotected (openat_dprotected_np) is the same from a directory's descriptor: the
// descriptor, the path, the flags, the class, its flags, the mode, and a descriptor to
// authenticate the file by, which is for the flag that is refused.
func sysOpenatDprotected(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 { return p.openProtected(path, a[2], a[3], a[4], a[5], a) })
}

// sysGuardedOpenDprotected (guarded_open_dprotected_np) is both: the path, the guard and its
// flags, the open's flags, the class and its flags, and the mode. SQLite opens a database so
// once it is told how its file is protected (F_GETPROTECTIONCLASS). The guard is not kept, only its flags.
func sysGuardedOpenDprotected(p *Process, a []uint64) int64 {
	return p.guarded(p.openProtected(p.cstr(a[0]), a[3], a[4], a[5], a[6], a), a[1], a[2])
}

func sysGuardedClose(p *Process, a []uint64) int64 { return sysClose(p, a[:1]) }
func sysGuardedWrite(p *Process, a []uint64) int64 { return sysWrite(p, []uint64{a[0], a[2], a[3]}) }
func sysGuardedPwrite(p *Process, a []uint64) int64 {
	return pwriteFD(p, []uint64{a[0], a[2], a[3], a[4]})
}
func sysGuardedWritev(p *Process, a []uint64) int64 {
	if errno := p.checkGuard(a[0], a[1]); errno != 0 {
		return errno
	}
	return sysWritev(p, []uint64{a[0], a[2], a[3]})
}
func sysGuardedFtruncate(p *Process, a []uint64) int64 {
	if errno := p.checkGuard(a[0], a[1]); errno != 0 {
		return errno
	}
	return sysFtruncate(p, []uint64{a[0], a[2]})
}

// sysChangeFdguard is change_fdguard_np(fd, guard, guardflags, nguard, nguardflags, fdflagsp),
// as measured on macOS 27.2.1: validates fd and flag combinations, sets FD_CLOEXEC|FD_CLOFORK
// when guarding, and reports previous fd flags in fdflagsp when requested.
func sysChangeFdguard(p *Process, a []uint64) int64 {
	n := a[0]
	if p.fds[n] == nil {
		return -eBADF
	}
	guardAddr, guardFlags, nguardAddr, nguardFlags, fdFlagsAddr := a[1], uint32(a[2]), a[3], uint32(a[4]), a[5]
	if (guardAddr != 0 && guardFlags == 0) || (nguardAddr != 0 && nguardFlags == 0) {
		return -eINVAL
	}
	if (guardAddr == 0 && guardFlags != 0) || (nguardAddr == 0 && nguardFlags != 0) {
		return -eINVAL
	}
	var newVal uint64
	if guardAddr != 0 {
		_ = p.u64(guardAddr)
	}
	if nguardAddr != 0 {
		newVal = p.u64(nguardAddr)
	}
	var oldFlags uint32
	if p.cloexec[n] {
		oldFlags |= 1 // FD_CLOEXEC
	}
	if p.clofork[n] {
		oldFlags |= 2 // FD_CLOFORK
	}
	if nguardAddr != 0 {
		p.guard(n, nguardFlags)
		p.setGuardVal(n, newVal)
	} else if guardAddr != 0 {
		delete(p.guards, n)
		delete(p.guardVals, n)
	}
	if nguardAddr != 0 {
		p.cloexec[n] = true
		if p.clofork == nil {
			p.clofork = map[uint64]bool{}
		}
		p.clofork[n] = true
	}
	if fdFlagsAddr != 0 {
		p.write(fdFlagsAddr, le32(oldFlags))
	}
	return 0
}

func (p *Process) closeFD(n uint64) int64 {
	f := p.fds[n]
	if f == nil {
		return -eBADF
	}
	delete(p.fds, n)
	delete(p.cloexec, n)
	delete(p.clofork, n)
	delete(p.guards, n)
	delete(p.guardVals, n)
	p.vnodeClosed(n)
	p.fdClosedKevents(n)
	selected := p.closeSelect(n) // a poll may also be watching the kqueue
	if sf, ok := f.(*socketFD); ok {
		p.drainSocket(sf, n, selected)
	}
	if hf, ok := f.(*hostFileFD); ok {
		hf.unlockOnClose(p)
	} else if len(p.m.ranges) != 0 {
		if id, ok := p.m.imageLockID(f, false); ok && !p.keeps(id) {
			p.m.unlockOwner(id, lockOwner{pid: p.pid})
		}
	}
	p.dropFD(f)
	return 0
}

// keeps says whether a process that is becoming another program keeps a descriptor of a file:
// its own locks on the file then stay, whatever else of it is closed for the new program, by
// the kernel's source (not measured).
func (p *Process) keeps(id hostFile) bool {
	if !p.becoming {
		return false
	}
	for n, f := range p.fds {
		var st syscall.Stat_t
		if p.cloexec[n] {
			continue
		}
		if other, ok := p.m.imageLockID(f, false); ok && other == id {
			return true
		}
		if hf, ok := f.(*hostFileFD); ok && syscall.Fstat(hf.host, &st) == nil && hostFileOf(&st) == id {
			return true
		}
	}
	return false
}

// dropFD lets go of what a descriptor was of, once it is in no table: closed, or sent over a
// socket and never received.
func (p *Process) dropFD(f fd) {
	p.keepOpenEvt(f)
	if _, isHost := f.(*hostFileFD); !isHost {
		if state := f.base().state; state != nil && state.locked && !p.m.hasDescriptor(state) {
			p.vnodeUnmeasured(f, "a lock given up by the close of the descriptor that had it")
			p.m.unlockRanges(state)
		}
	}
	f.drop(p)
}

func sysClose(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	r := p.closeFD(a[0])
	if sf, ok := f.(*socketFD); ok && sf.refs == 0 && sf.flags&flagNonblock == 0 {
		p.tcpLinger(sf)
	}
	if tf, ok := f.(*ttyFD); ok && tf.refs == 0 && !tf.first && !tf.tty.until.IsZero() {
		// The last close of a terminal's second end waits for what it wrote to be read, as
		// long as the terminal keeps it (see terminals.go).
		p.current.pipeOp = &pipeOp{f: tf, closing: true}
		p.wait(waitPipe, tf.tty.id, tf.tty.until, result{})
	}
	return r
}

// iovLength is how many bytes the pieces of an iovec array come to, each taken as at most 2^62.
func (p *Process) iovLength(iovAddr, iovcnt uint64) uint64 {
	var all uint64
	for i := uint64(0); i < iovcnt; i++ {
		all += min(p.u64(iovAddr+16*i+8), 1<<62)
	}
	return all
}

// hostBuffer bounds a guest-supplied length before it becomes a host allocation.
func hostBuffer(n uint64) []byte { return make([]byte, min(n, 1<<30)) }

func sysRead(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	p.devfsUsed(f, false, a[2])
	return f.read(p, a)
}

func sysPread(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	if _, isShm := f.(*shmFile); isShm {
		return -eSPIPE
	}
	p.devfsUsed(f, false, a[2])
	return preadInto(p, f, a)
}

// preadInto is pread of a descriptor that may be read at an offset, into guest memory.
func preadInto(p *Process, f fd, a []uint64) int64 {
	data, errno := f.pread(p, a[3], a[2])
	if errno != 0 {
		return errno
	}
	p.write(a[1], data)
	return int64(len(data))
}

// maxKeptOutput is how much of what a guest writes to its standard output and error is kept for
// the end of the run. A guest that writes without end would otherwise take the host's memory.
const maxKeptOutput = 64 << 20

func sysWrite(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	p.devfsUsed(f, true, a[2])
	return f.write(p, a)
}

// hostWrite writes guest memory to a host file where its descriptor is.
func (p *Process) hostWrite(f *hostFileFD, addr, size uint64) int64 {
	if f.path == "/dev/urandom" && f.device() { // only /dev/random takes what is written: as measured, and by the source for root
		return -ePERM
	}
	data := p.read(addr, size)
	mf := p.m.beforeRead(f.host)
	id, oldSize, regular := fileOf(f.host)
	n, err := syscall.Write(f.host, data)
	p.m.afterWriteHere(mf, f.host, n)
	if err != nil {
		return hostErrno(err)
	}
	if n > 0 {
		if regular {
			p.wroteRegular(f, id)
			p.grabWrittenPages(id, oldSize, f.host, -1, n)
		}
		f.wrote()
	}
	if f.device() {
		f.status().at += int64(n)
	}
	p.m.fileChangedHost(f.host)
	return int64(n)
}

func (f *dirFile) ioctl(p *Process, a []uint64) int64   { return p.fileIoctl(f, a) }
func (f *dataFile) ioctl(p *Process, a []uint64) int64  { return p.fileIoctl(f, a) }
func (f *cacheFile) ioctl(p *Process, a []uint64) int64 { return p.fileIoctl(f, a) }
func (f *symlinkFD) ioctl(p *Process, a []uint64) int64 { return p.fileIoctl(f, a) }

const (
	ioctlAsync       = 0x8004667d // FIOASYNC
	ioctlCloseOnExec = 0x20006601 // FIOCLEX
	ioctlKeepOnExec  = 0x20006602 // FIONCLEX
)

// XNU sys_generic.c updates the fileglob before vn_ioctl. A symlink
// therefore keeps both flags even though its ioctl returns ENOTTY.
// Close-on-exec belongs to the descriptor alone (fileioctl.c).
func (p *Process) fileIoctl(f fd, a []uint64) int64 {
	_, link := f.(*symlinkFD)
	switch uint32(a[1]) {
	case ioctlNonblock, ioctlAsync:
		mask := uint32(flagNonblock)
		if uint32(a[1]) == ioctlAsync {
			mask = flagAsync
		}
		s := f.base().status()
		if p.u32(a[2]) != 0 {
			s.flags |= mask
		} else {
			s.flags &^= mask
		}
		if link {
			return -eNOTTY
		}
		return 0
	case ioctlCloseOnExec, ioctlKeepOnExec:
		if uint32(a[1]) == ioctlCloseOnExec {
			p.cloexec[a[0]] = true
		} else {
			delete(p.cloexec, a[0])
		}
		return 0
	case ioctlAvailable: // FIONREAD, clamped by vn_ioctl without moving the offset
		if link {
			return -eNOTTY
		}
		info, errno := p.describeFD(f)
		if errno != 0 {
			return errno
		}
		at := f.base().pos
		if hf, ok := f.(*hostFileFD); ok && info.mode&syscall.S_IFMT == syscall.S_IFREG {
			var err error
			at, err = syscall.Seek(hf.host, 0, 1)
			if err != nil {
				return hostErrno(err)
			}
		}
		p.write(a[2], le32(uint32(min(math.MaxInt32, max(0, info.size-at)))))
		return 0
	default:
		return -eNOTTY
	}
}

// FIODTYPE returns 2 for /dev/null and /dev/zero, 0 for /dev/random and
// /dev/urandom. These devices accept both status flags, but answer ENODEV
// to FIONREAD and terminal requests (macOS 27.2.1).
func (p *Process) devIoctl(f fd, dtype uint32, a []uint64) int64 {
	switch uint32(a[1]) {
	case ioctlDeviceKind:
		p.write(a[2], le32(dtype))
		return 0
	case ioctlNonblock, ioctlAsync, ioctlCloseOnExec, ioctlKeepOnExec:
		return p.fileIoctl(f, a)
	default:
		return -eNODEV
	}
}

// sysReadv reads into the pieces it is given one after another: of a pipe or a socket what one
// read gives, and of anything else until a piece is not filled.
func sysReadv(p *Process, a []uint64) int64 {
	iovcnt := int32(a[2])
	if iovcnt < 0 || iovcnt > 1024 {
		return -eINVAL
	}
	f := p.fds[a[0]]
	if iovcnt == 0 && f != nil { // no pieces: as measured of pipes, sockets and a kqueue, and of anything by the source
		return -eINVAL
	}
	var into []stretch
	for i := uint64(0); i < uint64(iovcnt); i++ {
		into = append(into, stretch{p.u64(a[1] + 16*i), p.u64(a[1] + 16*i + 8)})
	}
	if f != nil {
		if r, handled := f.readv(p, into); handled {
			return r
		}
		p.devfsUsed(f, false, 0)
	}
	var got int64
	for _, s := range into {
		n := int64(-eBADF)
		if f != nil {
			n = f.read(p, []uint64{a[0], s.addr, s.size})
		}
		switch {
		case n < 0 && got == 0:
			return n
		case n < 0:
			return got
		}
		if got += n; uint64(n) < s.size {
			break
		}
	}
	return got
}

// sysWritev writes the pieces it is given one after another, and stops at one that is cut short.
func sysWritev(p *Process, a []uint64) int64 {
	iovcnt := int32(a[2])
	if iovcnt < 0 || iovcnt > 1024 {
		return -eINVAL
	}
	f := p.fds[a[0]]
	if iovcnt == 0 && f != nil { // no pieces: as measured of pipes, sockets and a kqueue, and of anything by the source
		return -eINVAL
	}
	if f != nil {
		p.devfsUsed(f, true, p.iovLength(a[1], uint64(iovcnt)))
		if r, handled := f.writev(p, a[1], uint64(iovcnt)); handled {
			return r
		}
	}
	var written int64
	for i := uint64(0); i < uint64(iovcnt); i++ {
		base, length := p.u64(a[1]+16*i), p.u64(a[1]+16*i+8)
		n := int64(-eBADF)
		if f != nil {
			n = f.write(p, []uint64{a[0], base, length})
		}
		switch {
		case n < 0 && written == 0:
			return n
		case n < 0:
			return written
		}
		if written += n; uint64(n) < length {
			break
		}
	}
	return written
}

// sysPwrite is pwrite, which refuses an offset of -1 before it looks at the descriptor
// (pwrite_nocancel, measured of /dev/null).
func sysPwrite(p *Process, a []uint64) int64 {
	if int64(a[3]) == -1 {
		return -eINVAL
	}
	return pwriteFD(p, a)
}

// pwriteFD is pwrite of a descriptor at an offset it has not refused (guarded_pwrite_np's too).
func pwriteFD(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	p.devfsUsed(f, true, a[2])
	return f.pwrite(p, a)
}

// sysPreadv is preadv(fd, iov, iovcnt, offset) (syscalls 540/542), as in XNU bsd/kern/sys_generic.c
// and measured on macOS 27.2.1: reads into iovecs starting at offset without changing the file
// position (ESPIPE on pipes/sockets/shm, EINVAL on negative offset or iovcnt <= 0 or > 1024).
func sysPreadv(p *Process, a []uint64) int64 {
	iovcnt := int32(a[2])
	off := int64(a[3])
	if iovcnt < 0 || iovcnt > 1024 || off < 0 {
		return -eINVAL
	}
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	if iovcnt == 0 {
		return -eINVAL
	}
	if _, isShm := f.(*shmFile); isShm {
		return -eSPIPE
	}
	p.devfsUsed(f, false, 0)
	var got int64
	for i := uint64(0); i < uint64(iovcnt); i++ {
		base, length := p.u64(a[1]+16*i), p.u64(a[1]+16*i+8)
		n := preadInto(p, f, []uint64{a[0], base, length, uint64(off)})
		switch {
		case n < 0 && got == 0:
			return n
		case n < 0:
			return got
		}
		got += n
		off += n
		if uint64(n) < length {
			break
		}
	}
	return got
}

// sysPwritev is pwritev(fd, iov, iovcnt, offset) (syscalls 541/543), as in XNU bsd/kern/sys_generic.c
// and measured on macOS 27.2.1: writes iovecs starting at offset without changing the file
// position (ESPIPE on pipes/sockets/shm, EINVAL on negative offset or iovcnt <= 0 or > 1024).
func sysPwritev(p *Process, a []uint64) int64 {
	iovcnt := int32(a[2])
	off := int64(a[3])
	if iovcnt < 0 || iovcnt > 1024 || off < 0 {
		return -eINVAL
	}
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	if iovcnt == 0 {
		return -eINVAL
	}
	p.devfsUsed(f, true, p.iovLength(a[1], uint64(iovcnt)))
	var written int64
	for i := uint64(0); i < uint64(iovcnt); i++ {
		base, length := p.u64(a[1]+16*i), p.u64(a[1]+16*i+8)
		n := f.pwrite(p, []uint64{a[0], base, length, uint64(off)})
		switch {
		case n < 0 && written == 0:
			return n
		case n < 0:
			return written
		}
		written += n
		off += n
		if uint64(n) < length {
			break
		}
	}
	return written
}

func sysLseek(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	return f.lseek(p, int64(a[1]), int32(a[2]), a)
}

// A successful character-device seek can return any signed offset, even
// -1. Use a value outside the errno range to tell bsd to return status.at.
const seekBelowZero = -1 << 32

// A device's end is zero. Its shared offset counts bytes read and written.
func (f *hostFileFD) deviceSeek(off int64, whence int32) int64 {
	s := f.status()
	at := s.at
	switch whence {
	case 0, 2:
		at = off
	case 1:
		at += off
	case 3, 4: // SEEK_HOLE, SEEK_DATA
		return -eNODEV
	default:
		return -eINVAL
	}
	// XNU lseek checks the sign of the supplied offset and the result.
	// Even a positive step from -9 to -8 is EOVERFLOW (devseek.c).
	if off > 0 && at < 0 {
		return -eOVERFLOW
	}
	s.at = at
	s.seeks++
	if at < 0 {
		return seekBelowZero
	}
	return at
}

func sysFtruncate(p *Process, a []uint64) int64 {
	// The limit is asked before anything else, of a descriptor that is none too: as measured.
	if errno := p.tooLarge(a[1]); errno != 0 {
		return errno
	}
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	return f.ftruncate(p, a[1])
}

func (p *Process) doAccess(path string) int64 {
	if n, ok := p.descriptorAt(path); ok {
		if p.fds[n] == nil {
			return -eBADF
		}
		return 0
	}
	t, ok := p.resolveMeta(path)
	if ok && t.kind == hostFD {
		if t.root != nil {
			var st syscall.Stat_t
			if err := t.statRaw(true, &st); err != nil {
				return hostErrno(err)
			}
			return 0
		}
		var st syscall.Stat_t
		ok = syscall.Stat(t.host, &st) == nil
	}
	if !ok {
		p.note("  ENOENT access %s", path)
		return -eNOENT
	}
	return 0
}

// accessFor is access of a path for a purpose: to be read (4), written (2) or run (1), by the
// file's mode for who asks, its owner by the owner's bits alone, its group by the group's, and
// the rest by the others'. Purposes and flags there are not are not minded; a link that is not
// followed may be anything; a descriptor's name is not to be run, whatever it is of. To write
// what is on the system volume is EPERM, and the root itself EROFS. As measured on macOS 27.2.1
// (tests/kernel/files/accessfor.c). From the source and not measured: root may read and write anything,
// and run what anyone may run and any directory.
//
// access asks as the user and group the process really is, of the file and of the directories
// on the way to it, and faccessat with AT_EACCESS as the ones it acts as; and root, asked
// whether it may run a file nobody may run, is EPERM. As measured as root
// (tests/kernel/files/accessids.c).
func (p *Process) accessAs(acting bool, path string, mode uint64, follow bool) int64 {
	if o := p.ids(); !acting && (o.ruid != p.uid || o.rgid != p.gid) {
		uid, gid := p.uid, p.gid
		p.uid, p.gid = o.ruid, o.rgid
		defer func() { p.uid, p.gid = uid, gid }()
	}
	r := p.accessFor(path, mode, follow)
	if r == -eACCES && p.uid == 0 && mode&1 != 0 {
		if p.accessFor(path, mode&^1, follow) == 0 {
			return -ePERM
		}
	}
	return r
}

func (p *Process) accessFor(path string, mode uint64, follow bool) int64 {
	if n, ok := p.descriptorAt(path); ok && p.fds[n] != nil && mode&1 != 0 {
		return -eACCES
	}
	_, isDescriptor := p.descriptorAt(path)
	if isDescriptor {
		if errno := p.doAccess(path); errno != 0 {
			return errno
		}
	}
	p.vaultPassed = mode&7 == 0 // that a data vault is there is told a user
	t, info, errno := p.describePath("access", path, follow)
	p.vaultPassed = false
	want := uint16(mode & 7)
	switch {
	case errno != 0:
		return errno
	case want == 0, info.mode&syscall.S_IFMT == syscall.S_IFLNK:
		return 0
	}
	if want&2 != 0 && !isDescriptor && p.prebootWriteDenied(t.path) {
		return -ePERM
	}
	if want&2 != 0 && !isDescriptor && p.onSystem(t) {
		return systemRefusal(t)
	}
	if !p.permits(info, want) {
		return -eACCES
	}
	if want&2 != 0 && info.flags&flagRestricted != 0 && info.mode&syscall.S_IFMT == syscall.S_IFDIR && !isDescriptor {
		return p.restricted(path, false)
	}
	return 0
}

// unwritable is why a name where nothing is kept here is not removed, or not made: what is
// there on the system volume or among the devices is not removed (EPERM), nothing is made in a
// directory of those (EPERM; in the root EROFS), and what is there already is there (EEXIST).
// As measured of rm /bin/ls, mkdir /usr/newdir, a file made in / and in /dev, and unlink and
// mkdir of /dev/zero. Nothing where the place was not measured.
func (p *Process) unwritable(path string, making bool) int64 {
	if t, ok := p.resolve(path); ok {
		switch {
		case making:
			return -eEXIST
		case p.onSystem(t):
			return systemRefusal(t)
		case under(t.path, "/dev"):
			return -ePERM
		}
		return 0
	}
	if !making {
		return 0
	}
	if dir, there := p.followed(p.resolve(pathpkg.Dir(p.absolute(path)))); there {
		switch {
		case p.onSystem(dir):
			return systemRefusal(dir)
		case under(dir.path, "/dev"):
			return -ePERM
		}
	}
	return 0
}

// A non-root macOS caller gets EPERM at both directories despite the
// writable Preboot volume. The Cryptexes graft itself has mode 0777.
// limit(unmeasured): Preboot write access as root was not measured.
func (p *Process) prebootWriteDenied(path string) bool {
	if p.uid == 0 || p.cache.Platform.Embedded() || (path != preboot && path != preboot+"/Cryptexes") {
		return false
	}
	v := p.volumeAt(path)
	return v.mount == preboot && v.flags != 0 // exclude guest-supplied mounts
}

// systemRefusal is why what is on the system volume is not written: what carries the flag that
// it is restricted (SF_RESTRICTED, as the image has it) is EPERM, and the rest EROFS, the
// volume being read-only. As measured of /usr, /usr/lib and /bin/ls, which carry it, and of /,
// which does not.
func systemRefusal(t target) int64 {
	if t.inode != nil && t.inode.Flags&0x80000 != 0 {
		return -ePERM
	}
	return -eROFS
}

// onSystem says whether what a path names is of the system volume, which nobody writes.
func (p *Process) onSystem(t target) bool {
	return t.root == nil && (t.kind == cacheFD || t.inode != nil) && t.path != dataMount && !under(t.path, "/dev") && p.volumeAt(t.path).mount == "/"
}

// permits says whether a file's mode lets who asks read (4), write (2) or run (1) it, every one
// of those asked: its owner by the owner's bits alone, its group by the group's, the rest by
// the others', as measured. A group is the file's if the process is in it at all (from the
// source). A file's access control list is asked first, and what it neither allows nor denies
// is left to the mode (see evaluateACL). Directory W_OK asks for both adding a file and adding a
// subdirectory, independent of deleting a child (XNU access1, diracl.c).
// From the source and not measured: root may read and write
// anything, and run what anyone may run and any directory, whatever a list says.
func (p *Process) permits(info fileInfo, want uint16) bool {
	writes := uint32(rightWriteData)
	if info.mode&syscall.S_IFMT == syscall.S_IFDIR {
		writes |= rightAppendData
	}
	return p.permitsRights(info, want, writes)
}

// access_extended can ask for individual rights instead of W_OK.
func (p *Process) permitsRights(info fileInfo, want uint16, writes uint32) bool {
	uid, gid := p.m.user.uid, p.m.user.gid
	if info.owner != nil {
		uid, gid = info.owner.UID, info.owner.GID
	}
	if info.acl != nil && p.uid != 0 {
		rights := uint32(0)
		if want&4 != 0 {
			rights |= rightReadData
		}
		if want&2 != 0 {
			rights |= writes
		}
		if want&1 != 0 {
			rights |= rightExecute
		}
		result := p.evaluateACL(info.acl, Owner{uid, gid}, rights)
		left := uint16(0)
		if result.residual&rightReadData != 0 {
			left |= 4
		}
		if result.residual&writes != 0 {
			left |= 2
		}
		if result.residual&rightExecute != 0 {
			left |= 1
		}
		owners := p.uid == uid && p.ignoresPermissions() // past a denial, as past the mode
		return result.allowed || owners || !result.denied && p.permitsByMode(info, uid, gid, left)
	}
	return p.permitsByMode(info, uid, gid, want)
}

// permitsByMode is what permits says by a file's mode alone.
func (p *Process) permitsByMode(info fileInfo, uid, gid uint32, want uint16) bool {
	bits := info.mode & 7
	switch {
	case p.uid == 0:
		bits = 6
		if info.mode&0111 != 0 || info.mode&syscall.S_IFMT == syscall.S_IFDIR {
			bits = 7
		}
	case p.uid == uid:
		bits = info.mode >> 6 & 7
		if p.ignoresPermissions() {
			bits = 7
		}
	case p.inGroup(gid):
		bits = info.mode >> 3 & 7
	}
	return bits&want == want
}

// mayAdd is why a name that is not there may not be put into the directory it would be in:
// who asks may not write that directory (EACCES), as measured of a file, a directory, a link, a
// second name, a named pipe, a socket's name and a file moved in, in directories of the data
// volume that are root's (tests/kernel/files/dirmay.c). A directory that is restricted refuses
// it first (EPERM), as the system's protection is asked before the directory's permissions:
// measured of a directory as nobody (tests/kernel/files/datarootroot.c), and of the others from
// the source (vn_authorize_create, vn_authorize_mkdir, link). A name that is there is said of
// first (EEXIST), so nothing is refused here for it.
func (p *Process) mayAdd(t target, path string, directory bool) int64 {
	defer p.aclParentSearch(t)()
	if _, err := t.lstat(); err == nil {
		return 0
	}
	return p.mayAddName(path, directory)
}

func (p *Process) mayAddName(path string, directory bool) int64 {
	right := uint32(rightWriteData)
	if directory {
		right = rightAppendData
	}
	if errno := p.restricted(pathpkg.Dir(p.absolute(strings.TrimRight(path, "/"))), false); errno != 0 {
		return errno
	}
	if dir, ok := p.directoryOf(path); ok && !p.permitsRights(dir, 2, right) {
		return -eACCES
	}
	return 0
}

// mayTake is why a name that is there may not be taken out of its directory, removed or moved:
// who asks may not write the directory (EACCES, as measured in the same test). In a directory
// that is sticky, which who asks may write, only the owner of the file or of the directory
// takes a name out, moves it or moves another over it (EACCES), as measured in a virtual
// machine (macOS 27.2) of a file and a directory of root's in /tmp; that the directory's owner
// may is from the source.
func (p *Process) mayTake(t target, path string) int64 {
	dir, ok := p.directoryOf(path)
	if !ok {
		return 0
	}
	var st syscall.Stat_t
	if err := t.statRaw(false, &st); err != nil {
		return hostErrno(err)
	}
	id := hostFileOf(&st)
	owner := p.m.owned(id)
	if !p.permitsRemoval(dir, fileInfo{owner: &owner, acl: p.m.acls[id]}) {
		return -eACCES
	}
	return p.restricted(pathpkg.Dir(p.absolute(strings.TrimRight(path, "/"))), true)
}

// directoryOf is the directory a path's last name is in, as the guest sees it.
func (p *Process) directoryOf(path string) (fileInfo, bool) {
	whole := p.absolute(strings.TrimRight(path, "/"))
	if whole == "/" || whole == "" {
		return fileInfo{}, false
	}
	_, dir, errno := p.describePath("stat", pathpkg.Dir(whole), true)
	return dir, errno == 0 && dir.mode&syscall.S_IFMT == syscall.S_IFDIR
}

// mayOpen is why a file or directory that is not the host's (one of the system volume, or one
// made up here) is not opened as asked, if it is not. As measured on macOS 27.2.1, by hand: to
// be made and only if it is not there, it is there (EEXIST); a directory is not written
// (EISDIR); nothing of the system volume is written, emptied or added to (EPERM); and what its
// mode does not let who asks read is not read (EACCES).
func (p *Process) mayOpen(t target, flags uint64) int64 {
	info, errno := p.describe(t.kind, t.path, t.size(), t.inode, nil)
	if errno != 0 {
		return errno
	}
	how := flags & 3
	switch directory := info.mode&syscall.S_IFMT == syscall.S_IFDIR; {
	case flags&0xA00 == 0xA00:
		return -eEXIST
	case directory && (how != 0 || flags&oTruncate != 0):
		return -eISDIR
	case (how != 0 || flags&0x400 != 0) && p.onSystem(t):
		return systemRefusal(t)
	case how != 0 || flags&0x400 != 0:
		p.unimplemented("open to write of a file that is made up here", []uint64{flags})
		return -eNOSYS
	case !p.permits(info, 4):
		return -eACCES
	}
	return 0
}

func sysAccess(p *Process, a []uint64) int64 { return p.accessAs(false, p.cstr(a[0]), a[1], true) }

// sysAccessExtended is access_extended(entries, size, results, uid) (syscall 284): bulk permission
// checks packed as N struct accessx_descriptor entries (16 bytes each: uint32 ad_name_offset,
// int32 ad_flags, int32 ad_pad[2]) followed by NUL-terminated paths. As measured on macOS 27.2.1:
//   - size > 16384 (ACCESSX_MAX_TABLESIZE) or descriptor count > 100 (ACCESSX_MAX_DESCRIPTORS) -> ENOMEM
//   - size < 16, first ad_name_offset < 16 or >= size, later out-of-range offset, or empty path -> EINVAL
//     (leaving results untouched)
//   - ad_name_offset == 0 on entry > 0 reuses the previous entry's path
//   - non-root ignores uid and evaluates against the caller's effective credentials
//   - each entry writes its positive errno (0 on success) as a 4-byte int32 into results.
func sysAccessExtended(p *Process, a []uint64) int64 {
	const (
		descSize  = 16
		maxDescs  = 100
		maxTable  = 16 * 1024
		extRead   = 1 << 9  // _READ_OK
		extWrite  = 1 << 10 // _WRITE_OK
		extExec   = 1 << 11 // _EXECUTE_OK
		extDelete = 1 << 12 // _DELETE_OK
		extAppend = 1 << 13 // _APPEND_OK
		extRmfile = 1 << 14 // _RMFILE_OK
		extWAttr  = 1 << 16 // _WATTR_OK
		extWExt   = 1 << 18 // _WEXT_OK
		extWPerm  = 1 << 20 // _WPERM_OK
		extChown  = 1 << 21 // _CHOWN_OK
	)
	size := a[1]
	if size > maxTable {
		return -eNOMEM
	}
	if size < descSize {
		return -eINVAL
	}
	if uid := int32(a[3]); p.uid == 0 && uid != -1 && uint32(uid) != 0 {
		p.unimplemented(fmt.Sprintf("access_extended by root for uid %d", uid), a)
		return -eNOSYS
	}
	buf := p.read(a[0], size)
	firstOff := le.Uint32(buf[0:4])
	if firstOff < descSize || uint64(firstOff) >= size {
		return -eINVAL
	}
	count := int(firstOff / descSize)
	if count > maxDescs {
		return -eNOMEM
	}
	type entry struct {
		path  string
		flags uint32
	}
	entries := make([]entry, count)
	var prev string
	for i := 0; i < count; i++ {
		off := le.Uint32(buf[i*descSize : i*descSize+4])
		flags := le.Uint32(buf[i*descSize+4 : i*descSize+8])
		var path string
		if off == 0 {
			path = prev
		} else {
			if uint64(off) < uint64(count*descSize) || uint64(off) >= size {
				return -eINVAL
			}
			tail := buf[off:size]
			if nul := slices.Index(tail, 0); nul >= 0 {
				tail = tail[:nul]
			}
			path = string(tail)
			if path == "" {
				return -eINVAL
			}
			prev = path
		}
		entries[i] = entry{path: path, flags: flags}
	}
	out := make([]byte, count*4)
	for i, e := range entries {
		p.blocked = 0
		var want uint64
		if e.flags&(4|extRead) != 0 {
			want |= 4
		}
		if e.flags&2 != 0 {
			want |= 2
		}
		if e.flags&(1|extExec) != 0 {
			want |= 1
		}
		errno := p.accessFor(e.path, want, true)
		if errno < 0 && p.blocked != 0 {
			errno = -p.blocked
		}
		if errno == -eACCES && p.uid == 0 && want&1 != 0 {
			p.blocked = 0
			if p.accessFor(e.path, want&^1, true) == 0 {
				errno = -ePERM
			}
		}
		if errno == 0 && e.flags&(extWrite|extAppend|extDelete|extRmfile|extWAttr|extWExt|extWPerm|extChown) != 0 {
			p.blocked = 0
			t, info, derr := p.describePath("access", e.path, true)
			if derr != 0 {
				errno = derr
			} else if p.onSystem(t) {
				errno = -eROFS
			} else {
				infoUID := p.m.user.uid
				if info.owner != nil {
					infoUID = info.owner.UID
				}
				switch {
				case e.flags&(extWrite|extAppend|extRmfile) != 0 && !p.permitsRights(info, 2, (e.flags&(extWrite|extAppend|extRmfile))>>8):
					errno = -eACCES
				case e.flags&extChown != 0 && p.uid != 0:
					errno = -eACCES
				case e.flags&(extWAttr|extWExt|extWPerm) != 0 && p.uid != 0 && infoUID != p.uid:
					errno = -eACCES
				case e.flags&extDelete != 0:
					parent := pathpkg.Dir(p.absolute(e.path))
					p.blocked = 0
					pt, pinfo, perr := p.describePath("access", parent, true)
					switch {
					case perr != 0:
						errno = perr
					case p.onSystem(pt):
						errno = -eROFS
					case !p.permitsRemoval(pinfo, info):
						errno = -eACCES
					}
				}
			}
		}
		if errno < 0 {
			le.PutUint32(out[i*4:], uint32(-errno))
		}
	}
	p.blocked = 0
	p.write(a[2], out)
	return 0
}

// sysFaccessat is faccessat(directory, path, purpose, flags): of the link itself if told so
// (AT_SYMLINK_NOFOLLOW).
func sysFaccessat(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 { return p.accessAs(a[3]&0x10 != 0, path, a[2], a[3]&0x20 == 0) })
}

func sysChdir(p *Process, a []uint64) int64 { return p.changeDirectory(p.cstr(a[0])) }

// sysChroot is chroot(path), which is root's alone: a user is refused before the path is read,
// whatever it is and wherever it points (bsd/vfs/vfs_syscalls.c, and as measured on macOS
// 27.2.1 of a directory, a file, no file, no name and no address). Root's stops: a process has
// one root here.
func sysChroot(p *Process, a []uint64) int64 {
	if p.uid != 0 {
		return -ePERM
	}
	p.unimplemented("chroot as root", a)
	return -eNOSYS
}

// changeDirectory is chdir, of a process or of one about to start.
func (p *Process) changeDirectory(path string) int64 {
	p.vaultPassed = true // a user may go into a data vault, as measured
	dir, errno := p.directory(path)
	p.vaultPassed = false
	if errno == 0 {
		p.cwd = dir
	}
	return errno
}

// directory is the directory a path names, for something to be in.
func (p *Process) directory(path string) (string, int64) {
	t, info, errno := p.describePath("chdir", path, true)
	if errno != 0 {
		return "", errno
	}
	if info.mode&syscall.S_IFMT != syscall.S_IFDIR {
		return "", -eNOTDIR
	}
	if !p.permits(info, 1) { // to be in a directory is to search it, as measured
		return "", -eACCES
	}
	// Where it is, and not the link it was reached by: a process goes on there whatever
	// becomes of what the link leads through, as measured.
	return p.physical(t.path), 0
}

// workingDirectory is the directory the calling thread is in: the process's, unless the thread
// has one of its own.
func (p *Process) workingDirectory() string {
	if t := p.current; t != nil && t.cwd != "" {
		return t.cwd
	}
	return p.cwd
}

// sysPthreadChdir gives the calling thread a working directory of its own, and sysPthreadFchdir
// one by a descriptor, or with -1 takes it away again: how a thread starts a program in a
// directory without the others finding themselves there.
func sysPthreadChdir(p *Process, a []uint64) int64 {
	dir, errno := p.directory(p.cstr(a[0]))
	if errno == 0 {
		p.current.cwd = dir
	}
	return errno
}

func sysPthreadFchdir(p *Process, a []uint64) int64 {
	if int32(a[0]) == -1 {
		p.current.cwd = ""
		return 0
	}
	dir, errno := p.enterable(a[0])
	if errno == 0 {
		p.current.cwd = dir
	}
	return errno
}

func sysFchdir(p *Process, a []uint64) int64 {
	dir, errno := p.enterable(a[0])
	if errno == 0 {
		p.cwd = dir
	}
	return errno
}

// enterable is the directory a descriptor is of, for a process or a thread to be in: one that
// may be searched now, whatever it was when the descriptor was opened, as measured.
func (p *Process) enterable(n uint64) (string, int64) {
	dir, errno := p.descriptorDirectory(n)
	if errno != 0 {
		return "", errno
	}
	if info, errno := p.describeFD(p.fds[n]); errno == 0 && !p.permits(info, 1) {
		return "", -eACCES
	}
	return dir, 0
}

// descriptorDirectory is the directory a descriptor is of.
func (p *Process) descriptorDirectory(n uint64) (string, int64) {
	f := p.fds[n]
	if f == nil {
		return "", -eBADF
	}
	if isNoFileFD(f) { // as measured of fchdir
		return "", -eINVAL
	}
	path := f.base().path
	if path == "" {
		return "", -eNOTDIR
	}
	info, errno := p.describeFD(f)
	if errno != 0 {
		return "", errno
	}
	if info.mode&syscall.S_IFMT != syscall.S_IFDIR {
		return "", -eNOTDIR
	}
	return path, 0
}

// writableTarget resolves a guest path to a writable target under the home or a mount.
func (p *Process) writableTarget(path string) (target, bool) {
	t, _ := p.resolve(path)
	return t, t.root != nil
}

// hostCall reports the result of a host file operation the way a system call does.
func hostCall(err error) int64 {
	if err != nil {
		return hostErrno(err)
	}
	return 0
}

func (p *Process) doUnlink(path string, dir bool) int64 {
	p.note("  unlink %s", path)
	if asDirectory(path) && !dir { // of what a link leads to: a directory, which is not unlinked, as measured
		if _, _, errno := p.describePath("unlink", path, true); errno != 0 {
			return errno
		}
		return -ePERM
	}
	if dir && (path == ".." || strings.HasSuffix(path, "/..")) { // a directory is not removed by the name of what is above another, as measured
		if _, _, errno := p.describePath("rmdir", path, true); errno != 0 {
			return errno
		}
		return -eINVAL
	}
	t, ok := p.writableTarget(path)
	if !ok {
		if errno := p.unwritable(path, false); errno != 0 {
			return errno
		}
		return -eNOENT
	}
	if asDirectory(path) {
		if strings.HasSuffix(path, ".") { // rmdir of a directory by its own name in it, as measured
			return -eINVAL
		}
		if fi, err := t.lstat(); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			// A link written as a directory: the directory it leads to is removed and the
			// link is left, as measured.
			if _, _, errno := p.describePath("rmdir", path, true); errno != 0 {
				return errno
			}
			to, err := t.readlink()
			if err != nil {
				return hostErrno(err)
			}
			if !strings.HasPrefix(to, "/") {
				to = pathpkg.Join(pathpkg.Dir(p.absolute(path)), to)
			}
			if t, ok = p.writableTarget(to); !ok {
				return -eNOENT
			}
		}
	}
	defer p.aclParentSearch(t)()
	fi, err := t.lstat()
	if err != nil {
		return hostErrno(err)
	}
	switch {
	case dir && !fi.IsDir():
		return -eNOTDIR
	case !dir && fi.IsDir():
		return -ePERM
	}
	if errno := p.mayTake(t, t.path); errno != 0 {
		return errno
	}
	if dir && p.mountWithin(t.path) { // which has the directory a mount is on, as measured
		return hostErrno(syscall.ENOTEMPTY)
	}
	defer p.aclParentWrite(t)()
	forget := p.forgetting(t)
	removed := false
	defer func() { forget(removed) }()
	if t.mt.hasOverlay() {
		if dir {
			empty, e := t.mt.isDirEmpty(t.rel, p.m.said)
			if e != nil {
				return hostErrno(e)
			}
			if !empty {
				return hostErrno(syscall.ENOTEMPTY)
			}
		}
		if t.mt.inUpper(t.rel) {
			if err := t.root.Remove(t.rel); err != nil {
				return hostErrno(err)
			}
		}
		if t.mt.hasUnmaskedBase(t.rel) {
			t.mt.setWhiteout(t.rel)
		}
	} else if err := t.root.Remove(t.rel); err != nil {
		return hostErrno(err) // and what is kept of it stays: a directory that is not empty keeps its mode
	}
	removed = true
	return 0
}

func sysUnlink(p *Process, a []uint64) int64 { return p.doUnlink(p.cstr(a[0]), false) }

// fileOpen reports whether any live process in the machine currently holds an open descriptor
// referring to host file id, by an open file other than except (nil for any).
func (m *Machine) fileOpen(id hostFile, except *status) bool {
	for _, proc := range m.procs {
		if proc.exited {
			continue
		}
		for _, f := range proc.fds {
			hf, ok := f.(*hostFileFD)
			if !ok || hf.status() == except {
				continue
			}
			if of, errno := hf.identity(); errno == 0 && of == id {
				return true
			}
		}
	}
	return false
}

// sysDelete is delete(path) (syscall 226, Carbon delete): returns EBUSY if the file is open in
// any process (VNODE_REMOVE_NODELETEBUSY), otherwise unlinks it as unlink(2) does, as measured
// on macOS 27.2.1.
func sysDelete(p *Process, a []uint64) int64 {
	path := p.cstr(a[0])
	if _, id, errno := p.changeableMeta(path, false); errno == 0 && p.m.fileOpen(id, nil) {
		return -eBUSY
	}
	return p.doUnlink(path, false)
}

// sysExchangedata is exchangedata(path1, path2, options) (syscall 223): validates paths,
// FSOPT_NOFOLLOW / FSOPT_NOFOLLOW_ANY, regular-file kinds, and distinctness, then returns
// ENOTSUP as APFS does on macOS 27.2.1.
func sysExchangedata(p *Process, a []uint64) int64 {
	const (
		fsoptNoFollow    = 0x1
		fsoptNoFollowAny = 0x800
	)
	p1, p2, opts := p.cstr(a[0]), p.cstr(a[1]), a[2]
	if opts&fsoptNoFollowAny != 0 {
		cwd := ^uint64(1) // AT_FDCWD (-2)
		if p.linkOnTheWay(cwd, a[0]) || p.linkOnTheWay(cwd, a[1]) {
			return -eLOOP
		}
	}
	follow := opts&fsoptNoFollow == 0
	t1, i1, err1 := p.describePath("exchangedata", p1, follow)
	if err1 != 0 {
		return err1
	}
	t2, i2, err2 := p.describePath("exchangedata", p2, follow)
	if err2 != 0 {
		return err2
	}
	// XNU checks same file (EINVAL), different volume (EXDEV), non-regular file (EINVAL),
	// write/ownership permission (EPERM/EROFS on sealed system volume, measured on macOS 27.2.1),
	// then VNOP_EXCHANGE -> ENOTSUP on APFS.
	if i1.dev == i2.dev && i1.ino == i2.ino {
		return -eINVAL
	}
	if i1.dev != i2.dev {
		return -eXDEV
	}
	if i1.mode&syscall.S_IFMT != syscall.S_IFREG || i2.mode&syscall.S_IFMT != syscall.S_IFREG {
		return -eINVAL
	}
	if t1.root == nil || t2.root == nil {
		return p.systemVolume()
	}
	if !p.permits(i1, 2) || !p.permits(i2, 2) {
		return -eACCES
	}
	return -eNOTSUP
}
func sysRmdir(p *Process, a []uint64) int64 { return p.doUnlink(p.cstr(a[0]), true) }
func sysUnlinkat(p *Process, a []uint64) int64 {
	// As a directory if told so (AT_REMOVEDIR, or AT_REMOVEDIR_DATALESS as rm tells it); a
	// flag there is not is not minded. Check the uncollapsed path for trailing "." / ".."
	// before p.at resolves upward components, matching macOS 27.2.1 EINVAL.
	dir := a[2]&(0x80|0x100) != 0
	raw := strings.TrimRight(p.cstr(a[1]), "/")
	return p.atPath(a[0], a[1], func(path string) int64 {
		if dir && (raw == ".." || strings.HasSuffix(raw, "/..") || raw == "." || strings.HasSuffix(raw, "/.")) {
			if _, _, errno := p.describePath("rmdir", path, true); errno != 0 {
				return errno
			}
			return -eINVAL
		}
		return p.doUnlink(path, dir)
	})
}

// doSymlink makes a symbolic link at a path, to whatever text it is given.
func (p *Process) doSymlink(text, path string) int64 {
	t, ok := p.writableTarget(path)
	if !ok {
		return p.notMade(path, -eEXIST, true)
	}
	if errno := p.mayAdd(t, path, false); errno != 0 {
		return errno
	}
	defer p.aclParentWrite(t)()
	if errno := t.ensureParentUpper(p); errno != nil {
		return hostErrno(errno)
	}
	if err := t.root.Symlink(text, t.rel); err != nil {
		return hostErrno(err)
	}
	if t.mt.hasOverlay() {
		t.mt.clearWhiteout(t.rel)
	}
	p.m.changedLinks() // a name that may lead to a directory
	p.created(t)
	return 0
}

// What a link is to lead to is kept as it is written, and is no path until the link is followed.
func sysSymlink(p *Process, a []uint64) int64 { return p.doSymlink(p.written(a[0]), p.cstr(a[1])) }
func sysSymlinkat(p *Process, a []uint64) int64 {
	return p.atPath(a[1], a[2], func(path string) int64 { return p.doSymlink(p.written(a[0]), path) })
}

// readLinkGuest reads the target of a symbolic link at guest path cur, returning ("", false) if
// cur is not a symbolic link or does not exist.
func (p *Process) readLinkGuest(cur string) (string, bool) {
	if to := p.rootLink(cur); to != "" {
		return to, true
	}
	if to, ok := standardLink(cur); ok {
		return to, true
	}
	t, ok := p.resolveMeta(cur)
	if !ok {
		return "", false
	}
	if t.root != nil {
		text, err := t.readlink()
		if err != nil {
			return "", false
		}
		return text, true
	}
	if t.link != "" {
		return t.link, true
	}
	return "", false
}

// followGuestLink resolves a chain of guest symlinks starting at from (including absolute guest
// targets inside mounted volumes), returning -eLOOP if the chain exceeds 32 hops or -eACCES if a
// target is behind an unreadable directory.
func (p *Process) followGuestLink(from string) (string, int64) {
	if p.lastLinkClosed(from) {
		if p.blocked != 0 {
			return "", -p.blocked
		}
		return "", -eACCES
	}
	cur := p.absolute(from)
	for links := 0; ; links++ {
		text, isLink := p.readLinkGuest(cur)
		if !isLink {
			break
		}
		if links == 32 {
			return "", -eLOOP
		}
		if strings.HasPrefix(text, "/") {
			cur = canonical(text)
		} else {
			cur = canonical(pathpkg.Join(pathpkg.Dir(cur), text))
		}
	}
	if p.blockedAt(cur) {
		return "", -eACCES
	}
	return cur, 0
}

// doLink gives a file a second name. Of a symbolic link it is the link that gets it, unless the
// link is to be followed first.
func (p *Process) doLink(from, to string, follow bool) int64 {
	if p.slashedFile(from) {
		return -eNOTDIR
	}
	if s := p.placeOf(from); !s.there && p.blocked == 0 { // what is to be named is asked of first, as measured
		return -eNOENT
	}
	if follow {
		var errno int64
		from, errno = p.followGuestLink(from)
		if errno != 0 {
			return errno
		}
	}
	t1, ok1 := p.writableTarget(from)
	t2, ok2 := p.writableTarget(to)
	if !ok1 || !ok2 {
		// As measured: what carries the flag that it is restricted, the file or the place its
		// new name would be, is said first; then another volume; then the read-only volume.
		switch s, d := p.placeOf(from), p.placeOf(to); {
		case !s.there:
			return -eNOENT
		case s.refusal == -ePERM || d.refusal == -ePERM:
			return -ePERM
		case !d.dirThere:
			return -eNOENT
		case s.system != d.system: // the system volume and another
			return -eXDEV
		case d.refusal != 0:
			return d.refusal
		case d.there:
			return -eEXIST
		}
		return -eACCES
	}
	if !sameVolume(t1, t2) {
		return -eXDEV
	}
	if errno := p.mayAdd(t2, to, false); errno != 0 {
		return errno
	}
	defer p.aclParentWrite(t2)()
	if err := t1.ensureUpper(p); err != nil {
		return hostErrno(err)
	}
	if err := t2.ensureParentUpper(p); err != nil {
		return hostErrno(err)
	}
	if r := p.linkHost(t1, t2); r != 0 {
		return r
	}
	if t2.mt.hasOverlay() {
		t2.mt.clearWhiteout(t2.rel)
	}
	var st syscall.Stat_t
	if t1.statRaw(false, &st) == nil {
		id := fileID{volumeOf(t1.path).dev, p.listedInode(t1.path, st.Ino)}
		// Record both names so a later flag change through either
		// survives removal of the other name.
		p.m.recordOwner(t1, hostFileOf(&st))
		p.m.recordOwner(t2, hostFileOf(&st))
		p.m.saw(id, t2.path)
		p.m.saw(id, t1.path) // link looks up the source (dirbyid.c)
	}
	return 0
}

// sysLink is link(a file, another name for it). Of a symbolic link it is what the link leads
// to that is named, as measured (tests/commands/paths.list): a link that leads to nothing is
// ENOENT, and one to a directory EPERM, as a directory is.
func sysLink(p *Process, a []uint64) int64 { return p.doLink(p.cstr(a[0]), p.cstr(a[1]), true) }

// sysLinkat is linkat(directory, path, directory, path, flags): AT_SYMLINK_FOLLOW has a
// symbolic link followed; any unknown flag returns EINVAL as measured on macOS 27.2.1.
func sysLinkat(p *Process, a []uint64) int64 {
	const followLink = 0x40
	flags := uint32(a[4])
	if flags&^followLink != 0 {
		return -eINVAL
	}
	from, errno := p.at(a[0], a[1])
	if errno != 0 {
		return errno
	}
	return p.atPath(a[2], a[3], func(to string) int64 { return p.doLink(from, to, flags&followLink != 0) })
}

func (p *Process) doMkdir(path string, mode uint64) int64 {
	t, ok := p.writableTarget(path)
	if !ok {
		if errno := p.unwritable(path, true); errno != 0 {
			return errno
		}
		return -eACCES
	}
	if errno := p.mayAdd(t, path, true); errno != 0 {
		return errno
	}
	defer p.aclParentWrite(t)()
	if err := t.ensureParentUpper(p); err != nil {
		return hostErrno(err)
	}
	if t.mt.hasOverlay() { // a name only in the base is one the host does not see
		if _, err := t.lstat(); err == nil {
			return -eEXIST
		}
	}
	if err := t.root.Mkdir(t.rel, os.FileMode(mode&0o777)); err != nil {
		return hostErrno(err)
	}
	if t.mt.hasOverlay() {
		t.mt.setOpaque(t.rel)
	}
	p.created(t)
	return p.chmodAt(t, os.FileMode(uint32(mode&0o777)&^p.umask()), false)
}

// doMkfifo creates a named pipe at path with mode (see fifos.go).
func (p *Process) doMkfifo(path string, mode uint64) int64 {
	t, ok := p.writableTarget(path)
	if !ok {
		return p.notMade(path, -eEXIST, false)
	}
	if errno := p.mayAdd(t, path, false); errno != 0 {
		return errno
	}
	defer p.aclParentWrite(t)()
	if err := t.ensureParentUpper(p); err != nil {
		return hostErrno(err)
	}
	if t.mt.hasOverlay() { // a name only in the base is one the host does not see
		if _, err := t.lstat(); err == nil {
			return -eEXIST
		}
	}
	h, err := openInRoot(t.root, t.rel, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0o600)
	if err != nil {
		return hostErrno(err)
	}
	if t.mt.hasOverlay() {
		t.mt.clearWhiteout(t.rel)
	}
	defer syscall.Close(h)
	var st syscall.Stat_t
	if err := syscall.Fstat(h, &st); err != nil {
		return hostErrno(err)
	}
	p.m.fifos[hostFileOf(&st)] = true
	p.created(t)
	return hostCall(syscall.Fchmod(h, uint32(mode&0o777)&^p.umask()))
}

// sysMkfifo is mkfifo(path, mode).
func sysMkfifo(p *Process, a []uint64) int64 { return p.doMkfifo(p.cstr(a[0]), a[1]) }

// sysMkfifoat is mkfifoat(dirfd, path, mode) (syscall 553), as measured on macOS 27.2.1.
func sysMkfifoat(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 { return p.doMkfifo(path, a[2]) })
}

// sysMkfifoExtended is mkfifo_extended(path, uid, gid, mode, xsecurity) (syscall 291), as
// measured on macOS 27.2.1: path lookup (EEXIST / missing parent ENOENT) happens before
// non-root uid/gid permission check (EPERM).
func sysMkfifoExtended(p *Process, a []uint64) int64 {
	list, errno := p.readCreateFilesec(a[4])
	if errno != 0 {
		return errno
	}
	path, uid, gid, mode := p.cstr(a[0]), uint32(a[1]), uint32(a[2]), a[3]
	if p.uid != 0 && ((uid != kauthUIDNone && uid != p.uid) || (gid != kauthGIDNone && !p.inGroup(gid))) {
		if _, _, err := p.describePath("lstat", path, false); err == 0 {
			return -eEXIST
		}
		if _, pinfo, perr := p.describePath("stat", pathpkg.Dir(p.absolute(path)), true); perr != 0 {
			return perr
		} else if pinfo.mode&syscall.S_IFMT != syscall.S_IFDIR {
			return -eNOTDIR
		}
		return -ePERM
	}
	if r := p.doMkfifo(path, mode); r < 0 {
		return r
	}
	if _, id, err := p.changeableMeta(path, false); err == 0 {
		p.applyCreateExtended(id, uid, gid, list)
	}
	return 0
}

// doMknod implements mknod(path, mode, dev) (14) and mknodat(dirfd, path, mode, dev) (554),
// as measured on macOS 27.2.1: S_IFIFO creates a FIFO as mkfifo does; any other file type is
// EPERM for non-root and stops as unimplemented for root.
func (p *Process) doMknod(path string, mode uint64, a []uint64) int64 {
	if mode&syscall.S_IFMT == syscall.S_IFIFO {
		return p.doMkfifo(path, mode&0o7777)
	}
	if p.uid != 0 {
		return -ePERM
	}
	p.unimplemented(fmt.Sprintf("mknod of type %#o as root", mode&syscall.S_IFMT), a)
	return -eNOSYS
}

func sysMknod(p *Process, a []uint64) int64 { return p.doMknod(p.cstr(a[0]), a[1], a) }
func sysMknodat(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 { return p.doMknod(path, a[2], a) })
}

func sysMkdir(p *Process, a []uint64) int64 { return p.doMkdir(p.cstr(a[0]), a[1]) }
func sysMkdirat(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 { return p.doMkdir(path, a[2]) })
}

// sysMkdirExtended is mkdir_extended(path, uid, gid, mode, xsecurity) (syscall 292), as
// measured on macOS 27.2.1: non-root ignores non-none uid/gid (creates owned by caller); root
// applies them; xsecurity ACL is attached if present.
func sysMkdirExtended(p *Process, a []uint64) int64 {
	list, errno := p.readCreateFilesec(a[4])
	if errno != 0 {
		return errno
	}
	path, uid, gid, mode := p.cstr(a[0]), uint32(a[1]), uint32(a[2]), a[3]
	if r := p.doMkdir(path, mode); r < 0 {
		return r
	}
	if _, id, err := p.changeableMeta(path, false); err == 0 {
		p.applyCreateExtended(id, uid, gid, list)
	}
	return 0
}

func (p *Process) doRename(from, to string) int64 {
	if asDirectory(to) { // which has to be a directory that is there, as measured
		if _, _, errno := p.describePath("rename", to, true); errno != 0 {
			return errno
		}
	}
	if s := p.placeOf(from); !s.there && p.blocked == 0 { // what is to be renamed is asked of first, as measured
		return -eNOENT
	}
	t1, ok1 := p.writableTarget(from)
	t2, ok2 := p.writableTarget(to)
	if !ok1 || !ok2 {
		// As measured: another volume is said before the system volume's refusal, which is
		// that of what is to be renamed.
		switch s, d := p.placeOf(from), p.placeOf(to); {
		case !s.there || !d.dirThere:
			return -eNOENT
		case s.system != d.system: // the system volume and another
			return -eXDEV
		case s.refusal != 0:
			return s.refusal
		case d.refusal != 0:
			return d.refusal
		}
		return -eACCES
	}
	if !sameVolume(t1, t2) {
		return -eXDEV
	}
	defer p.aclParentSearch(t1)()
	defer p.aclParentSearch(t2)()
	over, errOver := t2.lstat()
	moved, errMoved := t1.lstat()
	if errMoved == nil && errOver == nil {
		switch { // said before who may write the directories is asked, as measured
		case over.IsDir() && !moved.IsDir(): // a directory is not replaced by what is none
			return -eISDIR
		case moved.IsDir() && !over.IsDir():
			return -eNOTDIR
		}
	}
	if errno := p.mayTake(t1, from); errno != 0 {
		return errno
	}
	// A rename adds the new name even if replacing a file. Replacing
	// a directory instead checks add-subdirectory on that directory.
	// Changing a directory's parent also changes its ".." entry.
	isDir := errMoved == nil && moved.IsDir()
	moveDir := isDir && (t1.root != t2.root || filepath.Dir(t1.rel) != filepath.Dir(t2.rel))
	if moveDir {
		if _, info, errno := p.describePath("rename", from, false); errno != 0 {
			return errno
		} else if !p.permitsRights(info, 2, rightAppendData) {
			return -eACCES
		}
	}
	if errOver == nil && over.IsDir() {
		if _, info, errno := p.describePath("rename", to, false); errno != 0 {
			return errno
		} else if !p.permitsRights(info, 2, rightAppendData) {
			return -eACCES
		}
	} else {
		if errno := p.mayAddName(to, isDir); errno != 0 {
			return errno
		}
		if errOver == nil {
			if errno := p.mayTake(t2, to); errno != 0 {
				return errno
			}
		}
	}
	switch {
	case errOver == nil && over.IsDir() && p.mountWithin(t2.path): // which has the directory a mount is on, as measured
		return hostErrno(syscall.ENOTEMPTY)
	case isDir && p.mountWithin(t1.path):
		// A Mac's mount goes with a directory it is within (measured): the mounts here are
		// not moved.
		p.unimplemented("rename of a directory a mount is within", nil)
		return -eNOSYS
	}
	defer p.aclParentWrite(t1)()
	defer p.aclParentWrite(t2)()
	if errMoved == nil && moved.IsDir() && t1.mt.hasOverlay() {
		if err := t1.copySubtreeUpper(p); err != nil {
			return hostErrno(err)
		}
	} else if err := t1.ensureUpper(p); err != nil {
		return hostErrno(err)
	}
	if moveDir {
		// The host checks the moved directory's ".." entry too.
		defer p.aclDirectoryMode(t1, t1.rel, 0o600)()
	}
	if err := t2.ensureParentUpper(p); err != nil {
		return hostErrno(err)
	}
	if errOver == nil && t2.mt.hasOverlay() {
		if over.IsDir() {
			empty, e := t2.mt.isDirEmpty(t2.rel, p.m.said)
			if e != nil {
				return hostErrno(e)
			}
			if !empty {
				return hostErrno(syscall.ENOTEMPTY)
			}
			if err := t2.ensureUpper(p); err != nil {
				return hostErrno(err)
			}
		} else if !t2.mt.inUpper(t2.rel) {
			if err := t2.ensureUpper(p); err != nil {
				return hostErrno(err)
			}
		}
	}
	fromHadBase := t1.mt != nil && t1.mt.hasUnmaskedBase(t1.rel)
	forget := p.forgetting(t2)
	if errno := p.renameHost(t1, t2); errno != 0 {
		forget(false)
		return errno
	}
	forget(errOver == nil && errMoved == nil && !os.SameFile(moved, over))
	p.m.renamed(t1.path, t2.path)
	if fromHadBase {
		t1.mt.setWhiteout(t1.rel)
	}
	if t2.mt.hasOverlay() {
		if errMoved == nil && moved.IsDir() {
			t2.mt.setOpaque(t2.rel)
		} else {
			t2.mt.clearWhiteout(t2.rel)
		}
	}
	var movedSt, dir syscall.Stat_t
	if statInRoot(t2.root, t2.rel, false, &movedSt) == nil && statInRoot(t2.root, filepath.Dir(t2.rel), true, &dir) == nil {
		id := hostFileOf(&movedSt)
		before := p.m.flags[id]
		p.inheritFlags(id, hostFileOf(&dir))
		if before != p.m.flags[id] {
			p.m.recordFlags(t2.path, id)
		}
	}
	return 0
}

func sysRename(p *Process, a []uint64) int64 { return p.doRename(p.cstr(a[0]), p.cstr(a[1])) }

func sysRenameat(p *Process, a []uint64) int64 {
	from, errno := p.at(a[0], a[1])
	if errno != 0 {
		return errno
	}
	to, errno := p.at(a[2], a[3])
	if errno != 0 {
		return errno
	}
	return p.doRename(from, to)
}

// sysRenameatx is renameatx_np, renameat that says how (renamex_np is it too): only if nothing
// has the new name (RENAME_EXCL: EEXIST if something has, whatever it is), or each of two
// that are there for the other (RENAME_SWAP: ENOENT if either is not; a file for a directory
// and a link for a file as well, the link itself). Both at once is EINVAL, as are the flags 8
// and 0x100; a file for itself is done. As measured (tests/kernel/files/renamex.c). The flags
// that say how names are to be followed: with 0x10 (RENAME_NOFOLLOW_ANY) no name on the way may
// be a link (see linkOnTheWay); 1 and 0x20 renamed as plainly as with none where measured, with
// nothing in the way for them to show, and stop.
// linkOnTheWay says whether a name of a path, as it was given, is a symbolic link, other than
// the last: the names a folder's descriptor or the working directory were come to by do not
// count, and a whole path counts from the root, so that one through /tmp or /var does. As
// measured of renamex_np and renameatx_np with RENAME_NOFOLLOW_ANY.
func (p *Process) linkOnTheWay(dirfd, path uint64) bool {
	s := p.cstr(path)
	walk := ""
	if !strings.HasPrefix(s, "/") {
		walk = p.workingDirectory()
		if int32(dirfd) != atFDCWD {
			dir, errno := p.descriptorDirectory(dirfd & 0xFFFFFFFF)
			if errno != 0 {
				return false
			}
			walk = dir
		}
	}
	names := strings.Split(strings.TrimRight(s, "/"), "/")
	for _, name := range names[:max(len(names)-1, 0)] {
		if name == "" || name == "." {
			continue
		}
		walk += "/" + name
		if _, info, errno := p.describePath("lstat", walk, false); errno == 0 && info.mode&syscall.S_IFMT == syscall.S_IFLNK {
			return true
		}
	}
	return false
}

// escapesBeneath reports whether path relative to dirfd (or cwd for AT_FDCWD) escapes above the
// starting directory via an absolute path, ".." traversal, or a symlink (including the final
// component when followFinal is true), matching XNU LOOKUP_RESOLVE_BENEATH (ENOTCAPABLE) as
// measured on macOS 27.2.1 for clonefileat and renameatx_np.
func (p *Process) escapesBeneath(dirfd, path uint64, followFinal bool) bool {
	s := p.cstr(path)
	if s == "" {
		return false
	}
	base := p.workingDirectory()
	if int32(dirfd) != atFDCWD {
		dir, errno := p.descriptorDirectory(dirfd & 0xFFFFFFFF)
		if errno != 0 {
			return false
		}
		base = dir
	}
	base = canonical(base)
	if strings.HasPrefix(s, "/") {
		return true
	}
	_, escaped := p.walkBeneath(base, base, s, followFinal, 0)
	return escaped
}

func (p *Process) walkBeneath(base, start, rel string, followFinal bool, depth int) (string, bool) {
	trailingSlash := strings.HasSuffix(rel, "/")
	raw := strings.Split(strings.TrimRight(rel, "/"), "/")
	var comps []string
	for _, c := range raw {
		if c != "" && c != "." {
			comps = append(comps, c)
		}
	}
	cur := start
	for i, comp := range comps {
		if comp == ".." {
			if cur == base || !under(cur, base) {
				return "", true
			}
			cur = pathpkg.Dir(cur)
			continue
		}
		cur = pathpkg.Join(cur, comp)
		isLast := i == len(comps)-1
		if !isLast || followFinal || trailingSlash {
			if target, isLink := p.readLinkGuest(cur); isLink {
				if depth >= 32 {
					return "", false
				}
				if strings.HasPrefix(target, "/") {
					return "", true
				}
				next, escaped := p.walkBeneath(base, pathpkg.Dir(cur), target, true, depth+1)
				if escaped {
					return "", true
				}
				cur = next
			}
		}
	}
	return cur, !under(cur, base)
}

func sysRenameatx(p *Process, a []uint64) int64 {
	const seclude, swap, exclusive, noLinks, beneath = 1, 2, 4, 0x10, 0x20
	flags := uint32(a[4])
	if flags&^(seclude|swap|exclusive|noLinks|beneath) != 0 {
		return -eINVAL
	}
	if flags&swap != 0 && flags&exclusive != 0 {
		return -eINVAL
	}
	if flags&seclude != 0 && flags&swap != 0 {
		return -eNOTSUP
	}
	if flags&beneath != 0 {
		if p.escapesBeneath(a[0], a[1], false) || p.escapesBeneath(a[2], a[3], false) {
			return -eNOTCAPABLE
		}
	}
	// With RENAME_NOFOLLOW_ANY no name on the way may be a link (ELOOP, and nothing is renamed).
	if flags&noLinks != 0 {
		if p.linkOnTheWay(a[0], a[1]) || p.linkOnTheWay(a[2], a[3]) {
			return -eLOOP
		}
	}
	flags &^= noLinks | beneath
	if flags == 0 {
		return sysRenameat(p, a)
	}
	from, errno := p.at(a[0], a[1])
	if errno != 0 {
		return errno
	}
	to, errno := p.at(a[2], a[3])
	if errno != 0 {
		return errno
	}
	_, _, there := p.describePath("lstat", to, false)
	if flags&seclude != 0 {
		_, fromInfo, fromErr := p.describePath("lstat", from, false)
		if fromErr != 0 {
			return fromErr
		}
		if fromInfo.mode&syscall.S_IFMT == syscall.S_IFDIR {
			return -eISDIR
		}
		if flags&exclusive != 0 && there == 0 && p.absolute(from) != p.absolute(to) {
			return -eEXIST
		}
		// On APFS (measured on macOS 27.2.1), RENAME_SECLUDE on a regular file with nlink > 1
		// creates a secluded new inode at `to` (nlink == 1) and unlinks `from`, leaving the
		// remaining hard link(s) untouched on the original inode.
		if t1, ok1 := p.writableTarget(from); ok1 {
			var st syscall.Stat_t
			if t1.statRaw(false, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Nlink > 1 {
				t2, ok2 := p.writableTarget(to)
				if !ok2 || !sameVolume(t1, t2) {
					return p.doRename(from, to)
				}
				if dstInfo, err := t2.lstat(); err == nil && dstInfo.IsDir() {
					return -eISDIR
				}
				if err := t1.ensureUpper(p); err != nil {
					return hostErrno(err)
				}
				if err := t2.ensureParentUpper(p); err != nil {
					return hostErrno(err)
				}
				tmpRel := pathpkg.Join(pathpkg.Dir(t2.rel), fmt.Sprintf(".ipswrun-seclude-%d", p.pid))
				tmpTarget := target{kind: hostFD, path: pathpkg.Join(pathpkg.Dir(t2.path), pathpkg.Base(tmpRel)), root: t2.root, mt: t2.mt, rel: tmpRel}
				_ = t2.root.Remove(tmpRel)
				if r := p.copyRegularToTarget(t1, tmpTarget, &st, 0, true); r != 0 {
					return r
				}
				forget := p.forgetting(t2)
				if r := p.renameHost(tmpTarget, t2); r != 0 {
					forget(false)
					_ = t2.root.Remove(tmpRel)
					return r
				}
				forget(true)
				if t2.mt.hasOverlay() {
					t2.mt.clearWhiteout(t2.rel)
				}
				var after syscall.Stat_t
				if t1.statRaw(false, &after) == nil && hostFileOf(&after) == hostFileOf(&st) {
					if t1.mt.hasOverlay() {
						if t1.mt.inUpper(t1.rel) {
							_ = t1.root.Remove(t1.rel)
						}
						if t1.mt.hasUnmaskedBase(t1.rel) {
							t1.mt.setWhiteout(t1.rel)
						}
					} else {
						_ = t1.root.Remove(t1.rel)
					}
					p.m.unsaw(t1.path, true)
				}
				return 0
			}
		}
		return p.doRename(from, to)
	}
	if flags == exclusive {
		if there == 0 && p.absolute(from) != p.absolute(to) {
			return -eEXIST
		}
		return p.doRename(from, to)
	}
	// RENAME_SWAP
	if _, _, errno := p.describePath("lstat", from, false); errno != 0 {
		return errno
	}
	if there != 0 {
		return there
	}
	if p.absolute(from) == p.absolute(to) {
		return 0
	}
	// Each for the other, by way of a name nothing has: no call of a guest's comes between.
	aside := pathpkg.Dir(p.absolute(to)) + "/.ipswrun-swapping"
	if r := p.doRename(from, aside); r != 0 {
		return r
	}
	if r := p.doRename(to, from); r != 0 {
		p.doRename(aside, from)
		return r
	}
	return p.doRename(aside, to)
}

func sysTruncate(p *Process, a []uint64) int64 {
	if errno := p.tooLarge(a[1]); errno != 0 { // before the name is looked at, as measured
		return errno
	}
	if p.lastLinkClosed(p.cstr(a[0])) { // as measured
		return -eACCES
	}
	t, ok := p.writableTarget(p.cstr(a[0]))
	if !ok {
		if errno := p.unwritable(p.cstr(a[0]), false); errno != 0 { // as measured of the system's SystemVersion.plist
			return errno
		}
		return -eACCES
	}
	if err := t.ensureUpper(p); err != nil {
		return hostErrno(err)
	}
	f, err := beneathOpenFile(t.root, t.rel, os.O_WRONLY, 0)
	if err != nil {
		return hostErrno(err)
	}
	defer f.Close()
	if mf := p.m.mappedAt(t); mf != nil {
		mf.store()
		defer p.m.reload(mf)
	}
	r := hostCall(f.Truncate(int64(a[1])))
	if r == 0 {
		p.m.openedForWrite(t.path, int(f.Fd()))
		p.trimWrittenPages(int(f.Fd()))
		p.m.fileChangedHost(int(f.Fd()))
	}
	return r
}

// doReadlink serves the links a guest makes under its home or a mount; nothing else is a symbolic link.
func (p *Process) doReadlink(path string, buf, size uint64) int64 {
	if asDirectory(path) { // of what the link leads to, which is no link
		if _, _, errno := p.describePath("readlink", path, true); errno != 0 {
			return errno
		}
		return -eINVAL
	}
	if to, ok := standardLink(p.absoluteLink(path)); ok {
		n := min(uint64(len(to)), size)
		p.write(buf, []byte(to)[:n])
		return int64(n)
	}
	t, ok := p.resolveMeta(path)
	link := t.link // one of the system volume's
	if root := p.rootLink(path); root != "" {
		t, link = target{}, root
	}
	switch {
	case t.root != nil && link == "": // one a guest made, or the data volume's
		var err error
		if link, err = t.readlink(); err != nil {
			return hostErrno(err)
		}
		// A link is read by who its own mode lets read it (chmod -h), as measured; it is
		// followed whatever its mode.
		if len(p.m.said) != 0 {
			if _, info, errno := p.describePath("readlink", path, false); errno == 0 && !p.permits(info, 4) {
				return -eACCES
			}
		}
	case !ok && link == "": // nothing is there, as measured of the system volume and of the root
		if _, _, errno := p.describePath("readlink", path, false); errno == 0 {
			return -eINVAL // something that is answered another way (/dev/tty), and is no link
		}
		return -eNOENT
	case link == "": // something that is no link
		return -eINVAL
	}
	n := min(uint64(len(link)), size)
	p.write(buf, []byte(link)[:n])
	return int64(n)
}

func sysReadlink(p *Process, a []uint64) int64 { return p.doReadlink(p.cstr(a[0]), a[1], a[2]) }
func sysReadlinkat(p *Process, a []uint64) int64 {
	return p.atPath(a[0], a[1], func(path string) int64 { return p.doReadlink(path, a[2], a[3]) })
}

// openSymlink handles open(..., O_SYMLINK) when path itself names a symbolic link (on either
// the system volume or under the home/mounts), returning matched=false if path is not a symlink.
func (p *Process) openSymlink(path string, flags uint64) (*symlinkFD, int64, bool) {
	const createExcl, wantDir = 0xA00, 0x100000 // O_CREAT|O_EXCL, O_DIRECTORY
	var sf *symlinkFD
	switch {
	case p.rootLink(path) != "":
		sf = &symlinkFD{fdBase: fdBase{path: pathpkg.Clean(path)}, target: p.rootLink(path), inode: p.systemFile(p.absoluteLink(path)).LinkInode, system: true}
	default:
		if to, ok := standardLink(path); ok {
			sf = &symlinkFD{fdBase: fdBase{path: p.absolute(path)}, target: to}
			break
		}
		t, ok := p.resolveMeta(path)
		if !ok {
			return nil, 0, false
		}
		switch {
		case t.link != "":
			sf = &symlinkFD{fdBase: fdBase{path: p.absolute(path)}, target: t.link, inode: t.linkInode, system: true}
		case t.root != nil:
			var st syscall.Stat_t
			if t.statRaw(false, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFLNK {
				return nil, 0, false
			}
			to, err := t.readlink()
			if err != nil {
				return nil, hostErrno(err), true
			}
			sf = &symlinkFD{fdBase: fdBase{path: t.path}, target: to, root: t.root, rel: t.rel, lockID: hostFileOf(&st)}
		default:
			return nil, 0, false
		}
	}
	if flags&createExcl == createExcl {
		return nil, -eEXIST, true
	}
	if flags&wantDir != 0 {
		return nil, -eNOTDIR, true
	}
	sf.flags = uint32(flags) & 3
	return sf, 0, true
}

// sysFreadlink is freadlink(fd, buf, bufsize) (syscall 551), as in XNU bsd/vfs/vfs_syscalls.c
// and measured on macOS 27.2.1: EBADF on bad fd, EINVAL on non-symlink fd (regular/dir/pipe),
// 0 when bufsize == 0 (even with NULL buf), EFAULT on bad buf with bufsize > 0, and truncates
// without NUL termination when bufsize < len(target).
func sysFreadlink(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	sf, ok := f.(*symlinkFD)
	if !ok {
		return -eINVAL
	}
	size := a[2]
	if size == 0 {
		return 0
	}
	n := min(uint64(len(sf.target)), size)
	if !p.writes(a[1], []byte(sf.target)[:n]) {
		return -eFAULT
	}
	return int64(n)
}

// list reads the names in an open directory, once: directories under the home or a mount, and
// allowed directories on the build's system volume.
func (p *Process) list(f fd) (*dirCursor, int64) {
	dl, ok := f.(dirLister)
	if !ok {
		return nil, -eNOTDIR
	}
	if errno := dl.listDir(p); errno != 0 {
		return nil, errno
	}
	return dl.dir(), 0
}

// dirNames reads the names in a directory target, and says whether it is one that can be listed.
// kinds is what the host's listing has by each name of a host directory that may not be
// searched; listed is the same of one that may (see dirCursor).
func (p *Process) dirNames(t target) (names []string, kinds, listed map[string]listedEntry, ok bool) {
	switch {
	case t.mt.hasOverlay():
		names, kinds, err := t.mt.readDir(t.rel, p.m.said)
		return names, kinds, nil, err == nil
	case t.root != nil:
		names, listed, searched, err := readDirInRoot(t.root, t.rel, p.m.said)
		if !searched {
			return names, listed, nil, err == nil
		}
		return names, nil, listed, err == nil
	case t.kind == dirFD:
		if t.readDir == nil {
			return nil, nil, nil, true
		}
		names, err := away(p.m.clock, t.readDir)
		if err != nil {
			readFails(eIO, "readdir %s: %v", t.path, err)
		}
		return names, nil, nil, true
	}
	return nil, nil, nil, false
}

// sysGetdirentries64 lists a directory under the home, a mount, or an allowed system directory.
// A buffer of 1024 bytes or more ends in flags, where 1 says the listing is complete.
func sysGetdirentries64(p *Process, a []uint64) int64 { return p.getdirentries(a, false) }

// getdirentries is getdirentries64, and the getdirentries before it (old), whose entries have
// the file's number in 32 bits and no place in the directory, and which says where the
// directory was read from before it read. As measured on macOS 27.2.1: a file or a device that
// is no directory is EINVAL and what is no file at all (a pipe) ENOTSUP; from the start, a
// buffer the first entry does not fit in is EINVAL (see below).
func (p *Process) getdirentries(a []uint64, old bool) int64 {
	f := p.fds[a[0]]
	if errno := readableDirectory(f, -eINVAL); errno != 0 {
		return errno
	}
	dir, errno := p.list(f)
	if errno == -eNOTDIR {
		return -eINVAL
	}
	if errno != 0 {
		return errno
	}
	b := f.base()
	size, from := a[2], b.pos
	if size >= 1024 && !old {
		size -= 4
	}
	// XNU limits the directory data itself, leaving the trailer at the
	// caller's original buffer end. APFS reserves 24 bytes before counting
	// the name for record sizing, though d_name starts at 21 (dirrecords.c).
	size = min(size, 128<<20)
	apfs := !under(b.path, "/dev")
	next := from
	var out []byte
	for ; next < int64(len(dir.names)); next++ {
		name := dir.names[next]
		header, alignment := 21, uint64(8)
		if old {
			header, alignment = 8, 4
		} else if apfs {
			header = 24
		}
		entry := make([]byte, align(uint64(header+len(name)+1), alignment))
		// APFS returns both dot entries together. Later a short buffer
		// leaves the next entry for a subsequent read.
		if next == 0 && (old && size < 24 || !old && apfs && size < 64 || uint64(len(entry)) > size) {
			return -eINVAL
		}
		if uint64(len(out)+len(entry)) > size {
			break
		}
		kind := byte(syscall.DT_DIR)
		child := pathpkg.Join(b.path, name)
		ino := p.listedInode(child, dir.entries[name].Ino)
		known := dir.entries[name].Ino != 0
		if next < 2 && apfs {
			// The dot entries name the opened directory and its guest
			// parent. Never walk ".." on the host across a mount root.
			var st syscall.Stat_t
			if hf, ok := f.(*hostFileFD); ok && next == 0 {
				if syscall.Fstat(hf.host, &st) == nil {
					ino = p.listedInode(child, st.Ino)
				}
			} else if df, ok := f.(*dirFile); ok && next == 0 {
				ino = p.imageInode(child, df.inode)
			} else if next == 1 {
				if t, ok := p.resolveMeta(child); ok {
					if t.root == nil {
						ino = p.imageInode(child, t.inode)
					} else if t.statRaw(false, &st) == nil {
						ino = p.listedInode(child, st.Ino)
					}
				}
			}
		} else if b.path == devFDs {
			kind = 0 // of no kind that is said (DT_UNKNOWN), as measured
		} else if covered := p.covered(child); covered != nil {
			// Not known, so that it is not taken as the file of that path for fsgetpath:
			// that is what covers it.
			ino, known = covered.ObjectID, false
		} else if rootLinks[child] != "" {
			// resolveMeta would follow /etc, /tmp and /var.
			kind = syscall.DT_LNK
			known = true
			ino = p.imageInode(child, p.systemFile(child).LinkInode)
		} else if _, link := standardLink(child); link {
			kind = syscall.DT_LNK
		} else if next >= 2 && pathpkg.Clean(b.path) == "/dev" && name == "fd" {
			kind = 0 // as measured
		} else if next >= 2 && pathpkg.Clean(b.path) == "/dev" {
			kind = syscall.DT_CHR
			if n := p.diskNodeNamed(child); n != nil && n.Block {
				kind = syscall.DT_BLK
			}
		} else if next >= 2 && p.terminalNamed(child) != nil {
			kind = syscall.DT_CHR
		} else if listed, ok := dir.entries[name]; ok {
			// The directory can be read without permission to look up its children.
			kind = listed.Kind
		} else if next >= 2 {
			t, ok := p.inListed(dir, child, name)
			listed, fast := dir.listedKind(p, name)
			fast = fast && ok
			if fast && !dirCheck {
				kind, ino, known = listed.Kind, p.listedInode(child, listed.Ino), true
			} else {
				if !ok {
					t, ok = p.resolveMeta(child)
				}
				if ok {
					if t.root == nil {
						known = true
						ino = p.imageInode(child, t.inode)
					}
					switch {
					case t.link != "" && t.linkInode != nil:
						kind = syscall.DT_LNK
						known = true
						ino = p.imageInode(child, t.linkInode)
					case t.root != nil:
						var st syscall.Stat_t
						if t.statRaw(false, &st) == nil {
							known = true
							ino = p.listedInode(child, st.Ino)
							kind = byte(st.Mode >> 12) // DT_* are the file type bits of a mode
							if p.m.fifos[hostFileOf(&st)] {
								kind = syscall.DT_FIFO
							}
							if p.m.sockets[hostFileOf(&st)] != nil {
								kind = syscall.DT_SOCK
							}
						}
					case t.kind == cacheFD || t.kind == dataFD:
						kind = byte(syscall.DT_REG)
					}
				}
				if fast && known && (kind != listed.Kind || ino != p.listedInode(child, listed.Ino)) { // of a name still there
					stopf("IPSWRUN_DIRCHECK: %s is of kind %d and number %d by its directory's host listing, and of kind %d and number %d looked at", child, listed.Kind, p.listedInode(child, listed.Ino), kind, ino)
				}
			}
		}
		if ino == 0 || !apfs {
			ino = crcInode(child) | 1
		} else if known && next >= 2 {
			// Reading a directory reveals names without selecting a new
			// preferred hard link for fsgetpath (dirbyid.c).
			id := fileID{volumeOf(child).dev, ino}
			preferred := p.m.seen[id]
			p.m.saw(id, child)
			if preferred != "" {
				p.m.seen[id] = preferred
			}
		}
		if old {
			le.PutUint32(entry[0:], uint32(ino))
			le.PutUint16(entry[4:], uint16(len(entry)))
			entry[6], entry[7] = kind, byte(len(name))
			copy(entry[8:], name)
		} else {
			le.PutUint64(entry[0:], ino)
			le.PutUint64(entry[8:], uint64(next+1))
			le.PutUint16(entry[16:], uint16(len(entry)))
			le.PutUint16(entry[18:], uint16(len(name)))
			entry[20] = kind
			copy(entry[21:], name)
		}
		out = append(out, entry...)
	}
	// A bad data buffer leaves the position alone. A bad base pointer
	// fails after the directory has advanced (dirrecords.c).
	p.write(a[1], out)
	b.pos = next
	// limit(diverge): getdirentries and getdirentries64 use entry indices for positions instead of APFS cookies.
	// Both copy out the starting position before the optional EOF trailer.
	p.write(a[3], le64(uint64(from)))
	if !old && a[2] >= 1024 {
		p.write(a[1]+a[2]-4, le32(uint32(truth(b.pos == int64(len(dir.names))))))
	}
	return int64(len(out))
}

// inListed is what a name in a directory that was listed under the home or a mount is, found
// from the directory as it was found when listed: what resolveMeta finds of it, without every
// directory on the way being looked at again for each name, which is most of the time a large
// directory takes to list. A name that resolveMeta would find elsewhere (another mount at or
// under it, a file answered here, one that may not be reached) is not found here.
func (p *Process) inListed(dir *dirCursor, child, name string) (target, bool) {
	at := dir.at
	if at.mt == nil || p.refusals[child] != 0 || p.blockedAt(child) || p.mergedPath(child) != child {
		return target{}, false // the last: a firmlink's place on the data volume, which is its own mount's
	}
	switch {
	case child == GuestExe, child == p.path, child == guestDyld, child == passwdFile, child == masterPasswdFile, strings.HasPrefix(child, GuestHooks):
		return target{}, false
	}
	if _, ok := p.cachePaths[child]; ok {
		return target{}, false
	}
	for i := range p.mounts { // the first mount resolveMeta would take it to
		if m := &p.mounts[i]; under(child, m.guest) || under(m.guest, child) {
			if m != at.mt || !under(child, m.guest) || m.isPreboot() && under(child, preboot+"/Cryptexes") {
				return target{}, false
			}
			break
		}
	}
	return target{kind: hostFD, root: at.root, mt: at.mt, rel: pathpkg.Join(at.rel, name), dataOn: at.dataOn, path: child}, true
}

// duplicateFD creates one more descriptor for f, sharing the underlying open file.
func duplicateFD(f fd) (fd, error) {
	switch ff := f.(type) {
	case *hostFileFD:
		d, err := ff.hostDup()
		if err != nil {
			return nil, err
		}
		return d, nil
	case *stdioFile:
		ff.retain()
		return &stdioFile{fdBase: fdBase{path: ff.path, state: ff.status()}, host: ff.host, stdin: ff.stdin}, nil
	}
	f.retain()
	return f, nil
}

// Confinement belongs to the open file. A duplicate can clear both
// descriptor flags and still cannot cross fork, exec or IPC (confined.c).
func fdConfined(f fd) bool {
	_, queue := f.(*userKqueue)
	return queue || f.base().state != nil && f.base().state.confinedPID != 0
}

// inheritFD returns the descriptor for a child process (or exec), with keep=false if omitted.
func inheritFD(f fd, forExec bool) (fd, bool, error) {
	if fdConfined(f) {
		return nil, false, nil
	}
	switch ff := f.(type) {
	case *necpSession, *necpClientFD:
		if !forExec {
			return nil, false, nil
		}
	case *hostFileFD:
		d, err := ff.hostDup()
		if err != nil {
			return nil, false, err
		}
		return d, true, nil
	}
	f.retain()
	return f, true, nil
}

// dupFD duplicates oldfd to target (if exact) or to the lowest unused number >= minFD.
func (p *Process) dupFD(oldfd, minFD uint64, exact bool) int64 {
	f := p.fds[oldfd]
	if f == nil {
		return -eBADF
	}
	if exact && minFD >= p.fdLimit() {
		return -eBADF
	}
	if exact && oldfd == minFD {
		return int64(minFD)
	}
	n := minFD
	if !exact {
		if n = p.allocFD(minFD); n >= p.fdLimit() {
			return -eMFILE
		}
	}
	dup, err := duplicateFD(f)
	if err != nil {
		return hostErrno(err)
	}
	if exact {
		p.closeFD(n) // if open
	}
	p.fds[n] = dup
	p.holds(n)
	delete(p.cloexec, n) // a duplicate is the child's too, whatever the original is
	delete(p.clofork, n)
	return int64(n)
}

func sysFcntl(p *Process, a []uint64) int64 {
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	cmd, arg := uint64(int64(int32(a[1]))), a[2]
	if r, ok := f.fcntlSpecial(p, cmd, arg); ok {
		return r
	}
	switch cmd {
	case 52: // F_PATHPKG_CHECK
		return p.pathPackageCheck(f, arg)
	case 58: // F_CHECK_OPENEVT
		return p.checkOpenEvt(f, arg, a)
	case 50, 102: // F_GETPATH, F_GETPATH_NOFIRMLINK (tests/kernel/files/nofirmlink.c)
		// limit(unmeasured): F_GETPATH_NOFIRMLINK on an iPhone, which has no firmlinks, gives what F_GETPATH does; that is from the source.
		path, errno := p.vnodePath(f)
		if errno != 0 {
			return errno
		}
		if cmd == 102 {
			path = p.unmergedPath(path)
		}
		if len(path) >= 1024 { // MAXPATHLEN, with the NUL
			return -eNOSPC
		}
		p.write(arg, str(path))
	case 0, 67: // F_DUPFD, F_DUPFD_CLOEXEC
		// fcntl validates the requested minimum first. dup goes straight
		// to fdalloc and gets EMFILE even when the limit is zero.
		minFD := uint64(int64(int32(arg)))
		if minFD >= p.fdLimit() {
			return -eINVAL
		}
		n := p.dupFD(a[0], minFD, false)
		if n >= 0 && cmd == 67 {
			p.cloexec[uint64(n)] = true
		}
		return n
	case 1: // F_GETFD: close-on-exec is 1 and close-on-fork 2, as measured
		return int64(truth(p.cloexec[a[0]])) + 2*int64(truth(p.clofork[a[0]]))
	case 2: // F_SETFD
		if arg&fdCloexec != 0 {
			p.cloexec[a[0]] = true
		} else {
			delete(p.cloexec, a[0])
		}
		p.noFork(a[0], arg&2 != 0)
		return 0
	case 3: // F_GETFL
		return fdFileFlags(f)
	case 4: // F_SETFL
		return p.setFileFlags(f, arg)
	case 83, 97: // F_ADDFILESIGS_FOR_DYLD_SIM, F_ADDFILESIGS_RETURN
		return p.addFileSigs(f, cmd, arg, a)
	case 105: // F_GETSIGSINFO: files of the build are platform binaries, the guest's own are not
		_, isHost := f.(*hostFileFD)
		p.write(arg+12, le32(uint32(truth(!isHost))))
	case 92, 7: // F_OFD_GETLK, F_GETLK
		return p.getRange(f, arg, cmd == 7, a)
	case 90, 91, 8, 9: // F_OFD_SETLK, F_OFD_SETLKW, F_SETLK, F_SETLKW
		return p.setRange(f, arg, cmd == 91 || cmd == 9, cmd == 8 || cmd == 9, a)
	case 99: // F_PUNCHHOLE
		return p.punchHole(f, arg, a)
	case 42: // F_PREALLOCATE
		return p.preallocate(f, arg, a)
	case 53, 54: // F_FREEZE_FS, F_THAW_FS
		return p.freezeFS(f, cmd, a)
	case 45, 48, 51, 62, 85, 112: // read-ahead, caching and sync controls
		return p.fcntlCaching(f, cmd, arg, a)
	case 44: // F_RDADVISE
		return p.readAdvise(f, arg, a)
	case 10, 93: // F_SETLKWTIMEOUT, F_OFD_SETLKWTIMEOUT
		return p.setRangeTimed(f, arg, cmd == 10, a)
	case 63: // F_GETPROTECTIONCLASS
		return p.getClass(f, a)
	case 64: // F_SETPROTECTIONCLASS
		return p.setClass(f, uint64(uint32(arg)), a)
	case 76: // F_SINGLE_WRITER
		return p.singleWriter(f, uint64(int64(int32(arg))), a)
	case 68, 95, 96, 98, 101:
		return p.fcntlMeasured(f, cmd, arg, a)
	case 84: // F_RECYCLE: not permitted, whatever is open and whatever is asked, as measured as a user and as root
		if p.hasEntitlementAny("com.apple.private.vfs.dataless-manipulation", "com.apple.private.vfs.dataless-resolver") {
			// by the source it is done for a program that may handle dataless files and ages its files rapidly
			p.unimplemented("fcntl request 84 by a program that may handle dataless files", a)
		}
		return -ePERM
	default:
		p.unimplemented(fmt.Sprintf("fcntl request %d", cmd), a)
		return -eINVAL
	}
	return 0
}

// Cache controls are shared across duplicates. Clearing either form of
// F_NOCACHE clears both bits, as measured in cacheflags.c and in XNU.
func (p *Process) fcntlCaching(f fd, cmd, arg uint64, a []uint64) int64 {
	v, errno := vnodeForControl(f)
	if errno != 0 {
		return errno
	}
	if cmd == 112 && v.kind != syscall.S_IFREG {
		return -eBADF
	}
	on := int32(arg) != 0
	sync := cmd == 51 || cmd == 85
	if sync {
		switch v.kind {
		case syscall.S_IFLNK:
			link, ok := f.(*symlinkFD)
			if !ok || link.root == nil {
				p.unimplemented("syncing a symlink without a backing directory", a)
				return -eNOSYS
			}
			err, ok := hostSyncLink(link, cmd)
			if !ok {
				p.unimplemented("syncing a symlink whose original vnode cannot be opened", a)
				return -eNOSYS
			}
			if err != nil {
				return hostErrno(err)
			}
			return 0
		case syscall.S_IFIFO, syscall.S_IFCHR:
			return p.specialControl(f, v, a)
		}
	}
	if v.host >= 0 && (v.kind == syscall.S_IFREG || v.kind == syscall.S_IFDIR) {
		if _, inherited := f.(*stdioFile); inherited && !sync {
			// Altering this shared host description would also change the caller's cache policy.
			p.unimplemented("changing cache flags on an inherited host file", a)
			return -eNOSYS
		}
		if sync {
			p.m.synced(v.host)
		}
		if err := hostCacheControl(v.host, cmd, on); err != nil {
			return hostErrno(err)
		}
		if sync {
			p.flushWrittenPages(v.host)
		}
	} else if sync {
		return f.fsync(p)
	}
	var flag uint32
	switch cmd {
	case 45: // F_RDAHEAD
		flag, on = flagNoAhead, !on
	case 48, 112: // F_NOCACHE, F_NOCACHE_EXT
		flag = flagNoCache
		if cmd == 112 || !on {
			flag |= flagNoCacheExt
		}
	case 62: // F_NODIRECT
		flag = flagNoDirect
	default:
		return 0 // host sync completed
	}
	var flags *uint32
	switch f.(type) {
	case *pipeFD, *ttyFD: // pipeFcntl reads the open flags directly
		flags = &f.base().flags
	default:
		flags = &f.base().status().flags
	}
	if on {
		*flags |= flag
	} else {
		*flags &^= flag
	}
	return 0
}

// vnodePath is the path of the file a descriptor is of, or EBADF of one that is of none (a pipe,
// a socket, a kqueue, shared memory, a semaphore), as measured (nofirmlink.c).
func (p *Process) vnodePath(f fd) (string, int64) {
	if path := f.base().path; path != "" {
		return path, 0
	}
	if _, errno := vnodeForControl(f); errno != 0 {
		return "", errno
	}
	switch f := f.(type) {
	case *pipeFD: // a named pipe, by the name it has now
		saved := p.pathWalk // finding that is no part of the call's own walk
		defer func() { p.pathWalk = saved }()
		if t, errno := p.fifoTarget(f.pipe); errno == 0 {
			return t.path, 0
		}
		return f.pipe.path, 0
	case *ttyFD:
		switch {
		case f.first:
			return ptmxDevice, 0
		case f.own:
			return ownTerminal, 0
		}
		return f.tty.name(), 0
	}
	// limit(diverge): what the run's own input and output are is of the host, with no path of the guest's: F_GETPATH says /dev/fd of a file or a device there.
	return devFDs, 0
}

// XNU checks DTYPE_VNODE before copying in a file control's argument.
// Inherited streams can be regular files, devices, or either sort of pipe.
type controlVnode struct {
	kind uint32
	host int
	size int64
}

func vnodeForControl(f fd) (controlVnode, int64) {
	v := controlVnode{host: -1}
	switch ff := f.(type) {
	case *pipeFD:
		if !ff.pipe.fifo {
			return v, -eBADF
		}
		v.kind = syscall.S_IFIFO
	case *symlinkFD:
		v.kind = syscall.S_IFLNK
	case *ttyFD, *fseDeviceFD:
		v.kind = syscall.S_IFCHR
	case *dirFile:
		v.kind = syscall.S_IFDIR
	case *dataFile, *cacheFile:
		v.kind, v.size = syscall.S_IFREG, f.size()
	case *hostFileFD:
		v.host = ff.host
	case *stdioFile:
		v.host = ff.host
	default:
		return v, -eBADF
	}
	if v.kind != 0 {
		return v, 0
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(v.host, &st); err != nil {
		return v, hostErrno(err)
	}
	v.kind, v.size = uint32(st.Mode)&syscall.S_IFMT, st.Size
	switch v.kind {
	case syscall.S_IFSOCK:
		return v, -eBADF
	case syscall.S_IFIFO:
		named, err := hostNamedFIFO(v.host, &st)
		if err != nil {
			return v, hostErrno(err)
		}
		if !named {
			return v, -eBADF
		}
	}
	return v, 0
}

func adviceVnode(f fd) bool {
	_, errno := vnodeForControl(f)
	return errno == 0
}

// The read hints and sync requests issue VNOP_IOCTL with zero file flags.
// In XNU fifo_ioctl that selects neither socket of a named pipe.
func (p *Process) specialControl(f fd, v controlVnode, a []uint64) int64 {
	switch v.kind {
	case syscall.S_IFIFO:
		return 0
	case syscall.S_IFDIR, syscall.S_IFLNK:
		return -eINVAL
	case syscall.S_IFCHR:
		switch ff := f.(type) {
		case *ttyFD:
			return -eNOTTY
		case *fseDeviceFD:
			// limit(unmeasured): Read hints and sync on /dev/fsevents follow XNU's fseventsioctl default.
			return -eINVAL
		case *stdioFile:
			switch ff.input() {
			case inputNothing:
				return -eNODEV
			case inputStream:
				return -eNOTTY
			}
		case *hostFileFD:
			if ff.device() {
				return -eNODEV
			}
		}
	}
	p.unimplemented(fmt.Sprintf("fcntl request %d on a special host device", a[1]), a)
	return -eNOSYS
}

// The range-backed reader populates the same cache used by subsequent
// reads. dataFile already holds all its bytes in memory.
// limit(diverge): Restore-image read hints warm at most one block synchronously. Darwin can schedule longer ranges asynchronously.
func (p *Process) warmImage(f *cacheFile, from, length int64) int64 {
	if from >= f.size() || length == 0 {
		return 0
	}
	start := from &^ (pageSize - 1)
	n := min(f.size()-start, blockSize, min(length, blockSize)+(from-start))
	_, err := away(p.m.clock, func() ([]byte, error) { return f.cache.Pread(start, n) })
	if err != nil {
		return -eIO
	}
	return 0
}

// readAdvise validates the Darwin range before asking the host to read ahead.
func (p *Process) readAdvise(f fd, arg uint64, a []uint64) int64 {
	v, errno := vnodeForControl(f)
	if errno != 0 {
		return errno
	}
	// XNU checks for a vnode before copying the argument, then validates
	// the range before asking the filesystem or device.
	advice := p.read(arg, 16)
	from, count := int64(le.Uint64(advice)), int32(le.Uint32(advice[8:]))
	if from < 0 || count < 0 {
		return -eINVAL
	}
	if v.kind != syscall.S_IFREG {
		return p.specialControl(f, v, a)
	}
	if from >= v.size {
		return -eFBIG
	}
	if v.host >= 0 {
		if err := hostReadAdvice(v.host, advice); err != nil {
			return hostErrno(err)
		}
	}
	if image, ok := f.(*cacheFile); ok {
		return p.warmImage(image, from, int64(count))
	}
	return 0
}

// XNU checks the position before calling VNOP_ALLOCATE. Only once that
// call is reached is fst_bytesalloc copied back, even on failure. Reserving
// blocks does not extend the file or invoke RLIMIT_FSIZE (reserve.c).
func (p *Process) preallocate(f fd, arg uint64, a []uint64) int64 {
	// Check DTYPE_VNODE and FWRITE before touching the request. In particular,
	// a named FIFO has a vnode but an anonymous pipe does not (allocfd.c).
	v, errno := vnodeForControl(f)
	if errno != 0 {
		return errno
	}
	switch ff := f.(type) {
	case *pipeFD:
		if !ff.writes() {
			return -eBADF
		}
	case *ttyFD, *fseDeviceFD:
		// limit(unmeasured): F_PREALLOCATE on /dev/fsevents follows XNU's specfs default, measured on other character devices.
		if ff.base().flags&3 == 0 {
			return -eBADF
		}
	default:
		if v.kind == syscall.S_IFDIR || f.accessMode() == 0 {
			return -eBADF
		}
	}
	asked := p.read(arg, 32)
	mode, offset := le.Uint32(asked[4:]), int64(le.Uint64(asked[8:]))
	if !(mode == 3 && offset == 0 || mode == 4 && offset > 0) { // F_PEOFPOSMODE, F_VOLPOSMODE
		return -eINVAL
	}
	clear(asked[24:])
	var err error
	switch v.kind {
	case syscall.S_IFLNK:
		err = syscall.EPERM
	case syscall.S_IFCHR, syscall.S_IFIFO:
		err = syscall.ENOTSUP
	case syscall.S_IFREG:
		if _, ok := f.(*stdioFile); ok {
			p.unimplemented("F_PREALLOCATE on a writable host standard file", a)
			return -eNOSYS
		}
		err = hostPreallocate(v.host, asked)
	default:
		p.unimplemented("F_PREALLOCATE on a special host file", a)
		return -eNOSYS
	}
	// XNU copies back the whole fstore_t. A failed copyout does not
	// supersede a failure of VNOP_ALLOCATE.
	if !p.writes(arg, asked) && err == nil {
		return -eFAULT
	}
	if err != nil {
		return hostErrno(err)
	}
	return 0
}

// fcntlMeasured answers the requests SQLite and dyld make of every file they open, as a Mac's
// kernel of macOS 27.2.1 was measured to answer a user's process (tests/kernel/locks/rangelocks.c). What
// was not measured, of a request or of a kind of descriptor, stops.
func (p *Process) fcntlMeasured(f fd, cmd, arg uint64, a []uint64) int64 {
	switch cmd {
	case 95: // F_SETCONFINED
		if int32(arg) == 0 {
			return -ePERM
		}
		if fdConfined(f) {
			return 0
		}
		if fdShared(f) {
			return -eAGAIN
		}
		if !p.clofork[a[0]] {
			return -eBADF
		}
		f.base().status().confinedPID = p.pid
		return 0
	case 96: // F_GETCONFINED
		return int64(truth(fdConfined(f)))
	case 98: // F_CHECK_LV
		v, errno := vnodeForControl(f)
		if errno != 0 {
			return errno
		}
		if !p.readableAll(arg, 24) {
			return -eFAULT
		}
		if v.kind == syscall.S_IFCHR && f.base().path != "/dev/null" {
			p.unimplemented("F_CHECK_LV on a character device other than /dev/null", a)
			return -eNOSYS
		}
		if _, ok := f.(*stdioFile); ok && v.kind == syscall.S_IFREG {
			return p.checkLibrary(&hostFileFD{host: v.host}, arg)
		}
		return p.checkLibrary(f, arg)
	case 68: // F_SETSTATICCONTENT
		// That what is written to a file will mostly stay as it is, which the storage may use.
		// As measured (macOS 27.2.1, VirtualMac2,1), of a user and of root: of a file or a
		// directory of the data volume or the home it is 0, whatever the descriptor was opened
		// for and whatever is said, if the caller may write the file by its mode now (root
		// always), and EBADF if not; of the system volume's EBADF, of root too; of a pipe and of
		// no descriptor EBADF; of /dev/null ENODEV. Nothing a program can see changes.
		switch kind, info := p.ctlOf(f); kind {
		case ctlNoFile, ctlSystem:
			return -eBADF
		case ctlOwn:
			if !p.permits(info, 2) {
				return -eBADF
			}
			return 0
		case ctlDevice:
			if f.base().path == "/dev/null" {
				return -eNODEV
			}
		}
		p.unimplemented("F_SETSTATICCONTENT of what was not measured: "+f.base().path, a)
		return -eNOSYS
	case 101: // F_SPECULATIVE_READ
		v, errno := vnodeForControl(f)
		if errno != 0 {
			return errno
		}
		hint := p.read(arg, 24)
		from, length := int64(le.Uint64(hint[8:])), int64(le.Uint64(hint[16:]))
		if from < 0 || length < 0 {
			return -eINVAL
		}
		if from+length < 0 {
			return -eOVERFLOW
		}
		if v.kind != syscall.S_IFREG {
			return p.specialControl(f, v, a)
		}
		if v.host >= 0 {
			if err := hostSpeculativeRead(v.host, hint); err != nil {
				return hostErrno(err)
			}
		} else if image, ok := f.(*cacheFile); ok {
			return p.warmImage(image, from, length)
		}
		return 0 // dataFile already holds its bytes in memory
	}
	p.unimplemented(fmt.Sprintf("fcntl request %d", cmd), a)
	return -eINVAL
}

func sysDup(p *Process, a []uint64) int64  { return p.dupFD(a[0], 0, false) }
func sysDup2(p *Process, a []uint64) int64 { return p.dupFD(a[0], a[1], true) }

// sysDup3 is dup3(oldfd, newfd, flags) (syscall 149, macOS/iOS 27+), as measured on macOS 27.2.1:
// accepts O_CLOEXEC (0x01000000) and O_CLOFORK (0x08000000), rejects any other flag or
// oldfd == newfd with EINVAL, and bad oldfd/newfd with EBADF.
func sysDup3(p *Process, a []uint64) int64 {
	oldfd, newfd, flags := a[0], a[1], uint32(a[2])
	if flags&^(oCloexec|oClofork) != 0 {
		return -eINVAL
	}
	if p.fds[oldfd] == nil || int64(newfd) < 0 || newfd >= p.fdLimit() {
		return -eBADF
	}
	if oldfd == newfd {
		return -eINVAL
	}
	r := p.dupFD(oldfd, newfd, true)
	if r < 0 {
		return r
	}
	if flags&oCloexec != 0 {
		p.cloexec[uint64(r)] = true
	}
	if flags&oClofork != 0 {
		p.noFork(uint64(r), true)
	}
	return r
}

// volume is a mounted file system. There are two, as on a real system, because callers that list
// the mounts (CarbonCore) insist that each has its own device id.
type volume struct {
	dev           uint32 // what stat says of its files
	mount, device string
	name          string // as a newly installed Mac calls it
	uuid          string // 16 bytes that are this machine's own for it, and no other volume's
	// What statfs says besides: the volume's own id, and how a Mac has it mounted (measured on
	// macOS 27.2.1; not known for iOS, and left out there).
	fsid, flags uint32
	// Its extended mount flags, which say of a Mac's data volume that it is the root's
	// (MNT_EXT_ROOT_DATA_VOL), and what it can do (VOL_CAP_FMT_*, VOL_CAP_INT_*): the system
	// volume is sealed and takes no snapshots, it and the data volume are a group, and the rest
	// is every APFS volume's (measured on macOS 27.2).
	ext  uint32
	caps [2]uint32
}

const (
	preboot    = "/System/Volumes/Preboot"
	dataMount  = "/System/Volumes/Data"
	systemFSID = deviceID + 2 // the system volume's own id, to statfs
)

// volumes are the mounts, the root last. A Mac's system volume and its data volume are one
// device to stat and getattrlist, which is the data volume's, and two volumes to statfs: the
// system's has an id of its own there, and either id finds a file of either (fsgetpath).
var (
	volumes = []volume{
		{dev: deviceID + 1, mount: preboot, device: "/dev/disk1s2", name: "Preboot", uuid: "ipswrun preboot\x00", fsid: deviceID + 1, flags: 0x4909000, caps: [2]uint32{0x009b6edf, 0x01af6fc7}},
		{dev: deviceID, mount: "/", device: "/dev/disk1", name: "Macintosh HD", uuid: "ipswrun volume \x00", fsid: systemFSID, flags: 0x4480d001, caps: [2]uint32{0x039b6edf, 0x01ad6fc7}},
	}
	// dataFiles is the volume the home and the paths of the data volume are on.
	dataFiles = volume{dev: deviceID, mount: dataMount, device: "/dev/disk1s1", name: "Data", uuid: "ipswrun data   \x00", fsid: deviceID, flags: 0x4909080, ext: 1, caps: [2]uint32{0x019b6edf, 0x01af6fc7}}
)

// volumeOf is the volume a canonical guest path is on, by where it is.
func volumeOf(path string) volume {
	for _, v := range volumes {
		if under(path, v.mount) {
			return v
		}
	}
	return volumes[len(volumes)-1]
}

// volumeAt is the volume statfs and the volume's attributes name for a path: on a Mac the data
// volume for the home and the paths of the data volume, and otherwise where it is. How an
// iPhone has its volumes mounted is not known: there it is where the path is, with no flags.
func (p *Process) volumeAt(path string) volume {
	return p.mountedVolume(p.pathVolume(path))
}

// mountedVolume applies only the machine's own attachment. The global
// volume templates are shared by runs of different releases.
func (p *Process) mountedVolume(v volume) volume {
	v = p.attachedVolume(v)
	if name, renamed := p.machineVolumeName(v.mount); renamed {
		v.name = name
	}
	return v
}

func (p *Process) machineVolumeName(mount string) (string, bool) {
	if p.m == nil {
		return "", false
	}
	name, ok := p.m.volumeNames[mount]
	return name, ok
}

func (p *Process) attachedVolume(v volume) volume {
	if p.m == nil || p.m.restoreRoot == nil {
		return v
	}
	switch v.mount {
	case "/":
		v.device, v.name, v.uuid = p.m.restoreRoot.device, p.m.restoreRoot.name, p.m.restoreRoot.uuid
	case dataMount, preboot:
		added := p.m.restoreData
		if v.mount == preboot {
			added = p.m.restorePreboot
		}
		if added == nil {
			// limit(unmeasured): XNU leaves f_mntfromname empty without a device path unless the filesystem sets one. Without an identity no Data or Preboot volume is added to the restore system disk, and they have no media. This case was not measured on APFS.
			v.device = ""
			break
		}
		v.device, v.uuid = added.device, added.uuid
	}
	return v
}

func (p *Process) pathVolume(path string) volume {
	if p.cache.Platform.Embedded() {
		v := volumeOf(path)
		v.flags, v.ext, v.caps = 0, 0, [2]uint32{}
		return v
	}
	if under(path, dataMount) { // where a Mac has its data volume mounted
		return dataFiles
	}
	for _, m := range p.mounts {
		switch {
		case !under(path, m.guest):
		case m.isPreboot():
			return volumeOf(path)
		case m.dataOn != 0:
			return dataFiles
		default: // a mount of the run's own, which is no volume of a Mac's: the root's, and how it is mounted not said
			v := volumeOf(path)
			v.flags = 0
			return v
		}
	}
	return volumeOf(path)
}

// statfsAt is the struct statfs of the volume a canonical path is on.
func (p *Process) statfsAt(path string) []byte {
	if under(path, "/dev") {
		return p.devfsStatfs()
	}
	return p.mountStatfs(p.volumeAt(path))
}

const statfsSize = 2168

const fsTypeDevfs = 19

func (v volume) fsType() uint32 {
	if v.mount == "/dev" {
		return fsTypeDevfs
	}
	return fsTypeAPFS
}

// mountStatfs is the struct statfs of a volume.
func (p *Process) mountStatfs(v volume) []byte {
	if v.fsType() == fsTypeDevfs {
		return p.devfsStatfs()
	}
	b := make([]byte, statfsSize)
	le.PutUint32(b[0:], volumeBlockSize)  // f_bsize
	le.PutUint32(b[4:], 1<<20)            // f_iosize
	le.PutUint64(b[8:], volumeBlocks)     // f_blocks
	le.PutUint64(b[16:], volumeFree)      // f_bfree
	le.PutUint64(b[24:], volumeFree)      // f_bavail
	le.PutUint64(b[32:], volumeObjects)   // f_files
	le.PutUint64(b[40:], volumeObjects/2) // f_ffree
	le.PutUint32(b[48:], v.fsid)
	le.PutUint32(b[52:], fsTypeAPFS)
	le.PutUint32(b[60:], fsTypeAPFS) // f_type: the number the kernel also makes the second half of the id of
	le.PutUint32(b[64:], v.flags)    // f_flags
	if !p.cache.Platform.Embedded() {
		// limit(unmeasured): f_fssubtype is 1 on every APFS volume of a Mac (macOS 27.2.1); an iPhone's was not measured and is left 0.
		le.PutUint32(b[68:], 1)
	}
	copy(b[72:], "apfs")
	copy(b[88:], v.mount)
	copy(b[1112:], v.device)
	le.PutUint32(b[2136:], v.ext) // f_flags_ext
	return b
}

// sysGetfsstat64 lists whole records, or counts all mounts for a null buffer.
func sysGetfsstat64(p *Process, a []uint64) int64 {
	list := p.mounted()
	if a[0] == 0 {
		return int64(len(list))
	}
	n := min(uint64(len(list)), a[1]/statfsSize)
	for i := range n {
		p.write(a[0]+i*statfsSize, p.mountStatfs(list[i]))
	}
	return int64(n)
}

// mounted are the volumes getfsstat lists.
func (p *Process) mounted() []volume {
	if p.cache.Platform.Embedded() {
		return []volume{p.volumeAt("/")}
	}
	// On macOS devfs follows the root in both ABIs (devmount.c).
	return []volume{p.mountedVolume(volumeOf("/")), {mount: "/dev"}, p.mountedVolume(volumeOf(preboot)), p.mountedVolume(dataFiles)}
}

const devfsID = deviceID + 3

func devfsChar(path string, mode uint16, owner Owner, rdev uint32) fileInfo {
	return fileInfo{dev: devfsID, rdev: rdev, ino: crcInode(path) | 1, mode: syscall.S_IFCHR | mode, owner: &owner}
}

// Devices implemented in the guest, without a host file to stat.
func (p *Process) devfsDevice(path string) (fileInfo, bool) {
	switch path {
	case ptmxDevice:
		return ptmxInfo(p.nextTerminal()), true
	case ownTerminal:
		return ownTerminalInfo(), true
	case fseventsDevice:
		return fseventsInfo(), !p.cache.Platform.Embedded()
	}
	if term := p.terminalNamed(path); term != nil {
		return terminalInfo(term), true
	}
	if n := p.diskNodeNamed(path); n != nil {
		return diskNodeInfo(n), true
	}
	if n := p.bpfNamed(path); n >= 0 {
		return bpfInfo(p.absolute(path), n), true
	}
	return fileInfo{}, false
}

// devfsStatfs returns the struct statfs for /dev and /dev/fd/*, as measured on macOS 27.2.1.
func (p *Process) devfsStatfs() []byte {
	const devfsFlags = 0x4101000 // MNT_LOCAL | MNT_DONTBROWSE | MNT_MULTILABEL | ...
	b := make([]byte, statfsSize)
	le.PutUint32(b[0:], 512) // f_bsize
	le.PutUint32(b[4:], 512) // f_iosize
	// XNU devfs_vfsops.c counts the backing tree and the mounted
	// copy, including their roots. /dev/fd entries are virtual.
	// Each node has one dirent here. On arm64 a devnode is 216
	// bytes and a devdirent 80, matching 37 blocks per 32 PTYs.
	// limit(unmeasured): devfs object sizes follow arm64 XNU. The PTY allocation delta was measured on macOS 27.2.1 only.
	names := p.deviceNames()
	nodes := 2 * uint64(1+len(names))
	space := uint64(16) // one struct devfsmount
	for _, name := range names {
		if target, ok := standardLink("/dev/" + name); ok {
			space += 2 * uint64(len(target)+1)
		}
	}
	le.PutUint64(b[8:], (space+nodes*(216+80))/512)
	le.PutUint64(b[32:], nodes)
	le.PutUint32(b[48:], devfsID)
	le.PutUint32(b[52:], fsTypeDevfs)
	le.PutUint32(b[60:], fsTypeDevfs) // f_type
	le.PutUint32(b[64:], devfsFlags)
	copy(b[72:], "devfs")
	copy(b[88:], "/dev")
	copy(b[1112:], "devfs")
	return b
}

// statfsOf is the struct statfs of the volume a path's file is on.
func (p *Process) statfsOf(path string) ([]byte, int64) {
	if n, ok := p.descriptorAt(path); ok {
		if p.fds[n] == nil {
			return nil, -eBADF
		}
		return p.devfsStatfs(), 0
	}
	if _, ok := p.devfsDevice(p.absolute(path)); ok {
		if asDirectory(path) {
			return nil, -eNOTDIR
		}
		return p.devfsStatfs(), 0
	}
	t, ok := p.resolveMeta(path)
	if !ok {
		p.note("  ENOENT statfs %s", path)
		return nil, -eNOENT
	}
	if _, errno := p.statOf(path, true); errno == -eNOENT || errno == -eNOTDIR { // a file there is not is on no volume
		return nil, errno
	}
	// A link the path ends in is followed to its volume (/Applications/Safari.app, of the data
	// volume, leads to Preboot's App cryptex), as measured on macOS 27.3.
	if to, ok := p.followedMeta(t, true); ok {
		t = to
	}
	return p.statfsAt(t.path), 0
}

// fstatfsOf is the struct statfs of the volume a descriptor's file is on.
func (p *Process) fstatfsOf(n uint64) ([]byte, int64) {
	f := p.fds[n]
	if f == nil {
		return nil, -eBADF
	}
	if isNoFileFD(f) { // it is on no volume, as measured
		return nil, -eINVAL
	}
	if _, ok := f.(*ttyFD); ok {
		return p.devfsStatfs(), 0
	}
	return p.statfsAt(f.base().path), 0
}

func sysStatfs64(p *Process, a []uint64) int64 {
	b, errno := p.statfsOf(p.cstr(a[0]))
	return p.found(a[1], b, errno)
}

func sysFstatfs64(p *Process, a []uint64) int64 {
	b, errno := p.fstatfsOf(a[0])
	return p.found(a[1], b, errno)
}

// XNU's vn_pathconf handles the I/O recommendations and symlink
// limits itself. The rest depend on the mount and its VNOP_PATHCONF.
// Values measured on macOS 27.2.1 (tests/kernel/files/pathlimits.c).
// limit(unmeasured): APFS pathconf limits including case sensitivity, file size and xattr size use Mac values on iOS and earlier releases.
var (
	vnodeLimits = map[int32]int64{
		14: 0, 15: 1, 16: 1, 17: 1, 19: 0, 20: 4096, 21: 65536, 22: 4096, 23: 4096, 24: 255, 25: 0,
	}
	apfsLimits = map[int32]int64{
		1: 32767, 4: 255, 5: 1024, 6: 512, 7: 200112, 8: 200112, 10: 255, 11: 0, 12: 1, 13: 1, 18: 56, 26: 56, 27: 4096,
	}
	fifoLimits   = map[int32]int64{1: 32767, 6: 512, 7: 200112, 13: 1}
	deviceLimits = map[int32]int64{1: 32767, 2: 1024, 3: 1024, 6: 512, 7: 200112, 9: 255, 13: 0, 26: 31}
	devDirLimits = map[int32]int64{1: 32767, 4: 31, 5: 127, 7: 200112, 8: 0, 11: 1, 12: 1, 13: 0, 26: 31}
)

func vnodePathconf(name int32, limits map[int32]int64) int64 {
	if v, ok := vnodeLimits[name]; ok {
		return v
	}
	if v, ok := limits[name]; ok {
		return v
	}
	return -eINVAL
}

// XNU sys_fpathconf checks the descriptor before the selector. Anonymous
// pipes and sockets support only _PC_PIPE_BUF. A named pipe has a vnode.
func sysFpathconf(p *Process, a []uint64) int64 {
	name := int32(a[1])
	f := p.fds[a[0]]
	switch ff := f.(type) {
	case nil:
		return -eBADF
	case *pipeFD:
		if ff.pipe.fifo {
			return vnodePathconf(name, fifoLimits)
		}
	case *ttyFD, *fseDeviceFD:
		return vnodePathconf(name, deviceLimits)
	case *symlinkFD:
		return vnodePathconf(name, apfsLimits)
	case *stdioFile:
		info, errno := p.describeFD(f)
		if errno != 0 {
			return errno
		}
		switch info.mode & syscall.S_IFMT {
		case syscall.S_IFCHR:
			return vnodePathconf(name, deviceLimits)
		case syscall.S_IFIFO, syscall.S_IFSOCK:
			if name == 6 {
				return 512
			}
			return -eINVAL
		}
	}
	if fdKindOf(f) == specialFD {
		if isStreamFD(f) && name == 6 {
			return 512
		}
		return -eINVAL
	}
	if under(f.base().path, "/dev") {
		if f.isDirectory() {
			return vnodePathconf(name, devDirLimits)
		}
		return vnodePathconf(name, deviceLimits)
	}
	return vnodePathconf(name, apfsLimits)
}

func sysPathconf(p *Process, a []uint64) int64 {
	path, name := p.cstr(a[0]), int32(a[1])
	// /dev/fd/N names the device node, even for a pipe or a file.
	if n, ok := p.descriptorAt(path); ok {
		if p.fds[n] == nil {
			return -eBADF
		}
		return vnodePathconf(name, deviceLimits)
	}
	t, info, errno := p.describePath("pathconf", path, true)
	if errno != 0 {
		return errno
	}
	if under(t.path, "/dev") {
		if info.mode&syscall.S_IFMT == syscall.S_IFDIR {
			return vnodePathconf(name, devDirLimits)
		}
		return vnodePathconf(name, deviceLimits)
	}
	if info.mode&syscall.S_IFMT == syscall.S_IFIFO {
		return vnodePathconf(name, fifoLimits)
	}
	return vnodePathconf(name, apfsLimits)
}

// saw notes where a file of a number is, for fsgetpath: every file a guest has looked at, which
// is the machine's to know and so any process's to ask, as a Mac's kernel finds a file by its
// number for whoever asks (tests/kernel/proc/spawngroup.c). Startup IDs also have a process-local mapping (objectByID).
func (m *Machine) saw(id fileID, path string) {
	if id.ino == exeInode {
		return // a number each process has for its own executable, which is no other's to find
	}
	at := m.seenNames()
	if was, ok := at[path]; ok && was != id {
		m.unsaw(path, false)
	}
	m.seen[id] = path
	m.seeName(path, id)
}

// seenNames is every name a file the machine has seen was seen under, with the file's number: a
// file with several names (links) is found by the last it was seen under while that is there,
// and by another once it is not.
func (m *Machine) seenNames() map[string]fileID {
	if m.seen == nil {
		m.seen = map[fileID]string{}
	}
	if m.seenAt == nil {
		m.seenAt = make(map[string]fileID, len(m.seen))
		m.seenKids = map[string]map[string]bool{}
		for id, path := range m.seen {
			m.seeName(path, id)
		}
	}
	return m.seenAt
}

// seeName is a name a file was seen under (seenAt). The name, and each directory above it, is
// put in the directory it is in (seenKids), so that what is under a directory is found
// without looking at every name (seenUnder). A name that goes is left there, and passed over
// by seenUnder, until its directory is renamed.
func (m *Machine) seeName(name string, id fileID) {
	if m.seenAt == nil {
		m.seenNames()
	}
	m.seenAt[name] = id
	for cur := name; ; {
		dir := pathpkg.Dir(cur)
		if dir == cur {
			return
		}
		kids := m.seenKids[dir]
		if kids == nil {
			kids = map[string]bool{}
			m.seenKids[dir] = kids
		}
		if kids[cur] {
			return // and so is every directory above it
		}
		kids[cur] = true
		cur = dir
	}
}

// seenUnder is the names files were seen under that are name or under it, as directories.
func (m *Machine) seenUnder(name string) []string {
	at := m.seenNames()
	var found []string
	if _, ok := at[name]; ok {
		found = append(found, name)
	}
	stack := []string{name}
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for kid := range m.seenKids[dir] {
			if _, ok := at[kid]; ok {
				found = append(found, kid)
			}
			stack = append(stack, kid)
		}
	}
	return found
}

// unseeTree takes name and what is under it out of the directories it was put in (seeName).
func (m *Machine) unseeTree(name string) {
	delete(m.seenKids[pathpkg.Dir(name)], name)
	stack := []string{name}
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for kid := range m.seenKids[dir] {
			stack = append(stack, kid)
		}
		delete(m.seenKids, dir)
	}
}

// unsaw is a name's going, by its removal or by another file's taking it: the file is no
// longer found by its number under that name, as a Mac's kernel does not find a file that was
// removed (ENOENT, measured on macOS 27.2). One that has another name the machine saw it
// under is found by that, where last says there is none.
//
// limit(divergence): after unlink, file-ID lookup misses surviving hard links outside the known names.
func (m *Machine) unsaw(path string, last bool) {
	at := m.seenNames()
	id, ok := at[path]
	if !ok {
		return
	}
	delete(at, path)
	if m.seen[id] != path {
		return
	}
	delete(m.seen, id)
	if last {
		return
	}
	other := ""
	for name, of := range at {
		if of == id && (other == "" || name < other) {
			other = name
		}
	}
	if other != "" {
		m.seen[id] = other
	}
}

// renamed is a file's or a directory's change of name: it, and what is under a directory, are
// found by their numbers where they now are (measured on macOS 27.2).
func (m *Machine) renamed(from, to string) {
	at := m.seenNames()
	under := m.seenUnder(from)
	ids := make([]fileID, len(under))
	for i, name := range under {
		ids[i] = at[name]
		delete(at, name)
	}
	m.unseeTree(from)
	for i, name := range under {
		id, now := ids[i], to+name[len(from):]
		m.seeName(now, id)
		if m.seen[id] == name {
			m.seen[id] = now
		}
	}
}

// sysOpenbyidNp is openbyid_np(volume, number, flags): a file opened by the volume it is on
// and its number there, which is finding its path as fsgetpath does and opening that, as the
// kernel's source has it. It is for the system's own programs and those with an entitlement
// for it: another is refused (EPERM) whatever it names, as measured natively of a program made
// here. What is allowed was measured in a virtual machine with System Integrity Protection
// off, where every program is: the file is opened as its path would be, a number there is no
// file of is ENOENT, a volume there is none of ENOTSUP, and either that cannot be read EFAULT.
func sysOpenbyidNp(p *Process, a []uint64) int64 {
	if !p.mayOpenByID() {
		return -ePERM
	}
	path, errno := p.fileByID(a[0], a[1])
	if errno != 0 {
		return errno
	}
	return p.doOpen(path, a[2], 0)
}

// mayOpenByID is whether the program is one of the platform's or has the entitlement.
func (p *Process) mayOpenByID() bool {
	const adhoc = 0x2
	return p.platform || p.signed && p.signedFlags&adhoc == 0 && p.team == "" || p.hasEntitlementAny("com.apple.private.vfs.open-by-id")
}

// fileByID is the path of the file that a volume's id and a number, each read from the
// guest, name.
func (p *Process) fileByID(volumeAt, numberAt uint64) (string, int64) {
	id, number := le.Uint32(p.read(volumeAt, 8)), le.Uint64(p.read(numberAt, 8))
	// XNU openbyid_np uses FSOPT_ISREALFSID.
	return p.objectByID(id, number, true)
}

// objectByID mirrors vnode_getfromid. The APFS volume group uses one
// device for objects on either volume. Object 2 normally names the
// group's root, but ISREALFSID requests the specified mount's own root.
// Object 3 identifies that root directly (pathbyid.c on macOS).
// limit(unmeasured): Embedded APFS object 3 is treated as the mounted root as on a Mac. Embedded restores have no firmlinks.
func (p *Process) objectByID(id uint32, number uint64, realFSID bool) (string, int64) {
	for _, v := range volumes {
		if id != v.fsid && id != v.dev {
			continue
		}
		switch {
		case number == 0:
			return "", -eINVAL
		case number == rootInode || number == 3 && v.mount == "/":
			if id == dataFiles.fsid && !p.cache.Platform.Embedded() && (realFSID || number == 3) {
				return dataMount, 0
			}
			return v.mount, 0
		}
		// The startup strings give dyld these IDs before any stat or
		// directory lookup. Resolve the executable in the calling process:
		// different programs share its reserved number. Cache files may
		// be on Preboot, so a matching number alone is insufficient.
		if number == exeInode {
			if volumeOf(p.path).dev != v.dev || p.path == "" {
				return "", -eNOENT
			}
			return p.path, 0
		}
		path, ok := p.m.seen[fileID{v.dev, number}]
		if !ok {
			for name, ino := range p.inodes {
				if ino == number && volumeOf(name).dev == v.dev {
					return name, 0
				}
			}
			if path, ok = p.keptObject(fileID{v.dev, number}); !ok {
				if v.mount == "/" && p.m.cfg.systemPath != nil {
					return p.systemObject(number)
				}
				return "", -eNOENT
			}
		}
		if path == dataMount && id != dataFiles.fsid {
			return "", -eNOENT
		}
		return path, 0
	}
	return "", -eNOTSUP
}

// keptObject is the path of a file of the data volume or Preboot that an earlier run left and nothing has
// looked at in this one, as a program that kept its number asks for it (keptbyid.c). A number
// can only be of such a file or of one seen since, so they are walked once, when a number
// is first not known; what it holds is then followed as what a guest has looked at is.
// limit(unmeasured): A kept file of several names is found by the first in the host's order until one of them is looked at.
// limit(diverge): a file of a directory a run is given (--mount) is found by its number only once it was looked at; one not yet looked at is said to be none.
func (p *Process) keptObject(id fileID) (string, bool) {
	if !p.m.keptSeen {
		p.m.keptSeen = true
		away(p.m.clock, func() (struct{}, error) { p.seeKept(); return struct{}{}, nil })
	}
	path, ok := p.m.seen[id]
	return path, ok
}

// seeKept notes every file the host directories of the data volume and of Preboot hold that was
// not yet seen.
func (p *Process) seeKept() {
	names := p.m.seenNames()
	// note says whether what is there is a directory.
	note := func(mt *mounted, path, rel string) bool {
		var st syscall.Stat_t
		if mt.statRaw(rel, false, &st) != nil {
			return false
		}
		if _, ok := names[path]; !ok {
			id := fileID{volumeOf(path).dev, p.sharedInode(path, st.Ino)}
			if _, ok := p.m.seen[id]; ok {
				p.m.seeName(path, id) // another name of a file already seen
			} else {
				p.m.saw(id, path)
			}
		}
		return st.Mode&syscall.S_IFMT == syscall.S_IFDIR
	}
	for i := range p.m.mounts {
		mt := &p.m.mounts[i]
		if mt.dataOn == 0 && !mt.isPreboot() {
			continue
		}
		note(mt, mt.guest, ".")
		dirs := []string{"."}
		for len(dirs) > 0 {
			dir := dirs[len(dirs)-1]
			dirs = dirs[:len(dirs)-1]
			listed, _, err := mt.readDir(dir, p.m.said)
			if err != nil {
				continue // gone, or not the host user's to read
			}
			for _, name := range listed {
				rel := pathpkg.Join(dir, name)
				path := pathpkg.Join(mt.guest, rel)
				if p.mergedPath(path) != path || slices.ContainsFunc(p.m.mounts, func(m mounted) bool { return m.guest == path }) {
					continue // another mount's, by its firmlink or as what is mounted over it
				}
				if mt.isPreboot() && path == preboot+"/Cryptexes" {
					continue // the image's (see lookupThrough)
				}
				if note(mt, path, rel) {
					dirs = append(dirs, rel)
				}
			}
		}
	}
}

// A stored APFS name may be covered by a guest mount, excluded from
// the exposed system paths, or have a different ID in this process.
// It is looked for as VFS_VGET finds it: whoever asks, under a directory
// they may not search too, and as no part of the paths the call being
// answered walks (measured of a file under a directory only root may
// search, volfs.c: what is done with the name it is found by says EACCES).
// limit(unmeasured): Before a hard link is observed, use the stored APFS inode name. Cold lookup was measured for a single-link file.
func (p *Process) systemObject(number uint64) (string, int64) {
	path, err := away(p.m.clock, func() (string, error) { return p.m.cfg.systemPath(number) })
	if err != nil {
		stopf("APFS object %d: %v", number, err)
	}
	if path == "" || volumeOf(path).mount != "/" {
		return "", -eNOENT
	}
	saved, inCall := p.pathWalk, p.inCall
	p.inCall = false
	defer func() { p.pathWalk, p.inCall = saved, inCall }()
	p.pathWalk.reset()
	t, ok := p.lookupThrough(p.absolute(path), 0, false)
	inode := t.inode
	if t.link != "" {
		inode = t.linkInode
	}
	if !ok || inode == nil || inode.Cryptex || inode.ObjectID != number || p.imageInode(path, inode) != number {
		return "", -eNOENT
	}
	return path, 0
}

const (
	fsoptNoFirmlinkPath = 0x80
	fsoptIsRealFSID     = 0x200
)

// firmlinkTarget is the name under Data given by the release's
// /usr/share/firmlinks. Embedded mounts have no Data template prefix.
func (mt *mounted) firmlinkTarget() string {
	if mt.dataOn != 0 {
		if rel, ok := strings.CutPrefix(mt.templateAt, dataTemplate+"/"); ok {
			return dataMount + "/" + rel
		}
	}
	return ""
}

// mergedPath gives a firmlink target its ordinary name, as F_GETPATH
// does. Both spellings share one mount, including its overlay and
// permission checks. A step up uses the merged parent (vfs_cache.c,
// measured in tests/kernel/files/firmlinks.c).
func (p *Process) mergedPath(path string) string {
	if !strings.HasPrefix(path, dataMount+"/") {
		return path
	}
	var target, source string
	for i := range p.mounts {
		mt := &p.mounts[i]
		if under(path, mt.guest) && mt.guest != dataMount {
			return path // an explicit mount at the physical path
		}
		if at := mt.firmlinkTarget(); len(at) > len(target) && under(path, at) {
			target, source = at, mt.guest
		}
	}
	if target == "" {
		return path
	}
	return source + path[len(target):]
}

// unmergedPath names a data file from the data volume's own mount,
// following the release's /usr/share/firmlinks mapping in reverse.
// An embedded image has no such links.
func (p *Process) unmergedPath(path string) string {
	if p.cache.Platform.Embedded() || under(path, dataMount) {
		return path
	}
	for _, mt := range p.mounts {
		if !under(path, mt.guest) {
			continue
		}
		if mt.dataOn == 0 {
			return path
		}
		if at := mt.firmlinkTarget(); at != "" {
			return at + path[len(mt.guest):]
		}
		// A separately mounted guest home is also on the data volume.
		return dataMount + path
	}
	return path
}

func sysFsgetpath(p *Process, a []uint64) int64 {
	return p.fsgetpath(a, 0)
}

func sysFsgetpathExt(p *Process, a []uint64) int64 {
	return p.fsgetpath(a, uint32(a[4]))
}

// fsgetpath_extended checks flags before copyin and size after it.
// build_path works backwards, checking space for each component before
// search permission on its parent. Nothing is copied on failure.
func (p *Process) fsgetpath(a []uint64, flags uint32) int64 {
	if flags&^(fsoptNoFirmlinkPath|fsoptIsRealFSID) != 0 {
		return -eINVAL
	}
	id := le.Uint32(p.read(a[2], 8))
	size := a[1]
	if size == 0 || size > 8192 { // MAXLONGPATHLEN
		return -eINVAL
	}
	path, errno := p.objectByID(id, a[3], flags&fsoptIsRealFSID != 0)
	if errno != 0 {
		return errno
	}
	if !strings.HasPrefix(path, "/") {
		return -eNOENT
	}
	// Check access on the actual guest directories. The unmerged
	// spelling changes what is returned, not which directories are
	// searched. Count the leaf and its slash before checking its parent.
	for cur := path; cur != "/"; {
		parent := pathpkg.Dir(cur)
		if uint64(len(path)-len(strings.TrimSuffix(parent, "/"))) >= size {
			return -eNOSPC
		}
		if p.uid != 0 && !p.searchable(parent) {
			return -eACCES
		}
		cur = parent
	}
	if flags&fsoptNoFirmlinkPath != 0 {
		path = p.unmergedPath(path)
	}
	if uint64(len(path)) >= size {
		return -eNOSPC
	}
	p.write(a[0], str(path))
	return int64(len(path) + 1)
}
