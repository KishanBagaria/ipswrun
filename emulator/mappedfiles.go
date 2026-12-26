package emulator

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"slices"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A file mapped to be shared (mmap with MAP_SHARED of a file under the home or a mount). What is
// written through the mapping is the file's and what is written to the file is the mapping's,
// at once, for every mapping of it in every process. The mapping is memory of the machine's
// own, one for the file, which every mapping of the file is a window on; it is written to the
// file before the file is read, and read from the file after the file is written, cut or
// grown, so that nobody finds the two apart. As measured on macOS 27.2.1 (tests/kernel/memory/mapfile.c).
//
// A mapping may reach past the file's end: the pages past the one its last byte is in fault
// (SIGBUS), and are taken back from whoever has them when the file is cut. A MAP_NORESERVE host
// reservation backs the file and grows dynamically when the file expands past it.

type mappedFile struct {
	machine      *Machine
	shared       *sharedMemory
	host         int // a descriptor of the file, the machine's own
	mtime, ctime int64
	shadow       []byte      // what the file was last known to hold, to tell what was written through a mapping
	spare        []byte      // a shadow that was, to read the file into next (see load)
	writer       *hostFileFD // the mapping's own descriptor, if ever mapped with write access
	unmapper     *Process    // the process giving up the last mapping, until settleMapped

	id hostFile
	// unsynced are the pages written through a mapping that no msync has written out yet,
	// which is what a watch of the file is told of (see sysMsync). The first store
	// faults even if it leaves the bytes unchanged.
	unsynced map[int]bool
	evicted  map[uint64]bool // known absent when neither referenced nor cached by descriptor I/O
	// watched is the descriptor and the file the host's kqueue watches for it (see
	// refreshMapped), none until it does.
	watched struct {
		host int
		id   hostFile
		on   bool
	}
}

// mappedInitialRoom is the starting MAP_NORESERVE host virtual address reservation for a newly
// mapped file (64 MiB, aligned to Hypervisor's 16 MiB shared-chunk size). Files larger than this
// reserve their aligned size directly, and files that grow past their current reservation reallocate
// cleanly after unmapping materialized pages across all live processes.
var mappedInitialRoom uint64 = 64 << 20

const mappedGrowAlign = 16 << 20

// fileOf is the host file a descriptor is of.
func fileOf(host int) (hostFile, int64, bool) {
	var st syscall.Stat_t
	if syscall.Fstat(host, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return hostFile{}, 0, false
	}
	return hostFileOf(&st), st.Size, true
}

// mappedFor is the mapping of a descriptor's file, made if there is none; nil with the errno
// if it cannot be.
func (p *Process) mappedFor(f *hostFileFD) (*mappedFile, int64) {
	id, size, ok := fileOf(f.host)
	if !ok {
		return nil, -eNODEV
	}
	if mf := p.m.mappedFiles[id]; mf != nil {
		// The file is written by the machine's own descriptor of it, which is a copy of the
		// one it was first mapped by: if that one could only read and this one can write, as
		// the first to map a file to write to it after another mapped it to read, this one's
		// takes its place.
		const accessMode = syscall.O_RDONLY | syscall.O_WRONLY | syscall.O_RDWR
		had, _ := unix.FcntlInt(uintptr(mf.host), unix.F_GETFL, 0)
		has, _ := unix.FcntlInt(uintptr(f.host), unix.F_GETFL, 0)
		if had&accessMode == syscall.O_RDONLY && has&accessMode == syscall.O_RDWR {
			host, err := syscall.Dup(f.host)
			if err != nil {
				return nil, hostErrno(err)
			}
			syscall.Close(mf.host)
			mf.host = host
		}
		return mf, 0
	}
	room := max(mappedInitialRoom, align(uint64(size), mappedGrowAlign))
	host, err := syscall.Dup(f.host)
	if err != nil {
		return nil, hostErrno(err)
	}
	s := p.m.newShared(room)
	if s == nil {
		syscall.Close(host)
		return nil, -eNOMEM
	}
	s.references = make(map[uint64]bool)
	mf := &mappedFile{machine: p.m, shared: s.retain(), host: host, id: id, unsynced: map[int]bool{}}
	s.file = mf
	mf.load(0, wholeFile)
	if p.m.mappedFiles == nil {
		p.m.mappedFiles = map[hostFile]*mappedFile{}
	}
	p.m.mappedFiles[id] = mf
	return mf, 0
}

// load brings the memory up to what the file holds, with nothing past its end: of the bytes
// below the file's old end, only [lo, hi) are read again (nothing else was written), and the
// whole file is read when hi is past it. A file written by a descriptor and stored to through a
// mapping is one page in a Mac's kernel, and whichever writes last wins; here the mapping is
// memory of its own, and other vCPUs store to it while this runs. So no byte is put back that
// the guest may have stored: a byte takes what the file now holds only where the file changed
// it and the memory still holds what the file held before (the shadow), word by word with a
// compare-and-swap, so a store that lands while this runs is kept, to reach the file at the next
// store. Past the file's old end the file's bytes are taken as they are.
// limit(diverge): A guest store racing a write to the same byte through a descriptor is kept over the write even when it came first; a store of the byte the file already held is not told from none, and the write wins.
func (mf *mappedFile) load(lo, hi int64) {
	data := mf.shared.data
	st := mf.stat()
	size := st.Size
	mf.remember(&st)
	if uint64(size) > uint64(len(data)) {
		stopf("a mapped file grown to %d bytes without growing its backing (%d bytes)", size, len(data))
	}
	old := int64(len(mf.shadow))
	if size > old { // what the file grew by is read too, from its old end
		lo, hi = min(lo, old), size
	}
	lo, hi = max(lo, 0), min(hi, size)
	if lo < hi {
		fresh := mf.spare[:0]
		if int64(cap(fresh)) < hi-lo {
			fresh = make([]byte, hi-lo)
		}
		fresh = fresh[:hi-lo]
		if n, err := syscall.Pread(mf.host, fresh, lo); err != nil || n != len(fresh) {
			stopf("a mapped file could not be read: %d of %d bytes at %d, %v", n, len(fresh), lo, err)
		}
		mf.spare = fresh
		if kept := min(hi, old); lo < kept {
			mergeFile(data, mf.shadow[lo:kept], fresh[:kept-lo], int(lo))
		}
		if hi > old {
			copy(data[max(lo, old):hi], fresh[max(lo, old)-lo:])
		}
	}
	if size < old {
		clear(data[size:old])
	}
	if size > int64(cap(mf.shadow)) {
		grown := make([]byte, size)
		copy(grown, mf.shadow)
		mf.shadow = grown
	}
	mf.shadow = mf.shadow[:size]
	if lo < hi {
		copy(mf.shadow[lo:hi], mf.spare)
	}
}

// mergeFile puts into data at at what a file now holds there (now) where it held was before,
// leaving every byte the memory no longer holds as was: those were stored through a mapping.
// Each aligned word is changed with one compare-and-swap of what was just read of it, so a store
// to it that lands in between makes that fail, and the word is looked at again.
func mergeFile(data, was, now []byte, at int) {
	end := at + len(now)
	for w := at &^ 7; w < end; w += 8 {
		var before, after uint64
		if w >= at && w+8 <= end {
			before, after = binary.NativeEndian.Uint64(was[w-at:]), binary.NativeEndian.Uint64(now[w-at:])
		} else {
			var b, a [8]byte
			for i := range 8 {
				if j := w + i - at; j >= 0 && j < len(now) {
					b[i], a[i] = was[j], now[j]
				} // a byte outside the range is the same before and after, so it is left
			}
			before, after = binary.NativeEndian.Uint64(b[:]), binary.NativeEndian.Uint64(a[:])
		}
		if before == after {
			continue
		}
		word := (*uint64)(unsafe.Pointer(&data[w]))
		for {
			cur := atomic.LoadUint64(word)
			// The bytes the memory still holds as the file held them take what it holds now.
			var same uint64
			for x, i := cur^before, 0; i < 64; i += 8 {
				if (x>>i)&0xff == 0 {
					same |= 0xff << i
				}
			}
			merged := cur&^same | after&same
			if merged == cur || atomic.CompareAndSwapUint64(word, cur, merged) {
				break
			}
		}
	}
}

func (mf *mappedFile) stat() syscall.Stat_t {
	var st syscall.Stat_t
	if err := syscall.Fstat(mf.host, &st); err != nil {
		stopf("stat of a mapped file: %v", err)
	}
	return st
}

func (mf *mappedFile) remember(st *syscall.Stat_t) {
	t := fileTimes(st)
	mf.mtime, mf.ctime = t[1], t[2]
}

// A descriptor read can copy a dirty page to the host before the guest
// filesystem would advance its timestamps. A metadata edit replaces
// ctime alone. A data write supersedes both guest times.
type mappedTimes struct {
	hostModified, hostChanged int64
	modified, changed         int64
}

func (m *Machine) visibleTimes(id hostFile, t [4]int64) [4]int64 {
	v, ok := m.mappedTimes[id]
	if !ok {
		return t
	}
	if t[1] != v.hostModified {
		delete(m.mappedTimes, id)
		return t
	}
	if t[2] == v.hostChanged {
		t[2] = v.changed
	} else {
		m.keepTimes(id, t, v.modified, t[2])
	}
	t[1] = v.modified
	return t
}

func (m *Machine) keepTimes(id hostFile, t [4]int64, modified, changed int64) {
	if t[1] == modified && t[2] == changed {
		delete(m.mappedTimes, id)
		return
	}
	if m.mappedTimes == nil {
		m.mappedTimes = make(map[hostFile]mappedTimes)
	}
	m.mappedTimes[id] = mappedTimes{t[1], t[2], modified, changed}
}

// XNU allows a writable mapping even if the owner denies explicit time
// changes. On such a host keep both times with the guest inode, including
// after the mapping goes away. A later host edit supersedes them.
// limit(diverge): When the host denies timestamp changes, the guest's mapped file times cannot be persisted in the host file.
func (mf *mappedFile) setTimes(before *syscall.Stat_t, write, change bool) {
	m := mf.machine
	t := m.visibleTimes(mf.id, fileTimes(before))
	// APFS gives a dirty sync the same nanosecond for mtime and
	// ctime. A Linux host's ctime can stay at the previous clock tick.
	if change {
		t[2] = time.Now().UnixNano()
		if write {
			t[1] = t[2]
		}
	}
	err := setFileTimes(mf.host, t[0], t[1])
	if err != nil && err != syscall.EACCES && err != syscall.EPERM {
		stopf("could not set the times of a mapped file: %v", err)
	}
	st := mf.stat()
	mf.remember(&st)
	if change && !write && err == nil && mf.ctime >= t[2] {
		t[2] = mf.ctime
	}
	m.keepTimes(mf.id, fileTimes(&st), t[1], t[2])
}

// A dirty page written back by msync advances mtime and ctime, even
// for a store of the same value. Dropping the last shared mapping of
// a file mapped writable advances only ctime (maptimes.c).
func (mf *mappedFile) touch(modified bool) {
	st := mf.stat()
	mf.setTimes(&st, modified, true)
}

// XNU maps the same UBC object that a write updates (kern_mman.c,
// vfs_cluster.c). A guest can wait for a changed byte without entering
// the kernel. Check at preemption points and in loops of Mach traps,
// at most once per look interval across all CPUs (maphost.py).
func (p *Process) pollMapped() {
	m := p.m
	if p.sharedFileRegions != 0 && m.clock.now().Sub(m.mappedChecked) >= look {
		m.refreshMapped()
	}
}

// Also check on every BSD call, including when the guest synchronizes
// with an external writer through another file. With a host watch, check
// each file once and then only on a reported change.
// limit(diverge): Host edits are sampled at BSD calls and preemption points. Unchanged size and timestamps can hide edits. Conflicting unsynced stores to the same byte favor the guest.
func (m *Machine) refreshMapped() {
	if len(m.mappedFiles) == 0 {
		return
	}
	m.mappedChecked = m.clock.now()
	if !m.mappedWatchTried {
		m.mappedWatchTried = true
		m.mappedWatch = newHostWatch()
	}
	w := m.mappedWatch
	var changed map[int]bool
	ok := w != nil
	if ok {
		changed, ok = w.changed()
	}
	for _, mf := range m.mappedFiles {
		switch {
		case !ok:
		case mf.watched.on && mf.watched.host == mf.host && mf.watched.id == mf.id:
			if !changed[mf.host] {
				continue
			}
		default:
			// Watched from now on, and looked at now: what changed before is not told.
			mf.watched.on = w.add(mf.host)
			mf.watched.host, mf.watched.id = mf.host, mf.id
		}
		m.refreshOne(mf)
	}
}

func (m *Machine) refreshOne(mf *mappedFile) {
	st := mf.stat()
	t := fileTimes(&st)
	if st.Size == int64(len(mf.shadow)) && t[1] == mf.mtime && t[2] == mf.ctime {
		return
	}
	m.reload(mf)
}

// store makes the file agree with its mappings for a descriptor read.
// XNU vm_map_msync writes back only the pages in the object range, so
// sysMsync uses storePages directly. Never extend a partial last page.
func (mf *mappedFile) store() {
	mf.storePages(0, mf.valid()/pageSize)
}

func (mf *mappedFile) storePages(first, last uint64) {
	data := mf.shared.data
	var before syscall.Stat_t
	wrote := false
	last = min(last, mf.valid()/pageSize)
	for page := first; page < last; page++ {
		at := int(page * pageSize)
		end := min(at+pageSize, len(mf.shadow))
		if bytes.Equal(data[at:end], mf.shadow[at:end]) {
			continue
		}
		if !wrote {
			before = mf.stat()
		}
		// The page is read once, into the shadow, and the file written from that: other vCPUs
		// run guest code while this runs, and a store between a write from the memory and a
		// copy after it would reach the shadow and never the file.
		copy(mf.shadow[at:end], data[at:end])
		if n, err := syscall.Pwrite(mf.host, mf.shadow[at:end], int64(at)); err != nil || n != end-at {
			stopf("a mapped file could not be written: %d of %d bytes, %v", n, end-at, err)
		}
		wrote = true
		mf.unsynced[at/pageSize] = true
	}
	if wrote {
		mf.setTimes(&before, false, false)
	}
}

// mapFile maps a window on a mapped file's memory, which may reach past the memory there is:
// those pages are never the file's, and fault.
func (p *Process) mapFile(mf *mappedFile, addr, length, off uint64, fixed bool, deny uint32) int64 {
	if off%pageSize != 0 || length == 0 { // as measured
		return -eINVAL
	}
	start, ok := p.alloc(length, allocation{addr: addr, fixed: fixed, kind: sharedRegion, shared: mf.shared, off: off, name: "mapped file", deny: deny})
	if !ok {
		return -eNOMEM
	}
	return int64(start)
}

// mappedOf is the mapping of the file a host descriptor is of, if it has one.
func (m *Machine) mappedOf(host int) *mappedFile {
	if len(m.mappedFiles) == 0 {
		return nil
	}
	id, _, ok := fileOf(host)
	if !ok {
		return nil
	}
	return m.mappedFiles[id]
}

// beforeRead brings a file up to what was written through its mappings, before it is read.
func (m *Machine) beforeRead(host int) *mappedFile {
	mf := m.mappedOf(host)
	if mf != nil {
		mf.store()
	}
	return mf
}

// A cached descriptor read brings pages back without setting a VM
// reference bit (cluster_read_copy, measured after eviction in punch.c).
func (mf *mappedFile) cacheRead(f *hostFileFD, off uint64, n int) {
	if mf == nil || n == 0 || mf.shared.references == nil {
		return
	}
	for page := off / pageSize; page*pageSize < off+uint64(n); page++ {
		delete(mf.evicted, page)
		if _, present := mf.shared.references[page]; !present && f.status().flags&flagNoCache == 0 {
			mf.shared.references[page] = false
		}
	}
}

// valid is how far into its memory a mapped file's pages reach: to the end of the page its last
// byte is in. A mapping may reach further, and what is past that faults (SIGBUS), as measured.
func (mf *mappedFile) valid() uint64 { return align(uint64(len(mf.shadow)), pageSize) }

// mappedOwner is the mapped file a shared memory is, if it is one's.
func (m *Machine) mappedOwner(s *sharedMemory) *mappedFile {
	if s != nil && s.file != nil && s.file.machine == m {
		return s.file
	}
	return nil
}

// reload brings a file's mappings up to the file after it was written, cut or grown, growing
// its MAP_NORESERVE backing if needed (unmapping live materialized pages first so both Unicorn
// and Hypervisor cleanly re-fault onto the new backing) and taking from every process the pages
// that are now past the file's last: touched again, they fault.
func (m *Machine) reload(mf *mappedFile) { m.reloadMapped(mf, 0, wholeFile) }

// reloadMapped is reload after a write of [lo, hi) of the file (see load).
func (m *Machine) reloadMapped(mf *mappedFile, lo, hi int64) {
	if _, size, ok := fileOf(mf.host); ok && uint64(size) > uint64(len(mf.shared.data)) {
		// Unmap all materialized pages referencing mf.shared in live processes before replacing
		// the backing slice. If any exited/replaced process still holds a stale engine mapping
		// until Machine.Close, keep the old slice alive in m.shared instead of unmapping it now.
		keepOld := false
		for _, p := range slices.Concat(m.procs, m.replaced) {
			if p.exited || p.uc == nil {
				for _, r := range p.regions {
					if r.kind == sharedRegion && r.shared == mf.shared {
						keepOld = true
						break
					}
				}
				continue
			}
			taken := false
			for _, r := range p.regions {
				if r.kind != sharedRegion || r.shared != mf.shared {
					continue
				}
				for at := r.start; at < r.end; at += pageSize {
					if p.isMapped(at) {
						p.uc.memUnmap(at, pageSize)
						p.removePage(at / pageSize)
						taken = true
					}
				}
			}
			if taken {
				p.uc.forgetTranslations()
			}
		}
		newRoom := max(uint64(len(mf.shared.data))*2, align(uint64(size), mappedGrowAlign))
		if !m.growShared(mf.shared, mf.valid(), newRoom, keepOld) {
			stopf("a mapped file grown to %d bytes: host could not reserve %d bytes", size, newRoom)
		}
	}
	mf.load(lo, hi)
	valid := mf.valid()
	for page := range mf.evicted {
		if page >= valid/pageSize {
			delete(mf.evicted, page)
		}
	}
	for page := range mf.shared.references {
		if page >= valid/pageSize {
			delete(mf.shared.references, page)
		}
	}
	for page := range mf.unsynced {
		if uint64(page) >= valid/pageSize {
			delete(mf.unsynced, page)
		}
	}
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		taken := false
		for _, r := range p.regions {
			if r.kind != sharedRegion || r.shared != mf.shared || r.off+(r.end-r.start) <= valid {
				continue
			}
			for at := r.start + (max(valid, r.off) - r.off); at < r.end; at += pageSize {
				if p.isMapped(at) {
					p.uc.memUnmap(at, pageSize)
					p.removePage(at / pageSize)
					taken = true
				}
			}
		}
		if taken {
			p.uc.forgetTranslations()
		}
	}
}

// mappedAt is the mapping of the file a host path names, if it has one.
func (m *Machine) mappedAt(t target) *mappedFile {
	if len(m.mappedFiles) == 0 {
		return nil
	}
	var st syscall.Stat_t
	if t.root != nil {
		if t.statRaw(true, &st) != nil {
			return nil
		}
	} else if syscall.Stat(t.host, &st) != nil {
		return nil
	}
	return m.mappedFiles[hostFileOf(&st)]
}

// afterWrite brings the mappings of a file, mf as beforeRead found it before the write, up to the
// file, after [lo, hi) of it was written, or it was cut or grown (wholeFile).
func (m *Machine) afterWrite(mf *mappedFile, lo, hi int64) {
	if mf != nil {
		m.reloadMapped(mf, lo, hi)
	}
}

// afterWriteHere is afterWrite of n bytes a descriptor's write wrote, which end where its offset now is.
func (m *Machine) afterWriteHere(mf *mappedFile, host int, n int) {
	switch {
	case mf == nil:
	case n <= 0: // nothing was written
		m.reloadMapped(mf, 0, 0)
	default:
		if end, err := unix.Seek(host, 0, 1); err == nil { // SEEK_CUR
			m.reloadMapped(mf, end-int64(n), end)
		} else {
			m.reload(mf)
		}
	}
}

// wholeFile is the end of a range that is all of a file.
const wholeFile = math.MaxInt64

// settleLater has settleMapped done once the engine no longer maps what was unmapped, between
// two stretches of emulation: once, however many unmappings asked for it meanwhile.
func (m *Machine) settleLater() {
	if !m.settleAsked {
		m.settleAsked = true
		m.deferred = append(m.deferred, m.settleMapped)
	}
}

// settleMapped writes out the mapped files nothing maps any more, and lets go of them. One still
// mapped is written out when it is read (beforeRead, beforeReadAt), synced, or the machine is
// saved or ends (storeMapped): writing out every mapped file at every munmap of anything compared
// every page of every one of them each time.
func (m *Machine) settleMapped() {
	m.settleAsked = false
	for id, mf := range m.mappedFiles {
		if mf.shared.refs > 1 {
			mf.unmapper = nil
			continue
		}
		m.refreshOne(mf)
		mf.store()
		// ubc_unmap posts FSE_CONTENT_MODIFIED once, even if there was
		// no store. Measured with a file event stream on macOS 27.3.1.
		// limit(unmeasured): Attribution to the final unmapper on process exit and raw /dev/fsevents fields follow XNU ubc_unmap.
		if f := mf.writer; f != nil {
			mf.touch(false)
			if p := mf.unmapper; p != nil && f.path != "" && !under(f.path, "/dev") && m.filesWatched() {
				if info, errno := p.describeFD(f); errno == 0 {
					p.fseventsWritten(f, info)
				}
			}
		}
		syscall.Close(mf.host)
		mf.shared.release()
		delete(m.mappedFiles, id)
		m.releaseRegular(m.openRegular[id])
	}
}

// storeMapped writes out what was written through the mappings of every mapped file.
func (m *Machine) storeMapped() {
	m.refreshMapped()
	for _, mf := range m.mappedFiles {
		mf.store()
	}
}

// beforeReadAt is beforeRead of the file a path names, for what reads it by its name: an exec.
func (m *Machine) beforeReadAt(t target) {
	if mf := m.mappedAt(t); mf != nil {
		mf.store()
	}
}

// cleanMapped clears write detection for the synced file range. A store
// through any alias must fault again, including in a different process.
// Like XNU vm_map_msync, use object offsets rather than virtual addresses.
func (m *Machine) cleanMapped(mf *mappedFile, first, end uint64, fsync bool) bool {
	end = min(end, mf.valid()/pageSize)
	if first >= end {
		return false
	}
	// fsync clears references on dirty pages. Unmap those translations
	// so the next read records a reference again (mapresident.c).
	var pages []uint64
	for page := range mf.unsynced {
		if uint64(page) >= first && uint64(page) < end {
			pages = append(pages, uint64(page))
		}
	}
	wrote := len(pages) != 0
	if fsync {
		for page, ref := range mf.shared.references {
			if ref && page >= first && page < end && !mf.unsynced[int(page)] && m.uplPages[mf.id][page] {
				pages = append(pages, page)
			}
		}
	}
	if len(pages) == 0 {
		return false
	}
	for _, page := range pages {
		delete(mf.unsynced, int(page))
		if fsync && mf.shared.references != nil {
			mf.shared.references[page] = false
		}
	}
	m.resetMappedPages(mf, pages, fsync)
	return wrote
}

func (m *Machine) resetMappedPages(mf *mappedFile, pages []uint64, unmap bool) {
	for _, p := range m.procs {
		if p.exited || p.uc == nil {
			continue
		}
		changed := false
		for _, r := range p.regions {
			if r.shared != mf.shared {
				continue
			}
			for _, page := range pages {
				off := page * pageSize
				if off < r.off || off-r.off >= r.end-r.start {
					continue
				}
				at := r.start + (off - r.off)
				if unmap && p.isMapped(at) {
					p.uc.memUnmap(at, pageSize)
					p.removePage(at / pageSize)
					changed = true
					continue
				}
				if p.mapped[at/pageSize] != writableSharedFilePage {
					continue
				}
				p.mapped[at/pageSize] = sharedFilePage
				p.uc.memProtect(at, pageSize, p.pageProt(at/pageSize, r.prot()))
				changed = true
			}
		}
		if changed && !p.uc.nativeMMU() {
			p.uc.forgetTranslations()
		}
	}
}

// sysMsync is msync(address, length, flags): what was written through a mapping of a file is
// written to it, which here it is as soon as anyone looks. Matches XNU bsd/kern/kern_mman.c
// msync_nocancel as measured on macOS 27.2.1: MS_ASYNC|MS_SYNC together, unaligned address,
// zero length, or address+length overflow is EINVAL; any unmapped hole in the page-rounded
// range is ENOMEM; unknown flag bits outside MS_ASYNC|MS_INVALIDATE|MS_KILLPAGES|MS_DEACTIVATE|
// MS_SYNC are ignored; and MS_KILLPAGES/MS_DEACTIVATE only advise page eviction/deactivation
// without flushing or advancing file mtime.
func sysMsync(p *Process, a []uint64) int64 {
	const (
		msAsync      = 0x0001
		msInvalidate = 0x0002
		msKillPages  = 0x0004
		msDeactivate = 0x0008
		msSync       = 0x0010
	)
	addr, size, flags := a[0]&tbiMask, a[1], uint32(a[2])
	rounded := align(size, pageSize)
	p.msynced = nil
	switch {
	case addr%pageSize != 0, flags&msAsync != 0 && flags&msSync != 0, size == 0, rounded < size, addr+rounded < addr:
		return -eINVAL
	}
	for at, end := addr, addr+rounded; at < end; {
		r := p.findRegion(at)
		if r == nil {
			return -eNOMEM
		}
		at = r.end
	}
	if flags&(msKillPages|msDeactivate) == 0 {
		// The pages of the range that were written through a mapping are now written out,
		// which a watch of the file is told of as a write (see vnodeChanges), by whichever
		// mapping of the file and whichever of these flags it is asked: as measured.
		for at, end := addr, addr+rounded; at < end; {
			r := p.findRegion(at)
			if mf := p.m.mappedOwner(r.shared); mf != nil && r.kind == sharedRegion {
				first := (r.off + at - r.start) / pageSize
				last := (r.off + min(end, r.end) - r.start) / pageSize
				mf.storePages(first, last)
				descriptorWrite := p.flushWrittenRange(mf.id, uint64(len(mf.shadow)), first, last)
				mappedWrite := p.m.cleanMapped(mf, first, last, false)
				if (mappedWrite || descriptorWrite) && !slices.Contains(p.msynced, mf.id) {
					// A descriptor-only write to an object mapped
					// read-only still posts NOTE_WRITE and cleans the page.
					if mf.writer != nil {
						mf.touch(true)
					}
					p.msynced = append(p.msynced, mf.id)
				}
			}
			at = r.end
		}
	}
	return 0
}

// synced is fsync of a file: what was written through its mappings is written out, of which a
// watch of the file is told nothing, then or when msync is asked after: as measured.
func (m *Machine) synced(host int) {
	if mf := m.mappedOf(host); mf != nil {
		mf.store()
		m.cleanMapped(mf, 0, mf.valid()/pageSize, true)
	}
}

// closeMapped is the machine's end for its mapped files: what is still mapped is written out,
// as a Mac's pager does in the end, and a file that cannot be is said, not left half done.
func (m *Machine) closeMapped() {
	for _, mf := range m.mappedFiles {
		func() {
			defer func() {
				if r := recover(); r != nil {
					s, ok := r.(stop)
					if !ok {
						panic(r)
					}
					fmt.Fprintf(os.Stderr, "ipswrun: %s\n", s.message)
				}
			}()
			m.refreshOne(mf)
			mf.store()
		}()
		mf.shared.file = nil
		syscall.Close(mf.host)
	}
	m.mappedFiles = nil
	if m.mappedWatch != nil {
		m.mappedWatch.close()
		m.mappedWatch = nil
	}
}
