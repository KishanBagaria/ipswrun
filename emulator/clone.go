package emulator

import (
	"io"
	"os"
	pathpkg "path"
	"slices"
	"syscall"
	"time"
)

// A copy of a file or directory made by the file system, as ditto and Finder make one. On a Mac's
// the copy shares the first's blocks until one of them is written to, which nothing here can tell
// from a copy of its bytes, so that is what is made: a file (or directory tree) of its own with
// what the first held, and its mode, its date of modification, its attributes and its owner, as
// measured (tests/kernel/files/clone.c and native macOS 27.2.1 probes).

const (
	cloneNoFollow    = 0x1  // CLONE_NOFOLLOW: of a symbolic link, the link
	cloneNoOwnerCopy = 0x2  // CLONE_NOOWNERCOPY: the copy is whose makes it
	cloneACL         = 0x4  // CLONE_ACL: copy explicit access control entries
	cloneNoFollowAny = 0x8  // CLONE_NOFOLLOW_ANY: following no link anywhere in the path
	cloneBeneath     = 0x10 // CLONE_RESOLVE_BENEATH: staying beneath the directory
)

// clone makes to as a copy of from.
func (p *Process) clone(from, to string, flags uint64, opened fd) int64 {
	if flags&^(cloneNoFollow|cloneNoOwnerCopy|cloneACL|cloneNoFollowAny|cloneBeneath) != 0 {
		return -eINVAL
	}
	if opened == nil && !p.placeOf(from).there && p.blocked == 0 { // what is to be copied is asked of first
		return -eNOENT
	}
	if opened == nil && flags&cloneNoFollow == 0 {
		var errno int64
		from, errno = p.followGuestLink(from)
		if errno != 0 {
			return errno
		}
	}
	t1, ok1 := p.resolve(from)
	t2, ok2 := p.writableTarget(to)
	switch {
	case !ok1:
		return -eNOENT
	case !ok2:
		// As measured: another volume is said first, then the system volume's refusal.
		switch s, d := p.placeOf(from), p.placeOf(to); {
		case !d.dirThere:
			return -eNOENT
		case s.system != d.system: // the system volume and another
			return -eXDEV
		case d.there:
			return -eEXIST
		case d.refusal != 0:
			return d.refusal
		}
		return -eACCES
	case !sameVolume(t1, t2): // another volume, which the system's is of the home's too
		return -eXDEV
	}
	var st syscall.Stat_t
	if src, ok := opened.(*hostFileFD); ok {
		if err := syscall.Fstat(src.host, &st); err != nil {
			return hostErrno(err)
		}
	} else if opened == nil && t1.root != nil {
		if err := t1.statRaw(flags&cloneNoFollow == 0, &st); err != nil {
			return hostErrno(err)
		}
	}
	if errno := p.mayAdd(t2, to, st.Mode&syscall.S_IFMT == syscall.S_IFDIR); errno != 0 {
		return errno
	}
	defer p.aclParentWrite(t2)()
	// fclonefileat uses the original vnode, even after unlink or a
	// replacement at the old name. Never reopen that name for data.
	switch src := opened.(type) {
	case *symlinkFD:
		return p.doSymlink(src.target, to)
	case *hostFileFD:
		if st.Mode&syscall.S_IFMT == syscall.S_IFREG {
			p.m.beforeRead(src.host)
			in := io.NewSectionReader(descriptorReader{p, src}, 0, st.Size)
			return p.cloneRegular(in, t2, &st, flags, false)
		}
		var current syscall.Stat_t
		if err := t1.statRaw(false, &current); err != nil || hostFileOf(&current) != hostFileOf(&st) {
			// renamed keeps the new guest name for known file IDs. Verify
			// its host identity as several mounts can share guest IDs.
			name := p.m.seen[fileID{volumeOf(from).dev, p.listedInode(from, st.Ino)}]
			moved, ok := p.writableTarget(name)
			if !ok || !sameVolume(t1, moved) || moved.statRaw(false, &current) != nil || hostFileOf(&current) != hostFileOf(&st) {
				p.unimplemented("fclonefileat of a directory whose current name is unknown", nil)
				return -eNOSYS
			}
			t1 = moved
		}
	}
	return p.cloneEntry(t1, t2, t1.path, to, flags, false)
}

func (p *Process) cloneEntry(t1, t2 target, from, to string, flags uint64, nested bool) int64 {
	var st syscall.Stat_t
	if err := t1.statRaw(flags&cloneNoFollow == 0, &st); err != nil {
		return hostErrno(err)
	}
	id := hostFileOf(&st)
	switch {
	case st.Mode&syscall.S_IFMT == syscall.S_IFLNK:
		text, err := t1.readlink()
		if err != nil {
			return hostErrno(err)
		}
		return p.doSymlink(text, to)
	case st.Mode&syscall.S_IFMT == syscall.S_IFDIR:
		// Populate nested template-backed data-volume directories before enumerating them.
		if resolved, ok := p.resolve(from); !ok {
			if p.blocked != 0 {
				return -p.blocked
			}
			return -eNOENT
		} else if resolved.root != nil {
			t1 = resolved
		}
		return p.cloneDir(t1, t2, from, to, &st, flags)
	case st.Mode&syscall.S_IFMT != syscall.S_IFREG:
		return -eINVAL
	case !nested && (p.m.fifos[id] || p.m.sockets[id] != nil):
		return -eINVAL
	}
	// Materialize deferred template-backed regular files before copying their bytes.
	if resolved, ok := p.resolve(from); !ok {
		if p.blocked != 0 {
			return -p.blocked
		}
		return -eNOENT
	} else if resolved.root != nil {
		t1 = resolved
		if err := t1.statRaw(flags&cloneNoFollow == 0, &st); err != nil {
			return hostErrno(err)
		}
	}
	return p.copyRegularToTarget(t1, t2, &st, flags, false)
}

// cloneDir recursively clones a directory tree on a writable host volume, matching macOS 27.2.1:
// cloning a directory into a descendant of itself returns EINVAL, into an existing path returns
// EEXIST, symlinks inside the tree are cloned as symlinks, and partial trees are removed on error.
func (p *Process) cloneDir(t1, t2 target, from, to string, st *syscall.Stat_t, flags uint64) int64 {
	id := hostFileOf(st)
	// Cloning a directory into itself (or any descendant, even via a symlink) returns EINVAL;
	// cloning onto an existing path returns EEXIST (as measured on macOS 27.2.1).
	for anc := pathpkg.Dir(t2.rel); ; {
		var ancSt syscall.Stat_t
		if (target{root: t2.root, mt: t2.mt, rel: anc}).statRaw(true, &ancSt) == nil && hostFileOf(&ancSt) == id {
			return -eINVAL
		}
		next := pathpkg.Dir(anc)
		if next == anc {
			break
		}
		anc = next
	}
	if _, err := t2.lstat(); err == nil {
		return -eEXIST
	}
	if err := t2.ensureParentUpper(p); err != nil {
		return hostErrno(err)
	}
	if err := t2.root.Mkdir(t2.rel, 0o700); err != nil {
		return hostErrno(err)
	}
	p.m.changedLinks() // a directory made (see searchable)
	if t2.mt.hasOverlay() {
		t2.mt.setOpaque(t2.rel)
	}
	var made syscall.Stat_t
	if err := statInRoot(t2.root, t2.rel, false, &made); err != nil {
		t2.root.Remove(t2.rel)
		return hostErrno(err)
	}
	copied := hostFileOf(&made)
	var (
		names []string
		err   error
	)
	if t1.mt.hasOverlay() {
		names, _, err = t1.mt.readDir(t1.rel, p.m.said)
	} else {
		dir, openErr := beneathOpen(t1.root, t1.rel)
		if openErr != nil {
			t2.root.Remove(t2.rel)
			return hostErrno(openErr)
		}
		names, err = dir.Readdirnames(-1)
		dir.Close()
	}
	if err != nil {
		t2.root.Remove(t2.rel)
		return hostErrno(err)
	}
	// APFS applies the ACL only to the root of a tree clone. Populate
	// descendants before installing the root's inheritable entries.
	for _, name := range names {
		cFrom, cTo := pathpkg.Join(from, name), pathpkg.Join(to, name)
		ct1 := target{kind: hostFD, path: pathpkg.Join(t1.path, name), root: t1.root, mt: t1.mt, rel: pathpkg.Join(t1.rel, name)}
		ct2 := target{kind: hostFD, path: pathpkg.Join(t2.path, name), root: t2.root, mt: t2.mt, rel: pathpkg.Join(t2.rel, name)}
		if errno := p.cloneEntry(ct1, ct2, cFrom, cTo, flags&^cloneACL|cloneNoFollow, true); errno != 0 {
			p.removeClone(t2)
			return errno
		}
	}
	if attrs := p.m.xattrs[id]; len(attrs) != 0 {
		p.m.xattrs[copied] = map[string][]byte{}
		for name, value := range attrs {
			p.m.xattrs[copied][name] = slices.Clone(value)
		}
	}
	p.created(t2)
	p.cloneAccess(id, copied, flags)
	p.m.classes[copied] = p.m.classOfFile(id)
	// limit(unmeasured): XNU clonefile_internal permits only root to copy ownership. Native clone tests run unprivileged.
	if p.uid == 0 && flags&cloneNoOwnerCopy == 0 {
		p.m.own(copied, p.m.owned(id))
	}
	p.chmodAt(t2, fileMode(uint64(st.Mode)), false)
	_, written := hostTimes(st)
	_ = t2.root.Chtimes(t2.rel, time.Time{}, time.Unix(0, written))
	return 0
}

// removeClone rolls back metadata as well as the new directory tree.
func (p *Process) removeClone(t target) {
	root, rel := t.root, t.rel
	info, err := beneathLstat(root, rel)
	if err != nil {
		return
	}
	if info.IsDir() {
		_ = root.Chmod(rel, 0o700)
		if d, err := beneathOpen(root, rel); err == nil {
			names, _ := d.Readdirnames(-1)
			d.Close()
			for _, name := range names {
				child := t
				child.path, child.rel = pathpkg.Join(t.path, name), pathpkg.Join(rel, name)
				p.removeClone(child)
			}
		}
	}
	forget := p.forgetting(t)
	if root.Remove(rel) == nil {
		forget()
	}
}

// cloneAccess follows kauth_acl_inherit: explicit entries precede
// the new parent's entries, which created has already installed.
// KAUTH_ACL_NO_INHERIT suppresses those entries for this operation
// and is not itself copied (cloneacl.c).
func (p *Process) cloneAccess(src, dst hostFile, flags uint64) {
	initial := p.m.acls[src]
	if flags&cloneACL == 0 || initial == nil {
		return
	}
	out := &acl{}
	for _, entry := range initial.entries {
		if le.Uint32(entry[16:])&aceInherited == 0 {
			out.entries = append(out.entries, slices.Clone(entry))
		}
	}
	const noInherit = 1 << 17
	if inherited := p.m.acls[dst]; inherited != nil && initial.flags&noInherit == 0 {
		out.entries = append(out.entries, inherited.entries...)
	}
	p.m.setACL(dst, out)
}

// copyRegularToTarget copies a regular file t1 (with stat st) to a newly created O_EXCL file at
// t2, preserving content, mode, mtime, xattrs, protection class, and ownership unless CLONE_NOOWNERCOPY is set.
func (p *Process) copyRegularToTarget(t1, t2 target, st *syscall.Stat_t, flags uint64, seclude bool) int64 {
	in, err := t1.openReadFile()
	if err != nil {
		return hostErrno(err)
	}
	defer in.Close()
	p.m.beforeRead(int(in.Fd()))
	return p.cloneRegular(in, t2, st, flags, seclude)
}

func (p *Process) cloneRegular(in io.Reader, t2 target, st *syscall.Stat_t, flags uint64, seclude bool) int64 {
	id := hostFileOf(st)
	if err := t2.ensureParentUpper(p); err != nil {
		return hostErrno(err)
	}
	if _, err := t2.lstat(); err == nil {
		return -eEXIST
	}
	out, err := beneathOpenFile(t2.root, t2.rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return hostErrno(err)
	}
	if t2.mt.hasOverlay() {
		t2.mt.clearWhiteout(t2.rel)
	}
	// The copying is the host's work, which a Mac's file system does not have: not the guest's time.
	made, err := away(p.m.clock, func() (syscall.Stat_t, error) { return copyFile(in, out, st) })
	if err == nil {
		_, written := hostTimes(st)
		err = t2.root.Chtimes(t2.rel, time.Time{}, time.Unix(0, written))
	}
	if err != nil {
		t2.root.Remove(t2.rel)
		return hostErrno(err)
	}
	copied := hostFileOf(&made)
	if attrs := p.m.xattrs[id]; len(attrs) != 0 {
		p.m.xattrs[copied] = map[string][]byte{}
		for name, value := range attrs {
			p.m.xattrs[copied][name] = slices.Clone(value)
		}
	}
	p.created(t2)
	if seclude {
		p.m.setACL(copied, nil) // RENAME_SECLUDE of a multiply linked file
	} else {
		p.cloneAccess(id, copied, flags)
	}
	// The host stores guest FIFOs and Unix socket names as regular
	// files. A cloned name has no open ends or live listener.
	if p.m.fifos[id] {
		p.m.fifos[copied] = true
	}
	if p.m.sockets[id] != nil {
		p.m.pipes++
		p.m.sockets[copied] = &socket{pair: &socketPair{id: p.m.pipes}, gone: true, cantSend: true, cantReceive: true}
	}
	p.m.classes[copied] = p.m.classOfFile(id) // the original's, whatever the directory hands down, as measured
	if seclude || p.uid == 0 && flags&cloneNoOwnerCopy == 0 {
		p.m.own(copied, p.m.owned(id))
	}
	return 0
}

// copyFile fills a new file with what another holds, gives it the other's mode and closes it,
// and says what file of the host's it is.
func copyFile(in io.Reader, out *os.File, st *syscall.Stat_t) (made syscall.Stat_t, err error) {
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}()
	if _, err = io.Copy(out, in); err != nil {
		return made, err
	}
	if err = out.Chmod(fileMode(uint64(st.Mode) &^ 0o6000)); err != nil {
		return made, err
	}
	return made, syscall.Fstat(int(out.Fd()), &made)
}

// sysClonefileat is clonefileat(directory, path, directory, path, flags), which clonefile is too.
func sysClonefileat(p *Process, a []uint64) int64 {
	flags := uint64(uint32(a[4]))
	if flags&^(cloneNoFollow|cloneNoOwnerCopy|cloneACL|cloneNoFollowAny|cloneBeneath) != 0 {
		return -eINVAL
	}
	if flags&cloneBeneath != 0 {
		if p.escapesBeneath(a[0], a[1], flags&cloneNoFollow == 0) || p.escapesBeneath(a[2], a[3], false) {
			return -eNOTCAPABLE
		}
	}
	if flags&cloneNoFollowAny != 0 {
		if p.linkOnTheWay(a[0], a[1]) || p.linkOnTheWay(a[2], a[3]) {
			return -eLOOP
		}
	}
	return p.atPath(a[0], a[1], func(from string) int64 {
		return p.atPath(a[2], a[3], func(to string) int64 { return p.clone(from, to, flags&^(cloneNoFollowAny|cloneBeneath), nil) })
	})
}

// sysFclonefileat is fclonefileat(open file, directory, path, flags).
func sysFclonefileat(p *Process, a []uint64) int64 {
	flags := uint64(uint32(a[3]))
	if flags&^(cloneNoFollow|cloneNoOwnerCopy|cloneACL|cloneNoFollowAny|cloneBeneath) != 0 {
		return -eINVAL
	}
	f := p.fds[a[0]]
	if f == nil {
		return -eBADF
	}
	if pipe, ok := f.(*pipeFD); ok && pipe.pipe.fifo {
		if !pipe.reads() {
			return -eBADF
		}
		return -eINVAL
	}
	if noVnode(f) {
		return -eNOTSUP
	}
	if f.accessMode() == flagWriteOnly {
		return -eBADF
	}
	if hf, ok := f.(*hostFileFD); ok && !hf.isRegularFile() && !hf.isDirectory() {
		return -eINVAL
	}
	if f.base().path == "" {
		p.unimplemented("fclonefileat of an anonymous descriptor", a)
		return -eNOSYS
	}
	if flags&cloneBeneath != 0 && p.escapesBeneath(a[1], a[2], false) {
		return -eNOTCAPABLE
	}
	if flags&cloneNoFollowAny != 0 && p.linkOnTheWay(a[1], a[2]) {
		return -eLOOP
	}
	return p.atPath(a[1], a[2], func(to string) int64 {
		return p.clone(f.base().path, to, flags&^(cloneNoFollow|cloneNoFollowAny|cloneBeneath), f)
	})
}
