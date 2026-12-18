package emulator

import (
	"path"
	"syscall"
	"time"
)

// Until unlink, FIFO ctime comes from the host filesystem. Keep that
// time base when recording later metadata changes on the open vnode.
func (q *pipe) fifoChanged() {
	sec, nsec := timespec(time.Now().UnixNano())
	le.PutUint64(q.detached[64:], sec)
	le.PutUint64(q.detached[72:], nsec)
}

// XNU fchmod1 and fchown operate on the vnode even for an open FIFO.
// A rename may have replaced the name used to open it. Check the full
// backing identity before using either that name or the fsgetpath cache.
func (p *Process) fifoTarget(q *pipe) (target, int64) {
	if p.m.fifoPipes[q.named] == q {
		id := fileID{volumeOf(q.path).dev, p.listedInode(q.path, q.named.ino)}
		for _, path := range []string{q.path, p.m.seen[id]} {
			if path == "" {
				continue
			}
			p.from(path)
			if t, got, errno := p.changeableMeta(path, true); errno == 0 && got == q.named {
				q.path = t.path
				return t, 0
			}
		}
		if alias := p.fifoAlias(q); alias != "" {
			p.from(alias)
			if t, got, errno := p.changeableMeta(alias, false); errno == 0 && got == q.named {
				q.path = t.path
				return t, 0
			}
		}
	}
	return target{}, -eNOENT
}

// Links made by the guest are recorded at link time. A preexisting
// alias can be missing from that cache (including after a checkpoint).
// Only on a cache miss, search this FIFO's writable volume, without
// following symlinks or descending into the system image.
func (p *Process) fifoAlias(q *pipe) string {
	var source target
	for i := range p.m.mounts {
		mt := &p.m.mounts[i]
		if under(q.path, mt.guest) {
			source = target{root: mt.root, dataOn: mt.dataOn}
			break
		}
	}
	for i := range p.m.mounts {
		mt := &p.m.mounts[i]
		if !sameVolume(source, target{root: mt.root, dataOn: mt.dataOn}) {
			continue
		}
		dirs := []string{"."}
		for len(dirs) > 0 {
			dir := dirs[len(dirs)-1]
			dirs = dirs[:len(dirs)-1]
			names, _, _ := mt.readDir(dir, p.m.said)
			for _, name := range names {
				child := path.Join(dir, name)
				var st syscall.Stat_t
				if mt.statRaw(child, false, &st) != nil {
					continue
				}
				if hostFileOf(&st) == q.named {
					return path.Join(mt.guest, child)
				}
				if st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
					dirs = append(dirs, child)
				}
			}
		}
	}
	return ""
}

// fifoACL is the access list of the named pipe a FIFO's descriptor is open on, by its name or
// once it has none.
func (p *Process) fifoACL(q *pipe) *acl {
	switch {
	case len(q.detached) == 144:
		return q.detachedACL
	case p.m.fifoPipes[q.named] == q:
		return p.m.acls[q.named]
	}
	return nil
}

func (p *Process) fifoStat(f *pipeFD) ([]byte, int64) {
	q := f.pipe
	if len(q.detached) == 144 {
		return q.detached, 0
	}
	if p.m.fifoPipes[q.named] != q {
		return p.pipeStat(f), 0 // earlier checkpoints kept only the mode
	}
	t, errno := p.fifoTarget(q)
	if errno != 0 {
		return nil, errno
	}
	return p.statOf(t.path, true)
}

func (p *Process) fifoChmod(f *pipeFD, mode uint16) int64 {
	mode &= 0o1777 // no set-ID bits on a FIFO (fifometa.c)
	q := f.pipe
	if len(q.detached) == 144 {
		if errno := p.mayChangeModeOf(Owner{le.Uint32(q.detached[16:]), le.Uint32(q.detached[20:])}, p.fifoACL(q)); errno != 0 {
			return errno
		}
		le.PutUint16(q.detached[4:], syscall.S_IFIFO|mode)
		q.fifoChanged()
		return 0
	}
	t, errno := p.fifoTarget(q)
	if errno != 0 {
		return errno
	}
	if errno := p.mayChangeMode(q.named); errno != 0 {
		return errno
	}
	return p.chmodAt(t, fileMode(uint64(mode)), true)
}

// fifoChmodExtended is fchmod_extended of a FIFO's descriptor, which the kernel does of the vnode
// it is open on as of a file's: its mode, set-ID bits and all, its list and its owner, by its
// name or once it has none, as measured of fchmodx_np on macOS 27.2 (tests/kernel/io/fifomodex.c).
func (p *Process) fifoChmodExtended(f *pipeFD, a []uint64, change extended) int64 {
	q := f.pipe
	b := q.detached
	if len(b) != 144 {
		t, errno := p.fifoTarget(q)
		if errno != 0 {
			return errno
		}
		return p.chmodExtendedAt(t.path, true, a, change)
	}
	owner := Owner{le.Uint32(b[16:]), le.Uint32(b[20:])}
	if errno := p.extendedRefusedOf(owner, p.fifoACL(q), a, change); errno != 0 {
		return errno
	}
	if mode := uint32(a[3]); mode != ^uint32(0) {
		le.PutUint16(b[4:], syscall.S_IFIFO|uint16(mode&0o7777))
	} else if ownerGiven(a) {
		le.PutUint16(b[4:], le.Uint16(b[4:])&^0o6000)
	}
	next := extendedOwnerOf(owner, a)
	le.PutUint32(b[16:], next.UID)
	le.PutUint32(b[20:], next.GID)
	if change.list != nil || change.remove {
		q.detachedACL = change.list
	}
	q.fifoChanged()
	return 0
}

func (p *Process) fifoChown(f *pipeFD, uid, gid uint32) int64 {
	q := f.pipe
	if len(q.detached) == 144 {
		b := q.detached
		if uid == noID && gid == noID {
			return 0
		}
		owner, errno := p.chownOwner(Owner{le.Uint32(b[16:]), le.Uint32(b[20:])}, uid, gid)
		if errno != 0 {
			return errno
		}
		le.PutUint32(b[16:], owner.UID)
		le.PutUint32(b[20:], owner.GID)
		le.PutUint16(b[4:], le.Uint16(b[4:])&^0o6000)
		q.fifoChanged()
		return 0
	}
	t, errno := p.fifoTarget(q)
	if errno != 0 {
		return errno
	}
	return p.chownAt(t.path, uint64(uid), uint64(gid), true)
}

// XATTR_VNODE_SUPPORTED includes VFIFO. As with a regular file,
// permissions come from the current mode, not the end's access mode.
func (p *Process) fifoXattrs(q *pipe, options uint64, want uint16) (xattrTarget, int64) {
	if options & ^uint64(xattrCreate|xattrReplace|0x20) != 0 { // XATTR_SHOWCOMPRESSION
		return xattrTarget{}, -eINVAL
	}
	if b := q.detached; len(b) == 144 {
		info := fileInfo{mode: le.Uint16(b[4:]), owner: &Owner{le.Uint32(b[16:]), le.Uint32(b[20:])}, acl: p.fifoACL(q)}
		if !p.permits(info, want) {
			return xattrTarget{}, -eACCES
		}
		return xattrTarget{attrs: q.detachedAttrs, detached: q}, 0
	}
	t, errno := p.fifoTarget(q)
	if errno != 0 {
		return xattrTarget{}, errno
	}
	_, info, errno := p.describePath("xattr", t.path, true)
	if errno != 0 {
		return xattrTarget{}, errno
	}
	if !p.permits(info, want) {
		return xattrTarget{}, -eACCES
	}
	if want == 2 {
		if _, err := t.copyUp(p); err != nil {
			return xattrTarget{}, hostErrno(err)
		}
	}
	return xattrTarget{id: q.named, attrs: p.m.xattrs[q.named]}, 0
}
