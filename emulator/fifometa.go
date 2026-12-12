package emulator

import (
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
	}
	return target{}, -eNOENT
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
		if p.uid != 0 && p.uid != le.Uint32(q.detached[16:]) {
			return -ePERM
		}
		le.PutUint16(q.detached[4:], syscall.S_IFIFO|mode)
		q.fifoChanged()
		return 0
	}
	t, errno := p.fifoTarget(q)
	if errno != 0 {
		return errno
	}
	if p.uid != 0 && p.uid != p.m.owned(q.named).UID {
		return -ePERM
	}
	return p.chmodAt(t, fileMode(uint64(mode)), true)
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
