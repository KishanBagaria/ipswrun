package emulator

import (
	"os"
	"syscall"
)

// A vnode's attributes live until its last reference goes away. Count
// open descriptions, including those in transit. All the descriptors
// of a dup or fork use the same status. The pager has its own reference.
type openRegular struct {
	id        hostFile
	opens     int
	writeOnly bool
	unlinked  bool
	reader    *os.File // private reader for snapshotting a write-only open
}

func (m *Machine) regularFile(id hostFile) *openRegular {
	if m.openRegular == nil {
		m.openRegular = make(map[hostFile]*openRegular)
	}
	if m.openRegular[id] == nil {
		m.openRegular[id] = &openRegular{id: id}
	}
	return m.openRegular[id]
}

func (m *Machine) retainRegular(f *hostFileFD, access uint64) {
	s := f.status()
	if s.regular != nil {
		return
	}
	id, _, ok := fileOf(f.host)
	if !ok {
		return
	}
	f.id, f.idKnown = id, true
	o := m.regularFile(id)
	s.regular = o
	o.opens++
	o.writeOnly = o.writeOnly || access&3 == syscall.O_WRONLY
}

func (m *Machine) releaseRegular(o *openRegular) {
	if o == nil || o.opens != 0 || m.mappedFiles[o.id] != nil {
		return
	}
	delete(m.openRegular, o.id)
	if o.reader != nil {
		o.reader.Close()
	}
	if o.unlinked {
		m.forgetMetadata(o.id)
	}
}

// Only the snapshot encoder uses this handle. Never give its access
// rights to a guest. If the host denies the read, the unlink still works
// and a snapshot needs another readable descriptor or a live mapping.
func (o *openRegular) pinReader(t target) *os.File {
	if o == nil || !o.writeOnly {
		return nil
	}
	f, err := beneathOpenFile(t.root, t.rel, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil
	}
	if id, _, ok := fileOf(int(f.Fd())); !ok || id != o.id {
		f.Close()
		return nil
	}
	return f
}
