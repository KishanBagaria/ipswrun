package emulator

import (
	"os"
	"syscall"
)

// Keep every live descriptor, including those in transit. A copy-up
// must move them all and preserve each open description's one offset.
// The pager has its own reference.
type openRegular struct {
	id        hostFile
	handles   map[*hostFileFD]struct{}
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
		s.regular.track(f)
		return
	}
	id, _, ok := fileOf(f.host)
	if !ok {
		return
	}
	o := m.regularFile(id)
	s.regular = o
	o.track(f)
	o.writeOnly = o.writeOnly || access&3 == syscall.O_WRONLY
}

func (o *openRegular) track(f *hostFileFD) {
	if o.handles == nil {
		o.handles = make(map[*hostFileFD]struct{})
	}
	o.handles[f] = struct{}{}
	f.id, f.idKnown = o.id, true
}

func (m *Machine) releaseRegular(o *openRegular) {
	if o == nil || len(o.handles) != 0 || m.mappedFiles[o.id] != nil {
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
