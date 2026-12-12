package emulator

import "testing"

func TestPOSIXIPCAccess(t *testing.T) {
	p := &Process{uid: 501, gid: 20, groups: []uint32{80}}
	for _, c := range []struct {
		owner, group uint32
		mode, want   uint16
		ok           bool
	}{
		{501, 20, 0420, 3, false}, // owner and group grants cannot be combined
		{501, 20, 0060, 3, true},
		{502, 80, 0060, 3, true},
		{502, 80, 0006, 3, false},
		{502, 90, 0006, 3, true},
		{502, 90, 0002, 1, false},
		{502, 90, 0002, 2, true},
	} {
		if p.ipcAccess(c.mode, c.owner, c.group, c.want) != c.ok {
			t.Errorf("uid %d gid %d mode %o access %d: want %t", c.owner, c.group, c.mode, c.want, c.ok)
		}
	}
}

func TestSharedSizeAndRelease(t *testing.T) {
	m := &Machine{}
	s := m.newShared(0).retain()
	s.shmName = "/test"
	s.references = map[uint64]bool{}
	if s.resize(^uint64(0)) != -eINVAL || s.resize(1<<63-1) != -eNOMEM || s.sized {
		t.Fatal("failed ftruncate consumed the size request")
	}
	if s.resize(1) != 0 || !s.window(0, pageSize) || s.window(0, ^uint64(0)) || s.resize(0) != -eINVAL {
		t.Fatal("invalid shared memory window or second resize")
	}
	f := &shmFile{shared: s}
	f.retain()
	f.retain()
	s.references[0] = true
	if m.shmReferences(s) != 2 {
		t.Fatal("duplicate descriptors must share the POSIX memory entry")
	}
	f.release()
	f.release()
	s.release()
	e := snapEncoder{m: m}
	if s.data != nil || len(e.sharedPages(s)) != 0 {
		t.Fatal("released pages survived in the snapshot")
	}
}
