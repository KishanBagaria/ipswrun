package emulator

import "testing"

func TestUnseenSystemObject(t *testing.T) {
	const id = 1<<55 + 101
	const path = "/visible"
	p := testMountsProcess(t, "", []Mount{{Guest: "/covered", Host: t.TempDir()}})
	name := path
	p.m.cfg.systemPath = func(number uint64) (string, error) {
		if number != id {
			t.Fatalf("unexpected id %d", number)
		}
		return name, nil
	}
	inode := &Inode{ObjectID: id, Mode: 0755}
	p.system = func(s string) (SystemFile, error) {
		if s == "/hidden" {
			return SystemFile{}, nil
		}
		if s == "/alias" {
			return SystemFile{Dir: true, Link: path, LinkInode: inode, Inode: &Inode{ObjectID: 123}}, nil
		}
		return SystemFile{Dir: true, Inode: inode}, nil
	}
	check := func(want string) {
		t.Helper()
		for _, fs := range []uint32{deviceID, systemFSID} {
			got, errno := p.objectByID(fs, id, true)
			if got != want || want == "" && errno != -eNOENT || want != "" && errno != 0 {
				t.Errorf("lookup %s: %q errno %d, want %q", name, got, errno, want)
			}
			if p.blocked != 0 || len(p.pathsGiven) != 0 { // the lookup is no part of the call's own walk
				t.Errorf("lookup %s: left blocked %d, paths given %q", name, p.blocked, p.pathsGiven)
			}
		}
	}
	check(path)
	p.inodes[path] = 999
	check("")
	for _, name = range []string{"/hidden", "/covered/file", preboot + "/file", ""} {
		check("")
	}
	name = "/alias"
	check(name)
	inode.Cryptex = true
	check("")
	p.m.saw(fileID{deviceID, id}, "/preferred")
	check("/preferred")
}
