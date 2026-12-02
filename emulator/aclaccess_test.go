package emulator

import (
	"encoding/binary"
	"slices"
	"syscall"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// ace is an entry as the kernel keeps it: whom (a group's or a user's identifier by its number,
// or one of no particular one), its flags and its rights.
func ace(prefix []byte, number, flags, rights uint32) []byte {
	e := append(slices.Clone(prefix), binary.BigEndian.AppendUint32(nil, number)...)
	return append(e, le32(flags, rights)...)
}

func TestPermitsByACL(t *testing.T) {
	p := &Process{cache: &dyldcache.Cache{Platform: dyldcache.IOS}, m: &Machine{user: iosUser}, uid: 501, gid: 501, groups: []uint32{250, 299}}
	nobody := &Owner{UID: 0xFFFFFFFE, GID: 0xFFFFFFFE}
	dir := func(list ...[]byte) fileInfo {
		return fileInfo{mode: syscall.S_IFDIR, owner: nobody, acl: &acl{entries: list}}
	}
	// What containermanagerd hands down to a container's directories (measured of its calls on
	// iOS 27.2.1): everything but taking it over, for the group systemusers (299).
	handed := ace(groupPrefix, 299, acePermit|aceInherited, 0x3FFE)
	for _, tc := range []struct {
		what string
		info fileInfo
		want uint16
		ok   bool
	}{
		{"searched by a member of the group it permits", dir(handed), 1, true},
		{"read and written by one", dir(handed), 6, true},
		{"by mode alone, of nobody's directory of no mode", fileInfo{mode: syscall.S_IFDIR, owner: nobody}, 1, false},
		{"an entry only for handing down", dir(ace(groupPrefix, 299, acePermit|aceDirInherit|aceOnlyInherit, 0x3FFE)), 1, false},
		{"a group it is not in", dir(ace(groupPrefix, 12345, acePermit, 0x3FFE)), 1, false},
		{"its own user", dir(ace(userPrefix, 501, acePermit, rightExecute)), 1, true},
		{"another user's, which the kernel cannot say is not a group", dir(ace(userPrefix, 502, acePermit, rightExecute)), 1, false},
		{"a deny before a permit", dir(ace(groupPrefix, 299, aceDeny, rightExecute), handed), 1, false},
		{"a deny of another right", dir(ace(groupPrefix, 299, aceDeny, rightReadData), handed), 1, true},
		{"a deny of an identifier the kernel cannot resolve", dir(ace([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, 7, aceDeny, rightExecute), handed), 1, false},
		{"everybody", dir(ace(groupPrefix, wellKnownEverybody, acePermit, rightExecute)), 1, true},
		{"the rest of what is asked by the mode", fileInfo{mode: syscall.S_IFDIR | 0o005, owner: nobody, acl: &acl{entries: [][]byte{ace(groupPrefix, 299, acePermit, rightReadData)}}}, 5, true},
		{"the rest refused by the mode", fileInfo{mode: syscall.S_IFDIR | 0o004, owner: nobody, acl: &acl{entries: [][]byte{ace(groupPrefix, 299, acePermit, rightReadData)}}}, 5, false},
	} {
		if got := p.permits(tc.info, tc.want); got != tc.ok {
			t.Errorf("%s: permits(%o) = %v, want %v", tc.what, tc.want, got, tc.ok)
		}
	}
	p.uid = 0
	if !p.permits(dir(ace(groupPrefix, wellKnownEverybody, aceDeny, rightExecute)), 1) {
		t.Error("root was refused by a list")
	}
	p.uid = 501
	p.groups = nil
	if p.permits(dir(handed), 1) {
		t.Error("a process in no other group was let in by the group's entry")
	}
	// A file's group, by any group the process is in.
	if p.permits(fileInfo{mode: 0o040, owner: &Owner{UID: 0, GID: 299}}, 4) {
		t.Error("read by a group the process is not in")
	}
	p.groups = []uint32{299}
	if !p.permits(fileInfo{mode: 0o040, owner: &Owner{UID: 0, GID: 299}}, 4) {
		t.Error("not read by a group the process is in")
	}
}

func TestGroupMembers(t *testing.T) {
	members := groupMembers([]byte("# comment\nnobody:*:-2:\nwheel:*:0:root\n_analyticsusers:*:250:mobile,_timed\nsystemusers:*:299:mobile, _timed\nmobile:*:501:mobile\n"))
	if got := members["mobile"]; !slices.Equal(got, []uint32{250, 299, 501}) {
		t.Errorf("mobile is in %v", got)
	}
	if got := members["_timed"]; !slices.Equal(got, []uint32{250, 299}) {
		t.Errorf("_timed is in %v", got)
	}
}

func TestGetgroups(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		getgroups := number(t, "getgroups")
		p.gid, p.groups = 501, []uint32{250, 299}
		if x0, carry, _ := p.trap(getgroups, 0, 0); carry || x0 != 3 {
			t.Errorf("getgroups(0) = %d (carry %v), want 3", x0, carry)
		}
		if x0, carry, _ := p.trap(getgroups, 2, dataAddr); !carry || x0 != eINVAL {
			t.Errorf("getgroups(2) = %d (carry %v), want EINVAL", x0, carry)
		}
		if x0, carry, _ := p.trap(getgroups, 16, dataAddr); carry || x0 != 3 || !slices.Equal(p.read(dataAddr, 12), le32(501, 250, 299)) {
			t.Errorf("getgroups(16) = %d (carry %v): %x", x0, carry, p.read(dataAddr, 12))
		}
		p.groups = nil
		if x0, _, _ := p.trap(getgroups, 16, dataAddr); x0 != 1 || !slices.Equal(p.read(dataAddr, 4), le32(501)) {
			t.Errorf("getgroups of a process in its own group alone = %d: %x", x0, p.read(dataAddr, 4))
		}
	})
}
