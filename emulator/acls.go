package emulator

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"syscall"
)

// A file's access control list: the entries that say who may and may not do what beyond its
// mode. One is kept for a file under the home or a mount, as chmod_extended and fchmod_extended
// set it, said back by the stat calls that tell of a file's security, and handed down to what
// is made in a directory that has one, as the kernel's source has it (kauth_acl_inherit) and as
// measured on macOS 27.2.1. Lists live in memory and do not persist across data volume runs.
const (
	filesecMagic  = 0x012CC16D // what a file's security record starts with
	filesecNoACL  = 0xFFFFFFFF // the count of a record that has no list
	filesecHeader = 44         // the mark, two identifiers of 16 bytes, the count and the list's flags
	aceSize       = 24         // an entry: whom it names (16 bytes), its flags, and what it is of
	aclMost       = 128        // entries a list may have

	aceInherited    = 1 << 4 // it was handed down
	aceFileInherit  = 1 << 5 // handed down to files
	aceDirInherit   = 1 << 6 // and to directories
	aceLimitInherit = 1 << 7 // but no further
	aceOnlyInherit  = 1 << 8 // and is not of the directory itself
	aceInheritFlags = aceFileInherit | aceDirInherit | aceLimitInherit | aceOnlyInherit
)

// acl is a list's flags and its entries, each as the kernel has it.
type acl struct {
	flags   uint32
	entries [][]byte
}

// bytes is the list as it is in a security record, after the identifiers.
func (l *acl) bytes() []byte {
	out := le32(uint32(len(l.entries)), l.flags)
	for _, e := range l.entries {
		out = append(out, e...)
	}
	return out
}

// readFilesec reads the security a call gives for a file: nothing (0), that its list is to be
// taken off (1), or a record with a list. A record that does not start as one does, or has more
// entries than a list may, is EINVAL. A record that says it has no list is taken, as measured
// of a file that has none; what it does to a file that has one was not measured (none says
// whether the list stays), so it is told apart for the caller to stop there.
func (p *Process) readFilesec(addr uint64) (list *acl, remove, noList bool, errno int64) {
	switch addr {
	case 0:
		return nil, false, false, 0
	case 1:
		return nil, true, false, 0
	}
	head := p.read(addr, filesecHeader)
	count := le.Uint32(head[36:])
	switch {
	case le.Uint32(head) != filesecMagic:
		return nil, false, false, -eINVAL
	case count == filesecNoACL:
		return nil, false, true, 0
	case count > aclMost:
		return nil, false, false, -eINVAL
	}
	list = &acl{flags: le.Uint32(head[40:])}
	entries := p.read(addr+filesecHeader, uint64(count)*aceSize)
	for i := uint32(0); i < count; i++ {
		list.entries = append(list.entries, entries[i*aceSize:(i+1)*aceSize])
	}
	return list, false, false, 0
}

// readCreateFilesec reads a filesec_t passed to creation syscalls (open_extended, mkdir_extended,
// mkfifo_extended). Unlike chmod_extended, addr == 1 is NOT FILESEC_REMOVE_ACL and faults as a
// bad user address (EFAULT), as measured on macOS 27.2.1.
// limit(diverge): owner and group GUIDs in the filesec_t header are ignored on create; only the ACL entries are applied.
func (p *Process) readCreateFilesec(addr uint64) (*acl, int64) {
	if addr == 0 {
		return nil, 0
	}
	head := p.read(addr, filesecHeader)
	count := le.Uint32(head[36:])
	switch {
	case le.Uint32(head) != filesecMagic:
		return nil, -eINVAL
	case count == filesecNoACL:
		return nil, 0
	case count > aclMost:
		return nil, -eINVAL
	}
	list := &acl{flags: le.Uint32(head[40:])}
	entries := p.read(addr+filesecHeader, uint64(count)*aceSize)
	for i := uint32(0); i < count; i++ {
		list.entries = append(list.entries, entries[i*aceSize:(i+1)*aceSize])
	}
	return list, 0
}

// setACL gives a host file a list, or takes its list off: a list of no entries is none, as a
// Mac says of a file that was given one.
func (m *Machine) setACL(id hostFile, list *acl) {
	if m.acls[id] != nil || list != nil && len(list.entries) != 0 { // who may pass may differ (see permits)
		m.changed()
	}
	m.setNewACL(id, list)
}

// setNewACL is setACL of a file just made (see ownNew).
func (m *Machine) setNewACL(id hostFile, list *acl) {
	if list == nil || len(list.entries) == 0 {
		delete(m.acls, id)
	} else {
		m.acls[id] = list
	}
}

// filesec is the security record of a file: with its list if it has one, and saying that it has
// none if not. The identifiers of its owner and group are none, as the source has them for a
// file system that keeps none.
func (m *Machine) filesec(id hostFile, known bool) []byte {
	if !known {
		return filesecOf(nil)
	}
	return filesecOf(m.acls[id])
}

// filesecOf is the security record of a file that has list, or none.
func filesecOf(list *acl) []byte {
	head := append(le32(filesecMagic), make([]byte, 32)...)
	if list != nil {
		return append(head, list.bytes()...)
	}
	return append(head, le32(filesecNoACL, 0)...)
}

// inheritACL gives what was just made in a directory the entries of the directory's list that are
// handed down to its kind: marked as handed down, no longer for handing down alone, and not to
// be handed down again if they are a file's or limited to one step.
func (p *Process) inheritACL(t target, st *syscall.Stat_t) {
	var dir syscall.Stat_t
	if st.Mode&syscall.S_IFMT == syscall.S_IFLNK { // from the source, not measured: a link is made without what is handed down
		return
	}
	dirTarget := target{root: t.root, mt: t.mt, rel: filepath.Dir(t.rel)}
	if dirTarget.statRaw(true, &dir) != nil {
		return
	}
	from := p.m.acls[hostFileOf(&dir)]
	if from == nil {
		return
	}
	isDir := st.Mode&syscall.S_IFMT == syscall.S_IFDIR
	want := uint32(aceFileInherit)
	if isDir {
		want = aceDirInherit
	}
	list := &acl{}
	for _, e := range from.entries {
		flags := le.Uint32(e[16:])
		if flags&want == 0 {
			continue
		}
		flags = flags&^aceOnlyInherit | aceInherited
		if flags&aceLimitInherit != 0 || !isDir {
			flags &^= aceInheritFlags
		}
		entry := append([]byte(nil), e...)
		le.PutUint32(entry[16:], flags)
		list.entries = append(list.entries, entry)
	}
	p.m.setNewACL(hostFileOf(st), list)
}

// What an entry is, and the rights it is of (bsd/sys/kauth.h).
const (
	aceKindMask = 0xF
	acePermit   = 1
	aceDeny     = 2

	rightReadData      = 1 << 1  // to read a file, or list a directory
	rightWriteData     = 1 << 2  // to write a file, or add a file to a directory
	rightExecute       = 1 << 3  // to run a file, or search a directory
	rightDelete        = 1 << 4  // to delete this object
	rightAppendData    = 1 << 5  // to add a directory to a directory
	rightDeleteChild   = 1 << 6  // to take a name out of a directory
	rightWriteSecurity = 1 << 12 // to give a file a mode or a list
	rightsGeneric      = 0xF << 21
)

// The identifiers of no particular user or group, and the prefixes of those that are a user's
// or a group's by its number (kauth_wellknown_guid, and kauth_cred_cache_lookup where there is
// no resolver, which Libinfo's mbr_identifier_translate matches).
var (
	groupPrefix = []byte{0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef}
	userPrefix  = []byte{0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa}
)

const (
	wellKnownEverybody = 0x0000000C
	wellKnownNobody    = 0xFFFFFFFE
	wellKnownOwner     = 0x0000000A
	wellKnownGroup     = 0x00000010
)

// aclResult is what a list says of rights asked for: that they are allowed, or denied, or which
// of them it leaves to the file's mode.
type aclResult struct {
	allowed, denied bool
	residual        uint32
}

// evaluateACL is what a file's list says of rights a process asks for, as the kernel's
// kauth_acl_evaluate has it (from the source and not measured): entries only for handing down
// are passed over; one that denies any right asked for denies them all; those that permit take
// what they permit off what is left, and allow once nothing is; and what is left after the last
// is left to the mode. An entry is for the file's owner or its group, everybody or nobody, or
// a user or a group by its identifier, which on iOS and its kin, whose kernel has nobody to ask
// who an identifier is, is one only by its number: of another identifier, as the kernel has it,
// an entry that permits is taken not to be for the process and one that denies to be. On a Mac
// opendirectoryd says who another identifier is, which is not done here, and that stops.
func (p *Process) evaluateACL(list *acl, owner Owner, requested uint32) aclResult {
	embedded := p.cache.Platform.Embedded()
	residual := requested
	for _, e := range list.entries {
		flags, rights := le.Uint32(e[16:]), le.Uint32(e[20:])
		if flags&aceOnlyInherit != 0 {
			continue
		}
		kind := flags & aceKindMask
		switch {
		case kind == acePermit && residual&rights == 0, kind == aceDeny && requested&rights == 0:
			continue
		case kind != acePermit && kind != aceDeny:
			continue
		}
		if rights&rightsGeneric != 0 {
			p.unimplemented("an access control list's entry of generic rights", []uint64{uint64(rights)})
			return aclResult{denied: true}
		}
		var applies bool
		id := e[:16]
		number := binary.BigEndian.Uint32(id[12:])
		switch group, user := bytes.Equal(id[:12], groupPrefix), bytes.Equal(id[:12], userPrefix); {
		case group && number == wellKnownOwner:
			applies = p.uid == owner.UID
		case group && number == wellKnownGroup:
			applies = p.inGroup(owner.GID)
		case group && number == wellKnownEverybody:
			applies = true
		case group && number == wellKnownNobody:
		case group:
			// Numeric group GUIDs name the process's primary or supplemental
			// groups (diraclops.c). A missing GUID is not a membership.
			// limit(divergence): macOS ACL checks lack supplementary groups known only to opendirectoryd.
			applies = p.inGroup(number)
		case embedded && user && number == p.uid:
			applies = true
		case embedded:
			applies = kind == aceDeny // the kernel cannot say whose it is
		default:
			p.unimplemented("an access control list's identifier requiring opendirectoryd to resolve membership", nil)
			return aclResult{denied: true}
		}
		if !applies {
			continue
		}
		if kind == aceDeny {
			return aclResult{denied: true}
		}
		if residual &^= rights; residual == 0 {
			return aclResult{allowed: true}
		}
	}
	return aclResult{residual: residual}
}

// permitsRemoval follows vnode_authorize_delete in bsd/vfs/vfs_subr.c.
// An explicit decision on the object takes precedence over its parent.
// Only a deferral to mode bits also asks about the sticky bit. See diraclops.c.
func (p *Process) permitsRemoval(dir, child fileInfo) bool {
	if p.uid == 0 {
		return true
	}
	for _, item := range []struct {
		file  fileInfo
		right uint32
	}{{child, rightDelete}, {dir, rightDeleteChild}} {
		if item.file.acl != nil {
			owner := p.m.ownerOf(item.file)
			r := p.evaluateACL(item.file.acl, owner, item.right)
			if r.allowed || r.denied {
				return r.allowed || p.uid == owner.UID && p.ignoresPermissions()
			}
		}
	}
	owner := p.m.ownerOf(dir)
	return p.permitsByMode(dir, owner.UID, owner.GID, 2) &&
		(dir.mode&syscall.S_ISVTX == 0 || p.uid == owner.UID || p.uid == p.m.ownerOf(child).UID)
}

// aclParentWrite bridges a guest ACL grant beyond the backing directory's
// owner mode. Call only after authorization. Pin the writable mount's own
// directory for both changes, never a snapshot base or a guest-supplied
// absolute path. The defer runs before returning from the filesystem call.
func (p *Process) aclParentWrite(t target) func() {
	return p.aclDirectoryMode(t, filepath.Dir(t.rel), 0o600)
}

// os.Root needs a read handle to inspect the child of a search-only
// backing directory. Guest traversal has already checked search permission.
// The write grant, if any, comes separately after checking the child.
func (p *Process) aclParentSearch(t target) func() {
	return p.aclDirectoryMode(t, filepath.Dir(t.rel), 0o400)
}

func (p *Process) aclDirectoryMode(t target, rel string, need uint32) func() {
	noop := func() {}
	if len(p.m.acls) == 0 || t.root == nil || t.rel == "." || p.blocked != 0 {
		return noop
	}
	if need&0o200 != 0 && t.mt.hasOverlay() && !t.mt.inUpper(rel) && t.ensureParentUpper(p) != nil {
		return noop
	}
	var st syscall.Stat_t
	if statInRoot(t.root, rel, true, &st) != nil || uint32(st.Mode)&need == need || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return noop
	}
	id := hostFileOf(&st)
	if p.m.acls[id] == nil {
		var child syscall.Stat_t
		if t.statRaw(false, &child) != nil || p.m.acls[hostFileOf(&child)] == nil {
			return noop
		}
	}
	h, err := openInRoot(t.root, rel, aclSearch, 0)
	if err != nil {
		return noop
	}
	if syscall.Fstat(h, &st) != nil || hostFileOf(&st) != id || st.Uid != uint32(os.Geteuid()) ||
		st.Mode&0o6000 != 0 || chmodACLDirectory(h, uint32(st.Mode&0o1777)|need) != nil {
		syscall.Close(h)
		return noop
	}
	return func() {
		defer syscall.Close(h)
		if err := chmodACLDirectory(h, uint32(st.Mode&0o7777)); err != nil {
			p.unimplemented("restoring the backing directory mode after an ACL-authorized name change", nil)
		}
	}
}
