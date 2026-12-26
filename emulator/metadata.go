package emulator

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// What a guest changes about a file other than its bytes: its mode, owner and dates, its
// extended attributes, and the locks on it. Only files under the home and the mounts can be
// changed, as on a real system where everything else is the sealed, read-only system volume.

const (
	eROFS        = 30
	eNAMETOOLONG = 63
	eNOTCAPABLE  = 107

	lockShared    = 1 // LOCK_SH
	lockExclusive = 2 // LOCK_EX
	lockNonblock  = 4 // LOCK_NB
	lockUnlock    = 8 // LOCK_UN

	xattrNoFollow   = 0x1 // XATTR_NOFOLLOW
	xattrCreate     = 0x2 // XATTR_CREATE
	xattrReplace    = 0x4 // XATTR_REPLACE
	xattrOptions    = 0x3F
	xattrMaxName    = 127                      // XATTR_MAXNAMELEN
	xattrMaxValue   = 1 << 20                  // what this emulator keeps of one attribute
	resourceFork    = "com.apple.ResourceFork" // the one attribute read and written at a position
	attrCmnCrTime   = 0x200
	attrCmnModTime  = 0x400
	attrCmnAccTime  = 0x1000
	attrCmnFndrInfo = 0x4000
	finderInfo      = "com.apple.FinderInfo" // the attribute Finder info is, when it is not all zeros
	attrCmnOwnerID  = 0x8000
	attrCmnGroupID  = 0x10000
	attrCmnAccMask  = 0x20000
	attrCmnFlags    = 0x40000
	attrCmnSecurity = 0x400000
	attrSetSupports = attrCmnCrTime | attrCmnModTime | attrCmnAccTime | attrCmnFndrInfo | attrCmnOwnerID | attrCmnGroupID | attrCmnAccMask | attrCmnFlags | attrCmnSecurity
)

// hostFile is a host file as the host knows it, whatever the guest calls it.
type hostFile struct{ dev, ino uint64 }

// hostFileOf is the host file a stat describes.
func hostFileOf(st *syscall.Stat_t) hostFile { return hostFile{uint64(st.Dev), st.Ino} }

// changeable is the file under the home or a mount that a path names, or why a call that changes
// a file cannot change it: ENOENT; for the system volume and what is made up beside it, EPERM as a
// user who does not own those files is told, or EROFS for root; or EPERM for the host files that
// are not the guest's (its own executable, the devices).
func (p *Process) changeable(path string, follow bool) (target, hostFile, int64) {
	return p.changeableMode(path, follow, true)
}

func (p *Process) changeableMeta(path string, follow bool) (target, hostFile, int64) {
	return p.changeableMode(path, follow, false)
}

func (p *Process) changeableMode(path string, follow, materialize bool) (target, hostFile, int64) {
	t, ok := p.resolveMode(path, materialize)
	if follow {
		t, ok = p.followedMode(t, ok, materialize)
	}
	switch {
	case !ok:
		return t, hostFile{}, -eNOENT
	case t.root == nil && t.kind == hostFD:
		return t, hostFile{}, -ePERM
	case t.root == nil:
		// limit(unmeasured): the data volume's root (/System/Volumes/Data) is not kept on the host, and is taken to be the system volume's here; what changing it says on a Mac was not measured.
		return t, hostFile{}, p.systemVolume()
	}
	var st syscall.Stat_t
	if err := t.statRaw(follow, &st); err != nil {
		return t, hostFile{}, hostErrno(err)
	}
	return t, hostFileOf(&st), 0
}

const flagCompressed = 0x20 // UF_COMPRESSED

// APFS clears UF_COMPRESSED on a writable open, even before the
// first write. Reading a deferred file to populate it is not such an open.
func (m *Machine) openedForWrite(path string, host int) {
	if len(m.flags) == 0 {
		return
	}
	var st syscall.Stat_t
	if syscall.Fstat(host, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return
	}
	id := hostFileOf(&st)
	if m.flags[id]&flagCompressed != 0 {
		m.flags[id] &^= flagCompressed
		if m.flags[id] == 0 {
			delete(m.flags, id)
		}
		m.recordFlags(path, id)
	}
}

// chflags gives a file under the home or a mount the flags it carries beside its mode, all of
// them at once, as chflags and setattrlist do. A user's flags (the low 16 bits) are kept and
// said back by stat and getattrlist, as measured on macOS 27.2.1: hidden, not to be dumped,
// opaque, and bits that name nothing. The system's are refused a user (EPERM), as measured.
// From the kernel's source and not measured: a user is refused of a file that is not its own.
// Nothing here acts on a flag, so those the kernel acts on stop the run: a file that may not be
// changed or only added to, one that is compressed or tracked, and any of the system's set by
// root but that a file is restricted (see flagRestricted), with which goes that it is in a
// vault (see flagVault), and the one dirhelper sets on the folders it makes, that a file may not
// be unlinked: root sets it and still removes the file, as measured in a virtual machine (macOS
// 27.2, with SIP off there; with it on, whether root still may was not measured).
func (p *Process) chflags(path string, id hostFile, flags uint32, a []uint64) (errno int64) {
	before := p.m.flags[id]
	defer func() {
		if errno == 0 && before != p.m.flags[id] {
			p.m.recordFlags(path, id)
		}
	}()

	const user, acted = 0xffff, 0x2 | 0x4 | 0x40 | 0x80 // UF_SETTABLE; UF_IMMUTABLE, UF_APPEND, UF_TRACKED, UF_DATAVAULT
	switch {
	case p.uid != 0 && p.m.owned(id).UID != p.uid:
		return -ePERM
	case flags&^user != 0 && p.uid != 0:
		return -ePERM
	case flags&flagCompressed != 0 && before&flagCompressed == 0 && p.m.xattrs[id]["com.apple.decmpfs"] != nil:
		p.unimplemented(fmt.Sprintf("chflags to %#x, of a file that says how it is compressed", flags), a)
		return -eNOSYS
	}
	// Compressed, of a file with nothing to say how it is, is taken and not kept, as measured
	// of a file and a directory: it is how tar unpacks every file.
	if before&flagCompressed == 0 {
		flags &^= flagCompressed
	}
	if p.m.flags[id]&(flagVault|flagRestricted) != 0 && p.uid != 0 {
		p.unimplemented(fmt.Sprintf("chflags to %#x of a file that is restricted or in a data vault, by a user, which was not measured", flags), a)
		return -eNOSYS
	}
	if p.uid != 0 && flags&flagVault != 0 {
		// A user may not make a vault of its own file or directory, as measured, but for one
		// it has marked with a class of storage it holds the entitlement for: so a user's lsd
		// makes the vault its database is kept in (see sandboxStorageClass, and not measured
		// either, for the same reason).
		class, marked := p.m.xattrs[id][rootlessAttribute]
		if !marked || flags != flagVault || !p.hasEntitlementAny("com.apple.rootless.storage."+string(class)) {
			return -ePERM
		}
		p.m.flags[id] = flags
		return 0
	}
	// Root sets and clears both, of a file of any class of storage or of none, as measured in a
	// virtual machine with SIP off (macOS 27.2) and not with it on.
	if p.uid == 0 && flags&^user&^flagRestricted == 0 && flags&acted&^flagVault == 0 && flags&(flagVault|flagRestricted) != 0 {
		p.m.flags[id] = flags
		return 0
	}
	if flags&^(user|flagNoUnlink) != 0 || flags&acted != 0 {
		p.unimplemented(fmt.Sprintf("chflags to %#x, flags the kernel acts on", flags), a)
		return -eNOSYS
	}
	if flags == 0 {
		delete(p.m.flags, id)
	} else {
		p.m.flags[id] = flags
	}
	return 0
}

// flagRestricted is the flag that a file is the system's to change and nobody else's
// (SF_RESTRICTED). A program of the system's that keeps a class of storage makes a directory,
// gives it the class (see sandboxStorageClass) and then this flag, as mobileassetd does of its
// folders under /System/Library/AssetsV2: on a Mac those carry the flag and the class, and are
// written by the program that keeps the class. So root sets the flag on a file whose class the
// program has the entitlement for, and it is said back. What it then keeps others from, as
// measured natively of a user in such a directory that everyone may write by its mode: a file,
// a directory or a link made in it, and being told that it may be written, are EPERM
// (restricted). Root is kept from none of it, with the class or without, as measured in a virtual
// machine with SIP off and not with it on. What was not measured stops: a name there taken out
// or moved by a user.
const flagRestricted = 0x80000

// flagVault is the flag that a file is in a data vault (UF_DATAVAULT): only a program that
// keeps its class of storage reads it. As with flagRestricted, a program of the system's gives a
// directory its class and then this flag, as ManagedClient does of
// /var/db/ConfigurationProfiles/Store, which on a Mac carries the flag and the class: so root
// sets it on a file whose class the program has the entitlement for. A user is refused setting
// it on a file or a directory of its own (EPERM), as measured natively. What is made in such a
// directory or moved into it carries the flag, and the restricted one likewise, and keeps it
// when moved out, as measured in a virtual machine (macOS 27.2). A Mac refuses a user who asks
// about a vault or opens it (EPERM, as measured of that directory), and each other call of a
// user's was not measured, so anything a user asks of a vault's file stops (see describe). Root
// reads and writes a vault, sets the flag on any directory and clears it, as measured in a
// virtual machine with SIP off and not with it on.
const flagVault = 0x80

// keepsVault says whether a user's program keeps the class of storage of the data vault a path
// is, or is in: it holds the entitlement for the class the vault's directory is marked with, as
// a user's lsd does for the vault of its database.
//
// limit(unmeasured): that a user's program holding com.apple.rootless.storage.<class> reads and writes a data vault of that class is taken from what a Mac's own programs do (a user's lsd keeps its database in one) and was not measured: no probe can hold the entitlement
func (p *Process) keepsVault(path string) bool {
	for at := p.absolute(path); ; at = pathpkg.Dir(at) {
		if _, id, errno := p.changeableMeta(at, false); errno == 0 {
			if class, marked := p.m.xattrs[id][rootlessAttribute]; marked {
				return p.hasEntitlementAny("com.apple.rootless.storage." + string(class))
			}
			if p.m.flags[id]&flagVault == 0 {
				return false
			}
		}
		if at == "/" || at == "." {
			return false
		}
	}
}

// keepsStorageOf is whether the program keeps the class of storage a file is of: its own, or
// that of the nearest directory above it that has one, as the files in a Mac's vaults have
// none of their own.
func (p *Process) keepsStorageOf(path string, id hostFile) bool {
	for {
		if _, has := p.m.xattrs[id][rootlessAttribute]; has {
			return p.keepsClassOf(id)
		}
		above := filepath.Dir(path)
		if above == path {
			return false
		}
		path = above
		var errno int64
		if _, id, errno = p.changeableMeta(path, true); errno != 0 {
			id = hostFile{}
		}
	}
}

// keepsClassOf is whether the program has the entitlement for the class of storage a file was
// given.
func (p *Process) keepsClassOf(id hostFile) bool {
	class, has := p.m.xattrs[id][rootlessAttribute]
	return has && strings.Contains(p.entitlements, "<key>com.apple.rootless.storage."+string(class)+"</key>")
}

// restricted is why a name may not be added to a directory (or, with taking, taken out of it)
// that was given the flag that it is restricted: 0 if it may, or if the directory has no such
// flag. Only a directory kept here is asked; the system volume's own are refused elsewhere.
func (p *Process) restricted(dir string, taking bool) int64 {
	_, id, errno := p.changeableMeta(dir, true)
	switch {
	case errno != 0 || p.m.flags[id]&flagRestricted == 0, p.uid == 0: // root, whatever it keeps, as measured with SIP off
		return 0
	case !taking:
		return -ePERM
	}
	p.unimplemented("a name taken out of a directory that is restricted, by a user, which was not measured", nil)
	return -eNOSYS
}

// sysChflags is chflags(path, flags), and sysFchflags the same of an open file.
func sysChflags(p *Process, a []uint64) int64 {
	t, id, errno := p.changeable(p.cstr(a[0]), true)
	if errno != 0 {
		return errno
	}
	if up, err := t.copyUp(p); err != nil {
		return hostErrno(err)
	} else if up {
		_, id, errno = p.changeable(p.cstr(a[0]), true)
		if errno != 0 {
			return errno
		}
	}
	return p.chflags(t.path, id, uint32(a[1]), a)
}

func sysFchflags(p *Process, a []uint64) int64 {
	if sf, ok := p.fds[a[0]].(*symlinkFD); ok {
		if sf.root == nil {
			return p.systemVolume()
		}
		var st syscall.Stat_t
		if err := statInRoot(sf.root, sf.rel, false, &st); err != nil {
			return hostErrno(err)
		}
		return p.chflags(sf.path, hostFileOf(&st), uint32(a[1]), a)
	}
	f, id, errno := p.changeableFD(a[0])
	if errno != 0 {
		return errno
	}
	if p.ensureFDUpper(f) {
		_, id, errno = p.changeableFD(a[0])
		if errno != 0 {
			return errno
		}
	}
	return p.chflags(f.path, id, uint32(a[1]), a)
}

const atNoFollowAny = 0x800 // AT_SYMLINK_NOFOLLOW_ANY

// metadataAt checks the flags before touching the path or redirecting
// /dev/fd/N to the underlying descriptor. XNU fchmodat and fchownat,
// and fchflagsat on macOS 27, agree on these bits (atflags.c).
func (p *Process) metadataAt(dirfd, path, flags uint64, byFD func(uint64) int64, change func(string, bool) int64) int64 {
	const noFollow, beneath = 0x20, 0x2000
	if flags&^(noFollow|atNoFollowAny|beneath) != 0 {
		return -eINVAL
	}
	resolved, follow, errno := p.metadataPath(dirfd, path, flags&noFollow != 0, flags&atNoFollowAny != 0, flags&beneath != 0)
	if errno != 0 {
		return errno
	}
	if n, ok := p.descriptorAt(resolved); ok {
		if _, link := standardLink(p.absoluteLink(resolved)); !follow && link {
			p.unimplemented("changing a standard descriptor symlink itself", nil)
			return -eNOSYS
		}
		return byFD(n)
	}
	return change(resolved, follow)
}

// metadataPath applies nameiat's common rules after decoding either
// AT_* or FSOPT_* flags. The two families use different bits for BENEATH.
func (p *Process) metadataPath(dirfd, path uint64, noFollow, noLinks, beneath bool) (string, bool, int64) {
	name := p.cstr(path)
	if beneath && strings.HasPrefix(name, "/") {
		return "", false, -eNOTCAPABLE
	}
	// nameiat checks a relative path's descriptor even for an empty string.
	if name == "" && int32(dirfd) != atFDCWD {
		if _, errno := p.descriptorDirectory(uint64(uint32(dirfd))); errno != 0 {
			return "", false, errno
		}
	}
	follow := !noFollow && !noLinks || asDirectory(name)
	if noLinks || beneath {
		resolved, errno := p.metadataWalk(dirfd, name, follow, noLinks, beneath)
		return resolved, follow, errno
	}
	resolved, errno := p.at(dirfd, path)
	return resolved, follow, errno
}

// metadataWalk tests each component before interpreting a subsequent "..".
// A missing component or a file in the way thus wins over a later escape.
// NOFOLLOW_ANY permits a final symlink but never a traversal through it.
func (p *Process) metadataWalk(dirfd uint64, name string, follow, noLinks, beneath bool) (string, int64) {
	if name == "" {
		return "", -eNOENT
	}
	base := "/"
	if !strings.HasPrefix(name, "/") {
		base = p.workingDirectory()
		if int32(dirfd) != atFDCWD {
			var errno int64
			base, errno = p.descriptorDirectory(uint64(uint32(dirfd)))
			if errno != 0 {
				return "", errno
			}
		}
		base = p.physical(base)
		p.from(base)
	}
	cur := base
	links := 0
	for name != "" {
		part, rest, more := strings.Cut(name, "/")
		name = rest
		switch part {
		case "", ".":
			continue
		case "..":
			if beneath && cur == base {
				return "", -eNOTCAPABLE
			}
			cur = pathpkg.Dir(cur)
			continue
		}
		next := pathpkg.Join(cur, part)
		if !more && !follow {
			return next, 0
		}
		_, info, errno := p.describePath("lstat", next, false)
		if errno != 0 {
			return "", errno
		}
		if info.mode&syscall.S_IFMT == syscall.S_IFLNK {
			if noLinks || links >= 32 {
				return "", -eLOOP
			}
			links++
			to, ok := p.readLinkGuest(next)
			if !ok {
				return "", -eNOENT
			}
			if strings.HasPrefix(to, "/") {
				return "", -eNOTCAPABLE // only BENEATH follows links here
			}
			name = to
			if more {
				name += "/" + rest
			}
			continue
		}
		if more {
			if info.mode&syscall.S_IFMT != syscall.S_IFDIR {
				return "", -eNOTDIR
			}
			if p.uid != 0 && !p.permits(info, 1) {
				return "", -eACCES
			}
		}
		cur = next
	}
	return cur, 0
}

func sysFchflagsat(p *Process, a []uint64) int64 {
	return p.metadataAt(a[0], a[1], a[3], func(fd uint64) int64 {
		return sysFchflags(p, []uint64{fd, a[2]})
	}, func(path string, follow bool) int64 {
		t, id, errno := p.changeableMeta(path, follow)
		if errno != 0 {
			return errno
		}
		if up, err := t.copyUp(p); err != nil {
			return hostErrno(err)
		} else if up {
			t, id, errno = p.changeableMeta(path, follow)
			if errno != 0 {
				return errno
			}
		}
		return p.chflags(t.path, id, uint32(a[2]), a)
	})
}

// systemVolume is why a file of the system volume cannot be changed: its files are root's, so a
// user is refused for not owning them before the volume is found to be read-only.
func (p *Process) systemVolume() int64 {
	if p.uid != 0 {
		return -ePERM
	}
	return -eROFS
}

// changeableFD is changeable for an open descriptor.
func (p *Process) changeableFD(n uint64) (*hostFileFD, hostFile, int64) {
	f := p.fds[n]
	if f == nil {
		return nil, hostFile{}, -eBADF
	}
	path := f.base().path
	if path != "" {
		p.from(path) // it is the file itself, whatever leads to it now (see blockedAt)
	}
	hf, isHost := f.(*hostFileFD)
	_, isStdio := f.(*stdioFile)
	switch _, writable := p.writableTarget(path); {
	case isNoFileFD(f): // a pipe, a socket or a kqueue is no file, as measured of fchmod and fchmod_extended
		return nil, hostFile{}, -eINVAL
	case isHost && path != "" && writable:
	case isHost || isStdio:
		return nil, hostFile{}, -ePERM
	default:
		return nil, hostFile{}, p.systemVolume()
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(hf.host, &st); err != nil {
		return nil, hostFile{}, hostErrno(err)
	}
	return hf, hostFileOf(&st), 0
}

// fileMode is a mode's permission bits as Go says them.
func fileMode(mode uint64) os.FileMode {
	m := os.FileMode(mode & 0o777)
	if mode&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if mode&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if mode&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m
}

// hostPerm is the mode os.Root gives the host for a FileMode (syscallMode in package os):
// fileMode the other way.
func hostPerm(m os.FileMode) uint32 {
	o := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		o |= syscall.S_ISUID
	}
	if m&os.ModeSetgid != 0 {
		o |= syscall.S_ISGID
	}
	if m&os.ModeSticky != 0 {
		o |= syscall.S_ISVTX
	}
	return o
}

func sysChmod(p *Process, a []uint64) int64 {
	t, id, errno := p.changeable(p.cstr(a[0]), true)
	if errno != 0 {
		return errno
	}
	if errno := p.mayChangeMode(id); errno != 0 {
		return errno
	}
	return p.chmodAt(t, fileMode(a[1]), true)
}

// mayChangeMode is whether who asks may give a file a mode (vnode_authattr's
// KAUTH_VNODE_WRITE_SECURITY): root may, and the file's owner, even of a file whose list denies
// it that, and one the file's list allows it; anyone else is refused (EPERM), also when the mode
// is the one the file has, as measured on macOS 27.2 of chmod, fchmod, fchmodat and chmodx_np
// (chmod_extended). setattrlist refuses it otherwise (see sysSetattrlist).
func (p *Process) mayChangeMode(id hostFile) int64 {
	return p.mayChangeModeOf(p.m.owned(id), p.m.acls[id])
}

// mayChangeModeOf is mayChangeMode of a file that is no host file's, by its owner and list.
func (p *Process) mayChangeModeOf(owner Owner, list *acl) int64 {
	if p.uid == 0 || p.uid == owner.UID {
		return 0
	}
	if list != nil && p.evaluateACL(list, owner, rightWriteSecurity).allowed {
		return 0
	}
	return -ePERM
}

// chmodAt changes the permissions of a file under the home or a mount, which are from then on
// what the host's file has, whatever a template said of it before.
func (p *Process) chmodAt(t target, mode os.FileMode, follow bool) int64 {
	var st syscall.Stat_t
	if err := t.statRaw(follow, &st); err != nil {
		return hostErrno(err)
	}
	bits := hostPerm(mode)
	if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		// The link itself, of a caller that does not follow one: its mode is kept here and
		// the host's link left as it is, since the host follows a link by its name whatever
		// is asked of it (os.Root). As measured, a link keeps the mode it
		// is given, and one that may not be read is still followed.
		p.m.said[hostFileOf(&st)] = uint16(bits)
		p.m.modeChanged(t, hostFileOf(&st))
		return 0
	}
	if up, err := t.copyUp(p); err != nil {
		return hostErrno(err)
	} else if up {
		if err := statInRoot(t.root, t.rel, follow, &st); err != nil {
			return hostErrno(err)
		}
	}
	errno := p.applyMode(&st, bits, func(host uint32) error {
		return t.root.Chmod(t.rel, fileMode(uint64(host)))
	})
	if errno == 0 {
		p.m.modeChanged(t, hostFileOf(&st))
	}
	return errno
}

// chmodFD is chmodAt of an open file.
func (p *Process) chmodFD(host int, mode uint32) int64 {
	var st syscall.Stat_t
	if err := syscall.Fstat(host, &st); err != nil {
		return hostErrno(err)
	}
	return p.applyMode(&st, mode, func(bits uint32) error { return syscall.Fchmod(host, bits) })
}

// applyMode separates guest permissions from those needed by the
// backing store. Host group membership can silently strip S_ISGID.
// Never apply the guest's set-ID bits to the backing file.
func (p *Process) applyMode(st *syscall.Stat_t, mode uint32, chmod func(uint32) error) int64 {
	id := hostFileOf(st)
	was := uint32(st.Mode) & 0o7777
	if said, ok := p.m.said[id]; ok {
		was = uint32(said)
	}
	host := mode &^ 0o6000
	if st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
		// os.Root needs owner read and search permission to traverse a
		// directory. A guest root-owned directory must remain writable.
		// limit(unmeasured): Guest root bypasses owner write permission on directories as in XNU.
		host |= 0o500
		if p.m.owned(id).UID == 0 {
			host |= 0o200
		}
	}
	if err := chmod(host); err != nil {
		return hostErrno(err)
	}
	// A coarse host ctime may still be the one from an earlier
	// writeback. A distinct ctime will supersede this on the next stat.
	if _, saved := p.m.mappedTimes[id]; saved || p.m.mappedFiles[id] != nil {
		raw := fileTimes(st)
		t := p.m.visibleTimes(id, raw)
		p.m.keepTimes(id, raw, t[1], time.Now().UnixNano())
	}
	if host != mode {
		p.m.said[id] = uint16(mode & 0o7777)
	} else {
		delete(p.m.said, id)
	}
	// Only who may search a directory decides who may pass it (see searchable).
	if st.Mode&syscall.S_IFMT == syscall.S_IFDIR && (was^mode)&0o111 != 0 {
		p.m.changed()
	}
	return 0
}

// Successful nonempty writes clear set-ID bits. Resizing alone leaves
// them intact (chgrp.c). The backing file already has the cleared mode.
func (p *Process) wroteRegular(f *hostFileFD, id hostFile) {
	// Even on a host where this write lands in the same clock tick
	// as a mapped writeback, the descriptor's write wins.
	delete(p.m.mappedTimes, id)
	if p.m.said[id]&0o6000 == 0 {
		return
	}
	delete(p.m.said, id) // of a regular file, whose mode lets nobody pass a directory or not
	if t, ok := p.writableTarget(f.path); ok {
		var st syscall.Stat_t
		if t.statRaw(true, &st) == nil && hostFileOf(&st) == id {
			p.m.modeChanged(t, id)
		}
	}
}

// sysFchmodat is fchmodat(directory, path, mode, flags): chmod of a path from a directory, of
// the link itself if asked (AT_SYMLINK_NOFOLLOW).
func sysFchmodat(p *Process, a []uint64) int64 {
	return p.metadataAt(a[0], a[1], a[3], func(fd uint64) int64 {
		return sysFchmod(p, []uint64{fd, a[2]})
	}, func(path string, follow bool) int64 {
		t, id, errno := p.changeable(path, follow)
		if errno != 0 {
			return errno
		}
		if errno := p.mayChangeMode(id); errno != 0 {
			return errno
		}
		return p.chmodAt(t, fileMode(a[2]), follow)
	})
}

// sysFchmodExtended is fchmod_extended(descriptor, user, group, mode, security), which sets
// whichever of them it is given: KAUTH_UID_NONE and KAUTH_GID_NONE (-101) are no user and no
// group, all ones no mode, and nothing no security. gzip and cp call it with what they found of
// the file they copied, and a library that sets a file's access control list (see acls.go) with
// that alone.
func sysFchmodExtended(p *Process, a []uint64) int64 {
	change, errno := p.readExtended(a)
	if errno != 0 {
		return errno
	}
	if f, ok := p.fds[a[0]].(*pipeFD); ok && f.pipe.fifo {
		return p.fifoChmodExtended(f, a, change)
	}
	f, id, errno := p.changeableFD(a[0])
	if errno != 0 {
		return errno
	}
	if errno := p.extendedRefused(id, a, change); errno != 0 {
		return errno
	}
	if p.ensureFDUpper(f) {
		f, id, errno = p.changeableFD(a[0])
		if errno != 0 {
			return errno
		}
	}
	return p.ownerChangedFD(f, id, func() int64 {
		return p.chmodExtended(id, a, change, func(mode uint32) int64 {
			return p.modeChangedFD(f, id, func() int64 { return p.chmodFD(f.host, mode) })
		}, func() int64 { return p.clearSetIDs(id, target{}, false, f) })
	})
}

// sysChmodExtended is chmod_extended(path, user, group, mode, security): the same of a path.
func sysChmodExtended(p *Process, a []uint64) int64 {
	change, errno := p.readExtended(a)
	if errno != 0 {
		return errno
	}
	return p.chmodExtendedAt(p.cstr(a[0]), true, a, change)
}

// chmodExtendedAt is chmod_extended of a path, of what a link at its end leads to if asked.
func (p *Process) chmodExtendedAt(path string, follow bool, a []uint64, change extended) int64 {
	changeable := func() (target, hostFile, int64) {
		if follow {
			return p.changeable(path, true)
		}
		return p.changeableMeta(path, false)
	}
	t, id, errno := changeable()
	if errno != 0 {
		return errno
	}
	if errno := p.extendedRefused(id, a, change); errno != 0 {
		return errno
	}
	if up, err := t.copyUp(p); err != nil {
		return hostErrno(err)
	} else if up {
		t, id, errno = changeable()
		if errno != 0 {
			return errno
		}
	}
	return p.ownerChanged(t, id, func() int64 {
		return p.chmodExtended(id, a, change, func(mode uint32) int64 { return p.chmodAt(t, fileMode(uint64(mode)), follow) }, func() int64 { return p.clearSetIDs(id, t, follow, nil) })
	})
}

// extended is the security chmod_extended and fchmod_extended were given.
type extended struct {
	list           *acl
	remove, noList bool
}

func (p *Process) readExtended(a []uint64) (extended, int64) {
	list, remove, noList, errno := p.readFilesec(a[4])
	return extended{list, remove, noList}, errno
}

// chmodExtended sets what chmod_extended and fchmod_extended were given of a host file: all of
// it or none, as the kernel asks leave for the whole before it changes anything, which its
// callers have asked (extendedRefused). A user or a group given, changed or not, takes the
// set-ID bits off a mode that was not given (vnode_authattr, for root too; measured of a user's
// own FIFO, tests/kernel/io/fifomodex.c).
func (p *Process) chmodExtended(id hostFile, a []uint64, change extended, chmod func(mode uint32) int64, clearSetIDs func() int64) int64 {
	mode := uint32(a[3])
	if mode != ^uint32(0) {
		if errno := chmod(mode & 0o7777); errno != 0 {
			return errno
		}
	} else if ownerGiven(a) {
		if errno := clearSetIDs(); errno != 0 {
			return errno
		}
	}
	p.m.own(id, p.extendedOwner(id, a))
	if change.list != nil || change.remove {
		p.m.setACL(id, change.list)
	}
	return 0
}

// extendedOwner is whom a file belongs to once chmod_extended has given it the user and group
// it was given (KAUTH_UID_NONE and KAUTH_GID_NONE, -101, leaving them).
func (p *Process) extendedOwner(id hostFile, a []uint64) Owner {
	return extendedOwnerOf(p.m.owned(id), a)
}

// extendedOwnerOf is extendedOwner of a file that belongs to owner.
func extendedOwnerOf(owner Owner, a []uint64) Owner {
	next := owner
	if uid := uint32(a[1]); uid != kauthUIDNone {
		next.UID = uid
	}
	if gid := uint32(a[2]); gid != kauthGIDNone {
		next.GID = gid
	}
	return next
}

// ownerGiven is whether chmod_extended was given a user or a group.
func ownerGiven(a []uint64) bool { return uint32(a[1]) != kauthUIDNone || uint32(a[2]) != kauthGIDNone }

// extendedRefused is whether chmod_extended may not change what it was given of a file, which it
// is asked before any of it is changed, and before a file of an overlay's base is copied up. A
// user or group of all ones is no "leave it" but a user, which a user may not give a file to
// (EPERM, as measured). A mode and a list are given by those who may give a mode (see
// mayChangeMode): of another's file and FIFO, chmodx_np and fchmodx_np of a mode, a list or both
// are EPERM, and allowed where its list lets the caller write security, as measured on macOS 27.2.
// The user and group a file has, given with no mode, are no change and are let be by anyone,
// taking the set-ID bits off (vnode_authattr's clear_suid and clear_sgid need no right; measured
// of chmodx_np and fchmodx_np by a user of root's file and FIFO, there and unlinked).
func (p *Process) extendedRefused(id hostFile, a []uint64, change extended) int64 {
	return p.extendedRefusedOf(p.m.owned(id), p.m.acls[id], a, change)
}

// extendedRefusedOf is extendedRefused of a file that belongs to owner and has list.
func (p *Process) extendedRefusedOf(owner Owner, list *acl, a []uint64, change extended) int64 {
	uid, gid, mode := uint32(a[1]), uint32(a[2]), uint32(a[3])
	next := extendedOwnerOf(owner, a)
	lists := change.list != nil || change.remove || change.noList
	switch {
	case next != owner && p.uid != 0:
		return -ePERM
	case (lists || mode != ^uint32(0)) && p.mayChangeModeOf(owner, list) != 0:
		return -ePERM
	case change.noList && list != nil:
		p.unimplemented("a security record that says it has no list, given for a file that has one", a)
		return -eNOSYS
	case next != owner && (uid == ^uint32(0) || gid == ^uint32(0)):
		p.unimplemented("root giving a file to the user or group that is all ones", a)
		return -eNOSYS
	}
	return 0
}

func sysFchmod(p *Process, a []uint64) int64 {
	if f, ok := p.fds[a[0]].(*pipeFD); ok && f.pipe.fifo {
		return p.fifoChmod(f, uint16(a[1]))
	}
	f, id, errno := p.changeableFD(a[0])
	if errno != 0 {
		return errno
	}
	if errno := p.mayChangeMode(id); errno != 0 {
		return errno
	}
	if p.ensureFDUpper(f) {
		f, id, errno = p.changeableFD(a[0])
		if errno != 0 {
			return errno
		}
	}
	return p.modeChangedFD(f, id, func() int64 { return p.chmodFD(f.host, uint32(a[1]&0o7777)) })
}

// ownerOf is who a file belongs to: the guests' user, which is all that can be said of the host
// files the home and the mounts are, unless a process that is another user made it, or root gave
// it away.
func (m *Machine) ownerOf(i fileInfo) Owner {
	if i.owner != nil {
		return *i.owner
	}
	return Owner{m.user.uid, m.user.gid}
}

// owned is ownerOf for a host file.
func (m *Machine) owned(id hostFile) Owner {
	if owner, ok := m.owners[id]; ok {
		return owner
	}
	return Owner{m.user.uid, m.user.gid}
}

// own records whom a host file belongs to.
func (m *Machine) own(id hostFile, owner Owner) {
	if m.owned(id) != owner {
		m.changed()
	}
	m.ownNew(id, owner)
}

// ownNew is own of a file just made: what was found of its name was found of a name that was
// not there, which changedLinks lets go of a directory or a link made.
func (m *Machine) ownNew(id hostFile, owner Owner) {
	if owner == (Owner{m.user.uid, m.user.gid}) {
		delete(m.owners, id)
	} else {
		m.owners[id] = owner
	}
}

// created is a process having made a file or a directory: it is the process's user's, and of
// the group of the directory it is in, as on a Mac's file system.
func (p *Process) created(t target) {
	var st, dir syscall.Stat_t
	if t.statRaw(false, &st) != nil {
		return
	}
	if t.path != "" {
		p.m.saw(fileID{volumeOf(t.path).dev, p.listedInode(t.path, st.Ino)}, t.path)
	}
	owner := Owner{p.uid, p.m.user.gid}
	dirTarget := target{root: t.root, mt: t.mt, rel: filepath.Dir(t.rel)}
	if dirTarget.statRaw(true, &dir) == nil {
		owner.GID = p.m.owned(hostFileOf(&dir)).GID
		p.inheritClass(&st, &dir)
		p.inheritFlags(hostFileOf(&st), hostFileOf(&dir))
	}
	delete(p.m.mappedTimes, hostFileOf(&st))
	p.m.ownNew(hostFileOf(&st), owner)
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG { // a directory or a link, where a link may lead
		p.m.changedLinks()
	}
	if owner != (Owner{p.m.user.uid, p.m.user.gid}) || p.m.flags[hostFileOf(&st)] != 0 {
		p.m.recordOwner(t, hostFileOf(&st))
	}
	p.inheritACL(t, &st)
}

// inheritFlags gives what was made in a directory or moved into it the directory's flags that
// it is restricted or a vault, as the kernel's source has it and as measured (see flagVault).
func (p *Process) inheritFlags(id, dir hostFile) {
	if inherited := p.m.flags[dir] & (flagVault | flagRestricted); inherited != 0 && p.m.flags[id]&inherited != inherited {
		p.m.flags[id] |= inherited
		p.m.changed()
	}
}

// XNU vnode_authattr permits a file owner to change its group to one
// they belong to. A uid or gid request also strips both set-ID bits,
// even when the value is unchanged (chgrp.c). An explicit mode supplied
// with setattrlist takes precedence.
func (p *Process) chown(id hostFile, uid, gid uint32, clearIDs func() int64) int64 {
	if uid == noID && gid == noID {
		return 0
	}
	owner, errno := p.chownOwner(p.m.owned(id), uid, gid)
	if errno != 0 {
		return errno
	}
	if clearIDs != nil {
		if errno := clearIDs(); errno != 0 {
			return errno
		}
	}
	p.m.own(id, owner)
	return 0
}

func (p *Process) chownOwner(was Owner, uid, gid uint32) (Owner, int64) {
	owner := was
	if uid != noID {
		owner.UID = uid
	}
	if gid != noID {
		owner.GID = gid
	}
	if p.uid != 0 && owner != was && (p.uid != was.UID || owner.UID != was.UID || !p.inGroup(owner.GID)) {
		return was, -ePERM
	}
	return owner, 0
}

func (p *Process) clearSetIDs(id hostFile, t target, follow bool, f *hostFileFD) int64 {
	var st syscall.Stat_t
	var err error
	if f != nil {
		err = syscall.Fstat(f.host, &st)
	} else {
		err = t.statRaw(follow, &st)
	}
	if err != nil {
		return hostErrno(err)
	}
	if hostFileOf(&st) != id {
		return -eNOENT
	}
	mode, ok := p.m.said[id]
	if !ok {
		mode = uint16(st.Mode)
	}
	if mode&0o6000 == 0 {
		// XNU calls vnode_setattr even with an unchanged uid or gid.
		// Ownership is guest metadata so there is no host chown to
		// advance ctime (maptimes.c).
		if st.Mode&syscall.S_IFMT == syscall.S_IFREG {
			raw := fileTimes(&st)
			t := p.m.visibleTimes(id, raw)
			p.m.keepTimes(id, raw, t[1], time.Now().UnixNano())
		}
		return 0
	}
	mode &= 0o1777
	if f != nil {
		return p.modeChangedFD(f, id, func() int64 { return p.chmodFD(f.host, uint32(mode)) })
	}
	return p.chmodAt(t, fileMode(uint64(mode)), follow)
}

func (p *Process) chownPath(a []uint64, follow bool) int64 {
	return p.chownAt(p.cstr(a[0]), a[1], a[2], follow)
}

func (p *Process) chownAt(path string, uid, gid uint64, follow bool) int64 {
	t, id, errno := p.changeable(path, follow)
	if errno != 0 {
		return errno
	}
	if up, err := t.copyUp(p); err != nil {
		return hostErrno(err)
	} else if up {
		if _, id, errno = p.changeable(path, follow); errno != 0 {
			return errno
		}
	}
	return p.ownerChanged(t, id, func() int64 {
		return p.chown(id, uint32(uid), uint32(gid), func() int64 { return p.clearSetIDs(id, t, follow, nil) })
	})
}

// ownerChanged does what may give a file to another and, where it did, records that for the
// next run (see recordOwner).
func (p *Process) ownerChanged(t target, id hostFile, change func() int64) int64 {
	was := p.m.owned(id)
	errno := change()
	if errno == 0 && p.m.owned(id) != was {
		p.m.recordOwner(t, id)
	}
	return errno
}

// ownerChangedFD is ownerChanged of a file a descriptor is open on, known by its path.
func (p *Process) ownerChangedFD(f fd, id hostFile, change func() int64) int64 {
	t, ok := p.resolve(f.base().path)
	if !ok || t.root == nil {
		return change()
	}
	return p.ownerChanged(t, id, change)
}

// modeChangedFD does what gives a file a descriptor is open on a mode and, where it did, tells
// the record (see modeChanged), the file being known by its path.
func (p *Process) modeChangedFD(f fd, id hostFile, change func() int64) int64 {
	errno := change()
	if t, ok := p.resolve(f.base().path); errno == 0 && ok && t.root != nil {
		p.m.modeChanged(t, id)
	}
	return errno
}

// sysFchownat is fchownat(directory, path, user, group, flags): chown of a path from a
// directory, of the link itself if asked (AT_SYMLINK_NOFOLLOW).
func sysFchownat(p *Process, a []uint64) int64 {
	return p.metadataAt(a[0], a[1], a[4], func(fd uint64) int64 {
		return sysFchown(p, []uint64{fd, a[2], a[3]})
	}, func(path string, follow bool) int64 {
		return p.chownAt(path, a[2], a[3], follow)
	})
}

func sysChown(p *Process, a []uint64) int64  { return p.chownPath(a, true) }
func sysLchown(p *Process, a []uint64) int64 { return p.chownPath(a, false) }

func sysFchown(p *Process, a []uint64) int64 {
	if f, ok := p.fds[a[0]].(*pipeFD); ok && f.pipe.fifo {
		return p.fifoChown(f, uint32(a[1]), uint32(a[2]))
	}
	f, id, errno := p.changeableFD(a[0])
	if errno != 0 {
		return errno
	}
	if p.ensureFDUpper(f) {
		_, id, errno = p.changeableFD(a[0])
		if errno != 0 {
			return errno
		}
	}
	return p.ownerChangedFD(f, id, func() int64 {
		return p.chown(id, uint32(a[1]), uint32(a[2]), func() int64 { return p.clearSetIDs(id, target{}, false, f) })
	})
}

// times reads the access and modification times of utimes, two struct timevals; with none it is
// now, by the machine's clock.
func (p *Process) times(addr uint64) (atime, mtime time.Time) {
	if addr == 0 {
		now := p.m.clock.wall()
		return now, now
	}
	b := p.read(addr, 32)
	at := func(b []byte) time.Time {
		return time.Unix(int64(le.Uint64(b)), int64(int32(le.Uint32(b[8:])))*1000)
	}
	return at(b), at(b[16:])
}

func sysUtimes(p *Process, a []uint64) int64 {
	t, _, errno := p.changeable(p.cstr(a[0]), true)
	if errno != 0 {
		return errno
	}
	if err := t.ensureUpper(p); err != nil {
		return hostErrno(err)
	}
	atime, mtime := p.times(a[1])
	return hostCall(t.root.Chtimes(t.rel, atime, mtime))
}

func sysFutimes(p *Process, a []uint64) int64 {
	f, _, errno := p.changeableFD(a[0])
	if errno != 0 {
		return errno
	}
	p.ensureFDUpper(f)
	atime, mtime := p.times(a[1])
	return hostCall(syscall.Futimes(f.host, []syscall.Timeval{syscall.NsecToTimeval(atime.UnixNano()), syscall.NsecToTimeval(mtime.UnixNano())}))
}

// setVolumeName is setattrlist of a volume's name (ATTR_VOL_INFO and ATTR_VOL_NAME) by a path to
// anything on it: the name is a reference to the string, which must be inside the buffer with
// room after it and is taken up to its last byte, which is made its end (the kernel's source,
// setattrlist_internal). The volume is then called so, by its name and by its root's, for the
// rest of the run, and the file systems' watchers hear it changed (VQ_UPDATE, with no data).
// As measured on macOS 27.2 of an APFS disk image's volume, by root and by its owner: any path
// on the volume renames it, an empty name is EINVAL, and VQ_UPDATE comes, which notifyd makes
// com.apple.system.kernel.mountupdate. That a read-only system volume may be renamed is from
// the source (vfs_setattr). A name with no ATTR_VOL_INFO is not looked at (the source).
// limit(unmeasured): a volume renamed by anyone but root, of which only an owner's own disk image was measured, or on an iPhone, stops the run; so does a name with common or directory attributes, one of devfs, and a name longer than APFS takes, whose answer was not measured
// limit(divergence): a volume's new name is kept by the machine for the rest of the run, and not on the volume: a later boot of the same data volume, or a snapshot, has the old one; renaming a Mac's system volume renames only it, where a Mac may rename its data volume with it (not measured)
func (p *Process) setVolumeName(path string, follow bool, volume uint32, values []byte) int64 {
	t, _, errno := p.describePath("setattrlist", path, follow)
	if errno != 0 {
		return errno
	}
	if volume&attrVolInfo == 0 {
		return 0
	}
	size := uint64(len(values))
	if size < 8 {
		return -eINVAL
	}
	offset, length := int64(int32(le.Uint32(values))), uint64(le.Uint32(values[4:]))
	if offset < 0 || length == 0 || length > size || int64(size)-offset-int64(length) <= 0 {
		return -eINVAL
	}
	name := values[offset : offset+int64(length)]
	name[len(name)-1] = 0
	name = name[:bytes.IndexByte(name, 0)]
	if len(name) == 0 {
		return -eINVAL
	}
	if p.cache.Platform.Embedded() {
		p.unimplemented("setattrlist of a volume's name on an iPhone: not measured", nil)
		return -eNOSYS
	}
	if p.uid != 0 {
		p.unimplemented("setattrlist of a volume's name by someone other than root: not measured", nil)
		return -eNOSYS
	}
	if len(name) > 255 {
		p.unimplemented(fmt.Sprintf("setattrlist of a volume's name of %d bytes: what APFS takes was not measured", len(name)), nil)
		return -eNOSYS
	}
	if under(t.path, "/dev") {
		p.unimplemented("setattrlist of devfs's name: not measured", nil)
		return -eNOSYS
	}
	v := p.volumeAt(t.path)
	if p.m.volumeNames == nil {
		p.m.volumeNames = map[string]string{}
	}
	p.m.volumeNames[v.mount] = string(name)
	p.m.filesystemEvent(vqUpdate)
	return 0
}

// setattrlist sets the common attributes a file's dates, owner and mode are, in the order of
// their bits. Any other attribute stops the run as unimplemented: the emulator has nowhere to
// keep it.
func (p *Process) setattrlist(path string, list, buf, size uint64, follow bool, a []uint64) int64 {
	b := p.read(list, 24)
	if le.Uint16(b) != 5 {
		return -eINVAL
	}
	// XNU setattrlist_internal checks the settable masks before copying
	// any values. Volume requests have their own common mask and check
	// file and fork bits, but not directory bits (setat.c).
	const commonSet, volumeCommonSet = 0x51c7ff00, 0x00006700
	const volumeSet, fileSet = 0x80002000, 0x20
	common, volume := le.Uint32(b[4:]), le.Uint32(b[8:])
	dir, file, fork := le.Uint32(b[12:]), le.Uint32(b[16:]), le.Uint32(b[20:])
	if volume != 0 {
		if volume&^volumeSet != 0 || common&^volumeCommonSet != 0 || file != 0 || fork != 0 {
			return -eINVAL
		}
	} else if common&^commonSet != 0 || file&^fileSet != 0 || dir != 0 || fork != 0 {
		return -eINVAL
	}
	if common == 0 && volume&^attrVolInfo == 0 && dir == 0 && file == 0 && fork == 0 {
		return 0
	}
	// XNU copies the whole buffer, including padding, before unpacking
	// any field. A short field is EINVAL and changes nothing (dirbirth.c).
	limit := uint64(8192) // ATTR_MAX_BUFFER
	// limit(unmeasured): the larger setattrlist buffer with IOPOL_TYPE_VFS_SUPPORT_LONG_PATHS enabled is from XNU's attr.h and proc_support_long_paths.
	if p.iopolicies[[2]uint32{0, 13}] == 1 || p.current != nil && p.iopolicies[[2]uint32{1<<16 | uint32(p.current.port), 13}] == 1 {
		limit += 8192 - 1024 // MAXLONGPATHLEN - MAXPATHLEN
	}
	if size > limit {
		return -eNOMEM
	}
	values := p.read(buf, size)
	if volume != 0 && common == 0 && dir == 0 {
		return p.setVolumeName(path, follow, volume, values)
	}
	if common&^attrSetSupports != 0 || volume != 0 || dir != 0 || file != 0 || fork != 0 {
		p.unimplemented(fmt.Sprintf("setattrlist of attributes the emulator cannot keep (common %#x, volume %#x, directory %#x, file %#x, fork %#x)", common&^attrSetSupports, volume, dir, file, fork), a)
		return -eNOSYS
	}
	t, id, errno := p.changeable(path, follow)
	if errno != 0 {
		return errno
	}
	var fixed uint64
	for _, part := range []struct{ bit, size uint32 }{
		{attrCmnCrTime, 16}, {attrCmnModTime, 16}, {attrCmnAccTime, 16}, {attrCmnFndrInfo, 32},
		{attrCmnOwnerID, 4}, {attrCmnGroupID, 4}, {attrCmnAccMask, 4}, {attrCmnFlags, 4},
	} {
		if common&part.bit != 0 {
			fixed += uint64(part.size)
		}
	}
	if fixed > size {
		return -eINVAL
	}
	// Its access list comes as a security record the values point at, of which only the list is
	// taken: one that says it has none takes the file's off, and a record that does not start
	// as one does, or is not as long as it is said to be, or does not fit, is EINVAL before
	// anything is set (the kernel's source, setattrlist_internal; tests/kernel/files/listsec.c).
	var (
		security *acl
		listSet  bool
	)
	if common&attrCmnSecurity != 0 {
		at := fixed
		if at+8 > size {
			return -eINVAL
		}
		ref := values[at : at+8]
		offset, length := int32(le.Uint32(ref)), uint64(le.Uint32(ref[4:]))
		if offset < 0 || at+uint64(offset)+filesecHeader > size {
			return -eINVAL
		}
		var errno int64
		if security, _, _, errno = p.readFilesec(buf + at + uint64(offset)); errno != 0 {
			return errno
		}
		whole := uint64(filesecHeader)
		if security != nil {
			whole += uint64(len(security.entries)) * aceSize
		}
		if whole != length || at+uint64(offset)+whole > size {
			return -eINVAL
		}
		listSet = true
	}
	// Its dates, its Finder info, its mode and its access list are its owner's to set, and
	// the superuser's: anyone else is refused before anything is set (EACCES of each, measured
	// natively on macOS 27.2 of a file of root's). Its owner and its flags have their own
	// answers, below.
	// limit(diverge): a right to write a file's attributes or its security that its access list gives someone who is not its owner is not looked at by setattrlist
	if common&(attrCmnCrTime|attrCmnModTime|attrCmnAccTime|attrCmnFndrInfo|attrCmnAccMask|attrCmnSecurity) != 0 && p.uid != 0 && p.m.owned(id).UID != p.uid {
		return -eACCES
	}
	if up, err := t.copyUp(p); err != nil {
		return hostErrno(err)
	} else if up {
		t, id, errno = p.changeable(path, follow)
		if errno != 0 {
			return errno
		}
	}
	value := func(n int) []byte {
		v := values[:n]
		values = values[n:]
		return v
	}
	timespec := func() time.Time {
		v := value(16)
		return time.Unix(int64(le.Uint64(v)), int64(le.Uint64(v[8:])))
	}
	// When it was made is the host's to keep, with the file: a Mac's file system has it and
	// sets it as told, a time after the file was last written too (measured on macOS 27.2).
	if common&attrCmnCrTime != 0 {
		dir, name, err := t.parent()
		if err != nil {
			return hostErrno(err)
		}
		err = hostSetMade(dir, name, timespec(), follow)
		dir.Close()
		if errors.Is(err, errors.ErrUnsupported) {
			p.unimplemented("setattrlist of when a file was made, which this host's file system does not keep", a)
			return -eNOSYS
		}
		if err != nil {
			return hostErrno(err)
		}
	}
	var mtime, atime time.Time // zero: left as they are
	if common&attrCmnModTime != 0 {
		mtime = timespec()
	}
	if common&attrCmnAccTime != 0 {
		atime = timespec()
	}
	// Finder info is the file's attribute of that name: 32 bytes, and none if they are all zeros.
	if common&attrCmnFndrInfo != 0 {
		if info := slices.Clone(value(32)); slices.ContainsFunc(info, func(c byte) bool { return c != 0 }) {
			if p.m.xattrs[id] == nil {
				p.m.xattrs[id] = map[string][]byte{}
			}
			p.m.xattrs[id][finderInfo] = info
		} else {
			delete(p.m.xattrs[id], finderInfo)
		}
	}
	uid, gid := ^uint32(0), ^uint32(0)
	if common&attrCmnOwnerID != 0 {
		uid = le.Uint32(value(4))
	}
	if common&attrCmnGroupID != 0 {
		gid = le.Uint32(value(4))
	}
	var clearIDs func() int64
	if common&attrCmnAccMask == 0 {
		clearIDs = func() int64 { return p.clearSetIDs(id, t, follow, nil) }
	}
	if errno := p.chown(id, uid, gid, clearIDs); errno != 0 {
		return errno
	}
	if common&attrCmnAccMask != 0 {
		if errno := p.chmodAt(t, fileMode(uint64(le.Uint32(value(4)))), follow); errno != 0 {
			return errno
		}
	}
	if common&attrCmnFlags != 0 {
		if errno := p.chflags(t.path, id, le.Uint32(value(4)), a); errno != 0 {
			return errno
		}
	}
	if listSet {
		p.m.changed() // directory search permissions may have changed
		// A list of no entries stays one, set this way: the file has a record of none (measured).
		if security == nil {
			delete(p.m.acls, id)
		} else {
			p.m.acls[id] = security
		}
	}
	switch {
	case mtime.IsZero() && atime.IsZero():
		return 0
	case !follow:
		return hostCall(linkTimes(t, atime, mtime))
	}
	return hostCall(t.root.Chtimes(t.rel, atime, mtime))
}

// linkTimes sets the dates of what a name is, a symbolic link's own if it is one; a zero time is
// left as it is.
func linkTimes(t target, atime, mtime time.Time) error {
	dir, name, err := t.parent()
	if err != nil {
		return err
	}
	defer dir.Close()
	spec := func(at time.Time) unix.Timespec {
		if at.IsZero() {
			return unix.Timespec{Nsec: utimeOmit}
		}
		return unix.NsecToTimespec(at.UnixNano())
	}
	return unix.UtimesNanoAt(int(dir.Fd()), name, []unix.Timespec{spec(atime), spec(mtime)}, unix.AT_SYMLINK_NOFOLLOW)
}

const (
	optNoFollowAny = 0x800  // FSOPT_NOFOLLOW_ANY
	optBeneath     = 0x1000 // FSOPT_RESOLVE_BENEATH
)

// XNU setattrlist and setattrlistat resolve the vnode before copying
// the attribute list. The lookup options are not a validity mask:
// unrelated bits leave an owner's timestamp request unchanged (setat.c).
func (p *Process) setNamedAttrs(dirfd, path, list, buf, size, opts uint64, a []uint64) int64 {
	name, follow, errno := p.metadataPath(dirfd, path, opts&optNoFollow != 0, opts&optNoFollowAny != 0, opts&optBeneath != 0)
	if errno != 0 {
		return errno
	}
	if _, _, errno := p.describePath("setattrlist", name, follow); errno != 0 {
		return errno
	}
	return p.setattrlist(name, list, buf, size, follow, a)
}

func sysSetattrlist(p *Process, a []uint64) int64 {
	return p.setNamedAttrs(^uint64(1), a[0], a[1], a[2], a[3], a[4], a) // AT_FDCWD
}

func sysSetattrlistat(p *Process, a []uint64) int64 {
	return p.setNamedAttrs(a[0], a[1], a[2], a[3], a[4], a[5], a)
}

func sysFsetattrlist(p *Process, a []uint64) int64 {
	// A volume's attributes are the volume's to set, whatever the file is (see setVolumeName).
	// The descriptor's own file is the one asked about: a symbolic link opened as itself
	// (O_SYMLINK) is not followed.
	if f := p.fds[a[0]]; f != nil && !isNoFileFD(f) && f.base().path != "" && p.readableAll(a[1]+8, 4) && le.Uint32(p.read(a[1]+8, 4)) != 0 {
		return p.setattrlist(f.base().path, a[1], a[2], a[3], false, a)
	}
	f, _, errno := p.changeableFD(a[0])
	if errno != 0 {
		return errno
	}
	return p.setattrlist(f.path, a[1], a[2], a[3], a[4]&optNoFollow == 0, a)
}

// ---- extended attributes ----

// The extended attributes of the home's and the mounts' files are kept by the machine, by host
// file, for the run: a host's own attributes are not the same on every host (Linux names them in
// namespaces, and some of its file systems have none). The files of the system volume have none.

// xattrFile is what an extended-attribute call acts on: the host file, or why it cannot be
// changed (see changeable).
//
// want is what the file's mode has to let who asks do: read it (4) to list or read its
// attributes, write it (2) to set one or take one away, as it is when the call is made,
// through a descriptor opened before too (EACCES). As measured of files and directories of
// each mode (tests/kernel/files/xattrmay.c).
func (p *Process) xattrFile(path uint64, fdn int64, options uint64, want uint16) (hostFile, int64) {
	if options&^xattrOptions != 0 {
		return hostFile{}, -eINVAL
	}
	if fdn >= 0 {
		f, id, errno := p.changeableFD(uint64(fdn))
		if errno == 0 {
			if info, errno := p.describeFD(f); errno == 0 && !p.permits(info, want) {
				return id, -eACCES
			}
			if want != 4 {
				if p.ensureFDUpper(f) {
					_, id, errno = p.changeableFD(uint64(fdn))
				}
			}
		}
		return id, errno
	}
	t, id, errno := p.changeableMode(p.cstr(path), options&xattrNoFollow == 0, want != 4)
	if errno == 0 {
		if _, info, errno := p.describePath("xattr", p.cstr(path), options&xattrNoFollow == 0); errno == 0 && info.mode&syscall.S_IFMT != syscall.S_IFLNK && !p.permits(info, want) {
			return id, -eACCES
		}
		if want != 4 {
			if up, err := t.copyUp(p); err != nil {
				return id, hostErrno(err)
			} else if up {
				_, id, errno = p.changeableMode(p.cstr(path), options&xattrNoFollow == 0, true)
			}
		}
	}
	return id, errno
}

// xattrName reads an attribute's name.
func (p *Process) xattrName(addr uint64) (string, int64) {
	name := p.cstr(addr)
	switch {
	case name == "":
		return "", -eINVAL
	case len(name) > xattrMaxName:
		return "", -eNAMETOOLONG
	}
	return name, 0
}

// readOnly says whether an errno of xattrFile only means the file is not one whose attributes can
// change: it can still be read, and has none.
func readOnly(errno int64) bool { return errno == -eROFS || errno == -ePERM }

// An open FIFO retains its attributes after the host releases the
// inode. Never consult the inode map for a detached descriptor.
type xattrTarget struct {
	id       hostFile
	attrs    map[string][]byte
	detached *pipe
}

func (p *Process) xattrTarget(path uint64, fdn int64, options uint64, want uint16) (xattrTarget, int64) {
	if f, ok := p.fds[uint64(fdn)].(*pipeFD); fdn >= 0 && ok && f.pipe.fifo {
		return p.fifoXattrs(f.pipe, options, want)
	}
	id, errno := p.xattrFile(path, fdn, options, want)
	return xattrTarget{id: id, attrs: p.m.xattrs[id]}, errno
}

func (p *Process) getxattr(path uint64, fdn int64, a []uint64) int64 {
	value, size, position, options := a[2], a[3], a[4], a[5]
	name, errno := p.xattrName(a[1])
	if errno != 0 {
		return errno
	}
	target, errno := p.xattrTarget(path, fdn, options, 4)
	if readOnly(errno) {
		return -eNOATTR
	}
	if errno != 0 {
		return errno
	}
	if position != 0 && name != resourceFork {
		return -eINVAL
	}
	v, ok := target.attrs[name]
	if !ok {
		return -eNOATTR
	}
	v = v[min(position, uint64(len(v))):]
	if value == 0 {
		return int64(len(v))
	}
	if size < uint64(len(v)) {
		return -eRANGE
	}
	p.write(value, v)
	return int64(len(v))
}

func (p *Process) setxattr(path uint64, fdn int64, a []uint64) int64 {
	value, size, position, options := a[2], a[3], a[4], a[5]
	name, errno := p.xattrName(a[1])
	if errno != 0 {
		return errno
	}
	if fdn >= 0 && size != 0 && value == 0 {
		return -eINVAL // fsetxattr checks this before file_vnode
	}
	target, errno := p.xattrTarget(path, fdn, options, 2)
	if errno != 0 {
		return errno
	}
	switch {
	case position != 0 && name != resourceFork, options&xattrCreate != 0 && options&xattrReplace != 0:
		return -eINVAL
	case size > xattrMaxValue || position > xattrMaxValue:
		return -eNOMEM
	case name == finderInfo && size != 32:
		return -eRANGE
	}
	attrs := target.attrs
	old, exists := attrs[name]
	switch {
	case exists && options&xattrCreate != 0:
		return -eEXIST
	case !exists && options&xattrReplace != 0:
		return -eNOATTR
	}
	v := slices.Clone(p.read(value, size))
	if position != 0 { // into the resource fork as it is
		fork := slices.Clone(old)
		if end := int(position + size); len(fork) < end {
			fork = append(fork, make([]byte, end-len(fork))...)
		}
		copy(fork[position:], v)
		v = fork
	}
	if attrs == nil {
		attrs = map[string][]byte{}
		if target.detached != nil {
			target.detached.detachedAttrs = attrs
		} else {
			p.m.xattrs[target.id] = attrs
		}
	}
	attrs[name] = v
	if target.detached != nil {
		target.detached.fifoChanged()
	}
	return 0
}

func (p *Process) listxattr(path uint64, fdn int64, a []uint64) int64 {
	buf, size, options := a[1], a[2], a[3]
	target, errno := p.xattrTarget(path, fdn, options, 4)
	if readOnly(errno) {
		return 0
	}
	if errno != 0 {
		return errno
	}
	var names []byte
	for _, name := range slices.Sorted(maps.Keys(target.attrs)) {
		names = append(names, str(name)...)
	}
	if buf == 0 {
		return int64(len(names))
	}
	if size < uint64(len(names)) {
		return -eRANGE
	}
	p.write(buf, names)
	return int64(len(names))
}

func (p *Process) removexattr(path uint64, fdn int64, a []uint64) int64 {
	name, errno := p.xattrName(a[1])
	if errno != 0 {
		return errno
	}
	target, errno := p.xattrTarget(path, fdn, a[2], 2)
	if errno != 0 {
		return errno
	}
	if _, ok := target.attrs[name]; !ok {
		return -eNOATTR
	}
	delete(target.attrs, name)
	if target.detached != nil {
		target.detached.fifoChanged()
	}
	return 0
}

func sysGetxattr(p *Process, a []uint64) int64     { return p.getxattr(a[0], -1, a) }
func sysFgetxattr(p *Process, a []uint64) int64    { return p.getxattr(0, int64(a[0]), a) }
func sysSetxattr(p *Process, a []uint64) int64     { return p.setxattr(a[0], -1, a) }
func sysFsetxattr(p *Process, a []uint64) int64    { return p.setxattr(0, int64(a[0]), a) }
func sysListxattr(p *Process, a []uint64) int64    { return p.listxattr(a[0], -1, a) }
func sysFlistxattr(p *Process, a []uint64) int64   { return p.listxattr(0, int64(a[0]), a) }
func sysRemovexattr(p *Process, a []uint64) int64  { return p.removexattr(a[0], -1, a) }
func sysFremovexattr(p *Process, a []uint64) int64 { return p.removexattr(0, int64(a[0]), a) }

// Capture the identity before removing a name. Commit the removal
// only on success, including when a rename replaces another inode.
func (p *Process) forgetting(t target) func(bool) {
	var st syscall.Stat_t
	if t.statRaw(false, &st) != nil {
		return func(bool) {}
	}
	id, kind := hostFileOf(&st), st.Mode&syscall.S_IFMT
	last := st.Nlink <= 1 || kind == syscall.S_IFDIR // a directory has the one name
	var open *openRegular
	var reader *os.File
	if last && kind == syscall.S_IFREG {
		open = p.m.openRegular[id]
		reader = open.pinReader(t)
	}
	return func(removed bool) {
		if !removed {
			if reader != nil {
				reader.Close()
			}
			return
		}
		if q := p.m.fifoPipes[id]; last && q != nil {
			// The host inode may be reused immediately. Keep its final
			// attributes with the open pipe, outside the inode maps.
			if info, errno := p.describe(hostFD, t.path, 0, nil, func(out *syscall.Stat_t) error {
				*out = st
				return nil
			}); errno == 0 {
				q.detached = statBuf(info, p.m.user)
				q.detachedAttrs = p.m.xattrs[id]
				q.detachedACL = info.acl
				le.PutUint16(q.detached[6:], 0)
				q.fifoChanged()
			}
		}
		p.m.unsaw(t.path, last)
		if kind != syscall.S_IFREG {
			p.m.changed() // a directory, or a link that may lead to one
		}
		if open != nil {
			open.unlinked, open.reader = true, reader
		} else if last {
			p.m.forgetMetadata(id)
		}
	}
}

func (m *Machine) forgetMetadata(id hostFile) {
	delete(m.xattrs, id)
	delete(m.owners, id)
	delete(m.fifos, id)
	delete(m.fifoPipes, id) // those who have it open go on with it
	delete(m.sockets, id)
	delete(m.said, id)
	delete(m.flags, id)
	delete(m.apfsFlags, id)
	delete(m.uplPages, id)
	delete(m.classes, id)
	delete(m.containers, id)
	delete(m.acls, id)
	delete(m.mappedTimes, id)
	delete(m.purgeable, id)
	delete(m.fileChanges, id)
}

// ---- locks ----
