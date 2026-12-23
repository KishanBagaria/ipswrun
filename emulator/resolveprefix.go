package emulator

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"syscall"
)

// A path that begins /.nofollow/ or /.resolve/<flags>/ is the path after that, looked for as
// the flags say (xnu's lookup_check_for_resolve_prefix, and RESOLVE_* of sys/paths.h), which
// CoreServices does for a file it will take no link or second name for: loginwindow of
// /var/db/.AppleSetupDone, with 33. As measured of stat, lstat, open, access and readlink
// (macOS 27.2.1): a name that is a link, anywhere but last, is ELOOP, and last too of a call
// that would follow it (1, RESOLVE_NOFOLLOW_ANY, which is all /.nofollow says); a step up is
// ENOTCAPABLE (2, RESOLVE_NODOTDOT); so is /dev and anything in it (8, RESOLVE_NODEVFS), and a
// file that has another name (32, RESOLVE_UNIQUE; a directory is not one, and a link that
// leads to a file with one name is followed to it). Flags written with a zero before them or
// not as a number, or with nothing after them, are EINVAL. Those that keep a path from a
// volume over a network (4), from one that can be taken out (16) and from a file's named
// streams (64) refuse nothing here, there being none of the three. The prefix is one only at
// the start of a whole path, and once.
const (
	resolveNoLinks, resolveNoUp, resolveNoDev, resolveUnique = 1, 2, 8, 32
	resolveKnown                                             = 0x7f
)

// resolveRefused is what a path that the flags of its prefix refuse is looked for as: a name
// under a directory that is not there, so that nothing is found by it and nothing made.
const resolveRefused = "/.resolve/refused"

// notFollowing are the calls that take the last name of a path for itself where it is a link,
// of those measured; following, those that go where it leads (the sandbox's call that issues a token
// for a file, one of __mac_syscall's, by its library's name).
var notFollowing, following = map[string]bool{"lstat64": true, "readlink": true}, map[string]bool{"stat64": true, "open": true, "access": true, "sandbox_extension_issue": true}

// unprefixed is a string a system call was given, without the prefix that says how it is to be
// looked for if it has one; what the prefix refuses of the path is what the call is answered
// with when it has ended (see bsd).
// limit(unmeasured): the /.nofollow and /.resolve prefixes were measured on macOS 27.2.1 alone and are taken on every release and platform; an older kernel may not have /.resolve
// limit(divergence): /.nofollow and /.resolve are names in a Mac's root directory, to stat and to open, and are not here: only a path that goes through one as a prefix is known
func (p *Process) unprefixed(s string) string {
	if !p.inCall || !strings.HasPrefix(s, "/.") {
		return s
	}
	if to, done := p.prefixed[s]; done {
		return to
	}
	rest, flags := "", uint64(0)
	switch after, resolve := strings.CutPrefix(s, "/.resolve/"); {
	case strings.HasPrefix(s, "/.nofollow/"):
		rest, flags = s[len("/.nofollow"):], resolveNoLinks
	case !resolve || after == "":
		if to, errno := p.volfs(s); to != s || errno != 0 {
			return p.prefixedAs(s, to, errno)
		}
		return s
	default:
		digits, tail, more := strings.Cut(after, "/")
		n, err := strconv.ParseUint(digits, 10, 32)
		switch {
		case !more || err != nil || (digits[0] == '0' && digits != "0"):
			return p.prefixedAs(s, resolveRefused, eINVAL)
		case n&^resolveKnown != 0:
			p.unimplemented(fmt.Sprintf("a path looked for with /.resolve/%d: flags beyond the kernel source's (%#x) were not measured", n, resolveKnown), nil)
			return p.prefixedAs(s, resolveRefused, eNOSYS)
		}
		rest, flags = "/"+tail, n
	}
	rest, errno := p.volfs(rest)
	if errno != 0 {
		return p.prefixedAs(s, resolveRefused, errno)
	}
	if errno := p.prefixRefuses(rest, flags); errno != 0 {
		return p.prefixedAs(s, resolveRefused, errno)
	}
	return p.prefixedAs(s, rest, 0)
}

// prefixRefuses is the error the flags of a prefix refuse a path with, if they do.
func (p *Process) prefixRefuses(rest string, flags uint64) int64 {
	if flags&resolveNoUp != 0 && goesUp(rest) {
		return eNOTCAPABLE
	}
	saved, inCall := p.pathWalk, p.inCall
	p.inCall = false // what is looked at here is looked at as it is
	defer func() { p.pathWalk, p.inCall = saved, inCall }()
	p.pathWalk.reset()
	if flags&resolveNoDev != 0 {
		if at := p.absolute(rest); at == "/dev" || strings.HasPrefix(at, "/dev/") {
			return eNOTCAPABLE
		}
	}
	if flags&resolveNoLinks != 0 {
		walk, names := "", strings.Split(strings.Trim(rest, "/"), "/")
		for i, name := range names {
			if name == "" || name == "." {
				continue
			}
			walk += "/" + name
			_, info, errno := p.describePath("lstat", walk, false)
			if errno != 0 || info.mode&syscall.S_IFMT != syscall.S_IFLNK {
				continue
			}
			switch last := i == len(names)-1 && !asDirectory(rest); {
			case !last, following[p.calling]:
				return eLOOP
			case !notFollowing[p.calling]:
				p.unimplemented(fmt.Sprintf("%s of a path looked for with no link in it (/.nofollow, /.resolve) whose last name is one: measured of stat, lstat, open, access and readlink", p.calling), nil)
				return eNOSYS
			}
		}
	}
	if flags&resolveUnique != 0 {
		if _, info, errno := p.describePath("stat", rest, true); errno == 0 && info.links > 1 && info.mode&syscall.S_IFMT != syscall.S_IFDIR {
			return eNOTCAPABLE
		}
	}
	return 0
}

// prefixedAs keeps what a path with a prefix is looked for as by the call being answered, and
// the error the call is to be answered with if the prefix refuses the path.
func (p *Process) prefixedAs(s, to string, errno int64) string {
	if p.prefixed == nil {
		p.prefixed = map[string]string{}
	}
	if p.prefixed[s] = to; errno != 0 {
		p.prefixRefused = errno
	}
	return to
}

// volfs is a path of the form /.vol/<volume>/<number>[/rest] as the path of the file the
// volume's id (statfs's f_fsid) and the number name, with what follows the number after it, or
// the path as it is where they name no file: then it is looked for as written, and nothing is
// under /.vol (xnu's vfs_getrealpath, called from namei after a /.resolve prefix is taken off).
// A number of 2, or @, is the volume's root, which of a Mac's data volume is the root of
// its group, /; a volume of 0 or not followed by a slash names nothing, and nor does a number
// or @ followed by anything but a slash (as measured, volfs.c: of @/Users the kernel's source
// would have object 0, and of 2Users /Users). Only a path that comes out longer than
// MAXPATHLEN is refused, with ENAMETOOLONG.
// limit(unmeasured): from the kernel's source; a path of exactly MAXPATHLEN bytes, which the
// kernel cuts to one byte less, is refused here.
func (p *Process) volfs(path string) (string, int64) {
	const minPath, maxPath = 9, 1024 // VOLFS_MIN_PATH_LEN, MAXPATHLEN
	after, ok := strings.CutPrefix(path, "/.vol/")
	if !ok || len(path) < minPath-1 { // ni_pathlen counts the NUL
		return path, 0
	}
	digits := len(after) - len(strings.TrimLeft(after, "0123456789"))
	id, err := strconv.ParseUint(after[:digits], 10, 64)
	rest := after[digits:]
	if err != nil || id == 0 || !strings.HasPrefix(rest, "/") || id > math.MaxInt32 {
		return path, 0
	}
	rest = strings.TrimLeft(rest, "/")
	number := uint64(2)
	if strings.HasPrefix(rest, "@") {
		rest = rest[1:]
	} else {
		digits = len(rest) - len(strings.TrimLeft(rest, "0123456789"))
		number, _ = strconv.ParseUint(rest[:digits], 10, 64) // strtouq: 0 of no digits
		rest = rest[digits:]
	}
	if rest != "" && rest[0] != '/' {
		return path, 0
	}
	var found string
	for _, v := range p.mounted() {
		if v.fsType() != fsTypeDevfs && v.fsid == uint32(id) { // devfs is not looked for by id (MNTK_PATH_FROM_ID)
			found, _ = p.objectByID(v.fsid, number, false) // VFS_VGET, which is the group's root for 2
			break
		}
	}
	if found == "" {
		return path, 0
	}
	if len(found)+len(rest) >= maxPath {
		return resolveRefused, eNAMETOOLONG
	}
	return found + rest, 0
}
