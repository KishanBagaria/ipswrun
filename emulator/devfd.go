package emulator

import (
	pathpkg "path"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The descriptors a process has, as files: /dev/fd/3 is what descriptor 3 is, and /dev/stdin,
// /dev/stdout and /dev/stderr are 0, 1 and 2. Opening one is duplicating the descriptor, for no
// more than the descriptor may do, and asking of one is asking of the descriptor, as a Mac's
// kernel was measured to answer (tests/kernel/dev/devfd.c).

const devFDs = "/dev/fd"

// descriptorAt is the descriptor a path names, from where the process is, if it names one.
func (p *Process) descriptorAt(path string) (uint64, bool) { return descriptorNamed(p.absolute(path)) }

// standardLink is the text of the link that /dev/stdin, /dev/stdout or /dev/stderr is.
func standardLink(path string) (string, bool) {
	switch path {
	case "/dev/stdin":
		return "fd/0", true
	case "/dev/stdout":
		return "fd/1", true
	case "/dev/stderr":
		return "fd/2", true
	}
	return "", false
}

// descriptorNamed is the descriptor a whole path under /dev names, if it names one.
func descriptorNamed(path string) (uint64, bool) {
	switch path = pathpkg.Clean(path); path {
	case "/dev/stdin":
		return 0, true
	case "/dev/stdout":
		return 1, true
	case "/dev/stderr":
		return 2, true
	}
	digits, ok := strings.CutPrefix(path, devFDs+"/")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(digits, 10, 31)
	return n, err == nil
}

// hostAccessMode reads how a host OS descriptor was opened (O_RDONLY, O_WRONLY, or O_RDWR).
func hostAccessMode(host int) uint64 {
	flags, err := unix.FcntlInt(uintptr(host), unix.F_GETFL, 0)
	if err != nil {
		panic(fault{"the access mode of a host descriptor: " + err.Error()})
	}
	return uint64(flags & unix.O_ACCMODE)
}

// openDescriptor is open of a descriptor's name: another descriptor for the same open file.
// What it is opened for must be what the descriptor may do (EACCES), and nothing else that is
// asked of an open (to empty the file, to make it) is done.
func (p *Process) openDescriptor(n, flags uint64) int64 {
	f := p.fds[n]
	if f == nil {
		return -eBADF
	}
	switch have, want := f.accessMode(), flags&3; {
	case flags&(oCreate|oExcl) == oCreate|oExcl:
		return -eEXIST // it is there
	case flags&oDirectory != 0:
		return -eNOTDIR // and is no directory, whatever the descriptor is of
	case have != 2 && have != want:
		return -eACCES
	}
	return p.dupFD(n, 0, false)
}

// A descriptor's name given to a call that takes a path (tests/kernel/dev/devfdpaths.c). A few act on
// the open file, as the call that takes the descriptor does; the rest are told of a file of the
// device file system that is no directory and no link, that is there already, and that is not
// to be run, renamed, linked or removed. Of a descriptor that is not open all are EBADF.
type descriptorPath struct {
	at     bool   // true for *at syscalls whose path is relative to a[dirArg]
	dirArg int    // which argument is dirfd (when at is true)
	arg    int    // which argument is the path
	as     string // the call that does it to a descriptor, if it acts on the file
	refuse int64  // or what it is told
}

var descriptorPaths = map[string][]descriptorPath{
	"chmod": {{as: "fchmod"}}, "chown": {{as: "fchown"}}, "chflags": {{as: "fchflags"}}, "utimes": {{as: "futimes"}},
	"fchmodat":   {{at: true, dirArg: 0, arg: 1, as: "fchmod"}},
	"fchownat":   {{at: true, dirArg: 0, arg: 1, as: "fchown"}},
	"fchflagsat": {{at: true, dirArg: 0, arg: 1, as: "fchflags"}},
	"setxattr":   {{refuse: ePERM}}, "getxattr": {{refuse: ePERM}}, "listxattr": {{refuse: ePERM}}, "removexattr": {{refuse: ePERM}},
	"readlink": {{refuse: eINVAL}}, "readlinkat": {{at: true, dirArg: 0, arg: 1, refuse: eINVAL}},
	"truncate": {{refuse: eINVAL}}, "pathconf": {{refuse: eINVAL}},
	"unlink": {{refuse: ePERM}}, "unlinkat": {{at: true, dirArg: 0, arg: 1, refuse: ePERM}}, "delete": {{refuse: ePERM}},
	"rename":       {{refuse: eXDEV}, {arg: 1, refuse: eXDEV}},
	"renameat":     {{at: true, dirArg: 0, arg: 1, refuse: eXDEV}, {at: true, dirArg: 2, arg: 3, refuse: eXDEV}},
	"renameatx_np": {{at: true, dirArg: 0, arg: 1, refuse: eXDEV}, {at: true, dirArg: 2, arg: 3, refuse: eXDEV}},
	"link":         {{refuse: ePERM}}, "linkat": {{at: true, dirArg: 0, arg: 1, refuse: ePERM}, {at: true, dirArg: 2, arg: 3, refuse: ePERM}},
	"symlink": {{arg: 1, refuse: ePERM}}, "symlinkat": {{at: true, dirArg: 1, arg: 2, refuse: ePERM}},
	"mkdir": {{refuse: eEXIST}}, "mkdirat": {{at: true, dirArg: 0, arg: 1, refuse: eEXIST}},
	"mkfifo": {{refuse: eEXIST}}, "mkfifoat": {{at: true, dirArg: 0, arg: 1, refuse: eEXIST}},
	"mknod": {{refuse: eEXIST}}, "mknodat": {{at: true, dirArg: 0, arg: 1, refuse: eEXIST}},
	"rmdir": {{refuse: eNOTDIR}}, "chdir": {{refuse: eNOTDIR}},
	"execve": {{refuse: eACCES}}, "posix_spawn": {{arg: 1, refuse: eACCES}},
}

// init has each of those calls look for a descriptor's name before it does what it does of any
// other path.
func init() {
	for call, rules := range descriptorPaths {
		of := bsdHandlers[call]
		if of.fn == nil {
			panic("no call " + call + " to take a descriptor's name")
		}
		for i := range rules {
			if as := rules[i].as; as != "" && bsdHandlers[as].fn == nil {
				panic("no call " + as + " to do " + call + " to a descriptor")
			}
		}
		bsdHandlers[call] = handler{of.args, func(p *Process, a []uint64) int64 {
			for _, rule := range rules {
				var resolved string
				if rule.at {
					var errno int64
					resolved, errno = p.at(a[rule.dirArg], a[rule.arg])
					if errno != 0 {
						continue
					}
				} else {
					resolved = p.cstr(a[rule.arg])
				}
				n, ok := p.descriptorAt(resolved)
				if _, link := standardLink(p.absoluteLink(resolved)); link && (call == "readlink" || call == "readlinkat") {
					ok = false // /dev/stdin and the like are links, and are read as links
				}
				switch {
				case !ok:
					continue
				case p.fds[n] == nil:
					return -eBADF
				case rule.as == "":
					if call == "unlinkat" && a[2]&(0x80|0x100) != 0 {
						return -eNOTDIR // AT_REMOVEDIR on /dev/fd/N, as measured on macOS 27.2.1
					}
					return -rule.refuse
				}
				if rule.at {
					switch call {
					case "fchmodat":
						if a[3]&^0x3FFF != 0 {
							return -eINVAL
						}
						if a[3]&^0x20 != 0 {
							p.unimplemented("fchmodat with flags other than AT_SYMLINK_NOFOLLOW", a)
							return -eNOSYS
						}
						return bsdHandlers[rule.as].fn(p, []uint64{n, a[2]})
					case "fchownat":
						if a[4]&^0x3FFF != 0 {
							return -eINVAL
						}
						if a[4]&^0x20 != 0 {
							p.unimplemented("fchownat with flags other than AT_SYMLINK_NOFOLLOW", a)
							return -eNOSYS
						}
						return bsdHandlers[rule.as].fn(p, []uint64{n, a[2], a[3]})
					case "fchflagsat":
						if a[3]&^(0x20|0x800|0x2000) != 0 {
							return -eINVAL
						}
						if a[3]&(0x800|0x2000) != 0 {
							p.unimplemented("fchflagsat with AT_SYMLINK_NOFOLLOW_ANY or AT_RESOLVE_BENEATH", a)
							return -eNOSYS
						}
						return bsdHandlers[rule.as].fn(p, []uint64{n, a[2]})
					}
				}
				a[rule.arg] = n
				return bsdHandlers[rule.as].fn(p, a)
			}
			return of.fn(p, a)
		}}
	}
}
