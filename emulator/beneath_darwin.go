package emulator

import (
	"io/fs"
	"os"
	"path"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A name under the home or a mount is looked up by the host in one call that keeps it beneath
// the mount's directory (O_RESOLVE_BENEATH, AT_RESOLVE_BENEATH), not by os.Root, which opens
// every directory on the way and follows each link itself, one host call or more a step. What
// the host refuses as leading out of the directory (ENOTCAPABLE: an absolute link, or ".." from
// the directory itself, xnu's vfs_lookup.c) is asked of os.Root after all, for its own answer,
// which is what the callers that find a link leading out of a mount count on (leadsOut).
//
// Where they differ, the host is what a real kernel does: a directory that may be searched and
// not read is passed (os.Root opens it to be read), and a path may follow 32 links
// (MAXSYMLINKS), not os.Root's 8.

const (
	oResolveBeneath  = 0x1000 // O_RESOLVE_BENEATH, <sys/fcntl.h>
	atResolveBeneath = 0x2000 // AT_RESOLVE_BENEATH
	eNotCapable      = syscall.Errno(107)
)

// beneathDirs is a host descriptor of each held root's directory.
var beneathDirs sync.Map // *os.Root -> int

// holdBeneath keeps a descriptor of a root's directory for its lookups, opened through the
// root itself so it is the same directory whatever has become of its path.
func holdBeneath(r *os.Root) {
	f, err := r.Open(".")
	if err != nil {
		return
	}
	defer f.Close()
	if h, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0); err == nil {
		beneathDirs.Store(r, h)
	}
}

// dropBeneath lets go of what holdBeneath kept, before the root is closed.
func dropBeneath(r *os.Root) {
	if h, ok := beneathDirs.LoadAndDelete(r); ok {
		unix.Close(h.(int))
	}
}

func beneathDir(r *os.Root, name string) (int, bool) {
	if name == "" || name[0] == '/' {
		return -1, false // os.Root's own error
	}
	h, ok := beneathDirs.Load(r)
	if !ok {
		return -1, false
	}
	return h.(int), true
}

// beneathStat is os.Root's Stat (follow) or Lstat of a name.
func beneathStat(r *os.Root, name string, follow bool, st *syscall.Stat_t) error {
	if dir, ok := beneathDir(r, name); ok {
		flags := atResolveBeneath
		if !follow {
			flags |= unix.AT_SYMLINK_NOFOLLOW
		}
		err := ignoringEINTR(func() error { return fstatat(dir, name, st, flags) })
		if err != eNotCapable {
			if err != nil {
				return &fs.PathError{Op: "statat", Path: name, Err: err}
			}
			return nil
		}
	}
	var (
		fi  fs.FileInfo
		err error
	)
	if follow {
		fi, err = r.Stat(name)
	} else {
		fi, err = r.Lstat(name)
	}
	if err != nil {
		return err
	}
	raw, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return syscall.EINVAL
	}
	*st = *raw
	return nil
}

// unix.Stat_t is syscall.Stat_t, field for field.
var _ [unsafe.Sizeof(unix.Stat_t{}) - unsafe.Sizeof(syscall.Stat_t{})]byte
var _ [unsafe.Sizeof(syscall.Stat_t{}) - unsafe.Sizeof(unix.Stat_t{})]byte

func fstatat(dir int, name string, st *syscall.Stat_t, flags int) error {
	return unix.Fstatat(dir, name, (*unix.Stat_t)(unsafe.Pointer(st)), flags)
}

// beneathLstat and beneathStatInfo are os.Root's Lstat and Stat.
func beneathLstat(r *os.Root, name string) (fs.FileInfo, error) {
	return beneathInfo(r, name, false)
}

func beneathStatInfo(r *os.Root, name string) (fs.FileInfo, error) {
	return beneathInfo(r, name, true)
}

func beneathInfo(r *os.Root, name string, follow bool) (fs.FileInfo, error) {
	if _, ok := beneathDir(r, name); !ok {
		if follow {
			return r.Stat(name)
		}
		return r.Lstat(name)
	}
	info := &hostInfo{name: path.Base(name)}
	if err := beneathStat(r, name, follow, &info.st); err != nil {
		return nil, err
	}
	return info, nil
}

// beneathOpenHost is os.Root's OpenFile of a name as a host descriptor the caller owns and
// closes, closed on exec. os.Root follows a last link whatever the flags say, and so does this.
func beneathOpenHost(r *os.Root, name string, flags int, perm uint32) (int, error) {
	if dir, ok := beneathDir(r, name); ok {
		h, err := openBeneath(dir, name, flags&^syscall.O_NOFOLLOW, perm)
		if err != eNotCapable {
			if err != nil {
				return -1, &fs.PathError{Op: "openat", Path: name, Err: err}
			}
			return h, nil
		}
	}
	f, err := r.OpenFile(name, flags, fs.FileMode(perm))
	if err != nil {
		return -1, err
	}
	defer f.Close()
	return unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
}

// beneathOpenFile and beneathOpen are os.Root's OpenFile and Open.
func beneathOpenFile(r *os.Root, name string, flags int, perm fs.FileMode) (*os.File, error) {
	if _, ok := beneathDir(r, name); !ok {
		return r.OpenFile(name, flags, perm)
	}
	h, err := beneathOpenHost(r, name, flags, hostPerm(perm))
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), name), nil
}

func beneathOpen(r *os.Root, name string) (*os.File, error) {
	return beneathOpenFile(r, name, os.O_RDONLY, 0)
}

// beneathReadlink is os.Root's Readlink: the directory a link is in is found beneath, opened
// to be read as os.Root opens each it passes, and the link is read in it.
func beneathReadlink(r *os.Root, name string) (string, error) {
	dir, ok := beneathDir(r, name)
	if !ok {
		return r.Readlink(name)
	}
	parent, base := path.Split(name)
	if base == "" || base == "." || base == ".." {
		return r.Readlink(name)
	}
	at := dir
	if parent != "" {
		h, err := openBeneath(dir, parent, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err == eNotCapable {
			return r.Readlink(name)
		} else if err != nil {
			return "", &fs.PathError{Op: "readlinkat", Path: name, Err: err}
		}
		defer unix.Close(h)
		at = h
	}
	for size := 256; ; size *= 2 {
		buf := make([]byte, size)
		var n int
		err := ignoringEINTR(func() (err error) { n, err = unix.Readlinkat(at, base, buf); return })
		if err != nil {
			return "", &fs.PathError{Op: "readlinkat", Path: name, Err: err}
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
}

func openBeneath(dir int, name string, flags int, perm uint32) (h int, err error) {
	err = ignoringEINTR(func() error {
		h, err = unix.Openat(dir, name, flags|unix.O_CLOEXEC|oResolveBeneath, perm)
		return err
	})
	return h, err
}

func ignoringEINTR(f func() error) error {
	for {
		if err := f(); err != syscall.EINTR {
			return err
		}
	}
}

// hostPerm is the mode os.Root gives the host for a FileMode (syscallMode in package os).
func hostPerm(m fs.FileMode) uint32 {
	o := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		o |= syscall.S_ISUID
	}
	if m&fs.ModeSetgid != 0 {
		o |= syscall.S_ISGID
	}
	if m&fs.ModeSticky != 0 {
		o |= syscall.S_ISVTX
	}
	return o
}

// hostInfo is what os.Root's Lstat or Stat says of a host file, from its struct stat
// (fillFileStatFromSys in package os).
type hostInfo struct {
	name string
	st   syscall.Stat_t
}

func (h *hostInfo) Name() string       { return h.name }
func (h *hostInfo) Size() int64        { return h.st.Size }
func (h *hostInfo) ModTime() time.Time { return time.Unix(h.st.Mtimespec.Unix()) }
func (h *hostInfo) IsDir() bool        { return h.Mode().IsDir() }
func (h *hostInfo) Sys() any           { return &h.st }

func (h *hostInfo) Mode() fs.FileMode {
	m := fs.FileMode(h.st.Mode & 0o777)
	switch h.st.Mode & syscall.S_IFMT {
	case syscall.S_IFBLK, syscall.S_IFWHT:
		m |= fs.ModeDevice
	case syscall.S_IFCHR:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case syscall.S_IFDIR:
		m |= fs.ModeDir
	case syscall.S_IFIFO:
		m |= fs.ModeNamedPipe
	case syscall.S_IFLNK:
		m |= fs.ModeSymlink
	case syscall.S_IFSOCK:
		m |= fs.ModeSocket
	}
	if h.st.Mode&syscall.S_ISGID != 0 {
		m |= fs.ModeSetgid
	}
	if h.st.Mode&syscall.S_ISUID != 0 {
		m |= fs.ModeSetuid
	}
	if h.st.Mode&syscall.S_ISVTX != 0 {
		m |= fs.ModeSticky
	}
	return m
}
