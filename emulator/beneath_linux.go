package emulator

import (
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// On Linux a name under the home or a mount is looked up by os.Root (see beneath_darwin.go).

func holdBeneath(*os.Root) {}
func dropBeneath(*os.Root) {}

func beneathStat(r *os.Root, name string, follow bool, st *syscall.Stat_t) error {
	fi, err := beneathInfo(r, name, follow)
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

func beneathInfo(r *os.Root, name string, follow bool) (fs.FileInfo, error) {
	if follow {
		return r.Stat(name)
	}
	return r.Lstat(name)
}

func beneathLstat(r *os.Root, name string) (fs.FileInfo, error)    { return r.Lstat(name) }
func beneathStatInfo(r *os.Root, name string) (fs.FileInfo, error) { return r.Stat(name) }
func beneathOpen(r *os.Root, name string) (*os.File, error)        { return r.Open(name) }
func beneathReadlink(r *os.Root, name string) (string, error)      { return r.Readlink(name) }

func beneathOpenFile(r *os.Root, name string, flags int, perm fs.FileMode) (*os.File, error) {
	return r.OpenFile(name, flags, perm)
}

func beneathOpenHost(r *os.Root, name string, flags int, perm uint32) (int, error) {
	f, err := r.OpenFile(name, flags, fs.FileMode(perm))
	if err != nil {
		return -1, err
	}
	defer f.Close()
	return unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
}
