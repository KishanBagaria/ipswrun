package emulator

import (
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// What os.Root itself answers of a name: on Linux every answer, on Darwin those the host's
// lookup beneath a directory cannot give (see beneath_darwin.go).

// rootInfo is os.Root's Stat (follow) or Lstat of a name.
func rootInfo(r *os.Root, name string, follow bool) (fs.FileInfo, error) {
	if follow {
		return r.Stat(name)
	}
	return r.Lstat(name)
}

// rootStat is rootInfo's struct stat.
func rootStat(r *os.Root, name string, follow bool, st *syscall.Stat_t) error {
	fi, err := rootInfo(r, name, follow)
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

// rootOpenHost is os.Root's OpenFile of a name as a host descriptor the caller owns and
// closes, closed on exec.
func rootOpenHost(r *os.Root, name string, flags int, perm uint32) (int, error) {
	f, err := r.OpenFile(name, flags, fs.FileMode(perm))
	if err != nil {
		return -1, err
	}
	defer f.Close()
	return unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
}
