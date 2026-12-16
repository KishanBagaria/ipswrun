package emulator

import (
	"io/fs"
	"os"
	"syscall"
)

// On Linux a name under the home or a mount is looked up by os.Root (see beneath_darwin.go).

func holdBeneath(*os.Root) {}
func dropBeneath(*os.Root) {}

func beneathStat(r *os.Root, name string, follow bool, st *syscall.Stat_t) error {
	return rootStat(r, name, follow, st)
}

func beneathInfo(r *os.Root, name string, follow bool) (fs.FileInfo, error) {
	return rootInfo(r, name, follow)
}

func beneathLstat(r *os.Root, name string) (fs.FileInfo, error)    { return r.Lstat(name) }
func beneathStatInfo(r *os.Root, name string) (fs.FileInfo, error) { return r.Stat(name) }
func beneathOpen(r *os.Root, name string) (*os.File, error)        { return r.Open(name) }
func beneathReadlink(r *os.Root, name string) (string, error)      { return r.Readlink(name) }

func beneathOpenFile(r *os.Root, name string, flags int, perm fs.FileMode) (*os.File, error) {
	return r.OpenFile(name, flags, perm)
}

func beneathOpenHost(r *os.Root, name string, flags int, perm uint32) (int, error) {
	return rootOpenHost(r, name, flags, perm)
}
