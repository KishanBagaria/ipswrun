package emulator

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Looking a name up beneath a root's directory answers what os.Root answers, links that lead
// out of it, "..", case and missing names included.
func TestBeneathMatchesRoot(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "root")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "d", "e"), 0o755))
	must(os.WriteFile(filepath.Join(top, "outside"), []byte("out"), 0o644))
	must(os.WriteFile(filepath.Join(dir, "f"), []byte("f"), 0o644))
	must(os.WriteFile(filepath.Join(dir, "d", "g"), []byte("g"), 0o644))
	for name, to := range map[string]string{
		"in": "d/g", "dir": "d", "up": "../outside", "abs": "/etc", "dangling": "nope",
		"loop": "loop", "d/back": "../f", "d/e/twice": "../../d/g", "d/out": "../../outside",
		"viadir": "dir/e/twice", "trailing": "d/", "toup": "up",
	} {
		must(os.Symlink(to, filepath.Join(dir, name)))
	}
	r, err := os.OpenRoot(dir)
	must(err)
	defer r.Close()
	holdBeneath(r)
	defer dropBeneath(r)
	if _, ok := beneathDirs.Load(r); !ok {
		t.Fatal("no directory held")
	}

	say := func(err error) string {
		var errno syscall.Errno
		switch {
		case err == nil:
			return "ok"
		case errors.As(err, &errno):
			return errno.Error()
		}
		return hostErrnoName(err)
	}
	names := []string{".", "f", "F", "d", "D/G", "d/g", "in", "dir", "dir/g", "dir/e", "up", "abs", "abs/hosts",
		"dangling", "loop", "d/back", "d/e/twice", "d/out", "viadir", "trailing", "toup", "f/x", "nope", "d/nope",
		"in/x", "dir/../f"}
	for _, name := range names {
		for _, follow := range []bool{false, true} {
			var a, b syscall.Stat_t
			errA := beneathStat(r, name, follow, &a)
			var fi os.FileInfo
			var errB error
			if follow {
				fi, errB = r.Stat(name)
			} else {
				fi, errB = r.Lstat(name)
			}
			if errB == nil {
				b = *fi.Sys().(*syscall.Stat_t)
			}
			if say(errA) != say(errB) || (errA == nil && hostFileOf(&a) != hostFileOf(&b)) {
				t.Errorf("stat %q follow=%v: beneath %s %v, os.Root %s %v", name, follow, say(errA), hostFileOf(&a), say(errB), hostFileOf(&b))
			}
			if info, err := beneathInfo(r, name, follow); say(err) != say(errB) || (err == nil && (info.Mode() != fi.Mode() || info.Size() != fi.Size() || !info.ModTime().Equal(fi.ModTime()))) {
				t.Errorf("info %q follow=%v: beneath %s, os.Root %s", name, follow, say(err), say(errB))
			}
		}
		h, errA := beneathOpenHost(r, name, syscall.O_RDONLY, 0)
		f, errB := r.Open(name)
		var a, b syscall.Stat_t
		if errA == nil {
			syscall.Fstat(h, &a)
			if flags, _ := fcntl(h, syscall.F_GETFD, 0); flags&syscall.FD_CLOEXEC == 0 {
				t.Errorf("open %q: not closed on exec", name)
			}
			syscall.Close(h)
		}
		if errB == nil {
			syscall.Fstat(int(f.Fd()), &b)
			f.Close()
		}
		if say(errA) != say(errB) || hostFileOf(&a) != hostFileOf(&b) {
			t.Errorf("open %q: beneath %s, os.Root %s", name, say(errA), say(errB))
		}
		textA, errA := beneathReadlink(r, name)
		textB, errB := r.Readlink(name)
		if say(errA) != say(errB) || textA != textB {
			t.Errorf("readlink %q: beneath %q %s, os.Root %q %s", name, textA, say(errA), textB, say(errB))
		}
	}
	// Made beneath as os.Root makes it, and not made where a link leads out.
	for _, name := range []string{"new", "d/new", "dangling", "up", "nope/x"} {
		h, errA := beneathOpenHost(r, name, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0o600)
		if errA == nil {
			syscall.Close(h)
			os.Remove(filepath.Join(dir, name))
		}
		f, errB := r.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errB == nil {
			f.Close()
			os.Remove(filepath.Join(dir, name))
		}
		if say(errA) != say(errB) {
			t.Errorf("create %q: beneath %s, os.Root %s", name, say(errA), say(errB))
		}
	}
}

func hostErrnoName(err error) string { return fmt.Sprintf("errno %d", -hostErrno(err)) }

func fcntl(fd int, cmd, arg int) (int, error) {
	r, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(cmd), uintptr(arg))
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}
