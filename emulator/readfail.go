package emulator

import (
	"fmt"
	"os"
	"sync/atomic"
)

// A read of the release's files can fail: bytes the download cache does not have when the run is
// offline, or a fetch that gave up (rangefs asks again for a minute first). The process that
// asked is told as of an I/O error of its disk: the system call fails with EIO, and a page of a
// mapped file that cannot be brought in faults with SIGBUS (EFAULT, for the kernel's access to
// it), as xnu's vnode pager answers a failed page-in with KERN_MEMORY_ERROR. That is from the
// source and was not measured. The machine runs on. What the shared cache's pages, a template of
// the data volume, or a Mach trap cannot read still stops the run.

// readFailures counts them; the first maxReadFailuresSaid are said on standard error.
var readFailures atomic.Uint64

const maxReadFailuresSaid = 32

// readFailed says, on standard error, of the first few, whose read failed, why, and what it was
// told.
func (p *Process) readFailed(why, told string) {
	switch n := readFailures.Add(1); {
	case n <= maxReadFailuresSaid:
		fmt.Fprintf(os.Stderr, "ipswrun: %s (pid %d): %s: %s\n", p.label, p.pid, why, told)
	case n == maxReadFailuresSaid+1:
		fmt.Fprintln(os.Stderr, "ipswrun: more reads of the release's files failed; no more are said")
	}
}

// readFails is a read of the release's files that failed in a system call, for the call to fail
// with errno (see Process.call).
func readFails(errno int64, format string, args ...any) {
	panic(stop{message: fmt.Sprintf(format, args...), errno: errno})
}

// callsOwn is a panic that the system call it happened in answers for: a fault (EFAULT) or a read
// of the release's files that failed.
func callsOwn(r any) bool {
	switch r := r.(type) {
	case fault:
		return true
	case stop:
		return r.errno != 0
	}
	return false
}

// unlessReadFails runs what is to be done once a call has been made (the file watchers' telling
// of it); a read of the release's files that fails in it leaves that undone, and is said.
func (p *Process) unlessReadFails(after func()) {
	defer func() {
		if r := recover(); r != nil {
			s, ok := r.(stop)
			if !ok || s.errno == 0 {
				panic(r)
			}
			p.readFailed(s.message, "not told to what watches the files")
		}
	}()
	after()
}
