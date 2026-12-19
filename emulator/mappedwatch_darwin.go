//go:build darwin

package emulator

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// hostWatch is a kqueue of the host's that tells of the changes made to the mapped files' inodes
// by anyone (see refreshMapped): a write or an msync, a change of size, of times or of mode, a
// link, a rename or a removal, each told before the call that made it returns, as measured on
// macOS 27.3.
type hostWatch struct{ kq int }

func newHostWatch() *hostWatch {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil
	}
	syscall.CloseOnExec(kq)
	return &hostWatch{kq: kq}
}

const hostWatchNotes = unix.NOTE_DELETE | unix.NOTE_WRITE | unix.NOTE_EXTEND | unix.NOTE_ATTRIB |
	unix.NOTE_LINK | unix.NOTE_RENAME | unix.NOTE_REVOKE | unix.NOTE_FUNLOCK

// add watches the file a descriptor is of, until the descriptor is closed; false if it cannot.
func (w *hostWatch) add(fd int) bool {
	if fd < 0 {
		return false
	}
	change := kevent64S{ident: uint64(fd), filter: unix.EVFILT_VNODE, flags: unix.EV_ADD | unix.EV_CLEAR, fflags: hostWatchNotes}
	_, errno := w.kevent64(&change, 1, nil, 0)
	return errno == 0
}

// kevent64 is the host's kevent64 with KEVENT_FLAG_IMMEDIATE (a kqueue asked by kevent64 is
// asked by it alone: kevent refuses it then). A zero timeout returns at once too, but costs a
// hundred times as much (12 µs against 0.14 on macOS 27.3).
func (w *hostWatch) kevent64(changes *kevent64S, nchanges int, events *kevent64S, nevents int) (int, syscall.Errno) {
	n, _, errno := unix.Syscall9(unix.SYS_KEVENT64, uintptr(w.kq), uintptr(unsafe.Pointer(changes)), uintptr(nchanges),
		uintptr(unsafe.Pointer(events)), uintptr(nevents), keventFlagImmediate, 0, 0, 0)
	return int(n), errno
}

// kevent64S is struct kevent64_s.
type kevent64S struct {
	ident  uint64
	filter int16
	flags  uint16
	fflags uint32
	data   int64
	udata  uint64
	ext    [2]uint64
}

// changed is the descriptors whose files changed since it was last asked, nil if none did; ok is
// false if the kqueue could not say.
func (w *hostWatch) changed() (fds map[int]bool, ok bool) {
	var events [64]kevent64S
	for {
		n, errno := w.kevent64(nil, 0, &events[0], len(events))
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return nil, false
		}
		for _, e := range events[:n] {
			if fds == nil {
				fds = map[int]bool{}
			}
			fds[int(e.ident)] = true
		}
		if n < len(events) {
			return fds, true
		}
	}
}

func (w *hostWatch) close() { syscall.Close(w.kq) }
