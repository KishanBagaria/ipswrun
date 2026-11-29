package emulator

import (
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// The standard input a run was started with is the host's, and where it is no terminal the host
// is asked whether it can be read: a file always can, a pipe when something is in it or nobody
// is left to write, and of nothing (/dev/null) poll says it is no descriptor to ask of while
// select finds it ready both ways. As measured on macOS 27.2.1 (tests/kernel/io/input.c, and by hand
// of a file and of pipes). A pipe with nothing in it yet is not known to be ready, and a wait
// for it stops the run: nothing here wakes a thread when the host's input comes.

type hostInput int

const (
	inputOther hostInput = iota // what was not measured
	inputFile
	inputNothing
	inputPipe
	inputStream  // host socket or non-bridged terminal on stdio (readable via poll, writable)
	inputOutPipe // host stdout or stderr pipe/socket (writable, not readable)
)

// nothingDevices are the host's /dev/null and /dev/zero, which poll, select and mmap were
// measured to answer alike.
var nothingDevices = sync.OnceValue(func() map[uint64]bool {
	are := map[uint64]bool{}
	for _, name := range []string{"/dev/null", "/dev/zero"} {
		var st syscall.Stat_t
		if syscall.Stat(name, &st) == nil {
			are[uint64(st.Rdev)] = true
		}
	}
	return are
})

// input says what kind of thing the run's own standard I/O is, for a descriptor of it; and
// that a descriptor is of /dev/null or /dev/zero, however it was come by.
func (f *fd) input() hostInput {
	if f.kind != hostFD && f.kind != stdioFD {
		return inputOther
	}
	var st syscall.Stat_t
	if syscall.Fstat(f.host, &st) != nil {
		if f.kind == stdioFD && (f.host == 1 || f.host == 2) {
			return inputOutPipe
		}
		return inputOther
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
		if f.kind == stdioFD {
			return inputFile
		}
	case syscall.S_IFCHR:
		if nothingDevices()[uint64(st.Rdev)] {
			return inputNothing
		}
		if f.kind == stdioFD && term.IsTerminal(f.host) {
			return inputStream
		}
	case syscall.S_IFIFO, syscall.S_IFSOCK:
		if f.kind == stdioFD {
			if f.host == 0 {
				if st.Mode&syscall.S_IFMT == syscall.S_IFIFO {
					return inputPipe
				}
				return inputStream
			}
			return inputOutPipe
		}
	}
	return inputOther
}

// hostReadable asks the host whether its pipe can be read now, and whether nobody is left to
// write to it. Hosts differ in what they say of an ended pipe with nothing in it; either way it
// can be read, of nothing.
func (f *fd) hostReadable() (readable, ended bool) {
	asked := []unix.PollFd{{Fd: int32(f.host), Events: unix.POLLIN}}
	if n, err := unix.Poll(asked, 0); err != nil || n == 0 {
		return false, false
	}
	ended = asked[0].Revents&unix.POLLHUP != 0
	return ended || asked[0].Revents&unix.POLLIN != 0, ended
}

// inputPolled is what poll answers of the run's standard input, or of /dev/null; false where
// nothing here says.
func (f *fd) inputPolled(events uint16) (uint16, bool) {
	switch f.input() {
	case inputFile:
		return events & (pollReading | pollWriting), true
	case inputNothing:
		return pollInvalid, true
	case inputPipe:
		readable, ended := f.hostReadable()
		switch {
		case ended:
			return events&pollReading | pollHangup, true
		case readable:
			return events & pollReading, true
		}
	case inputStream:
		readable, ended := f.hostReadable()
		var out uint16
		if events&pollWriting != 0 {
			out |= events & pollWriting
		}
		if ended {
			out |= events&pollReading | pollHangup
		} else if readable {
			out |= events & pollReading
		}
		return out, true
	case inputOutPipe:
		return events & pollWriting, true
	}
	return 0, false
}

// inputSelected says whether select finds the run's standard I/O, or /dev/null, ready to be
// read or written, and whether anything here says: a read-end pipe is found writable too, and a
// write-end pipe is writable only, as measured on macOS 27.2.1.
func (f *fd) inputSelected(writing bool) (ready, known bool) {
	switch f.input() {
	case inputFile, inputNothing:
		return true, true
	case inputPipe, inputStream:
		if writing {
			return true, true
		}
		readable, _ := f.hostReadable()
		return readable, true
	case inputOutPipe:
		return writing, true
	}
	return false, false
}

func (f *fd) inputReady(writing bool) bool {
	ready, _ := f.inputSelected(writing)
	return ready
}
