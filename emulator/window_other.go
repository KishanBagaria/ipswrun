//go:build !(darwin && arm64)

package emulator

import "errors"

var errNoWindow = errors.New("a window of the display's is the host's own, which only a Mac with Apple silicon has")

// WindowLoop is for a host that has windows (see window_darwin_arm64.go).
func WindowLoop(func()) error { return errNoWindow }

func windowAvailable() error { return errNoWindow }
