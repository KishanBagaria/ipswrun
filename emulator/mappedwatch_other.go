//go:build !darwin

package emulator

// hostWatch is none on a host without a kqueue: every mapped file is looked at, at every call.
type hostWatch struct{}

func newHostWatch() *hostWatch { return nil }

func (*hostWatch) add(int) bool                  { return false }
func (*hostWatch) changed() (map[int]bool, bool) { return nil, false }
func (*hostWatch) close()                        {}
