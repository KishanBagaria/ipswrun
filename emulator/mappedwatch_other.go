//go:build !darwin

package emulator

// Without a host kqueue, each refresh checks all mapped files.
type hostWatch struct{}

func newHostWatch() *hostWatch { return nil }

func (*hostWatch) add(int) bool                  { return false }
func (*hostWatch) changed() (map[int]bool, bool) { return nil, false }
func (*hostWatch) close()                        {}
