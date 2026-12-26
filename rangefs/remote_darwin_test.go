package rangefs

import (
	"testing"

	"golang.org/x/sys/unix"
)

// Opening an immutable file for writing returns EPERM, while mode
// 0400 denies a non-root writer with EACCES.
func TestOnlineImmutableCache(t *testing.T) {
	testOnlineReadOnlyCache(t, func(path string) error {
		if err := unix.Chflags(path, unix.UF_IMMUTABLE); err != nil {
			return err
		}
		t.Cleanup(func() {
			if err := unix.Chflags(path, 0); err != nil {
				t.Error(err)
			}
		})
		return nil
	})
}
