//go:build darwin

package emulator

import (
	"os"

	"golang.org/x/sys/unix"
)

// cloneFileCoW clones srcName inside srcRoot to dstName inside dstRoot using APFS clonefileat
// when possible, falling back to a sparse-aware regular copy if cross-filesystem or unsupported.
func cloneFileCoW(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, mode os.FileMode) error {
	srcDir, srcName, err := openRootParent(srcRoot, srcRel)
	if err != nil {
		return err
	}
	defer srcDir.Close()

	dstDir, dstName, err := openRootParent(dstRoot, dstRel)
	if err != nil {
		return err
	}
	defer dstDir.Close()

	err = unix.Clonefileat(int(srcDir.Fd()), srcName, int(dstDir.Fd()), dstName, unix.CLONE_NOFOLLOW)
	if err == nil {
		if chErr := unix.Fchmodat(int(dstDir.Fd()), dstName, uint32(mode), unix.AT_SYMLINK_NOFOLLOW); chErr != nil && chErr != unix.ENOTSUP {
			return dstRoot.Chmod(dstRel, mode)
		}
		return nil
	}
	if err != unix.EXDEV && err != unix.ENOTSUP && err != unix.EINVAL {
		return err
	}
	return copyFileSparse(srcRoot, srcRel, dstRoot, dstRel, mode)
}
