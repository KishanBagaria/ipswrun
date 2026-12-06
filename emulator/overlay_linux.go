//go:build linux

package emulator

import (
	"os"

	"golang.org/x/sys/unix"
)

// cloneFileCoW clones srcRel inside srcRoot to dstRel inside dstRoot using FICLONE reflink
// when the host filesystem supports it, falling back to a sparse-aware copy.
func cloneFileCoW(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, mode os.FileMode) error {
	src, err := srcRoot.Open(srcRel)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := dstRoot.OpenFile(dstRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); err == nil {
		_ = dst.Chmod(mode)
		return dst.Close()
	}
	_ = dst.Close()
	_ = dstRoot.Remove(dstRel)
	return copyFileSparse(srcRoot, srcRel, dstRoot, dstRel, mode)
}
