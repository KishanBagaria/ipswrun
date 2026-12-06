//go:build !darwin && !linux

package emulator

import "os"

func cloneFileCoW(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, mode os.FileMode) error {
	return copyFileSparse(srcRoot, srcRel, dstRoot, dstRel, mode)
}
