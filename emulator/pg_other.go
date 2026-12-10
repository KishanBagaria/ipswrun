//go:build !(darwin && arm64)

package emulator

import "errors"

func newGfxHost(uint64, []byte, func(surfaces bool, vector uint32)) (gfxHost, error) {
	return nil, errors.New("the paravirtualized GPU is the host's own, which only a Mac with Apple silicon has")
}
