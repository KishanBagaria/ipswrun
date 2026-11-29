//go:build !((darwin && arm64) || (linux && arm64))

package emulator

import "errors"

func vmSetup() error {
	return errors.New("hardware virtualization is only supported on Apple Silicon macOS and arm64 Linux")
}

func newVMEngine(hooks) (engine, error) {
	return nil, vmSetup()
}

func vmDo(fn func()) { fn() }

func vmReport() {}
