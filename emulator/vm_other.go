//go:build !((darwin && arm64) || (linux && arm64))

package emulator

import (
	"context"
	"errors"
	"time"
)

type vmVCPU struct{}

func vmProfiled() error { return nil }

func vmSetup() error {
	return errors.New("hardware virtualization is only supported on Apple Silicon macOS and arm64 Linux")
}

func vmMaxHostVCPUs() int { return 1 }

func newVMEngine(hooks) (engine, error) {
	return nil, vmSetup()
}

func vmDo(fn func())                             { fn() }
func vmDoRun(_ context.Context, fn func()) error { fn(); return nil }

func vmReport() {}

func (m *Machine) multiCore() bool              { return false }
func (p *Process) bindCurrent(t *thread)        { p.current = t }
func (p *Process) quiesce(bool)                 {}
func (p *Process) kickOtherVCPUs()              {}
func (p *Process) kickForSignal(pendingSignal)  {}
func (p *Process) syncThread(*thread)           {}
func (m *Machine) mcEnterKext() func()          { return func() {} }
func (m *Machine) mcUpdateWakeLocked(time.Time) {}
func (m *Machine) mcKickAllLocked(*vmVCPU)      {}
func (m *Machine) mcSignalCoordinator()         {}
func (m *Machine) mcWaitKextReply(*Process, *port) (machMessage, bool) {
	return machMessage{}, false
}
func (m *Machine) runMultiCore(time.Duration) error {
	return errors.New("multi-core execution requires hardware virtualization (Apple Silicon macOS or arm64 Linux)")
}
