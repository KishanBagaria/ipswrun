package emulator

import (
	"errors"
	"io"
	"runtime/pprof"
	"testing"
)

func TestProfiledBackend(t *testing.T) {
	if NativeBackend() == "" || vmSetup() != nil {
		t.Skip("no Hypervisor.framework")
	}
	t.Setenv("IPSWRUN_ENGINE", "")
	if err := pprof.StartCPUProfile(io.Discard); err != nil {
		t.Skip(err) // the tests themselves are profiled
	}
	backend, err := ResolveBackend(BackendAuto)
	pprof.StopCPUProfile()
	if !errors.Is(err, errProfiled) {
		t.Errorf("with a CPU profile: %q, %v", backend, err)
	}
	if backend, err := ResolveBackend(BackendAuto); backend != BackendHypervisor || err != nil {
		t.Errorf("after it: %q, %v", backend, err)
	}
}
