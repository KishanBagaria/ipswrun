package emulator

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// Backend names the CPU execution backend used to run guest code.
type Backend string

const (
	// BackendAuto uses Apple's Hypervisor.framework on entitled Apple Silicon macOS or Linux
	// /dev/kvm on arm64 Linux when available, falling back to Unicorn otherwise.
	BackendAuto Backend = ""
	// BackendHypervisor requires Apple's Hypervisor.framework on Apple Silicon macOS.
	BackendHypervisor Backend = "hypervisor"
	// BackendKVM requires /dev/kvm on arm64 Linux.
	BackendKVM Backend = "kvm"
	// BackendUnicorn always uses Unicorn.
	BackendUnicorn Backend = "unicorn"
)

// ParseBackend parses a backend name from a CLI flag or environment variable.
func ParseBackend(raw string) (Backend, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto", "automatic":
		return BackendAuto, nil
	case "hypervisor", "hvf":
		return BackendHypervisor, nil
	case "kvm":
		return BackendKVM, nil
	case "unicorn":
		return BackendUnicorn, nil
	default:
		return "", fmt.Errorf("unknown backend %q (want auto, hypervisor, kvm, or unicorn)", raw)
	}
}

// NativeBackend returns this host's hardware-virtualization backend, or empty if this host has none.
func NativeBackend() Backend {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "darwin/arm64":
		return BackendHypervisor
	case "linux/arm64":
		return BackendKVM
	default:
		return ""
	}
}

// errProfiled is why Hypervisor.framework cannot be used for now: see vmProfiled.
var errProfiled = errors.New("Hypervisor.framework runs no guest while this process takes a CPU profile (pprof.StartCPUProfile): stop it first, or use the Unicorn backend")

// nativeReady is why a run cannot start now on this host's hardware virtualization.
func nativeReady() error {
	if err := vmSetup(); err != nil {
		return err
	}
	return vmProfiled()
}

// NativeAvailable reports whether this host's hardware-virtualization backend can create a VM.
func NativeAvailable() bool {
	return nativeReady() == nil
}

// ResolveBackend turns a requested backend (including BackendAuto, honoring IPSWRUN_ENGINE when
// BackendAuto is passed) into the concrete backend that will run, or returns why it cannot.
func ResolveBackend(requested Backend) (Backend, error) {
	if requested == BackendAuto {
		if env := os.Getenv("IPSWRUN_ENGINE"); env != "" {
			parsed, err := ParseBackend(env)
			if err != nil {
				return "", fmt.Errorf("IPSWRUN_ENGINE: %w", err)
			}
			requested = parsed
		}
	}
	switch requested {
	case BackendUnicorn:
		return BackendUnicorn, nil
	case BackendAuto:
		if native := NativeBackend(); native != "" && vmSetup() == nil {
			if err := vmProfiled(); err != nil {
				return "", err // it passes, and is not to choose another CPU unsaid
			}
			return native, nil
		}
		return BackendUnicorn, nil
	case BackendHypervisor:
		if NativeBackend() != BackendHypervisor {
			return "", errors.New("hypervisor backend is only supported on Apple Silicon macOS")
		}
		if err := nativeReady(); err != nil {
			return "", err
		}
		return BackendHypervisor, nil
	case BackendKVM:
		if NativeBackend() != BackendKVM {
			return "", errors.New("kvm backend is only supported on arm64 Linux")
		}
		if err := vmSetup(); err != nil {
			return "", err
		}
		return BackendKVM, nil
	default:
		return "", fmt.Errorf("unknown backend %q", requested)
	}
}

// engine is a CPU and the memory it sees.
type engine interface {
	close()
	nativeMMU() bool
	reg(id int) uint64
	setReg(id int, v uint64)
	regBytes(id int, v []byte)
	setRegBytes(id int, v []byte)
	newContext() uintptr
	save(context uintptr)
	restore(context uintptr)
	freeContext(context uintptr)
	contextReg(context uintptr, id int) uint64
	setContextReg(context uintptr, id int, v uint64)
	contextRegBytes(context uintptr, id int, v []byte)
	setContextRegBytes(context uintptr, id int, v []byte)
	setCPReg(crn, crm, op0, op1, op2 uint32, v uint64)
	// idRegister is what the CPU's ID register of CRm and op2 (op0 3, op1 0, CRn 0) holds, if
	// the engine knows it.
	idRegister(crm, op2 uint32) (uint64, bool)
	memMap(addr, size uint64, prot uint32)
	// memMapData maps pages that already hold data (and zeros past it): no CPU can reach them
	// before they do.
	memMapData(addr, size uint64, data []byte, prot uint32)
	memMapHost(addr uint64, backing []byte, off, size uint64, prot uint32)
	memProtect(addr, size uint64, prot uint32)
	forgetTranslations()
	forgetCode()
	memUnmap(addr, size uint64)
	memRead(addr uint64, n int) ([]byte, error)
	memReadInto(addr uint64, out []byte) error
	memWrite(addr uint64, data []byte)
	start(begin, until, timeoutMicros uint64) error
	startFor(begin, count uint64) error
	stop()
}

func newEngine(backend Backend, h hooks) (engine, error) {
	if backend == BackendHypervisor || backend == BackendKVM {
		return newVMEngine(h)
	}
	return newUnicornEngine(h)
}
