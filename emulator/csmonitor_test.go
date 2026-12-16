package emulator

import (
	"strings"
	"testing"

	"github.com/blacktop/go-macho"
)

// sptmKernel is as much of a kernel as says it is for a machine with the page table monitor.
func sptmKernel() *macho.File {
	f, s := &macho.File{}, &macho.Segment{}
	s.Name, s.Memsz = "__DATA_SPTM", pageSize
	f.Loads = append(f.Loads, s)
	return f
}

func TestKextCodeSigningMonitor(t *testing.T) {
	p := newProcess(t)
	k := newTestKextHost(t, p)
	f := &macho.File{}
	s := &macho.Segment{}
	s.Name = "__DATA_SPTM"
	f.Loads = append(f.Loads, s)
	if _, ok := kernelMonitor(f); ok {
		t.Fatal("empty segment established a monitor type")
	}
	s.Memsz = pageSize
	if got, ok := kernelMonitor(f); !ok || got != 2 {
		t.Fatalf("monitor %d, known %v", got, ok)
	}
	const fn = kextImageBase + 0x30000
	k.mapZero(fn, pageSize, protAll)
	k.patchAddr(fn, "_code_signing_configuration", kpiTXMConfiguration)
	onMain(func() {
		addr := k.mallocZero(8)
		k.write(addr, le64(^uint64(0)))
		k.call(fn, addr, 0)
		if got := k.u64(addr); got != 0xffffffff00000002 {
			t.Errorf("monitor and adjacent word = %#x", got)
		}
		var caught any
		func() {
			defer func() { caught = recover() }()
			k.call(fn, addr, addr+4)
		}()
		if st, ok := caught.(stop); !ok || st.kind != StopUnimplemented || !strings.Contains(st.message, "runtime policy") {
			t.Errorf("expected stop for unknown policy, got %v", caught)
		}
	})
}

func TestMonitorSysctlWithoutSPTM(t *testing.T) {
	p := newProcess(t)
	p.m.cfg.KernelReading = func(_ string, read func([]byte) ([]byte, error)) ([]byte, error) {
		// ARM64 MH_EXECUTE with no segments. It cannot distinguish PPL from no monitor.
		return read(le32(0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0, 0))
	}
	if _, ok := p.sysctlValue("security.codesigning.monitor"); ok {
		t.Fatal("inferred monitor without build evidence")
	}
}
