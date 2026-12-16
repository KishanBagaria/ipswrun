package emulator

import "github.com/blacktop/go-macho"

// XNU arm/data.s reserves __DATA_SPTM,__const only under CONFIG_SPTM.
// That build selects TXM in bsd/sys/code_signing_internal.h and
// kern_codesigning.c. The absence of the segment alone cannot distinguish
// a PPL monitor from a kernel with no monitor.
func kernelUsesSPTM(f *macho.File) bool {
	if f == nil {
		return false
	}
	s := f.Segment("__DATA_SPTM")
	return s != nil && s.Memsz != 0
}

const csMonitorTXM = 2 // CS_MONITOR_TYPE_TXM, bsd/sys/code_signing.h

func kernelMonitor(f *macho.File) (uint32, bool) {
	if kernelUsesSPTM(f) {
		return csMonitorTXM, true
	}
	return 0, false
}

// limit(ios-unmeasured): security.codesigning.monitor is derived from the kernel build. Its sysctl format was measured on macOS only.
func (m *Machine) codeSigningMonitor() (uint32, bool) {
	if m.kext != nil && m.kext.kernFile != nil {
		return kernelMonitor(m.kext.kernFile)
	}
	if m.cfg.KernelReading == nil {
		return 0, false
	}
	raw, err := away(m.clock, func() ([]byte, error) {
		return m.cfg.KernelReading("code signing monitor, 1", func(kc []byte) ([]byte, error) {
			f, err := kernelProgram(kc)
			if err != nil {
				return nil, err
			}
			value, ok := kernelMonitor(f)
			if !ok {
				return nil, nil
			}
			return le32(value), nil
		})
	})
	if err != nil || len(raw) != 4 {
		return 0, false
	}
	return le.Uint32(raw), true
}

// kpiTXMConfiguration stands in for code_signing_configuration where TXM could not be started
// (k.txmErr). The two outputs are optional. The runtime policy depends on the
// monitor's boot configuration and cannot be inferred from its type.
func kpiTXMConfiguration(k *kextHost) {
	if k.x(1) != 0 {
		stopKind(StopUnimplemented, "kext code_signing_configuration needs the runtime policy of the code signing monitor (%v)\n%s", k.txmErr, k.backtrace())
	}
	if out := k.x(0); out != 0 {
		// Only installed for a confirmed TXM kernel. Restored traps
		// retain this choice even when the Mach-O file is no longer open.
		k.write(out, le32(csMonitorTXM))
	}
}
