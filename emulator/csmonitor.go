package emulator

import (
	"bytes"

	"github.com/blacktop/go-macho"
)

// XNU arm/data.s reserves __DATA_SPTM,__const only under CONFIG_SPTM.
// That build selects TXM in bsd/sys/code_signing_internal.h and
// kern_codesigning.c.
func kernelUsesSPTM(f *macho.File) bool {
	if f == nil {
		return false
	}
	s := f.Segment("__DATA_SPTM")
	return s != nil && s.Memsz != 0
}

const (
	csMonitorPPL = 1 // CS_MONITOR_TYPE_PPL, bsd/sys/code_signing.h
	csMonitorTXM = 2 // CS_MONITOR_TYPE_TXM
)

// csMonitorDescription is what kern_codesigning.c declares
// security.codesigning.monitor with. A kernel without it has no such sysctl
// (macOS 11 has none).
const csMonitorDescription = "code signing monitor type"

// kernelMonitor is the monitor security.codesigning.monitor names, as
// code_signing_configuration sets it: TXM where the kernel has SPTM, else PPL
// where it is built with XNU_MONITOR, the only build with code in __PPLTEXT
// (osfmk/arm/pmap/pmap.h). A kernel with neither is not told from one whose
// monitor is another.
// limit(unmeasured): security.codesigning.monitor of a PPL kernel (macOS 15) is PPL from the source; no machine with PPL was measured.
func kernelMonitor(f *macho.File) (uint32, bool) {
	if f == nil || !kernelHasCString(f, csMonitorDescription) {
		return 0, false
	}
	if kernelUsesSPTM(f) {
		return csMonitorTXM, true
	}
	if s := f.Segment("__PPLTEXT"); s != nil && s.Memsz != 0 {
		return csMonitorPPL, true
	}
	return 0, false
}

// kernelHasCString says whether the kernel's __TEXT,__cstring has s.
func kernelHasCString(f *macho.File, s string) bool {
	section := f.Section("__TEXT", "__cstring")
	if section == nil {
		return false
	}
	data, err := section.Data()
	if err != nil {
		return false
	}
	return bytes.HasPrefix(data, []byte(s+"\x00")) || bytes.Contains(data, []byte("\x00"+s+"\x00"))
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
		return m.cfg.KernelReading("code signing monitor, 2", func(kc []byte) ([]byte, error) {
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
