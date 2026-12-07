package emulator

// The virtual platform's PSCI (ARM,psci; arm,psci-0.2), which the guest calls with HVC and
// Virtualization's VM service answers (its handler, read from its code, macOS 27.2): the
// function's number in x0, the answer in x0. Version 1.1 (0x10001); MIGRATE_INFO_TYPE 2 (no
// trusted OS to migrate); PSCI_FEATURES 0 (supported) for VERSION, CPU_OFF, MIGRATE_INFO_TYPE,
// SYSTEM_OFF, SYSTEM_RESET, PSCI_FEATURES itself, CPU_ON and AFFINITY_INFO (64-bit) and
// SMCCC_VERSION, -1 (NOT_SUPPORTED) for any other; and NOT_SUPPORTED for a PSCI function it
// does not have. Those that act on processors or the machine (CPU_ON, CPU_OFF, AFFINITY_INFO,
// SYSTEM_OFF, SYSTEM_RESET) and calls of other services stop the run: the host runs the kexts
// on one processor, and has no other to start or stop.

const (
	psciVersion         = 0x84000000
	psciCPUOff          = 0x84000002
	psciMigrateInfoType = 0x84000006
	psciSystemOff       = 0x84000008
	psciSystemReset     = 0x84000009
	psciFeatures        = 0x8400000a
	psciCPUOn64         = 0xc4000003
	psciAffinityInfo64  = 0xc4000004
	smcccVersion        = 0x80000000
	psciNotSupported    = ^uint64(0)
)

// avpPSCI is the devices whose PSCI the host answers.
var avpPSCI = map[string]bool{"VirtualMac2,1": true}

// hvc answers an HVC #0 of the kexts, if the device has PSCI; it says whether it did.
func (k *kextHost) hvc() bool {
	if !avpPSCI[k.m.cfg.OS["model"]] {
		return false
	}
	fid := uint32(k.uc.reg(regX0))
	var r uint64
	switch {
	case fid == psciVersion:
		r = 0x10001
	case fid == psciMigrateInfoType:
		r = 2
	case fid == psciFeatures:
		switch uint32(k.uc.reg(regX0 + 1)) {
		case psciVersion, psciCPUOff, psciMigrateInfoType, psciSystemOff, psciSystemReset, psciFeatures,
			psciCPUOn64, psciAffinityInfo64, smcccVersion:
			r = 0
		default:
			r = psciNotSupported
		}
	case fid == psciCPUOff || fid == psciSystemOff || fid == psciSystemReset || fid == psciCPUOn64 || fid == psciAffinityInfo64:
		stopKind(StopUnimplemented, "kext the virtual platform's PSCI: function %#x, which acts on processors or the machine the host does not have\n%s", fid, k.backtrace())
	case fid>>24 == 0x84 && fid&0xffffff < 0x20, fid>>24 == 0xc4 && fid&0xffffff < 0x20:
		r = psciNotSupported
	default:
		stopKind(StopUnimplemented, "kext the virtual platform's HVC: function %#x, of a service other than PSCI\n%s", fid, k.backtrace())
	}
	k.uc.setReg(regX0, r)
	return true
}
