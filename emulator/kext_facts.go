package emulator

// What a filesystem's kext asks of the kernel before any volume is mounted.

func (k *kextHost) hookKernelFacts() {
	k.sizeVnodes()
	k.patchSymbol("_kernel_sysctlbyname", kpiKernelSysctlByName)
	k.patchSymbol("__get_commpage_priv_address", kpiCommpagePrivAddress)
	k.patchSymbol("_vnode_open", kpiVnodeOpen)
}

// sizeVnodes sets how many vnodes the kernel is to keep (desiredvnodes, what kern.maxvnodes
// says), which a filesystem sizes its own tables by (APFS its hash of vnodes: none, and it does
// not start): as bsd_startupearly does for a Mac (the kernel's source), a vnode for each 64 KiB
// of the memory the kernel has and 1024 more, at most the 263168 a Mac's kernel is built for.
//
// limit(diverge): the kernel's count of vnodes (desiredvnodes, which APFS sizes its tables by) is made of all the machine's memory, not of the memory less what the kernel's own start takes (a VirtualMac2,1 with 8 GB says kern.maxvnodes is 129791; here the kernel has 132096), and is not set on iOS, whose kernels' most is not known.
func (k *kextHost) sizeVnodes() {
	addr := k.symByName["_desiredvnodes"]
	if addr == 0 || k.isIOS {
		return
	}
	if _, mapped := k.mapped[addr/pageSize]; mapped && k.u32(addr) == 0 {
		k.write(addr, le32(uint32(min(guestMemory/65536+1024, 263168))))
	}
}

// kpiKernelSysctlByName is kernel_sysctlbyname(name, oldp, oldlenp, newp, newlen): a kext's
// reading of one of the kernel's own values by its name, which is what a program reads of it
// (APFS sizes its memory by hw.memsize). A name the machine has no value for stops the run, and
// so does a value set.
func kpiKernelSysctlByName(k *kextHost) {
	name, oldp, oldlenp, newp := k.cstr(k.x(0)), k.x(1), k.x(2), k.x(3)
	p := k.caller
	if p == nil && k.m != nil && len(k.m.procs) > 0 {
		p = k.m.procs[0] // a kernel thread's: the values are the machine's, whoever reads them
	}
	var v any
	ok := false
	if p != nil && newp == 0 {
		v, ok = p.sysctlValue(name)
	}
	if !ok {
		stopKind(StopUnimplemented, "kext kernel_sysctlbyname(%q) (a value set: %v), which the machine has no answer for\n%s", name, newp != 0, k.backtrace())
	}
	var data []byte
	switch v := v.(type) {
	case string:
		data = str(v)
	case []byte:
		data = v
	case uint64:
		data = le64(v)
		if want := k.u64(oldlenp); oldlenp != 0 && (want == 4 || (want != 8 && v < 1<<31) || sysctlFormats[name].kind&0xF == 2) {
			data = data[:4]
		}
	}
	const eNOMEMErr = 12
	if oldp != 0 && oldlenp != 0 && k.u64(oldlenp) < uint64(len(data)) {
		k.write(oldlenp, le64(0))
		k.setX(0, eNOMEMErr)
		return
	}
	if oldp != 0 && oldlenp != 0 {
		k.write(oldp, data)
	}
	if oldlenp != 0 {
		k.write(oldlenp, le64(uint64(len(data))))
	}
	k.setX(0, 0)
}

// kpiCommpagePrivAddress is _get_commpage_priv_address(): where the kernel itself has the page
// of the machine's facts that every program has (APFS reads the CPU's capabilities there, for
// whether it has the CRC32 instructions).
//
// limit(diverge): the page of the machine's facts a kext reads at the kernel's own address for it is a copy of a program's, taken when a kext first asks: what changes in it after that (the diagnostic flags) it does not see.
func kpiCommpagePrivAddress(k *kextHost) {
	if k.commpagePriv == 0 {
		p := k.caller
		if p == nil && k.m != nil && len(k.m.procs) > 0 {
			p = k.m.procs[0]
		}
		if p == nil {
			stopKind(StopUnimplemented, "kext _get_commpage_priv_address with no program yet, whose page of the machine's facts the kernel's is\n%s", k.backtrace())
		}
		k.commpagePriv = k.mallocZero(pageSize)
		k.write(k.commpagePriv, p.read(commPage, pageSize))
	}
	k.setX(0, k.commpagePriv)
}
