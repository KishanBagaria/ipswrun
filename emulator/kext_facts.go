package emulator

// What a filesystem's kext asks of the kernel before any volume is mounted.

func (k *kextHost) hookKernelFacts() {
	k.sizeVnodes()
	k.hookDevfs()
	k.hookMbufs()
	k.hookIfnets()
	k.patchSymbol("_kernel_sysctlbyname", kpiKernelSysctlByName)
	k.patchSymbol("__get_commpage_priv_address", kpiCommpagePrivAddress)
	k.patchSymbol("_vnode_open", kpiVnodeOpen)
	k.patchSymbol("_vnode_getwithref", kpiVnodeGetWithRef)
	k.patchSymbol("_buf_getblk", kpiBufGetblk)
	k.patchSymbol("_buf_brelse", kpiBufBrelse)
	k.patchSymbol("_VNOP_STRATEGY", kpiVnopStrategy)
	k.patchSymbol("_buf_biowait", kpiBufBiowait)
	k.patchSymbol("_buf_biodone", kpiBufBiodone)
	k.patchSymbol("_buf_bwrite", kpiBufBwrite)
	k.patchSymbol("_buf_bawrite", kpiBufBawrite)
	k.patchSymbol("_buf_flushdirtyblks", kpiBufFlushDirtyBlks)
	k.patchSymbol("_buf_valid", kpiBufValid)
	k.patchSymbol("_buf_flags", kpiBufFlags)
	k.patchSymbol("_buf_setflags", kpiBufSetFlags)
	k.patchSymbol("_buf_clearflags", kpiBufClearFlags)
	k.patchSymbol("_buf_markinvalid", kpiBufMarkInvalid)
	k.patchSymbol("_buf_error", kpiBufError)
	k.patchSymbol("_buf_seterror", kpiBufSetError)
	k.patchSymbol("_buf_dataptr", kpiBufDataptr)
	k.patchSymbol("_buf_count", kpiBufCount)
	k.patchSymbol("_buf_size", kpiBufSize)
	k.patchSymbol("_buf_resid", kpiBufResid)
	k.patchSymbol("_buf_blkno", kpiBufBlkno)
	k.patchSymbol("_buf_lblkno", kpiBufLblkno)
	k.patchSymbol("_buf_device", kpiBufDevice)
	k.patchSymbol("_buf_vnode", kpiBufVnode)
	k.patchSymbol("_buf_drvdata", kpiBufDrvData)
	k.patchSymbol("_buf_fsprivate", kpiBufFsPrivate)
	k.patchSymbol("_buf_setresid", kpiBufSetResid)
	k.patchSymbol("_buf_setblkno", kpiBufSetBlkno)
	k.patchSymbol("_buf_setlblkno", kpiBufSetLblkno)
	k.patchSymbol("_buf_setdrvdata", kpiBufSetDrvData)
	k.patchSymbol("_buf_setfsprivate", kpiBufSetFsPrivate)
	k.patchSymbol("_buf_upl", kpiBufUpl)
	k.patchSymbol("_buf_uploffset", kpiBufUplOffset)
	k.patchSymbol("_buf_setcallback", kpiBufSetCallback)
	k.patchSymbol("_buf_setfilter", kpiBufSetFilter)
	k.patchSymbol("_buf_attr", kpiBufAttr)
	k.patchSymbol("_bufattr_throttled", kpiBufattrThrottled)
	k.patchSymbol("_bufattr_delayidlesleep", kpiBufattrDelayIdleSleep)
	k.patchSymbol("_bufattr_markioscheduled", kpiBufattrMark)
	k.patchSymbol("_bufattr_markexpeditedmeta", kpiBufattrMark)
	k.patchSymbol("_bufattr_setcpx", kpiBufattrSetCpx)
	k.patchSymbol("_bufattr_setcpoff", kpiBufattrSetCpOff)
	k.patchSymbol("_bufattr_cpx", kpiBufattrCpx)
	k.patchSymbol("_bufattr_cpoff", kpiBufattrCpOff)
	k.patchSymbol("_vfs_event_signal", kpiVfsEventSignal)
	k.patchSymbol("_vfs_context_current", kpiVfsContextCurrent)
	k.patchSymbol("_vfs_context_create", kpiVfsContextCreate)
	k.patchSymbol("_vfs_context_rele", kpiVfsContextRele)
	k.patchSymbol("_vfs_context_proc", kpiVfsContextProc)
	k.patchSymbol("_vfs_context_pid", kpiVfsContextPid)
	k.patchSymbol("_vfs_context_suser", kpiVfsContextSuser)
	k.patchSymbol("_vfs_context_issuser", kpiVfsContextIsSuser)
	k.patchSymbol("_vfs_context_ucred", kpiVfsContextUcred)
	k.patchSymbol("_vnode_lookup", kpiVnodeLookup)
	k.patchSymbol("_vnode_vtype", kpiVnodeVtype)
	k.patchSymbol("_vnode_specrdev", kpiVnodeSpecRdev)
	k.patchSymbol("_vnode_put", kpiVnodePut)
	k.patchSymbol("_vnode_ref", kpiVnodeRef)
	k.patchSymbol("_vnode_rele", kpiVnodeRele)
	k.patchSymbol("_vnode_close", kpiVnodeClose)
	k.patchSymbol("_task_update_logical_writes", kpiTaskUpdateLogicalWrites)
	k.patchSymbol("_vnode_setmountedon", kpiVnodeSetMountedOn)
	k.patchSymbol("_vnode_clearmountedon", kpiVnodeClearMountedOn)
	k.patchSymbol("_VNOP_IOCTL", kpiVnopIoctl)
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
		want := uint64(8)
		if oldlenp != 0 {
			want = k.u64(oldlenp)
		}
		var errno int64
		if data, errno = sysctlNumber(name, v, oldp != 0, want); errno != 0 {
			k.setX(0, uint64(-errno))
			return
		}
	}
	if name == "kern.monotonicclock_usecs" && oldlenp != 0 {
		data = monotonicUsecsFor(data, oldp != 0, k.u64(oldlenp))
	}
	const eNOMEMErr = 12
	if oldp != 0 && oldlenp != 0 && k.u64(oldlenp) < uint64(len(data)) {
		k.write(oldlenp, le64(0))
		k.setX(0, eNOMEMErr)
		return
	}
	if oldp != 0 && oldlenp != 0 {
		k.write(oldp, data)
		// A size query alone does not show that the kext got the value.
		if k.caller != nil {
			k.caller.note("  kext kernel_sysctlbyname(%q): %d bytes", name, len(data))
		}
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
