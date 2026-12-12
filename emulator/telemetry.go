package emulator

// sysTelemetry follows sys_generic.c. The command is 64 bits but a port
// name and a performance counter selector are both 32 bits.
func sysTelemetry(p *Process, a []uint64) int64 {
	switch a[0] {
	case 1: // TELEMETRY_CMD_TIMER_EVENT
		return -eNOTSUP
	case 2: // TELEMETRY_CMD_VOUCHER_NAME
		name := uint32(a[1])
		q := p.voucherPort(name)
		if name != 0 && q == nil {
			return -eINVAL
		}
		p.current.voucher = q
		return 0
	case 3: // TELEMETRY_CMD_PMI_SETUP
		switch uint32(a[1]) {
		case 0, 1, 2: // stop, instructions, cycles
			p.unimplemented("telemetry performance counter sampling", a)
			return -eNOSYS
		}
	}
	return -eINVAL
}

// A thread retains the voucher itself, independently of the send rights
// naming it. Only the syscall rejects a live port of the wrong kind. MIG
// converts that port to a null voucher before thread_set_mach_voucher.
// limit(diverge): binding a voucher does not apply bank ledger, persona or thread group attributes.
func (p *Process) voucherPort(name uint32) *port {
	r := p.names[name]
	if r == nil || r.sends == 0 || r.port.dead {
		return nil
	}
	if k, ok := r.port.object.(kernelPort); ok && k.kind == kindVoucher {
		return r.port
	}
	return nil
}

func migThreadGetVoucher(p *Process, body []byte) migReply {
	if len(body) != 36 {
		return migReply{none: true}
	}
	// XNU ignores the selector.
	t := p.targetThread()
	if t == nil {
		return migCode(kernInvalidArg)
	}
	q := t.voucher
	if q == nil {
		return migPort(0)
	}
	return migPort(p.sendRight(q))
}

// Validate the copy-send descriptors before calling either thread routine.
// Even the unsupported swap must first get its rights through mach_msg.
func voucherDescriptors(p *Process, body []byte, count int) *migReply {
	if len(body) != 28+12*count || le.Uint32(body[24:]) != uint32(count) {
		return &migReply{none: true}
	}
	for d := body[28:]; len(d) != 0; d = d[12:] {
		if d[11] != 0 || d[10] != copySend {
			return &migReply{none: true}
		}
		name := le.Uint32(d)
		if name == 0 || name == portDead {
			continue
		}
		// An allocated dead name is valid for COPY_SEND in a body
		// descriptor (ipc_object_copyin, DEADOK). It conveys no voucher.
		if r := p.names[name]; r == nil || r.sends == 0 {
			return &migReply{refused: sendInvalidRight}
		}
	}
	return nil
}

func migThreadSetVoucher(p *Process, body []byte) migReply {
	if fail := voucherDescriptors(p, body, 1); fail != nil {
		return *fail
	}
	// XNU also allows a not-yet-started target. All threads created
	// here have started before a caller can obtain their ports.
	t := p.targetThread()
	if t == nil || t != p.current {
		return migCode(kernInvalidArg)
	}
	t.voucher = p.voucherPort(le.Uint32(body[28:]))
	return migCode(0)
}

func migThreadSwapVoucher(p *Process, body []byte) migReply {
	if fail := voucherDescriptors(p, body, 2); fail != nil {
		return *fail
	}
	return migCode(kernNotSupported)
}

// register_uexc_handler (519) refuses an ordinary macOS process before
// examining its arguments. XNU's public syscalls.master lists enosys at
// this number even on versions whose macOS SDK names it. In subr_xxx.c
// enosys returns ENOSYS directly. Only nosys can also send SIGSYS.
// limit(unmeasured): register_uexc_handler returns ENOSYS on iOS from XNU's public syscall table and the absence of CONFIG_UEXC in the iPhone kernel configuration.
func sysRegisterUEXC(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOSYS
	}
	return refused("register_uexc_handler", ePERM, false)(p, a)
}
