package emulator

// The processor's interrupts, as the kernel takes them on Apple silicon (AppleARMSMP.cpp): its
// CPU boot thread, once the platform expert has started, makes the platform's interrupt
// controller, a PassthruInterruptController, which every device's top-level interrupt
// controller (an AIC or GIC driver) registers its handler with, and an external interrupt the
// processor takes (sleh_irq's PE_handle_ext_interrupt) is that controller's externalInterrupt,
// which calls the handler registered. The host makes the controller as that thread does, and
// as it does waits for the child controller to register and for the power manager (IOPMGR),
// and then tells those that asked
// (cpu_event_register_callback) that the boot processor has booted (PE_cpu_machine_init's
// CPU_BOOTED), which brings its interrupts up. It does not register the kernel's processors
// with the controller or boot the others (its CPUs are not the kernel's).

// kextCPUCallback is a callback registered for processors' events.
type kextCPUCallback struct{ fn, param uint64 }

// cpuBooted is enum cpu_event's CPU_BOOTED (osfmk/machine/machine_routines.h).
const cpuBooted = 1

// hookCPUEvents keeps the callbacks registered for processors' events, which the kernel keeps in
// a list of its own (cpu_callback_chain) that has no name it exports.
func (k *kextHost) hookCPUEvents() {
	fn := k.symByName["_cpu_event_register_callback"]
	if fn == 0 {
		stopKind(StopUnimplemented, "kext host: cpu_event_register_callback is not among the kernel's")
	}
	k.patchAddr(fn, "cpu_event_register_callback", kpiCPUEventRegisterCallback)
}

func kpiCPUEventRegisterCallback(k *kextHost) {
	k.cpuCallbacks = append(k.cpuCallbacks, kextCPUCallback{k.x(0), k.x(1)})
	k.passThrough = true
}

// bootProcessorBooted is PE_cpu_machine_init on the boot processor: ml_broadcast_cpu_event
// (CPU_BOOTED) of its logical number (the topology's boot_cpu->cpu_id), to each callback, the
// last registered first, as the kernel's list has them.
func (k *kextHost) bootProcessorBooted() {
	topo := uint64(0)
	if fn := k.symByName["_ml_get_topology_info"]; fn != 0 {
		topo = k.call(fn)
	}
	if topo == 0 || k.u64(topo+0x20) == 0 {
		stopKind(StopUnimplemented, "kext host: the boot processor has booted, and the kernel's topology (ml_get_topology_info) names none")
	}
	id := uint64(k.u32(k.u64(topo + 0x20))) // ml_topology_info.boot_cpu->cpu_id
	for i := len(k.cpuCallbacks) - 1; i >= 0; i-- {
		c := k.cpuCallbacks[i]
		k.call(c.fn, c.param, cpuBooted, id)
	}
}

// makePlatformInterruptController is the CPU boot thread's first part: the platform's interrupt
// controller made, once the platform expert has started (PassthruInterruptController::init,
// which registers it with the platform expert by the platform controller's name).
func (k *kextHost) makePlatformInterruptController() {
	pe := uint64(0)
	if fn := k.symByName["__ZN9IOService11getPlatformEv"]; fn != 0 {
		pe = k.call(fn)
	}
	if pe == 0 {
		return
	}
	ic := k.allocClass("PassthruInterruptController")
	if ic == 0 {
		return
	}
	init := k.virtualMethod(ic, "__ZTV8OSObject", "__ZN8OSObject4initEv")
	if init == 0 {
		stopKind(StopUnimplemented, "kext host: the platform's interrupt controller is to be made, and PassthruInterruptController's init is not found")
	}
	// externalInterrupt has no name the kernel keeps. The class adds two virtual methods to
	// IOInterruptController's, waitForChildController then externalInterrupt
	// (PassthruInterruptController.h), which the C++ ABI puts after the base class's slots, in
	// that order: its table is two slots longer, and externalInterrupt is its last.
	base, own := k.vtableSlots(k.symByName["__ZTV21IOInterruptController"]), k.vtableSlots(k.u64(ic)-16)
	if base == 0 || own != base+2 {
		stopKind(StopUnimplemented, "kext host: PassthruInterruptController's virtual methods (%d) are not IOInterruptController's (%d) and two more, as its header declares", own, base)
	}
	k.externalInterrupt = k.u64(k.u64(ic) + (own-1)*8)
	waitForChild := k.u64(k.u64(ic) + (own-2)*8)
	if k.call(init, ic)&0xff == 0 {
		stopKind(StopUnimplemented, "kext host: PassthruInterruptController::init would not make the platform's interrupt controller")
	}
	k.platformIC = ic
	if !k.m.modelsDevices() {
		return // the boot thread would wait for drivers that do not start
	}
	// The rest of the CPU boot thread: once the child controller has registered
	// (waitForChildController) and the power manager has been published, the boot processor
	// boots.
	matching, wait := k.symByName["__ZN9IOService15serviceMatchingEPKcP12OSDictionary"], k.symByName["__ZN9IOService22waitForMatchingServiceEP12OSDictionaryy"]
	if matching == 0 || wait == 0 {
		stopKind(StopUnimplemented, "kext host: the CPU boot thread waits for the power manager, and IOService::serviceMatching or waitForMatchingService is not among the kernel's")
	}
	t := k.newKernelThread(waitForChild, 0)
	t.args = []uint64{ic}
	t.done = func(uint64) {
		name := k.allocCString("IOPMGR")
		dict := k.call(matching, name, 0)
		k.free(name)
		t := k.newKernelThread(wait, 0)
		t.args = []uint64{dict, ^uint64(0)}
		t.done = func(pmgr uint64) {
			if pmgr == 0 {
				stopKind(StopUnimplemented, "kext host: the CPU boot thread's wait for the power manager (IOPMGR) ended without one")
			}
			k.bootProcessorBooted()
		}
	}
}

// vtableSlots is how many methods the virtual table at vt (its offset-to-top word) has: its
// entries end where two zero words (the next table's offset-to-top and RTTI) begin.
func (k *kextHost) vtableSlots(vt uint64) uint64 {
	if vt == 0 {
		return 0
	}
	for slot := uint64(0); slot < 4096; slot++ {
		a := vt + 16 + slot*8
		if k.mapped[a/pageSize] == 0 || k.mapped[(a+15)/pageSize] == 0 {
			return 0
		}
		if k.u64(a) == 0 && k.u64(a+8) == 0 {
			return slot
		}
	}
	return 0
}

// interruptContext is the processor in an interrupt's handler, as sleh_irq's prologue makes it:
// interrupts masked (DAIF) and the CPU's data holding the interrupted state (cpu_int_state),
// which ml_at_interrupt_context reads (mrs tpidr_el1; ldr CpuDatap; ldr cpu_int_state). It
// returns what puts things back.
func (k *kextHost) interruptContext() func() {
	fn := k.symByName["_ml_at_interrupt_context"]
	var datap, state uint64
	found := false
	for i := 0; fn != 0 && i < 12 && !found; i++ {
		pc := fn + uint64(i*4)
		w := k.u32(pc)
		if w&0xFFFFFFE0 != 0xD538D080 { // mrs xn, tpidr_el1
			continue
		}
		rn := w & 0x1F
		l1, l2 := k.u32(pc+4), k.u32(pc+8)
		if l1&0xFFC00000 == 0xF9400000 && l1>>5&0x1F == rn && l2&0xFFC00000 == 0xF9400000 && l2>>5&0x1F == l1&0x1F {
			datap, state = uint64(l1>>10&0xFFF)*8, uint64(l2>>10&0xFFF)*8
			found = true
		}
	}
	if !found {
		stopKind(StopUnimplemented, "kext host: an interrupt is to be taken, and where the CPU's data keeps the interrupted state (ml_at_interrupt_context's cpu_int_state) was not found")
	}
	cpu := k.u64(k.currentThread() + datap)
	if cpu == 0 {
		stopKind(StopUnimplemented, "kext host: an interrupt is to be taken, and the thread has no CPU data")
	}
	saved := k.mallocZero(pageSize) // the interrupted state (arm_saved_state), which no handler here reads
	prevState, prevMasked := k.u64(cpu+state), k.irqMasked
	k.write(cpu+state, le64(saved))
	k.irqMasked = true
	return func() {
		k.write(cpu+state, le64(prevState))
		k.irqMasked = prevMasked
		k.free(saved)
	}
}
