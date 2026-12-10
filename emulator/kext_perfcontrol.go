package emulator

// A driver's work and the performance controller (IOPerfControlClient, the kernel's): a driver
// tells the kernel of each piece of work it is given (IOBlockStorageDriver of every request),
// and the kernel asks the machine's performance controller, a kext that registers itself,
// whether it takes it, telling it the thread group of the thread the work came on. The kexts
// here run on the host's threads, which the kernel's scheduler does not have and so has put in
// no thread group; and no performance controller registers on a virtual Mac (macOS 27.2: no
// kext of its 127 is one), where the kernel answers for the controller itself, that the work is
// not taken (IOPerfControlClient::init's interface, from the kernel's source). That is the
// host's answer, for as long as no kext has registered a controller.
const (
	perfSubmit         = "__ZN19IOPerfControlClient21workSubmitWithContextEP9IOServiceP8OSObjectPNS_14WorkSubmitArgsE"
	perfSubmitAndBegin = "__ZN19IOPerfControlClient29workSubmitAndBeginWithContextEP9IOServiceP8OSObjectPNS_14WorkSubmitArgsEPNS_13WorkBeginArgsE"
	perfRegister       = "__ZN19IOPerfControlClient29registerPerformanceControllerEPNS_23PerfControllerInterfaceE"
)

func (k *kextHost) hookPerfControl() {
	if k.symByName[perfRegister] == 0 {
		return // a kernel whose controllers register some other way: the kernel's own code runs
	}
	k.patchSymbol(perfRegister, kpiPerfControlRegister)
	k.patchAny([]string{perfSubmit, perfSubmitAndBegin}, kpiPerfControlSubmit)
}

// kpiPerfControlSubmit is IOPerfControlClient::workSubmitWithContext and
// workSubmitAndBeginWithContext(device, context, args...): whether the controller took the work.
func kpiPerfControlSubmit(k *kextHost) {
	if k.perfController {
		stopKind(StopUnimplemented, "kext host: a driver submits work to the performance controller a kext has registered, which is told the thread group of the thread the work is on: the host's threads are in none\n%s", k.backtrace())
	}
	k.setX(0, 0)
}

// kpiPerfControlRegister is IOPerfControlClient::registerPerformanceController(interface), which
// the kernel's own code does: the host only notes that the machine now has a controller.
func kpiPerfControlRegister(k *kextHost) {
	k.perfController = true
	k.passThrough = true
}
