package emulator

// sys_panic_with_data in XNU bsd/kern/kern_xxx.c checks the entitlement
// before copying any arguments, even for uid 0. Never call the host kernel.
// limit(unmeasured): panic_with_data follows XNU source only. The guest stops with a diagnostic and does not generate a machine panic log or stackshot.
func sysPanicWithData(p *Process, a []uint64) int64 {
	if !p.hasBoolEntitlement("com.apple.private.allow-ext_paniclog") {
		return -ePERM
	}
	var message []byte
	if a[4] != 0 && faultedIn(func() {
		for len(message) < 1023 {
			b := p.read(a[4]+uint64(len(message)), 1)[0]
			if b == 0 {
				break
			}
			message = append(message, b)
		}
	}) {
		message = []byte("user space panic_with_data message copyin failed")
	}
	// Failure to copy the diagnostic data does not cancel a guest panic.
	var data []byte
	if a[1] != 0 {
		faultedIn(func() { data = p.read(a[1], uint64(min(uint32(a[2]), 2048))) })
	}
	var id [16]byte
	if a[0] != 0 {
		faultedIn(func() { id = [16]byte(p.read(a[0], 16)) })
	}
	stopf("panic_with_data from %s: %q (uuid %x, flags %#x, %d bytes)", p.name, message, id, uint32(a[3]), len(data))
	return -eNOSYS
}
