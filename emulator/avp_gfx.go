package emulator

import (
	"fmt"
	"image"
	"math/bits"
	"slices"
	"syscall"
	"time"
)

// The virtual platform's graphics: the paravirtualized GPU (gfx, paravirtualizedgraphics,gpu,
// which AppleParavirtGPU drives) and the device IOSurfaces are mapped through
// (iosurface-mapper, paravirtualizedgraphics,iosurface, AppleParavirtIOSurface's). Neither is
// modelled here: each is the host's own device, Apple's ParavirtualizedGraphics framework,
// as it is Virtualization's (see pg_darwin_arm64.go), made the first time a kext touches a
// register of either. A register is the framework's to answer: 32 bits of the GPU's, 64 of
// the mapper's. An interrupt the framework raises, from a thread of its own, pulses the
// device's line (the device tree's interrupts) when the machine next takes what the host
// brought.
//
// limit(divergence): the paravirtualized GPU and IOSurface mapper are the host's (macOS 15.2 and later, by a part of its ParavirtualizedGraphics framework that Apple does not declare) on another host a kext that touches them stops the run, and a snapshot is not taken of a machine that has used them

// avpGfxAt is where the two devices' registers are, as the device tree's arm-io has them.
var avpGfxAt = map[string][2]uint64{"VirtualMac2,1": {0x30200000, 0x30210000}}

// Each device's registers are as long as the device tree's reg says, of which the host's
// framework answers the first part (its mmioLength).
const (
	gfxRegisters = 0x10000
	gfxAnswered  = 0x4000
)

// gfxHost is the host's two devices.
type gfxHost interface {
	readGPU(off uint64) uint32
	writeGPU(off uint64, v uint32)
	readSurfaces(off uint64) uint64
	writeSurfaces(off uint64, v uint64)
	// frame is what the guest last showed on its display (blue, green, red and alpha of each
	// pixel, row after row), none before the first, and how many frames it has had ready.
	frame() (width, height int, pixels []byte, frames uint64, err error)
	setOnFrame(fn func(frames uint64))
	frameCount() uint64 // frame's count, without reading the display
}

// Screen is what the machine's display last showed, nil if it has none or has shown nothing,
// and how many frames the guest's compositor has had ready for it.
func (m *Machine) Screen() (*image.NRGBA, uint64, error) {
	if m.kext == nil || m.kext.gfx == nil {
		return nil, 0, nil
	}
	return screenOf(m.kext.gfx)
}

// screenOf is what a display last showed, as Screen says.
func screenOf(host gfxHost) (*image.NRGBA, uint64, error) {
	width, height, pixels, frames, err := host.frame()
	if err != nil || pixels == nil {
		return nil, frames, err
	}
	shown := image.NewNRGBA(image.Rect(0, 0, width, height))
	for i := 0; i+3 < len(pixels); i += 4 {
		// What is shown is opaque, whatever the compositor left in the fourth byte.
		shown.Pix[i], shown.Pix[i+1], shown.Pix[i+2], shown.Pix[i+3] = pixels[i+2], pixels[i+1], pixels[i], 0xff
	}
	return shown, frames, nil
}

// display is the machine's display, asked of the machine as the host asks anything of it (nil
// if it has none); false if the run ends first or, with a timeout, the machine has not
// answered by then (it is busy).
func (m *Machine) display(timeout time.Duration) (gfxHost, bool) {
	got := make(chan gfxHost, 1)
	go m.post(func() {
		if m.kext != nil && m.kext.gfx != nil {
			got <- m.kext.gfx
			return
		}
		got <- nil
	})
	var expired <-chan time.Time
	if timeout > 0 {
		expired = time.After(timeout)
	}
	select {
	case host := <-got:
		return host, true
	case <-m.quit:
	case <-expired:
	}
	return nil, false
}

// Frames is how many frames the guest's compositor has had ready for the display, 0 if it has none.
func (m *Machine) Frames() uint64 {
	if m.kext == nil || m.kext.gfx == nil {
		return 0
	}
	return m.kext.gfx.frameCount()
}

// avpGfx is one of the two devices' registers.
type avpGfx struct {
	k        *kextHost
	surfaces bool
	line     int // its interrupt, the device tree's (-1 if it gives none)
}

func (k *kextHost) attachGfx(model string) {
	at, ok := avpGfxAt[model]
	if !ok {
		return
	}
	line := func(node string) int {
		if device := k.m.device(); device != nil {
			if io := device.child("arm-io"); io != nil {
				if n := io.child(node); n != nil {
					if raw, ok := property(n.loaded, "interrupts"); ok && len(raw) >= 4 {
						return int(le.Uint32(raw))
					}
				}
			}
		}
		return -1
	}
	k.devices = append(k.devices,
		kextDeviceRange{name: "paravirtualized GPU", base: at[0], size: gfxRegisters, dev: &avpGfx{k: k, line: line("gfx")}},
		kextDeviceRange{name: "IOSurface mapper", base: at[1], size: gfxRegisters, dev: &avpGfx{k: k, surfaces: true, line: line("iosurface-mapper")}})
}

// gfxHost is the host's devices, made when first asked for.
func (k *kextHost) gfxHost() gfxHost {
	if k.gfx != nil {
		return k.gfx
	}
	lines := map[bool]int{}
	for _, r := range k.devices {
		if d, ok := r.dev.(*avpGfx); ok {
			lines[d.surfaces] = d.line
		}
	}
	m := k.m
	m.ensureEvents()
	// The framework raises an interrupt from a thread of its own, which may be one the machine
	// is waiting for (a write that stops the device waits for it): it only marks the line, and
	// the machine is told by another that can wait for it.
	raised := func() {
		for n := k.gfxRaised.Swap(0); n != 0; n &= n - 1 {
			k.gfxInterrupt(lines[bits.TrailingZeros32(n) == 1])
		}
	}
	// What a kext has at an address the devices read and write there, an address being its
	// physical one (see kext_mmio.go): the span the kexts' shared memory is mapped in is the
	// devices' whole, none of it the host's until it is touched.
	memory, err := syscall.Mmap(-1, 0, int(kextMMIOBase-kextSharedBase), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|syscall.MAP_NORESERVE)
	if err != nil {
		stopKind(StopUnimplemented, "kext the virtual platform's graphics: the host gives no room for the guest's memory as its devices see it: %v\n%s", err, k.backtrace())
	}
	host, err := newGfxHost(kextSharedBase, memory, func(surfaces bool, vector uint32) {
		bit := uint32(1)
		if surfaces {
			bit = 2
		}
		if k.gfxRaised.Or(bit) == 0 {
			go m.post(raised)
		}
	})
	if err != nil {
		stopKind(StopUnimplemented, "kext the virtual platform's graphics: %v\n%s", err, k.backtrace())
	}
	if m.stopWatch != nil && m.stopWatch.onFrame > 0 {
		host.setOnFrame(m.onDisplayFrame)
	}
	if m.cfg.Window {
		opener, ok := host.(interface {
			openWindow(m *Machine, title string) error
		})
		if !ok {
			stopKind(StopUnimplemented, "kext the virtual platform's graphics: the host's display has no window to be given\n%s", k.backtrace())
		}
		if err := opener.openWindow(m, "ipswrun: "+m.cfg.OS["model"]); err != nil {
			stopKind(StopUnimplemented, "kext the virtual platform's graphics: %v\n%s", err, k.backtrace())
		}
	}
	k.gfx, k.gfxMemory = host, memory
	for shared, sm := range k.sharedMaps {
		k.gfxAdopt(shared, sm.addr)
	}
	return host
}

// gfxInterrupt is a device's interrupt, raised: its line pulsed, and taken now unless a kext
// has the processor, which takes it when it next lets go.
func (k *kextHost) gfxInterrupt(line int) {
	if k.gic == nil || line < 0 || line >= gicLines {
		stopKind(StopUnimplemented, "kext the virtual platform's graphics: an interrupt is raised, and the device tree gives it no line the host's GIC has")
	}
	k.gic.lines[line].latched = true
	k.hostRaised()
}

// hostRaised has the kexts take an interrupt a device raised for something that came from
// beyond the machine, and do what follows from it: no guest's call into the kexts is there to
// do it, as there is for one a device raises in answering a kext. What the kexts do then is
// done on a virtual CPU, where their registers are: from a goroutine that is none (the
// coordinator, with the host's events), it is handed to one once, and not again at every
// register the host reads or writes of a kext thread it puts to sleep or wakes.
func (k *kextHost) hostRaised() {
	if k.callDepth == 0 && !k.m.kextBusy {
		unlock := k.m.mcEnterKext()
		run := func() {
			for k.runPending() {
			}
		}
		if k.uc.nativeMMU() {
			vmDo(run)
		} else {
			run()
		}
		unlock()
	}
}

func (d *avpGfx) read(off uint64, size int) uint64 {
	h := d.k.gfxHost()
	switch {
	case off+uint64(size) > gfxAnswered:
	case d.surfaces && (size == 4 || size == 8):
		v := h.readSurfaces(off)
		if size == 4 {
			v &= 0xFFFFFFFF
		}
		return v
	case !d.surfaces && size == 4:
		return uint64(h.readGPU(off))
	}
	stopKind(StopUnimplemented, "kext the virtual platform's graphics: a read of %d bytes of %s\n%s", size, d.what(off), d.k.backtrace())
	return 0
}

func (d *avpGfx) write(off uint64, size int, v uint64) {
	h := d.k.gfxHost()
	switch {
	case off+uint64(size) > gfxAnswered:
		stopKind(StopUnimplemented, "kext the virtual platform's graphics: a write of %s, past what the host's device answers\n%s", d.what(off), d.k.backtrace())
	case d.surfaces && (size == 4 || size == 8):
		h.writeSurfaces(off, v)
	case !d.surfaces && size == 4:
		h.writeGPU(off, uint32(v))
	default:
		stopKind(StopUnimplemented, "kext the virtual platform's graphics: a write of %d bytes of %s\n%s", size, d.what(off), d.k.backtrace())
	}
}

func (d *avpGfx) what(off uint64) string {
	if d.surfaces {
		return fmt.Sprintf("the IOSurface mapper's register %#x", off)
	}
	return fmt.Sprintf("the GPU's register %#x", off)
}

// gfxAdopt moves shared memory a kext has at an address to where the host's graphics devices
// see that address: the devices' memory is one span of the host's, which the framework hands
// the process that draws for a task of the guest's once, so what a kext shows the devices is
// kept in the span and nowhere else. The processes that have the memory mapped find it there
// the next time they touch it, and it stays there, at that address for any kext that maps it
// again, until it is freed.
//
// limit(divergence): the host's graphics devices see the memory of a kext's buffers and of tasks at the physical addresses a kext gives them, and not the kernel's own heap or stacks: a kext that gave them an address there would have it read as memory nothing has written
func (k *kextHost) gfxAdopt(s *sharedMemory, at uint64) {
	size := uint64(len(s.data))
	switch {
	case k.gfx == nil || size == 0 || s.home == at:
		return
	case s.home != 0 || at < kextSharedBase || at-kextSharedBase+size > uint64(len(k.gfxMemory)):
		stopKind(StopUnimplemented, "kext the virtual platform's graphics: shared memory at %#x (%#x bytes, kept at %#x) is not where the host's devices can be shown it\n%s", at, size, s.home, k.backtrace())
	}
	kept := false
	for _, p := range slices.Concat(k.m.procs, k.m.replaced) {
		taken := false
		for _, r := range p.regions {
			if r.kind != sharedRegion || r.shared != s {
				continue
			}
			if p.exited || p.uc == nil {
				kept = true // its engine has the old pages until the machine closes
				break
			}
			for a := r.start; a < r.end; a += pageSize {
				if p.isMapped(a) {
					p.uc.memUnmap(a, pageSize)
					p.removePage(a / pageSize)
					taken = true
				}
			}
		}
		if taken {
			p.uc.forgetTranslations()
		}
	}
	old, data := s.data, k.gfxMemory[at-kextSharedBase:][:size:size]
	copy(data, old)
	if k.mapped[at/pageSize] != 0 {
		k.uc.memUnmap(at, size)
		k.uc.memMapHost(at, data, 0, size, 3)
	}
	s.data, s.home = data, at
	if kept {
		k.m.shared = append(k.m.shared, &sharedMemory{data: old})
	} else {
		syscall.Munmap(old)
	}
}

// settleGfx lets the drivers a search started finish starting where they wait for the host's
// graphics devices to answer them (AppleParavirtGPU asks the device what it is and sleeps until
// it has said, or a time has passed): a program finds a machine's drivers started, as one that
// runs once the machine is up does. It waits while a kernel thread sleeps with an end to its
// sleep, for the device or for that end.
func (k *kextHost) settleGfx() {
	for k.gfx != nil && k.callDepth == 0 {
		var end time.Time
		for _, t := range k.kernelThreads {
			if t.sleeping {
				end = earlier(end, t.deadline)
			}
		}
		if end.IsZero() {
			return
		}
		if !k.m.hostWait(end) {
			k.endTimedWaits(k.m.clock.now())
		}
		for k.runPending() {
		}
	}
}
