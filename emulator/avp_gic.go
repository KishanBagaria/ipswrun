package emulator

// The virtual platform's interrupt controller (gic,vmapple1 / ARM,gicv3): Hypervisor.framework's
// GICv3, which Virtualization's VM gives the guest, measured through a guest's own loads and
// stores on macOS 27.2 (hv_gic, the distributor and redistributors at the addresses the VM's
// device tree gives AppleARMGICv3), with what the architecture says a register does where the
// measurement was of one value only.
//
// The distributor: CTLR reads 0x50 (affinity routing, one security state) and the two group
// enables written to bits 0-1; TYPER 0x478001f (1024 interrupts, 5 bits of priority); IIDR 0;
// PIDR2 0x30. For shared interrupts (32 and up): IGROUPR as written, ISENABLER and ICENABLER
// setting and clearing the same enables, IPRIORITYR a byte each, ICFGR only its odd bits (edge
// or level) writable. A redistributor for each of the device tree's processors, 0x20000 apart:
// TYPER its processor's affinity (bits 32-63), number (8-23) and whether it is the last (bit 4);
// CTLR, IIDR and WAKER read 0, WAKER ignoring writes; PIDR2 0x30; and for its own interrupts
// (SGIs and PPIs, 0-31) IGROUPR0, ISENABLER0/ICENABLER0 and IPRIORITYR as the distributor's,
// ICFGR0/1 reading 0 and ignoring writes. The CPU interface's registers from reset: PMR 0, BPR0
// 2, BPR1 3, CTLR 0x40400, SRE 7, IGRPEN0/1 0.
//
// The host runs the kexts on one processor, the first, so only its redistributor and CPU
// interface take interrupts; it takes one when the kexts' CPU is between calls or waits (as an
// idle processor would), calling the handler that the GIC driver registered with the platform's
// interrupt controller.

const (
	gicDistSize     = 0x10000
	gicRedistStride = 0x20000
	gicSGIBase      = 0x10000
	gicLines        = 1024
	gicPIDR2        = 0x30
	gicDistCTLR     = 0x50
	gicDistTYPER    = 0x478001f
	gicPriorityMask = 0xf8 // 5 bits of priority (TYPER, ICC_CTLR's PRIbits)
	gicSpurious     = 1023
	iccCTLRReset    = 0x40400
	iccSREReset     = 7
	iccBPR0Min      = 2
	iccBPR1Min      = 3
)

type gicLine struct {
	group, enabled, edge bool
	level, latched       bool // the line's level; an edge (or a write) made it pending
	active               bool
	priority             uint8
}

type avpGIC struct {
	k          *kextHost
	ctlr       uint32
	lines      [gicLines]gicLine // the first 32 are the first processor's own
	affinities []uint64          // each redistributor's processor, from the device tree's /cpus
	msiFrame   uint64            // where its MSI frame is

	pmr, bpr0, bpr1, iccCtlr uint32
	grpen0, grpen1           bool
	running                  []uint8 // the priorities of the interrupts acknowledged and not ended
	runningIDs               []int
}

// avpGICAt is where each device's GIC is: its distributor, its redistributors and its MSI frame.
var avpGICAt = map[string][3]uint64{"VirtualMac2,1": {0x10000000, 0x10010000, 0x1fff0000}}

func newAVPGIC(k *kextHost) *avpGIC {
	g := &avpGIC{k: k, bpr0: iccBPR0Min, bpr1: iccBPR1Min, iccCtlr: iccCTLRReset}
	if device := k.m.device(); device != nil {
		if cpus := device.child("cpus"); cpus != nil {
			for _, c := range cpus.children {
				if raw, ok := property(c.loaded, "reg"); ok && len(raw) >= 4 {
					g.affinities = append(g.affinities, uint64(le.Uint32(raw)))
				}
			}
		}
	}
	return g
}

func (g *avpGIC) unhandled(where, what string, off uint64, size int) {
	stopKind(StopUnimplemented, "kext the virtual platform's GIC: a %s of %d bytes of %s register %#x, which the host does not handle\n%s", what, size, where, off, g.k.backtrace())
}

// bits reads the 32 lines from first, one bit each, of what f says of a line.
func (g *avpGIC) bits(first int, f func(*gicLine) bool) uint64 {
	var v uint64
	for i := 0; i < 32; i++ {
		if f(&g.lines[first+i]) {
			v |= 1 << i
		}
	}
	return v
}

func (g *avpGIC) setBits(first int, v uint64, f func(*gicLine, bool)) {
	for i := 0; i < 32; i++ {
		f(&g.lines[first+i], v>>i&1 != 0)
	}
}

// banked is a register both the distributor (for lines 32 and up) and a redistributor's SGI page
// (lines 0-31) have, at off within their pages; first is the first line off's page holds.
func (g *avpGIC) banked(off uint64, size int, write bool, v uint64, first int) (uint64, bool) {
	word := func(base uint64) int { return first + int(off-base)/4*32 }
	switch {
	case off >= 0x80 && off < 0x100 && size == 4:
		n := word(0x80)
		if write {
			g.setBits(n, v, func(l *gicLine, b bool) { l.group = b })
			return 0, true
		}
		return g.bits(n, func(l *gicLine) bool { return l.group }), true
	case off >= 0x100 && off < 0x200 && size == 4:
		n := word(0x100)
		if off >= 0x180 {
			n = word(0x180)
		}
		if write {
			set := off < 0x180
			g.setBits(n, v, func(l *gicLine, b bool) {
				if b {
					l.enabled = set
				}
			})
			return 0, true
		}
		return g.bits(n, func(l *gicLine) bool { return l.enabled }), true
	case off >= 0x400 && off < 0x800 && (size == 4 || size == 1):
		n := first + int(off-0x400)
		if write {
			for i := 0; i < size; i++ {
				g.lines[n+i].priority = uint8(v>>(8*i)) & gicPriorityMask
			}
			return 0, true
		}
		var r uint64
		for i := 0; i < size; i++ {
			r |= uint64(g.lines[n+i].priority) << (8 * i)
		}
		return r, true
	}
	return 0, false
}

// gicDistributor is the distributor's page.
type gicDistributor struct{ g *avpGIC }

func (d gicDistributor) access(off uint64, size int, write bool, v uint64) uint64 {
	g := d.g
	switch {
	case off == 0 && size == 4:
		if write {
			if v&^0x53 != 0 {
				g.unhandled("the distributor's", "write of other than the group enables", off, size)
			}
			g.ctlr = uint32(v) & 3
			return 0
		}
		return gicDistCTLR | uint64(g.ctlr)
	case off == 4 && size == 4 && !write:
		return gicDistTYPER
	case off == 8 && size == 4 && !write:
		return 0
	case off == 0xffe8 && size == 4 && !write:
		return gicPIDR2
	case off >= 0xc08 && off < 0xd00 && size == 4:
		n := int(off-0xc00) / 4 * 16
		if write {
			for i := 0; i < 16; i++ {
				g.lines[n+i].edge = v>>(2*i+1)&1 != 0
			}
			return 0
		}
		var r uint64
		for i := 0; i < 16; i++ {
			if g.lines[n+i].edge {
				r |= 2 << (2 * i)
			}
		}
		return r
	case off < 0x800 && !(off >= 0x80 && off < 0x84) && !(off >= 0x100 && off < 0x104) &&
		!(off >= 0x180 && off < 0x184) && !(off >= 0x400 && off < 0x420):
		// The first word (byte, for priorities) of each is the processor's own lines', which
		// with affinity routing the redistributor has instead.
		if r, ok := g.banked(off, size, write, v, 0); ok {
			return r
		}
	}
	what := "read"
	if write {
		what = "write"
	}
	g.unhandled("the distributor's", what, off, size)
	return 0
}

func (d gicDistributor) read(off uint64, size int) uint64 { return d.access(off, size, false, 0) }
func (d gicDistributor) write(off uint64, size int, v uint64) {
	d.access(off, size, true, v)
	d.g.k.interruptsChanged()
}

// gicRedistributors is the redistributors' region.
type gicRedistributors struct{ g *avpGIC }

func (r gicRedistributors) access(off uint64, size int, write bool, v uint64) uint64 {
	g := r.g
	cpu, off := int(off/gicRedistStride), off%gicRedistStride
	what := "read"
	if write {
		what = "write"
	}
	if cpu >= len(g.affinities) {
		g.unhandled("a redistributor with no processor's", what, off, size)
	}
	switch {
	case (off == 0 || off == 4) && size == 4 && !write:
		return 0
	case off == 8 && (size == 8 || size == 4) && !write, off == 0xc && size == 4 && !write:
		typer := g.affinities[cpu]<<32 | uint64(cpu)<<8
		if cpu == len(g.affinities)-1 {
			typer |= 1 << 4
		}
		if off == 0xc {
			return typer >> 32
		}
		if size == 4 {
			return typer & 0xffffffff
		}
		return typer
	case off == 0x14 && size == 4:
		return 0
	case off == 0xffe8 && size == 4 && !write:
		return gicPIDR2
	case off >= gicSGIBase+0xc00 && off < gicSGIBase+0xc08 && size == 4:
		return 0
	case off >= gicSGIBase && cpu == 0:
		sgi := off - gicSGIBase
		if sgi < 0x84 || (sgi >= 0x100 && sgi < 0x104) || (sgi >= 0x180 && sgi < 0x184) || (sgi >= 0x400 && sgi < 0x420) {
			if v, ok := g.banked(sgi, size, write, v, 0); ok {
				return v
			}
		}
	case off >= gicSGIBase:
		g.unhandled("a redistributor whose processor the host does not run (its SGI page)", what, off, size)
	}
	g.unhandled("a redistributor's", what, off, size)
	return 0
}

func (r gicRedistributors) read(off uint64, size int) uint64 { return r.access(off, size, false, 0) }
func (r gicRedistributors) write(off uint64, size int, v uint64) {
	r.access(off, size, true, v)
	r.g.k.interruptsChanged()
}

// setLevel is a device's interrupt line, raised or lowered.
func (g *avpGIC) setLevel(id int, level bool) {
	l := &g.lines[id]
	if level && !l.level && l.edge {
		l.latched = true
	}
	l.level = level
}

func (l *gicLine) pending() bool { return l.latched || (!l.edge && l.level) }

// highest is the pending interrupt of group 1 the CPU interface would signal: enabled,
// not active, of higher priority than the mask and the running priority's group.
func (g *avpGIC) highest() int {
	if g.ctlr&2 == 0 || !g.grpen1 {
		return gicSpurious
	}
	best, bestPri := gicSpurious, uint32(g.pmr)
	if len(g.running) > 0 {
		mask := uint32(0xff) << g.bpr1 & 0xff
		if p := uint32(g.running[len(g.running)-1]) & mask; p < bestPri {
			bestPri = p
		}
	}
	for id := range g.lines {
		l := &g.lines[id]
		if l.group && l.enabled && !l.active && l.pending() && uint32(l.priority) < bestPri {
			best, bestPri = id, uint32(l.priority)
		}
	}
	return best
}

// group0Pending stops a run where an interrupt of group 0 (a FIQ) would be taken, which no
// device the host models raises.
func (g *avpGIC) group0Pending() bool {
	if g.ctlr&1 == 0 || !g.grpen0 {
		return false
	}
	for id := range g.lines {
		l := &g.lines[id]
		if !l.group && l.enabled && !l.active && l.pending() && uint32(l.priority) < g.pmr {
			return true
		}
	}
	return false
}

// acknowledge is ICC_IAR1_EL1's read.
func (g *avpGIC) acknowledge() uint64 {
	id := g.highest()
	if id == gicSpurious {
		return gicSpurious
	}
	l := &g.lines[id]
	l.active, l.latched = true, false
	g.running = append(g.running, l.priority)
	g.runningIDs = append(g.runningIDs, id)
	return uint64(id)
}

// endOfInterrupt is ICC_EOIR1_EL1's write, which with EOImode 0 also deactivates it.
func (g *avpGIC) endOfInterrupt(id uint64) {
	n := len(g.runningIDs)
	if n == 0 || uint64(g.runningIDs[n-1]) != id {
		stopKind(StopUnimplemented, "kext the virtual platform's GIC: end of interrupt %d, which is not the last acknowledged\n%s", id, g.k.backtrace())
	}
	if g.iccCtlr&2 != 0 {
		stopKind(StopUnimplemented, "kext the virtual platform's GIC: end of interrupt %d with deactivation apart (EOImode 1)\n%s", id, g.k.backtrace())
	}
	g.running, g.runningIDs = g.running[:n-1], g.runningIDs[:n-1]
	g.lines[id].active = false
}

// sysReg is an MRS or MSR of a CPU interface register (op0 3, op1 0, CRn 4 or 12); it says
// whether insn was one.
func (g *avpGIC) sysReg(insn uint32, get func() uint64, set func(uint64)) bool {
	read := insn&0xFFF00000 == 0xD5300000
	crn, crm, op2 := insn>>12&0xF, insn>>8&0xF, insn>>5&7
	reg := crn<<8 | crm<<4 | op2
	if insn>>16&7 != 0 {
		return false
	}
	unhandled := func(what string) {
		stopKind(StopUnimplemented, "kext the virtual platform's GIC: %s of CPU interface register S3_0_C%d_C%d_%d\n%s", what, crn, crm, op2, g.k.backtrace())
	}
	switch reg {
	case 0x460: // ICC_PMR_EL1
		if read {
			set(uint64(g.pmr))
		} else {
			g.pmr = uint32(get()) & gicPriorityMask
		}
	case 0xc83: // ICC_BPR0_EL1
		if read {
			set(uint64(g.bpr0))
		} else {
			g.bpr0 = max(uint32(get())&7, iccBPR0Min)
		}
	case 0xcc3: // ICC_BPR1_EL1
		if read {
			set(uint64(g.bpr1))
		} else {
			g.bpr1 = max(uint32(get())&7, iccBPR1Min)
		}
	case 0xcc4: // ICC_CTLR_EL1: CBPR and EOImode writable
		if read {
			set(uint64(g.iccCtlr))
		} else {
			v := uint32(get())
			if v&^3 != iccCTLRReset&^3 {
				unhandled("a write of read-only bits")
			}
			g.iccCtlr = iccCTLRReset&^3 | v&3
			if v&1 != 0 {
				unhandled("a write of CBPR (one binary point for both groups)")
			}
		}
	case 0xcc5: // ICC_SRE_EL1: system registers only, its bits read as one
		if read {
			set(iccSREReset)
		} else if get()&7 != iccSREReset {
			unhandled("a write of SRE's fixed bits")
		}
	case 0xcc6, 0xcc7: // ICC_IGRPEN0_EL1, ICC_IGRPEN1_EL1
		en := &g.grpen0
		if reg == 0xcc7 {
			en = &g.grpen1
		}
		if read && *en {
			set(1)
		} else if read {
			set(0)
		} else {
			*en = get()&1 != 0
		}
	case 0xcc0: // ICC_IAR1_EL1
		if !read {
			unhandled("a write")
		}
		set(g.acknowledge())
	case 0xcc1: // ICC_EOIR1_EL1
		if read {
			unhandled("a read")
		}
		g.endOfInterrupt(get() & 0xffffff)
	case 0xcc2: // ICC_HPPIR1_EL1
		if !read {
			unhandled("a write")
		}
		set(uint64(g.highest()))
	default:
		if crn == 12 && crm >= 8 {
			if read {
				unhandled("a read")
			}
			unhandled("a write")
		}
		return false
	}
	g.k.interruptsChanged()
	return true
}

// interruptsChanged notes that an interrupt may now be signalled.
func (k *kextHost) interruptsChanged() {
	if k.gic != nil && k.gic.group0Pending() {
		stopKind(StopUnimplemented, "kext the virtual platform's GIC: an interrupt of group 0 (a FIQ) is to be taken, which the host does not take\n%s", k.backtrace())
	}
}

// takeInterrupt takes the interrupt the GIC signals, if one is: the processor's external
// interrupt (PE_handle_ext_interrupt), the platform's interrupt controller's to answer. It says
// whether one was taken.
func (k *kextHost) takeInterrupt() bool {
	if k.gic == nil || k.gic.highest() == gicSpurious {
		return false
	}
	if k.platformIC == 0 {
		stopKind(StopUnimplemented, "kext the virtual platform's GIC: an interrupt is to be taken, and there is no platform interrupt controller to take it\n%s", k.backtrace())
	}
	restore := k.interruptContext()
	k.callDepth++
	k.callNow(k.externalInterrupt, k.platformIC)
	k.callDepth--
	restore()
	return true
}
