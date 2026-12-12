package emulator

import (
	"bytes"
	"math"
	"math/bits"
	"strings"
)

// XNU's arm64 pmap_tt_allocate charges each non-root translation table
// page to tkm_private. A 16 KiB page holds 2048 eight-byte entries.
// Unmapping the last page in a 32 MiB span releases the leaf but the
// 64 GiB directory stays charged until task destruction.
const tableEntries = pageSize / 8

type taskDirectories [vaLimit / pageSize / tableEntries / tableEntries / 64]uint64

func (d *taskDirectories) mark(page uint64) {
	dir := page / tableEntries / tableEntries
	d[dir/64] |= 1 << (dir % 64)
}

// The small ledgers hold net credits and no separate debit. XNU
// charges tkm_shared for outstanding large kalloc allocations. The
// guest task does not own any of these in the emulated kernel.
// limit(diverge): task kernel memory counts the guest's materialized mappings without XNU's nested shared cache tables or large kernel heap allocations.
func (p *Process) taskKernelMemory() (private, shared uint64) {
	dirs := p.dirs
	leaves := make(map[uint64]struct{})
	for page := range p.mapped {
		// The commpage uses a shared table. The CPU backend's
		// own translation tables are not guest task memory.
		if page == commPage/pageSize || page == commPageRO/pageSize {
			continue
		}
		if page >= pageTables/pageSize {
			if r := p.findRegion(page * pageSize); r != nil && r.name == "pagetables" {
				continue
			}
		}
		dirs.mark(page)
		leaves[page/tableEntries] = struct{}{}
	}
	tables := len(leaves)
	for _, word := range dirs {
		tables += bits.OnesCount64(word)
	}
	return uint64(tables) * pageSize, 0
}

// sysLedger follows bsd/kern/sys_generic.c. Copy in a signed count of
// entries before looking up the process. Only a template has no pid.
func sysLedger(p *Process, a []uint64) int64 {
	const (
		info     = 0
		entry    = 1
		template = 2
		entryV2  = 4
	)
	cmd := int32(a[0])
	out, count := a[2], a[3]
	var n int32
	switch cmd {
	case info:
	case template, entry, entryV2:
		if cmd == template {
			out, count = a[1], a[2]
		}
		n = int32(p.u32(count))
		if n < 0 {
			return -eINVAL
		}
	default: // includes LEDGER_LIMIT, available only with LEDGER_DEBUG
		return -eINVAL
	}
	var task *Process
	if cmd != template {
		pid := uint32(a[1])
		task = p.m.process(pid)
		if task == nil && pid != 0 && pid != launchdPID {
			return -eSRCH
		}
	}
	if cmd != info && n == 0 {
		p.write(count, le32(0))
		return 0
	}
	if r := p.findRegion(out & tbiMask); r == nil || r.deny&protWrite != 0 {
		return -eFAULT
	}
	records := ledgerPrefix
	if cmd == info || n > int32(len(records)/ledgerRecordSize) {
		var err error
		records, err = p.m.taskLedgerTemplate()
		if err != nil {
			p.unimplemented("ledger template unavailable: "+err.Error(), a)
			return -eNOSYS
		}
	}
	switch {
	case cmd == info:
		// ledger_instantiate allocates in creation order. Reserve the first
		// positive ID for kernel_task. Launchd starts the task version
		// sequence, which advances on both fork and exec.
		// limit(diverge): ledger IDs count the emulator's tasks, omitting XNU's other ledger allocations.
		var version uint32
		if task != nil {
			version = task.version
		} else if uint32(a[1]) == launchdPID {
			version = launchdLineage.version
		}
		buf := make([]byte, 32)
		copy(buf, "Per-task ledger")
		p.write(out, append(buf, le64(1+uint64(version), uint64(len(records)/ledgerRecordSize))...))
		return 0
	case cmd == template:
		n = min(n, int32(len(records)/ledgerRecordSize))
		p.write(out, records[:n*ledgerRecordSize])
	case task == nil && (uint32(a[1]) != launchdPID || n > 1):
		p.unimplemented("ledger entries for a system task", a)
		return -eNOSYS
	default:
		// sched_prim.c credits the task in absolute ticks, despite
		// the template's ns label. A ledger with no limit has not
		// refilled, so last_refill is absolute time in nanoseconds.
		// limit(diverge): ledger CPU time uses the emulator's CPU accounting at query time, while XNU bills the task on dispatch and quantum expiry.
		var counters [5]uint64
		var residentPeak uint64
		n = min(n, int32(len(records)/ledgerRecordSize))
		now := p.m.clock.ticks()
		if task == nil {
			// Only CPU time is available for launchd.
			counters[0] = durationTicks(p.m.launchdCPU)
		} else {
			u := task.used()
			counters[0] = durationTicks(u.user + u.system)
			if n > 1 {
				counters[1], counters[2] = task.taskKernelMemory()
			}
			counters[3] = uint64(len(task.mapped)) * pageSize
			residentPeak = u.most
			if n >= 5 {
				counters[4] = task.wiredBytes()
			}
			task.settleDirtyTime(now)
		}
		var buf []byte
		for i := 0; i < int(n); i++ {
			var credit, debit, last, period uint64
			var footprint bool
			peak := uint64(math.MaxUint64)
			limit := uint64(math.MaxInt64)
			if i < len(counters) {
				credit = counters[i]
				if i == 3 {
					peak = residentPeak
				}
			} else {
				// Later entries vary by kernel. Use the release's template,
				// and stop before copyout on the first unknown account.
				record := records[i*ledgerRecordSize:][:ledgerRecordSize]
				name := string(bytes.TrimRight(record[:32], "\x00"))
				l := pageLedger{Peak: math.MaxUint64}
				switch name {
				case "internal":
					l = task.internalPages
				case "external":
					l = task.externalPages
				case "reusable":
					l = task.reusablePages
				case "iokit_mapped":
					l.Credit = task.footprint.IOKit
				case "alternate_accounting":
					l.Credit = task.footprint.Alternate
				case "conclave_mem":
					// No guest task can allocate isolated conclave memory or
					// receive a spawn-time conclave limit.
					l = pageLedger{}
				case "phys_footprint":
					if task.hasEntitlementAny("com.apple.developer.kernel.increased-memory-limit", "com.apple.developer.kernel.increased-debugging-memory-limit", "com.apple.private.memory.legacy_footprint", "com.apple.developer.memory.ios13extended_footprint") {
						p.unimplemented("ledger footprint limit with memory entitlement", a)
						return -eNOSYS
					}
					if mb := task.defaultTaskMemlimitMB(); mb > 0 {
						limit = uint64(mb) << 20
					}
					l = task.footprint.Total
					last = task.footprint.Interval
					footprint = true
				case "memorystatus_dirty_time":
					l.Credit = task.footprint.DirtyTime
				case "page_table":
					l.Credit = task.footprint.Tables
				case "pages_grabbed":
					l.Credit = task.footprint.Grabs
				case "pages_grabbed_upl":
					l.Credit = task.footprint.UPL
				case "pages_grabbed_kern", "pages_grabbed_iopl":
					// No guest kernel-map allocation or I/O page-list request
					// calls vm_page_grab on behalf of the current task.
					l = pageLedger{Peak: math.MaxUint64}
				case "purgeable_volatile":
					l.Credit = task.footprint.Volatile
				case "purgeable_nonvolatile":
					l.Credit = task.footprint.Nonvolatile
				case "alternate_accounting_compressed", "purgeable_volatile_compress", "purgeable_nonvolatile_compress":
					l = pageLedger{Peak: math.MaxUint64}
				case "neural_nofootprint_total":
					l = task.footprint.Tags.NeuralTotal
				case "platform_idle_wakeups":
					l.Credit = task.usage.wakes.Idle
				case "interrupt_wakeups":
					w := &task.usage.wakes
					l.Credit, l.Debit = w.Interrupt, w.Debit
					limit, period, last = wakeLimit, uint64(wakePeriod), w.Last
				case "est_reclaimable":
					// vm_deferred_reclamation_settle_ledger reports the last
					// accounting sample, even after a synchronous ring flush.
					if task.ring != nil {
						l.Credit = task.ring.estimate
					}
				case "cpu_time_billed_to_me", "cpu_time_billed_to_others", "energy_billed_to_me", "energy_billed_to_others":
					// bank.c rolls these up when settling a bank account.
					// Guest vouchers do not establish bank accounts.
					l.Credit = 0
				case "physical_writes":
					l.Credit = task.usage.writes.Physical
				case "logical_writes":
					l.Credit, l.Debit = task.usage.writes.Logical, task.usage.writes.Invalidated
				case "logical_writes_to_external", "fs_metadata_writes":
					// Guest volumes are internal and have no guest filesystem driver.
					l.Credit = 0
				case "swapins", "frozen_to_swap":
					// XNU charges frozen_to_swap only when the compressor's owner changes. No guest task is frozen or swapped out.
					l.Credit = 0
				case "internal_compressed":
					// Guest pages are never transferred to a compressor. Host
					// compression of the backing store is invisible to the guest.
					l = pageLedger{}
				default:
					var known bool
					if group, ok := strings.CutPrefix(name, "SFI_CLASS_"); ok {
						l.Credit, known = task.usage.wakes.forcedTime(group)
					} else {
						l.Credit, known = task.footprint.Tags.lookup(name)
					}
					if !known {
						p.unimplemented("ledger entry "+name, a)
						return -eNOSYS
					}
				}
				credit, debit, peak = l.Credit, l.Debit, l.Peak
			}
			// In ledger.h le_interval_max overlays le_last_refill.
			// Only phys_footprint supports an explicit interval reset.
			if peak != math.MaxUint64 && !footprint {
				last = peak
			}
			elapsed := uint64(tickDuration(int64(now - last)))
			buf = append(buf, le64(credit-debit, credit, debit, limit, period, elapsed)...)
			if cmd == entryV2 {
				buf = append(buf, le64(peak, 0, 0, 0, 0)...)
			}
		}
		p.write(out, buf)
	}
	p.write(count, le32(uint32(n)))
	return 0
}
