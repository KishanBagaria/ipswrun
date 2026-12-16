package emulator

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// paBitsByIPS maps TCR_EL1.IPS encodings (0..5) to physical address widths in bits.
var paBitsByIPS = [...]int{32, 36, 40, 42, 44, 48}

// stage1Config computes TCR_EL1 for Stage-1 translation of TTBR0 (EL0 user space, with TBI0)
// and TTBR1 (EL1 kernel space) with the 16 KiB granule if gran16 and the core has it, else the
// 4 KiB granule, and returns the usable IPA upper bound and whether it is the 16 KiB granule.
// With 16 KiB, the two spaces are 47 bits each (T0SZ = T1SZ = 17): three levels of tables,
// the first of 2048 entries, a 16 KiB page to an entry. With 4 KiB, they are 48 bits: four
// levels, a 16 KiB page to four entries. Returns ok=false if no granule it can use is there or
// the IPA space is too small.
func stage1Config(ipaBits int, mmfr0 uint64, ipaBase uint64, gran16 bool) (tcr, ipaLimit uint64, is16, ok bool) {
	is16 = gran16 && (mmfr0>>20)&0xF != 0 // ID_AA64MMFR0_EL1.TGran16: 0 is none
	if !is16 && (mmfr0>>28)&0xF == 0xF {
		return 0, 0, false, false // 4 KiB Stage-1 granule not supported
	}
	paRange := min(int(mmfr0&0xF), len(paBitsByIPS)-1)
	reqIPS := len(paBitsByIPS) - 1
	for i, bits := range paBitsByIPS {
		if bits >= ipaBits {
			reqIPS = i
			break
		}
	}
	ips := min(reqIPS, paRange)
	effectiveBits := min(ipaBits, paBitsByIPS[ips])
	if effectiveBits < 32 {
		return 0, 0, false, false
	}
	if effectiveBits >= 63 {
		ipaLimit = ^uint64(0)
	} else {
		ipaLimit = uint64(1) << effectiveBits
	}
	if ipaBase >= ipaLimit {
		return 0, 0, false, false
	}
	// IRGN0=1, ORGN0=1, SH0=3, A1=0 (TTBR0 ASID), EPD1=0, IRGN1=1, ORGN1=1, SH1=3,
	// IPS=ips, AS=0 (8-bit ASID), TBI0=1 (ignore top byte on user addresses); and
	// T0SZ=16, TG0=0, T1SZ=16, TG1=2 (4 KiB) or T0SZ=17, TG0=2, T1SZ=17, TG1=1 (16 KiB).
	tcr = 1<<8 | 1<<10 | 3<<12 | 1<<24 | 1<<26 | 3<<28 | uint64(ips)<<32 | 1<<37
	if is16 {
		tcr |= 17 | 2<<14 | 17<<16 | 1<<30
	} else {
		tcr |= 16 | 0<<14 | 16<<16 | 2<<30
	}
	return tcr, ipaLimit, is16, true
}

// asidAllocator tracks 8-bit ASIDs (1..255, reserving 0) across guest engines.
type asidAllocator struct {
	nextID   uint64
	cursor   int
	refCount [256]int
}

func newASIDAllocator() *asidAllocator {
	return &asidAllocator{nextID: 1, cursor: 1}
}

func (a *asidAllocator) allocate() (id uint64, asid uint8) {
	id = a.nextID
	a.nextID++
	chosen := 0
	for off := range 255 {
		cand := ((a.cursor - 1 + off) % 255) + 1
		if a.refCount[cand] == 0 {
			chosen = cand
			break
		}
	}
	if chosen == 0 {
		chosen = a.cursor
	}
	a.cursor = (chosen % 255) + 1
	a.refCount[chosen]++
	return id, uint8(chosen)
}

func (a *asidAllocator) release(asid uint8) {
	if a.refCount[asid] > 0 {
		a.refCount[asid]--
	}
}

func (a *asidAllocator) liveCount() int {
	n := 0
	for _, c := range a.refCount {
		n += c
	}
	return n
}

// ipaRange is a half-open [start, end) IPA interval.
type ipaRange struct{ start, end uint64 }

// ipaAllocator is a coalescing aligned IPA allocator for shared host memory mappings.
type ipaAllocator struct {
	base, limit, cursor, align uint64
	free                       []ipaRange
}

func newIPAAllocator(base, limit, alignment uint64) *ipaAllocator {
	if alignment == 0 {
		alignment = pageSize
	}
	return &ipaAllocator{base: base, limit: limit, cursor: base, align: alignment}
}

func (a *ipaAllocator) allocate(size uint64) (uint64, error) {
	if size == 0 || size%a.align != 0 {
		return 0, fmt.Errorf("invalid IPA allocation size %#x (align %#x)", size, a.align)
	}
	for i, r := range a.free {
		if r.end-r.start >= size {
			start := r.start
			if start+size < r.end {
				a.free[i].start = start + size
			} else {
				a.free = slices.Delete(a.free, i, i+1)
			}
			return start, nil
		}
	}
	if size > a.limit || a.cursor > a.limit-size {
		return 0, errors.New("hypervisor IPA space exhausted")
	}
	start := a.cursor
	a.cursor += size
	return start, nil
}

func (a *ipaAllocator) release(start, size uint64) {
	if size == 0 {
		return
	}
	merged := ipaRange{start: start, end: start + size}
	i, _ := slices.BinarySearchFunc(a.free, merged.start, func(r ipaRange, target uint64) int {
		return cmp.Compare(r.start, target)
	})
	if i < len(a.free) && a.free[i].start == merged.end {
		merged.end = a.free[i].end
		a.free = slices.Delete(a.free, i, i+1)
	}
	if i > 0 && a.free[i-1].end == merged.start {
		i--
		merged.start = a.free[i].start
		a.free = slices.Delete(a.free, i, i+1)
	}
	if merged.end == a.cursor {
		a.cursor = merged.start
	} else {
		a.free = slices.Insert(a.free, i, merged)
	}
}

func (a *ipaAllocator) allocatedBytes() uint64 {
	var free uint64
	for _, r := range a.free {
		free += r.end - r.start
	}
	return (a.cursor - a.base) - free
}

// memslotAllocator tracks reusable KVM user memory slot indices starting from firstSlot.
type memslotAllocator struct {
	maxSlots uint32
	nextSlot uint32
	free     []uint32
}

func newMemslotAllocator(firstSlot, maxSlots uint32) *memslotAllocator {
	return &memslotAllocator{nextSlot: firstSlot, maxSlots: maxSlots}
}

func (m *memslotAllocator) allocate() (uint32, error) {
	if n := len(m.free); n > 0 {
		slot := m.free[n-1]
		m.free = m.free[:n-1]
		return slot, nil
	}
	if m.nextSlot >= m.maxSlots {
		return 0, errors.New("KVM memory slots exhausted")
	}
	slot := m.nextSlot
	m.nextSlot++
	return slot, nil
}

func (m *memslotAllocator) release(slot uint32) {
	m.free = append(m.free, slot)
}

// ---- ARM64 Linux CPU topology detection (for heterogeneous big.LITTLE KVM pinning) ----

// midrPartMask keeps MIDR_EL1 Implementer [31:24] and PartNum [15:4], ignoring stepping.
const midrPartMask uint64 = 0xFF00_FFF0

type arm64CPUInfo struct {
	id         int
	midr       uint64
	hasMIDR    bool
	capacity   uint64
	hasCap     bool
	maxFreqKHz uint64
	hasFreq    bool
}

// parseCPUList parses Linux sysfs CPU lists like "0-3,4-7" or "0,2,4-5".
func parseCPUList(text string) []int {
	seen := map[int]struct{}{}
	for _, token := range strings.Split(strings.TrimSpace(text), ",") {
		part := strings.TrimSpace(token)
		if part == "" {
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(lo))
			end, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || start < 0 || start > end || end-start > 4096 {
				continue
			}
			for cpu := start; cpu <= end; cpu++ {
				seen[cpu] = struct{}{}
			}
		} else if cpu, err := strconv.Atoi(part); err == nil && cpu >= 0 {
			seen[cpu] = struct{}{}
		}
	}
	out := make([]int, 0, len(seen))
	for cpu := range seen {
		out = append(out, cpu)
	}
	slices.Sort(out)
	return out
}

func parseSysfsUint64(text string) (uint64, bool) {
	s := strings.TrimSpace(text)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 0, 64)
	return v, err == nil
}

// preferredCPUCluster selects the fastest homogeneous CPU cluster on heterogeneous ARM64 hosts,
// or returns nil when the host is homogeneous (or topology cannot distinguish clusters).
func preferredCPUCluster(cpus []arm64CPUInfo) []int {
	if len(cpus) <= 1 {
		return nil
	}
	allMIDR, allCap, allFreq := true, true, true
	for _, c := range cpus {
		allMIDR = allMIDR && c.hasMIDR
		allCap = allCap && c.hasCap
		allFreq = allFreq && c.hasFreq
	}
	groups := map[uint64][]arm64CPUInfo{}
	switch {
	case allMIDR:
		for _, c := range cpus {
			k := c.midr & midrPartMask
			groups[k] = append(groups[k], c)
		}
	case allCap:
		for _, c := range cpus {
			groups[c.capacity] = append(groups[c.capacity], c)
		}
	case allFreq:
		for _, c := range cpus {
			groups[c.maxFreqKHz] = append(groups[c.maxFreqKHz], c)
		}
	default:
		return nil
	}
	if len(groups) <= 1 {
		return nil
	}
	var best []arm64CPUInfo
	for _, g := range groups {
		if best == nil || compareCPUClusters(best, g) < 0 {
			best = g
		}
	}
	ids := make([]int, len(best))
	for i, c := range best {
		ids[i] = c.id
	}
	slices.Sort(ids)
	return ids
}

func compareCPUClusters(a, b []arm64CPUInfo) int {
	maxCap := func(list []arm64CPUInfo) uint64 {
		var m uint64
		for _, c := range list {
			if c.hasCap && c.capacity > m {
				m = c.capacity
			}
		}
		return m
	}
	maxFreq := func(list []arm64CPUInfo) uint64 {
		var m uint64
		for _, c := range list {
			if c.hasFreq && c.maxFreqKHz > m {
				m = c.maxFreqKHz
			}
		}
		return m
	}
	maxID := func(list []arm64CPUInfo) int {
		m := -1
		for _, c := range list {
			if c.id > m {
				m = c.id
			}
		}
		return m
	}
	if d := cmp.Compare(maxCap(a), maxCap(b)); d != 0 {
		return d
	}
	if d := cmp.Compare(maxFreq(a), maxFreq(b)); d != 0 {
		return d
	}
	if d := cmp.Compare(len(a), len(b)); d != 0 {
		return d
	}
	return cmp.Compare(maxID(a), maxID(b))
}

func detectPreferredCPUCluster(sysfsRoot string) []int {
	var ids []int
	if b, err := os.ReadFile(filepath.Join(sysfsRoot, "online")); err == nil {
		ids = parseCPUList(string(b))
	}
	if len(ids) == 0 {
		entries, err := os.ReadDir(sysfsRoot)
		if err != nil {
			return nil
		}
		for _, e := range entries {
			if rest, ok := strings.CutPrefix(e.Name(), "cpu"); ok {
				if id, err := strconv.Atoi(rest); err == nil && id >= 0 {
					ids = append(ids, id)
				}
			}
		}
		slices.Sort(ids)
	}
	if len(ids) <= 1 {
		return nil
	}
	readInt := func(path string) (uint64, bool) {
		b, err := os.ReadFile(path)
		if err != nil {
			return 0, false
		}
		return parseSysfsUint64(string(b))
	}
	infos := make([]arm64CPUInfo, 0, len(ids))
	for _, id := range ids {
		dir := filepath.Join(sysfsRoot, fmt.Sprintf("cpu%d", id))
		midr, hasMIDR := readInt(filepath.Join(dir, "regs", "identification", "midr_el1"))
		capVal, hasCap := readInt(filepath.Join(dir, "cpu_capacity"))
		freq, hasFreq := readInt(filepath.Join(dir, "cpufreq", "cpuinfo_max_freq"))
		infos = append(infos, arm64CPUInfo{
			id: id, midr: midr, hasMIDR: hasMIDR,
			capacity: capVal, hasCap: hasCap, maxFreqKHz: freq, hasFreq: hasFreq,
		})
	}
	return preferredCPUCluster(infos)
}
