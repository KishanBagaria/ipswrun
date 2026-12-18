package emulator

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLedgerTaskCPU(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const out, count = dataAddr, dataAddr + 512
		p.usage.user, p.usage.system = 2*time.Second, time.Second
		for _, cmd := range []uint64{1, 4} {
			p.write(count, le32(1))
			p.write(out, make([]byte, 96))
			if got := p.result(t, "ledger", cmd, uint64(p.pid), out, count); got != 0 {
				t.Errorf("ledger command %d: %d", cmd, got)
			}
			if got := p.u64(out); got != durationTicks(3*time.Second) || got != p.u64(out+8) {
				t.Errorf("command %d: CPU balance %d credit %d", cmd, got, p.u64(out+8))
			}
			if got := p.u64(out + 48); (cmd == 1 && got != 0) || (cmd == 4 && got != ^uint64(0)) {
				t.Errorf("command %d: lifetime max %#x", cmd, got)
			}
		}
	})
}

func TestLedgerUnmodeledData(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const out, count = dataAddr, dataAddr + 512
		for _, tc := range []struct {
			cmd, arg1, arg2, arg3 uint64
			n                     uint32
		}{
			{0, uint64(p.pid), out, 0, 0},
			{1, uint64(p.pid), out, count, 6},
			{2, out, count, 0, 6},
			{4, uint64(p.pid), out, count, 0x7fffffff},
		} {
			p.write(count, le32(tc.n))
			p.write(out, le64(123))
			_, _, stop := p.trap(373, tc.cmd, tc.arg1, tc.arg2, tc.arg3)
			if !strings.Contains(stop, "ledger ") || p.u64(out) != 123 || p.u32(count) != tc.n {
				t.Errorf("command %d: expected a stop before copyout, got %q", tc.cmd, stop)
			}
		}
	})
}

func TestLedgerTemplate(t *testing.T) {
	last := ledgerRecord("fs_metadata_writes", "res", "bytes")
	build := func(name string, tail int) (raw, public []byte) {
		public = bytes.Join([][]byte{ledgerPrefix, ledgerRecord(name, "physmem", "bytes"), last}, nil)
		for i := 0; i < len(public); i += ledgerRecordSize {
			raw = append(raw, public[i:i+ledgerRecordSize]...)
			raw = append(raw, bytes.Repeat([]byte{0xa5}, tail)...)
		}
		return raw, public
	}
	first, want := build("internal", 24)
	second, _ := build("frozen_to_swap", 16)
	for _, tail := range []int{16, 24, 32} {
		raw, _ := build("internal", tail)
		raw = append(ledgerRecord("cpu_time", "sched", "ns"), raw...)
		if got, err := kernelLedgerTemplate(raw); err != nil || !bytes.Equal(got, want) {
			t.Errorf("private tail %d: got %d bytes, err %v", tail, len(got), err)
		}
	}
	dup, _ := build("cpu_time", 24)
	for _, bad := range [][]byte{nil, first[:len(first)-1], dup, append(first, second...)} {
		if _, err := kernelLedgerTemplate(bad); err == nil {
			t.Errorf("accepted incomplete or ambiguous %d-byte input", len(bad))
		}
	}
}

func TestProcessCeiling(t *testing.T) {
	p := &Process{uid: 501, m: &Machine{}, rlimits: map[uint64][2]uint64{rlimitNproc: {2, 2}}}
	child := &Process{uid: p.uid, parent: p, exited: true}
	p.m.procs = []*Process{p, child, {uid: 502}}
	if !p.processLimitReached() {
		t.Error("unreaped child did not count")
	}
	child.reaped = true
	if p.processLimitReached() {
		t.Error("reaped child or other user counted")
	}
	p.uid = 0
	p.rlimits[rlimitNproc] = [2]uint64{0, 0}
	if p.processLimitReached() {
		t.Error("per-user limit applied to root")
	}
}

func TestTaskKernelMemory(t *testing.T) {
	p := &Process{mapped: make(map[uint64]pageSource)}
	check := func(tables uint64) {
		t.Helper()
		if p.footprint.Tables != tables*tableCharge || p.footprint.Total.balance() != p.footprint.Tables+p.internalPages.balance() {
			t.Errorf("footprint %+v, want %d tables and %d internal bytes", p.footprint, tables, p.internalPages.balance())
		}
		if private, shared := p.taskKernelMemory(); private != tables*pageSize || shared != 0 {
			t.Errorf("private %d shared %d, want %d tables", private, shared, tables)
		}
	}
	p.mapped[commPage/pageSize] = untrackedPage
	check(0)
	p.enterPage(1, anonymousPage)
	p.enterPage(2, anonymousPage)
	check(2)
	p.enterPage(1<<25/pageSize, anonymousPage)
	check(3)
	p.enterPage(1<<39/pageSize, anonymousPage)
	check(5)
	p.removePage(1 << 39 / pageSize)
	check(4)
	p.enterPage(1<<39/pageSize, anonymousPage)
	check(5)
}

func TestWireRanges(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const base = dataAddr + 4*pageSize
		p.rlimits = map[uint64][2]uint64{rlimitMemlock: {pageSize, rlimInfinity}}
		if got := p.memLock(base, 1, true); got != 0 {
			t.Fatalf("wire: %d", got)
		}
		if got := p.memLock(base, 2*pageSize, true); got != -eAGAIN {
			t.Fatalf("over limit: %d", got)
		}
		r, info := p.regionBasicInfo(base)
		if r.userWires != 1 || le.Uint16(info[32:]) != 1 || p.wiredBytes() != pageSize || r.inherited().userWires != 0 {
			t.Fatal("failed wire changed count or fork inherited locks")
		}
		if got := p.memLock(base, 1, false); got != 0 || p.wiredBytes() != 0 {
			t.Fatalf("unwire: %d", got)
		}
	})
}

// A kernel that builds its template as it starts: init_task_ledgers' calls,
// one of them by a register kept for it, the SFI loop's two calls, whose x1 is
// read from the class table, and a call to another function between them.
func TestBuiltLedgerTemplate(t *testing.T) {
	const at, strs = 0x100000, 0x200000
	var names []string
	addr := func(s string) uint64 {
		i := slices.Index(names, s)
		if i < 0 {
			i, names = len(names), append(names, s)
		}
		return strs + uint64(i)<<12
	}
	str := func(a uint64) string {
		if a < strs || a%(1<<12) != 0 || int(a-strs)>>12 >= len(names) {
			return ""
		}
		return names[(a-strs)>>12]
	}
	const ret, loadX1, loadX2 = 0xD65F03C0, 0xF9400101, 0xF9400102 // ldr x1, [x8]; ldr x2, [x8]
	const entryAdd, other = at + 0x80000, at + 0x90000
	// An entry with no name has x1 loaded, one with no group x2; one with
	// neither is a call to another function.
	type entry struct{ name, group, units string }
	assemble := func(entries []entry) []byte {
		var code []uint32
		set := func(rd uint32, s string) {
			pc := uint32(at + 4*len(code))
			code = append(code, adrp(rd, uint32(addr(s)>>12)-pc>>12), 0x91000000|rd<<5|rd)
		}
		bl := func(to uint64) {
			code = append(code, 0x94000000|uint32((to-at)/4-uint64(len(code)))&0x3FFFFFF)
		}
		set(0, "Per-task ledger")
		bl(other)
		set(20, "physmem")
		for _, e := range entries {
			switch {
			case e.name == "" && e.group == "":
				code = append(code, loadX2)
				bl(other)
				continue
			case e.name == "":
				code = append(code, loadX1)
			default:
				set(1, e.name)
			}
			switch e.group {
			case "":
				code = append(code, loadX2)
			case "physmem":
				code = append(code, 0xAA1403E2) // mov x2, x20
			default:
				set(2, e.group)
			}
			set(3, e.units)
			bl(entryAdd)
		}
		return le32(append(code, ret)...)
	}
	prefix := []entry{{"cpu_time", "sched", "ns"}, {"tkm_private", "physmem", "bytes"},
		{"tkm_shared", "physmem", "bytes"}, {"phys_mem", "physmem", "bytes"}, {"wired_mem", "physmem", "bytes"}}
	entries := append(slices.Clone(prefix), entry{"", "sfi", "MATUs"}, entry{}, entry{"", "sfi", "MATUs"}, entry{"swapins", "physmem", "bytes"})
	sfi := []string{"SFI_CLASS_DARWIN_BG", "SFI_CLASS_MANAGED"}
	want := bytes.Join([][]byte{ledgerPrefix, ledgerRecord(sfi[0], "sfi", "MATUs"), ledgerRecord(sfi[1], "sfi", "MATUs"),
		ledgerRecord("swapins", "physmem", "bytes")}, nil)
	if got, err := ledgerTemplateFromCode(assemble(entries), at, str, sfi); err != nil || !bytes.Equal(got, want) {
		t.Errorf("got %d records, err %v", len(got)/ledgerRecordSize, err)
	}
	for _, bad := range []struct {
		entries []entry
		sfi     []string
	}{
		{entries, nil},                    // an entry with no name
		{prefix, sfi},                     // classes registered, but no loop adds them
		{entries[1:], sfi},                // not the order every kernel starts with
		{append(entries, prefix[0]), sfi}, // an entry twice
		{append(slices.Clone(prefix), entry{"", "physmem", "bytes"}, entries[5]), sfi}, // an entry of another group with no name, before the SFI loop
		{append(slices.Clone(entries), entry{"", "physmem", "bytes"}), sfi},            // and after it
		{append(slices.Clone(entries), entry{"swapouts", "", "bytes"}), sfi},           // an entry whose group is not followed
	} {
		if _, err := ledgerTemplateFromCode(assemble(bad.entries), at, str, bad.sfi); err == nil {
			t.Errorf("accepted %d entries with %d SFI ledgers", len(bad.entries), len(bad.sfi))
		}
	}
}

// The SFI classes of a kernel whose pointers are plain addresses, as one
// without chained fixups has them: by class, each ledger once.
func TestKernelSFILedgers(t *testing.T) {
	const base = 0xFFFFFE0007004000
	name := func(s string) []byte { return append([]byte(s), make([]byte, 16-len(s))...) }
	strs := []string{"SFI_CLASS_A", "SFI_CLASS_B", "SFI_CLASS_C"}
	var cstring []byte
	addrs := map[string]uint64{}
	for _, s := range strs {
		addrs[s] = base + 0x200 + uint64(len(cstring))
		cstring = append(append(cstring, s...), 0)
	}
	// class 2 has class 1's ledger, and the classes are not in order
	class := func(id uint32, name, ledger string) []byte {
		return slices.Concat(le32(id, 0), le64(base+0x100, addrs[name], addrs[ledger]))
	}
	data := slices.Concat(class(3, "SFI_CLASS_C", "SFI_CLASS_C"), class(1, "SFI_CLASS_A", "SFI_CLASS_A"), class(2, "SFI_CLASS_B", "SFI_CLASS_A"))
	text := slices.Concat(le32(0x19, 152), name("__TEXT"), le64(base, pageSize, 0, pageSize), le32(5, 5, 1, 0),
		name("__cstring"), name("__TEXT"), le64(base+0x200, uint64(len(cstring))), le32(0x200, 0, 0, 0, 2, 0, 0, 0))
	dataSeg := slices.Concat(le32(0x19, 152), name("__DATA"), le64(base+pageSize, pageSize, pageSize, pageSize), le32(3, 3, 1, 0),
		name("__data"), name("__DATA"), le64(base+pageSize, uint64(len(data))), le32(pageSize, 3, 0, 0, 0, 0, 0, 0))
	kc := slices.Concat(le32(0xFEEDFACF, cpuARM64, 0, 2, 2, uint32(len(text)+len(dataSeg)), 0, 0), text, dataSeg)
	kc = append(kc, make([]byte, 0x200-len(kc))...)
	kc = append(append(kc, cstring...), make([]byte, pageSize-0x200-len(cstring))...)
	kc = append(append(kc, data...), make([]byte, pageSize-len(data))...)
	k, err := kernelProgram(kc)
	if err != nil {
		t.Fatal(err)
	}
	str, err := kernelCStrings(k)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := kernelSFILedgers(kc, k, str); err != nil || !slices.Equal(got, []string{"SFI_CLASS_A", "SFI_CLASS_C"}) {
		t.Errorf("got %v, %v", got, err)
	}
}
