package emulator

import (
	"bytes"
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
