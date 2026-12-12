package emulator

import (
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
			{1, uint64(p.pid), out, count, 2},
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
