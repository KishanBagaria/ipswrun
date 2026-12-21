package emulator

import "testing"

func TestProcRlimitControlTarget(t *testing.T) {
	p := &Process{pid: 100, uid: 501, m: &Machine{}}
	p.m.procs = []*Process{p, {pid: 101, uid: 502}, {pid: 102, uid: 503}}
	for _, tc := range []struct {
		uid, ruid, target, kind uint32
		want                    int64
	}{
		{501, 501, 0, 1, -eACCES},
		{501, 501, 0, 99, -eACCES},
		{501, 501, 101, 1, -eACCES},
		{501, 502, 101, 1, 0},
		{501, 502, 102, 1, -eACCES},
		{501, 0, 0, 1, 0},
		{0, 501, 0, 1, 0},
		{0, 0, 0, 2, -eINVAL},
		{0, 0, 0, 3, -eINVAL},
		{0, 0, 0, 4, -eINVAL},
		{0, 0, 0, 99, -eINVAL},
		{501, 501, 999, 99, -eSRCH},
	} {
		p.setIDs(tc.uid, 20, otherIDs{ruid: tc.ruid, svuid: 503, rgid: 20, svgid: 20})
		if got := sysProcRlimitControl(p, []uint64{uint64(tc.target), uint64(tc.kind), 0}); got != tc.want {
			t.Errorf("effective %d real %d target %d kind %d: got %d want %d",
				tc.uid, tc.ruid, tc.target, tc.kind, got, tc.want)
		}
	}
}

func TestProcRlimitControlFatalMonitor(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		for _, flags := range []uint64{0x2000, 0x1001, 0xffffffff, 0x1000 << 32} {
			p.cpumonFatal = false
			x0, _, stop := p.trap(446, ^uint64(0), 2, flags)
			want := flags&0x1000 != 0
			if stop != "" || p.cpumonFatal != want || (x0 == 0) != want {
				t.Errorf("flags %#x: got %d, fatal %v, stop %q", flags, int64(x0), p.cpumonFatal, stop)
			}
		}
	})
}
