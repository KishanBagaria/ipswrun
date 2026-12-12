package emulator

import (
	"bytes"
	"testing"
)

func TestProcSplitCredentials(t *testing.T) {
	p := newProcess(t)
	p.setIDs(501, 20, otherIDs{ruid: 502, rgid: 21, svuid: 503, svgid: 22})
	r := p.record()
	k := r.bytes()
	if !bytes.Equal(k[392:408], le32(502, 503, 21, 22)) || le.Uint32(k[420:]) != 501 || le.Uint32(k[428:]) != 20 {
		t.Errorf("kinfo_proc credentials %x", k[392:432])
	}
	want := le32(501, 20, 502, 21, 503, 22)
	if got := r.bsdInfo()[20:44]; !bytes.Equal(got, want) {
		t.Errorf("proc_bsdinfo credentials %x, want %x", got, want)
	}
	if got := r.shortInfo(0)[36:60]; !bytes.Equal(got, want) {
		t.Errorf("proc_bsdshortinfo credentials %x, want %x", got, want)
	}
}

func TestProcSplitUIDFilters(t *testing.T) {
	p := newProcess(t)
	p.setIDs(501, 20, otherIDs{ruid: 502, rgid: 21, svuid: 503, svgid: 22})
	onMain(func() {
		const buf, size = dataAddr, dataAddr + 1024
		for _, tc := range []struct {
			kind int32
			list uint32
			want uint32
		}{
			{procUID, 4, 501},
			{procRealUID, 5, 502},
		} {
			for _, id := range []uint32{501, 502, 503} {
				var records uint64
				if id == tc.want {
					records = 1
				}
				p.write(size, le64(kinfoProcSize))
				err := p.sysctlProcs([]int32{tc.kind, int32(id)}, buf, size, nil)
				if err != 0 || p.u64(size) != records*kinfoProcSize || (records == 1 && p.u32(buf+40) != p.pid) {
					t.Errorf("kern.proc selector %d uid %d: error %d, bytes %d", tc.kind, id, err, p.u64(size))
				}
				n := p.listPIDs(tc.list, id, buf, 4)
				if n != int64(records*4) || (records == 1 && p.u32(buf) != p.pid) {
					t.Errorf("proc_listpids selector %d uid %d: bytes %d", tc.list, id, n)
				}
			}
		}
	})
}
