package emulator

import "testing"

// macOS 27.2.1 rejects all three requests for wired or read-only
// VM_MEMORY_MALLOC_LARGE entries. Untagged mappings differ.
func TestReusableAdvice(t *testing.T) {
	const addr = 8 * pageSize
	for _, tc := range []struct {
		name  string
		tag   uint8
		prot  uint32
		wires uint16
		want  [3]int64
	}{
		{"readonly", 0, protRead, 0, [3]int64{-ePERM, 0, 0}},
		{"wired", 0, protRead | protWrite, 1, [3]int64{}},
		{"malloc readonly", 3, protRead, 0, [3]int64{-eINVAL, -eINVAL, -eINVAL}},
		{"malloc wired", 3, protRead | protWrite, 1, [3]int64{-eINVAL, -eINVAL, -eINVAL}},
		{"malloc", 3, protRead | protWrite, 0, [3]int64{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &region{start: addr, end: addr + pageSize, tag: tc.tag, deny: denied(tc.prot), userWires: tc.wires}
			p := &Process{regions: []*region{r}, mapped: map[uint64]pageSource{addr / pageSize: anonymousPage}, pageWise: true}
			p.internalPages.add()
			for i, want := range tc.want {
				advice := uint64(7 + i)
				before := p.reusablePages
				if got := sysMadvise(p, []uint64{addr, 2 * pageSize, advice}); got != -eINVAL {
					t.Fatalf("hole: %d", got)
				}
				if p.reusablePages != before {
					t.Fatal("changed before hole")
				}
				if got := sysMadvise(p, []uint64{addr, pageSize, advice}); got != want {
					t.Fatalf("advice %d: %d, want %d", advice, got, want)
				}
				if tc.name == "malloc" && i == 0 {
					if r.tag != 8 || p.reusablePages.balance() != pageSize {
						t.Fatal("expected large reusable page")
					}
					continue
				}
				if p.reusablePages.balance() != 0 {
					t.Fatal("unexpected reusable page")
				}
				if tc.name == "malloc" && r.tag != 9 {
					t.Fatal("expected large reused tag")
				}
			}
		})
	}
}
