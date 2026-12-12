package emulator

import (
	"strings"
	"testing"
)

func TestMremapEncrypted(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		start, ok := p.alloc(pageSize, allocation{kind: fileRegion, data: []byte("test"), name: "mmap:/test"})
		if !ok {
			t.Fatal("allocate guest mapping")
		}
		for _, id := range []uint64{1, 2, 16} {
			if got := p.result(t, "mremap_encrypted", start, 0, id); got != 0 {
				t.Fatalf("empty id %d: %d", id, got)
			}
			_, _, stopped := p.trap(number(t, "mremap_encrypted"), start, 1, id)
			if !strings.Contains(stopped, "mremap_encrypted file pager") {
				t.Fatalf("id %d: %q", id, stopped)
			}
		}
		if got := string(p.read(start, 4)); got != "test" {
			t.Errorf("unexpected change to guest file: %q", got)
		}
	})
}
