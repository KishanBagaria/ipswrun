package emulator

import (
	"strings"
	"testing"
)

func TestThreadSelfcounts(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		for kind := uint64(1); kind <= 6; kind++ {
			if got := p.result(t, "thread_selfcounts", kind, 0, 0); got != 0 {
				t.Errorf("kind %d with no output = %d", kind, got)
			}
			if got := p.result(t, "thread_selfcounts", kind, 1, 128); got != -eFAULT {
				t.Errorf("kind %d with bad address = %d", kind, got)
			}
			p.write(dataAddr, []byte{42})
			_, _, stop := p.trap(186, kind, dataAddr, 1)
			if !strings.Contains(stop, "thread_selfcounts hardware performance counters") || p.read(dataAddr, 1)[0] != 42 {
				t.Errorf("kind %d must stop even for a one-byte result, got %q", kind, stop)
			}
		}
	})
}
