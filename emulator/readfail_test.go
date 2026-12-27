package emulator

import (
	"errors"
	"testing"
)

// A read of the release's files that fails inside a system call is that call's EIO, not the
// run's end; a fault is still EFAULT; a stop with no errno, and one in a Mach trap (a positive
// onFault), still stops the run.
func TestReadFailedIsTheCallers(t *testing.T) {
	p := &Process{label: "reader", pid: 7, m: &Machine{}}
	failing := handler{fn: func(*Process, []uint64) int64 { readFails(eIO, "fs:/x: offline"); return 0 }}
	before := p.m.readFailures.Load()
	if r := p.call(failing, nil, -eFAULT); r != -eIO {
		t.Fatalf("a failed read in a system call: %d", r)
	}
	if p.m.readFailures.Load() != before+1 {
		t.Fatal("the failed read was not counted")
	}
	faulting := handler{fn: func(*Process, []uint64) int64 { panic(fault{"unmapped"}) }}
	if r := p.call(faulting, nil, -eFAULT); r != -eFAULT {
		t.Fatalf("a fault: %d", r)
	}
	stops := func(h handler, onFault int64) (stopped bool) {
		defer func() { _, stopped = recover().(stop) }()
		p.call(h, nil, onFault)
		return false
	}
	if !stops(handler{fn: func(*Process, []uint64) int64 { stopf("other"); return 0 }}, -eFAULT) {
		t.Fatal("a stop with no errno did not stop the run")
	}
	if !stops(failing, 1) {
		t.Fatal("a failed read in a Mach trap did not stop the run")
	}
	told := false
	p.unlessReadFails(func() { readFails(eIO, "fs:/y: offline"); told = true })
	if told {
		t.Fatal("what was to be told after a failed read went on")
	}
}

// failingFile is a file of the build whose bytes from bad on cannot be read.
type failingFile struct{ bad int64 }

func (f *failingFile) Size() int64 { return 1 << 20 }

func (f *failingFile) Pread(off, n int64) ([]byte, error) {
	if off+n > f.bad {
		return nil, errors.New("offline: not in the cache")
	}
	data := make([]byte, n)
	data[0] = 0x5A
	return data, nil
}

// A page of a mapped file that cannot be read faults with SIGBUS for the guest and EFAULT for
// the kernel; one that can be read is brought in even if the pages read along with it cannot.
func TestPageInFailureIsSIGBUS(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		addr, ok := p.alloc(blockSize, allocation{kind: fileRegion, file: &failingFile{bad: pageSize}, name: "failing"})
		if !ok {
			t.Error("no room for a mapping")
			return
		}
		if !p.unmapped(addr, 1, abortRead|fscTranslation) || !p.isMapped(addr) || p.isMapped(addr+pageSize) {
			t.Errorf("the page that can be read: mapped %v, the next %v", p.isMapped(addr), p.isMapped(addr+pageSize))
		}
		p.guestFault = nil
		if p.unmapped(addr+pageSize, 1, abortRead|fscTranslation) || p.guestFault == nil || p.guestFault.sig != sigBus || p.isMapped(addr+pageSize) {
			t.Errorf("the page that cannot be read: %+v", p.guestFault)
		}
		p.guestFault = nil
		if r := p.call(handler{fn: func(p *Process, _ []uint64) int64 { p.read(addr+2*pageSize, 1); return 0 }}, nil, -eFAULT); r != -eFAULT || p.pageFailed != "" {
			t.Errorf("the kernel's read of a page that cannot be read: %d", r)
		}
	})
}
