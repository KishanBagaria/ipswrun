package emulator

import "testing"

func TestFIFOAsyncNoWriter(t *testing.T) {
	m := &Machine{clock: newClock()}
	p := &Process{m: m, pid: 12}
	m.procs = []*Process{p}
	catchAsyncSignals(m)
	q := &pipe{fifo: true, readers: 2, size: fifoSize}
	first, second := &pipeFD{pipe: q}, &pipeFD{pipe: q}
	first.refs, second.refs = 1, 1
	q.owner[pipeReadEnd] = int32(p.pid)
	first.setAsync(true)

	// Closing one reader after all writers have left is not another EOF.
	p.pipeClosed(second)
	if len(p.pending) != 0 {
		t.Fatalf("extra reader close notified owner: %+v", p.pending)
	}
	p.pipeClosed(first)
	if len(p.pending) != 1 || p.pending[0].sig != 23 {
		t.Fatalf("final close notifications: %+v", p.pending)
	}
}

func TestFIFOAsyncWriteFault(t *testing.T) {
	m := &Machine{clock: newClock()}
	p := &Process{m: m, pid: 12}
	m.procs = []*Process{p}
	catchAsyncSignals(m)
	q := &pipe{fifo: true, readers: 1, writers: 1, size: fifoSize}
	f := &pipeFD{pipe: q}
	f.flags = flagWriteOnly
	q.owner[pipeReadEnd] = int32(p.pid)
	q.async[pipeReadEnd] = true
	if r := f.write(p, []uint64{0, 1, 1}); r != -eFAULT || len(p.pending) != 0 {
		t.Fatalf("unreadable write: %d notifications %+v", r, p.pending)
	}
	if r := f.write(p, []uint64{0, 1, 0}); r != 0 || len(p.pending) != 1 || p.pending[0].sig != 23 {
		t.Fatalf("empty write: %d notifications %+v", r, p.pending)
	}
}
