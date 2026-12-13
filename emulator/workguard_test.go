package emulator

import "testing"

func TestWorkqueueStackGuard(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.wqThread, p.pthreadSize = dataAddr, pageSize
		worker := p.startWorker(0, nil, nil)
		if worker == nil {
			t.Fatal("could not create worker")
		}
		bottom := worker.pthread - workerStackSize
		if guard := p.findRegion(bottom - 1); guard == nil || guard.start != bottom-pageSize || guard.end != bottom || guard.prot() != 0 {
			t.Fatal("missing inaccessible page below worker stack")
		}
		for _, addr := range []uint64{bottom, worker.pthread - 1, worker.pthread} {
			if r := p.findRegion(addr); r == nil || r.prot() != protRead|protWrite {
				t.Errorf("expected read/write worker memory at %#x", addr)
			}
		}
		worker.state = parked
		if p.startWorker(0, nil, nil) != worker || p.readableAll(bottom-1, 1) {
			t.Error("worker reuse lost stack guard")
		}
	})
}
