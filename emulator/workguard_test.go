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

// A work queue thread request that finds no thread, the process being at its limit, is kept and
// served once a thread parks, the event manager's first and then the higher class (XNU's
// workq_threadreq_enqueue and workq_threadreq_select).
func TestWorkqueueKeepsRequestsWithNoThread(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.wqThread, p.pthreadSize = dataAddr, pageSize
		var workers []*thread
		for {
			w := p.startWorker(0, nil, nil)
			if w == nil {
				break
			}
			workers = append(workers, w)
		}
		if len(p.threads) != maxThreads {
			t.Fatalf("%d threads, not the limit %d", len(p.threads), maxThreads)
		}
		const low, high = 1 << 9, 1 << 12 // classes 2 and 5
		sysWorkqKernreturn(p, []uint64{0x20, 0, 2, low})
		sysWorkqKernreturn(p, []uint64{0x20, 0, 1, high})
		sysWorkqKernreturn(p, []uint64{0x20, 0, 1, priorityEventManager})
		if len(p.wqPending) != 4 {
			t.Fatalf("%d requests kept, not 4", len(p.wqPending))
		}
		p.servePending()
		if len(p.wqPending) != 4 {
			t.Fatal("a kept request was served with no thread free")
		}
		served := func(want uint8, manager bool) {
			t.Helper()
			free := workers[0]
			workers = workers[1:]
			free.state = parked
			p.servePending()
			if free.state == parked || free.control.Manager != manager || free.control.Class != want {
				t.Errorf("served class %d manager %v (state %v), not class %d manager %v", free.control.Class, free.control.Manager, free.state, want, manager)
			}
		}
		served(uint8(workerFlags(priorityEventManager)&0xf), true)
		served(5, false)
		served(2, false)
		served(2, false)
		if p.wqPending != nil {
			t.Errorf("%d requests left", len(p.wqPending))
		}
	})
}
