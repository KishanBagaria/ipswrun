package emulator

import "slices"

// A process that has ended, or been replaced by the program it became with exec, gives back its
// memory: its pages of the guests' RAM, its page tables and its ASID, and its references to the
// memory its regions share with others, as a Mac's task is torn down once its last thread has left
// the kernel. It is not done as the process ends, on the vCPU that ended it with the process's
// engine loaded and its system call still returning, but at the next turn's start (single vCPU)
// or the next maintenance (several), once no vCPU runs a thread of it. The engine's close gives
// back every page it has without walking addresses; the engine stays, empty, for Close at the
// machine's end. What is still asked of an ended process (proc_pid_rusage and wait4 of a zombie)
// keeps the resident size it had. Only the hypervisor's engines do this: closing a Unicorn engine
// while others run took memory of theirs with it, so those keep theirs until the machine closes.

// endedMemory has p's memory given back once no vCPU runs a thread of it. The run's own program
// keeps its memory until the machine closes: what it ends with is read after the run.
func (m *Machine) endedMemory(p *Process) {
	if _, ok := p.uc.(*vmEngine); ok && (len(m.procs) == 0 || p != m.procs[0]) {
		m.finished = append(m.finished, p)
	}
}

// giveBackEnded gives back the memory of the processes ended since it last did whose threads are
// off every vCPU, and keeps the others for the next time.
func (m *Machine) giveBackEnded() {
	if len(m.finished) == 0 {
		return
	}
	left := m.finished[:0]
	for _, p := range m.finished {
		if slices.ContainsFunc(p.threads, func(t *thread) bool { return t.runningOn != nil }) {
			left = append(left, p)
			continue
		}
		p.giveBackMemory()
	}
	clear(m.finished[len(left):])
	m.finished = left
}

// giveBackMemory closes p's engine, which gives back its pages, and lets go of what its regions
// share, and of the files it was the last to map.
func (p *Process) giveBackMemory() {
	if p.uc == nil {
		return
	}
	p.usage.peak = max(p.usage.peak, len(p.mapped)) // what wait4 says it had at most
	p.endResident = uint64(len(p.mapped)) * pageSize
	for _, t := range p.threads {
		if t.ctx != 0 {
			p.uc.freeContext(t.ctx)
			t.ctx = 0
		}
	}
	p.uc.close()
	settle := false
	for _, r := range p.regions {
		if r.shared != nil {
			settle = settle || len(p.m.mappedFiles) != 0 && p.m.mappedOwner(r.shared) != nil
			r.shared.release() // once the engine no longer maps it
		}
	}
	p.regions, p.mapped = nil, map[uint64]pageSource{}
	if settle { // a file this was the last to map is written out and let go, as at a munmap
		p.m.deferred = append(p.m.deferred, p.m.settleMapped)
	}
}
