package emulator

// XNU's fill_taskthreadlist walks the task queue in creation order. Flavor 6
// returns machine.cthread_self (the THREAD_IDENTIFIER_INFO handle), while
// flavor 28 returns the same ID as thread_selfid. Both return bytes copied.
func (p *Process) listThreads(about *Process, flavor, buf, size uint64) int64 {
	if p.uid != 0 && p.uid != about.uid {
		return -ePERM
	}
	if buf == 0 {
		return -eFAULT
	}
	room := min(int(size/8), len(about.threads))
	list := make([]byte, 0, room*8)
	for _, t := range about.threads {
		if t.state == dead {
			continue
		}
		value := t.tsd
		if flavor == pidListThreadIDs {
			value = t.selfID()
		}
		list = le.AppendUint64(list, value)
		if len(list) == room*8 {
			break
		}
	}
	if !p.writes(buf, list) {
		return -eFAULT
	}
	return int64(len(list))
}
