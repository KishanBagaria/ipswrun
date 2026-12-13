package emulator

const (
	vqMount   = 0x8
	vqUnmount = 0x10
	vqUpdate  = 0x100
)

// XNU vfs_subr.c, filt_fsevent: an empty mask means all events.
// A matching hint is retained in full, even across mask changes.
func (q *userKqueue) filesystemEvent(hint uint32) {
	for _, n := range q.notes {
		if n.event.filter == filterFS && !n.deferred && (n.event.fflags == 0 || n.event.fflags&hint != 0) {
			if n.fsEvents == 0 && hint != 0 {
				q.changes++
			}
			n.fsEvents |= hint
		}
	}
}

// macOS 27.2.1 delivered VQ_MOUNT and VQ_UNMOUNT with data zero and
// EV_CLEAR. Only VQ_MOUNT started the idle StartOnMount Aqua agent.
// limit(unmeasured): Daemon and iOS mount triggers follow the Mac agent. Disabled watches and mask changes follow XNU.
func (m *Machine) filesystemEvent(hint uint32) {
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		for _, f := range p.fds {
			if q, ok := f.(*userKqueue); ok {
				q.filesystemEvent(hint)
			}
		}
		for _, q := range p.kqueues {
			if q.fs != nil {
				q.fs.filesystemEvent(hint)
			}
		}
		p.stir()
	}
	if hint&vqMount != 0 {
		m.checkKeepAlive(func(j *pathJob) bool { return j.StartOnMount })
	}
}

func kpiVfsEventSignal(k *kextHost) {
	hint := uint32(k.x(1))
	if hint == 1 || hint == 0x20 { // VQ_NOTRESP and VQ_DEAD also change mount state.
		stopf("vfs_event_signal: server status %#x for fsid at %#x", hint, k.x(0))
	}
	k.m.filesystemEvent(hint)
}
