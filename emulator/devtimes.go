package emulator

import "time"

// The times of the device nodes whose devices the host answers for (/dev/null, zero, random and
// urandom) are the machine's own devfs's, not the host's, whose nodes every program of the host
// reads and writes. devfs keeps a node's times itself (bsd/miscfs/devfs): all three are the
// second it was made, which is the second the machine came up, and none it was born; a read
// asks for the time of access to be now and a write for those of modification and change
// (devfsspec_read, devfsspec_write), which is done at once where the time to be moved is of an
// earlier second, and otherwise left for later (devfs_consider_time_update,
// DEVFS_LAZY_UPDATE_SECONDS of one); what was left is done when the node is next asked about or
// changed, to no later than a second after the time it moves (dn_times_locked). The times are of
// the clock's microseconds. As measured on macOS 27.2 (tests/kernel/dev/devnodetimes.c): made at
// kern.boottime's second, each read and write moving its times on, and a time left for later
// being the second after the one it moves, at the microseconds of when it is asked about.
//
// limit(divergence): a change of these nodes' times or owner is refused as of any file the host has (EPERM); a Mac lets root give them times, a user that may write them make them now, and a user chown them to the owner they have (their mode a Mac refuses to change, as here)
// limit(divergence): a snapshot keeps these times as of kern.boottime, a whole second, and the restored machine has them as of its own, so one moved within the second before the snapshot may be as much as a second off the restored time of day
// limit(unmeasured): an iPhone's devfs is taken to keep these nodes' times as a Mac's does, and to number their devices as macOS 27.2.1 does (darwinCharRdev)

// devfsTimes are a node's times of access, modification and change, in nanoseconds of the time
// of day, and whether each has been asked for and not yet moved (dn_access, dn_update,
// dn_change).
type devfsTimes struct {
	Access, Modify, Change      int64
	Accessed, Modified, Changed bool
}

// rebasedDevTimes are times kept of the device nodes moved by by nanoseconds: kept in a snapshot
// as of kern.boottime, a whole second, and of the restored machine's when it is made again, as
// the clock is, so the nodes made at boot are again of its second.
func rebasedDevTimes(times map[string]devfsTimes, by int64) map[string]devfsTimes {
	if times == nil {
		return nil
	}
	out := make(map[string]devfsTimes, len(times))
	for path, t := range times {
		t.Access, t.Modify, t.Change = t.Access+by, t.Modify+by, t.Change+by
		out[path] = t
	}
	return out
}

// hostDevice is whether a path is a device node the host answers for.
func hostDevice(path string) bool {
	switch path {
	case "/dev/null", "/dev/zero", "/dev/random", "/dev/urandom":
		return true
	}
	return false
}

// deviceTimes are the times of a device node the host answers for, at now.
func (m *Machine) deviceTimes(path string, now time.Time) [4]int64 {
	t := m.devfsTimesOf(path)
	t.move(now, false, false)
	m.devTimes[path] = t
	return [4]int64{t.Access, t.Modify, t.Change, 0}
}

// deviceUsed is a read (devfsspec_read) or a write (devfsspec_write) of a device node the host
// answers for, at now.
func (m *Machine) deviceUsed(path string, now time.Time, write bool) {
	t := m.devfsTimesOf(path)
	t.consider(now, !write, write)
	m.devTimes[path] = t
}

func (m *Machine) devfsTimesOf(path string) devfsTimes {
	if m.devTimes == nil {
		m.devTimes = map[string]devfsTimes{}
	}
	t, ok := m.devTimes[path]
	if !ok {
		made := m.clock.reportedBoot().UnixNano()
		t = devfsTimes{Access: made, Modify: made, Change: made}
	}
	return t
}

// consider is devfs_consider_time_update: the times asked for, with those left before, are moved
// now if any of them is of an earlier second, and left for later otherwise.
func (t *devfsTimes) consider(now time.Time, access, modify bool) {
	second := now.Unix()
	due := func(asked bool, last int64) bool { return asked && second-last/1e9 >= 1 } // devfs_update_needed
	if due(t.Changed || modify, t.Change) || due(t.Accessed || access, t.Access) || due(t.Modified || modify, t.Modify) {
		t.move(now, access, modify)
		return
	}
	t.Accessed = t.Accessed || access
	t.Modified = t.Modified || modify
	t.Changed = t.Changed || modify
}

// move is dn_times_locked at now: the times asked for are now, and those left before are moved
// to no later than a second after themselves, at now's microseconds.
func (t *devfsTimes) move(now time.Time, access, modify bool) {
	micros := int64(now.Nanosecond()) / 1000 * 1000
	at := now.Unix()*1e9 + micros
	lazy := func(last int64) int64 { return min(now.Unix(), last/1e9+1)*1e9 + micros }
	switch {
	case access:
		t.Access = at
	case t.Accessed:
		t.Access = lazy(t.Access)
	}
	switch {
	case modify:
		t.Modify, t.Change = at, at
	default:
		if t.Modified {
			t.Modify = lazy(t.Modify)
		}
		if t.Changed {
			t.Change = lazy(t.Change)
		}
	}
	t.Accessed, t.Modified, t.Changed = false, false, false
}
