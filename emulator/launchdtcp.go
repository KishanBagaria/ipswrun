package emulator

// makeJobTCP binds a wildcard or loopback address in the guest TCP stack. launchd owns the
// listener even when the process asking for its descriptor isn't root.
// Measured on macOS 27.2.1: O_RDWR, SO_REUSEADDR, the ordinary stream
// buffer sizes and a listen queue of 128. fileport_makefd sets FD_CLOEXEC.
// limit(ios-unmeasured): TCP and UDP launchd options and TCP backlog use macOS measurements on iOS.
func (m *Machine) makeJobTCP(p *Process, port uint16, spec jobSocket) (*socketFD, bool) {
	s := m.tcpEnd()
	s.lastPID, s.privileged = launchdPID, true
	t := s.tcpProto()
	t.six, t.only, t.reuse = spec.six, spec.six && !spec.dual, true
	where := toLoop
	if spec.wildcard {
		where = toAny
	}
	t.anonymous = port == 0
	if port == 0 {
		port = m.tcpChosen()
		if port == 0 {
			return nil, false
		}
	} else if may, unmeasured := m.tcpBindable(s, port, where); !may {
		if unmeasured != "" {
			p.unimplemented("launchd binding a TCP listener to "+unmeasured, []uint64{uint64(port)})
		}
		return nil, false
	}
	m.tcpHold(s, port, spec.wildcard)
	if t.listen(p, s, []uint64{0, mostWaiting}) != 0 {
		m.tcpFree(s)
		return nil, false
	}
	p.nstatOpened(s, nstatTCP)
	const readWrite = 2 // O_RDWR
	return newSocketFD(s, readWrite), true
}
