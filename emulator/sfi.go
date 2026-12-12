package emulator

import (
	"math"
	"time"
)

// Selective forced idle, XNU bsd/kern/kern_sfi.c and osfmk/kern/sfi.c.
// The guest ABI uses microseconds. Deadlines use elapsed guest time since
// boot so they retain their phase when a snapshot is restored.
type forcedIdle struct {
	Window         uint64
	Off            [18]uint64 // indices from mach/sfi_class.h, zero is unspecified
	Next           time.Duration
	Resume         [18]time.Duration
	LaunchdManaged bool
	Paused         bool // at least one outstanding class wakeup
}

func (s *forcedIdle) active() bool { return s.Next != 0 || s.Paused }

func (s *forcedIdle) configure(now time.Duration, class uint32, us uint64) int64 {
	if class >= uint32(len(s.Off)) || us > math.MaxUint32 {
		return -eINVAL
	}
	if us != 0 {
		us = max(us, 500) // MIN_SFI_WINDOW_USEC
	}
	if class == 0 {
		for _, off := range s.Off {
			if us != 0 && off >= us {
				return -eINVAL
			}
		}
		s.Window = us
	} else {
		if s.Window != 0 && us >= s.Window {
			return -eINVAL
		}
		s.Off[class] = us
	}
	// Replacing the window restarts the periodic timer. A class change
	// leaves already programmed wakeups alone.
	if s.Window == 0 || s.Off == [18]uint64{} {
		s.Next = 0
	} else if class == 0 || s.Next == 0 {
		s.Next = now + time.Duration(s.Window)*time.Microsecond
	}
	return 0
}

func sysSFICtl(p *Process, a []uint64) int64 {
	s := &p.m.sfi
	op, class, us, out := uint32(a[0]), uint32(a[1]), a[2], a[3]
	switch op {
	case 1, 3: // set window, set class off-time
		if out != 0 || op == 1 && class != 0 {
			return -eINVAL
		}
		if p.uid != 0 {
			return -ePERM
		}
		if op == 3 && class == 0 {
			return -eINVAL
		}
		err := s.configure(p.m.clock.now().Sub(p.m.clock.boot), class, us)
		if err == 0 {
			p.yield = true
		}
		return err
	case 2, 4:
		if us != 0 || op == 2 && class != 0 {
			return -eINVAL
		}
		// The kernel leaves the initialized zero intact for an unknown class.
		var value uint64
		if op == 2 {
			value = s.Window
		} else if class < uint32(len(s.Off)) {
			value = s.Off[class]
		}
		p.write(out, le64(value))
		return 0
	default:
		return -eNOTSUP
	}
}

func sysSFIPidctl(p *Process, a []uint64) int64 {
	op, pid, flags, out := uint32(a[0]), uint32(a[1]), uint32(a[2]), a[3]
	switch op {
	case 1:
		if out != 0 || flags&3 == 0 || flags == 3 {
			return -eINVAL
		}
		if p.uid != 0 {
			return -ePERM
		}
		if pid == 0 {
			if flags != 2 {
				return -eINVAL
			}
			p.m.sfi.LaunchdManaged = false
			for _, q := range p.m.procs {
				q.sfiManaged = false
			}
			p.yield = true
			return 0
		}
	case 2:
		if pid == 0 || flags != 0 {
			return -eINVAL
		}
	default:
		return -eNOTSUP
	}
	managed := &p.m.sfi.LaunchdManaged
	if pid != launchdPID {
		q := p.m.process(pid)
		if q == nil {
			return -eSRCH
		}
		managed = &q.sfiManaged
	}
	if op == 1 {
		*managed = flags == 1
		p.yield = true
	} else if *managed {
		p.write(out, le32(1))
	} else {
		p.write(out, le32(2))
	}
	return 0
}

// limit(diverge): SFI class selection lacks effective thread QoS, coalition foreground counts and runaway mitigation. Forced idle starts at a scheduler boundary.
func (p *Process) sfiClass(t *thread) int {
	if t.darwinBG || p.darwinBG || p.darwinBGExt {
		return 1
	}
	latency := p.policy.override[0]
	if latency == 0 {
		latency = p.policy.base[0]
	}
	if latency == latencyTiers+5 || latency == latencyTiers+6 {
		return 2
	}
	if t.fixed || p.policy.role == 4 {
		return 8
	}
	class := 6 // default, nonfocal
	if p.sfiManaged {
		class = 4
	}
	if p.policy.role == 1 || p.policy.role == 3 {
		class--
	}
	return class
}

// Only runnable threads need scheduler timers. Account for elapsed
// windows lazily when a sleeping thread becomes runnable again.
func (m *Machine) sweepSFI(now time.Time) time.Time {
	s := &m.sfi
	elapsed := now.Sub(m.clock.boot)
	if s.Next != 0 && elapsed >= s.Next {
		period := time.Duration(s.Window) * time.Microsecond
		start := elapsed - (elapsed-s.Next)%period
		s.Next = start + period
		for i, off := range s.Off {
			s.Resume[i] = start + time.Duration(off)*time.Microsecond
		}
	}
	s.Paused = false
	for i, due := range s.Resume {
		if due <= elapsed {
			s.Resume[i] = 0
		} else {
			s.Paused = true
		}
	}
	var until time.Time
	for _, p := range m.procs {
		if p.exited {
			continue
		}
		for _, t := range p.threads {
			p.accountForced(t, elapsed)
			if p.stopped || p.inKextRPC || !t.canRun() {
				continue
			}
			class := p.sfiClass(t)
			if due := s.Resume[class]; due != 0 {
				until = earlier(until, m.clock.boot.Add(due))
			}
			if s.Next != 0 && s.Off[class] != 0 {
				until = earlier(until, m.clock.boot.Add(s.Next))
			}
		}
	}
	return until
}

// Only an affected class needs to check the SFI timers before continuing
// its turn after deferred work. A pending resume survives a class reset.
func (p *Process) canContinue() bool {
	if !p.current.canRun() {
		return false
	}
	s := &p.m.sfi
	if !s.active() {
		return true
	}
	class := p.sfiClass(p.current)
	return s.Resume[class] == 0 && (s.Next == 0 || s.Off[class] == 0)
}

func (p *Process) dispatchable(t *thread) bool {
	return t.canRun() && (!p.m.sfi.Paused || p.m.sfi.Resume[p.sfiClass(t)] == 0)
}
