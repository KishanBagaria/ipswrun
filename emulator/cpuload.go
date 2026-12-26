package emulator

import "time"

// processorTime is one CPU's account, independent of the lifetimes of processes.
// Keep fractions here. XNU's processor_cpu_load_info converts each CPU separately
// to whole hz_tick_interval ticks (10 ms), then adds them for HOST_CPU_LOAD_INFO.
type processorTime struct {
	User, System, Idle time.Duration
}

func (u processorTime) ticks() [4]uint32 {
	const tick = 10 * time.Millisecond
	return [4]uint32{uint32(u.User / tick), uint32(u.System / tick), uint32(u.Idle / tick), 0}
}

type processor struct {
	used      processorTime
	at        time.Time // beginning of this turn or idle interval
	last      *thread   // kept between stretches of the same turn
	running   *Process
	startUser time.Duration
}

// The existing process and thread accounts split the time actually running into
// user and kernel. The rest of a turn, including bootstrap dispatch on behalf of
// the caller, belongs to the system. Sample a running thread without charging it
// twice, even when another CPU of the same task asks.
// limit(diverge): CPU load starts with guest scheduling. Time between turns, including scheduler work, is idle.
func (c *processor) sample(now time.Time) processorTime {
	u := c.used
	d := now.Sub(c.at)
	if c.running == nil {
		u.Idle += d
		return u
	}
	user, since, kernel := c.running.usage.user, c.running.usage.since, c.running.usage.kernel
	if c.running.m.multiCore() {
		user, since, kernel = c.last.user, c.last.since, c.last.inKernel
	}
	if !kernel && !since.IsZero() {
		user += now.Sub(since)
	}
	u.User += user - c.startUser
	u.System += d - (user - c.startUser)
	return u
}

func (m *Machine) initProcessors(now time.Time, saved []processorTime) {
	m.processors = make([]processor, m.cpuCount())
	for i := range m.processors {
		m.processors[i].at = now
		if i < len(saved) {
			m.processors[i].used = saved[i]
		}
	}
}

func (m *Machine) dispatchCPU(id int, p *Process, t *thread, now time.Time) {
	if m.processors == nil {
		m.initProcessors(now, nil)
	}
	c := &m.processors[id]
	c.used, c.at = c.sample(now), now
	// XNU's thread_invoke counts a switch on the incoming thread. Returning
	// from an engine stop to the very same runnable thread isn't a switch.
	if c.last != t {
		p.usage.events.Switches++
	}
	c.last, c.running, c.startUser = t, p, p.usage.user
	if m.multiCore() {
		c.startUser = t.user
	}
}

func (m *Machine) releaseCPU(id int, now time.Time) {
	c := &m.processors[id]
	c.last.load.run(durationTicks(c.at.Sub(m.clock.boot)), durationTicks(now.Sub(m.clock.boot)))
	c.used, c.at = c.sample(now), now
	if !c.last.canRun() || c.running.exited || c.running.stopped || c.running.inKextRPC {
		c.last = nil
	}
	c.running = nil
}

func (m *Machine) processorTimes(now time.Time) []processorTime {
	out := make([]processorTime, m.cpuCount())
	for i := range m.processors {
		out[i] = m.processors[i].sample(now)
	}
	return out
}

// The two host_statistics calls share one sample cache for this flavor.
// host_processor_info and platform binaries bypass it (XNU host.c,
// rate_limit_host_statistics). The shared cache was measured on macOS 27.3.1.
// limit(unmeasured): The 2–10 sample window and platform exemption follow XNU host.c.
type cpuLoadCache struct {
	Window, Remaining uint64
	Ticks             [4]uint32
}

func (p *Process) cpuLoad() [4]uint32 {
	m := p.m
	now := m.clock.now()
	cache := &m.loadCache
	if !p.platform {
		ticks := durationTicks(now.Sub(m.clock.boot))
		if ticks-cache.Window >= durationTicks(time.Second) || cache.Window == 0 {
			cache.Window, cache.Remaining = ticks, 2+ticks%9
		}
		if cache.Remaining == 0 {
			return cache.Ticks
		}
		cache.Remaining--
	}
	var sum [4]uint32
	for _, c := range m.processors {
		for i, v := range c.sample(now).ticks() {
			sum[i] += v
		}
	}
	if !p.platform {
		cache.Ticks = sum
	}
	return sum
}

// Thread load is recent CPU time, aged eight times a second (XNU sched.h,
// priority.c and thread.c). The units are the machine's absolute ticks.
// Keep the current interval separate: even a busy new thread reports zero
// until the first scheduler tick. Both thread_info flavors use the same value.
type threadLoad struct {
	Stamp, Pending, Usage uint64
}

const schedTick = 125_000 * ticksPerUS

// sched_decay_shifts approximates (5/8)^n with two shifts. XNU batches
// elapsed ticks when updating a sleeping thread and forgets it after 32.
var decayShifts = [...][2]int8{
	{}, {1, 3}, {1, -3}, {2, -7}, {3, 5}, {3, -5}, {4, -8}, {5, 7},
	{5, -7}, {6, -10}, {7, 10}, {7, -9}, {8, -11}, {9, 12}, {9, -11}, {10, -13},
	{11, 14}, {11, -13}, {12, -15}, {13, 17}, {13, -15}, {14, -17}, {15, 19}, {16, 18},
	{16, -19}, {17, 22}, {18, 20}, {18, -20}, {19, 26}, {20, 22}, {20, -22}, {21, -27},
}

func (l *threadLoad) age(stamp uint64) {
	if stamp <= l.Stamp {
		return
	}
	n, u := stamp-l.Stamp, l.Usage+l.Pending
	l.Stamp, l.Pending, l.Usage = stamp, 0, 0
	if n < uint64(len(decayShifts)) {
		s := decayShifts[n]
		l.Usage = u >> s[0]
		if s[1] > 0 {
			l.Usage += u >> s[1]
		} else {
			l.Usage -= u >> -s[1]
		}
	}
}

// A single run of guest instructions can span several scheduler ticks.
// limit(diverge): Thread load ages on 125 ms boundaries of guest Mach time, without hardware scheduler tick jitter or priority adjustments.
func (l *threadLoad) run(start, end uint64) {
	l.age(start / schedTick)
	for start < end {
		next := min(end, (l.Stamp+1)*schedTick)
		l.Pending += next - start
		start = next
		l.age(next / schedTick)
	}
}

func (m *Machine) threadShare(t *thread) uint32 {
	now := m.clock.ticks()
	l := &t.load
	for i := range m.processors {
		c := &m.processors[i]
		if c.running != nil && c.last == t {
			sample := t.load
			sample.run(durationTicks(c.at.Sub(m.clock.boot)), now)
			l = &sample
			break
		}
	}
	l.age(now / schedTick)
	return uint32(min(1000, (l.Usage*1000/schedTick)*3/5))
}
