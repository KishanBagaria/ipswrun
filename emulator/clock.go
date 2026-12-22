package emulator

import (
	"math"
	"sync"
	"time"
)

// clock is the machine's time: the one the guests read, wait by and are timed out on. It is the
// host's with what the host spent away taken out: a guest's pages and files are fetched on first
// touch, over the network when the host has not kept them, and a fetch of seconds or minutes is
// not time any guest had. The clock stands still for it (see away), so a guest that waits five
// seconds for another gets the same five seconds whether the host had to download or not.
//
// A time of the machine's is a time.Time like the host's, and only ever compared with another of
// the machine's: now, not time.Now, is what a deadline is made from and held against.
//
// The time of day the guests are told is not the machine's but the host's to the second (see
// wall): a Mac's does not fall behind for what the Mac does. What the host was away moves it on
// from Mach time as a step of the calendar does a Mac's, which moves kern.boottime on with it
// (osfmk/kern/clock.c, clock_set_calendar_microtime): the time of day less the boot time stays
// the time since boot. libc's CLOCK_MONOTONIC is that difference, gettimeofday less the
// commpage's BOOTTIME_USEC, and what most programs time what they wait for by, so a fetch takes
// them no time either. It is not a sleep, which would move mach_continuous_time on as well.
//
// Mach time is the same clock in the ticks of an Apple silicon Mac: 24 MHz, which
// mach_timebase_info reports as 125/3 ns a tick and newer system libraries take for granted. It
// starts at the host's uptime. The emulated CPU's own counter runs at another rate, so the
// commpage tells libsystem not to read it and to ask the kernel instead (see interrupt).
type clock struct {
	bridge  bridgeTime
	mu      sync.Mutex // the alarm of a stretch of emulation reads the clock from a goroutine of its own
	lost    time.Duration
	warped  time.Duration // virtual time jumped ahead while idle under FastClock
	stopped time.Time     // by the host's clock, while the host is away; zero otherwise
	aways   int           // the fetches that are away now (see away)
	boot    time.Time     // when Mach time was zero

	alarmMu   sync.Mutex
	alarms    map[*alarmed]struct{} // those that are set (see alarm)
	alarmWake chan struct{}
	watching  bool      // a goroutine watches them
	watched   time.Time // the soonest it knows of; zero if it knows of none that is not due
	allDue    bool      // every alarm is due, whatever its time (see ringAll)
}

func newClock() *clock {
	return &clock{boot: time.Now().Add(-time.Duration(uptimeNanos()))}
}

// now is the machine's time.
func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nowLocked()
}

func (c *clock) nowLocked() time.Time {
	t := c.stopped
	if t.IsZero() {
		t = time.Now()
	}
	return t.Add(c.warped - c.lost)
}

// stepped is how far the time of day and kern.boottime have been moved on from the machine's
// time: what the host was away, in whole seconds, as kern.boottime is told here (see
// reportedBoot). Moved by every fetch, by microseconds, kern.boottime would not read the same
// twice in a row; this way it moves once a second of the host's work, and the time of day is
// never more than a second behind the host's.
func (c *clock) stepped() time.Duration { return c.lost.Truncate(time.Second) }

// wall is the time of day the guests are told: the host's, less the part of a second of what the
// host was away that is yet to move it (see stepped), and as far ahead as the clock was warped.
// While the host is away it stands still, as the machine's time does, and it never goes back.
//
// limit(divergence): the time of day and kern.boottime step ahead of Mach time by whole seconds of what the host was away, with no calendar-change notification for it
func (c *clock) wall() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wallLocked()
}

func (c *clock) wallLocked() time.Time { return c.nowLocked().Add(c.stepped()) }

// fromWall is the machine's time at which the guests' time of day says t, as what the host was
// away so far stands. What the host is away from now on moves the time of day and not the
// machine's: what is due by the time of day comes late by at most that, as a Mac's wall-clock
// timer does across a step of its clock, and never early.
func (c *clock) fromWall(t time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return t.Add(-c.stepped())
}

// toWall is the time of day the guests are told at the machine's time t, as what the host was
// away so far stands.
func (c *clock) toWall(t time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return t.Add(c.stepped())
}

// wallAndNow is the time of day and the machine's time at one instant.
func (c *clock) wallAndNow() (time.Time, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.nowLocked()
	return now.Add(c.stepped()), now
}

// wallBootTicks is the time of day, kern.boottime and Mach time at one instant, as gettimeofday
// tells them.
func (c *clock) wallBootTicks() (wall, boot time.Time, ticks uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.nowLocked()
	return now.Add(c.stepped()), c.reportedBoot().Add(c.stepped()), durationTicks(now.Sub(c.boot))
}

// advanceTo warps the virtual clock forward to target when target is in the future.
//
// limit(divergence): --fast-clock warps the guest virtual clock ahead of host wall time when all threads are idle; with --network, TLS certificate validity checks and remote timestamps see the warped clock
func (c *clock) advanceTo(target time.Time) bool {
	if target.IsZero() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.nowLocked()
	if !target.After(now) {
		return false
	}
	c.warped += target.Sub(now)
	return true
}

// away is what the host fetches for a guest, and not the guest's time: what backs its memory and
// its system files. The clock is where it was when that returns. One fetch may be made within
// another, or beside it on another vCPU: the clock stands from when the first begins until the
// last is done.
func away[T any](c *clock, fetch func() (T, error)) (T, error) {
	c.mu.Lock()
	if c.aways == 0 {
		c.stopped = time.Now()
	}
	c.aways++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.aways--; c.aways == 0 {
			c.lost += time.Since(c.stopped)
			c.stopped = time.Time{}
		}
		c.mu.Unlock()
	}()
	return fetch()
}

// lostSoFar is how long the clock has stood so far (see away).
func (c *clock) lostSoFar() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.stopped.IsZero() {
		return c.lost + time.Since(c.stopped)
	}
	return c.lost
}

// bootTime is kern.boottime now: reportedBoot, moved on by what the host was away as the time
// of day is (see clock).
func (c *clock) bootTime() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reportedBoot().Add(c.stepped())
}

// reportedBoot is when the machine says it came up, before the time of day was moved on by
// anything: a Mac's kernel says a time some seconds after its counter began, those it took to
// come up. Here it is a whole second one to two after the counter's start, so that no host
// clock's adjustment puts it before the start: the guests' time since boot is never more than
// the counter has counted.
func (c *clock) reportedBoot() time.Time { return c.boot.Add(2 * time.Second).Truncate(time.Second) }

// ticks is the guests' mach_absolute_time now.
func (c *clock) ticks() uint64 { return durationTicks(c.now().Sub(c.boot)) }

// tickDuration is how long a number of ticks lasts.
func tickDuration(ticks int64) time.Duration { return time.Duration(ticks * 125 / 3) }

// tickTime is when the guests' mach_absolute_time is, or was, ticks.
func (c *clock) tickTime(ticks uint64) time.Time { return c.boot.Add(tickDuration(int64(ticks))) }

// alarmed is an alarm that is set: off and rang are under mu, which the watcher holds while it
// rings, so that an alarm turned off does not ring after.
type alarmed struct {
	mu        sync.Mutex
	t         time.Time
	ring      func()
	off, rang bool
}

// alarm calls ring once the clock has reached t, and again every millisecond for as long as it
// is left on: what it rings for may not have started yet. The function returned turns it off,
// and says whether it rang. Every stretch of emulation sets one and turns it off, thousands of
// times a second, so setting one is not a goroutine of its own: one goroutine watches all that
// are set, and ends when none has been for a while.
func (c *clock) alarm(t time.Time, ring func()) (off func() bool) {
	a := &alarmed{t: t, ring: ring}
	c.alarmMu.Lock()
	if c.alarms == nil {
		c.alarms, c.alarmWake = map[*alarmed]struct{}{}, make(chan struct{}, 1)
	}
	c.alarms[a] = struct{}{}
	if !c.watching {
		c.watching = true
		go c.watch()
	} else if (c.watched.IsZero() || t.Before(c.watched)) && t.Sub(c.now()) < alarmLook {
		// Sooner than the watcher will next look: it looks again.
		c.wakeWatcher()
	}
	c.alarmMu.Unlock()
	return func() bool {
		a.mu.Lock()
		a.off = true
		rang := a.rang
		a.mu.Unlock()
		c.alarmMu.Lock()
		delete(c.alarms, a)
		c.alarmMu.Unlock()
		return rang
	}
}

// wakeWatcher has the watcher look again, if there is one. Caller holds c.alarmMu.
func (c *clock) wakeWatcher() {
	select {
	case c.alarmWake <- struct{}{}:
	default:
	}
}

// ringAll rings every alarm that is set, and those set from now on: the run is to end.
func (c *clock) ringAll() {
	c.alarmMu.Lock()
	defer c.alarmMu.Unlock()
	c.allDue = true
	c.wakeWatcher()
}

// alarmLook is how long the watcher goes without looking at the alarms that are set.
const alarmLook = 20 * time.Millisecond

// watch rings the alarms that are set as they come due.
func (c *clock) watch() {
	idle := 0
	for {
		now := c.now()
		var due []*alarmed
		var soonest time.Time
		c.alarmMu.Lock()
		for a := range c.alarms {
			if c.allDue || !a.t.After(now) {
				due = append(due, a)
			} else if soonest.IsZero() || a.t.Before(soonest) {
				soonest = a.t
			}
		}
		if len(c.alarms) != 0 {
			idle = 0
		} else if idle++; idle > 50 {
			c.watching = false
			c.alarmMu.Unlock()
			return
		}
		c.watched = soonest
		c.alarmMu.Unlock()
		for _, a := range due {
			a.mu.Lock()
			if !a.off {
				a.rang = true
				a.ring()
			}
			a.mu.Unlock()
		}
		// The clock can be warped ahead, and stands still while the host is away: what is
		// left of it is looked at again before long, whatever it was.
		wait := alarmLook
		if len(due) != 0 {
			wait = time.Millisecond
		} else if !soonest.IsZero() {
			wait = min(wait, max(soonest.Sub(now), time.Millisecond))
		}
		select {
		case <-c.alarmWake:
		case <-time.After(wait):
		}
	}
}

// bridgeTime is XNU's bt_params (osfmk/kern/remote_time.h). Both arm64
// kernels receive clock samples. Without a bridge supplying samples the
// conversion rate and bases are zero, as measured by bridgetime.c on macOS.
type bridgeTime struct {
	rate          float64
	local, remote uint64
}

func (b bridgeTime) bytes() []byte {
	return le64(math.Float64bits(b.rate), b.local, b.remote)
}

func (b bridgeTime) convert(local uint64) uint64 {
	if b.rate == 0 {
		return 0
	} // no conversion available
	delta := int64(local - b.local)
	if b.rate != 1 {
		delta = int64(b.rate * float64(delta))
	}
	base := int64(b.remote)
	sum := base + delta
	if delta > 0 && sum < base || delta < 0 && sum > base {
		return 0
	}
	return uint64(sum)
}

func sysBridgeRemoteTime(p *Process, a []uint64) int64 {
	local := a[0]
	if local == 0 {
		local = p.m.clock.ticks()
	}
	return int64(p.m.clock.bridge.convert(local))
}
