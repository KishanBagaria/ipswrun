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
// The time of day the guests are told is not the machine's but the host's (see wall): a Mac's
// does not fall behind for what the Mac does. To the guests the host's being away is as a Mac's
// sleep is (osfmk/kern/clock.c, clock_wakeup_calendar_hwclock): Mach time stands still through
// it, and the time of day and mach_continuous_time go on by it, so that the time of day less
// kern.boottime stays mach_continuous_time.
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
	boot    time.Time     // when Mach time was zero

	alarmMu   sync.Mutex
	alarms    map[*alarmed]struct{} // those that are set (see alarm)
	alarmWake chan struct{}
	watching  bool      // a goroutine watches them
	watched   time.Time // the soonest it knows of; zero if it knows of none that is not due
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
	return c.wallLocked().Add(-c.lost)
}

// wall is the time of day the guests are told: the host's, and as far ahead as the clock was
// warped. While the host is away it stands where the host left, as the machine's time does, and
// it has caught up by the time it is back: it never goes back.
//
// limit(divergence): the host's being away is counted as a sleep on the time of day and mach_continuous_time and not on Mach time, but the guests are told of no sleep or wake (no power notifications, no calendar-change notification)
func (c *clock) wall() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wallLocked()
}

func (c *clock) wallLocked() time.Time {
	t := c.stopped
	if t.IsZero() {
		t = time.Now()
	}
	return t.Add(c.warped)
}

// fromWall is the machine's time at which the guests' time of day says t, as what the host was
// away so far stands. What the host is away from now on moves the time of day and not the
// machine's: what is due by the time of day comes late by at most that, as a Mac's wall-clock
// timer does across a sleep, and never early.
func (c *clock) fromWall(t time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return t.Add(-c.lost)
}

// toWall is the time of day the guests are told at the machine's time t, as what the host was
// away so far stands.
func (c *clock) toWall(t time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return t.Add(c.lost)
}

// wallAndNow is the time of day and the machine's time at one instant.
func (c *clock) wallAndNow() (time.Time, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	wall := c.wallLocked()
	return wall, wall.Add(-c.lost)
}

// wallAndTicks is the time of day and Mach time at one instant, as gettimeofday tells both.
func (c *clock) wallAndTicks() (time.Time, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	wall := c.wallLocked()
	return wall, durationTicks(wall.Add(-c.lost).Sub(c.boot))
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
// its system files. The clock is where it was when that returns.
func away[T any](c *clock, fetch func() (T, error)) (T, error) {
	c.mu.Lock()
	c.stopped = time.Now()
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.lost += time.Since(c.stopped)
		c.stopped = time.Time{}
		c.mu.Unlock()
	}()
	return fetch()
}

// reportedBoot is when the machine says it came up (kern.boottime): a Mac's kernel says a time
// some seconds after its counter began, those it took to come up. Here it is a whole second
// one to two after the counter's start, so that no host clock's adjustment puts it before the
// start: the guests' time since boot is never more than the counter has counted.
func (c *clock) reportedBoot() time.Time { return c.boot.Add(2 * time.Second).Truncate(time.Second) }

// ticks is the guests' mach_absolute_time now.
func (c *clock) ticks() uint64 { return durationTicks(c.now().Sub(c.boot)) }

// continuous is the guests' mach_continuous_time now: Mach time, and what the host was away,
// as a Mac's counts the time it slept.
func (c *clock) continuous() uint64 {
	ticks, asleep := c.ticksAsleep()
	return ticks + asleep
}

// ticksAsleep is Mach time now, and what the host was away until now in its ticks: what the
// commpage tells libsystem to add to Mach time for mach_continuous_time (CONT_TIMEBASE), read at
// one instant so that the sum is the kernel's continuous time to the tick.
func (c *clock) ticksAsleep() (ticks, asleep uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return durationTicks(c.nowLocked().Sub(c.boot)), durationTicks(c.lost)
}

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
		select {
		case c.alarmWake <- struct{}{}:
		default:
		}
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
			if !a.t.After(now) {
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
