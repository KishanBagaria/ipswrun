package emulator

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// slowFile is a file of the build that the host has to fetch: every read takes a while.
type slowFile struct {
	delay time.Duration
	reads int
}

func (f *slowFile) Size() int64 { return 1 << 20 }

func (f *slowFile) Pread(off, n int64) ([]byte, error) {
	f.reads++
	time.Sleep(f.delay)
	data := make([]byte, n)
	data[0] = 0x5A
	return data, nil
}

// mapSlow gives a process a mapping of a slow file, no page of which has been touched.
func mapSlow(t *testing.T, p *Process, f *slowFile) uint64 {
	addr, ok := p.alloc(blockSize, allocation{kind: fileRegion, file: f, name: "slow"})
	if !ok {
		t.Fatal("no room for a mapping")
	}
	return addr
}

// The clock does not move while the host is away, and nothing that is due by it comes due.
func TestClockStandsStillWhileAway(t *testing.T) {
	const gone, soon = 400 * time.Millisecond, 100 * time.Millisecond
	c := &clock{boot: time.Now()} // newClock asks the host its uptime, which on a Mac needs the library loaded
	var rings atomic.Int32
	now, ticks := c.now(), c.ticks()
	between := c.now().Sub(now) // the two are not read at one instant: the tick is this much later at most
	off := c.alarm(now.Add(soon), func() { rings.Add(1) })
	started := time.Now()
	during, _ := away(c, func() (time.Duration, error) {
		time.Sleep(gone)
		return c.now().Sub(now), nil
	})
	if during >= soon {
		t.Errorf("the clock moved %v while the host was away", during)
	}
	if rings.Load() != 0 {
		t.Errorf("an alarm %v away rang while the host was away", soon)
	}
	if passed := c.now().Sub(now); passed >= gone/2 {
		t.Errorf("%v passed on the clock over %v the host was away", passed, gone)
	}
	if passed := tickDuration(int64(c.ticks() - ticks)); passed >= gone/2 {
		t.Errorf("%v of Mach time passed over %v the host was away", passed, gone)
	}
	// And it goes on from where it was: the alarm rings when the rest of its time has passed.
	for rings.Load() == 0 && time.Since(started) < 5*time.Second {
		time.Sleep(time.Millisecond)
	}
	if !off() || time.Since(started) < gone+soon/2 {
		t.Errorf("the alarm rang %d times, %v after it was set", rings.Load(), time.Since(started))
	}
	if late := c.tickTime(ticks).Sub(now); late < -time.Microsecond || late > between+time.Microsecond {
		t.Errorf("the time of a tick is %v off after the host was away", late)
	}
}

// A page that takes the host a while to fetch takes the guests no time: not on the clocks they
// time by, and not from a wait that another thread is in. It is on the time of day, which is the
// host's to the second.
func TestFetchTakesNoGuestTime(t *testing.T) {
	p := newProcess(t)
	onMain(func() { // not the test's goroutine: what cannot go on returns, and does not call Fatalf
		const sem, out = 0x5503, dataAddr + 0x400
		const delay, patience = 500 * time.Millisecond, 200 * time.Millisecond
		slow := &slowFile{delay: delay}
		addr := mapSlow(t, p, slow)
		clocks := func() (wall time.Time, ticks, absolute uint64, monotonic time.Duration) {
			p.trap(number(t, "gettimeofday"), out, 0, out+16)
			ticks, _, _ = p.trap(-3) // mach_absolute_time
			wall = time.Unix(int64(p.u64(out)), int64(p.u64(out+8))*1000)
			// libc's CLOCK_MONOTONIC: the time of day less the commpage's boot time.
			return wall, p.u64(out + 16), ticks, time.Duration(wall.UnixMicro()-int64(p.u64(commPageBoottime))) * time.Microsecond
		}

		// The main thread waits for a semaphore, for less time than the fetch will take.
		main, other := p.current, p.newThread()
		p.launch(other, codeAddr+0x100, dataAddr+0x800, 0, 0)
		p.trap(-38, sem, 0, uint64(patience)) // semaphore_timedwait
		if main.state != waiting {
			t.Errorf("semaphore_timedwait on an empty semaphore: state %d", main.state)
			return
		}
		p.scheduleFrom(codeAddr + 4)
		if p.current != other {
			t.Errorf("thread %d has the turn, not the new one", p.current.id)
			return
		}

		// The other touches the page, as a system call given its address does.
		wall, ticks, absolute, monotonic := clocks()
		started := time.Now()
		if got := p.read(addr, 1); got[0] != 0x5A || slow.reads != 1 || time.Since(started) < delay {
			t.Errorf("read %#x after %d reads and %v", got[0], slow.reads, time.Since(started))
			return
		}
		wallAfter, ticksAfter, absoluteAfter, monotonicAfter := clocks()
		still := func(what string, passed time.Duration) {
			if passed < 0 || passed >= delay/2 {
				t.Errorf("%v passed by %s over a fetch of %v", passed, what, delay)
			}
		}
		still("gettimeofday's Mach time", tickDuration(int64(ticksAfter-ticks)))
		still("mach_absolute_time", tickDuration(int64(absoluteAfter-absolute)))
		continuous, _, _ := p.trap(-4) // mach_continuous_time
		still("mach_continuous_time", tickDuration(int64(continuous-absolute)))
		still("CLOCK_MONOTONIC", monotonicAfter-monotonic)
		// The time of day is the host's, to the second, and kern.boottime moves on with it in
		// whole seconds.
		if behind := time.Since(wallAfter); wallAfter.Before(wall) || behind < 0 || behind > time.Second+delay/2 {
			t.Errorf("gettimeofday is %v behind the host's time after a fetch of %v", behind, delay)
		}
		if moved := p.m.clock.bootTime().Sub(p.m.clock.reportedBoot()); moved%time.Second != 0 || moved > 2*delay {
			t.Errorf("kern.boottime moved %v over a fetch of %v", moved, delay)
		}

		// The wait is not over: its time has passed for the host only.
		p.scheduleFrom(codeAddr + 0x100)
		if main.state != waiting || p.current != other {
			t.Errorf("after a fetch of %v, a wait of %v: state %d, thread %d has the turn", delay, patience, main.state, p.current.id)
			return
		}
		// It ends when what it waits for comes, or when its own time has passed.
		p.trap(-33, sem) // semaphore_signal
		if main.state != runnable {
			t.Errorf("after the signal: state %d", main.state)
		}
		p.end(other)
		p.scheduleFrom(0)
		if p.current != main || p.x(0) != 0 {
			t.Errorf("the wait ended with %d on thread %d", p.x(0), p.current.id)
		}
		p.trap(-38, sem, 0, uint64(30*time.Millisecond))
		p.scheduleFrom(codeAddr + 4)
		if p.x(0) != kernTimedOut {
			t.Errorf("a wait nothing ends: x0 %d", p.x(0))
		}
	})
}

// The run's timeout, and the time the others have once the guest has exited, are time the
// guests had: code that touches a page the host is slow to fetch, and then never stops, is
// stopped that long after the fetch.
func TestFetchTakesNoneOfTheTimeout(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const delay, limit = 600 * time.Millisecond, 250 * time.Millisecond
		q, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		// spin runs ldr x0, [x1]; b . in a process, with x1 on a slow page, until it is stopped:
		// after the fetch and then the time it had, of which only the second was the guests'.
		spin := func(what string, in *Process) (went bool, err error) {
			slow := &slowFile{delay: delay}
			in.write(codeAddr, le32(0xF9400020, 0x14000000))
			in.setX(1, mapSlow(t, in, slow))
			in.current.pc, in.m.running = codeAddr, in
			started, clock := time.Now(), in.m.clock.now()
			defer func() {
				took, guest := time.Since(started), in.m.clock.now().Sub(clock)
				if slow.reads != 1 || in.x(0)&0xFF != 0x5A {
					t.Errorf("%s: the page was read %d times, and x0 is %#x", what, slow.reads, in.x(0))
				}
				if took < delay+limit*4/5 || guest < limit*4/5 || guest > took-delay*4/5 {
					t.Errorf("%s: stopped after %v, %v of it the guests', with a fetch of %v and %v to run", what, took, guest, delay, limit)
				}
			}()
			defer guard(&err)
			for in.step() { // a process is run so many instructions at a time while another could use its turn
			}
			return false, nil
		}

		p.m.deadline = p.m.clock.now().Add(limit)
		var stopped *StopError
		if _, err := spin("the timeout", q); !errors.As(err, &stopped) || stopped.Kind != StopTimeout {
			t.Errorf("the run's deadline stopped it with %v", err)
		}

		// The engine of a process that timed out is not started again: the other one spins.
		p.m.deadline = p.m.clock.now().Add(time.Minute)
		q.exited = true
		p.m.procs[0], p.m.procs[1] = q, p // the guest the run is for has exited, and p is what is left
		p.m.settling = p.m.clock.now().Add(limit)
		went, err := spin("the settling time", p)
		p.m.procs[0], p.m.procs[1] = p, q
		if went || err != nil {
			t.Errorf("the end of the settling time: step %v, stopped with %v", went, err)
		}
	})
}

func TestBridgeTime(t *testing.T) {
	for _, c := range []struct {
		b           bridgeTime
		local, want uint64
	}{
		{bridgeTime{}, 123, 0},
		{bridgeTime{1, 5, 15}, 1<<54 + 1, 1<<54 + 11},
		{bridgeTime{1.5, 20, 100}, 17, 96},
		{bridgeTime{2, 20, 100}, 24, 108},
		{bridgeTime{1, 0, 1<<63 - 1}, 1, 0},
		{bridgeTime{1, 1, 1 << 63}, 0, 0},
	} {
		if got := c.b.convert(c.local); got != c.want {
			t.Errorf("%+v at %d = %d, want %d", c.b, c.local, got, c.want)
		}
	}
}

// What the host was away moves the time of day and kern.boottime on together, in whole
// seconds: their difference, libc's CLOCK_MONOTONIC, is the machine's time since boot.
func TestWallStepsWithBoottime(t *testing.T) {
	c := &clock{boot: time.Now().Add(-time.Hour)}
	for _, lost := range []time.Duration{0, 400 * time.Millisecond, 1300 * time.Millisecond, 5 * time.Second} {
		c.mu.Lock()
		c.lost = lost
		c.mu.Unlock()
		wall, boot, ticks := c.wallBootTicks()
		if since := wall.Sub(boot); (since - tickDuration(int64(ticks)) - c.boot.Sub(c.reportedBoot())).Abs() > time.Microsecond {
			t.Errorf("lost %v: the time of day less kern.boottime is %v, Mach time %v", lost, since, tickDuration(int64(ticks)))
		}
		if behind := time.Since(wall); behind < 0 || behind >= time.Second+10*time.Millisecond {
			t.Errorf("lost %v: the time of day is %v behind the host's", lost, behind)
		}
		if moved := boot.Sub(c.reportedBoot()); moved != lost.Truncate(time.Second) {
			t.Errorf("lost %v: kern.boottime moved %v", lost, moved)
		}
	}
}

// A fetch made within another, or beside it, stands the clock still once, from the first's
// start to the last's end: the machine's time never goes back, and goes on after.
func TestAwayNested(t *testing.T) {
	c := newClock()
	before := c.now()
	away(c, func() (struct{}, error) {
		away(c, func() (struct{}, error) { time.Sleep(20 * time.Millisecond); return struct{}{}, nil })
		time.Sleep(20 * time.Millisecond)
		return struct{}{}, nil
	})
	after := c.now()
	if after.Before(before) || after.Sub(before) > 10*time.Millisecond {
		t.Fatalf("the clock moved %v across nested fetches, want it to stand", after.Sub(before))
	}
	time.Sleep(20 * time.Millisecond)
	if moved := c.now().Sub(after); moved < 10*time.Millisecond {
		t.Fatalf("the clock moved %v after the fetches, want it to go on", moved)
	}
}
