package emulator

import (
	"testing"
	"time"
)

func TestProcessorTime(t *testing.T) {
	const ms = time.Millisecond
	start := time.Unix(100, 0)
	clock := &clock{stopped: start, boot: start.Add(-time.Minute)}
	m := &Machine{clock: clock}
	p := &Process{m: m, current: &thread{}}
	run := func() {
		p.usage.start(clock)
		m.dispatchCPU(0, p, p.current, p.usage.since)
	}
	stop := func() { m.releaseCPU(0, p.usage.stop(clock)) }
	run()
	clock.stopped = start.Add(16 * ms)
	p.usage.enter(clock, true)
	clock.stopped = start.Add(24 * ms)
	// Querying the CPU while a call is in progress must not change the next reading.
	for range 2 {
		if got := m.processorTimes(clock.now())[0]; got != (processorTime{16 * ms, 8 * ms, 0}) {
			t.Fatalf("in flight %+v", got)
		}
	}
	stop()
	run()
	clock.stopped = start.Add(30 * ms)
	p.current.state = waiting
	stop()
	clock.advanceTo(start.Add(141 * ms))
	p.current.state = runnable
	run()
	if got := p.usage.events.Switches; got != 2 {
		t.Fatalf("switches %d, want first dispatch and wakeup", got)
	}
	clock.stopped = start.Add(33 * ms)
	stop()
	want := processorTime{25 * ms, 8 * ms, 111 * ms}
	if got := m.processorTimes(clock.now())[0]; got != want {
		t.Fatalf("with idle warp %+v, want %+v", got, want)
	}
	next := &Process{m: m, current: &thread{}}
	m.dispatchCPU(0, next, next.current, clock.now())
	if next.usage.events.Switches != 1 || m.processorTimes(clock.now())[0] != want {
		t.Fatal("changing processes lost CPU time or the new task's switch")
	}
}

func TestHostCPULoad(t *testing.T) {
	const ms = time.Millisecond
	now := time.Unix(100, 0)
	m := &Machine{cpus: 2, clock: &clock{stopped: now, boot: now.Add(-3 * time.Second)}}
	m.initProcessors(now, []processorTime{
		{19 * ms, 8 * ms, 23 * ms}, {9 * ms, 18 * ms, 23 * ms},
	})
	p := &Process{m: m}
	req := append(make([]byte, 32), le32(3, 3)...)
	if r := migHostStatistics(p, req); le.Uint32(r.body[8:]) != kernFailure || m.loadCache.Window != 0 {
		t.Fatal("short request consumed a sample or succeeded")
	}
	le.PutUint32(req[36:], 4)
	if got := p.cpuLoad(); got != [4]uint32{1, 1, 4, 0} {
		t.Fatalf("per-CPU rounding: %v", got)
	}
	m.clock.stopped = now.Add(20 * ms)
	if got := migHostStatistics64(p, req); le.Uint32(got.body[24:]) != 8 {
		t.Fatal("second request missed live CPU time")
	}
	m.clock.stopped = now.Add(40 * ms)
	if got := migHostStatistics(p, req); le.Uint32(got.body[24:]) != 8 {
		t.Fatal("statistics calls didn't share their cached value")
	}
	platform := &Process{m: m, platform: true}
	if got := platform.cpuLoad(); got[2] != 12 {
		t.Fatalf("platform request did not bypass cache: %v", got)
	}
	m.clock.stopped = now.Add(time.Second)
	if got := p.cpuLoad(); got[2] != 204 {
		t.Fatalf("stale sample in the next window: %v", got)
	}
}

func TestSwitchCounters(t *testing.T) {
	p := &Process{m: &Machine{}, waits: 3}
	p.usage.events.Switches = 2
	p.usage.events.Signals = 1
	if u := p.used(); u.involuntary != 0 || u.signals != 1 || u.waits != 3 {
		t.Fatalf("sleep without switch: %+v", u)
	}
	p.usage.events.Switches = 1 << 32
	if got := le.Uint32(p.eventInfo()[28:]); got != 1<<31-1 {
		t.Fatalf("task events switch count %d", got)
	}
	var total used
	total.add(p.used())
	total.add(used{signals: 3, waits: 1, involuntary: 2})
	b := total.bytes()
	if le.Uint64(b[120:]) != 4 || le.Uint64(b[128:]) != 4 || le.Uint64(b[136:]) != 1<<31-2 {
		t.Fatalf("child signals or switches: %+v", total)
	}
}

func TestThreadLoad(t *testing.T) {
	boot := time.Unix(100, 0)
	m := &Machine{clock: &clock{boot: boot, stopped: boot.Add(5 * time.Second)}}
	p := &Process{m: m, current: &thread{}}
	p.usage.start(m.clock)
	m.dispatchCPU(0, p, p.current, p.usage.since)
	m.clock.stopped = m.clock.stopped.Add(125 * time.Millisecond)
	if got := m.threadShare(p.current); got != 375 {
		t.Fatalf("first complete scheduler tick: %d", got)
	}
	m.clock.stopped = m.clock.stopped.Add(125 * time.Millisecond)
	m.releaseCPU(0, p.usage.stop(m.clock))
	if got := m.threadShare(p.current); got != 609 {
		t.Fatalf("after a run spanning two ticks: %d", got)
	}
	m.clock.stopped = m.clock.stopped.Add(250 * time.Millisecond)
	if got := m.threadShare(p.current); got != 228 {
		t.Fatalf("after two idle ticks: %d", got)
	}
	m.clock.stopped = m.clock.stopped.Add(4 * time.Second)
	if got := m.threadShare(p.current); got != 0 {
		t.Fatalf("after 32 idle ticks: %d", got)
	}
}

func TestProcessorTimeInFlight(t *testing.T) {
	start := time.Unix(100, 0)
	m := &Machine{cpus: 2, clock: &clock{stopped: start, boot: start.Add(-time.Second)}}
	if !m.multiCore() {
		t.Skip("no multicore backend")
	}
	a, b := &thread{since: start}, &thread{since: start, inKernel: true}
	p := &Process{m: m, current: a, threads: []*thread{a, b}}
	m.dispatchCPU(0, p, a, start)
	m.dispatchCPU(1, p, b, start)
	m.clock.stopped = start.Add(25 * time.Millisecond)
	p.charge()
	if got := p.charged; got != [2]time.Duration{25 * time.Millisecond, 25 * time.Millisecond} {
		t.Fatalf("task time across two CPUs: %v", got)
	}
	m.clock.stopped = start.Add(41 * time.Millisecond)
	totals := m.processorTimes(m.clock.now())
	if totals[0] != (processorTime{User: 41 * time.Millisecond}) || totals[1] != (processorTime{System: 41 * time.Millisecond}) {
		t.Fatalf("per-CPU split after task sample: %+v", totals)
	}
}

func TestCPUTimerAccounting(t *testing.T) {
	const us = time.Microsecond
	m := &Machine{clock: &clock{stopped: time.Unix(100, 0)}}
	a, b := &thread{user: 50 * us}, &thread{system: 10 * us}
	p := &Process{m: m, current: a, threads: []*thread{a, b}}
	p.sigactions[sigProf] = sigAction{handler: codeAddr}
	p.sigactions[sigVTAlrm] = sigAction{handler: codeAddr}
	p.setCPUTimer(0, 12*us, 0)
	p.setCPUTimer(1, 10*us, 20*us)

	// A busy second thread is charged on its own return. Its system
	// time goes to the profiling timer only.
	a.user += 4 * us
	b.system += 8 * us
	p.cpuLook()
	if p.cpu.timers[0].left != 8*us || p.cpu.timers[1].left != 6*us || len(p.pending) != 0 {
		t.Fatalf("charged time from a different thread: %+v", p.cpu.timers)
	}
	p.current = b
	p.cpuLook()
	if p.cpu.timers[0].left != 8*us || p.cpu.timers[1].left != 20*us ||
		len(p.pending) != 1 || p.pending[0].sig != sigProf || p.pending[0].to != b {
		t.Fatalf("wrong timer or computing thread: %+v %+v", p.cpu.timers, p.pending)
	}
	p.current = a
	a.user += 8 * us
	p.cpuLook()
	if p.cpu.timers[0].left != 0 || p.cpu.timers[1].left != 12*us ||
		len(p.pending) != 2 || p.pending[1].sig != sigVTAlrm || p.pending[1].to != a {
		t.Fatalf("timers after reload: %+v %+v", p.cpu.timers, p.pending)
	}
}

func TestCPUTimerFractions(t *testing.T) {
	var th thread
	for i := range th.timerSeen {
		if d := th.timerDelta(i, ticksPerUS/2); d != 0 {
			t.Fatalf("timer %d charged half a microsecond", i)
		}
		if d := th.timerDelta(i, ticksPerUS); (d == time.Microsecond) != (i == 1) {
			t.Fatalf("timer %d charged %s over two half-microsecond calls", i, d)
		}
	}
}

func TestCPUTimerBlockedReturn(t *testing.T) {
	m := &Machine{clock: &clock{stopped: time.Unix(100, 0)}}
	a, b := &thread{}, &thread{}
	p := &Process{m: m, current: a, threads: []*thread{a, b}}
	p.sigactions[sigProf] = sigAction{handler: codeAddr}
	p.setCPUTimer(1, time.Microsecond, 0)
	a.system = 2 * time.Microsecond
	a.state, a.kind = waiting, waitPipe
	p.cpuLook()
	if a.state != waiting || a.answer != nil || len(p.pending) != 0 || p.cpu.timers[1].left != time.Microsecond {
		t.Fatal("profiling timer interrupted a call before it returned to user mode")
	}
	a.wake()
	p.cpuLook()
	if len(p.pending) != 1 || p.pending[0].sig != sigProf || p.pending[0].to != a {
		t.Fatalf("expired signal on wake: %+v", p.pending)
	}
}

func TestCPUTimerLongCharge(t *testing.T) {
	m := &Machine{clock: &clock{stopped: time.Unix(100, 0)}}
	a := &thread{}
	p := &Process{m: m, current: a, threads: []*thread{a}}
	p.sigactions[sigProf] = sigAction{handler: codeAddr}
	p.sigactions[sigXCPU] = sigAction{handler: codeAddr}
	p.setCPUTimer(1, time.Second, time.Second)
	p.limitCPU(2)
	a.system = 3500 * time.Millisecond
	p.cpuLook()
	if got := p.cpu.timers[1].left; got != 500*time.Millisecond || p.cpu.limited ||
		len(p.pending) != 2 || p.pending[0].sig != sigProf || p.pending[1].sig != sigXCPU {
		t.Fatalf("after a long trap: left %s, limit %s, signals %+v", got, p.cpu.limit, p.pending)
	}
	if d := a.timerDelta(0, durationTicks(3*time.Minute)); d != 3*time.Minute {
		t.Fatalf("long charge wrapped to %s", d)
	}
}
