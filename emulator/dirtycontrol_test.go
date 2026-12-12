package emulator

import (
	"testing"
	"time"
)

func TestDirtyTimeOverlappingAssertions(t *testing.T) {
	c := &clock{stopped: time.Now()}
	c.boot = c.stopped.Add(-time.Second)
	m := &Machine{clock: c}
	parent := &Process{m: m, pid: 100, uid: 501}
	child := &Process{m: m, pid: 101, uid: 501, ppid: parent.pid}
	m.procs = []*Process{parent, child}
	check := func(caller *Process, flavor, arg uint64, want int64) {
		t.Helper()
		if got := caller.procDirtyControl(child.pid, flavor, arg); got != want {
			t.Fatalf("caller %d flavor %d arg %d got %d want %d", caller.pid, flavor, arg, got, want)
		}
	}
	check(parent, 1, 1, 0)
	check(parent, 2, 1, 0)
	check(parent, 3, 0, 1)
	c.warped += time.Second
	check(child, 2, 1, 0)
	c.warped += time.Second
	check(parent, 2, 0, 0)
	check(child, 3, 0, 5)
	c.warped += time.Second
	check(child, 2, 0, 0)
	c.warped += time.Second
	child.settleDirtyTime(c.ticks())
	if child.footprint.DirtyTime != uint64(3*time.Second) || child.footprint.DirtyStart != 0 || len(m.deferred) != 0 {
		t.Fatalf("dirty time %d start %d deferred %d", child.footprint.DirtyTime, child.footprint.DirtyStart, len(m.deferred))
	}
}

func TestDirtyControlPermissions(t *testing.T) {
	p := &Process{pid: 101, uid: 501, m: &Machine{}}
	q := &Process{pid: 102, uid: 502, ppid: 100}
	p.m.procs = []*Process{p, q}
	for _, flavor := range []uint64{1, 2, 4} {
		if got := p.procDirtyControl(q.pid, flavor, 1); got != -ePERM {
			t.Errorf("flavor %d got %d", flavor, got)
		}
	}
	if got := p.procTerminate(q.pid); got != -ePERM {
		t.Errorf("terminate got %d", got)
	}
	q.setIDs(502, 20, otherIDs{ruid: 503, svuid: 501, rgid: 20, svgid: 20})
	if !p.mayTerminate(q) {
		t.Error("saved ID match denied")
	}
	p.setIDs(504, 20, otherIDs{ruid: 503, svuid: 505, rgid: 20, svgid: 20})
	if !p.mayTerminate(q) {
		t.Error("real ID match denied")
	}
}
