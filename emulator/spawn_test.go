package emulator

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestHandOn(t *testing.T) {
	// What every process that comes of another has of it (tests/kernel/proc/inherit.c prints the same
	// natively): its limits and policies are its own copies, and a thread's policy stays behind.
	p := &Process{uid: 501, gid: 20, cmask: 0o27, cmaskSet: true, nice: 5,
		extraCSFlags: 0x703000,
		rlimits:      map[uint64][2]uint64{8: {200, 300}},                    // RLIMIT_NOFILE
		iopolicies:   map[[2]uint32]uint32{{0, 0}: 4, {1<<16 | 0x103, 0}: 2}} // the second a thread's
	to := &Process{}
	p.handOn(to, false)
	if to.uid != 501 || to.gid != 20 || to.cmask != 0o27 || !to.cmaskSet || to.nice != 5 || to.rlimits[8] != [2]uint64{200, 300} {
		t.Fatalf("handed on %+v", to)
	}
	if to.extraCSFlags != 0x1300 {
		t.Fatalf("extraCSFlags handed on = %#x, want 0x1300", to.extraCSFlags)
	}
	if len(to.iopolicies) != 1 || to.iopolicies[[2]uint32{0, 0}] != 4 {
		t.Fatalf("policies handed on: %v", to.iopolicies)
	}
	copied := &Process{}
	if p.handOn(copied, true); len(copied.iopolicies) != 2 {
		t.Fatalf("policies handed to a copy: %v", copied.iopolicies)
	}
	if copied.extraCSFlags != 0x703000 {
		t.Fatalf("extraCSFlags handed to a copy = %#x, want 0x703000", copied.extraCSFlags)
	}
	to.rlimits[8] = [2]uint64{1, 1}
	if p.rlimits[8] != [2]uint64{200, 300} {
		t.Fatal("a limit the child changed is the parent's too")
	}
}

func TestSessionsAndGroups(t *testing.T) {
	// As tests/kernel/proc/sessions.c prints natively: the first of a group stays in its session, a copy
	// of it may leave for its own, and a process is moved between the groups of its session by
	// itself or by its parent while it is still the program its parent was.
	m := &Machine{}
	first := &Process{m: m, pid: 10}
	copied := &Process{m: m, pid: 11, parent: first, pgroup: 10, session: 10}
	started := &Process{m: m, pid: 12, parent: first, pgroup: 10, session: 10, execed: true}
	leader := &Process{m: m, pid: 13, parent: first}
	m.procs = []*Process{first, copied, started, leader}
	step := func(what string, got, want int64) { // in order: each goes on from the last
		t.Helper()
		if got != want {
			t.Errorf("%s: %d, want %d", what, got, want)
		}
	}
	step("setsid of the first of a group", sysSetsid(first, nil), -ePERM)
	step("a copy into its own group, by its parent", sysSetpgid(first, []uint64{11, 11}), 0)
	step("a copy back into its parent's, by itself", sysSetpgid(copied, []uint64{0, 10}), 0)
	step("into a group there is not", sysSetpgid(first, []uint64{11, 99}), -ePERM)
	step("into one below zero", sysSetpgid(first, []uint64{11, ^uint64(4)}), -eINVAL) // -5
	step("of a started program", sysSetpgid(first, []uint64{12, 12}), -eACCES)
	step("of one that leads a session", sysSetpgid(first, []uint64{13, 10}), -ePERM)
	step("of no child of its own", sysSetpgid(copied, []uint64{12, 12}), -eSRCH)
	step("setsid of a copy", sysSetsid(copied, nil), 11)
	step("setsid again", sysSetsid(copied, nil), -ePERM)
	if copied.sessionOf() != 11 || copied.group() != 11 {
		t.Errorf("after setsid: session %d, group %d", copied.sessionOf(), copied.group())
	}
}

func TestNestedScriptReturnsENOEXEC(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		home := p.mounts[0].root.Name()
		inner := filepath.Join(home, "inner")
		outer := filepath.Join(home, "outer")
		if err := os.WriteFile(inner, []byte("#!/bin/echo ok\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outer, []byte("#!"+GuestHome+"/inner arg1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		_, _, _, errno := p.program(GuestHome+"/outer", []string{"outer"})
		if errno != -eNOEXEC {
			t.Fatalf("nested #! script errno = %d, want -ENOEXEC (%d)", errno, -eNOEXEC)
		}
		if len(p.missing) != 0 {
			t.Errorf("nested #! script recorded missing calls: %v", p.missing)
		}
	})
}

func TestPosixSpawnSetSIDAndVfork(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// Minimal valid 32-byte arm64 Mach-O header so p.program(p.path, ...) succeeds.
		p.exe = le32(0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0, 0)

		// Verify POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP(0) returns EPERM before spawning.
		const (
			descAddr uint64 = dataAddr
			attrAddr uint64 = dataAddr + 0x40
			pathAddr uint64 = dataAddr + 0x80
			argvAddr uint64 = dataAddr + 0xc0
			envAddr  uint64 = dataAddr + 0xe0
		)
		p.write(pathAddr, str(p.path))
		p.write(argvAddr, le64(pathAddr, 0))
		p.write(envAddr, le64(0))
		// desc = {attrSize, attrAddr, actionsSize, actionsAddr}
		p.write(descAddr, le64(16, attrAddr, 0, 0))
		// attr = {flags(u16), pad(u16), sigdefault(u32), sigmask(u32), pgroup(u32)}
		p.write(attrAddr, le32(spawnSetSID|spawnSetPgroup, 0, 0, 0))
		if got := sysPosixSpawn(p, []uint64{dataAddr + 0x100, pathAddr, descAddr, argvAddr, envAddr}); got != -ePERM {
			t.Errorf("posix_spawn(SETSID|SETPGROUP(0)) = %d, want -EPERM (%d)", got, -ePERM)
		}

		// Verify POSIX_SPAWN_SETSID alone queues a spawn without unimplemented stop.
		p.write(attrAddr, le32(spawnSetSID, 0, 0, 0))
		p.m.deferred = nil
		if got := sysPosixSpawn(p, []uint64{dataAddr + 0x100, pathAddr, descAddr, argvAddr, envAddr}); got != 0 {
			t.Errorf("posix_spawn(SETSID) = %d, want 0", got)
			return
		}
		if len(p.m.deferred) != 1 || p.current.state != waiting || p.current.kind != waitSpawn {
			t.Errorf("posix_spawn(SETSID) did not queue spawn: deferred=%d state=%v", len(p.m.deferred), p.current.state)
			return
		}
		p.m.deferred = nil
		p.current.state = runnable

		// Verify sysVfork suspends parent until child exits (or execs), with fork x0/x1 convention.
		if got := sysVfork(p, nil); got != 0 {
			t.Errorf("sysVfork = %d, want 0", got)
			return
		}
		if len(p.m.deferred) != 1 || p.current.state != waiting || p.current.kind != waitSpawn {
			t.Errorf("sysVfork did not suspend parent: deferred=%d state=%v", len(p.m.deferred), p.current.state)
			return
		}
		deferred := p.m.deferred[0]
		p.m.deferred = nil
		deferred()
		if len(p.m.procs) < 2 {
			t.Errorf("sysVfork did not create child process")
			return
		}
		child := p.m.procs[len(p.m.procs)-1]
		if child.parent != p || child.x(0) != uint64(p.pid) || child.x(1) != 1 {
			t.Errorf("vfork child regs: x0=%d x1=%d, want %d, 1", child.x(0), child.x(1), p.pid)
		}
		if p.current.state != waiting {
			t.Errorf("vfork parent resumed before child exited or execed")
		}
		// Child exits -> wakes parent with x0=child.pid, x1=0.
		p.m.childExited(child)
		if p.current.state != runnable || p.current.answer == nil || p.current.answer.x0 != uint64(child.pid) || p.x(1) != 0 {
			t.Errorf("after child exit: state=%v answer=%+v x1=%d", p.current.state, p.current.answer, p.x(1))
		}
		child.uc.close()
	})
}

func TestSpawnCredentialOrder(t *testing.T) {
	parent := &Process{uid: 501, gid: 20, groups: []uint32{80, 80}, listed: []uint32{20, 80, 80},
		others: &otherIDs{ruid: 502, svuid: 503, rgid: 21, svgid: 22}}
	var child Process
	parent.handOn(&child, false)
	child.execIDs(0, nil)
	if child.ids() != (otherIDs{502, 501, 21, 20}) || !slices.Equal(child.groupList(), parent.groupList()) {
		t.Fatalf("inherited IDs %+v groups %v", child.ids(), child.groupList())
	}
	child.execIDs(spawnResetIDs, &Owner{UID: 503, GID: 80})
	if child.ids() != (otherIDs{502, 503, 21, 80}) || !child.sugid || !slices.Equal(child.groupList(), []uint32{80}) {
		t.Fatalf("set-ID executable after reset: %+v groups %v", child.ids(), child.groupList())
	}
	if parent.uid != 501 || parent.gid != 20 || !slices.Equal(parent.groupList(), []uint32{20, 80, 80}) {
		t.Fatal("changed parent credentials")
	}
}

func TestSetIDStdio(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		out := p.fds[1]
		p.closeFD(0)
		p.closeFD(2)
		p.execIDs(0, nil)
		p.secureStdio()
		if p.fds[0] != nil || p.fds[2] != nil {
			t.Fatal("ordinary exec opened closed descriptors")
		}
		p.execIDs(0, &Owner{UID: p.uid + 1, GID: noID})
		p.secureStdio()
		if p.fds[1] != out {
			t.Fatal("replaced inherited stdout")
		}
		for n, want := range map[uint64]uint64{0: 0, 2: 1} {
			f := p.fds[n]
			if f == nil || f.base().path != "/dev/null" || f.accessMode() != want {
				t.Fatalf("descriptor %d: %#v", n, f)
			}
		}
		if got := p.result(t, "read", 0, dataAddr, 1); got != 0 {
			t.Errorf("stdin: %d", got)
		}
		if got := p.result(t, "write", 2, dataAddr, 1); got != 1 {
			t.Errorf("stderr: %d", got)
		}
	})
}

func TestInvalidGuestDirectory(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		m := p.m
		_, err := m.Spawn(Guest{Executable: p.exePath, Dir: "~/absent"})
		if err == nil || err.Error() != `chdir "/Users/emu/absent": guest errno 2` {
			t.Fatalf("starting in absent directory: %v", err)
		}
		if m.hasMain || len(m.procs) != 1 || m.procs[0] != p {
			t.Fatal("failed chdir left a guest running")
		}
	})
}
