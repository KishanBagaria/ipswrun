package emulator

import (
	"testing"
)

func TestQuarantine180(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const macSys = 381
		base, ok := p.alloc(0x4000, allocation{name: "q180-test"})
		if !ok {
			t.Fatal("alloc failed")
		}
		qPol := base
		argAddr := base + 0x100
		pidOut := base + 0x200
		uniqOut := base + 0x208
		lenAddr := base + 0x210
		pathBuf := base + 0x300
		p.write(qPol, str("Quarantine"))

		// Give p distinct unique and version to ensure Quarantine 180 writes proc_uniqueid (not pidversion).
		p.unique = 12345
		p.version = 67890
		p.path = "/usr/bin/sample"
		p.responsible = responsibleToken{uid: p.uid, gid: p.gid, pid: p.pid, version: p.version, unique: p.unique}

		call180 := func(pid, outPid, outUniq, inoutLen, outPath uint64) (uint64, bool) {
			p.write(argAddr, le64(pid, outPid, outUniq, inoutLen, outPath))
			x0, carry, _ := p.trap(macSys, qPol, 180, argAddr)
			return x0, carry
		}

		// NULL arg -> EFAULT
		if x0, carry, _ := p.trap(macSys, qPol, 180, 0); !carry || x0 != eFAULT {
			t.Fatalf("Q180 NULL arg = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		// High-bit / negative pid -> ESRCH
		if x0, carry := call180(1<<32|uint64(p.pid), pidOut, uniqOut, 0, 0); !carry || x0 != eSRCH {
			t.Fatalf("Q180 high-bit pid = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		if x0, carry := call180(^uint64(0), pidOut, uniqOut, 0, 0); !carry || x0 != eSRCH {
			t.Fatalf("Q180 pid -1 = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// Self with path: verifies proc_uniqueid (12345) rather than pidversion (67890).
		p.write(lenAddr, le64(256))
		if x0, carry := call180(uint64(p.pid), pidOut, uniqOut, lenAddr, pathBuf); carry || x0 != 0 {
			t.Fatalf("Q180 self = carry:%v x0:%d, want 0", carry, x0)
		}
		if got := p.u64(pidOut); got != uint64(p.pid) {
			t.Errorf("Q180 self pid = %d, want %d", got, p.pid)
		}
		if got := p.u64(uniqOut); got != 12345 {
			t.Errorf("Q180 self unique = %d, want 12345", got)
		}
		if got := p.u64(lenAddr); got != uint64(len(p.path)+1) {
			t.Errorf("Q180 self pathLen = %d, want %d", got, len(p.path)+1)
		}
		if got := p.cstr(pathBuf); got != p.path {
			t.Errorf("Q180 self path = %q, want %q", got, p.path)
		}

		// Too-small path buffer -> ENAMETOOLONG and *inoutPathLen unchanged.
		p.write(lenAddr, le64(4))
		if x0, carry := call180(uint64(p.pid), pidOut, uniqOut, lenAddr, pathBuf); !carry || x0 != eNAMETOOLONG {
			t.Fatalf("Q180 short path = carry:%v x0:%d, want ENAMETOOLONG", carry, x0)
		}
		if got := p.u64(lenAddr); got != 4 {
			t.Errorf("Q180 short path mutated len = %d, want 4", got)
		}

		// Non-root querying pid 0 and launchd (pid 1) -> EPERM.
		p.uid = 501
		if x0, carry := call180(0, pidOut, uniqOut, 0, 0); !carry || x0 != ePERM {
			t.Fatalf("Q180 non-root pid 0 = carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry := call180(launchdPID, pidOut, uniqOut, 0, 0); !carry || x0 != ePERM {
			t.Fatalf("Q180 non-root launchd = carry:%v x0:%d, want EPERM", carry, x0)
		}

		// Root querying pid 0 -> ENOMEM (kernproc has no executable vnode).
		p.uid = 0
		if x0, carry := call180(0, pidOut, uniqOut, 0, 0); !carry || x0 != eNOMEM {
			t.Fatalf("Q180 root pid 0 = carry:%v x0:%d, want ENOMEM", carry, x0)
		}
		// Root querying launchd (pid 1) -> pid=1, unique=1, path="/sbin/launchd".
		p.write(lenAddr, le64(256))
		if x0, carry := call180(launchdPID, pidOut, uniqOut, lenAddr, pathBuf); carry || x0 != 0 {
			t.Fatalf("Q180 root launchd = carry:%v x0:%d, want 0", carry, x0)
		}
		if got := p.u64(pidOut); got != launchdPID {
			t.Errorf("Q180 root launchd pid = %d, want %d", got, launchdPID)
		}
		if got := p.u64(uniqOut); got != launchdLineage.unique {
			t.Errorf("Q180 root launchd unique = %d, want %d", got, launchdLineage.unique)
		}
		if got := p.cstr(pathBuf); got != "/sbin/launchd" {
			t.Errorf("Q180 root launchd path = %q, want /sbin/launchd", got)
		}
		if got := p.u64(lenAddr); got != uint64(len("/sbin/launchd")+1) {
			t.Errorf("Q180 root launchd pathLen = %d, want %d", got, len("/sbin/launchd")+1)
		}
		p.uid = 501
	})
}
