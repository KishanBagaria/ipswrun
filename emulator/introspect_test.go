package emulator

import (
	"testing"
)

func TestTaskThreadsAndIdentifierInfo(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.dispatchQOffset = 0xA0
		p.current.tsd = 0x1_2000_00e0

		// Add a second live thread and a dead thread; task_threads must return only live threads.
		worker := p.newThread()
		worker.tsd = 0x1_3000_00e0
		worker.state = waiting
		worker.kind = waitPort // non-waitCond sleep: THREAD_IDENTIFIER_INFO must still work

		exited := p.newThread()
		exited.state = dead

		rep := migTaskThreads(p, nil)
		if !rep.complex {
			t.Fatalf("task_threads reply not complex: %x", rep.body)
		}
		if count := le.Uint32(rep.body[28:]); count != 2 {
			t.Fatalf("task_threads count = %d, want 2", count)
		}
		if len(rep.memory) != 1 || len(rep.memory[0].data) != 8 {
			t.Fatalf("task_threads OOL memory = %+v, want 1 slice of 8 bytes", rep.memory)
		}
		n0 := le.Uint32(rep.memory[0].data[0:4])
		n1 := le.Uint32(rep.memory[0].data[4:8])
		if n0 != p.current.port || n1 != worker.port {
			t.Fatalf("task_threads names = [%#x, %#x], want [%#x, %#x]", n0, n1, p.current.port, worker.port)
		}

		// Query THREAD_IDENTIFIER_INFO (flavor 4) on both main and waiting worker thread.
		queryIdent := func(th *thread, room uint32) migReply {
			p.target = th
			body := make([]byte, 40)
			le.PutUint32(body[32:], 4) // THREAD_IDENTIFIER_INFO
			le.PutUint32(body[36:], room)
			return migThreadInfo(p, body)
		}
		if kr := le.Uint32(queryIdent(p.current, 5).body[8:]); kr != kernInvalidArg {
			t.Fatalf("THREAD_IDENTIFIER_INFO room=5 = %d, want KERN_INVALID_ARGUMENT (4)", kr)
		}
		for _, tc := range []struct {
			name string
			th   *thread
		}{
			{"main", p.current},
			{"worker", worker},
		} {
			r := queryIdent(tc.th, 6)
			if r.none || le.Uint32(r.body[8:]) != 0 {
				t.Fatalf("%s THREAD_IDENTIFIER_INFO failed: none=%v body=%x", tc.name, r.none, r.body)
			}
			if cnt := le.Uint32(r.body[12:]); cnt != 6 {
				t.Fatalf("%s count = %d, want 6", tc.name, cnt)
			}
			tid := le.Uint64(r.body[16:])
			handle := le.Uint64(r.body[24:])
			dq := le.Uint64(r.body[32:])
			if tid != 0x4242+uint64(tc.th.id) {
				t.Fatalf("%s thread_id = %#x, want %#x", tc.name, tid, 0x4242+uint64(tc.th.id))
			}
			if handle != tc.th.tsd {
				t.Fatalf("%s thread_handle = %#x, want %#x", tc.name, handle, tc.th.tsd)
			}
			if dq != tc.th.tsd+0xA0 {
				t.Fatalf("%s dispatch_qaddr = %#x, want %#x", tc.name, dq, tc.th.tsd+0xA0)
			}
		}
	})
}

func TestKernProcArgsAndTTYSessionFilters(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// Seed a tiny stackTop image for p so sysctlProcArgs can read it.
		p.argc = 2
		sample := []byte("/bin/test\x00\x00\x00\x00\x00\x00\x00arg0\x00arg1\x00\x00")
		p.started = stackTop - uint64(len(sample))
		p.write(p.started, sample)

		buf, ok := p.vmMap(0, pageSize, 0, 1, allocation{name: "sysctl-buf"})
		if !ok {
			t.Fatal("vmMap failed")
		}
		lenAddr := buf + 2048

		// KERN_PROCARGS (withArgc=false): size query, room=0 -> EINVAL, room=4 -> 4 zeros, full -> sample.
		p.write(lenAddr, le64(0))
		if r := p.sysctlProcArgs([]int32{int32(p.pid)}, 0, lenAddr, nil, false); r != 0 {
			t.Fatalf("KERN_PROCARGS size query = %d", r)
		}
		if got := p.u64(lenAddr); got != uint64(len(sample)) {
			t.Fatalf("KERN_PROCARGS size = %d, want %d", got, len(sample))
		}
		p.write(lenAddr, le64(0))
		if r := p.sysctlProcArgs([]int32{int32(p.pid)}, buf, lenAddr, nil, false); r != -eINVAL {
			t.Fatalf("KERN_PROCARGS room=0 = %d, want -EINVAL", r)
		}
		p.write(buf, []byte("ZZZZ"))
		p.write(lenAddr, le64(4))
		if r := p.sysctlProcArgs([]int32{int32(p.pid)}, buf, lenAddr, nil, false); r != 0 {
			t.Fatalf("KERN_PROCARGS room=4 = %d, want 0", r)
		}
		if got := p.read(buf, 4); string(got) != "\x00\x00\x00\x00" {
			t.Fatalf("KERN_PROCARGS room=4 bytes = %x, want zeros", got)
		}
		p.write(lenAddr, le64(512))
		if r := p.sysctlProcArgs([]int32{int32(p.pid)}, buf, lenAddr, nil, false); r != 0 {
			t.Fatalf("KERN_PROCARGS full = %d, want 0", r)
		}
		if got := string(p.read(buf, p.u64(lenAddr))); got != string(sample) {
			t.Fatalf("KERN_PROCARGS full = %q, want %q", got, string(sample))
		}

		// launchd (pid 1) procargs/procargs2: EINVAL for non-root, answered for root, pid 0 -> EINVAL.
		p.uid = 501
		p.write(lenAddr, le64(512))
		if r := p.sysctlProcArgs([]int32{launchdPID}, buf, lenAddr, nil, true); r != -eINVAL {
			t.Fatalf("KERN_PROCARGS2 launchd non-root = %d, want -EINVAL", r)
		}
		p.uid = 0
		if r := p.sysctlProcArgs([]int32{0}, buf, lenAddr, nil, true); r != -eINVAL {
			t.Fatalf("KERN_PROCARGS2 pid 0 root = %d, want -EINVAL", r)
		}
		// Size query for launchd (withArgc=true -> 4 + len(launchdProcArgsStack); false -> len).
		p.write(lenAddr, le64(0))
		if r := p.sysctlProcArgs([]int32{launchdPID}, 0, lenAddr, nil, true); r != 0 {
			t.Fatalf("KERN_PROCARGS2 launchd size query = %d", r)
		}
		want2 := append(le32(1), launchdProcArgsStack...)
		if got := p.u64(lenAddr); got != uint64(len(want2)) {
			t.Fatalf("KERN_PROCARGS2 launchd size = %d, want %d", got, len(want2))
		}
		// room <= 4 -> EINVAL for KERN_PROCARGS2.
		p.write(lenAddr, le64(4))
		if r := p.sysctlProcArgs([]int32{launchdPID}, buf, lenAddr, nil, true); r != -eINVAL {
			t.Fatalf("KERN_PROCARGS2 launchd room=4 = %d, want -EINVAL", r)
		}
		// Short buffer -> argc + zeros.
		p.write(buf, []byte("ZZZZZZZZ"))
		p.write(lenAddr, le64(8))
		if r := p.sysctlProcArgs([]int32{launchdPID}, buf, lenAddr, nil, true); r != 0 {
			t.Fatalf("KERN_PROCARGS2 launchd room=8 = %d, want 0", r)
		}
		if got := p.read(buf, 8); string(got) != "\x01\x00\x00\x00\x00\x00\x00\x00" {
			t.Fatalf("KERN_PROCARGS2 launchd room=8 bytes = %x, want argc=1 + zeros", got)
		}
		// Full read for launchd (KERN_PROCARGS2 and KERN_PROCARGS).
		p.write(lenAddr, le64(512))
		if r := p.sysctlProcArgs([]int32{launchdPID}, buf, lenAddr, nil, true); r != 0 {
			t.Fatalf("KERN_PROCARGS2 launchd full = %d, want 0", r)
		}
		if got := string(p.read(buf, p.u64(lenAddr))); got != string(want2) {
			t.Fatalf("KERN_PROCARGS2 launchd full = %q, want %q", got, string(want2))
		}
		p.write(lenAddr, le64(512))
		if r := p.sysctlProcArgs([]int32{launchdPID}, buf, lenAddr, nil, false); r != 0 {
			t.Fatalf("KERN_PROCARGS launchd full = %d, want 0", r)
		}
		if got := string(p.read(buf, p.u64(lenAddr))); got != string(launchdProcArgsStack) {
			t.Fatalf("KERN_PROCARGS launchd full = %q, want %q", got, string(launchdProcArgsStack))
		}
		p.uid = 501

		// KERN_PROC_SESSION (3) -> -ENOENT (matches macOS 27.2.1).
		p.write(lenAddr, le64(1024))
		if r := p.sysctlProcs([]int32{3, int32(p.pid)}, buf, lenAddr, nil); r != -eNOENT {
			t.Fatalf("KERN_PROC_SESSION = %d, want -ENOENT", r)
		}
		// KERN_PROC_TTY (4): short mib -> -EINVAL, NODEV (-1) -> 0 records.
		if r := p.sysctlProcs([]int32{procTTY}, buf, lenAddr, nil); r != -eINVAL {
			t.Fatalf("KERN_PROC_TTY short = %d, want -EINVAL", r)
		}
		p.write(lenAddr, le64(1024))
		if r := p.sysctlProcs([]int32{procTTY, -1}, buf, lenAddr, nil); r != 0 {
			t.Fatalf("KERN_PROC_TTY NODEV = %d, want 0", r)
		}
		if got := p.u64(lenAddr); got != 0 {
			t.Fatalf("KERN_PROC_TTY NODEV len = %d, want 0", got)
		}
	})
}
