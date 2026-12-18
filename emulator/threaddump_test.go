package emulator

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// guestWithSymbols is a Mach-O executable of one __TEXT segment at 0x100000000 whose symbol
// table names two functions in it.
func guestWithSymbols() []byte {
	const size = 0x4000
	b := make([]byte, size)
	segment := append(le32(0x19, 72), []byte("__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")...)
	segment = append(segment, le64(0x100000000, size, 0, size)...)
	segment = append(segment, le32(5, 5, 0, 0)...)
	const symoff, stroff = 0x1000, 0x1100
	strtab := []byte("\x00_dump_main\x00_dump_worker\x00")
	symtab := le32(0x2, 24, symoff, 2, stroff, uint32(len(strtab)))
	copy(b, le32(0xFEEDFACF, cpuARM64, 0, 2, 2, uint32(len(segment)+len(symtab)), 0, 0))
	copy(b[32:], segment)
	copy(b[32+len(segment):], symtab)
	nlist := func(strx uint32, value uint64) []byte {
		return append(le32(strx, 0x010F), le64(value)...) // N_SECT|N_EXT, section 1
	}
	copy(b[symoff:], append(nlist(1, 0x100000100), nlist(12, 0x100000200)...))
	copy(b[stroff:], strtab)
	return b
}

func TestThreadDump(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		exe := guestWithSymbols()
		p.exe, p.textOff = exe, 0
		p.loadMachO(exe, "guest", 0)

		// Each thread is given a frame whose return address is in _dump_worker, and blocks in a
		// call of its own.
		frame := func(i int) uint64 {
			fp := dataAddr + 0xC00 + uint64(i)*16
			p.write(fp, le64(0, 0x100000210))
			return fp
		}
		const (
			sem    = 0x5503
			lock   = dataAddr + 0x400
			rcvBuf = dataAddr + 0x700
			evOut  = dataAddr + 0x800
		)
		recv := p.newReceive()
		kq := sysKqueue(p, nil)
		p.write(lock, le32(7))
		calls := []struct {
			want string
			call func()
		}{
			{"waiting for a semaphore (0x5503), in mach trap semaphore_wait", func() { p.trap(-36, sem) }},
			{fmt.Sprintf("waiting for a lock word (%#x), which holds 0x7", lock), func() { p.trap(number(t, "ulock_wait"), 1, lock, 7, 0) }},
			{"waiting for a Mach message", func() { p.trap(-31, rcvBuf, machRcvMsg, 0, 128, uint64(recv.name), 0) }},
			{"waiting for a deadline", func() { p.trap(number(t, "__semwait_signal"), 0, 0, 1, 0, 60, 0) }},
			{"waiting for an event of a kqueue", func() { p.trap(number(t, "kevent"), uint64(kq), 0, 0, evOut, 1, 0) }},
		}
		for i, c := range calls {
			th := p.current
			if i > 0 {
				th = p.newThread()
				p.launch(th, codeAddr, dataAddr+0x900)
				p.switchTo(th)
			}
			p.uc.setReg(regX29, frame(i))
			c.call()
			if th.state != waiting {
				t.Fatalf("thread %d did not wait (%s): state %d", th.id, c.want, th.state)
			}
		}
		last := p.newThread()
		p.launch(last, codeAddr, dataAddr+0x900)
		p.switchTo(last)

		// Asked for, the dump is written as the thread that runs next enters the kernel.
		var out bytes.Buffer
		SetDumpWriter(&out)
		defer SetDumpWriter(nil)
		unwatch := p.m.watchDumps()
		defer unwatch()
		AskThreadDumps()
		p.trap(number(t, "getpid"))
		dump := out.String()
		if p.m.dumpAsked.Load() || !strings.HasSuffix(dump, "ipswrun: end of thread dump\n") {
			t.Fatalf("no dump at the next system call:\n%s", dump)
		}
		for _, c := range calls {
			if !strings.Contains(dump, c.want) {
				t.Errorf("the dump does not say %q:\n%s", c.want, dump)
			}
		}
		for _, want := range []string{fmt.Sprintf("process %d %s", p.pid, GuestExe), "guest`_dump_worker+0x10", "in mach trap mach_msg", "in kevent", "in ulock_wait"} {
			if !strings.Contains(dump, want) {
				t.Errorf("the dump does not say %q:\n%s", want, dump)
			}
		}
		out.Reset()
		p.trap(number(t, "getpid"))
		if out.Len() != 0 {
			t.Errorf("a second dump without being asked:\n%s", out.String())
		}
	})
}
