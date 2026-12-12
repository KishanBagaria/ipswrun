//go:build (darwin && arm64) || (linux && arm64)

package emulator

import (
	"testing"
	"time"
)

// Expire the real-time timer inside a syscall so the next serve queues
// SIGALRM after the syscall's signal check, without relying on host timing.
type expireAlarmFD struct{ fdBase }

func (*expireAlarmFD) write(p *Process, a []uint64) int64 {
	p.itimer.due = p.m.clock.now()
	return int64(a[2])
}

func TestMultiCoreSignalBeforeReentry(t *testing.T) {
	p := newMultiCoreProcess(t, 2)
	fd := p.newFD(&expireAlarmFD{})
	const tramp = codeAddr + 0x100
	p.sigactions[sigAlarm] = sigAction{handler: tramp, tramp: tramp}
	p.write(codeAddr, le32(
		0xD2800090, // mov x16, #4 (write)
		0xD4001001, // svc #0x80
		0xD2800020, // mov x0, #1 (resumed before taking SIGALRM)
		0xD2800030, // mov x16, #1 (exit)
		0xD4001001, // svc #0x80
	))
	p.write(tramp, le32(
		0xAA0203E0, // mov x0, x2 (signal number)
		0xD2800030, // mov x16, #1 (exit)
		0xD4001001, // svc #0x80
	))
	p.launch(p.current, codeAddr, dataAddr+0x3000, fd, dataAddr, 1)
	if err := p.m.Run(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	if !p.exited || p.exitCode != sigAlarm {
		t.Fatalf("exited=%v code=%d signal=%d, want the SIGALRM trampoline first", p.exited, p.exitCode, p.endSignal)
	}
}
