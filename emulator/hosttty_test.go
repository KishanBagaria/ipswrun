package emulator

import (
	"bytes"
	"testing"
)

func TestTerminalFlushAndGetDisc(t *testing.T) {
	p := newProcess(t)
	p.m.pipes++
	term := &terminal{id: p.m.pipes, number: 0, clock: p.m.clock, firsts: 1}
	term.reset()
	p.m.terminals = []*terminal{term}

	master := &ttyFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, tty: term, first: true}
	slave := &ttyFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, tty: term, first: false}
	p.fds[3] = master
	p.fds[4] = slave

	argAddr := uint64(dataAddr)

	// Before the slave is opened, both TIOCFLUSH and TIOCGETD on the master return ENOTTY.
	p.write(argAddr, le32(0))
	if r := p.terminalIoctl(master, []uint64{3, ioctlFlush, argAddr}); r != -eNOTTY {
		t.Fatalf("master TIOCFLUSH before slave: got %d, want %d", r, -eNOTTY)
	}
	if r := p.terminalIoctl(master, []uint64{3, ioctlGetDisc, argAddr}); r != -eNOTTY {
		t.Fatalf("master TIOCGETD before slave: got %d, want %d", r, -eNOTTY)
	}

	// Open the slave and put it in non-canonical mode.
	term.was, term.seconds = true, 1
	term.local &^= termLines

	// TIOCGETD returns TTYDISC (0) on both slave and master.
	p.write(argAddr, le32(99))
	if r := p.terminalIoctl(slave, []uint64{4, ioctlGetDisc, argAddr}); r != 0 || p.u32(argAddr) != 0 {
		t.Fatalf("slave TIOCGETD: r=%d disc=%d, want 0/0", r, p.u32(argAddr))
	}
	p.write(argAddr, le32(99))
	if r := p.terminalIoctl(master, []uint64{3, ioctlGetDisc, argAddr}); r != 0 || p.u32(argAddr) != 0 {
		t.Fatalf("master TIOCGETD: r=%d disc=%d, want 0/0", r, p.u32(argAddr))
	}

	refill := func() {
		term.typed = []byte("abc")
		term.shown = []byte("xyz")
	}

	// FREAD (1) flushes input only.
	refill()
	p.write(argAddr, le32(1))
	if r := p.terminalIoctl(slave, []uint64{4, ioctlFlush, argAddr}); r != 0 {
		t.Fatalf("TIOCFLUSH FREAD: %d", r)
	}
	if len(term.typed) != 0 || !bytes.Equal(term.shown, []byte("xyz")) {
		t.Fatalf("TIOCFLUSH FREAD: typed=%q shown=%q", term.typed, term.shown)
	}

	// FWRITE (2) flushes output only.
	refill()
	p.write(argAddr, le32(2))
	if r := p.terminalIoctl(slave, []uint64{4, ioctlFlush, argAddr}); r != 0 {
		t.Fatalf("TIOCFLUSH FWRITE: %d", r)
	}
	if !bytes.Equal(term.typed, []byte("abc")) || len(term.shown) != 0 {
		t.Fatalf("TIOCFLUSH FWRITE: typed=%q shown=%q", term.typed, term.shown)
	}

	// 0 flushes both input and output.
	refill()
	p.write(argAddr, le32(0))
	if r := p.terminalIoctl(slave, []uint64{4, ioctlFlush, argAddr}); r != 0 {
		t.Fatalf("TIOCFLUSH 0: %d", r)
	}
	if len(term.typed) != 0 || len(term.shown) != 0 {
		t.Fatalf("TIOCFLUSH 0: typed=%q shown=%q", term.typed, term.shown)
	}

	// Extra bits (4) are ignored and flush neither queue.
	refill()
	p.write(argAddr, le32(4))
	if r := p.terminalIoctl(slave, []uint64{4, ioctlFlush, argAddr}); r != 0 {
		t.Fatalf("TIOCFLUSH 4: %d", r)
	}
	if !bytes.Equal(term.typed, []byte("abc")) || !bytes.Equal(term.shown, []byte("xyz")) {
		t.Fatalf("TIOCFLUSH 4: typed=%q shown=%q", term.typed, term.shown)
	}
}

func TestHostTTYFlushLargeWrite(t *testing.T) {
	p := newProcess(t)
	var out bytes.Buffer
	p.m.pipes++
	term := &terminal{id: p.m.pipes, number: 0, clock: p.m.clock, firsts: 1, seconds: 1, was: true}
	term.reset()
	p.m.terminals = []*terminal{term}
	p.m.hostTTY = &hostTTY{m: p.m, t: term, out: &out}

	slave := &ttyFD{refFD: refFD{fdBase: fdBase{flags: 2}, refs: 1}, tty: term}
	payload := bytes.Repeat([]byte("A"), 3000) // > outputMost (1024)
	if n := p.terminalWrite(slave, payload); n != int64(len(payload)) {
		t.Fatalf("terminalWrite large payload: got %d, want %d", n, len(payload))
	}
	if !bytes.Equal(out.Bytes(), payload) || len(term.shown) != 0 {
		t.Fatalf("hostTTY flush mismatch: out=%d bytes shown=%d bytes", out.Len(), len(term.shown))
	}
}
