package emulator

import (
	"bytes"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Give the worker a real pipe at fd 0 without replacing the test runner's
// own stdin. It also owns the writer so data and EOF are distinct steps.
func TestHostStdinHangup(t *testing.T) {
	const worker = "IPSW_TEST_STDIN_HUP"
	mode := os.Getenv(worker)
	if mode == "" {
		for _, test := range []string{"empty", "data"} {
			t.Run(test, func(t *testing.T) {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				defer w.Close()
				cmd := exec.Command(os.Args[0], "-test.run=^TestHostStdinHangup$")
				cmd.Env = append(os.Environ(), worker+"="+test)
				cmd.Stdin = r
				cmd.ExtraFiles = []*os.File{w}
				var out bytes.Buffer
				cmd.Stdout, cmd.Stderr = &out, &out
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				w.Close()
				if err := cmd.Wait(); err != nil {
					t.Fatalf("%v: %s", err, out.String())
				}
			})
		}
		return
	}
	w := os.NewFile(3, "writer")
	defer w.Close()
	p := newProcess(t)
	giveStdin(t, p)
	onMain(func() {
		m := p.m
		defer m.hostClose()
		out, ok := p.alloc(pageSize, allocation{name: "poll"})
		if !ok {
			t.Error("poll buffer allocation failed")
			return
		}
		wait := func(events uint16, at uint64) *polling {
			return &polling{entries: le32(0, uint32(events)), fds: at}
		}
		hup := wait(pollHangup, out)
		if n, known := p.pollAll(hup); n != 0 || !known || hup.stdinFD != 0 {
			t.Error("empty pipe did not register")
			return
		}
		p.current.state, p.current.kind, p.current.polling = waiting, waitSelect, hup
		var reader *thread
		if mode == "data" {
			rd := wait(pollIn, out+8)
			p.pollAll(rd)
			reader = &thread{state: waiting, kind: waitSelect, polling: rd}
			p.threads = append(p.threads, reader)
		}
		if m.checkHostStdin() || !m.hostLive() {
			t.Error("stdin did not arm")
			return
		}
		if mode == "empty" {
			w.Close()
		} else if _, err := w.Write([]byte("abc")); err != nil {
			t.Error(err)
			return
		}
		if !m.hostWait(m.clock.now().Add(time.Second)) {
			t.Error("stdin event missing")
			return
		}
		if mode == "empty" {
			if p.current.polling != nil || p.u32(out+4)>>16 != pollHangup {
				t.Error("close did not deliver POLLHUP")
			}
			return
		}
		if reader.polling != nil || p.u32(out+12)>>16 != pollIn {
			t.Error("ordinary reader missed data")
		}
		if p.current.polling != hup || m.checkHostStdin() || m.stdinWaiterFD() >= 0 || m.hostLive() {
			t.Error("unread bytes kept the hangup poll runnable")
		}
		// Duplicate registrations belong to the last read filter.
		dup := wait(pollIn, out+16)
		dup.entries = append(dup.entries, le32(0, pollHangup)...)
		if n, _ := p.pollAll(dup); n != 0 || dup.stdinFD >= 0 {
			t.Error("duplicate read mask reactivated")
		}
		w.Close()
		m.streamChanged(0)
		if p.current.polling != hup || p.wakePoll(p.current) {
			t.Error("spent filter woke on later EOF")
			return
		}
		fresh := wait(pollHangup, out+32)
		if n, _ := p.pollAll(fresh); n != 1 || le.Uint16(fresh.entries[6:]) != pollHangup {
			t.Error("fresh poll missed EOF")
		}
		if got := hostFDInput(0, inputPipe).hostBytesAvailable(); got != 3 {
			t.Errorf("unread bytes = %d", got)
		}
		if r := p.finishPoll(p.current, 0); r.carry || p.u32(out+4)>>16 != 0 {
			t.Error("timeout reported an event")
		}
	})
}
