package emulator

import (
	"bytes"
	"testing"
	"time"
)

func TestNetagentTrigger(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const addr, body, buf = dataAddr, dataAddr + 256, dataAddr + 512
		p.write(addr, append([]byte{32, domainSystem, 2, 0}, le32(agentsID, 0, 0, 0, 0, 0, 0)...))
		p.lineage.uuid = [16]byte{42}
		q, err := p.m.newProcess(p.exePath, p.exe, GuestExe)
		if err != nil {
			t.Fatal(err)
		}
		q.lineage.uuid = [16]byte{99}
		name := [16]byte{1, 2, 3}
		p.write(body, make([]byte, agentHeader))
		p.write(body, name[:])
		q.write(body, name[:])
		check := func(want int64, call string, args ...uint64) {
			t.Helper()
			if got := p.result(t, call, args...); got != want {
				t.Fatalf("%s = %d, want %d", call, got, want)
			}
		}
		for _, many := range []bool{false, true} {
			p.uid = 0
			fd := uint64(p.result(t, "socket", domainSystem, socketDatagram, protocolControl))
			check(0, "connect", fd, addr, 32)
			if many {
				check(0, "setsockopt", fd, protocolControl, 28, 0, 0)
			}
			p.write(body+208, le32(agentActive))
			check(0, "setsockopt", fd, protocolControl, 1, body, agentHeader)
			check(-eNOTSUP, "netagent_trigger", body, 16)
			p.write(body+208, le32(agentActive|agentUserActivated))
			check(0, "setsockopt", fd, protocolControl, 3, body, agentHeader)
			check(0, "netagent_trigger", body, 16)
			check(-eAGAIN, "recvfrom", fd, buf, 64, messageDontWait, 0, 0)
			p.write(body+208, le32(agentUserActivated))
			check(0, "setsockopt", fd, protocolControl, 3, body, agentHeader)
			p.uid = 501
			want := make([]byte, 40)
			want[0] = 5
			if many {
				want = make([]byte, 56)
				want[0] = 5
				copy(want[12:], name[:])
			}
			tail := want[len(want)-28:]
			tail[0], tail[4], tail[12] = 24, 1, 42
			le.PutUint32(tail[8:], p.pid)
			c := p.m.agentSessions[0]
			c.holds = uint32(2 * len(want))
			check(0, "netagent_trigger", body, 16)
			check(0, "netagent_trigger", body, 16)
			check(-eNOBUFS, "netagent_trigger", body, 16)
			check(int64(len(want)), "read", fd, buf, 64)
			if got := p.read(buf, uint64(len(want))); !bytes.Equal(got, want) {
				t.Fatalf("trigger = %x, want %x", got, want)
			}
			p.write(buf, le64(1, 123))
			check(0, "setsockopt", fd, levelSocket, optionReceiveTime, buf, 16)
			var e snapEncoder
			d := snapDecoder{sockets: map[uint32]*socket{1: {}}}
			session := d.decodeKernControl(e.encodeKernControl(c))
			d.decodeSocket(&snapSocket{ID: 1, ProtoKind: "kernControl", Control: e.encodeKernControl(c)})
			if session != d.sockets[1].proto || session.agentSocket != d.sockets[1] || session.waiting() != len(want) {
				t.Fatal("restored agent and control socket lost their shared queue")
			}
			if len(session.agents) != 1 || session.agents[0].name() != name ||
				session.receiveTime != time.Second+123*time.Microsecond || !bytes.Equal(session.answers[0], want) {
				t.Fatal("restored session lost agent, timeout or trigger data")
			}
			check(int64(len(want)), "read", fd, buf, 64)
			p.write(buf, make([]byte, 64))
			check(0, "read", fd, buf, 64)
			if p.current.state != waiting || p.current.pipeOp == nil {
				t.Fatal("read did not wait on the empty agent queue")
			}
			if p.current.deadline.IsZero() || p.current.expired == nil {
				t.Fatal("receive timeout did not set a deadline")
			}
			le.PutUint32(tail[8:], q.pid)
			tail[12] = 99
			if r := q.result(t, "netagent_trigger", body, 16); r != 0 {
				t.Fatalf("trigger while waiting: %d", r)
			}
			if p.current.state == waiting || p.current.answer == nil || p.current.answer.x0 != uint64(len(want)) ||
				!bytes.Equal(p.read(buf, uint64(len(want))), want) {
				t.Fatal("trigger did not deliver a message to the waiting reader")
			}
			p.current.answer = nil
			check(0, "read", fd, buf, 64)
			if r := p.current.expired(); !r.carry || r.x0 != eAGAIN || p.current.pipeOp != nil {
				t.Fatal("timed-out receive did not release the reader with EAGAIN")
			}
			p.current.wake()
			check(0, "read", fd, buf, 64)
			if many {
				if r := c.shutdown(p, c.agentSocket, []uint64{fd, 0}); r != 0 {
					t.Fatalf("read shutdown: %d", r)
				}
				if r := p.current.answer; p.current.state == waiting || r == nil || r.carry || r.x0 != 0 {
					t.Fatal("shutdown did not wake the reader with EOF")
				}
				p.current.answer = nil
				check(0, "read", fd, buf, 64)
				check(-eNOBUFS, "netagent_trigger", body, 16)
				check(0, "close", fd)
			} else {
				p.closeFD(fd)
				if r := p.current.answer; p.current.state == waiting || r == nil || !r.carry || r.x0 != eBADF {
					t.Fatal("close did not wake the reader with EBADF")
				}
				p.current.answer = nil
			}
			check(-eNOENT, "netagent_trigger", body, 16)
		}
	})
}

func TestTransferGuideline(t *testing.T) {
	for _, tc := range []struct {
		size           uint64
		flags          uint32
		dual           bool
		xflags, eflags uint64
		want           int64
	}{
		{5 << 20, 1, false, 0, 0, 1},
		{5 << 20, 4, true, 0, 0, 1},
		{0, 0, false, 0x20, 0, 1},
		{0, 2, false, 0x20, 0, 0},
		{0, 2, false, 0x10, 0, 1},
		{0, 0, false, 0x200, 0x4000, 0},
		{0, 0, true, 0, 0x4000, 1},
		{1 << 30, 1, true, 0x200, 0x4000, 0},
		{0, 0, true, 0x8000, 0, 1},
		{1 << 30, 4, true, 0x200, 0, 0},
		{0, 7, true, 0x10, 0x4000, 1},
	} {
		if got := transferGuideline(tc.size, tc.flags, tc.dual, tc.xflags, tc.eflags); got != tc.want {
			t.Errorf("%+v: got %d", tc, got)
		}
	}
}
