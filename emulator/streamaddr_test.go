package emulator

import "testing"

func TestStreamAddressTimeout(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		length, carry, _ := p.trap(number(t, "mmap"), 0, pageSize, 3, 0x1002, ^uint64(0), 0)
		if carry {
			t.Errorf("mmap: errno %d", length)
			return
		}
		op := &pipeOp{f: newSocketFD(&socket{proto: &tcp{}}, 2), done: 1, address: 1, length: length}
		p.write(length, le32(64))
		if r := p.tcpReceiveResult(op); r.carry || r.x0 != 1 || p.u32(length) != 0 {
			t.Errorf("timeout returned %+v with length %d", r, p.u32(length))
		}
		p.write(length, le32(64))
		if n, carry, _ := p.trap(number(t, "mprotect"), length, pageSize, 1); carry {
			t.Errorf("mprotect: errno %d", n)
			return
		}
		if r := p.tcpReceiveResult(op); !r.carry || r.x0 != eFAULT || p.u32(length) != 64 {
			t.Errorf("read-only length returned %+v with length %d", r, p.u32(length))
		}
		op.address = 0
		if r := p.tcpReceiveResult(op); r.carry || r.x0 != 1 || p.u32(length) != 64 {
			t.Errorf("null address returned %+v with length %d", r, p.u32(length))
		}
	})
}
