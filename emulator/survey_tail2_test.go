package emulator

import (
	"testing"
)

func TestLocalSocketReuseAddr(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		getReuse := func(fd int64) (int64, uint32, uint32) {
			p.write(dataAddr, le32(0x12345678))
			p.write(dataAddr+8, le32(4))
			r := sysGetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, dataAddr, dataAddr + 8})
			return r, p.u32(dataAddr), p.u32(dataAddr + 8)
		}
		setReuse := func(fd int64, val uint32, optlen uint64) int64 {
			p.write(dataAddr+0x20, le32(val))
			p.write(dataAddr+0x24, le32(1))
			return sysSetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, dataAddr + 0x20, optlen})
		}

		for _, sockType := range []uint64{socketStream, socketDatagram} {
			fd := sysSocket(p, []uint64{domainLocal, sockType, 0})
			if fd < 0 {
				t.Fatalf("socket(AF_UNIX, %d) = %d", sockType, fd)
			}
			// Initial value is 0.
			if r, v, l := getReuse(fd); r != 0 || v != 0 || l != 4 {
				t.Errorf("type %d initial getsockopt = (%d, %#x, %d), want (0, 0, 4)", sockType, r, v, l)
			}
			// Set to 1 -> getsockopt returns SO_REUSEADDR (0x4).
			if r := setReuse(fd, 1, 4); r != 0 {
				t.Errorf("type %d setsockopt(1, 4) = %d, want 0", sockType, r)
			}
			if r, v, l := getReuse(fd); r != 0 || v != optionReuse || l != 4 {
				t.Errorf("type %d getsockopt after 1 = (%d, %#x, %d), want (0, 0x4, 4)", sockType, r, v, l)
			}
			// optlen=8 with low32=0, high32=1 clears SO_REUSEADDR (only first 4 bytes read).
			if r := setReuse(fd, 0, 8); r != 0 {
				t.Errorf("type %d setsockopt({0,1}, 8) = %d, want 0", sockType, r)
			}
			if r, v, _ := getReuse(fd); r != 0 || v != 0 {
				t.Errorf("type %d getsockopt after {0,1} len 8 = (%d, %#x), want (0, 0)", sockType, r, v)
			}
			// optlen < 4 -> EINVAL.
			for _, badLen := range []uint64{0, 1, 2, 3} {
				if r := setReuse(fd, 1, badLen); r != -eINVAL {
					t.Errorf("type %d setsockopt(len=%d) = %d, want -EINVAL", sockType, badLen, r)
				}
			}
			// NULL optval: nonzero len -> EFAULT, zero len -> EINVAL.
			if r := sysSetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, 0, 4}); r != -eFAULT {
				t.Errorf("type %d setsockopt(NULL, 4) = %d, want -EFAULT", sockType, r)
			}
			if r := sysSetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, 0, 2}); r != -eFAULT {
				t.Errorf("type %d setsockopt(NULL, 2) = %d, want -EFAULT", sockType, r)
			}
			if r := sysSetsockopt(p, []uint64{uint64(fd), levelSocket, optionReuse, 0, 0}); r != -eINVAL {
				t.Errorf("type %d setsockopt(NULL, 0) = %d, want -EINVAL", sockType, r)
			}
			// Unmapped non-NULL optval: len=2 -> EINVAL (optlen checked before copyin), len=4 -> EFAULT.
			if x0, carry, stopped := p.trap(number(t, "setsockopt"), uint64(fd), levelSocket, optionReuse, 0xdeadbeef, 2); stopped != "" || !carry || x0 != eINVAL {
				t.Errorf("type %d setsockopt(badptr, 2) = x0:%d carry:%v stopped:%q, want EINVAL", sockType, x0, carry, stopped)
			}
			if x0, carry, stopped := p.trap(number(t, "setsockopt"), uint64(fd), levelSocket, optionReuse, 0xdeadbeef, 4); stopped != "" || !carry || x0 != eFAULT {
				t.Errorf("type %d setsockopt(badptr, 4) = x0:%d carry:%v stopped:%q, want EFAULT", sockType, x0, carry, stopped)
			}
		}

		// Accepted AF_UNIX stream socket inherits SO_REUSEADDR from listener, and
		// binding a second socket to the same path still returns EADDRINUSE.
		srv := sysSocket(p, []uint64{domainLocal, socketStream, 0})
		if r := setReuse(srv, 1, 4); r != 0 {
			t.Fatalf("srv setsockopt(SO_REUSEADDR) = %d", r)
		}
		sa := make([]byte, 106)
		sa[0] = 106
		sa[1] = domainLocal
		sockPath := p.m.user.home + "/reuse.sock"
		copy(sa[2:], sockPath)
		p.write(dataAddr+0x100, sa)
		if r := sysBind(p, []uint64{uint64(srv), dataAddr + 0x100, 106}); r != 0 {
			t.Fatalf("srv bind = %d", r)
		}
		// Second bind with SO_REUSEADDR set still fails with EADDRINUSE.
		dup := sysSocket(p, []uint64{domainLocal, socketStream, 0})
		_ = setReuse(dup, 1, 4)
		if r := sysBind(p, []uint64{uint64(dup), dataAddr + 0x100, 106}); r != -eADDRINUSE {
			t.Errorf("second bind with SO_REUSEADDR = %d, want -EADDRINUSE (%d)", r, -eADDRINUSE)
		}
		if r := sysListen(p, []uint64{uint64(srv), 4}); r != 0 {
			t.Fatalf("srv listen = %d", r)
		}
		cli := sysSocket(p, []uint64{domainLocal, socketStream, 0})
		if r := sysConnect(p, []uint64{uint64(cli), dataAddr + 0x100, 106}); r != 0 {
			t.Fatalf("cli connect = %d", r)
		}
		acc := sysAccept(p, []uint64{uint64(srv), 0, 0})
		if acc < 0 {
			t.Fatalf("srv accept = %d", acc)
		}
		if r, v, _ := getReuse(acc); r != 0 || v != optionReuse {
			t.Errorf("accepted socket SO_REUSEADDR = (%d, %#x), want (0, 0x4)", r, v)
		}
		// Connected socketpair after SHUT_RDWR returns EINVAL.
		if r := sysSocketpair(p, []uint64{domainLocal, socketStream, 0, dataAddr + 0x200}); r != 0 {
			t.Fatalf("socketpair = %d", r)
		}
		sp0, sp1 := int64(p.u32(dataAddr+0x200)), int64(p.u32(dataAddr+0x204))
		if r := setReuse(sp0, 1, 4); r != 0 {
			t.Errorf("sp0 setsockopt = %d, want 0", r)
		}
		if _, v0, _ := getReuse(sp0); v0 != optionReuse {
			t.Errorf("sp0 getsockopt = %#x, want 0x4", v0)
		}
		if _, v1, _ := getReuse(sp1); v1 != 0 {
			t.Errorf("sp1 getsockopt = %#x, want 0", v1)
		}
		if r := sysShutdown(p, []uint64{uint64(sp0), 2}); r != 0 {
			t.Fatalf("shutdown(SHUT_RDWR) = %d", r)
		}
		if r := setReuse(sp0, 1, 4); r != -eINVAL {
			t.Errorf("sp0 setsockopt after SHUT_RDWR = %d, want -EINVAL", r)
		}
	})
}
