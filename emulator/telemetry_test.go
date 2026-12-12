package emulator

import (
	"strings"
	"testing"
)

func TestTelemetryVoucherLifetime(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		name := p.kernelRight(kernelPort{kind: kindVoucher})
		q := p.names[name].port
		if r := p.result(t, "telemetry", 2, uint64(name)); r != 0 || p.current.voucher != q {
			t.Fatalf("bind returned %d, voucher %p want %p", r, p.current.voucher, q)
		}
		p.releaseSend(name)
		if q.dead || q.sends != 0 || p.names[name] != nil {
			t.Fatal("last send right must leave only the thread binding")
		}
		if r := p.result(t, "telemetry", 2, uint64(name)); r != -eINVAL || p.current.voucher != q {
			t.Fatalf("stale name returned %d, retained voucher %p want %p", r, p.current.voucher, q)
		}
		get := func() uint32 {
			reply := migThreadGetVoucher(p, make([]byte, 36))
			return le.Uint32(reply.body[4:])
		}
		first := get()
		if first == 0 || get() != first || p.voucherPort(first) != q || p.names[first].sends != 2 {
			t.Fatal("get did not return two send rights to the bound voucher")
		}
		if r := p.result(t, "telemetry", 2, 0); r != 0 || get() != 0 || p.voucherPort(first) != q {
			t.Fatalf("clear returned %d, should leave the two send rights alone", r)
		}
	})
}

func TestTelemetrySamplingStops(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		for counter := range uint64(3) {
			if _, _, stop := p.trap(451, 3, counter); !strings.Contains(stop, "telemetry performance counter sampling") {
				t.Errorf("counter %d stopped with %q", counter, stop)
			}
		}
	})
}

func TestVoucherDescriptorValidation(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		name := p.kernelRight(kernelPort{kind: kindVoucher})
		p.current.voucher = p.names[name].port
		req := append(make([]byte, 24), le32(2)...)
		req = append(req, portDescriptor(name, copySend)...)
		req = append(req, portDescriptor(0x12345678, copySend)...)
		if reply := migThreadSwapVoucher(p, req); reply.refused != sendInvalidRight {
			t.Error("swap reached the thread routine with a missing second send right")
		}
		if reply := migThreadSetVoucher(p, req[:40]); !reply.none {
			t.Error("set accepted a malformed descriptor count")
		}
		if p.current.voucher != p.names[name].port || p.names[name].sends != 1 {
			t.Error("failed message changed the binding or send rights")
		}
	})
}

func TestUEXCPrivilegedStops(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 0
		if _, _, stop := p.trap(519); !strings.Contains(stop, "register_uexc_handler") {
			t.Errorf("root stopped with %q", stop)
		}
	})
}
