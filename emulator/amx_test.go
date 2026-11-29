package emulator

import (
	"bytes"
	"math"
	"testing"
)

func amxInsn(op, reg uint32) uint32 {
	return 0x00201000 | (op&0x1F)<<5 | (reg & 0x1F)
}

func TestAMXStateSignals(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// CLR when unset -> SIGILL
		p.fault, p.guestFault = "", nil
		p.write(codeAddr, le32(amxInsn(17, 1)))
		_ = p.uc.start(codeAddr, codeAddr+4, 1_000_000)
		if p.guestFault == nil || p.guestFault.sig != sigIll {
			t.Errorf("clr when unset: guestFault=%+v fault=%q", p.guestFault, p.fault)
		}

		// LDX when unset -> SIGILL
		p.fault, p.guestFault = "", nil
		p.setX(0, dataAddr)
		p.write(codeAddr, le32(amxInsn(0, 0)))
		_ = p.uc.start(codeAddr, codeAddr+4, 1_000_000)
		if p.guestFault == nil || p.guestFault.sig != sigIll {
			t.Errorf("ldx when unset: guestFault=%+v fault=%q", p.guestFault, p.fault)
		}

		// SET then SET -> SIGILL on second SET
		p.fault, p.guestFault = "", nil
		p.write(codeAddr, le32(amxInsn(17, 0), amxInsn(17, 0)))
		for pc := uint64(codeAddr); pc != uint64(codeAddr)+8 && p.guestFault == nil && p.fault == ""; {
			_ = p.uc.start(pc, uint64(codeAddr)+8, 1_000_000)
			pc = p.uc.reg(regPC)
		}
		if p.guestFault == nil || p.guestFault.sig != sigIll || p.guestFault.addr != codeAddr+4 {
			t.Errorf("double set: guestFault=%+v fault=%q", p.guestFault, p.fault)
		}

		// CLR cleans up enabled state
		p.fault, p.guestFault = "", nil
		p.write(codeAddr, le32(amxInsn(17, 1)))
		if err := p.uc.start(codeAddr, codeAddr+4, 1_000_000); err != nil || p.guestFault != nil {
			t.Errorf("clr after set: err=%v guestFault=%+v", err, p.guestFault)
		}
		if p.current.amx != nil {
			t.Errorf("amx state not cleared after AMX_CLR")
		}
	})
}

func TestAMXOuterProductF32AndF64(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// Prepare 16 f32 values for X[0] and Y[0] in guest memory.
		var xbuf, ybuf [64]byte
		for i := range 16 {
			le.PutUint32(xbuf[i*4:], math.Float32bits(float32(i+1)))
			le.PutUint32(ybuf[i*4:], math.Float32bits(float32((i+1)*10)))
		}
		p.write(dataAddr, xbuf[:])
		p.write(dataAddr+64, ybuf[:])

		// Run: SET; LDX x0; LDY x1; FMA32 x2; STZ x3; CLR
		p.setX(0, dataAddr)               // reg 0
		p.setX(1, dataAddr+64)            // reg 0
		p.setX(2, 0)                      // z_row=0, x_off=0, y_off=0, outer product fma32
		p.setX(3, dataAddr+128)           // store z[0] (j=0, row=0)
		p.setX(4, (4<<56)|(dataAddr+192)) // store z[4] (j=1, row=4)
		code := le32(
			amxInsn(17, 0), // SET
			amxInsn(0, 0),  // LDX x0
			amxInsn(1, 1),  // LDY x1
			amxInsn(12, 2), // FMA32 x2
			amxInsn(5, 3),  // STZ x3 (z[0])
			amxInsn(5, 4),  // STZ x4 (z[4])
			amxInsn(17, 1), // CLR
		)
		p.write(codeAddr, code)
		// On Unicorn, undefined() stops after each instruction; loop until end PC.
		endPC := uint64(codeAddr) + uint64(len(code))
		for pc := uint64(codeAddr); pc != endPC; {
			if err := p.uc.start(pc, endPC, 5_000_000); err != nil {
				t.Fatalf("start at %#x: %v (fault=%q)", pc, err, p.fault)
			}
			if p.guestFault != nil || p.fault != "" {
				t.Fatalf("unexpected fault=%q guestFault=%+v", p.fault, p.guestFault)
			}
			pc = p.uc.reg(regPC)
		}
		out0 := p.read(dataAddr+128, 64)
		out1 := p.read(dataAddr+192, 64)
		for i := range 16 {
			got0 := math.Float32frombits(le.Uint32(out0[i*4:]))
			want0 := float32((i + 1) * 10)
			if got0 != want0 {
				t.Errorf("z[0][%d] = %v, want %v", i, got0, want0)
			}
			got1 := math.Float32frombits(le.Uint32(out1[i*4:]))
			want1 := float32((i + 1) * 20)
			if got1 != want1 {
				t.Errorf("z[4][%d] = %v, want %v", i, got1, want1)
			}
		}

		// Also verify FMA64 + STZ.
		var xd, yd [64]byte
		for i := range 8 {
			le.PutUint64(xd[i*8:], math.Float64bits(float64(i+1)+0.5))
			le.PutUint64(yd[i*8:], math.Float64bits(float64(i+2)-0.25))
		}
		p.write(dataAddr, xd[:])
		p.write(dataAddr+64, yd[:])
		p.setX(0, dataAddr)
		p.setX(1, dataAddr+64)
		p.setX(2, 0)
		p.setX(3, (8<<56)|(dataAddr+256)) // j=1 -> z[8]
		code64 := le32(
			amxInsn(17, 0), // SET
			amxInsn(0, 0),  // LDX
			amxInsn(1, 1),  // LDY
			amxInsn(10, 2), // FMA64
			amxInsn(5, 3),  // STZ z[8]
			amxInsn(17, 1), // CLR
		)
		p.write(codeAddr, code64)
		end64 := uint64(codeAddr) + uint64(len(code64))
		for pc := uint64(codeAddr); pc != end64; {
			if err := p.uc.start(pc, end64, 5_000_000); err != nil {
				t.Fatalf("fma64 start: %v", err)
			}
			pc = p.uc.reg(regPC)
		}
		outd := p.read(dataAddr+256, 64)
		for i := range 8 {
			got := math.Float64frombits(le.Uint64(outd[i*8:]))
			want := (float64(i+1) + 0.5) * (3.0 - 0.25)
			if got != want {
				t.Errorf("fma64 z[8][%d] = %v, want %v", i, got, want)
			}
		}
	})
}

func TestAMXSoftFMAHalfAndSingle(t *testing.T) {
	// Verify f16 round-trip on normal, subnormal, zero, Inf.
	for _, h := range []uint16{0x0000, 0x8000, 0x0001, 0x03FF, 0x0400, 0x3C00, 0xBC00, 0x7BFF, 0x7C00, 0xFC00} {
		f := f16ToF32(h)
		if back := f32ToF16(math.Float32bits(f)); back != h {
			t.Errorf("f16 roundtrip %#04x -> %v -> %#04x", h, f, back)
		}
	}
	// Verify exact single-rounding f32FMA where float32 multiply+add would lose precision.
	// x = 1 + 2^-23, y = 1 - 2^-23, z = -1 => exact x*y + z = -2^-46 (non-zero!).
	x := math.Float32frombits(0x3F800001)
	y := math.Float32frombits(0x3F7FFFFE) // 1 - 2^-23
	z := float32(-1.0)
	got := f32FMA(x, y, z)
	want := float32(math.FMA(float64(x), float64(y), float64(z)))
	if math.Float32bits(got) != math.Float32bits(want) {
		t.Errorf("f32FMA cancellation: got %#08x (%g), want %#08x (%g)",
			math.Float32bits(got), got, math.Float32bits(want), want)
	}
	// Verify zero-double-rounding case in f32FMA:
	// exact product + z sits strictly above halfway in f32, tiny sticky bit pushes it up.
	a := math.Float32frombits(0x3F800001) // 1 + 2^-23
	b := math.Float32frombits(0x3F800001) // 1 + 2^-23 -> a*b = 1 + 2^-22 + 2^-46
	c := float32(1.0)                     // a*b + c = 2 + 2^-22 + 2^-46; ulp(2) = 2^-22, half = 2^-23
	// Wait: a*b + c = 2 + 2^-22 + 2^-46 -> rounds to 2 + 2^-22 (exact + tiny)
	got2 := f32FMA(a, b, c)
	want2 := math.Float32frombits(0x40000001)
	if math.Float32bits(got2) != math.Float32bits(want2) {
		t.Errorf("f32FMA sticky: got %#08x, want %#08x", math.Float32bits(got2), math.Float32bits(want2))
	}
	// Check bf16FMA basic values.
	if got := bf16FMA(0x3F80, 0x4000, 0x4040); got != 0x40A0 { // 1.0*2.0 + 3.0 = 5.0
		t.Errorf("bf16FMA(1,2,3) = %#04x, want 0x40A0", got)
	}
	// Check amxGenLUT roundtrip: generate indices from sorted table then lookup.
	var st amxState
	for i := range 16 {
		le.PutUint32(st.y[i*4:], math.Float32bits(float32(i*10)))   // table in y[0]: 0, 10, ..., 150
		le.PutUint32(st.x[i*4:], math.Float32bits(float32(i*10+5))) // queries in x[0]: 5, 15, ..., 155
	}
	// mode=0 (generate f32), table=y[0] (bit 59), dest=x[1] (doff=1<<20), src=x[0]
	amxGenLUT(&st, (0<<53)|amxGenLUTTableY|(1<<20), amxVerM1)
	// mode=11 (lookup 4-bit, 32-bit elem), table=y[0], src=x[1] (offset 64), dest=z[0]
	amxGenLUT(&st, (11<<53)|amxGenLUTTableY|amxGenLUTDestZ|64, amxVerM1)
	if !bytes.Equal(st.z[0][:], st.y[:64]) {
		t.Errorf("genlut generate+lookup mismatch")
	}
}
