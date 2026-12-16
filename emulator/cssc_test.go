package emulator

import "testing"

// The encodings are clang's, for x3 or w3 from x4 and x5.
func TestCSSCInsn(t *testing.T) {
	neg := func(v int64) uint64 { return uint64(v) }
	for _, c := range []struct {
		name    string
		insn    uint32
		a, b, v uint64
	}{
		{"smax w3, w4, w5", 0x1ac56083, 0xffffffff_fffffffe, 1, 1},
		{"umax x3, x4, x5", 0x9ac56483, neg(-2), 1, neg(-2)},
		{"umax x3, x4, x5 equal", 0x9ac56483, 7, 7, 7},
		{"smin x3, x4, x5", 0x9ac56883, neg(-2), 1, neg(-2)},
		{"smin x3, x4, x5 the other way", 0x9ac56883, 1, neg(-2), neg(-2)},
		{"umin x3, x4, x5", 0x9ac56c83, neg(-2), 1, 1},
		{"smax x3, x4, #-5", 0x91c3ec83, neg(-9), 0, neg(-5)},
		{"umax w3, w4, #200", 0x11c72083, 0x1_00000003, 0, 200},
		{"smin w3, w4, #-5", 0x11cbec83, 4, 0, 0xfffffffb},
		{"umin x3, x4, #7", 0x91cc1c83, 4, 0, 4},
		{"ctz x3, x4", 0xdac01883, 0, 0, 64},
		{"ctz w3, w4", 0x5ac01883, 0x8_00000000, 0, 32},
		{"ctz w3, w4 of 8", 0x5ac01883, 8, 0, 3},
		{"cnt x3, x4", 0xdac01c83, neg(-1), 0, 64},
		{"abs w3, w4", 0x5ac02083, 0xffffffff, 0, 1},
		{"abs x3, x4", 0xdac02083, neg(-7), 0, 7},
		{"abs x3, x4 of the least", 0xdac02083, 1 << 63, 0, 1 << 63},
	} {
		rd, v, ok := csscInsn(c.insn, func(n uint32) uint64 { return map[uint32]uint64{4: c.a, 5: c.b}[n] })
		if !ok || rd != 3 || v != c.v {
			t.Errorf("%s of %#x and %#x: x%d = %#x, %v; want x3 = %#x", c.name, c.a, c.b, rd, v, ok, c.v)
		}
	}
	for _, insn := range []uint32{0xD538D080, 0x9ac50883 /* udiv */, 0x91000083 /* add */, 0xdac01083 /* clz */, 0xdac01483 /* cls */} {
		if _, _, ok := csscInsn(insn, func(uint32) uint64 { return 0 }); ok {
			t.Errorf("%#x is taken for one of FEAT_CSSC", insn)
		}
	}
}
