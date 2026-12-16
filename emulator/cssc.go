package emulator

import "math/bits"

// csscInsn is what an instruction of FEAT_CSSC (ARMv8.9's common short sequences: CTZ, CNT, ABS,
// SMAX, UMAX, SMIN and UMIN of general registers) leaves in its rd, insn's low five bits. The
// kernel of a Mac with an M5 is compiled to use them, and the chip it runs on here may lack them.
// reg reads a general register, 31 being the zero register.
func csscInsn(insn uint32, reg func(n uint32) uint64) (v uint64, ok bool) {
	wide := insn>>31 == 1
	trunc := func(v uint64) uint64 { // to the operation's width
		if !wide {
			return uint64(uint32(v))
		}
		return v
	}
	signed := func(v uint64) int64 {
		if !wide {
			return int64(int32(v))
		}
		return int64(v)
	}
	a := trunc(reg(insn >> 5 & 0x1F))

	var b uint64
	var op uint32 // 0 smax, 1 umax, 2 smin, 3 umin
	switch {
	case insn&0x7FFFFC00 == 0x5AC01800: // ctz
		if wide {
			return uint64(bits.TrailingZeros64(a)), true
		}
		return uint64(bits.TrailingZeros32(uint32(a))), true
	case insn&0x7FFFFC00 == 0x5AC01C00: // cnt
		return uint64(bits.OnesCount64(a)), true
	case insn&0x7FFFFC00 == 0x5AC02000: // abs
		if signed(a) < 0 {
			return trunc(-a), true
		}
		return a, true
	case insn&0x7FE0F000 == 0x1AC06000: // the registers' smax, umax, smin, umin
		op, b = insn>>10&3, trunc(reg(insn>>16&0x1F))
	case insn&0x7FF00000 == 0x11C00000: // the immediates'
		op, b = insn>>18&3, uint64(insn>>10&0xFF)
		if op&1 == 0 { // signed
			b = trunc(uint64(int64(int8(b))))
		}
	default:
		return 0, false
	}
	less := a < b
	if op&1 == 0 {
		less = signed(a) < signed(b)
	}
	if less == (op < 2) { // a max takes b where a is less, a min where it is not
		return b, true
	}
	return a, true
}
