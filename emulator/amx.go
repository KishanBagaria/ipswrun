package emulator

import (
	"math"
	"math/bits"
)

// Apple Matrix Coprocessor (AMX) emulation for all 23 architectural opcodes (0..22):
//   0..7:   ldx, ldy, stx, sty, ldz, stz, ldzi, stzi
//   8..9:   extrx, extry (including extrh / extrv / xy-to-xy)
//   10..16: fma64, fms64, fma32, fms32, mac16, fma16, fms16
//   17:     set (imm5=0), clr (imm5=1)
//   18..22: vecint, vecfp, matint, matfp, genlut
//
// Behaviour follows Apple Silicon hardware (verified against host AMX in amx_test.go)
// and the MIT-licensed specification in github.com/corsix/amx.

const (
	amxVerM1 = 1
	amxVerM2 = 2
	amxVerM3 = 3
	amxVerM4 = 4
)

// amxState is one thread's AMX register file: eight 64-byte X registers, eight 64-byte Y
// registers, and sixty-four 64-byte Z accumulator rows (5120 bytes total).
type amxState struct {
	x [512]byte
	y [512]byte
	z [64][64]byte
}

// amxGeneration is the AMX generation of a hw.cpufamily, or 0 for a family not known here.
func amxGeneration(family uint64) int {
	switch family {
	case cpuFamilyFirestorm:
		return amxVerM1
	case cpuFamilyBlizzard:
		return amxVerM2
	case cpuFamilyIbiza, cpuFamilyLobos, cpuFamilyPalma:
		return amxVerM3
	case 0x204526d0, 0x75d4acb9, cpuFamilyDonan, cpuFamilyBrava: // A18, A18 Pro, M4, M4 Pro/Max
		return amxVerM4
	}
	return 0
}

func (p *Process) amxVersion() int {
	if amxGeneration(chipFamily(p.os["model"])) == amxVerM4 {
		return amxVerM4
	}
	// M3 AMX is a backward-compatible superset of M1/M2 AMX; libraries that detect
	// capabilities from the commpage (e.g. libBLAS on macOS 27) may issue M2/M3 forms.
	return amxVerM3
}

// codePager is optionally implemented by native-MMU engines to read instructions on the current
// executable page without per-instruction slice allocations or region lookups.
type codePager interface {
	codePage(addr uint64) []byte
}

// emulateAMX executes one AMX instruction at pc (and on native hardware backends, any consecutive
// AMX instructions on the same page in one trap burst). It returns handled=true when the
// instruction was emulated (PC advanced) or raised a guest SIGILL (matching hardware for
// set/clr/op in the wrong AMX state). It returns handled=false only for unknown opcodes beyond
// 0..22 at pc, letting the caller stop as StopUnimplemented.
func (p *Process) emulateAMX(pc uint64, insn uint32) bool {
	ver := p.amxVersion()
	var page []byte // the executing page, when the engine can burst through it
	if cp, ok := p.uc.(codePager); ok {
		page = cp.codePage(pc)
	}
	pageEnd := (pc &^ (pageSize - 1)) + pageSize
	curPC := pc
	sigIllAt := func() bool {
		// Measured on an M3 Max (armsyndrome.c). Until the first
		// SET, even an invalid CLR faults on the absent state.
		esr := uint64(0xfe000003)
		if p.current.amxUsed {
			if insn>>5&31 == 17 {
				esr = 0xfe000002 // repeated SET or CLR
			} else {
				esr = 0xfe000004 // compute or memory access after CLR
			}
		}
		p.uc.setReg(regPC, curPC)
		p.guestFault = &pendingSignal{sig: sigIll, code: codeIllTrap, addr: curPC, fault: true, esr: esr}
		p.uc.stop()
		return true
	}

	for count := 0; ; count++ {
		op := (insn >> 5) & 0x1F
		reg := insn & 0x1F

		if op > 22 || op == 17 && reg > 1 {
			if count == 0 {
				return false
			}
			break // the unknown instruction traps again on its own and stops the run there
		}
		if op == 17 {
			if reg == 0 { // AMX_SET
				if p.current.amx != nil {
					return sigIllAt()
				}
				p.current.amxUsed = true
				p.current.amx = &amxState{}
			} else { // AMX_CLR
				if p.current.amx == nil {
					return sigIllAt()
				}
				p.current.amx = nil
			}
		} else {
			st := p.current.amx
			if st == nil {
				return sigIllAt()
			}

			var operand uint64
			if reg != 31 {
				operand = p.xr(reg)
			}

			if op <= 7 {
				if curPC != pc {
					p.uc.setReg(regPC, curPC)
				}
				switch op {
				case 0: // LDX
					p.amxLoadXY(&st.x, operand, ver)
				case 1: // LDY
					p.amxLoadXY(&st.y, operand, ver)
				case 2: // STX
					p.amxStoreXY(&st.x, operand)
				case 3: // STY
					p.amxStoreXY(&st.y, operand)
				case 4: // LDZ
					p.amxLoadZ(st, operand)
				case 5: // STZ
					p.amxStoreZ(st, operand)
				case 6: // LDZI
					p.amxLoadZI(st, operand)
				case 7: // STZI
					p.amxStoreZI(st, operand)
				}
			} else if !emulateAMXComputeHost(st, op, operand, ver) {
				emulateAMXComputeGo(st, op, operand, ver)
			}
		}

		curPC += 4
		if page == nil || curPC >= pageEnd || count >= 63 {
			break
		}
		if insn = le.Uint32(page[curPC&(pageSize-1):]); !amx(insn) {
			break
		}
	}
	p.uc.setReg(regPC, curPC)
	return true
}

// amxMatIntAluMode is MATINT's ALU mode: bit 54 picks 0 or 8 for indexed loads.
func amxMatIntAluMode(operand uint64) int {
	if operand&amxIndexedLoad != 0 {
		return int((operand & (uint64(1) << 54)) >> 51)
	}
	return int((operand >> 47) & 0x3F)
}

func emulateAMXComputeGo(st *amxState, op uint32, operand uint64, ver int) {
	switch op {
	case 8: // EXTRX
		amxExtrX(st, operand, ver)
	case 9: // EXTRY
		amxExtrY(st, operand, ver)
	case 10: // FMA64
		amxFMA64(st, operand)
	case 11: // FMS64
		amxFMS64(st, operand)
	case 12: // FMA32
		amxFMA32(st, operand)
	case 13: // FMS32
		amxFMS32(st, operand)
	case 14: // MAC16
		amxMAC16(st, operand)
	case 15: // FMA16
		amxFMA16(st, operand)
	case 16: // FMS16
		amxFMS16(st, operand)
	case 18: // VECINT
		amxVecInt(st, operand, ver)
	case 19: // VECFP
		amxVecFP(st, operand, ver)
	case 20: // MATINT
		amxMatInt(st, operand, ver)
	case 21: // MATFP
		amxMatFP(st, operand, ver)
	case 22: // GENLUT
		amxGenLUT(st, operand, ver)
	}
}

// ---- common register & bit helpers ----

func amxBitSelect(hi, lo, mask uint64) uint64 {
	return (hi &^ mask) | (lo & mask)
}

func amxLoadInt(src []byte, nbytes, signext uint32) int64 {
	var v uint64
	switch nbytes {
	case 1:
		v = uint64(src[0])
	case 2:
		v = uint64(le.Uint16(src))
	case 4:
		v = uint64(le.Uint32(src))
	default:
		v = le.Uint64(src)
	}
	return int64(v<<signext) >> signext
}

func amxStoreInt(dst []byte, nbytes uint32, val int64) {
	switch nbytes {
	case 1:
		dst[0] = byte(val)
	case 2:
		le.PutUint16(dst, uint16(val))
	case 4:
		le.PutUint32(dst, uint32(val))
	default:
		le.PutUint64(dst, uint64(val))
	}
}

func amxLoadXYSlice(dst *[64]byte, pool *[512]byte, offset uint64) {
	offset &= 0x1FF
	avail := 512 - offset
	if avail >= 64 {
		copy(dst[:], pool[offset:offset+64])
	} else {
		copy(dst[:avail], pool[offset:512])
		copy(dst[avail:], pool[:64-avail])
	}
}

func amxStoreXYRow(pool *[512]byte, offset uint64, src *[64]byte, writeMask uint64) {
	for i := uint64(0); i < 64; i++ {
		if (writeMask>>i)&1 != 0 {
			pool[(offset+i)&0x1FF] = src[i]
		}
	}
}

func amxShuffleXY(dst *[64]byte, shuffle, ebytes uint32) {
	if shuffle == 0 {
		return
	}
	src := *dst
	step := uint32(64) >> shuffle
	for doff, soff := uint32(0), uint32(0); doff < 64; doff += ebytes {
		copy(dst[doff:doff+ebytes], src[soff:soff+ebytes])
		soff += step
		if soff&64 != 0 {
			soff += ebytes
		}
		soff &= 63
	}
}

func amxParseWritemask(val uint64, g, maskbits uint32) uint64 {
	var mode uint32
	if maskbits >= 9 {
		mode = uint32((val >> 6) & 7)
	} else {
		mode = uint32((val >> 5) & 3)
	}
	v := uint32(val)
	if mode != 0 {
		v *= g
	}
	v &= 0x3F
	const all = ^uint64(0)
	switch mode {
	case 0:
		if v == 1 || v == 2 {
			m := ^(all << g)
			if v == 1 {
				m <<= g
			}
			for g <<= 1; g < 64; g <<= 1 {
				m |= m << g
			}
			return m
		}
		limit := uint32(3)
		if maskbits >= 9 {
			limit = 6
		}
		if v < limit {
			return all
		}
		return 0
	case 1:
		return (^(all << g)) << v
	case 2:
		if v == 0 {
			return all
		}
		return ^(all << v)
	case 4:
		return ^(all << v)
	case 3:
		if v == 0 {
			return all
		}
		return ^(all >> v)
	case 5:
		return ^(all >> v)
	default:
		return 0
	}
}

// ---- exact IEEE 754 f16 / bf16 / f32 / f64 arithmetic ----

const (
	bf16One uint16 = 0x3F80
	bf16NaN uint16 = 0x7FC0
	f16NaN  uint16 = 0x7E00
)

var (
	f32NaN = math.Float32frombits(0x7FC00000)
	f64NaN = math.Float64frombits(0x7FF8000000000000)
)

func f32Canon(v float32) float32 {
	if v != v {
		return f32NaN
	}
	return v
}

func f64Canon(v float64) float64 {
	if math.IsNaN(v) {
		return f64NaN
	}
	return v
}

func bf16IsNaN(x uint16) bool { return (x & 0x7FFF) > 0x7F80 }

func bf16ToF32(x uint16) float32 {
	if bf16IsNaN(x) {
		x = bf16NaN
	}
	return math.Float32frombits(uint32(x) << 16)
}

func bf16FromF32(f uint32) uint16 {
	if (f & 0x7FFFFFFF) > 0x7F800000 {
		return bf16NaN
	}
	low := f & 0xFFFF
	f >>= 16
	if low+(f&1) > 0x8000 {
		f++
	}
	return uint16(f)
}

func f16ToF32(h uint16) float32 {
	sign := uint32(h&0x8000) << 16
	exp := uint32((h >> 10) & 0x1F)
	frac := uint32(h & 0x3FF)
	switch exp {
	case 0:
		if frac == 0 {
			return math.Float32frombits(sign)
		}
		lz := uint32(bits.LeadingZeros32(frac) - 21)
		fexp := 127 - 14 - lz
		ffrac := (frac << lz) & 0x3FF
		return math.Float32frombits(sign | fexp<<23 | ffrac<<13)
	case 31:
		if frac == 0 {
			return math.Float32frombits(sign | 0x7F800000)
		}
		return math.Float32frombits(sign | 0x7FC00000 | frac<<13)
	default:
		return math.Float32frombits(sign | (exp+112)<<23 | frac<<13)
	}
}

func f32ToF16(u uint32) uint16 {
	sign := uint16((u >> 16) & 0x8000)
	exp := int((u >> 23) & 0xFF)
	frac := u & 0x7FFFFF
	if exp == 255 {
		if frac == 0 {
			return sign | 0x7C00
		}
		return sign | 0x7E00 | uint16(frac>>13)
	}
	uexp := exp - 127 + 15
	if uexp >= 31 {
		return sign | 0x7C00
	}
	if uexp <= 0 {
		if uexp < -10 {
			return sign
		}
		m := frac | 0x800000
		shift := uint(14 - uexp)
		half := uint32(1) << (shift - 1)
		rem := m & ((uint32(1) << shift) - 1)
		q := m >> shift
		if rem > half || (rem == half && q&1 != 0) {
			q++
		}
		return sign | uint16(q)
	}
	rem := frac & 0x1FFF
	q := uint16(uexp<<10) | uint16(frac>>13)
	if rem > 0x1000 || (rem == 0x1000 && q&1 != 0) {
		q++
	}
	return sign | q
}

func stickyShift64(v uint64, s int32) uint64 {
	if s <= 0 {
		return v
	}
	if s >= 64 {
		if v != 0 {
			return 1
		}
		return 0
	}
	u := uint(s)
	orig := v
	v >>= u
	if v<<u != orig {
		v |= 1
	}
	return v
}

// softFMA computes exact single-rounding IEEE 754 FMA (x*y + z) in round-to-nearest-even with
// Default NaN mode (matching Apple Silicon AMX) for binary formats where 2*(fracBits+1)+3 <= 63:
// bf16 (8,7), f16 (5,10), and f32 (8,23).
func softFMA(x, y, z uint32, expBits, fracBits uint) uint32 {
	totalBits := 1 + expBits + fracBits
	signMask := uint32(1) << (totalBits - 1)
	expMask := (uint32(1) << expBits) - 1
	fracMask := (uint32(1) << fracBits) - 1
	impBit := uint64(1) << fracBits
	qNaNBit := uint32(1) << (fracBits - 1)
	bias := int32((1 << (expBits - 1)) - 1)
	maxExp := int32(expMask)
	canonNaN := (expMask << fracBits) | qNaNBit

	unpack := func(v uint32) (sign uint32, e int32, m uint64) {
		sign = v & signMask
		e = int32((v >> fracBits) & expMask)
		m = uint64(v & fracMask)
		if e == 0 {
			if m != 0 {
				lz := int32(bits.LeadingZeros64(m)) - int32(63-fracBits)
				e = 1 - lz
				m <<= uint(lz)
			}
		} else if e != maxExp {
			m |= impBit
		}
		return
	}

	xs, xe, xm := unpack(x)
	ys, ye, ym := unpack(y)
	zs, ze, zm := unpack(z)
	ps := xs ^ ys

	// Handle NaN and Inf inputs (AMX operates in Default NaN mode).
	if xe == maxExp || ye == maxExp || ze == maxExp {
		isNaN := func(e int32, m uint64) bool { return e == maxExp && m != 0 }
		if isNaN(xe, xm) || isNaN(ye, ym) || isNaN(ze, zm) {
			return canonNaN
		}
		// Check 0 * Inf or Inf - Inf.
		isZero := func(e int32, m uint64) bool { return e == 0 && m == 0 }
		if (xe == maxExp && isZero(ye, ym)) || (ye == maxExp && isZero(xe, xm)) {
			return canonNaN
		}
		pInf := xe == maxExp || ye == maxExp
		zInf := ze == maxExp
		if pInf && zInf && ps != zs {
			return canonNaN
		}
		if zInf {
			return zs | (expMask << fracBits)
		}
		return ps | (expMask << fracBits)
	}

	pm := xm * ym
	pe := xe + ye - int32(fracBits) - bias

	if pm == 0 {
		if zm == 0 {
			return zs & ps
		}
		return z
	}
	if zm == 0 {
		// Result is exact product p, rounded once.
		rSign := ps
		rm := pm << 3
		re := pe
		// Normalize so bit (fracBits+3) is the leading 1.
		target := int32(fracBits + 3)
		lead := int32(63 - bits.LeadingZeros64(rm))
		shift := lead - target
		re += shift
		if shift < 0 {
			rm <<= uint(-shift)
		} else {
			rm = stickyShift64(rm, shift)
		}
		if re >= maxExp {
			return rSign | (expMask << fracBits)
		}
		if re <= 0 {
			rm = stickyShift64(rm, 1-re)
			re = 0
		}
		r := rSign | (uint32(re) << fracBits) | uint32((rm>>3)&uint64(fracMask))
		if (rm&7)+(uint64(r)&1) > 4 {
			r++
		}
		return r
	}

	zm <<= fracBits
	ze -= int32(fracBits)
	pm <<= 3
	zm <<= 3

	re := pe
	if ze > re {
		re = ze
	}
	if pe < re {
		pm = stickyShift64(pm, re-pe)
	}
	if ze < re {
		zm = stickyShift64(zm, re-ze)
	}

	var rSign uint32
	var rm uint64
	if ps == zs {
		rSign = ps
		rm = pm + zm
	} else if pm >= zm {
		rSign = ps
		rm = pm - zm
	} else {
		rSign = zs
		rm = zm - pm
	}
	if rm == 0 {
		return zs & ps
	}

	target := int32(fracBits + 3)
	lead := int32(63 - bits.LeadingZeros64(rm))
	shift := lead - target
	re += shift
	if shift < 0 {
		rm <<= uint(-shift)
	} else {
		rm = stickyShift64(rm, shift)
	}
	if re >= maxExp {
		return rSign | (expMask << fracBits)
	}
	if re <= 0 {
		rm = stickyShift64(rm, 1-re)
		re = 0
	}
	r := rSign | (uint32(re) << fracBits) | uint32((rm>>3)&uint64(fracMask))
	if (rm&7)+(uint64(r)&1) > 4 {
		r++
	}
	return r
}

func bf16FMA(x, y, z uint16) uint16 {
	return uint16(softFMA(uint32(x), uint32(y), uint32(z), 8, 7))
}

func f16FMA(x, y, z uint16) uint16 {
	return uint16(softFMA(uint32(x), uint32(y), uint32(z), 5, 10))
}

func f16Add(a, b uint16) uint16 { return f16FMA(a, 0x3C00, b) }
func f16Mul(a, b uint16) uint16 { return f16FMA(a, b, 0x8000) } // mul via fma(a, b, -0) gives exact IEEE mul sign of zero

func f32FMA(x, y, z float32) float32 {
	return math.Float32frombits(softFMA(math.Float32bits(x), math.Float32bits(y), math.Float32bits(z), 8, 23))
}

func f32FMS(x, y, z float32) float32 {
	return math.Float32frombits(softFMA(math.Float32bits(x)^0x80000000, math.Float32bits(y), math.Float32bits(z), 8, 23))
}

func f64FMA(x, y, z float64) float64 { return f64Canon(math.FMA(x, y, z)) }
func f64FMS(x, y, z float64) float64 { return f64Canon(math.FMA(-x, y, z)) }

func bf16Ord(x uint16) int16 {
	s := int16(x)
	return s ^ ((s >> 15) & 0x7FFF)
}

func bf16Min(x, z uint16) uint16 {
	if bf16IsNaN(x) || bf16IsNaN(z) {
		return bf16NaN
	}
	if bf16Ord(x) < bf16Ord(z) {
		return x
	}
	return z
}

func bf16Max(x, z uint16) uint16 {
	if bf16IsNaN(x) || bf16IsNaN(z) {
		return bf16NaN
	}
	if bf16Ord(x) > bf16Ord(z) {
		return x
	}
	return z
}

func f16Min(x, z uint16) uint16 {
	fx, fz := f16ToF32(x), f16ToF32(z)
	if fx != fx || fz != fz {
		return f16NaN
	}
	if fx < fz || (fx == 0 && fz == 0 && x&0x8000 != 0) {
		return x
	}
	return z
}

func f16Max(x, z uint16) uint16 {
	fx, fz := f16ToF32(x), f16ToF32(z)
	if fx != fx || fz != fz {
		return f16NaN
	}
	if fx > fz || (fx == 0 && fz == 0 && x&0x8000 == 0) {
		return x
	}
	return z
}

func f32Min(x, z float32) float32 {
	if x != x || z != z {
		return f32NaN
	}
	if x < z || (x == 0 && z == 0 && math.Float32bits(x)&0x80000000 != 0) {
		return x
	}
	return z
}

func f32Max(x, z float32) float32 {
	if x != x || z != z {
		return f32NaN
	}
	if x > z || (x == 0 && z == 0 && math.Float32bits(x)&0x80000000 == 0) {
		return x
	}
	return z
}

func f64Min(x, z float64) float64 {
	if math.IsNaN(x) || math.IsNaN(z) {
		return f64NaN
	}
	if x < z || (x == 0 && z == 0 && math.Signbit(x)) {
		return x
	}
	return z
}

func f64Max(x, z float64) float64 {
	if math.IsNaN(x) || math.IsNaN(z) {
		return f64NaN
	}
	if x > z || (x == 0 && z == 0 && !math.Signbit(x)) {
		return x
	}
	return z
}

// ---- 0..7: loads and stores ----

const (
	amxLdstMultiple          = uint64(1) << 62
	amxLdstNonConsecutive    = uint64(1) << 61
	amxLdstMultipleMeansFour = uint64(1) << 60
)

func (p *Process) amxLoadXY(pool *[512]byte, operand uint64, ver int) {
	rn := uint32((operand >> 56) & 7)
	addr := operand & tbiMask
	p.readInto(pool[rn*64:(rn+1)*64], addr)
	if operand&amxLdstMultiple != 0 {
		rs := uint32(1)
		if ver >= amxVerM3 && operand&amxLdstNonConsecutive != 0 {
			if operand&amxLdstMultipleMeansFour != 0 {
				rs = 2
			} else {
				rs = 4
			}
		}
		r1 := (rn + rs) & 7
		p.readInto(pool[r1*64:(r1+1)*64], addr+64)
		if ver >= amxVerM2 && operand&amxLdstMultipleMeansFour != 0 {
			r2 := (rn + rs*2) & 7
			r3 := (rn + rs*3) & 7
			p.readInto(pool[r2*64:(r2+1)*64], addr+128)
			p.readInto(pool[r3*64:(r3+1)*64], addr+192)
		}
	}
}

func (p *Process) amxStoreXY(pool *[512]byte, operand uint64) {
	rn := uint32((operand >> 56) & 7)
	addr := operand & tbiMask
	p.write(addr, pool[rn*64:(rn+1)*64])
	if operand&amxLdstMultiple != 0 {
		r1 := (rn + 1) & 7
		p.write(addr+64, pool[r1*64:(r1+1)*64])
	}
}

func (p *Process) amxLoadZ(st *amxState, operand uint64) {
	rn := uint32((operand >> 56) & 63)
	addr := operand & tbiMask
	p.readInto(st.z[rn][:], addr)
	if operand&amxLdstMultiple != 0 {
		p.readInto(st.z[(rn+1)&63][:], addr+64)
	}
}

func (p *Process) amxStoreZ(st *amxState, operand uint64) {
	rn := uint32((operand >> 56) & 63)
	addr := operand & tbiMask
	p.write(addr, st.z[rn][:])
	if operand&amxLdstMultiple != 0 {
		p.write(addr+64, st.z[(rn+1)&63][:])
	}
}

func (p *Process) amxLoadZI(st *amxState, operand uint64) {
	rn := (operand >> 56) & 63
	half := (rn & 1) << 3
	var buf [64]byte
	p.readInto(buf[:], operand&tbiMask)
	for i := uint64(0); i < 16; i++ {
		row := amxBitSelect(rn, i, 1)
		off := (half + (i >> 1)) * 4
		copy(st.z[row][off:off+4], buf[i*4:i*4+4])
	}
}

func (p *Process) amxStoreZI(st *amxState, operand uint64) {
	rn := (operand >> 56) & 63
	half := (rn & 1) << 3
	var buf [64]byte
	for i := uint64(0); i < 16; i++ {
		row := amxBitSelect(rn, i, 1)
		off := (half + (i >> 1)) * 4
		copy(buf[i*4:i*4+4], st.z[row][off:off+4])
	}
	p.write(operand&tbiMask, buf[:])
}

// ---- 8..9: extrx / extry ----

const (
	amxExtrSignedInput   = uint64(1) << 57
	amxExtrSignedOutput  = uint64(1) << 56
	amxExtrSaturate      = uint64(1) << 55
	amxExtrRoundingShift = uint64(1) << 54
	amxExtrBetweenXY     = uint64(1) << 27
	amxExtrHV            = uint64(1) << 26
	amxExtrHVToY         = uint64(1) << 10
)

func amxExtrALU(val int64, operand uint64, outbits uint32) int64 {
	shift := uint32((operand >> 58) & 0x1F)
	if operand&(uint64(1)<<63) != 0 {
		if shift >= 16 {
			return int64(bf16FromF32(uint32(val)))
		}
		return int64(f32ToF16(uint32(val)))
	}
	if shift != 0 && operand&amxExtrRoundingShift != 0 {
		val += int64(1) << (shift - 1)
	}
	val >>= shift
	if operand&amxExtrSaturate != 0 {
		if operand&amxExtrSignedOutput != 0 {
			outbits--
		}
		hi := int64(uint64(1) << outbits)
		if operand&amxExtrSignedInput != 0 {
			lo := int64(0)
			if operand&amxExtrSignedOutput != 0 {
				lo = -hi
			}
			if val < lo {
				val = lo
			}
			if val >= hi {
				val = hi - 1
			}
		} else if uint64(val) >= uint64(hi) {
			val = hi - 1
		}
	}
	return val
}

func amxExtrSizes(operand uint64, ver int) (xybytes, zbytes, stride uint32) {
	switch ((operand >> 63) << 4) | ((operand >> 11) & 0xF) {
	case 0:
		return 1, 1, 0
	case 8:
		return 4, 4, 0
	case 9:
		return 2, 4, 1
	case 10:
		return 2, 4, 2
	case 11:
		return 1, 4, 1
	case 13:
		return 1, 2, 1
	case 17:
		return 8, 8, 0
	case 24:
		return 4, 4, 0
	case 25:
		if ver >= amxVerM2 {
			return 2, 4, 1
		}
		return 2, 2, 0
	case 26:
		if ver >= amxVerM2 {
			return 2, 4, 2
		}
		return 2, 2, 0
	default:
		return 2, 2, 0
	}
}

func amxExtrX(st *amxState, operand uint64, ver int) {
	var dst *[512]byte
	var dstOffset uint64
	zRow := operand >> 20
	zStep := uint64(64)
	storeEnable := ^uint64(0)
	var stride, zbytes, xybytes uint32

	switch {
	case operand&amxExtrHV != 0:
		if operand&amxExtrHVToY != 0 {
			dst = &st.y
		} else {
			dst = &st.x
		}
		dstOffset = operand
		xybytes, zbytes, stride = amxExtrSizes(operand, ver)
		if ver >= amxVerM2 && operand&(uint64(1)<<31) != 0 {
			operand &^= 0x1FF << 32
			if zRow&32 != 0 {
				zStep = 16
			} else {
				zStep = 32
			}
			if ver >= amxVerM4 {
				dstOffset &^= 63
			}
		}
		storeEnable &= amxParseWritemask(operand>>32, xybytes, 9)
	case operand&amxExtrBetweenXY != 0:
		d := ((operand >> 16) & 7) * 64
		s := (zRow & 7) * 64
		copy(st.x[d:d+64], st.y[s:s+64])
		return
	default:
		dst = &st.x
		dstOffset = operand >> 10
		xybytes = uint32(8) >> ((operand >> 28) & 3)
		if xybytes == 1 {
			xybytes = 2
			storeEnable &= 0x5555555555555555
		}
		storeEnable &= amxParseWritemask(operand>>41, xybytes, 7)
		zbytes = xybytes
	}

	var signext uint32
	if operand&amxExtrSignedInput != 0 {
		signext = 64 - zbytes*8
	}
	var buffer [64]byte
	for zRow &= zStep - 1; zRow <= 63; zRow += zStep {
		for i := uint32(0); i < 64; i += xybytes {
			zoff := uint64((i&(zbytes-1))/xybytes) * uint64(stride)
			row := amxBitSelect(zRow, zRow+zoff, uint64(zbytes-1))
			val := amxLoadInt(st.z[row][i&^(zbytes-1):], zbytes, signext)
			if stride != 0 {
				val = amxExtrALU(val, operand, xybytes*8)
			}
			amxStoreInt(buffer[i:], xybytes, val)
		}
		if operand&amxExtrHV != 0 && ((operand>>32)&0x1FF) == 3 {
			clear(buffer[:])
		}
		amxStoreXYRow(dst, dstOffset&0x1FF, &buffer, storeEnable)
		dstOffset += 64
	}
}

func amxExtrY(st *amxState, operand uint64, ver int) {
	var dst *[512]byte
	dstOffset := operand
	zCol := operand >> 20
	zStep := uint64(64)
	storeEnable := ^uint64(0)
	var stride, zbytes, xybytes uint32

	switch {
	case operand&amxExtrHV != 0:
		if operand&amxExtrHVToY != 0 {
			dst = &st.y
		} else {
			dst = &st.x
		}
		xybytes, zbytes, stride = amxExtrSizes(operand, ver)
		if ver >= amxVerM2 && operand&(uint64(1)<<31) != 0 {
			operand &^= 0x1FF << 32
			if zCol&32 != 0 {
				zStep = 16
			} else {
				zStep = 32
			}
			if ver >= amxVerM4 {
				dstOffset &^= 63
			}
		}
		storeEnable &= amxParseWritemask(operand>>32, xybytes, 9)
	case operand&amxExtrBetweenXY != 0:
		d := ((operand >> 6) & 7) * 64
		s := (zCol & 7) * 64
		copy(st.y[d:d+64], st.x[s:s+64])
		return
	default:
		dst = &st.y
		xybytes = uint32(8) >> ((operand >> 28) & 3)
		if xybytes == 1 {
			xybytes = 2
			storeEnable &= 0x5555555555555555
		}
		storeEnable &= amxParseWritemask(operand>>32, xybytes, 7)
		zbytes = xybytes
	}

	var signext uint32
	if operand&amxExtrSignedInput != 0 {
		signext = 64 - zbytes*8
	}
	var buffer [64]byte
	for zCol &= zStep - 1; zCol <= 63; zCol += zStep {
		for j := uint32(0); j < 64; j += xybytes {
			zoff := uint64((j&(zbytes-1))/xybytes) * uint64(stride)
			row := amxBitSelect(uint64(j), zCol+zoff, uint64(zbytes-1))
			val := amxLoadInt(st.z[row][zCol&^uint64(zbytes-1):], zbytes, signext)
			if stride != 0 {
				val = amxExtrALU(val, operand, xybytes*8)
			}
			amxStoreInt(buffer[j:], xybytes, val)
		}
		if ((operand >> 32) & 0x1FF) == 3 {
			clear(buffer[:])
		}
		amxStoreXYRow(dst, dstOffset&0x1FF, &buffer, storeEnable)
		dstOffset += 64
	}
}

// ---- 10..16: fma64, fms64, fma32, fms32, mac16, fma16, fms16 ----

const (
	amxFMAWiden1632  = uint64(1) << 62
	amxFMAVectorProd = uint64(1) << 63
	amxFMA32XFP16    = uint64(1) << 61
	amxFMA32YFP16    = uint64(1) << 60
	amxMACYInt8      = uint64(1) << 60
	amxMACXInt8      = uint64(1) << 61
	amxMACSkipZ      = uint64(1) << 27
)

func amxFMA64ALU(x, y, z float64, operand uint64) float64 {
	switch (operand >> 27) & 7 {
	case 1:
		return f64Canon(x * y)
	case 2:
		return f64Canon(z + x)
	case 3:
		return x
	case 4:
		return f64Canon(z + y)
	case 5:
		return y
	case 6:
		return z
	case 7:
		return 0
	default:
		return f64FMA(x, y, z)
	}
}

func amxFMS64ALU(x, y, z float64, operand uint64) float64 {
	switch (operand >> 27) & 7 {
	case 1:
		z = math.Copysign(0, -1)
	case 2:
		return f64Canon(z - x)
	case 3:
		return -x
	case 4:
		return f64Canon(z - y)
	case 5:
		return -y
	case 6:
		return z
	case 7:
		return math.Copysign(0, -1)
	}
	return f64FMS(x, y, z)
}

func amxFMA32ALU(x, y, z float32, operand uint64) float32 {
	switch (operand >> 27) & 7 {
	case 1:
		return f32Canon(x * y)
	case 2:
		return f32Canon(z + x)
	case 3:
		return x
	case 4:
		return f32Canon(z + y)
	case 5:
		return y
	case 6:
		return z
	case 7:
		return 0
	default:
		return f32FMA(x, y, z)
	}
}

func amxFMS32ALU(x, y, z float32, operand uint64) float32 {
	switch (operand >> 27) & 7 {
	case 1:
		z = math.Float32frombits(0x80000000)
	case 2:
		return f32Canon(z - x)
	case 3:
		return -x
	case 4:
		return f32Canon(z - y)
	case 5:
		return -y
	case 6:
		return z
	case 7:
		return math.Float32frombits(0x80000000)
	}
	return f32FMS(x, y, z)
}

func amxFMA16ALU(x, y, z uint16, operand uint64) uint16 {
	switch (operand >> 27) & 7 {
	case 1:
		return f16Mul(x, y)
	case 2:
		return f16Add(z, x)
	case 3:
		return x
	case 4:
		return f16Add(z, y)
	case 5:
		return y
	case 6:
		return z
	case 7:
		return 0
	default:
		return f16FMA(x, y, z)
	}
}

func amxFMS16ALU(x, y, z uint16, operand uint64) uint16 {
	switch (operand >> 27) & 7 {
	case 1:
		z = 0x8000
	case 2:
		return f16Add(z, x^0x8000)
	case 3:
		return x ^ 0x8000
	case 4:
		return f16Add(z, y^0x8000)
	case 5:
		return y ^ 0x8000
	case 6:
		return z
	case 7:
		return 0x8000
	}
	return f16FMA(x^0x8000, y, z)
}

func amxFMA64(st *amxState, operand uint64) {
	zRow := (operand >> 20) & 63
	xEnable := amxParseWritemask(operand>>41, 8, 7)
	yEnable := amxParseWritemask(operand>>32, 8, 7)
	var xb, yb [64]byte
	amxLoadXYSlice(&xb, &st.x, operand>>10)
	amxLoadXYSlice(&yb, &st.y, operand)
	var x, y [8]float64
	for i := range 8 {
		x[i] = math.Float64frombits(le.Uint64(xb[i*8:]))
		y[i] = math.Float64frombits(le.Uint64(yb[i*8:]))
	}
	for i := range 8 {
		if (xEnable>>(i*8))&1 == 0 {
			continue
		}
		if operand&amxFMAVectorProd != 0 {
			zv := math.Float64frombits(le.Uint64(st.z[zRow][i*8:]))
			le.PutUint64(st.z[zRow][i*8:], math.Float64bits(amxFMA64ALU(x[i], y[i], zv, operand)))
		} else {
			for j := range 8 {
				if (yEnable>>(j*8))&1 == 0 {
					continue
				}
				row := uint64(j*8) + (zRow & 7)
				zv := math.Float64frombits(le.Uint64(st.z[row][i*8:]))
				le.PutUint64(st.z[row][i*8:], math.Float64bits(amxFMA64ALU(x[i], y[j], zv, operand)))
			}
		}
	}
}

func amxFMS64(st *amxState, operand uint64) {
	zRow := (operand >> 20) & 63
	xEnable := amxParseWritemask(operand>>41, 8, 7)
	yEnable := amxParseWritemask(operand>>32, 8, 7)
	var xb, yb [64]byte
	amxLoadXYSlice(&xb, &st.x, operand>>10)
	amxLoadXYSlice(&yb, &st.y, operand)
	var x, y [8]float64
	for i := range 8 {
		x[i] = math.Float64frombits(le.Uint64(xb[i*8:]))
		y[i] = math.Float64frombits(le.Uint64(yb[i*8:]))
	}
	for i := range 8 {
		if (xEnable>>(i*8))&1 == 0 {
			continue
		}
		if operand&amxFMAVectorProd != 0 {
			zv := math.Float64frombits(le.Uint64(st.z[zRow][i*8:]))
			le.PutUint64(st.z[zRow][i*8:], math.Float64bits(amxFMS64ALU(x[i], y[i], zv, operand)))
		} else {
			for j := range 8 {
				if (yEnable>>(j*8))&1 == 0 {
					continue
				}
				row := uint64(j*8) + (zRow & 7)
				zv := math.Float64frombits(le.Uint64(st.z[row][i*8:]))
				le.PutUint64(st.z[row][i*8:], math.Float64bits(amxFMS64ALU(x[i], y[j], zv, operand)))
			}
		}
	}
}

func amxLoadF32Inputs(dst *[16]float32, pool *[512]byte, offset uint64, fp16, negateNaN bool) {
	var b [64]byte
	amxLoadXYSlice(&b, pool, offset)
	for i := range 16 {
		if fp16 {
			v := f16ToF32(le.Uint16(b[i*4:]))
			if negateNaN && v != v {
				v = -v
			}
			dst[i] = v
		} else {
			dst[i] = math.Float32frombits(le.Uint32(b[i*4:]))
		}
	}
}

func amxFMA32(st *amxState, operand uint64) {
	zRow := (operand >> 20) & 63
	xEnable := amxParseWritemask(operand>>41, 4, 7)
	yEnable := amxParseWritemask(operand>>32, 4, 7)
	var x, y [16]float32
	amxLoadF32Inputs(&x, &st.x, operand>>10, operand&amxFMA32XFP16 != 0, false)
	amxLoadF32Inputs(&y, &st.y, operand, operand&amxFMA32YFP16 != 0, false)
	for i := range 16 {
		if (xEnable>>(i*4))&1 == 0 {
			continue
		}
		if operand&amxFMAVectorProd != 0 {
			zv := math.Float32frombits(le.Uint32(st.z[zRow][i*4:]))
			le.PutUint32(st.z[zRow][i*4:], math.Float32bits(amxFMA32ALU(x[i], y[i], zv, operand)))
		} else {
			for j := range 16 {
				if (yEnable>>(j*4))&1 == 0 {
					continue
				}
				row := uint64(j*4) + (zRow & 3)
				zv := math.Float32frombits(le.Uint32(st.z[row][i*4:]))
				le.PutUint32(st.z[row][i*4:], math.Float32bits(amxFMA32ALU(x[i], y[j], zv, operand)))
			}
		}
	}
}

func amxFMS32(st *amxState, operand uint64) {
	zRow := (operand >> 20) & 63
	xEnable := amxParseWritemask(operand>>41, 4, 7)
	yEnable := amxParseWritemask(operand>>32, 4, 7)
	var x, y [16]float32
	amxLoadF32Inputs(&x, &st.x, operand>>10, operand&amxFMA32XFP16 != 0, true)
	amxLoadF32Inputs(&y, &st.y, operand, operand&amxFMA32YFP16 != 0, true)
	for i := range 16 {
		if (xEnable>>(i*4))&1 == 0 {
			continue
		}
		if operand&amxFMAVectorProd != 0 {
			zv := math.Float32frombits(le.Uint32(st.z[zRow][i*4:]))
			le.PutUint32(st.z[zRow][i*4:], math.Float32bits(amxFMS32ALU(x[i], y[i], zv, operand)))
		} else {
			for j := range 16 {
				if (yEnable>>(j*4))&1 == 0 {
					continue
				}
				row := uint64(j*4) + (zRow & 3)
				zv := math.Float32frombits(le.Uint32(st.z[row][i*4:]))
				le.PutUint32(st.z[row][i*4:], math.Float32bits(amxFMS32ALU(x[i], y[j], zv, operand)))
			}
		}
	}
}

func amxFMA16(st *amxState, operand uint64) {
	zRow := (operand >> 20) & 63
	xEnable := amxParseWritemask(operand>>41, 2, 7)
	yEnable := amxParseWritemask(operand>>32, 2, 7)
	var xb, yb [64]byte
	amxLoadXYSlice(&xb, &st.x, operand>>10)
	amxLoadXYSlice(&yb, &st.y, operand)
	var x, y [32]uint16
	for i := range 32 {
		x[i] = le.Uint16(xb[i*2:])
		y[i] = le.Uint16(yb[i*2:])
	}
	for i := range 32 {
		if (xEnable>>(i*2))&1 == 0 {
			continue
		}
		if operand&amxFMAVectorProd != 0 {
			zv := le.Uint16(st.z[zRow][i*2:])
			le.PutUint16(st.z[zRow][i*2:], amxFMA16ALU(x[i], y[i], zv, operand))
		} else {
			for j := range 32 {
				if (yEnable>>(j*2))&1 == 0 {
					continue
				}
				if operand&amxFMAWiden1632 != 0 {
					row := uint64(j*2) + uint64(i&1)
					off := (i >> 1) * 4
					zv := math.Float32frombits(le.Uint32(st.z[row][off:]))
					le.PutUint32(st.z[row][off:], math.Float32bits(amxFMA32ALU(f16ToF32(x[i]), f16ToF32(y[j]), zv, operand)))
				} else {
					row := uint64(j*2) + (zRow & 1)
					zv := le.Uint16(st.z[row][i*2:])
					le.PutUint16(st.z[row][i*2:], amxFMA16ALU(x[i], y[j], zv, operand))
				}
			}
		}
	}
}

func amxFMS16(st *amxState, operand uint64) {
	zRow := (operand >> 20) & 63
	xEnable := amxParseWritemask(operand>>41, 2, 7)
	yEnable := amxParseWritemask(operand>>32, 2, 7)
	var xb, yb [64]byte
	amxLoadXYSlice(&xb, &st.x, operand>>10)
	amxLoadXYSlice(&yb, &st.y, operand)
	var x, y [32]uint16
	for i := range 32 {
		x[i] = le.Uint16(xb[i*2:])
		y[i] = le.Uint16(yb[i*2:])
	}
	for i := range 32 {
		if (xEnable>>(i*2))&1 == 0 {
			continue
		}
		if operand&amxFMAVectorProd != 0 {
			zv := le.Uint16(st.z[zRow][i*2:])
			le.PutUint16(st.z[zRow][i*2:], amxFMS16ALU(x[i], y[i], zv, operand))
		} else {
			for j := range 32 {
				if (yEnable>>(j*2))&1 == 0 {
					continue
				}
				if operand&amxFMAWiden1632 != 0 {
					row := uint64(j*2) + uint64(i&1)
					off := (i >> 1) * 4
					zv := math.Float32frombits(le.Uint32(st.z[row][off:]))
					xv := f16ToF32(x[i])
					if xv != xv {
						xv = -xv
					}
					yv := f16ToF32(y[j])
					if yv != yv {
						yv = -yv
					}
					le.PutUint32(st.z[row][off:], math.Float32bits(amxFMS32ALU(xv, yv, zv, operand)))
				} else {
					row := uint64(j*2) + (zRow & 1)
					zv := le.Uint16(st.z[row][i*2:])
					le.PutUint16(st.z[row][i*2:], amxFMS16ALU(x[i], y[j], zv, operand))
				}
			}
		}
	}
}

func amxMAC32ALU(x, y, z int64, operand uint64) int64 {
	if operand&amxMACXInt8 != 0 {
		x = int64(int8(x))
	}
	if operand&amxMACYInt8 != 0 {
		y = int64(int8(y))
	}
	var val int64
	switch (operand >> 28) & 3 {
	case 1:
		val = x
	case 2:
		val = y
	case 3:
		val = 0
	default:
		val = x * y
	}
	shift := uint32((operand >> 55) & 0x1F)
	val >>= shift
	if operand&amxMACSkipZ == 0 {
		val += z
	}
	return val
}

func amxMAC16(st *amxState, operand uint64) {
	zRow := (operand >> 20) & 63
	xEnable := amxParseWritemask(operand>>41, 2, 7)
	yEnable := amxParseWritemask(operand>>32, 2, 7)
	var xb, yb [64]byte
	amxLoadXYSlice(&xb, &st.x, operand>>10)
	amxLoadXYSlice(&yb, &st.y, operand)
	var x, y [32]int16
	for i := range 32 {
		x[i] = int16(le.Uint16(xb[i*2:]))
		y[i] = int16(le.Uint16(yb[i*2:]))
	}
	for i := range 32 {
		if (xEnable>>(i*2))&1 == 0 {
			continue
		}
		if operand&amxFMAVectorProd != 0 {
			zv := int64(int16(le.Uint16(st.z[zRow][i*2:])))
			le.PutUint16(st.z[zRow][i*2:], uint16(amxMAC32ALU(int64(x[i]), int64(y[i]), zv, operand)))
		} else {
			for j := range 32 {
				if (yEnable>>(j*2))&1 == 0 {
					continue
				}
				if operand&amxFMAWiden1632 != 0 {
					row := uint64(j*2) + uint64(i&1)
					off := (i >> 1) * 4
					zv := int64(int32(le.Uint32(st.z[row][off:])))
					le.PutUint32(st.z[row][off:], uint32(amxMAC32ALU(int64(x[i]), int64(y[j]), zv, operand)))
				} else {
					row := uint64(j*2) + (zRow & 1)
					zv := int64(int16(le.Uint16(st.z[row][i*2:])))
					le.PutUint16(st.z[row][i*2:], uint16(amxMAC32ALU(int64(x[i]), int64(y[j]), zv, operand)))
				}
			}
		}
	}
}

// ---- 18..22: vecint, vecfp, matint, matfp, genlut ----

const (
	amxIndexedLoad     = uint64(1) << 53
	amxIndexedLoadY    = uint64(1) << 47
	amxIndexedLoad4Bit = uint64(1) << 48
)

func amxLoadXYIndexed(dst *[64]byte, table []byte, ibits, ebits uint32) {
	var tmp [48]byte
	copy(tmp[:], dst[:48])
	ebytes := ebits / 8
	imask := (uint64(1) << ibits) - 1
	for doff, soff := uint32(0), uint32(0); doff < 64; {
		b := le.Uint64(tmp[soff:])
		soff += ibits
		for range 8 {
			toff := uint32(((b & imask) * uint64(ebytes)) & 0x3F)
			copy(dst[doff:doff+ebytes], table[toff:toff+ebytes])
			b >>= ibits
			doff += ebytes
		}
	}
}

func amxVecFPALUBF16(x, y, z uint16, alumode int) uint16 {
	switch alumode {
	case 0:
		return bf16FMA(x, y, z)
	case 1:
		return bf16FMA(x^0x8000, y, z)
	case 4:
		if x == 0 || int16(x) <= -128 {
			return 0
		}
		return y
	case 5:
		return bf16Min(x, z)
	case 7:
		return bf16Max(x, z)
	case 10:
		return bf16FMA(x, y, 0x8000)
	case 11:
		return bf16FMA(x, bf16One, z)
	case 12:
		return bf16FMA(bf16One, y, z)
	default:
		return z
	}
}

func amxVecFPALU16(x, y, z uint16, alumode int) uint16 {
	switch alumode {
	case 0:
		return f16FMA(x, y, z)
	case 1:
		return f16FMA(x^0x8000, y, z)
	case 4:
		if f16ToF32(x) <= 0 {
			return 0
		}
		return y
	case 5:
		return f16Min(x, z)
	case 7:
		return f16Max(x, z)
	case 10:
		return f16Mul(x, y)
	case 11:
		return f16Add(z, x)
	case 12:
		return f16Add(z, y)
	default:
		return z
	}
}

func amxVecFPALU32(x, y, z float32, alumode int) float32 {
	switch alumode {
	case 0:
		return f32FMA(x, y, z)
	case 1:
		return f32FMS(x, y, z)
	case 4:
		if x <= 0 {
			return 0
		}
		return y
	case 5:
		return f32Min(x, z)
	case 7:
		return f32Max(x, z)
	case 10:
		return f32Canon(x * y)
	case 11:
		return f32Canon(z + x)
	case 12:
		return f32Canon(z + y)
	default:
		return z
	}
}

func amxVecFPALU64(x, y, z float64, alumode int) float64 {
	switch alumode {
	case 0:
		return f64FMA(x, y, z)
	case 1:
		return f64FMS(x, y, z)
	case 4:
		if x <= 0 {
			return 0
		}
		return y
	case 5:
		return f64Min(x, z)
	case 7:
		return f64Max(x, z)
	case 10:
		return f64Canon(x * y)
	case 11:
		return f64Canon(z + x)
	case 12:
		return f64Canon(z + y)
	default:
		return z
	}
}

func amxFPModes(operand uint64, ver int) (xybits, zbits uint32, bf16 bool) {
	switch (operand >> 42) & 0xF {
	case 0:
		if ver >= amxVerM2 {
			return 16, 16, true
		}
		return 16, 16, false
	case 1:
		if ver >= amxVerM2 {
			return 16, 32, true
		}
		return 16, 16, false
	case 3:
		return 16, 32, false
	case 4:
		return 32, 32, false
	case 7:
		return 64, 64, false
	default:
		return 16, 16, false
	}
}

func amxVecFP(st *amxState, operand uint64, ver int) {
	if (operand>>54)&7 != 0 {
		return
	}
	operand &^= uint64(1) << 37

	alumode := 0
	if operand&amxIndexedLoad == 0 {
		alumode = int((operand >> 47) & 0x3F)
	}
	switch alumode {
	case 0, 1, 4, 5, 7:
	case 10, 11, 12:
		if ver < amxVerM2 {
			return
		}
	default:
		return
	}

	xybits, zbits, bf16 := amxFPModes(operand, ver)
	xybytes := xybits / 8

	zRow := operand >> 20
	zStep, xStep, yStep := uint64(64), uint64(64), uint64(64)
	ximask := uint32(0xFFFFFFFF)
	xOffset := operand >> 10
	yOffset := operand
	ibits := uint32(2)
	if operand&amxIndexedLoad4Bit != 0 {
		ibits = 4
	}
	if ver >= amxVerM2 && operand&(uint64(1)<<31) != 0 {
		bmode := (operand >> 32) & 7
		operand &^= 0x1FF << 32
		switch bmode {
		case 1:
			operand |= 3 << 32
		case 2:
			xStep = 0
		case 3:
			yStep = 0
		case 4:
			operand |= 4 << 32
		case 5:
			operand |= 5 << 32
		case 6:
			xStep = 0
			ximask = 0
		case 7:
			yStep = 0
			operand |= 1 << 38
		}
		if zRow&32 != 0 {
			zStep = 16
		} else {
			zStep = 32
		}
		if ver >= amxVerM4 {
			idxAlign := uint64(512*ibits) / (uint64(xybytes) * zStep)
			if operand&amxIndexedLoad != 0 && operand&amxIndexedLoadY == 0 {
				xOffset &= ^uint64(63) | ^(idxAlign - 1)
			} else if bmode == 6 {
				xOffset &^= uint64(xybytes - 1)
			} else {
				xOffset &^= 63
			}
			if operand&amxIndexedLoad != 0 && operand&amxIndexedLoadY != 0 {
				yOffset &= ^uint64(63) | ^(idxAlign - 1)
			} else if bmode == 7 {
				yOffset &^= uint64(xybytes - 1)
			} else {
				yOffset &^= 63
			}
		}
	}
	if operand&amxIndexedLoad != 0 {
		if operand&amxIndexedLoadY != 0 {
			yStep = yStep * uint64(ibits) / uint64(xybits)
		} else {
			xStep = xStep * uint64(ibits) / uint64(xybits)
		}
	}

	for zRow &= zStep - 1; zRow <= 63; zRow += zStep {
		var x, y [64]byte
		amxLoadXYSlice(&x, &st.x, xOffset)
		xOffset += xStep
		amxLoadXYSlice(&y, &st.y, yOffset)
		yOffset += yStep
		if operand&amxIndexedLoad != 0 {
			srcReg := ((operand >> 49) & 7) * 64
			if operand&amxIndexedLoadY != 0 {
				amxLoadXYIndexed(&y, st.y[srcReg:srcReg+64], ibits, xybits)
			} else {
				amxLoadXYIndexed(&x, st.x[srcReg:srcReg+64], ibits, xybits)
			}
		}
		amxShuffleXY(&x, uint32((operand>>29)&3), xybytes)
		amxShuffleXY(&y, uint32((operand>>27)&3), xybytes)

		xEnable := amxParseWritemask(operand>>32, xybytes, 9)
		broadcastY := ((operand >> 38) & 7) == 1
		zeroOut := false
		if broadcastY {
			xEnable = ^uint64(0)
		} else if ((operand >> 38) & 7) == 0 {
			switch (operand >> 32) & 0x3F {
			case 3:
				zeroOut = true
			case 4:
				clear(x[:])
			case 5:
				clear(y[:])
			}
		}

		switch {
		case zbits == 16 && bf16:
			for i := uint32(0); i < 32; i++ {
				if (xEnable>>(i*2))&1 == 0 {
					continue
				}
				j := i
				if broadcastY {
					j = uint32((operand >> 32) & 0x1F)
				}
				var res uint16
				if !zeroOut {
					zv := le.Uint16(st.z[zRow][i*2:])
					res = amxVecFPALUBF16(le.Uint16(x[(i&ximask)*2:]), le.Uint16(y[j*2:]), zv, alumode)
				}
				le.PutUint16(st.z[zRow][i*2:], res)
			}
		case zbits == 16:
			for i := uint32(0); i < 32; i++ {
				if (xEnable>>(i*2))&1 == 0 {
					continue
				}
				j := i
				if broadcastY {
					j = uint32((operand >> 32) & 0x1F)
				}
				var res uint16
				if !zeroOut {
					zv := le.Uint16(st.z[zRow][i*2:])
					res = amxVecFPALU16(le.Uint16(x[(i&ximask)*2:]), le.Uint16(y[j*2:]), zv, alumode)
				}
				le.PutUint16(st.z[zRow][i*2:], res)
			}
		case zbits == 32 && xybits == 16:
			for i := uint32(0); i < 32; i++ {
				if (xEnable>>(i*2))&1 == 0 {
					continue
				}
				j := i
				if broadcastY {
					j = uint32((operand >> 32) & 0x1F)
				}
				row := amxBitSelect(zRow, uint64(i), 1)
				off := (i >> 1) * 4
				var res float32
				if !zeroOut {
					zv := math.Float32frombits(le.Uint32(st.z[row][off:]))
					var xf, yf float32
					if bf16 {
						xf = bf16ToF32(le.Uint16(x[(i&ximask)*2:]))
						yf = bf16ToF32(le.Uint16(y[j*2:]))
					} else {
						xf = f16ToF32(le.Uint16(x[(i&ximask)*2:]))
						yf = f16ToF32(le.Uint16(y[j*2:]))
					}
					res = amxVecFPALU32(xf, yf, zv, alumode)
				}
				le.PutUint32(st.z[row][off:], math.Float32bits(res))
			}
		case zbits == 32 && xybits == 32:
			for i := uint32(0); i < 16; i++ {
				if (xEnable>>(i*4))&1 == 0 {
					continue
				}
				j := i
				if broadcastY {
					j = uint32((operand >> 32) & 0xF)
				}
				var res float32
				if !zeroOut {
					zv := math.Float32frombits(le.Uint32(st.z[zRow][i*4:]))
					xf := math.Float32frombits(le.Uint32(x[(i&ximask)*4:]))
					yf := math.Float32frombits(le.Uint32(y[j*4:]))
					res = amxVecFPALU32(xf, yf, zv, alumode)
				}
				le.PutUint32(st.z[zRow][i*4:], math.Float32bits(res))
			}
		default: // 64-bit
			for i := uint32(0); i < 8; i++ {
				if (xEnable>>(i*8))&1 == 0 {
					continue
				}
				j := i
				if broadcastY {
					j = uint32((operand >> 32) & 7)
				}
				var res float64
				if !zeroOut {
					zv := math.Float64frombits(le.Uint64(st.z[zRow][i*8:]))
					xf := math.Float64frombits(le.Uint64(x[(i&ximask)*8:]))
					yf := math.Float64frombits(le.Uint64(y[j*8:]))
					res = amxVecFPALU64(xf, yf, zv, alumode)
				}
				le.PutUint64(st.z[zRow][i*8:], math.Float64bits(res))
			}
		}
	}
}

func amxMatFP(st *amxState, operand uint64, ver int) {
	if (operand>>54)&7 != 0 {
		return
	}
	operand &^= (uint64(1) << 37) | (uint64(1) << 63)

	alumode := 0
	if operand&amxIndexedLoad == 0 {
		alumode = int((operand >> 47) & 0x3F)
	}
	if alumode == 2 || alumode == 3 || alumode >= 5 {
		return
	}

	xybits, zbits, bf16 := amxFPModes(operand, ver)
	xybytes := xybits / 8

	var x, y [64]byte
	amxLoadXYSlice(&x, &st.x, operand>>10)
	amxLoadXYSlice(&y, &st.y, operand)
	if operand&amxIndexedLoad != 0 {
		srcReg := ((operand >> 49) & 7) * 64
		ibits := uint32(2)
		if operand&amxIndexedLoad4Bit != 0 {
			ibits = 4
		}
		if operand&amxIndexedLoadY != 0 {
			amxLoadXYIndexed(&y, st.y[srcReg:srcReg+64], ibits, xybits)
		} else {
			amxLoadXYIndexed(&x, st.x[srcReg:srcReg+64], ibits, xybits)
		}
	}
	amxShuffleXY(&x, uint32((operand>>29)&3), xybytes)
	amxShuffleXY(&y, uint32((operand>>27)&3), xybytes)

	xEnable := amxParseWritemask(operand>>32, xybytes, 9)
	yEnable := amxParseWritemask((((operand>>23)&7)<<6)|(operand>>58), xybytes, 9)
	zeroOut := false
	if ((operand >> 38) & 7) == 0 {
		switch (operand >> 32) & 0x3F {
		case 3:
			zeroOut = true
		case 4, 5:
			clear(x[:])
		}
	}
	if ((operand >> 23) & 7) == 0 {
		switch (operand >> 58) & 0x3F {
		case 3:
			zeroOut = true
		case 4, 5:
			clear(y[:])
		}
	}

	zRow := (operand >> 20) & 7
	switch {
	case zbits == 16 && bf16:
		for j := uint32(0); j < 32; j++ {
			if (yEnable>>(j*2))&1 == 0 {
				continue
			}
			row := amxBitSelect(uint64(j*2), zRow, 1)
			yv := le.Uint16(y[j*2:])
			for i := uint32(0); i < 32; i++ {
				if (xEnable>>(i*2))&1 == 0 {
					continue
				}
				var res uint16
				if !zeroOut {
					zv := le.Uint16(st.z[row][i*2:])
					res = amxVecFPALUBF16(le.Uint16(x[i*2:]), yv, zv, alumode)
				}
				le.PutUint16(st.z[row][i*2:], res)
			}
		}
	case zbits == 16:
		for j := uint32(0); j < 32; j++ {
			if (yEnable>>(j*2))&1 == 0 {
				continue
			}
			row := amxBitSelect(uint64(j*2), zRow, 1)
			yv := le.Uint16(y[j*2:])
			for i := uint32(0); i < 32; i++ {
				if (xEnable>>(i*2))&1 == 0 {
					continue
				}
				var res uint16
				if !zeroOut {
					zv := le.Uint16(st.z[row][i*2:])
					res = amxVecFPALU16(le.Uint16(x[i*2:]), yv, zv, alumode)
				}
				le.PutUint16(st.z[row][i*2:], res)
			}
		}
	case zbits == 32 && xybits == 16:
		for j := uint32(0); j < 32; j++ {
			if (yEnable>>(j*2))&1 == 0 {
				continue
			}
			var yf float32
			if bf16 {
				yf = bf16ToF32(le.Uint16(y[j*2:]))
			} else {
				yf = f16ToF32(le.Uint16(y[j*2:]))
			}
			for i := uint32(0); i < 32; i++ {
				if (xEnable>>(i*2))&1 == 0 {
					continue
				}
				row := amxBitSelect(uint64(j*2), uint64(i), 1)
				off := (i >> 1) * 4
				var res float32
				if !zeroOut {
					zv := math.Float32frombits(le.Uint32(st.z[row][off:]))
					var xf float32
					if bf16 {
						xf = bf16ToF32(le.Uint16(x[i*2:]))
					} else {
						xf = f16ToF32(le.Uint16(x[i*2:]))
					}
					res = amxVecFPALU32(xf, yf, zv, alumode)
				}
				le.PutUint32(st.z[row][off:], math.Float32bits(res))
			}
		}
	case zbits == 32 && xybits == 32:
		for j := uint32(0); j < 16; j++ {
			if (yEnable>>(j*4))&1 == 0 {
				continue
			}
			row := amxBitSelect(uint64(j*4), zRow, 3)
			yf := math.Float32frombits(le.Uint32(y[j*4:]))
			for i := uint32(0); i < 16; i++ {
				if (xEnable>>(i*4))&1 == 0 {
					continue
				}
				var res float32
				if !zeroOut {
					zv := math.Float32frombits(le.Uint32(st.z[row][i*4:]))
					xf := math.Float32frombits(le.Uint32(x[i*4:]))
					res = amxVecFPALU32(xf, yf, zv, alumode)
				}
				le.PutUint32(st.z[row][i*4:], math.Float32bits(res))
			}
		}
	default: // 64-bit
		for j := uint32(0); j < 8; j++ {
			if (yEnable>>(j*8))&1 == 0 {
				continue
			}
			row := amxBitSelect(uint64(j*8), zRow, 7)
			yf := math.Float64frombits(le.Uint64(y[j*8:]))
			for i := uint32(0); i < 8; i++ {
				if (xEnable>>(i*8))&1 == 0 {
					continue
				}
				var res float64
				if !zeroOut {
					zv := math.Float64frombits(le.Uint64(st.z[row][i*8:]))
					xf := math.Float64frombits(le.Uint64(x[i*8:]))
					res = amxVecFPALU64(xf, yf, zv, alumode)
				}
				le.PutUint64(st.z[row][i*8:], math.Float64bits(res))
			}
		}
	}
}

const (
	amxVecIntRoundingShift = uint64(1) << 29
	amxVecIntSaturate      = uint64(1) << 30
	amxVecIntSignedOutput  = uint64(1) << 26
	amxVecIntSignedZ       = uint64(1) << 63
	amxVecIntSignedX       = uint64(1) << 63
	amxVecIntSignedY       = uint64(1) << 26
	amxMatIntEnableMaskIsY = uint64(1) << 25
)

func amxVecIntALUMode4(val int64, satbits uint32, operand uint64) int64 {
	shift := uint32((operand >> 58) & 0x1F)
	if shift != 0 && operand&amxVecIntRoundingShift != 0 {
		val += int64(uint64(1) << (shift - 1))
	}
	val >>= shift
	if operand&amxVecIntSaturate != 0 {
		if operand&amxVecIntSignedOutput != 0 {
			satbits--
		}
		hi := int64(uint64(1) << satbits)
		if operand&amxVecIntSignedZ != 0 {
			lo := int64(0)
			if operand&amxVecIntSignedOutput != 0 {
				lo = -hi
			}
			if val < lo {
				val = lo
			}
			if val >= hi {
				val = hi - 1
			}
		} else if uint64(val) >= uint64(hi) {
			val = hi - 1
		}
	}
	return val
}

func amxVecIntALU(x, y, z int64, alumode int, shift uint32) int64 {
	var val int64
	switch alumode {
	case 2, 3:
		val = x + y
	case 5, 6:
		val = x*y + int64(uint64(1)<<(shift-1))
	case 9:
		return z + int64(bits.OnesCount64((^uint64(x^y))<<shift))
	case 11:
		val = x
	case 12:
		val = y
	default:
		val = x * y
	}
	val >>= shift
	if alumode == 1 || alumode == 3 || alumode == 6 {
		val = -val
	}
	if alumode != 10 {
		val += z
	}
	if alumode == 5 || alumode == 6 {
		if val > 32767 {
			val = 32767
		}
		if val < -32768 {
			val = -32768
		}
	}
	return val
}

func amxVecInt(st *amxState, operand uint64, ver int) {
	if (operand>>54)&7 != 0 {
		return
	}

	zRow := operand >> 20
	zStep, xStep, yStep := uint64(64), uint64(64), uint64(64)
	ximask := uint32(0xFFFFFFFF)
	if ver >= amxVerM2 && operand&(uint64(1)<<31) != 0 {
		bmode := (operand >> 32) & 7
		operand &^= 0x1FF << 32
		switch bmode {
		case 1:
			operand |= 3 << 32
		case 2:
			xStep = 0
		case 3:
			yStep = 0
		case 4:
			operand |= 4 << 32
		case 5:
			operand |= 5 << 32
		case 6:
			xStep = 0
			ximask = 0
		case 7:
			yStep = 0
			operand |= 1 << 38
		}
		if zRow&32 != 0 {
			zStep = 16
		} else {
			zStep = 32
		}
	}
	zRow &= zStep - 1
	omask := int64(-1)
	if ((operand >> 32) & 0x1FF) == 3 {
		omask = 0
	}
	broadcastY := ((operand >> 38) & 7) == 1
	alumode := 0
	if operand&amxIndexedLoad == 0 {
		alumode = int((operand >> 47) & 0x3F)
	}
	shift := uint32((operand >> 58) & 0x1F)

	var xbits, ybits, zbits, satbits uint32
	switch {
	case alumode == 4:
		switch (operand >> 42) & 0xF {
		case 3:
			zbits, satbits = 32, 16
		case 4:
			zbits, satbits = 32, 32
		case 9:
			zbits, satbits = 8, 8
		case 10:
			zbits, satbits = 32, 8
		case 11:
			zbits, satbits = 16, 8
		default:
			zbits, satbits = 16, 16
		}
	case alumode == 5 || alumode == 6:
		xbits, ybits, zbits = 16, 16, 16
		shift = 15
	default:
		switch (operand >> 42) & 0xF {
		case 3:
			xbits, ybits, zbits = 16, 16, 32
		case 10:
			xbits, ybits, zbits = 8, 8, 32
		case 11:
			xbits, ybits, zbits = 8, 8, 16
		case 12:
			xbits, ybits, zbits = 8, 16, 32
		case 13:
			xbits, ybits, zbits = 16, 8, 32
		default:
			xbits, ybits, zbits = 16, 16, 16
		}
	}
	xbytes, ybytes, zbytes := xbits/8, ybits/8, zbits/8

	if alumode == 4 {
		var zsignext uint32
		if operand&amxVecIntSignedZ != 0 {
			zsignext = 64 - zbits
		}
		colEnable := amxParseWritemask(operand>>32, zbytes, 9)
		if broadcastY {
			colEnable = ^uint64(0)
		}
		for ; zRow <= 63; zRow += zStep {
			for i := uint32(0); i < 64; i += zbytes {
				if (colEnable>>i)&1 == 0 {
					continue
				}
				val := amxLoadInt(st.z[zRow][i:], zbytes, zsignext)
				val = amxVecIntALUMode4(val, satbits, operand)
				amxStoreInt(st.z[zRow][i:], zbytes, val&omask)
			}
		}
		return
	}
	if alumode >= 7 && !(ver >= amxVerM2 && (alumode == 10 || alumode == 11 || alumode == 12)) {
		return
	}

	xOffset := operand >> 10
	yOffset := operand
	ibits := uint32(2)
	if operand&amxIndexedLoad4Bit != 0 {
		ibits = 4
	}
	if operand&amxIndexedLoad != 0 {
		if operand&amxIndexedLoadY != 0 {
			yStep = yStep * uint64(ibits) / uint64(ybits)
		} else {
			xStep = xStep * uint64(ibits) / uint64(xbits)
		}
	}
	if ver >= amxVerM4 && zStep < 64 {
		if operand&amxIndexedLoad != 0 && operand&amxIndexedLoadY == 0 {
			idxAlign := uint64(512*ibits) / (uint64(xbytes) * zStep)
			xOffset &= ^uint64(63) | ^(idxAlign - 1)
		} else if ximask == 0 {
			xOffset &^= uint64(xbytes - 1)
		} else {
			xOffset &^= 63
		}
		if operand&amxIndexedLoad != 0 && operand&amxIndexedLoadY != 0 {
			idxAlign := uint64(512*ibits) / (uint64(ybytes) * zStep)
			yOffset &= ^uint64(63) | ^(idxAlign - 1)
		} else if broadcastY {
			yOffset &^= uint64(ybytes - 1)
		} else {
			yOffset &^= 63
		}
	}

	var xsignext, ysignext uint32
	if operand&amxVecIntSignedX != 0 {
		xsignext = 64 - xbits
	}
	if operand&amxVecIntSignedY != 0 {
		ysignext = 64 - ybits
	}
	zsignext := 64 - zbits
	step := min(xbytes, ybytes)
	zmask := uint64((zbytes / step) - 1)

	for ; zRow <= 63; zRow += zStep {
		var x, y [64]byte
		amxLoadXYSlice(&x, &st.x, xOffset)
		xOffset += xStep
		amxLoadXYSlice(&y, &st.y, yOffset)
		yOffset += yStep
		if operand&amxIndexedLoad != 0 {
			srcReg := ((operand >> 49) & 7) * 64
			if operand&amxIndexedLoadY != 0 {
				amxLoadXYIndexed(&y, st.y[srcReg:srcReg+64], ibits, ybits)
			} else {
				amxLoadXYIndexed(&x, st.x[srcReg:srcReg+64], ibits, xbits)
			}
		}
		amxShuffleXY(&x, uint32((operand>>29)&3), xbytes)
		amxShuffleXY(&y, uint32((operand>>27)&3), ybytes)

		xEnable := amxParseWritemask(operand>>32, xbytes, 9)
		yEnable := amxParseWritemask(operand>>32, ybytes, 9)
		if broadcastY {
			xEnable = ^uint64(0)
			yEnable = ^uint64(0)
		} else if ((operand >> 38) & 7) == 0 {
			switch (operand >> 32) & 0x3F {
			case 4:
				clear(x[:])
			case 5:
				clear(y[:])
			}
		}

		for i := uint32(0); i < 64; i += step {
			xi := i &^ (xbytes - 1) & ximask
			if (xEnable>>xi)&1 == 0 {
				continue
			}
			var yj uint32
			if broadcastY {
				yj = uint32(((operand >> 32) * uint64(ybytes)) & 0x3F)
			} else {
				yj = i &^ (ybytes - 1)
			}
			if (yEnable>>yj)&1 == 0 {
				continue
			}
			xv := amxLoadInt(x[xi:], xbytes, xsignext)
			yv := amxLoadInt(y[yj:], ybytes, ysignext)
			row := amxBitSelect(zRow, uint64(i/step), zmask)
			zOff := i &^ (zbytes - 1)
			zv := amxLoadInt(st.z[row][zOff:], zbytes, zsignext)
			res := amxVecIntALU(xv, yv, zv, alumode, shift) & omask
			amxStoreInt(st.z[row][zOff:], zbytes, res)
		}
	}
}

func amxMatInt(st *amxState, operand uint64, ver int) {
	if (operand>>55)&3 != 0 {
		return
	}
	if operand&(uint64(1)<<54) != 0 && operand&amxIndexedLoad == 0 {
		return
	}

	zRow := (operand >> 20) & 3
	omask := int64(-1)
	if ((operand >> 32) & 0x1FF) == 3 {
		omask = 0
	}
	alumode := amxMatIntAluMode(operand)
	shift := uint32((operand >> 58) & 0x1F)

	var xbits, ybits, zbits, satbits uint32
	switch {
	case alumode == 4:
		switch (operand >> 42) & 0xF {
		case 3:
			zbits, satbits = 32, 16
		case 4:
			zbits, satbits = 32, 32
		case 10:
			zbits, satbits = 32, 8
		case 11:
			zbits, satbits = 16, 8
		default:
			zbits, satbits = 16, 16
		}
	case alumode == 5 || alumode == 6:
		xbits, ybits, zbits = 16, 16, 16
		shift = 15
	case alumode == 8:
		switch (operand >> 42) & 0xF {
		case 10:
			xbits, ybits, zbits = 8, 8, 32
		case 12:
			if ver >= amxVerM3 {
				xbits, ybits, zbits = 8, 16, 32
			} else {
				xbits, ybits, zbits = 8, 8, 16
			}
		default:
			xbits, ybits, zbits = 8, 8, 16
		}
	case alumode == 9:
		switch (operand >> 42) & 0xF {
		case 3:
			xbits, ybits, zbits = 16, 16, 32
		case 4:
			xbits, ybits, zbits = 32, 32, 32
		default:
			xbits, ybits, zbits = 16, 16, 16
		}
		shift = 64 - xbits
	default:
		switch (operand >> 42) & 0xF {
		case 3:
			xbits, ybits, zbits = 16, 16, 32
		default:
			xbits, ybits, zbits = 16, 16, 16
		}
	}
	xbytes, ybytes, zbytes := xbits/8, ybits/8, zbits/8

	if alumode == 4 {
		var zsignext uint32
		if operand&amxVecIntSignedZ != 0 {
			zsignext = 64 - zbits
		}
		colEnable := amxParseWritemask(operand>>32, zbytes, 9)
		maskY := operand&amxMatIntEnableMaskIsY != 0
		for j := uint32(0); j < 64; j += zbytes {
			for i := uint32(0); i < 64; i += zbytes {
				bit := i
				if maskY {
					bit = j
				}
				if (colEnable>>bit)&1 == 0 {
					continue
				}
				row := amxBitSelect(uint64(j), zRow, uint64(zbytes-1))
				val := amxLoadInt(st.z[row][i:], zbytes, zsignext)
				val = amxVecIntALUMode4(val, satbits, operand)
				amxStoreInt(st.z[row][i:], zbytes, val&omask)
			}
		}
		return
	}
	if alumode == 7 || alumode >= 10 {
		return
	}

	var x, y [64]byte
	amxLoadXYSlice(&x, &st.x, operand>>10)
	amxLoadXYSlice(&y, &st.y, operand)
	if operand&amxIndexedLoad != 0 {
		srcReg := ((operand >> 49) & 7) * 64
		ibits := uint32(2)
		if operand&amxIndexedLoad4Bit != 0 {
			ibits = 4
		}
		if operand&amxIndexedLoadY != 0 {
			amxLoadXYIndexed(&y, st.y[srcReg:srcReg+64], ibits, ybits)
		} else {
			amxLoadXYIndexed(&x, st.x[srcReg:srcReg+64], ibits, xbits)
		}
	}
	amxShuffleXY(&x, uint32((operand>>29)&3), xbytes)
	amxShuffleXY(&y, uint32((operand>>27)&3), ybytes)

	var xEnable, yEnable uint64
	if operand&amxMatIntEnableMaskIsY != 0 {
		xEnable = ^uint64(0)
		yEnable = amxParseWritemask(operand>>32, ybytes, 9)
	} else {
		xEnable = amxParseWritemask(operand>>32, xbytes, 9)
		yEnable = ^uint64(0)
	}
	if ((operand >> 38) & 7) == 0 {
		if v := (operand >> 32) & 0x3F; v == 4 || v == 5 {
			if operand&amxMatIntEnableMaskIsY != 0 {
				clear(y[:])
			} else {
				clear(x[:])
			}
		}
	}

	var xsignext, ysignext uint32
	if operand&amxVecIntSignedX != 0 {
		xsignext = 64 - xbits
	}
	if operand&amxVecIntSignedY != 0 {
		ysignext = 64 - ybits
	}
	zsignext := 64 - zbits
	zmask := uint64((zbytes / xbytes) - 1)
	step := xbytes
	if xbytes == 1 {
		step = zbytes
	}
	for j := uint32(0); j < 64; j += step {
		if (yEnable>>j)&1 == 0 {
			continue
		}
		yv := amxLoadInt(y[j:], ybytes, ysignext)
		for i := uint32(0); i < 64; i += xbytes {
			if (xEnable>>i)&1 == 0 {
				continue
			}
			xv := amxLoadInt(x[i:], xbytes, xsignext)
			row := amxBitSelect(amxBitSelect(uint64(j), zRow, uint64(xbytes-1)), uint64(i/xbytes), zmask)
			zOff := i &^ (zbytes - 1)
			zv := amxLoadInt(st.z[row][zOff:], zbytes, zsignext)
			res := amxVecIntALU(xv, yv, zv, alumode, shift) & omask
			amxStoreInt(st.z[row][zOff:], zbytes, res)
		}
	}
}

const (
	amxGenLUTTableY  = uint64(1) << 59
	amxGenLUTBF16    = uint64(1) << 30
	amxGenLUTDestZ   = uint64(1) << 26
	amxGenLUTDestY   = uint64(1) << 25
	amxGenLUTSourceY = uint64(1) << 10
)

func amxGenLUTScan(vs *[32]byte, mode uint32, xy, table *[64]byte, operand uint64, ver int) {
	switch mode {
	case 0: // f32
		for i := range 16 {
			xi := math.Float32frombits(le.Uint32(xy[i*4:]))
			v := 0
			for ; v < 16; v++ {
				if math.Float32frombits(le.Uint32(table[v*4:])) > xi {
					break
				}
			}
			vs[i] = byte(v - 1)
		}
	case 1: // f16 or bf16
		useBF16 := ver >= amxVerM2 && operand&amxGenLUTBF16 != 0
		for i := range 32 {
			var xi float32
			if useBF16 {
				xi = bf16ToF32(le.Uint16(xy[i*2:]))
			} else {
				xi = f16ToF32(le.Uint16(xy[i*2:]))
			}
			v := 0
			for ; v < 32; v++ {
				var tv float32
				if useBF16 {
					tv = bf16ToF32(le.Uint16(table[v*2:]))
				} else {
					tv = f16ToF32(le.Uint16(table[v*2:]))
				}
				if tv > xi {
					break
				}
			}
			vs[i] = byte(v - 1)
		}
	case 2: // f64
		for i := range 8 {
			xi := math.Float64frombits(le.Uint64(xy[i*8:]))
			v := 0
			for ; v < 8; v++ {
				if math.Float64frombits(le.Uint64(table[v*8:])) > xi {
					break
				}
			}
			vs[i] = byte(v - 1)
		}
	case 3: // i32
		for i := range 16 {
			xi := int32(le.Uint32(xy[i*4:]))
			v := 0
			for ; v < 16; v++ {
				if int32(le.Uint32(table[v*4:])) > xi {
					break
				}
			}
			vs[i] = byte(v - 1)
		}
	case 4: // i16
		for i := range 32 {
			xi := int16(le.Uint16(xy[i*2:]))
			v := 0
			for ; v < 32; v++ {
				if int16(le.Uint16(table[v*2:])) > xi {
					break
				}
			}
			vs[i] = byte(v - 1)
		}
	case 5: // u32
		for i := range 16 {
			xi := le.Uint32(xy[i*4:])
			v := 0
			for ; v < 16; v++ {
				if le.Uint32(table[v*4:]) > xi {
					break
				}
			}
			vs[i] = byte(v - 1)
		}
	case 6: // u16
		for i := range 32 {
			xi := le.Uint16(xy[i*2:])
			v := 0
			for ; v < 32; v++ {
				if le.Uint16(table[v*2:]) > xi {
					break
				}
			}
			vs[i] = byte(v - 1)
		}
	}
}

func amxPackBits(dst *[64]byte, bytes *[32]byte, ibits, ebits uint32) {
	imask := (uint64(1) << ibits) - 1
	if ebits == 64 {
		imask = 7
	}
	doff := uint32(0)
	boff := uint32(0)
	for etotal := uint32(0); etotal < 64; etotal += ebits {
		var packed uint64
		for i := uint32(0); i < 8; i++ {
			packed |= (uint64(bytes[boff+i]) & imask) << (i * ibits)
		}
		le.PutUint64(dst[doff:], packed)
		doff += ibits
		boff += 8
	}
	clear(dst[doff:])
}

func amxGenLUT(st *amxState, operand uint64, ver int) {
	mode := uint32((operand >> 53) & 0xF)
	srcPool := &st.x
	if operand&amxGenLUTSourceY != 0 {
		srcPool = &st.y
	}
	tblPool := &st.x
	if operand&amxGenLUTTableY != 0 {
		tblPool = &st.y
	}
	tblOff := ((operand >> 60) & 7) * 64
	var table [64]byte
	copy(table[:], tblPool[tblOff:tblOff+64])
	var xy [64]byte
	amxLoadXYSlice(&xy, srcPool, operand)

	var ibits, ebits uint32
	switch mode {
	case 0, 3, 5:
		ibits, ebits = 4, 32
	case 1, 4, 6:
		ibits, ebits = 5, 16
	case 2:
		ibits, ebits = 4, 64
	case 7:
		ibits, ebits = 2, 32
	case 8:
		ibits, ebits = 2, 16
	case 9:
		ibits, ebits = 2, 8
	case 10:
		ibits, ebits = 4, 64
	case 11:
		ibits, ebits = 4, 32
	case 12:
		ibits, ebits = 4, 16
	case 13:
		ibits, ebits = 4, 8
	case 14:
		ibits, ebits = 5, 16
	case 15:
		ibits, ebits = 5, 8
	}
	if mode <= 6 {
		var vs [32]byte
		amxGenLUTScan(&vs, mode, &xy, &table, operand, ver)
		amxPackBits(&xy, &vs, ibits, ebits)
		operand &^= amxGenLUTDestZ
	} else {
		amxLoadXYIndexed(&xy, table[:], ibits, ebits)
	}
	doff := operand >> 20
	if operand&amxGenLUTDestZ != 0 {
		st.z[doff&63] = xy
	} else if operand&amxGenLUTDestY != 0 {
		off := (doff & 7) * 64
		copy(st.y[off:off+64], xy[:])
	} else {
		off := (doff & 7) * 64
		copy(st.x[off:off+64], xy[:])
	}
}
