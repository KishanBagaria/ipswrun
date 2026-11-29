//go:build darwin && arm64

package emulator

import (
	"bytes"
	"math"
	"math/rand/v2"
	"syscall"
	"testing"
	"unsafe"
)

func runHostAMXOp(op uint64, operand uint64, x, y, z *byte)
func runHostAMXMem(op uint64, operand uint64, x, y, z *byte)

func hostAMXVersion() int {
	brand, err := syscall.Sysctl("machdep.cpu.brand_string")
	if err != nil {
		return amxVerM1
	}
	switch {
	case bytes.Contains([]byte(brand), []byte("M4")):
		return amxVerM4
	case bytes.Contains([]byte(brand), []byte("M3")):
		return amxVerM3
	case bytes.Contains([]byte(brand), []byte("M2")):
		return amxVerM2
	default:
		return amxVerM1
	}
}

func fillHostAMXState(rng *rand.Rand, mode string) amxState {
	var st amxState
	switch mode {
	case "f64":
		vals := []float64{0, -0.0, 1, -1, 0.5, -2.25, 1e-10, 1e10, 3.141592653589793, -1.7320508075688772, 1e-308, math.Inf(1), math.Inf(-1)}
		put := func(dst []byte) {
			for i := 0; i < len(dst); i += 8 {
				v := vals[rng.IntN(len(vals))]
				if rng.IntN(3) == 0 {
					v = (rng.Float64() - 0.5) * 100
				}
				le.PutUint64(dst[i:], math.Float64bits(v))
			}
		}
		put(st.x[:])
		put(st.y[:])
		for r := range 64 {
			put(st.z[r][:])
		}
	case "f32":
		vals := []float32{0, float32(math.Copysign(0, -1)), 1, -1, 0.5, -2.25, 1e-6, 1e6, 3.1415927, -0.125, float32(math.Inf(1)), float32(math.Inf(-1))}
		put := func(dst []byte) {
			for i := 0; i < len(dst); i += 4 {
				v := vals[rng.IntN(len(vals))]
				if rng.IntN(3) == 0 {
					v = float32((rng.Float64() - 0.5) * 100)
				}
				le.PutUint32(dst[i:], math.Float32bits(v))
			}
		}
		put(st.x[:])
		put(st.y[:])
		for r := range 64 {
			put(st.z[r][:])
		}
	case "f16":
		vals := []uint16{0x0000, 0x8000, 0x0001, 0x03FF, 0x0400, 0x3C00, 0xBC00, 0x4000, 0xC200, 0x3800, 0x5640, 0x7BFF, 0x7C00, 0xFC00}
		put := func(dst []byte) {
			for i := 0; i < len(dst); i += 2 {
				le.PutUint16(dst[i:], vals[rng.IntN(len(vals))])
			}
		}
		put(st.x[:])
		put(st.y[:])
		for r := range 64 {
			put(st.z[r][:])
		}
	case "bf16":
		vals := []uint16{0x0000, 0x8000, 0x0001, 0x007F, 0x0080, 0x3F80, 0xBF80, 0x4000, 0xC040, 0x3F00, 0x42C8, 0x7F7F, 0x7F80, 0xFF80}
		put := func(dst []byte) {
			for i := 0; i < len(dst); i += 2 {
				le.PutUint16(dst[i:], vals[rng.IntN(len(vals))])
			}
		}
		put(st.x[:])
		put(st.y[:])
		for r := range 64 {
			put(st.z[r][:])
		}
	default: // random bytes (integers)
		for i := range st.x {
			st.x[i] = byte(rng.Uint32())
			st.y[i] = byte(rng.Uint32())
		}
		for r := range 64 {
			for i := range st.z[r] {
				st.z[r][i] = byte(rng.Uint32())
			}
		}
	}
	return st
}

// TestAMXBitExactAgainstHostHardware compares our pure-Go AMX emulator byte-for-byte against
// this Apple Silicon Mac's real AMX hardware across all compute/extract/LUT opcodes.
func TestAMXBitExactAgainstHostHardware(t *testing.T) {
	ver := hostAMXVersion()
	rng := rand.New(rand.NewPCG(0x414d58, 0x2026))

	type tc struct {
		name    string
		op      int
		operand uint64
		data    string
		minVer  int
	}
	cases := []tc{
		// FMA64 / FMS64 (outer & vector, skip modes, writemasks)
		{"fma64_mat", 10, (3 << 20) | (64 << 10) | 128, "f64", amxVerM1},
		{"fma64_vec", 10, amxFMAVectorProd | (5 << 20) | (16 << 10) | 8, "f64", amxVerM1},
		{"fma64_skipz", 10, (1 << 27) | (2 << 20), "f64", amxVerM1},
		{"fma64_skipxy", 10, (7 << 27) | (1 << 20), "f64", amxVerM1},
		{"fma64_mask", 10, (0x21 << 41) | (0x43 << 32) | (4 << 20), "f64", amxVerM1},
		{"fms64_mat", 11, (2 << 20) | (64 << 10) | 64, "f64", amxVerM1},
		{"fms64_vec", 11, amxFMAVectorProd | (7 << 20), "f64", amxVerM1},
		{"fms64_skipz", 11, (1 << 27) | (3 << 20), "f64", amxVerM1},
		{"fms64_skipx", 11, (4 << 27) | (3 << 20), "f64", amxVerM1},
		// FMA32 / FMS32 (outer, vector, fp16 inputs, skip modes)
		{"fma32_mat", 12, (2 << 20) | (64 << 10) | 128, "f32", amxVerM1},
		{"fma32_vec", 12, amxFMAVectorProd | (9 << 20) | (12 << 10) | 4, "f32", amxVerM1},
		{"fma32_skipz", 12, (1 << 27) | (1 << 20), "f32", amxVerM1},
		{"fma32_fp16xy", 12, amxFMA32XFP16 | amxFMA32YFP16 | (3 << 20), "f16", amxVerM1},
		{"fms32_mat", 13, (1 << 20) | (128 << 10) | 64, "f32", amxVerM1},
		{"fms32_vec", 13, amxFMAVectorProd | (11 << 20), "f32", amxVerM1},
		{"fms32_skipz", 13, (1 << 27) | (2 << 20), "f32", amxVerM1},
		// FMA16 / FMS16 (f16->f16, f16->f32 widen, vector)
		{"fma16_mat", 15, (1 << 20) | (64 << 10) | 64, "f16", amxVerM1},
		{"fma16_widen", 15, amxFMAWiden1632 | (0 << 20), "f16", amxVerM1},
		{"fma16_vec", 15, amxFMAVectorProd | (13 << 20), "f16", amxVerM1},
		{"fms16_mat", 16, (0 << 20) | (64 << 10) | 128, "f16", amxVerM1},
		{"fms16_widen", 16, amxFMAWiden1632 | (0 << 20), "f16", amxVerM1},
		{"fms16_vec", 16, amxFMAVectorProd | (14 << 20), "f16", amxVerM1},
		// MAC16 (i16, i8, widen, shift, vector)
		{"mac16_mat", 14, (1 << 20) | (3 << 55), "int", amxVerM1},
		{"mac16_widen_i8", 14, amxFMAWiden1632 | amxMACXInt8 | amxMACYInt8 | (2 << 55), "int", amxVerM1},
		{"mac16_vec", 14, amxFMAVectorProd | (17 << 20) | amxMACSkipZ, "int", amxVerM1},
		// EXTRX / EXTRY (7-bit, XY-to-XY, HV 9-bit, shift+sat, f32->f16, f32->bf16)
		{"extrx_7bit_f32", 8, (1 << 28) | (5 << 20) | (64 << 10), "f32", amxVerM1},
		{"extry_7bit_f64", 9, (0 << 28) | (16 << 20) | 128, "f64", amxVerM1},
		{"extrx_xy", 8, amxExtrBetweenXY | (3 << 16) | (5 << 20), "int", amxVerM1},
		{"extry_xy", 9, amxExtrBetweenXY | (4 << 6) | (2 << 20), "int", amxVerM1},
		{"extrx_hv_sat", 8, amxExtrHV | (9 << 11) | (4 << 20) | (3 << 58) | amxExtrRoundingShift | amxExtrSaturate | amxExtrSignedInput | amxExtrSignedOutput, "int", amxVerM1},
		{"extry_hv_toy", 9, amxExtrHV | amxExtrHVToY | (8 << 11) | (12 << 20) | 64, "int", amxVerM1},
		{"extrx_hv_f32_to_f16", 8, amxExtrHV | (1 << 63) | (9 << 11) | (2 << 20) | (4 << 58), "f32", amxVerM2},
		{"extrx_hv_f32_to_bf16", 8, amxExtrHV | (1 << 63) | (9 << 11) | (2 << 20) | (16 << 58), "f32", amxVerM2},
		// VECFP (f32/f64/f16/bf16, fma/fms/pos/min/max/mul/add, broadcast, shuffle)
		{"vecfp_f32_fma", 19, (4 << 42) | (0 << 47) | (3 << 20) | (1 << 29) | (2 << 27), "f32", amxVerM1},
		{"vecfp_f32_fms_bcast", 19, (4 << 42) | (1 << 47) | (1 << 38) | (5 << 32) | (4 << 20), "f32", amxVerM1},
		{"vecfp_f32_min", 19, (4 << 42) | (5 << 47) | (6 << 20), "f32", amxVerM1},
		{"vecfp_f32_max", 19, (4 << 42) | (7 << 47) | (6 << 20), "f32", amxVerM1},
		{"vecfp_f32_pos", 19, (4 << 42) | (4 << 47) | (6 << 20), "f32", amxVerM1},
		{"vecfp_f64_fma", 19, (7 << 42) | (0 << 47) | (8 << 20), "f64", amxVerM1},
		{"vecfp_f16_widen", 19, (3 << 42) | (0 << 47) | (2 << 20), "f16", amxVerM1},
		{"vecfp_bf16_fma", 19, (0 << 42) | (0 << 47) | (2 << 20), "bf16", amxVerM2},
		{"vecfp_bf16_widen", 19, (1 << 42) | (0 << 47) | (2 << 20), "bf16", amxVerM2},
		{"vecfp_f32_mul_m2", 19, (4 << 42) | (10 << 47) | (2 << 20), "f32", amxVerM2},
		// MATFP (f32/f64/f16/bf16, fma/fms/pos, shuffle, masks)
		{"matfp_f32_fma", 21, (4 << 42) | (0 << 47) | (2 << 20) | (1 << 29), "f32", amxVerM1},
		{"matfp_f32_fms", 21, (4 << 42) | (1 << 47) | (1 << 20), "f32", amxVerM1},
		{"matfp_f64_fma", 21, (7 << 42) | (0 << 47) | (3 << 20), "f64", amxVerM1},
		{"matfp_f16_widen", 21, (3 << 42) | (0 << 47) | (0 << 20), "f16", amxVerM1},
		{"matfp_bf16_fma", 21, (0 << 42) | (0 << 47) | (1 << 20), "bf16", amxVerM2},
		{"matfp_bf16_widen", 21, (1 << 42) | (0 << 47) | (0 << 20), "bf16", amxVerM2},
		// VECINT (mul/add/sub/mode4/sqrdmlah/i8/i16)
		{"vecint_i16_fma", 18, (3 << 42) | (0 << 47) | (5 << 20) | amxVecIntSignedX | amxVecIntSignedY, "int", amxVerM1},
		{"vecint_i8_sub", 18, (10 << 42) | (1 << 47) | (4 << 20) | (2 << 58), "int", amxVerM1},
		{"vecint_sqrdmlah", 18, (0 << 42) | (5 << 47) | (6 << 20) | amxVecIntSignedX | amxVecIntSignedY, "int", amxVerM1},
		{"vecint_mode4_sat", 18, (3 << 42) | (4 << 47) | (8 << 20) | (4 << 58) | amxVecIntRoundingShift | amxVecIntSaturate | amxVecIntSignedZ | amxVecIntSignedOutput, "int", amxVerM1},
		// MATINT (mul/mode4/mode8 i8/mode9 popcnt)
		{"matint_i16_fma", 20, (3 << 42) | (0 << 47) | (1 << 20) | amxVecIntSignedX | amxVecIntSignedY, "int", amxVerM1},
		{"matint_i8_mode8", 20, (10 << 42) | (8 << 47) | (0 << 20) | amxVecIntSignedX, "int", amxVerM1},
		{"matint_popcnt", 20, (3 << 42) | (9 << 47) | (0 << 20), "int", amxVerM1},
		{"matint_mode4_sat", 20, (3 << 42) | (4 << 47) | (1 << 20) | (3 << 58) | amxVecIntSaturate | amxVecIntSignedZ, "int", amxVerM1},
		// GENLUT (generate f32/i16 + lookup 4-bit/5-bit)
		{"genlut_gen_f32", 22, (0 << 53) | amxGenLUTTableY | (2 << 20), "f32", amxVerM1},
		{"genlut_gen_i16", 22, (4 << 53) | amxGenLUTTableY | (3 << 20), "int", amxVerM1},
		{"genlut_lookup_f32", 22, (11 << 53) | amxGenLUTTableY | amxGenLUTDestZ | (5 << 20), "f32", amxVerM1},
		{"genlut_lookup_u8", 22, (15 << 53) | amxGenLUTDestY | (4 << 20), "int", amxVerM1},
	}

	for _, c := range cases {
		if ver < c.minVer {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			init := fillHostAMXState(rng, c.data)
			got := init
			want := init

			// Run emulated.
			switch c.op {
			case 8:
				amxExtrX(&got, c.operand, ver)
			case 9:
				amxExtrY(&got, c.operand, ver)
			case 10:
				amxFMA64(&got, c.operand)
			case 11:
				amxFMS64(&got, c.operand)
			case 12:
				amxFMA32(&got, c.operand)
			case 13:
				amxFMS32(&got, c.operand)
			case 14:
				amxMAC16(&got, c.operand)
			case 15:
				amxFMA16(&got, c.operand)
			case 16:
				amxFMS16(&got, c.operand)
			case 18:
				amxVecInt(&got, c.operand, ver)
			case 19:
				amxVecFP(&got, c.operand, ver)
			case 20:
				amxMatInt(&got, c.operand, ver)
			case 21:
				amxMatFP(&got, c.operand, ver)
			case 22:
				amxGenLUT(&got, c.operand, ver)
			}

			// Run real Apple Silicon hardware.
			runHostAMXOp(uint64(c.op), c.operand, &want.x[0], &want.y[0], &want.z[0][0])

			if got.x != want.x {
				t.Errorf("X mismatch for %s (op=%d operand=%#x)", c.name, c.op, c.operand)
			}
			if got.y != want.y {
				t.Errorf("Y mismatch for %s (op=%d operand=%#x)", c.name, c.op, c.operand)
			}
			for r := range 64 {
				if got.z[r] != want.z[r] {
					t.Errorf("Z[%d] mismatch for %s (op=%d operand=%#x):\n got:  %x\n want: %x",
						r, c.name, c.op, c.operand, got.z[r], want.z[r])
					break
				}
			}
		})
	}
}

func TestAMXMemAndNaNBitExactAgainstHost(t *testing.T) {
	ver := hostAMXVersion()
	// 1. Test NaN payload behavior on fma16, fma32, fma64, vecfp min/max against host silicon.
	t.Run("nan_behavior", func(t *testing.T) {
		var init amxState
		// f32 payload NaNs + normal values in X[0], Y[0], Z[0]
		f32s := []uint32{0x7FC01234, 0x7F805678, 0xFFC0ABCD, 0x3F800000, 0x00000000, 0x80000000, 0x7F800000, 0xFF800000}
		for i := range 16 {
			le.PutUint32(init.x[i*4:], f32s[i%len(f32s)])
			le.PutUint32(init.y[i*4:], f32s[(i+3)%len(f32s)])
			le.PutUint32(init.z[0][i*4:], f32s[(i+5)%len(f32s)])
		}
		for _, tc := range []struct {
			name    string
			op      uint64
			operand uint64
			run     func(*amxState)
		}{
			{"fma32_nan", 12, amxFMAVectorProd, func(s *amxState) { amxFMA32(s, amxFMAVectorProd) }},
			{"fms32_nan", 13, amxFMAVectorProd, func(s *amxState) { amxFMS32(s, amxFMAVectorProd) }},
			{"vecfp32_min_nan", 19, (4 << 42) | (5 << 47), func(s *amxState) { amxVecFP(s, (4<<42)|(5<<47), ver) }},
			{"vecfp32_max_nan", 19, (4 << 42) | (7 << 47), func(s *amxState) { amxVecFP(s, (4<<42)|(7<<47), ver) }},
		} {
			got, want := init, init
			tc.run(&got)
			runHostAMXOp(tc.op, tc.operand, &want.x[0], &want.y[0], &want.z[0][0])
			if got.z[0] != want.z[0] {
				t.Errorf("%s mismatch:\n got:  %x\n want: %x", tc.name, got.z[0], want.z[0])
			}
		}
		// f64 payload NaNs
		var init64 amxState
		f64s := []uint64{0x7FF8000000001234, 0x7FF0000000005678, 0xFFF800000000ABCD, 0x3FF0000000000000, 0, 0x8000000000000000, 0x7FF0000000000000, 0xFFF0000000000000}
		for i := range 8 {
			le.PutUint64(init64.x[i*8:], f64s[i])
			le.PutUint64(init64.y[i*8:], f64s[(i+3)%8])
			le.PutUint64(init64.z[0][i*8:], f64s[(i+5)%8])
		}
		for _, tc := range []struct {
			name    string
			op      uint64
			operand uint64
			run     func(*amxState)
		}{
			{"fma64_nan", 10, amxFMAVectorProd, func(s *amxState) { amxFMA64(s, amxFMAVectorProd) }},
			{"vecfp64_min_nan", 19, (7 << 42) | (5 << 47), func(s *amxState) { amxVecFP(s, (7<<42)|(5<<47), ver) }},
			{"vecfp64_max_nan", 19, (7 << 42) | (7 << 47), func(s *amxState) { amxVecFP(s, (7<<42)|(7<<47), ver) }},
		} {
			got, want := init64, init64
			tc.run(&got)
			runHostAMXOp(tc.op, tc.operand, &want.x[0], &want.y[0], &want.z[0][0])
			if got.z[0] != want.z[0] {
				t.Errorf("%s mismatch:\n got:  %x\n want: %x", tc.name, got.z[0], want.z[0])
			}
		}
	})

	// 2. Test memory opcodes 0..7 (single, pair, M2 quad, M3 non-consecutive, LDZI/STZI) against host.
	p := newProcess(t)
	onMain(func() {
		// Allocate a 256-byte aligned buffer on host (for host AMX) and at dataAddr+0x100 (256-byte aligned in guest).
		var rawBuf [512]byte
		alignOff := (256 - (uintptr(unsafe.Pointer(&rawBuf[0])) & 255)) & 255
		hostMem := rawBuf[alignOff : alignOff+256]
		for i := range hostMem {
			hostMem[i] = byte(i*17 + 3)
		}
		guestAddr := uint64(dataAddr + 0x100)
		p.write(guestAddr, hostMem)

		rng := rand.New(rand.NewPCG(0xBEEF, 0xCAFE))
		for _, tc := range []struct {
			name    string
			op      uint64
			topBits uint64
			minVer  int
		}{
			{"ldx_single", 0, 3 << 56, amxVerM1},
			{"ldx_pair", 0, amxLdstMultiple | (6 << 56), amxVerM1},
			{"ldx_quad_m2", 0, amxLdstMultiple | amxLdstMultipleMeansFour | (5 << 56), amxVerM2},
			{"ldx_nonconsec2_m3", 0, amxLdstMultiple | amxLdstNonConsecutive | (2 << 56), amxVerM3},
			{"ldx_nonconsec4_m3", 0, amxLdstMultiple | amxLdstNonConsecutive | amxLdstMultipleMeansFour | (1 << 56), amxVerM3},
			{"ldy_quad_m2", 1, amxLdstMultiple | amxLdstMultipleMeansFour | (3 << 56), amxVerM2},
			{"stx_pair", 2, amxLdstMultiple | (7 << 56), amxVerM1},
			{"sty_pair", 3, amxLdstMultiple | (4 << 56), amxVerM1},
			{"ldz_pair", 4, amxLdstMultiple | (63 << 56), amxVerM1},
			{"stz_pair", 5, amxLdstMultiple | (63 << 56), amxVerM1},
			{"ldzi_even", 6, 10 << 56, amxVerM1},
			{"ldzi_odd", 6, 11 << 56, amxVerM1},
			{"stzi_even", 7, 10 << 56, amxVerM1},
			{"stzi_odd", 7, 11 << 56, amxVerM1},
		} {
			if ver < tc.minVer {
				continue
			}
			init := fillHostAMXState(rng, "int")
			got, want := init, init
			var hostCopy [256]byte
			copy(hostCopy[:], hostMem)
			p.write(guestAddr, hostCopy[:])

			// Run emulated.
			p.current.amx = &got
			switch tc.op {
			case 0:
				p.amxLoadXY(&got.x, tc.topBits|guestAddr, ver)
			case 1:
				p.amxLoadXY(&got.y, tc.topBits|guestAddr, ver)
			case 2:
				p.amxStoreXY(&got.x, tc.topBits|guestAddr)
			case 3:
				p.amxStoreXY(&got.y, tc.topBits|guestAddr)
			case 4:
				p.amxLoadZ(&got, tc.topBits|guestAddr)
			case 5:
				p.amxStoreZ(&got, tc.topBits|guestAddr)
			case 6:
				p.amxLoadZI(&got, tc.topBits|guestAddr)
			case 7:
				p.amxStoreZI(&got, tc.topBits|guestAddr)
			}
			p.current.amx = nil

			// Run host hardware.
			copy(hostMem, hostCopy[:])
			hostPtr := uint64(uintptr(unsafe.Pointer(&hostMem[0])))
			runHostAMXMem(tc.op, tc.topBits|hostPtr, &want.x[0], &want.y[0], &want.z[0][0])

			if got.x != want.x || got.y != want.y || got.z != want.z {
				t.Errorf("%s register state mismatch against host AMX", tc.name)
			}
			guestOut := p.read(guestAddr, 256)
			if !bytes.Equal(guestOut, hostMem) {
				t.Errorf("%s memory mismatch:\n got:  %x\n want: %x", tc.name, guestOut[:64], hostMem[:64])
			}
		}
	})
}
