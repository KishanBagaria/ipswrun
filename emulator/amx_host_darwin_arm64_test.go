//go:build darwin && arm64

package emulator

import (
	"bytes"
	"math"
	"math/rand/v2"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func runHostAMXMem(op uint64, operand uint64, x, y, z *byte)

func runHostAMXOp(op uint64, operand uint64, x, y, z *byte) {
	runHostAMXOpCfg(op, operand, x, y, z, amxHostCfgAll)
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

func requireHostAMXVersion(t testing.TB) int {
	t.Helper()
	ver := hostAMXVersion()
	if ver == 0 {
		t.Skip("host hw.cpufamily is not in the AMX generation table; compute ops run in Go")
	}
	return ver
}

// TestAMXBitExactAgainstHostHardware compares our pure-Go AMX emulator byte-for-byte against
// this Apple Silicon Mac's real AMX hardware across all compute/extract/LUT opcodes.
func TestAMXBitExactAgainstHostHardware(t *testing.T) {
	ver := requireHostAMXVersion(t)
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
	ver := requireHostAMXVersion(t)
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

// probeHostAMXVersion measures the host's AMX generation (M1..M4) from how the hardware behaves.
func probeHostAMXVersion() int {
	// 1. M1 vs M2+: VECFP mode=0 (bf16 on M2+, f16 on M1).
	// 0x3F80 is 1.0 in bf16 (1.0*1.0 = 0x3F80) and 1.875 in f16 (1.875*1.875 = 0x4308).
	var st amxState
	le.PutUint16(st.x[:], 0x3F80)
	le.PutUint16(st.y[:], 0x3F80)
	runHostAMXOp(19, 0, &st.x[0], &st.y[0], &st.z[0][0])
	if le.Uint16(st.z[0][:]) != 0x3F80 {
		return amxVerM1
	}

	// 2. M2 vs M3+: MATINT alumode=8, mode=12 (8x16->32 on M3+, 8x8->16 on M1/M2).
	st = amxState{}
	st.x[0] = 1
	st.y[1] = 1
	runHostAMXOp(20, (12<<42)|(8<<47), &st.x[0], &st.y[0], &st.z[0][0])
	if le.Uint32(st.z[0][:]) != 256 {
		return amxVerM2
	}

	// 3. M3 vs M4+: EXTRX HV with bit 31 and unaligned dstOffset=4.
	// M4 masks dstOffset &^= 63 (writes starting at x[0]); M2/M3 writes starting at x[4].
	st = amxState{}
	for i := range st.z[0] {
		st.z[0][i] = 0xFF
	}
	runHostAMXOp(8, amxExtrHV|(uint64(1)<<31)|(8<<11)|4, &st.x[0], &st.y[0], &st.z[0][0])
	if st.x[0] == 0xFF {
		return amxVerM4
	}
	return amxVerM3
}

// TestAMXHostVersionProbe checks the hw.cpufamily table against the host hardware's behaviour.
func TestAMXHostVersionProbe(t *testing.T) {
	detected := requireHostAMXVersion(t)
	if probed := probeHostAMXVersion(); detected != probed {
		t.Errorf("hostAMXVersion() = %d, probeHostAMXVersion() = %d", detected, probed)
	}
}

// TestAMXHostSelectiveBitExact verifies that selective register save/restore (amxHostConfig)
// produces byte-for-byte identical X, Y, Z state to full 5120-byte save/restore (amxHostCfgAll)
// across all 14 compute opcodes and randomized operands, preserving all untouched registers.
func TestAMXHostSelectiveBitExact(t *testing.T) {
	ver := requireHostAMXVersion(t)
	rng := rand.New(rand.NewPCG(0x5E1EC7, 0x2026))
	ops := []uint32{8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 22}

	for _, op := range ops {
		for iter := range 200 {
			var operand uint64
			switch {
			case iter < 50:
				// Fully random operand bits.
				operand = rng.Uint64()
			case op == 8 || op == 9:
				// Exercise 7-bit, XY-to-XY, HV, bit 31, unaligned offsets, writemasks.
				operand = rng.Uint64()
				switch iter % 4 {
				case 0:
					operand &^= amxExtrHV | amxExtrBetweenXY
				case 1:
					operand = (operand &^ amxExtrHV) | amxExtrBetweenXY
				case 2:
					operand = (operand | amxExtrHV) &^ (uint64(1) << 31)
				case 3:
					operand |= amxExtrHV | (uint64(1) << 31)
				}
			case op >= 10 && op <= 16:
				// Exercise matrix/vector, widen, aligned & unaligned offsets.
				operand = rng.Uint64()
				if iter%3 == 0 {
					operand &^= amxFMAVectorProd
				} else if iter%3 == 1 {
					operand |= amxFMAVectorProd
				}
			case op == 18 || op == 19 || op == 20 || op == 21:
				// Clear upper ignore bits (54..56) so instructions actually execute.
				operand = rng.Uint64() &^ (uint64(7) << 54)
				if iter%5 == 0 {
					// Exercise alumode=4 (in-place Z saturate/shift) and indexed loads.
					operand = (operand &^ (uint64(0x3F) << 47)) | (4 << 47)
					operand &^= amxIndexedLoad
				} else if iter%5 == 1 {
					operand |= amxIndexedLoad
				} else if iter%5 == 2 {
					operand = (operand &^ (uint64(0x3F) << 47)) | (uint64(rng.IntN(13)) << 47)
					operand &^= amxIndexedLoad
				}
			case op == 22:
				operand = rng.Uint64()
			}

			init := fillHostAMXState(rng, "int")
			got := init
			want := init

			cfg := amxHostConfig(op, operand, ver)
			runHostAMXOpCfg(uint64(op), operand, &got.x[0], &got.y[0], &got.z[0][0], cfg)
			runHostAMXOpCfg(uint64(op), operand, &want.x[0], &want.y[0], &want.z[0][0], amxHostCfgAll)

			if got.x != want.x || got.y != want.y || got.z != want.z {
				t.Fatalf("op=%d iter=%d operand=%#x cfg=%#x: selective host AMX state differs from full save/restore",
					op, iter, operand, cfg)
			}
		}
	}
}

// TestAMXHostVersionMismatchFallback checks canRunOnHostAMX across all M1..M4 guest/host pairs
// and verifies that guest M4-only ops fall back to pure Go emulation when the host is M1..M3
// rather than silently producing the older chip's result.
func TestAMXHostVersionMismatchFallback(t *testing.T) {
	// Matrix of version-sensitive ops.
	type vc struct {
		name     string
		op       uint32
		operand  uint64
		guestVer int
		hostVer  int
		wantHost bool
	}
	extrxM4 := uint64(amxExtrHV | (uint64(1) << 31) | (8 << 11) | 4)
	extryM4 := uint64(amxExtrHV | amxExtrHVToY | (uint64(1) << 31) | (8 << 11) | 4)
	vecfpM4 := uint64((4 << 42) | (0 << 47) | (uint64(1) << 31) | 4)
	vecintM4 := uint64((3 << 42) | (0 << 47) | (uint64(1) << 31) | 4)
	matintM3 := uint64((12 << 42) | (8 << 47))
	vecfpBF16 := uint64((0 << 42) | (0 << 47))
	matfpBF16 := uint64((1 << 42) | (0 << 47))
	vecfpMulM2 := uint64((4 << 42) | (10 << 47))
	vecintMulM2 := uint64((3 << 42) | (10 << 47))
	extrxF32ToBF16 := uint64(amxExtrHV | (uint64(1) << 63) | (9 << 11) | (16 << 58))
	genlutBF16 := uint64((1 << 53) | amxGenLUTBF16)

	for _, c := range []vc{
		// FMA/FMS/MAC16 are identical across M1..M4.
		{"fma64_m4_on_m1", 10, 0, amxVerM4, amxVerM1, true},
		{"fma32_m4_on_m3", 12, 0, amxVerM4, amxVerM3, true},
		{"mac16_m3_on_m4", 14, 0, amxVerM3, amxVerM4, true},
		// M4-only alignment differences must fall back on M1..M3 hosts and when M3 guest runs on M4 host.
		{"extrx_m4_on_m3", 8, extrxM4, amxVerM4, amxVerM3, false},
		{"extry_m4_on_m3", 9, extryM4, amxVerM4, amxVerM3, false},
		{"vecfp_m4_on_m3", 19, vecfpM4, amxVerM4, amxVerM3, false},
		{"vecint_m4_on_m3", 18, vecintM4, amxVerM4, amxVerM3, false},
		{"extrx_m3_on_m4", 8, extrxM4, amxVerM3, amxVerM4, false},
		{"extrx_m4_on_m4", 8, extrxM4, amxVerM4, amxVerM4, true},
		{"extrx_m3_on_m3", 8, extrxM4, amxVerM3, amxVerM3, true},
		// M3-only matint 8x16->32 must fall back on M1/M2 hosts.
		{"matint_m3_on_m2", 20, matintM3, amxVerM3, amxVerM2, false},
		{"matint_m3_on_m3", 20, matintM3, amxVerM3, amxVerM3, true},
		{"matint_m3_on_m4", 20, matintM3, amxVerM3, amxVerM4, true},
		// M2-only features must fall back on M1 hosts.
		{"vecfp_bf16_m3_on_m1", 19, vecfpBF16, amxVerM3, amxVerM1, false},
		{"vecfp_bf16_m3_on_m2", 19, vecfpBF16, amxVerM3, amxVerM2, true},
		{"matfp_bf16_m3_on_m1", 21, matfpBF16, amxVerM3, amxVerM1, false},
		{"vecfp_mul_m3_on_m1", 19, vecfpMulM2, amxVerM3, amxVerM1, false},
		{"vecint_mul_m3_on_m1", 18, vecintMulM2, amxVerM3, amxVerM1, false},
		{"extrx_bf16_m3_on_m1", 8, extrxF32ToBF16, amxVerM3, amxVerM1, false},
		{"genlut_bf16_m3_on_m1", 22, genlutBF16, amxVerM3, amxVerM1, false},
		{"genlut_bf16_m3_on_m2", 22, genlutBF16, amxVerM3, amxVerM2, true},
	} {
		if got := canRunOnHostAMX(c.op, c.operand, c.guestVer, c.hostVer); got != c.wantHost {
			t.Errorf("%s: canRunOnHostAMX = %v, want %v", c.name, got, c.wantHost)
		}
	}

	// End-to-end check: run an M4 guest ("Mac16,1" and "iPhone17,1") executing an M4-specific
	// EXTRX HV (bit 31, dstOffset=4) through emulateAMX. Even on an M1-M3 host, the guest must
	// observe the M4 masked offset (writes starting at x[0], not x[4]).
	for _, model := range []string{"Mac16,1", "iPhone17,1"} {
		p := newProcess(t)
		p.os["model"] = model
		if got := p.amxVersion(); got != amxVerM4 {
			t.Fatalf("model %s: amxVersion() = %d, want %d", model, got, amxVerM4)
		}
		onMain(func() {
			var zrow [64]byte
			for i := range zrow {
				zrow[i] = 0xAA
			}
			p.write(dataAddr, zrow[:])
			p.setX(0, dataAddr)    // LDZ z[0]
			p.setX(1, extrxM4)     // EXTRX HV bit31 dstOffset=4 -> M4 masks to 0
			p.setX(2, dataAddr+64) // STX x[0]
			code := le32(
				amxInsn(17, 0), // SET
				amxInsn(4, 0),  // LDZ x0 (z[0] = 0xAA)
				amxInsn(8, 1),  // EXTRX x1
				amxInsn(2, 2),  // STX x2 (store x[0])
				amxInsn(17, 1), // CLR
			)
			p.write(codeAddr, code)
			endPC := uint64(codeAddr) + uint64(len(code))
			for pc := uint64(codeAddr); pc != endPC; {
				if err := p.uc.start(pc, endPC, 5_000_000); err != nil {
					t.Fatalf("model %s start: %v", model, err)
				}
				if p.guestFault != nil || p.fault != "" {
					t.Fatalf("model %s fault=%q guestFault=%+v", model, p.fault, p.guestFault)
				}
				pc = p.uc.reg(regPC)
			}
			out := p.read(dataAddr+64, 64)
			if !bytes.Equal(out, zrow[:]) {
				t.Errorf("model %s M4 EXTRX fallback mismatch: got %x, want all 0xAA", model, out[:16])
			}
		})
	}
}

// TestAMXHostComputeSIGILLWhenUnset verifies that trapped compute ops (8..16, 18..22) raise SIGILL
// when AMX is unset rather than invoking host AMX hardware.
func TestAMXHostComputeSIGILLWhenUnset(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		for _, op := range []uint32{8, 9, 10, 12, 14, 15, 18, 19, 20, 21, 22} {
			p.fault, p.guestFault = "", nil
			p.current.amx = nil
			p.setX(0, 0)
			p.write(codeAddr, le32(amxInsn(op, 0)))
			_ = p.uc.start(codeAddr, codeAddr+4, 1_000_000)
			if p.guestFault == nil || p.guestFault.sig != sigIll || p.guestFault.addr != codeAddr {
				t.Errorf("op %d when unset: guestFault=%+v fault=%q", op, p.guestFault, p.fault)
			}
		}
	})
}

// TestAMXBurstEdgeCases checks burst termination at page boundaries, mid-burst unknown opcodes,
// and mid-burst guest memory faults (ensuring exact faulting PC and StopUnimplemented).
func TestAMXBurstEdgeCases(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// 1. Mid-burst unknown AMX opcode: AMX_SET at codeAddr, unknown op 31 at codeAddr+4.
		p.fault, p.faultKind, p.guestFault, p.current.amx = "", StopOther, nil, nil
		p.write(codeAddr, le32(amxInsn(17, 0), amxInsn(31, 0)))
		for pc := uint64(codeAddr); pc != uint64(codeAddr)+8 && p.fault == "" && p.guestFault == nil; {
			if err := p.uc.start(pc, uint64(codeAddr)+8, 1_000_000); err != nil && p.fault == "" {
				p.fault = err.Error()
			}
			pc = p.uc.reg(regPC)
		}
		if p.faultKind != StopUnimplemented || p.uc.reg(regPC) != codeAddr+4 {
			t.Errorf("mid-burst unknown op: fault=%q kind=%d pc=%#x (want %#x)", p.fault, p.faultKind, p.uc.reg(regPC), codeAddr+4)
		}

		// 2. Mid-burst unmapped guest memory load: AMX_SET at codeAddr, LDX unmapped at codeAddr+4.
		p.fault, p.faultKind, p.guestFault, p.current.amx = "", StopOther, nil, nil
		p.setX(0, 0x1000) // unmapped guest address
		p.write(codeAddr, le32(amxInsn(17, 0), amxInsn(0, 0)))
		for pc := uint64(codeAddr); pc != uint64(codeAddr)+8 && p.fault == "" && p.guestFault == nil; {
			if err := p.uc.start(pc, uint64(codeAddr)+8, 1_000_000); err != nil && p.fault == "" {
				p.fault = err.Error()
			}
			pc = p.uc.reg(regPC)
		}
		if p.fault == "" || p.uc.reg(regPC) != codeAddr+4 {
			t.Errorf("mid-burst unmapped LDX: fault=%q pc=%#x (want %#x)", p.fault, p.uc.reg(regPC), codeAddr+4)
		}

		// 3. Burst ending on the last word of a code page must not read across the unmapped next page.
		p.fault, p.faultKind, p.guestFault, p.current.amx = "", StopOther, nil, nil
		lastWord := uint64(codeAddr + pageSize - 8)
		p.write(lastWord, le32(amxInsn(17, 0), amxInsn(17, 1)))
		for pc := lastWord; pc != lastWord+8 && p.fault == "" && p.guestFault == nil; {
			if err := p.uc.start(pc, lastWord+8, 1_000_000); err != nil {
				t.Fatalf("page-end burst start at %#x: %v (fault=%q)", pc, err, p.fault)
			}
			pc = p.uc.reg(regPC)
		}
		if p.fault != "" || p.guestFault != nil || p.current.amx != nil {
			t.Errorf("page-end burst: fault=%q guestFault=%+v amx=%v", p.fault, p.guestFault, p.current.amx)
		}
	})
}

// TestAMXHostConcurrentOSThreads verifies NOSPLIT host AMX execution is safe when executed
// concurrently across multiple locked OS threads without external locking.
func TestAMXHostConcurrentOSThreads(t *testing.T) {
	const workers = 8
	const iters = 500
	ver := requireHostAMXVersion(t)
	var wg sync.WaitGroup
	errs := make(chan string, workers)

	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			rng := rand.New(rand.NewPCG(uint64(id+1)*0x12345, 0x9999))
			ops := []struct {
				op      uint32
				operand uint64
				data    string
			}{
				{10, (uint64(id&7) << 20) | (64 << 10) | 128, "f64"},
				{12, (uint64(id&3) << 20) | (128 << 10) | 64, "f32"},
				{15, (uint64(id&1) << 20) | (64 << 10) | 64, "f16"},
				{19, (4 << 42) | (0 << 47) | (uint64(id) << 20), "f32"},
				{21, (4 << 42) | (0 << 47) | (uint64(id&3) << 20), "f32"},
				{20, (3 << 42) | (0 << 47) | (uint64(id&1) << 20) | amxVecIntSignedX | amxVecIntSignedY, "int"},
				{8, (1 << 28) | (uint64(id) << 20) | (64 << 10), "f32"},
				{22, (0 << 53) | amxGenLUTTableY | (uint64(id&7) << 20), "f32"},
			}
			for i := range iters {
				c := ops[i%len(ops)]
				init := fillHostAMXState(rng, c.data)
				got := init
				want := init
				cfg := amxHostConfig(c.op, c.operand, ver)
				runHostAMXOpCfg(uint64(c.op), c.operand, &got.x[0], &got.y[0], &got.z[0][0], cfg)
				emulateAMXComputeGo(&want, c.op, c.operand, ver)
				if got.x != want.x || got.y != want.y || got.z != want.z {
					errs <- "concurrent host AMX state mismatch"
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
}

// TestMultiCoreAMXConcurrent runs 4 guest threads simultaneously across 4 Hypervisor vCPUs, each
// performing repeated AMX_SET / LDX / LDY / FMA32 / STZ / AMX_CLR bursts with distinct per-thread
// inputs, verifying per-thread isolation and multi-core host AMX safety.
func TestMultiCoreAMXConcurrent(t *testing.T) {
	const nThreads = 4
	p := newMultiCoreProcess(t, nThreads)
	const (
		workerPC = codeAddr
		mainPC   = codeAddr + 0x100
		doneAddr = dataAddr + 0x2000
	)
	// Per-thread 256-byte scratch at base = dataAddr + id*256:
	//   [base+0..63]:    X[0] = 16x float32(id+1)
	//   [base+64..127]:  Y[0] = 16x float32(id+10)
	//   [base+128..191]: output Z[0] after 50 iterations of FMA32 (should be 50*(id+1)*(id+10))
	for id := range nThreads {
		base := uint64(dataAddr + id*256)
		var xbuf, ybuf [64]byte
		for i := range 16 {
			le.PutUint32(xbuf[i*4:], math.Float32bits(float32(id+1)))
			le.PutUint32(ybuf[i*4:], math.Float32bits(float32(id+10)))
		}
		p.write(base, xbuf[:])
		p.write(base+64, ybuf[:])
	}

	// Worker (x0 = base, x1 = doneAddr):
	//   add x2, x0, #64      // y ptr
	//   add x3, x0, #128     // out ptr
	//   mov x4, #0           // fma32 operand
	//   amx_set
	//   ldx x0
	//   ldy x2
	//   mov x5, #50
	// loop:
	//   fma32 x4
	//   subs x5, x5, #1
	//   b.ne loop (-8)
	//   stz x3
	//   amx_clr
	//   // atomic increment [x1]
	// inc:
	//   ldaxr x6, [x1]
	//   add x6, x6, #1
	//   stlxr w7, x6, [x1]
	//   cbnz w7, inc (-12)
	//   mov x0, #0; mov x1, #0; mov x2, #0; mov x3, #0
	//   mov x16, #361 (bsdthread_terminate)
	//   svc #0x80
	workerCode := le32(
		0x91010002,     // add x2, x0, #64
		0x91020003,     // add x3, x0, #128
		0xD2800004,     // mov x4, #0
		amxInsn(17, 0), // AMX_SET
		amxInsn(0, 0),  // LDX x0
		amxInsn(1, 2),  // LDY x2
		0xD2800645,     // mov x5, #50
		amxInsn(12, 4), // FMA32 x4
		0xF10004A5,     // subs x5, x5, #1
		0x54FFFFC1,     // b.ne -8
		amxInsn(5, 3),  // STZ x3
		amxInsn(17, 1), // AMX_CLR
		0xC85FFC26,     // ldaxr x6, [x1]
		0x910004C6,     // add x6, x6, #1
		0xC807FC26,     // stlxr w7, x6, [x1]
		0x35FFFFA7,     // cbnz w7, -12
		0xD2800000,     // mov x0, #0
		0xD2800001,     // mov x1, #0
		0xD2800002,     // mov x2, #0
		0xD2800003,     // mov x3, #0
		0xD2802D30,     // mov x16, #361
		0xD4001001,     // svc #0x80
	)
	p.write(workerPC, workerCode)

	// Main thread (x0 = base0, x1 = doneAddr): runs same AMX loop, increments [x1], waits for [x1]==4, exit(0).
	mainCode := le32(
		0x91010002,     // add x2, x0, #64
		0x91020003,     // add x3, x0, #128
		0xD2800004,     // mov x4, #0
		amxInsn(17, 0), // AMX_SET
		amxInsn(0, 0),  // LDX x0
		amxInsn(1, 2),  // LDY x2
		0xD2800645,     // mov x5, #50
		amxInsn(12, 4), // FMA32 x4
		0xF10004A5,     // subs x5, x5, #1
		0x54FFFFC1,     // b.ne -8
		amxInsn(5, 3),  // STZ x3
		amxInsn(17, 1), // AMX_CLR
		0xC85FFC26,     // ldaxr x6, [x1]
		0x910004C6,     // add x6, x6, #1
		0xC807FC26,     // stlxr w7, x6, [x1]
		0x35FFFFA7,     // cbnz w7, -12
		0xF9400026,     // ldr x6, [x1]
		0xF10010DF,     // cmp x6, #4
		0x54FFFFC1,     // b.ne -8
		0xD2800000,     // mov x0, #0
		0xD2800030,     // mov x16, #1 (exit)
		0xD4001001,     // svc #0x80
	)
	p.write(mainPC, mainCode)

	p.launch(p.current, mainPC, dataAddr+0x3000, dataAddr)
	p.uc.setContextReg(p.current.ctx, regX0+1, doneAddr)
	for id := 1; id < nThreads; id++ {
		th := p.newThread()
		p.launch(th, workerPC, uint64(dataAddr+0x3000+id*0x400), uint64(dataAddr+id*256))
		p.uc.setContextReg(th.ctx, regX0+1, doneAddr)
	}

	if err := p.m.Run(5 * time.Second); err != nil {
		t.Fatalf("multi-core AMX Run failed: %v", err)
	}
	if !p.exited || p.exitCode != 0 {
		t.Fatalf("exited=%v code=%d signal=%d", p.exited, p.exitCode, p.endSignal)
	}
	for id := range nThreads {
		out := p.read(uint64(dataAddr+id*256+128), 64)
		want := float32(50 * (id + 1) * (id + 10))
		for i := range 16 {
			got := math.Float32frombits(le.Uint32(out[i*4:]))
			if got != want {
				t.Errorf("thread %d lane %d = %v, want %v", id, i, got, want)
				break
			}
		}
	}
}

func BenchmarkAMXCompute(b *testing.B) {
	ver := requireHostAMXVersion(b)
	cases := []struct {
		name    string
		op      uint32
		operand uint64
		runGo   func(*amxState)
	}{
		{"fma64_mat", 10, (3 << 20) | (64 << 10) | 128, func(s *amxState) { amxFMA64(s, (3<<20)|(64<<10)|128) }},
		{"fma32_mat", 12, (2 << 20) | (64 << 10) | 128, func(s *amxState) { amxFMA32(s, (2<<20)|(64<<10)|128) }},
		{"fma16_mat", 15, (1 << 20) | (64 << 10) | 64, func(s *amxState) { amxFMA16(s, (1<<20)|(64<<10)|64) }},
		{"matfp_f16", 21, (3 << 42) | (0 << 47), func(s *amxState) { amxMatFP(s, (3<<42)|(0<<47), ver) }},
		{"matint_i8", 20, (10 << 42) | (8 << 47), func(s *amxState) { amxMatInt(s, (10<<42)|(8<<47), ver) }},
		{"vecfp_f32", 19, (4 << 42) | (0 << 47) | (3 << 20), func(s *amxState) { amxVecFP(s, (4<<42)|(0<<47)|(3<<20), ver) }},
		{"extrx_hv", 8, amxExtrHV | (9 << 11) | (4 << 20), func(s *amxState) { amxExtrX(s, amxExtrHV|(9<<11)|(4<<20), ver) }},
		{"genlut_f32", 22, (0 << 53) | amxGenLUTTableY | (2 << 20), func(s *amxState) { amxGenLUT(s, (0<<53)|amxGenLUTTableY|(2<<20), ver) }},
	}
	for _, tc := range cases {
		b.Run(tc.name+"/go", func(b *testing.B) {
			var st amxState
			for b.Loop() {
				tc.runGo(&st)
			}
		})
		b.Run(tc.name+"/host_full", func(b *testing.B) {
			var st amxState
			for b.Loop() {
				runHostAMXOpCfg(uint64(tc.op), tc.operand, &st.x[0], &st.y[0], &st.z[0][0], amxHostCfgAll)
			}
		})
		b.Run(tc.name+"/host_sel", func(b *testing.B) {
			var st amxState
			cfg := amxHostConfig(tc.op, tc.operand, ver)
			for b.Loop() {
				runHostAMXOpCfg(uint64(tc.op), tc.operand, &st.x[0], &st.y[0], &st.z[0][0], cfg)
			}
		})
	}
}
