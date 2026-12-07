//go:build darwin && arm64

package emulator

import (
	"sync"
	"syscall"
)

//go:noescape
func runHostAMXOpCfg(op, operand uint64, x, y, z *byte, cfg uint64)

const (
	amxHostLoadZBit  = uint64(1) << 52
	amxHostStoreZBit = uint64(1) << 53
)

func packAMXHostCfg(xLoad, yLoad, xStore, yStore uint8, zStart, zEnd, zStride uint64, loadZ, storeZ bool) uint64 {
	cfg := uint64(xLoad) | uint64(yLoad)<<8 | uint64(xStore)<<16 | uint64(yStore)<<24 |
		(zStart&0x3F)<<32 | (zEnd&0x7F)<<38 | (zStride&0x7F)<<45
	if loadZ {
		cfg |= amxHostLoadZBit
	}
	if storeZ {
		cfg |= amxHostStoreZBit
	}
	return cfg
}

var amxHostCfgAll = packAMXHostCfg(0xFF, 0xFF, 0xFF, 0xFF, 0, 64, 1, true, true)

// hostAMXVersion is the host's AMX generation from hw.cpufamily, or 0 on a chip not known
// here, whose compute ops then run in Go.
var hostAMXVersion = sync.OnceValue(func() int {
	family, err := syscall.SysctlUint32("hw.cpufamily")
	if err != nil {
		return 0
	}
	return amxGeneration(uint64(family))
})

// canRunOnHostAMX reports whether executing (op, operand) on a host with hostVer AMX produces the
// exact same architectural result as a target guest with guestVer AMX.
func canRunOnHostAMX(op uint32, operand uint64, guestVer, hostVer int) bool {
	if hostVer == 0 {
		return false
	}
	if guestVer == hostVer {
		return true
	}
	sameTier := func(minVer int) bool {
		return (guestVer >= minVer) == (hostVer >= minVer)
	}
	// Bit 31 selects the M2+ multi-row forms, which M4 changed again.
	bit31OK := operand&(uint64(1)<<31) == 0 || sameTier(amxVerM2) && sameTier(amxVerM4)
	// Non-indexed ALU modes 10..12 are M2+.
	aluMode := (operand >> 47) & 0x3F
	aluOK := operand&amxIndexedLoad != 0 || aluMode < 10 || aluMode > 12 || sameTier(amxVerM2)
	switch op {
	case 10, 11, 12, 13, 14, 15, 16: // fma*/fms*/mac16: identical across M1..M4
		return true
	case 8, 9: // extrx, extry
		if operand&amxExtrHV == 0 {
			return true
		}
		if operand&(uint64(1)<<63) != 0 {
			if m := (operand >> 11) & 0xF; (m == 9 || m == 10) && !sameTier(amxVerM2) {
				return false
			}
		}
		return bit31OK
	case 18: // vecint
		return bit31OK && aluOK
	case 19: // vecfp
		if m := (operand >> 42) & 0xF; (m == 0 || m == 1) && !sameTier(amxVerM2) {
			return false
		}
		return bit31OK && aluOK
	case 20: // matint
		if amxMatIntAluMode(operand) == 8 && (operand>>42)&0xF == 12 {
			return sameTier(amxVerM3)
		}
		return true
	case 21: // matfp
		if m := (operand >> 42) & 0xF; (m == 0 || m == 1) && !sameTier(amxVerM2) {
			return false
		}
		return true
	case 22: // genlut
		if (operand>>53)&0xF == 1 && operand&amxGenLUTBF16 != 0 {
			return sameTier(amxVerM2)
		}
		return true
	default:
		return false
	}
}

func amxVecXYMasks(operand uint64) (xMask, yMask uint8) {
	if operand&(uint64(1)<<31) == 0 && operand&amxIndexedLoad == 0 {
		return amxXYSliceMask(operand >> 10), amxXYSliceMask(operand)
	}
	return 0xFF, 0xFF
}

func amxMatXYMasks(operand uint64) (xMask, yMask uint8) {
	xMask = amxXYSliceMask(operand >> 10)
	yMask = amxXYSliceMask(operand)
	if operand&amxIndexedLoad != 0 {
		srcRegBit := uint8(1) << ((operand >> 49) & 7)
		if operand&amxIndexedLoadY != 0 {
			yMask |= srcRegBit
		} else {
			xMask |= srcRegBit
		}
	}
	return xMask, yMask
}

func amxVecZRange(zRow, zmask uint64, multi bool) (zStart, zEnd, zStride uint64) {
	if multi {
		if zmask == 0 {
			zStep := uint64(32)
			if zRow&32 != 0 {
				zStep = 16
			}
			return zRow & (zStep - 1), 64, zStep
		}
		return 0, 64, 1
	}
	return zRow &^ zmask, (zRow | zmask) + 1, 1
}

func amxXYSliceMask(offsetByte uint64) uint8 {
	off := offsetByte & 0x1FF
	r0 := uint8(off >> 6)
	m := uint8(1) << r0
	if off&63 != 0 {
		m |= 1 << ((r0 + 1) & 7)
	}
	return m
}

// amxHostConfig computes the minimal X/Y/Z register load/store descriptor for compute op (8..16, 18..22).
func amxHostConfig(op uint32, operand uint64, ver int) uint64 {
	switch op {
	case 8, 9: // extrx, extry: never modify Z
		if operand&amxExtrHV != 0 {
			var dstMask uint8
			var zStart, zEnd, zStride uint64
			if ver >= amxVerM2 && operand&(uint64(1)<<31) != 0 {
				dstMask = 0xFF
				zStart, zEnd, zStride = 0, 64, 1
			} else {
				dstMask = amxXYSliceMask(operand)
				_, zbytes, stride := amxExtrSizes(operand, ver)
				if op == 8 {
					zRow := (operand >> 20) & 63
					zmask := uint64(zbytes - 1)
					zStart, zEnd, zStride = zRow&^zmask, (zRow|zmask)+1, 1
				} else if stride == 0 {
					zCol := (operand >> 20) & 63
					zStart, zEnd, zStride = zCol&uint64(zbytes-1), 64, uint64(zbytes)
				} else {
					zStart, zEnd, zStride = 0, 64, 1
				}
			}
			if operand&amxExtrHVToY != 0 {
				return packAMXHostCfg(0, dstMask, 0, dstMask, zStart, zEnd, zStride, true, false)
			}
			return packAMXHostCfg(dstMask, 0, dstMask, 0, zStart, zEnd, zStride, true, false)
		}
		if operand&amxExtrBetweenXY != 0 {
			if op == 8 {
				return packAMXHostCfg(0, uint8(1)<<((operand>>20)&7), uint8(1)<<((operand>>16)&7), 0, 0, 0, 1, false, false)
			}
			return packAMXHostCfg(uint8(1)<<((operand>>20)&7), 0, 0, uint8(1)<<((operand>>6)&7), 0, 0, 1, false, false)
		}
		if op == 8 {
			dstMask := amxXYSliceMask(operand >> 10)
			zRow := (operand >> 20) & 63
			return packAMXHostCfg(dstMask, 0, dstMask, 0, zRow, zRow+1, 1, true, false)
		}
		dstMask := amxXYSliceMask(operand)
		zCol := (operand >> 20) & 63
		xybytes := uint64(8) >> ((operand >> 28) & 3)
		if xybytes == 1 {
			xybytes = 2
		}
		return packAMXHostCfg(0, dstMask, 0, dstMask, zCol&(xybytes-1), 64, xybytes, true, false)

	case 10, 11, 12, 13, 14, 15, 16: // fma64, fms64, fma32, fms32, mac16, fma16, fms16
		xMask := amxXYSliceMask(operand >> 10)
		yMask := amxXYSliceMask(operand)
		zRow := (operand >> 20) & 63
		var zStart, zEnd, zStride uint64
		switch {
		case operand&amxFMAVectorProd != 0:
			zStart, zEnd, zStride = zRow, zRow+1, 1
		case op == 10 || op == 11:
			zStart, zEnd, zStride = zRow&7, 64, 8
		case op == 12 || op == 13:
			zStart, zEnd, zStride = zRow&3, 64, 4
		case operand&amxFMAWiden1632 == 0:
			zStart, zEnd, zStride = zRow&1, 64, 2
		default:
			zStart, zEnd, zStride = 0, 64, 1
		}
		return packAMXHostCfg(xMask, yMask, 0, 0, zStart, zEnd, zStride, true, true)

	case 18: // vecint
		var alumode int
		if operand&amxIndexedLoad == 0 {
			alumode = int((operand >> 47) & 0x3F)
		}
		var xMask, yMask uint8
		if alumode != 4 {
			xMask, yMask = amxVecXYMasks(operand)
		}
		var zmask uint64
		if alumode != 4 && alumode != 5 && alumode != 6 {
			switch (operand >> 42) & 0xF {
			case 3, 11:
				zmask = 1
			case 10, 12, 13:
				zmask = 3
			}
		}
		zStart, zEnd, zStride := amxVecZRange((operand>>20)&63, zmask, ver >= amxVerM2 && operand&(uint64(1)<<31) != 0)
		return packAMXHostCfg(xMask, yMask, 0, 0, zStart, zEnd, zStride, true, true)

	case 19: // vecfp
		xMask, yMask := amxVecXYMasks(operand)
		xybits, zbits, _ := amxFPModes(operand, ver)
		var zmask uint64
		if zbits == 32 && xybits == 16 {
			zmask = 1
		}
		zStart, zEnd, zStride := amxVecZRange((operand>>20)&63, zmask, ver >= amxVerM2 && operand&(uint64(1)<<31) != 0)
		return packAMXHostCfg(xMask, yMask, 0, 0, zStart, zEnd, zStride, true, true)

	case 20: // matint
		alumode := amxMatIntAluMode(operand)
		var xMask, yMask uint8
		if alumode != 4 {
			xMask, yMask = amxMatXYMasks(operand)
		}
		zRow := (operand >> 20) & 3
		zStart, zEnd, zStride := uint64(0), uint64(64), uint64(1)
		switch alumode {
		case 4:
			switch (operand >> 42) & 0xF {
			case 3, 4, 10:
				zStart, zStride = zRow&3, 4
			default:
				zStart, zStride = zRow&1, 2
			}
		case 5, 6:
			zStart, zStride = zRow&1, 2
		case 8:
			// touches all 64 rows
		case 9:
			switch (operand >> 42) & 0xF {
			case 4:
				zStart, zStride = zRow&3, 4
			case 3:
				// touches all 64 rows
			default:
				zStart, zStride = zRow&1, 2
			}
		default:
			if (operand>>42)&0xF != 3 {
				zStart, zStride = zRow&1, 2
			}
		}
		return packAMXHostCfg(xMask, yMask, 0, 0, zStart, zEnd, zStride, true, true)

	case 21: // matfp
		xMask, yMask := amxMatXYMasks(operand)
		xybits, zbits, _ := amxFPModes(operand, ver)
		zRow := (operand >> 20) & 7
		zStart, zEnd, zStride := uint64(0), uint64(64), uint64(1)
		switch {
		case zbits == 64:
			zStart, zStride = zRow&7, 8
		case zbits == 32 && xybits == 32:
			zStart, zStride = zRow&3, 4
		case zbits == 16:
			zStart, zStride = zRow&1, 2
		}
		return packAMXHostCfg(xMask, yMask, 0, 0, zStart, zEnd, zStride, true, true)

	case 22: // genlut
		var xLoad, yLoad, xStore, yStore uint8
		srcMask := amxXYSliceMask(operand)
		tblMask := uint8(1) << ((operand >> 60) & 7)
		if operand&amxGenLUTSourceY != 0 {
			yLoad |= srcMask
		} else {
			xLoad |= srcMask
		}
		if operand&amxGenLUTTableY != 0 {
			yLoad |= tblMask
		} else {
			xLoad |= tblMask
		}
		mode := (operand >> 53) & 0xF
		doff := operand >> 20
		if mode > 6 && operand&amxGenLUTDestZ != 0 {
			row := doff & 63
			return packAMXHostCfg(xLoad, yLoad, 0, 0, row, row+1, 1, false, true)
		}
		if operand&amxGenLUTDestY != 0 {
			yStore = 1 << (doff & 7)
		} else {
			xStore = 1 << (doff & 7)
		}
		return packAMXHostCfg(xLoad, yLoad, xStore, yStore, 0, 0, 1, false, false)

	default:
		return amxHostCfgAll
	}
}

func emulateAMXComputeHost(st *amxState, op uint32, operand uint64, ver int) bool {
	if !canRunOnHostAMX(op, operand, ver, hostAMXVersion()) {
		return false
	}
	cfg := amxHostConfig(op, operand, ver)
	runHostAMXOpCfg(uint64(op), operand, &st.x[0], &st.y[0], &st.z[0][0], cfg)
	return true
}
