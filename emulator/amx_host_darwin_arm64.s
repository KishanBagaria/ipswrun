//go:build darwin && arm64

#include "textflag.h"

// func runHostAMXMem(op uint64, operand uint64, x, y, z *byte)
// Executes one AMX memory opcode (0..7: LDX, LDY, STX, STY, LDZ, STZ, LDZI, STZI) on host AMX.
TEXT ·runHostAMXMem(SB), NOSPLIT, $0-40
	MOVD	op+0(FP), R0
	MOVD	operand+8(FP), R1
	MOVD	x+16(FP), R2
	MOVD	y+24(FP), R3
	MOVD	z+32(FP), R4

	// AMX_SET
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0x00201220

	// Load X[0..7], Y[0..7], Z[0..63]
	MOVD	$0, R6
mload_xy:
	LSL	$6, R6, R7
	LSL	$56, R6, R8
	ADD	R2, R7, R5
	ORR	R8, R5, R5
	WORD	$0x00201005 // LDX x5
	ADD	R3, R7, R5
	ORR	R8, R5, R5
	WORD	$0x00201025 // LDY x5
	ADD	$1, R6, R6
	CMP	$8, R6
	BLT	mload_xy

	MOVD	$0, R6
mload_z:
	LSL	$6, R6, R7
	LSL	$56, R6, R8
	ADD	R4, R7, R5
	ORR	R8, R5, R5
	WORD	$0x00201085 // LDZ x5
	ADD	$1, R6, R6
	CMP	$64, R6
	BLT	mload_z

	CMP	$0, R0
	BEQ	mop0
	CMP	$1, R0
	BEQ	mop1
	CMP	$2, R0
	BEQ	mop2
	CMP	$3, R0
	BEQ	mop3
	CMP	$4, R0
	BEQ	mop4
	CMP	$5, R0
	BEQ	mop5
	CMP	$6, R0
	BEQ	mop6
	CMP	$7, R0
	BEQ	mop7
	B	mstore
mop0:
	WORD	$0x00201001 // LDX x1
	B	mstore
mop1:
	WORD	$0x00201021 // LDY x1
	B	mstore
mop2:
	WORD	$0x00201041 // STX x1
	B	mstore
mop3:
	WORD	$0x00201061 // STY x1
	B	mstore
mop4:
	WORD	$0x00201081 // LDZ x1
	B	mstore
mop5:
	WORD	$0x002010A1 // STZ x1
	B	mstore
mop6:
	WORD	$0x002010C1 // LDZI x1
	B	mstore
mop7:
	WORD	$0x002010E1 // STZI x1

mstore:
	MOVD	$0, R6
mstore_xy:
	LSL	$6, R6, R7
	LSL	$56, R6, R8
	ADD	R2, R7, R5
	ORR	R8, R5, R5
	WORD	$0x00201045 // STX x5
	ADD	R3, R7, R5
	ORR	R8, R5, R5
	WORD	$0x00201065 // STY x5
	ADD	$1, R6, R6
	CMP	$8, R6
	BLT	mstore_xy

	MOVD	$0, R6
mstore_z:
	LSL	$6, R6, R7
	LSL	$56, R6, R8
	ADD	R4, R7, R5
	ORR	R8, R5, R5
	WORD	$0x002010A5 // STZ x5
	ADD	$1, R6, R6
	CMP	$64, R6
	BLT	mstore_z

	// AMX_CLR
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0x00201221
	RET

// AMX_XY_LOOP transfers each X or Y register whose bit is set in R10.
#define AMX_XY_LOOP(base, insn, loopLbl, doneLbl) \
	CBZ	R10, doneLbl \
loopLbl: \
	RBIT	R10, R6 \
	CLZ	R6, R6 \
	SUB	$1, R10, R7 \
	AND	R7, R10, R10 \
	LSL	$6, R6, R7 \
	LSL	$56, R6, R8 \
	ADD	base, R7, R5 \
	ORR	R8, R5, R5 \
	WORD	$insn \
	CBNZ	R10, loopLbl \
doneLbl:

// AMX_Z_LOOP transfers Z[R11..R12) stepping by R13 if bit of R9 is set.
#define AMX_Z_LOOP(bit, insn, loopLbl, doneLbl) \
	TBZ	$bit, R9, doneLbl \
	MOVD	R11, R6 \
	CMP	R12, R6 \
	BGE	doneLbl \
loopLbl: \
	LSL	$6, R6, R7 \
	LSL	$56, R6, R8 \
	ADD	R4, R7, R5 \
	ORR	R8, R5, R5 \
	WORD	$insn \
	ADD	R13, R6, R6 \
	CMP	R12, R6 \
	BLT	loopLbl \
doneLbl:

// func runHostAMXOpCfg(op, operand uint64, x, y, z *byte, cfg uint64)
// Executes a single AMX compute op (8..16, 18..22) on the host Apple Silicon AMX coprocessor,
// loading/storing only the X, Y, Z registers specified by cfg:
//   bits  0..7:  xLoadMask (8-bit mask of X[0..7] to load)
//   bits  8..15: yLoadMask (8-bit mask of Y[0..7] to load)
//   bits 16..23: xStoreMask (8-bit mask of X[0..7] to store)
//   bits 24..31: yStoreMask (8-bit mask of Y[0..7] to store)
//   bits 32..37: zStart (0..63)
//   bits 38..44: zEnd (0..64)
//   bits 45..51: zStride (1..64)
//   bit  52:     loadZ
//   bit  53:     storeZ
// NOSPLIT prevents Go stack-split preemption and async preemption between AMX_SET and AMX_CLR,
// keeping host AMX state strictly scoped to this OS thread and call.
TEXT ·runHostAMXOpCfg(SB), NOSPLIT, $0-48
	MOVD	op+0(FP), R0
	MOVD	operand+8(FP), R1
	MOVD	x+16(FP), R2
	MOVD	y+24(FP), R3
	MOVD	z+32(FP), R4
	MOVD	cfg+40(FP), R9

	// AMX_SET
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0x00201220

	// Unpack Z range: R11 = zStart, R12 = zEnd, R13 = zStride
	UBFX	$32, R9, $6, R11
	UBFX	$38, R9, $7, R12
	UBFX	$45, R9, $7, R13

	AND	$0xFF, R9, R10
	AMX_XY_LOOP(R2, 0x00201005, load_x_loop, load_x_done) // LDX x5
	UBFX	$8, R9, $8, R10
	AMX_XY_LOOP(R3, 0x00201025, load_y_loop, load_y_done) // LDY x5
	AMX_Z_LOOP(52, 0x00201085, load_z_loop, load_z_done)  // LDZ x5

	// Dispatch op in R0 (8..16, 18..22) with operand in R1.
	CMP	$8, R0
	BLT	store
	CMP	$22, R0
	BGT	store
	CMP	$17, R0
	BEQ	store
	SUB	$8, R0, R14
	ADR	op_table, R15
	ADD	R14<<3, R15, R14
	JMP	(R14)

op_table:
	WORD	$0x00201101 // 8:  extrx
	B	store
	WORD	$0x00201121 // 9:  extry
	B	store
	WORD	$0x00201141 // 10: fma64
	B	store
	WORD	$0x00201161 // 11: fms64
	B	store
	WORD	$0x00201181 // 12: fma32
	B	store
	WORD	$0x002011A1 // 13: fms32
	B	store
	WORD	$0x002011C1 // 14: mac16
	B	store
	WORD	$0x002011E1 // 15: fma16
	B	store
	WORD	$0x00201201 // 16: fms16
	B	store
	B	store       // 17: set/clr (not dispatched here)
	B	store
	WORD	$0x00201241 // 18: vecint
	B	store
	WORD	$0x00201261 // 19: vecfp
	B	store
	WORD	$0x00201281 // 20: matint
	B	store
	WORD	$0x002012A1 // 21: matfp
	B	store
	WORD	$0x002012C1 // 22: genlut

store:
	UBFX	$16, R9, $8, R10
	AMX_XY_LOOP(R2, 0x00201045, store_x_loop, store_x_done) // STX x5
	UBFX	$24, R9, $8, R10
	AMX_XY_LOOP(R3, 0x00201065, store_y_loop, store_y_done) // STY x5
	AMX_Z_LOOP(53, 0x002010A5, store_z_loop, store_z_done)  // STZ x5

	// AMX_CLR
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0x00201221
	RET
