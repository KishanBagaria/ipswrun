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

// func runHostAMXOp(op uint64, operand uint64, x, y, z *byte)
// Executes a single AMX op (8..16, 18..22) on the host Apple Silicon AMX coprocessor,
// loading x[8], y[8], z[64] before and storing them back after. Used only by amx_host_darwin_arm64_test.go.
TEXT ·runHostAMXOp(SB), NOSPLIT, $0-40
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

	// Load X[0..7] and Y[0..7]
	MOVD	$0, R6
load_xy:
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
	BLT	load_xy

	// Load Z[0..63]
	MOVD	$0, R6
load_z:
	LSL	$6, R6, R7
	LSL	$56, R6, R8
	ADD	R4, R7, R5
	ORR	R8, R5, R5
	WORD	$0x00201085 // LDZ x5
	ADD	$1, R6, R6
	CMP	$64, R6
	BLT	load_z

	// Dispatch op in R0 with operand in R1.
	CMP	$8, R0
	BEQ	op8
	CMP	$9, R0
	BEQ	op9
	CMP	$10, R0
	BEQ	op10
	CMP	$11, R0
	BEQ	op11
	CMP	$12, R0
	BEQ	op12
	CMP	$13, R0
	BEQ	op13
	CMP	$14, R0
	BEQ	op14
	CMP	$15, R0
	BEQ	op15
	CMP	$16, R0
	BEQ	op16
	CMP	$18, R0
	BEQ	op18
	CMP	$19, R0
	BEQ	op19
	CMP	$20, R0
	BEQ	op20
	CMP	$21, R0
	BEQ	op21
	CMP	$22, R0
	BEQ	op22
	B	store

op8:
	WORD	$0x00201101
	B	store
op9:
	WORD	$0x00201121
	B	store
op10:
	WORD	$0x00201141
	B	store
op11:
	WORD	$0x00201161
	B	store
op12:
	WORD	$0x00201181
	B	store
op13:
	WORD	$0x002011A1
	B	store
op14:
	WORD	$0x002011C1
	B	store
op15:
	WORD	$0x002011E1
	B	store
op16:
	WORD	$0x00201201
	B	store
op18:
	WORD	$0x00201241
	B	store
op19:
	WORD	$0x00201261
	B	store
op20:
	WORD	$0x00201281
	B	store
op21:
	WORD	$0x002012A1
	B	store
op22:
	WORD	$0x002012C1

store:
	// Store X[0..7] and Y[0..7]
	MOVD	$0, R6
store_xy:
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
	BLT	store_xy

	// Store Z[0..63]
	MOVD	$0, R6
store_z:
	LSL	$6, R6, R7
	LSL	$56, R6, R8
	ADD	R4, R7, R5
	ORR	R8, R5, R5
	WORD	$0x002010A5 // STZ x5
	ADD	$1, R6, R6
	CMP	$64, R6
	BLT	store_z

	// AMX_CLR
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0xD503201F
	WORD	$0x00201221
	RET
