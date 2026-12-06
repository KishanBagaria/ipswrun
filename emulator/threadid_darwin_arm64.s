//go:build darwin && arm64

#include "textflag.h"

// func currentThreadID() uint64
// The calling thread's TPIDRRO_EL0: the base of its thread-specific data, which the kernel keeps
// for each thread and pthread_self is read from. Some older kernels kept the CPU number in its
// low three bits, which change as the thread moves, so they are left out.
TEXT ·currentThreadID(SB), NOSPLIT, $0-8
	WORD	$0xD53BD060 // mrs x0, tpidrro_el0
	AND	$~7, R0, R0
	MOVD	R0, ret+0(FP)
	RET
