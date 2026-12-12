package emulator

import (
	"bytes"
	"testing"
)

func TestPortTableSize(t *testing.T) {
	// Measured by repeatedly allocating a receive right and asking the
	// kernel for the size each time. Slot zero cannot hold a right.
	first := uint32(0)
	for _, size := range []uint32{32, 42, 64, 85, 128, 170, 256, 341, 512, 682, 1024, 1365, 2048, 2730, 3413, 4096, 4778} {
		for i := first; i < size; i++ {
			if got := portTableSize(i); got != size {
				t.Fatalf("index %d: table size %d, want %d", i, got, size)
			}
		}
		first = size
	}
}

func TestPortSpaceRead(t *testing.T) {
	target := &Process{
		nextPort: 0x2003,
		names: map[uint32]*right{
			0x1103: {port: &port{}, receive: true, sends: 2},
			0x1203: {port: &port{dead: true}},
		},
		semaphores: map[uint32]int{0x1303: semaphoreGone, 0x1403: 1},
	}
	k := kernelPort{kind: kindTask, of: target, at: &target.taskRead}
	caller := &Process{}
	check := func(want migReply) {
		t.Helper()
		got, ok := k.request(caller, 3235, nil)
		if !ok || !bytes.Equal(got.body, want.body) {
			t.Fatalf("read port: handled %t, body %x, want %x", ok, got.body, want.body)
		}
	}
	check(migData(le32(255, 42, 0, 4, 0, 0))) // two ordinary names, semaphore and bootstrap
	target.exited = true
	check(migCode(kernInvalidTask))
}
