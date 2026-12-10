//go:build darwin && arm64

package emulator

import (
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// The host's devices are made, read the guest's memory where they were given it, and call
// back when one raises its interrupt.
func TestPGHostDevices(t *testing.T) {
	const base = 0x70000000
	memory, err := syscall.Mmap(-1, 0, 1<<30, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE|syscall.MAP_NORESERVE)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(memory)
	var raised atomic.Int32
	h, err := newPGHost(base, memory, func(surfaces bool, vector uint32) {
		if !surfaces {
			raised.Add(1)
		}
	})
	if err != nil {
		t.Skip(err)
	}
	copy(memory[0x10000:], "what the guest wrote")
	var read func(id objc.ID, sel objc.SEL, at uint64, n uint32, dst unsafe.Pointer) bool
	purego.RegisterFunc(&read, pgLib.msgSend)
	var got [20]byte
	if !read(h.gpu, objc.RegisterName("readFromPhysicalAddress:length:dst:"), base+0x10000, uint32(len(got)), unsafe.Pointer(&got[0])) || string(got[:]) != "what the guest wrote" {
		t.Fatalf("the device reads %q of the guest's memory", got[:])
	}
	h.gpu.Send(objc.RegisterName("interrupt"))
	for end := time.Now().Add(2 * time.Second); raised.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the device's interrupt was not passed on")
		}
	}
	if v := h.readGPU(0x1018); v == 0xFFFFFFFF {
		t.Fatalf("the device's register 0x1018 reads %#x", v)
	}
}
