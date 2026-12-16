package emulator

import (
	"bytes"
	"testing"
)

// A header's addresses are slid once, however often the page it is on is mapped anew.
func TestSlideHeaderOnce(t *testing.T) {
	k := newTestKextHost(t, newProcess(t))
	onMain(func() {
		mh := k.mallocZero(0x100)
		k.slide = mh - 0x8000 // __TEXT is linked at 0x8000
		k.write(mh+16, le32(1))
		k.write(mh+32, le32(0x19, 0x48))
		k.write(mh+32+0x18, le64(0x8000))
		for range 2 {
			k.slideHeader(mh)
			if at := k.u64(mh + 32 + 0x18); at != mh {
				t.Fatalf("__TEXT at %#x, want %#x", at, mh)
			}
		}
	})
}

// IORecursiveLockLock reads the lock's count of x0, or of a register it has moved x0 to
// (macOS 15.0), and not of another.
func TestRecLockFields(t *testing.T) {
	for name, lock := range map[string][]uint32{
		"x0":    {ldrW(8, 0, 0x20), 0xD65F03C0},
		"moved": {0xAA0003F3, ldrW(8, 20, 0x30), ldrW(8, 19, 0x20), 0xD65F03C0},
	} {
		k := newTestKextHost(t, newProcess(t))
		onMain(func() {
			have, take := k.mallocZero(16), k.mallocZero(32)
			k.write(have, le32(ldrX(8, 0, 0x18), 0xD65F03C0))
			k.write(take, le32(lock...))
			k.symByName["_IORecursiveLockHaveLock"], k.symByName["_IORecursiveLockLock"] = have, take
			if owner, count, ok := k.recLockFields(); !ok || owner != 0x18 || count != 0x20 {
				t.Errorf("%s: owner %#x, count %#x, %v", name, owner, count, ok)
			}
		})
	}
}

func TestFlashNVRAM(t *testing.T) {
	bank := flashNVRAM.freshFlashBank()
	if len(bank) != int(flashNVRAM.size) || string(bank[:4]) != "3VVN" || le.Uint32(bank[4:]) != flashNVRAM.size ||
		le.Uint32(bank[16:])+le.Uint32(bank[20:]) != flashNVRAM.size || !bytes.Equal(bank[24:], bytes.Repeat([]byte{0xFF}, len(bank)-24)) {
		t.Errorf("a fresh bank of %#x bytes begins % x", len(bank), bank[:32])
	}
	for model, known := range map[string]bool{"Mac15,9": true, "Macmini9,1": false} {
		m := &Machine{cfg: Config{OS: map[string]string{"model": model}}}
		chosen := &ioEntry{name: "chosen"}
		m.handNVRAM(&ioEntry{children: []*ioEntry{chosen}})
		for _, name := range []string{"nvram-current-bank", "nvram-raw", "nvram-proxy-data"} {
			if _, ok := property(chosen.loaded, name); !ok {
				t.Errorf("%s: the kernel is not told %s", model, name)
			}
		}
		// What was not measured is not shown to a guest.
		if _, shown := property(chosen.properties, "nvram-current-bank"); shown != known {
			t.Errorf("%s: a guest sees nvram-current-bank: %v", model, shown)
		}
	}
}

func TestMarkBootProcessor(t *testing.T) {
	for _, test := range []struct {
		model string
		index int
		shown bool
	}{{"Mac15,9", 4, true}, {"Macmini9,1", 0, false}} {
		m := &Machine{cfg: Config{OS: map[string]string{"model": test.model}}}
		cpus := &ioEntry{name: "cpus"}
		for range 8 {
			waiting := []ioProperty{{name: "state", value: []byte("waiting\x00")}}
			cpus.children = append(cpus.children, &ioEntry{name: "cpu", loaded: append([]ioProperty(nil), waiting...), properties: waiting})
		}
		device := &ioEntry{children: []*ioEntry{cpus}}
		m.markBootProcessor(device)
		m.markBootProcessor(device) // one is running already
		for i, cpu := range cpus.children {
			loaded, _ := property(cpu.loaded, "state")
			seen, _ := property(cpu.properties, "state")
			if (string(loaded) == "running\x00") != (i == test.index) || (string(seen) == "running\x00") != (i == test.index && test.shown) {
				t.Errorf("%s: processor %d is %q to the kernel and %q to a guest", test.model, i, loaded, seen)
			}
		}
	}
}
