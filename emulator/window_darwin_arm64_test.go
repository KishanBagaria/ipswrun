package emulator

import "testing"

// A point of the window's view is a place in the display from its top left, the view's own
// origin being its bottom left; a point outside the view is none.
func TestWindowPlace(t *testing.T) {
	if x, y, ok := windowPlace(240, 405, 960, 540); !ok || x != 0.25 || y != 0.25 {
		t.Errorf("a point in the view is %v, %v, %v", x, y, ok)
	}
	if x, y, ok := windowPlace(0, 0, 960, 540); !ok || x != 0 || y != 1 {
		t.Errorf("the view's origin is %v, %v, %v", x, y, ok)
	}
	for _, at := range [][2]float64{{-1, 10}, {10, -1}, {961, 10}, {10, 541}} {
		if _, _, ok := windowPlace(at[0], at[1], 960, 540); ok {
			t.Errorf("%v is in a view of 960 by 540", at)
		}
	}
	if _, _, ok := windowPlace(0, 0, 0, 0); ok {
		t.Errorf("a view of no size has a place")
	}
}

// The window's keys are the keyboard's usages: a letter, Return, and a modifier with the bit
// it has in an event's flags; a key the keyboard does not have is none.
func TestWindowKeys(t *testing.T) {
	for code, want := range map[uint16]uint32{0: 0x04, 36: 0x28, 53: 0x29, 49: 0x2c, 123: 0x50} {
		if usage, ok := windowUsage(code); !ok || usage != want {
			t.Errorf("key %d is usage %#x, %v; want %#x", code, usage, ok, want)
		}
	}
	if _, ok := windowUsage(0xFFFF); ok {
		t.Errorf("a key no keyboard has is a usage")
	}
	seen := map[uint32]uint16{}
	for code, usage := range windowKeys {
		if other, twice := seen[usage]; twice {
			t.Errorf("keys %d and %d are both usage %#x", other, code, usage)
		}
		seen[usage] = code
	}
}
