package emulator

import "testing"

func TestParserAllowed(t *testing.T) {
	// As the kernel's own profile has it: domain 0 with a name the pattern ("Ab") does not hold
	// of is denied, and every other allowed.
	b := []byte{
		0, 110, 0, 0, 1, 0, 2, 0,
		0, 111, 0, 0, 2, 0, 3, 0,
		1, 0, 0, 0, 0, 0, 0, 0,
		1, 5, 0, 0, 0, 0, 0, 0,
		7, 0, 0x41, 'A', 'b', 0xf, 0, 0xf, 0xa,
	}
	c := classMap{b: b, count: 4, strings: 32, names: &filterNames{filter: map[string]int{"asr-parser-domain": 110, "asr-parser-name": 111}}}
	for _, tc := range []struct {
		domain  uint32
		name    string
		allowed bool
	}{{0, "Ab", true}, {0, "ab", false}, {0, "Abc", false}, {0, "A", false}, {0, "", false}, {1, "ab", true}, {1, "Ab", true}, {0xffffffff, "", true}} {
		if allowed, err := c.parserAllowed(tc.domain, tc.name); err != nil || allowed != tc.allowed {
			t.Errorf("domain %d, %q allowed %t: %v", tc.domain, tc.name, allowed, err)
		}
	}
	// A filter, an end, a step or a place that is not known is an error, and so are rules that do not end.
	for _, tc := range []struct {
		at    int
		value byte
	}{{1, 99}, {9, 99}, {8, 2}, {25, 2}, {26, 1}, {4, 9}, {10, 4}, {14, 1}, {34, 0x10}} {
		c.b = append([]byte(nil), b...)
		c.b[tc.at] = tc.value
		if _, err := c.parserAllowed(0, "ab"); err == nil {
			t.Errorf("answered by rules that are not known %+v", tc)
		}
	}
}
