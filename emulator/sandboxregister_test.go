package emulator

import "testing"

func TestRegisterGlobal(t *testing.T) {
	// A global exact match on "Ab", with an allow and a deny terminal.
	b := []byte{
		0, 42, 0, 0, 1, 0, 2, 0,
		1, 0, 0, 0, 0, 0, 0, 0,
		1, 5, 0, 0, 0, 0, 0, 0,
		7, 0, 0x41, 'A', 'b', 0xf, 0, 0xf, 0xa,
	}
	c := classMap{b: b, count: 3, strings: 24, names: &filterNames{filter: map[string]int{"global-name": 42, "local-name": 43}}}
	for _, name := range []string{"Ab", "ab", "Abc", "A"} {
		if allowed, err := c.registerGlobal(name); err != nil || allowed != (name == "Ab") {
			t.Errorf("%q allowed %t: %v", name, allowed, err)
		}
	}
	b[1] = 43
	if allowed, err := c.registerGlobal("Ab"); err != nil || allowed {
		t.Errorf("local match allowed %t: %v", allowed, err)
	}
	for _, tc := range []struct {
		at    int
		value byte
	}{{1, 99}, {2, 100}, {4, 0}, {4, 9}, {10, 4}, {24, 0}, {26, 0x10}} {
		c.b = append([]byte(nil), b...)
		c.b[1] = 42
		c.b[tc.at] = tc.value
		if _, err := c.registerGlobal("Ab"); err == nil {
			t.Errorf("accepted unsupported rule %+v", tc)
		}
	}
}

func TestRegisterProfileInheritance(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.confine(sandboxProfile{Name: "a"})
		child := siblingProcess(t, p, p.uid)
		p.handOn(child, false)
		if child.profile.Name != "a" {
			t.Fatal("lost profile during spawn")
		}
		child.confine(sandboxProfile{Name: "b"})
		if _, err := child.machRegister("test"); err == nil || p.profile.Name != "a" {
			t.Fatal("stacked profiles replaced inherited policy")
		}
	})
}
