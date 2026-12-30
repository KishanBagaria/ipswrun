package emulator

import (
	"bytes"
	"errors"
	"fmt"
)

// A compiled profile is copied when applied. A named profile can be read
// again from the same restore image. Older snapshots have neither.
type sandboxProfile struct {
	Name     string
	Data     []byte
	Multiple bool
}

const registerOperation = "mach-register"

func (p *Process) machRegister(service string) (bool, error) {
	m := p.m
	profile := p.profile
	if profile.Multiple {
		return false, errors.New("multiple applied sandbox profiles")
	}
	if profile.Name == "" && len(profile.Data) == 0 {
		return false, errors.New("no saved sandbox profile")
	}
	if p.regRules != nil {
		return p.regRules.registerGlobal(service)
	}
	c, err := away(m.clock, func() (*classMap, error) {
		if profile.Name != "" {
			if m.cfg.KernelCache == nil {
				return nil, errNoProfiles
			}
			kc, err := m.cfg.KernelCache()
			if err != nil {
				return nil, err
			}
			c, err := namedProfileEntry(kc, profile.Name, registerOperation)
			if err != nil {
				return nil, err
			}
			// Do not retain the whole kernelcache for a single profile.
			c.b = bytes.Clone(c.b)
			return c, nil
		}
		if m.cfg.KernelReading == nil {
			return nil, errNoProfiles
		}
		op, err := m.cfg.KernelReading("sandbox mach-register operation, 1", func(kc []byte) ([]byte, error) {
			from, to := sandboxExtensionRange(kc)
			number, ok := operationNumber(kc[from:to], registerOperation)
			if !ok || number >= 256 {
				return nil, errors.New("unknown mach-register operation number")
			}
			return []byte{byte(number)}, nil
		})
		if err != nil {
			return nil, err
		}
		if len(op) != 1 {
			return nil, errors.New("invalid mach-register operation number")
		}
		c, _, ok := compiledEntry(profile.Data, int(op[0]), nil)
		if !ok {
			return nil, errors.New("unrecognized compiled sandbox profile")
		}
		return c, nil
	})
	if err != nil {
		return false, err
	}
	// An unconditional terminal requires no compiler filter table.
	if c.b[c.nodes+c.entry*nodeBytes] == 0 {
		c.names, err = away(m.clock, func() (*filterNames, error) { return cacheFilterNames(m.cfg.Cache) })
		if err != nil {
			return false, err
		}
	}
	p.regRules = c
	return c.registerGlobal(service)
}

// sandbox_compile_string on macOS 27.2.1 emits bit 0 for deny and bit 2
// for reporting. The service string is case sensitive. A local-name rule
// cannot match a global registration, even with the same name.
func (c *classMap) registerGlobal(service string) (bool, error) {
	return c.allowed("mach-register", func(kind string, what int) (bool, error) {
		switch kind {
		case "global-name":
			return c.nameHolds(what, service)
		case "local-name":
			return false, nil
		}
		return false, errUnsupportedFilter
	})
}

var errUnsupportedFilter = errors.New("unsupported filter")

// allowed is whether an operation's rules (what names them, for an error) allow: its tests are
// walked from the first to an end, holds saying of each whether its filter, by the release's
// name for it, holds of the test's argument, or errUnsupportedFilter. An end, a step or a
// branch that is not known is an error, and so are rules that do not end.
func (c *classMap) allowed(what string, holds func(kind string, argument int) (bool, error)) (bool, error) {
	i := c.entry
	for steps := 0; steps <= c.count; steps++ {
		if i < 0 || i >= c.count {
			return false, fmt.Errorf("invalid %s branch", what)
		}
		at := c.nodes + i*nodeBytes
		n := c.b[at : at+nodeBytes]
		switch n[0] {
		case 1:
			if n[1]&^5 != 0 || le.Uint16(n[2:]) != 0 {
				return false, fmt.Errorf("unsupported %s terminal %x", what, n)
			}
			return n[1]&1 == 0, nil
		case 0:
		default:
			return false, fmt.Errorf("unsupported %s node %x", what, n)
		}
		kind, _ := c.filter(n[1])
		argument := int(le.Uint16(n[2:]))
		match, err := holds(kind, argument)
		if errors.Is(err, errUnsupportedFilter) {
			return false, fmt.Errorf("unsupported %s filter %q (%d), argument %d", what, kind, n[1], argument)
		}
		if err != nil {
			return false, err
		}
		if i = int(le.Uint16(n[6:])); match {
			i = int(le.Uint16(n[4:]))
		}
	}
	return false, fmt.Errorf("cyclic %s rules", what)
}

// nameHolds is whether the pattern at a place among the strings holds of a name, which is no
// path and has none of a path's variables.
func (c *classMap) nameHolds(at int, name string) (bool, error) {
	pattern, ok := c.text(at)
	if !ok || len(pattern) == 0 {
		return false, errors.New("invalid name pattern")
	}
	return (&classMap{}).pattern(pattern, []byte(name), classAsk{})
}
