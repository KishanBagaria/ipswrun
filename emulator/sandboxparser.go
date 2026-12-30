package emulator

import (
	"errors"
	"fmt"
	"slices"
)

// Whether a process may enter a parser (asr-parser-enter) is asked of the sandbox by ASRKit,
// for ImageIO before it reads a picture (sandbox_check_asr_parser, of libsystem_sandbox since
// macOS 27.3), and a process that is not confined is answered by the kernel's own profile, as
// its storage classes are (see storageclass.go): the operation there is two tests and their
// ends, by the release's own numbers for the filters (see sandboxnames.go). asr-parser-domain
// is the number asked with, the low 32 bits of it, against the test's; asr-parser-name is the
// parser's name against a pattern, with small and capital letters apart. An end with bit 0
// denies, and bit 2 is for reporting, as a profile the release's libsandbox compiles has them.
//
// As read from the kernelcaches of macOS 27.2.1 and 27.3.1, which have the same: domain 0 with
// a name the pattern does not hold of is denied and every other allowed. And as measured on
// macOS 27.3.1 (tests/kernel/system/sandboxasr.c): each of the 29 names its ImageIO has allowed
// and 17 others denied (one in capitals, one with a letter more or less, an empty one) in
// domain 0, and a name the pattern does not hold of allowed in domains 1, 2, 7 and 0xffffffff
// and denied in 0x100000000.

const (
	sandboxParserFilter = 0xf3 // the check's filter type, as libsystem_sandbox of macOS 27.3.1 gives it
	parserOperation     = "asr-parser-enter"
	parserRulesReading  = "asr parser rules, 1"
	parserNameRoom      = 255 // a name's bytes and its closing zero
)

var errNoParserRules = errors.New("the kernel's own sandbox profile has no rules for entering a parser")

// kernelParserRules is what is kept of a kernelcache's rules for entering a parser: the
// kernel's own profile as far as the operation's tests and what they name reach.
func kernelParserRules(kc []byte, names *filterNames) ([]byte, error) {
	return kernelOwnProfile(kc, names, parserOperation, func(profile []byte, operation int) (int, bool) {
		c, end, ok := compiledEntry(profile, operation, names)
		if !ok {
			return 0, false
		}
		seen, todo := map[int]bool{}, []int{c.entry}
		for len(todo) != 0 {
			i := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			if seen[i] {
				continue
			}
			seen[i] = true
			n := profile[c.nodes+nodeBytes*i:]
			if n[0] != 0 {
				continue
			}
			yes, no := int(le.Uint16(n[4:])), int(le.Uint16(n[6:]))
			if yes >= c.count || no >= c.count {
				return 0, false
			}
			if kind, _ := c.filter(n[1]); kind == "asr-parser-name" {
				if _, ok := c.trackText(&end, int(le.Uint16(n[2:]))); !ok {
					return 0, false
				}
			}
			todo = append(todo, yes, no)
		}
		return end, true
	})
}

// parserRules is the kernel's rules for entering a parser, read once: nil with no error of a
// kernel whose sandbox has no such operation.
func (p *Process) parserRules() (*classMap, error) {
	m := p.m
	if !m.parserRulesRead {
		m.parserRulesRead = true
		m.parserRules, m.parserRulesErr = away(m.clock, func() (*classMap, error) { // the host's work, not the guest's time
			if m.cfg.KernelReading == nil {
				return nil, errNoParserRules
			}
			names, err := cacheFilterNames(m.cfg.Cache)
			if err != nil {
				return nil, err
			}
			kept, err := m.cfg.KernelReading(parserRulesReading, func(kc []byte) ([]byte, error) { return kernelParserRules(kc, names) })
			if err != nil {
				return nil, err
			}
			profile, operation, err := keptProfile(kept)
			if err != nil || profile == nil {
				return nil, err
			}
			c, _, ok := compiledEntry(profile, operation, names)
			if !ok {
				return nil, errNoParserRules
			}
			return c, nil
		})
		p.note("  the kernel's rules for entering a parser: %v", m.parserRulesErr)
	}
	return m.parserRules, m.parserRulesErr
}

// parserAllowed is whether the rules allow entering the parser of a name in a domain.
func (c *classMap) parserAllowed(domain uint32, name string) (bool, error) {
	return c.allowed(parserOperation, func(kind string, what int) (bool, error) {
		switch kind {
		case "asr-parser-domain":
			return domain == uint32(what), nil
		case "asr-parser-name":
			return c.nameHolds(what, name)
		}
		return false, errUnsupportedFilter
	})
}

// sandboxParserCheck is a sandbox check with the filter of a parser (type 0xf3), whose
// argument is two words, a number (the parser's domain) and the parser's name: w is the
// check's first six words, after which is the version of the process asked of where the
// flags say it is given (0x40000000, as the library asks with an audit token). As measured on
// macOS 27.3.1 by a user's process that is not confined (tests/kernel/system/sandboxasr.c):
//
//	a process that is not there, or is another version of the one that is, has a result of 3
//	whatever else is asked, and so have launchd and process 0 asked of with the asker's version;
//	no operation is allowed, and the argument not looked at;
//	else the argument is read before the operation is: none, or one or a name that is not
//	mapped, is EFAULT, no name EINVAL, and a name of 255 bytes or more ENAMETOOLONG (254 is
//	none), in any domain;
//	a name that is no operation's is EINVAL, and another operation than asr-parser-enter
//	(file-read-data, mach-lookup, default) is allowed whatever the parser;
//	asr-parser-enter is as the kernel's own profile says, with 1 for denied, of the asker,
//	and of launchd by its number alone; of process 0 so asked it is allowed any parser.
func (p *Process) sandboxParserCheck(w []byte, name string, a []uint64) int64 {
	pid, op, arg, flags := le.Uint64(w[8:]), le.Uint64(w[16:]), le.Uint64(w[32:]), le.Uint64(w[40:])
	result := func(n uint64) int64 {
		p.write(le.Uint64(w), le64(n))
		return 0
	}
	stop := func(why string) int64 {
		p.unimplemented(fmt.Sprintf("sandbox check of entering a parser (%s of pid %d, argument %#x, flags %#x) %s", name, pid, arg, flags, why), a)
		return -eNOSYS
	}
	switch flags {
	case 0: // by its number, which sandboxCheck has found to be there
	case sandboxCheckVersion:
		version := p.u64(a[2] + 48)
		if pid == launchdPID && version == uint64(launchdLineage.version) { // launchd is no process of the machine's list
			return stop("of launchd by its own version, which was not measured")
		}
		if about := p.m.process(uint32(pid)); pid>>32 != 0 || version>>32 != 0 || about == nil || about.version != uint32(version) {
			return result(sandboxNoSuchProcess)
		}
	default:
		return stop("with flags that were not measured")
	}
	if op == 0 {
		return result(0)
	}
	domain, at := p.u64(arg), p.u64(arg+8)
	if at == 0 {
		return -eINVAL
	}
	parser := p.written(at)
	if len(parser) >= parserNameRoom {
		return -eNAMETOOLONG
	}
	switch {
	case name == parserOperation:
	case slices.Contains(sandboxNotOperations, name):
		return -eINVAL
	case slices.Contains(sandboxOperations, name):
		return result(0)
	default:
		return stop("of an operation that was not measured to be one")
	}
	if pid == 0 {
		return result(0)
	}
	rules, err := p.parserRules()
	switch {
	case err != nil:
		return stop("of a kernel whose rules for it could not be read (" + err.Error() + ")")
	case rules == nil:
		// limit(unmeasured): a sandbox check of entering a parser stops on a kernel whose sandbox has no such operation (asr-parser-enter), where what a Mac says of the filter type was not measured
		return stop("of a kernel whose sandbox has no such operation")
	}
	// limit(unmeasured): a sandbox check of entering a parser (filter type 0xf3) is answered on every release whose kernel has rules for it by those rules and with macOS 27.3.1's errors, as measured of a user's process on macOS 27.3.1 alone; macOS 27.0's rules allow every parser
	allowed, err := rules.parserAllowed(uint32(domain), parser)
	if err != nil {
		return stop("which could not be answered (" + err.Error() + ")")
	}
	p.note("  entering the parser %q of domain %d: allowed %v", parser, uint32(domain), allowed)
	if !allowed {
		return result(1)
	}
	return result(0)
}
