package emulator

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// The storage class of a file is what the kernel's own sandbox profile says of its path: the
// profile is in the kernelcache's sandbox extension, compiled, and one of its operations
// (storage-class-map, by the extension's own list of their names) is a chain of tests that
// ends at the class's name. As read from macOS 27.2.1's kernelcache, and each part made out by
// compiling profiles with the release's own libsandbox (sandbox_compile_string) and reading
// what came of them:
//
//	a profile begins with 0, the number of nodes, the number of operations and of variables
//	(a byte each), and at 12 the number of regular expressions; then the places of the regular
//	expressions and of the variables' names among the strings, the first node of each
//	operation, and from the next multiple of 8 the nodes, 8 bytes each, and after them the
//	strings, each a length and its bytes, a string's place being counted in eights;
//	a node that begins with 0 is a test {0, the filter, what it asks, the node if so, the node
//	if not}, and one that begins with 1 an end, which with 0x8000 at its 2 names the class by
//	the string at its 6;
//	the filters of the chain, by the release's own numbers for them (see sandboxnames.go),
//	are path, a pattern of the path, or with 0x80 added a regular expression of it, by its
//	number; mount-relative-path, a pattern of the path from where its volume is mounted;
//	file-attribute, something of the file, by a number; and fileprovider-syncroot-path and
//	mount-root-path, patterns of where a file provider has its root and of where the volume
//	is mounted, which no file measured came to.
//
// A pattern is steps over the path in small letters, each followed by where to go on if it
// does not hold (0x0f nowhere; 0x80+n, n+1 bytes on; 0x08 and two bytes of n-128), but for
// the four marked: 0x40+n the n+1 bytes that follow, and 0x04 with a byte n the 65+n that
// follow; 0x00 the path's end; 0x10+n the variable n; 0x02 with a byte any run without it and then it;
// 0x03 with a byte anything up to it and it; 0x0b with a count and ranges of bytes one byte
// of a range, or with 0x80 in the count any run of them (no next); 0x0a that it holds (no
// next); 0x06 and 0x05 the place kept and gone back to (no next). A regular expression is 0,
// 0, 0, 3, a length and steps: 0x02 a byte, 0x09 any, 0x19 the start, 0x29 the end, 0x2f
// either on or at the place given, 0x0a at the place given, 0x1b with two bytes any byte not
// between them, 0x15 that it holds.
//
// The variables, as measured on macOS 27.2.1 by the tokens of paths that differ in one part:
// any_path_component is one part of a path; any_uuid 36 letters as a UUID is written, and no
// other; any_user_home the asker's own home, as a user (see storageClass for root).

const storageClassReading = "storage class map, 1"

const (
	classOperation   = "storage-class-map"
	firstOperation   = "default"
	nodeBytes        = 8
	filterByRegex    = 0x80 // with a filter's number: its regular expression, by number
	classNamed       = 0x8000
	maxPatternStates = 1 << 16
)

var errNoClassMap = errors.New("no map of storage classes was found in the kernelcache")

// classMap is a kernel's profile, cut to what the map of storage classes reaches.
type classMap struct {
	b       []byte
	nodes   int // where they begin
	count   int
	strings int
	regex   []int
	vars    []string
	entry   int
	names   *filterNames
}

// unknown is a question of the chain that could not be answered.
type unknownClass struct{ what string }

func (u unknownClass) Error() string { return u.what }

// operationNumber is the place of an operation, from 0, in the sandbox extension's list of
// their names, which begins with "default" and has each name closed by a zero.
func operationNumber(ext []byte, name string) (int, bool) {
	at := bytes.Index(ext, []byte("\x00"+name+"\x00"))
	if at < 0 {
		return 0, false
	}
	n := 0
	for at > 0 {
		start := bytes.LastIndexByte(ext[:at], 0)
		word := string(ext[start+1 : at])
		if word == "" || strings.ContainsFunc(word, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '*')
		}) {
			break
		}
		n++
		if word == firstOperation {
			return n, true
		}
		at = start
	}
	return 0, false
}

// compiledEntry locates one operation in a standalone compiled sandbox profile.
func compiledEntry(b []byte, operation int, names *filterNames) (*classMap, int, bool) {
	if len(b) < 16 || le.Uint16(b) != 0 {
		return nil, 0, false
	}
	count, operations, vars, regex := int(le.Uint16(b[2:])), int(b[4]), int(b[5]), int(le.Uint16(b[12:]))
	if count == 0 || operation < 0 || operation >= operations {
		return nil, 0, false
	}
	table := 16 + 2*regex + 2*vars
	c := &classMap{b: b, count: count, nodes: (table + 2*operations + 7) &^ 7, names: names}
	c.strings = c.nodes + nodeBytes*count
	if c.strings > len(b) {
		return nil, 0, false
	}
	for i := range operations {
		if int(le.Uint16(b[table+2*i:])) >= count {
			return nil, 0, false
		}
	}
	end := c.strings
	for i := range regex {
		at := int(le.Uint16(b[16+2*i:]))
		if _, ok := c.trackText(&end, at); !ok {
			return nil, 0, false
		}
		c.regex = append(c.regex, at)
	}
	for i := range vars {
		s, ok := c.trackText(&end, int(le.Uint16(b[16+2*regex+2*i:])))
		if !ok || len(s) == 0 || s[len(s)-1] != 0 {
			return nil, 0, false
		}
		c.vars = append(c.vars, string(s[:len(s)-1]))
	}
	c.entry = int(le.Uint16(b[table+2*operation:]))
	return c, end, true
}

// readClassMap is the profile at the start of b, if what is there is one whose operation
// leads to named classes: with how far it reaches.
func readClassMap(b []byte, operation int, names *filterNames) (*classMap, int, bool) {
	c, end, ok := compiledEntry(b, operation, names)
	if !ok {
		return nil, 0, false
	}
	count := c.count
	seen, todo, named := map[int]bool{}, []int{c.entry}, 0
	for len(todo) != 0 {
		i := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if seen[i] {
			continue
		}
		seen[i] = true
		n := b[c.nodes+nodeBytes*i:]
		switch n[0] {
		case 1:
			if le.Uint16(n[2:])&classNamed != 0 {
				if s, ok := c.trackText(&end, int(le.Uint16(n[6:]))); !ok || len(s) < 2 || s[len(s)-1] != 0 {
					return nil, 0, false
				}
				named++
			}
		case 0:
			yes, no := int(le.Uint16(n[4:])), int(le.Uint16(n[6:]))
			if yes >= count || no >= count {
				return nil, 0, false
			}
			switch kind, _ := c.filter(n[1]); kind {
			case "path", "mount-relative-path":
				if _, ok := c.trackText(&end, int(le.Uint16(n[2:]))); !ok {
					return nil, 0, false
				}
			case "regex":
				if int(le.Uint16(n[2:])) >= len(c.regex) {
					return nil, 0, false
				}
			case "":
				return nil, 0, false
			}
			todo = append(todo, yes, no)
		default:
			return nil, 0, false
		}
	}
	if named == 0 {
		return nil, 0, false
	}
	return c, end, true
}

// filter is what a node's filter is: the name the release has for its number, "regex" for a
// path's with the mark of a regular expression, and nothing for a number it has no name for.
func (c *classMap) filter(number byte) (string, bool) {
	if number == byte(c.names.filter["path"])|filterByRegex {
		return "regex", true
	}
	for name, n := range c.names.filter {
		if n == int(number) {
			return name, true
		}
	}
	return "", false
}

// trackText extends the prefix of the profile needed to retain a referenced string.
func (c *classMap) trackText(end *int, at int) ([]byte, bool) {
	s, ok := c.text(at)
	if ok {
		*end = max(*end, c.strings+8*at+2+len(s))
	}
	return s, ok
}

// text is the string at a place among the strings.
func (c *classMap) text(at int) ([]byte, bool) {
	from := c.strings + 8*at
	if from+2 > len(c.b) {
		return nil, false
	}
	n := int(le.Uint16(c.b[from:]))
	if from+2+n > len(c.b) {
		return nil, false
	}
	return c.b[from+2 : from+2+n], true
}

// kernelClassMap is what is kept of a kernelcache's map of storage classes: the number of the
// operation, in two bytes, and the profile as far as the map reaches. Two profiles that could
// each be it, and are not the same, are an error. Of a kernel whose sandbox extension names no
// such operation among its own (macOS 11 and 12) one byte is kept, and it has no map.
func kernelClassMap(kc []byte, names *filterNames) ([]byte, error) {
	return kernelOwnProfile(kc, names, classOperation, nil)
}

// kernelOwnProfile is what is kept of the kernel's own profile, which is the one whose map of
// storage classes leads to named classes, for one of its operations: the number of the
// operation, in two bytes, and the profile as far as reach says the operation's tests go (as
// far as the map of storage classes, if it says nothing). One byte is kept of a kernel whose
// sandbox extension names no such operation, or none for the map the profile is found by.
func kernelOwnProfile(kc []byte, names *filterNames, name string, reach func(profile []byte, operation int) (int, bool)) ([]byte, error) {
	from, to := sandboxExtensionRange(kc)
	ext := kc[from:to]
	class, ok := operationNumber(ext, classOperation)
	if !ok {
		return []byte{0}, nil // a kernel whose sandbox has no such operation
	}
	operation, ok := operationNumber(ext, name)
	if !ok {
		return []byte{0}, nil
	}
	var found []byte
	for q := 0; q+16 < len(ext); q += 2 {
		if le.Uint16(ext[q:]) != 0 || int(ext[q+4]) <= class {
			continue
		}
		if _, end, ok := readClassMap(ext[q:], class, names); ok {
			if reach != nil {
				if end, ok = reach(ext[q:], operation); !ok {
					continue
				}
			}
			one := ext[q : q+end]
			if found != nil && !bytes.Equal(found, one) {
				return nil, errors.New("the kernelcache has two profiles that could each be the kernel's own, which differ in " + name)
			}
			found = one
		}
	}
	if found == nil {
		return nil, errNoClassMap
	}
	return append([]byte{byte(operation), byte(operation >> 8)}, found...), nil
}

// openClassMap reads what kernelClassMap kept: nil of a kernel that has no map.
func openClassMap(kept []byte, names *filterNames) (*classMap, error) {
	profile, operation, err := keptProfile(kept)
	if err != nil || profile == nil {
		return nil, err
	}
	c, _, ok := readClassMap(profile, operation, names)
	if !ok {
		return nil, errNoClassMap
	}
	return c, nil
}

// keptProfile reads what kernelOwnProfile kept: the profile and the operation's number, or no
// profile of a kernel that has none for it.
func keptProfile(kept []byte) (profile []byte, operation int, err error) {
	switch len(kept) {
	case 0:
		return nil, 0, errNoClassMap
	case 1:
		return nil, 0, nil
	}
	return kept[2:], int(le.Uint16(kept)), nil
}

// classAsk is what the chain asks that is not of the path alone.
type classAsk struct {
	home      func(path []byte, at int) (bool, error) // whether a home begins there, as far as its own letters
	homeLen   int
	relative  func() ([]byte, error)          // the path from where its volume is mounted
	attribute func(name string) (bool, error) // something of the file, by the release's name for it
}

// class is the name of a path's storage class, the path in small letters: "" if it has none.
// A question that cannot be answered is asked both ways, and is an error only if the answers
// lead to two classes.
func (c *classMap) class(path []byte, ask classAsk) (string, error) {
	return c.from(c.entry, path, ask, 0)
}

func (c *classMap) from(i int, path []byte, ask classAsk, depth int) (string, error) {
	for steps := 0; steps <= c.count; steps++ {
		n := c.b[c.nodes+nodeBytes*i:]
		if n[0] == 1 {
			if le.Uint16(n[2:])&classNamed == 0 {
				return "", nil
			}
			s, _ := c.text(int(le.Uint16(n[6:])))
			return string(s[:len(s)-1]), nil
		}
		what, yes, no := int(le.Uint16(n[2:])), int(le.Uint16(n[4:])), int(le.Uint16(n[6:]))
		var holds bool
		var err error
		switch kind, _ := c.filter(n[1]); kind {
		case "path":
			s, _ := c.text(what)
			holds, err = c.pattern(s, path, ask)
		case "mount-relative-path":
			var rel []byte
			if rel, err = ask.relative(); err == nil {
				s, _ := c.text(what)
				holds, err = c.pattern(s, rel, ask)
			}
		case "regex":
			s, _ := c.text(c.regex[what])
			holds, err = regexHolds(s, path)
		case "file-attribute":
			if name, ok := c.names.attribute[what]; ok {
				holds, err = ask.attribute(name)
			} else {
				err = unknownClass{fmt.Sprintf("what the file-attribute %d is", what)}
			}
		default: // what was not measured: where a file provider has its root, where a volume is mounted, and any other
			err = unknownClass{"what the filter " + kind + " says"}
		}
		var unknown unknownClass
		switch {
		case errors.As(err, &unknown):
			if depth > 24 {
				return "", err
			}
			a, errA := c.from(yes, path, ask, depth+1)
			b, errB := c.from(no, path, ask, depth+1)
			switch { // what the class hangs on is the last of what could not be answered
			case errA != nil:
				return "", errA
			case errB != nil:
				return "", errB
			case a != b:
				return "", err
			}
			return a, nil
		case err != nil:
			return "", err
		case holds:
			i = yes
		default:
			i = no
		}
	}
	return "", errors.New("the kernel's map of storage classes does not end")
}

// pattern is whether a pattern holds of a path.
func (c *classMap) pattern(b, path []byte, ask classAsk) (bool, error) {
	type state struct{ pc, at, kept int }
	bad := func(pc int) (bool, error) {
		return false, fmt.Errorf("a pattern of the kernel's map of storage classes has a step that is not known (%#x at %d of %x)", b[min(pc, len(b)-1)], pc, b)
	}
	stack := []state{{}}
	for tried := 0; len(stack) != 0; {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for {
			if tried++; tried > maxPatternStates {
				return false, errors.New("a pattern of the kernel's map of storage classes does not end")
			}
			if s.pc >= len(b) {
				return bad(s.pc)
			}
			step := b[s.pc]
			next := s.pc + 1
			var to []int // where in the path it may go on
			linked := true
			switch {
			case step == 0x0a:
				return true, nil
			case step == 0x06:
				s.kept, s.pc = s.at, next
				continue
			case step == 0x05:
				s.at, s.pc = s.kept, next
				continue
			case step >= 0x40 && step < 0x80, step == 0x04:
				n := int(step) - 0x40 + 1
				if step == 0x04 {
					if next >= len(b) {
						return bad(s.pc)
					}
					n, next = 65+int(b[next]), next+1
				}
				if next+n > len(b) {
					return bad(s.pc)
				}
				if bytes.HasPrefix(path[s.at:], b[next:next+n]) {
					to = []int{s.at + n}
				}
				next += n
			case step == 0x00:
				if s.at == len(path) {
					to = []int{s.at}
				}
			case step >= 0x10 && step < 0x20:
				if int(step-0x10) >= len(c.vars) {
					return bad(s.pc)
				}
				switch c.vars[step-0x10] {
				case "any_path_component":
					end := s.at
					for end < len(path) && path[end] != '/' {
						end++
					}
					if end > s.at {
						to = []int{end}
					}
				case "any_uuid":
					if isUUID(path[s.at:]) {
						to = []int{s.at + 36}
					}
				case "any_user_home":
					is, err := ask.home(path, s.at)
					if err != nil {
						return false, err
					}
					if is {
						to = []int{s.at + ask.homeLen}
					}
				default:
					return false, fmt.Errorf("the variable %q of the kernel's map of storage classes is not known", c.vars[step-0x10])
				}
			case step == 0x02, step == 0x03:
				if next >= len(b) {
					return bad(s.pc)
				}
				stop := b[next]
				next++
				if step == 0x02 {
					if end := bytes.IndexByte(path[s.at:], stop); end >= 0 {
						to = []int{s.at + end + 1}
					}
				} else {
					for i := len(path) - 1; i >= s.at; i-- { // the first of them is tried first
						if path[i] == stop {
							to = append(to, i+1)
						}
					}
				}
			case step == 0x0b:
				if next >= len(b) {
					return bad(s.pc)
				}
				count := b[next]
				ranges := int(count&0x7f) + 1
				next++
				if next+2*ranges > len(b) {
					return bad(s.pc)
				}
				in := func(x byte) bool {
					for r := range ranges {
						if x >= b[next+2*r] && x <= b[next+2*r+1] {
							return true
						}
					}
					return false
				}
				if count&0x80 != 0 {
					linked = false
					end := s.at
					for end < len(path) && in(path[end]) {
						end++
					}
					for i := s.at; i <= end; i++ { // the longest run is tried first
						to = append(to, i)
					}
				} else if s.at < len(path) && in(path[s.at]) {
					to = []int{s.at + 1}
				}
				next += 2 * ranges
			default:
				return bad(s.pc)
			}
			if linked {
				if next >= len(b) {
					return bad(s.pc)
				}
				switch l := b[next]; {
				case l == 0x0f:
					next++
				case l&0x80 != 0:
					next++
					stack = append(stack, state{next + int(l&0x7f) + 1, s.at, s.kept})
				case l == 0x08 && next+2 < len(b):
					far := 128 + int(le.Uint16(b[next+1:]))
					next += 3
					stack = append(stack, state{next + far + 1, s.at, s.kept})
				default:
					return bad(next)
				}
			}
			if len(to) == 0 {
				break
			}
			for _, at := range to[:len(to)-1] {
				stack = append(stack, state{next, at, s.kept})
			}
			s.pc, s.at = next, to[len(to)-1]
		}
	}
	return false, nil
}

// isUUID is whether a text begins with a UUID as it is written, in small letters.
func isUUID(s []byte) bool {
	if len(s) < 36 {
		return false
	}
	for i, c := range s[:36] {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f'):
			return false
		}
	}
	return true
}

// regexHolds is whether a regular expression of the profile's holds of a path.
func regexHolds(r, path []byte) (bool, error) {
	if len(r) < 6 || r[0] != 0 || r[1] != 0 || r[2] != 0 || r[3] != 3 || int(le.Uint16(r[4:])) > len(r)-6 {
		return false, fmt.Errorf("a regular expression of the kernel's map of storage classes is not as known (%x)", r)
	}
	prog := r[6 : 6+int(le.Uint16(r[4:]))]
	type state struct{ pc, at int }
	seen := map[state]bool{}
	stack := []state{{}}
	bad := func(pc int) (bool, error) {
		return false, fmt.Errorf("a regular expression of the kernel's map of storage classes has a step that is not known (at %d of %x)", pc, prog)
	}
	for len(stack) != 0 {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[s] {
			continue
		}
		seen[s] = true
		if s.pc >= len(prog) {
			return bad(s.pc)
		}
		operand := func(n int) bool { return s.pc+n < len(prog) }
		switch prog[s.pc] {
		case 0x15:
			return true, nil
		case 0x02:
			if !operand(1) {
				return bad(s.pc)
			}
			if s.at < len(path) && path[s.at] == prog[s.pc+1] {
				stack = append(stack, state{s.pc + 2, s.at + 1})
			}
		case 0x09:
			if s.at < len(path) {
				stack = append(stack, state{s.pc + 1, s.at + 1})
			}
		case 0x19:
			if s.at == 0 {
				stack = append(stack, state{s.pc + 1, s.at})
			}
		case 0x29:
			if s.at == len(path) {
				stack = append(stack, state{s.pc + 1, s.at})
			}
		case 0x2f:
			if !operand(2) {
				return bad(s.pc)
			}
			stack = append(stack, state{int(le.Uint16(prog[s.pc+1:])), s.at}, state{s.pc + 3, s.at})
		case 0x0a:
			if !operand(2) {
				return bad(s.pc)
			}
			stack = append(stack, state{int(le.Uint16(prog[s.pc+1:])), s.at})
		case 0x1b:
			if !operand(2) || prog[s.pc+1] <= prog[s.pc+2] {
				return bad(s.pc)
			}
			if s.at < len(path) && !(path[s.at] > prog[s.pc+2] && path[s.at] < prog[s.pc+1]) {
				stack = append(stack, state{s.pc + 3, s.at + 1})
			}
		default:
			return bad(s.pc)
		}
	}
	return false, nil
}
