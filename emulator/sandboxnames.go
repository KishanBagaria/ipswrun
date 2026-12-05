package emulator

import (
	"bytes"
	"errors"
	"strings"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// The numbers a compiled sandbox profile has for its filters, and for what the filter
// file-attribute asks, are the release's own: its libsandbox, which compiles profiles, has a
// table of the filters in the order of their numbers, each {its name, a name for what it
// takes, what kind that is, a list of the values it has by name}, the first of them empty and
// the second "path"; a list of values is pairs of a name and a number, of which the low 16
// bits are what a profile has. As read on macOS 27.2.1, where what a profile compiled there
// has for each was the same (path 1, mount-relative-path 2, file-attribute 57 and its 35
// values, fileprovider-syncroot-path 90, mount-root-path 91).

const libSandboxPath = "/usr/lib/libsandbox.1.dylib"

// filterNames is what a release's compiled profiles have for the filters the map of storage
// classes is made of.
type filterNames struct {
	filter    map[string]int
	attribute map[int]string
}

var errNoFilterNames = errors.New("the table of the sandbox's filters was not found in the release's libsandbox")

func cacheFilterNames(c *dyldcache.Cache) (*filterNames, error) {
	if c == nil {
		return nil, errNoFilterNames
	}
	lib, err := c.ImageAddress(libSandboxPath)
	if err != nil || lib == 0 {
		return nil, errNoFilterNames
	}
	hdr, err := readCacheAt(c, lib, 32)
	if err != nil || len(hdr) < 32 || le.Uint32(hdr) != machHeader64 {
		return nil, errNoFilterNames
	}
	cmds, err := readCacheAt(c, lib, 32+int(le.Uint32(hdr[20:])))
	if err != nil {
		return nil, errNoFilterNames
	}
	type segment struct{ addr, size uint64 }
	var text segment
	var data []segment
	for at := 32; at+8 <= len(cmds); {
		cmd, size := le.Uint32(cmds[at:]), int(le.Uint32(cmds[at+4:]))
		if size < 8 || at+size > len(cmds) {
			break
		}
		if cmd == 0x19 && size >= 72 { // LC_SEGMENT_64
			name := strings.TrimRight(string(cmds[at+8:at+24]), "\x00")
			s := segment{le.Uint64(cmds[at+24:]), le.Uint64(cmds[at+32:])}
			switch {
			case name == "__TEXT":
				text = s
			case name != "__LINKEDIT" && s.size != 0 && s.size < 1<<26:
				data = append(data, s)
			}
		}
		at += size
	}
	if text.size == 0 || text.size > 1<<26 {
		return nil, errNoFilterNames
	}
	words, err := readCacheAt(c, text.addr, int(text.size))
	if err != nil {
		return nil, errNoFilterNames
	}
	word := func(addr uint64) (string, bool) { // the text a pointer is to
		addr &= 1<<48 - 1
		if addr < text.addr || addr-text.addr >= uint64(len(words)) {
			return "", false
		}
		s := words[addr-text.addr:]
		end := bytes.IndexByte(s, 0)
		if end <= 0 || end > 128 {
			return "", false
		}
		return string(s[:end]), true
	}
	const entry = 32
	for _, s := range data {
		const page = 0x4000
		from := s.addr &^ (page - 1)
		n := (s.addr + s.size - from + page - 1) &^ (page - 1)
		if m := c.Mapping(from); m == nil || from+n > m.Address+m.Size {
			continue
		}
		b, err := c.Page(from, n, 0)
		if err != nil {
			continue
		}
		pointer := func(at int) uint64 { return le.Uint64(b[at:]) }
		for at := entry; at+2*entry <= len(b); at += 8 {
			if name, _ := word(pointer(at)); name != "path" || !bytes.Equal(b[at-entry:at], make([]byte, entry)) {
				continue
			}
			if next, _ := word(pointer(at + entry)); next != "mount-relative-path" {
				continue
			}
			names := &filterNames{filter: map[string]int{}, attribute: map[int]string{}}
			for i := 1; at+i*entry <= len(b); i++ {
				e := at + (i-1)*entry
				name, ok := word(pointer(e))
				if !ok {
					if pointer(e) == 0 { // a number with no filter
						continue
					}
					break
				}
				if _, twice := names.filter[name]; twice {
					break
				}
				names.filter[name] = i
				if name != "file-attribute" {
					continue
				}
				values := pointer(e+24) & (1<<48 - 1) // the list may be in another segment
				start := values &^ (page - 1)
				vm := c.Mapping(start)
				if vm == nil {
					return nil, errNoFilterNames
				}
				list, err := c.Page(start, min(4*page, vm.Address+vm.Size-start)&^(page-1), 0)
				if err != nil {
					return nil, errNoFilterNames
				}
				for v := int(values - start); v+16 <= len(list); v += 16 {
					value, ok := word(le.Uint64(list[v:]))
					if !ok {
						break
					}
					names.attribute[int(le.Uint16(list[v+8:]))] = value
				}
			}
			for _, need := range []string{"path", "mount-relative-path", "file-attribute"} {
				if names.filter[need] == 0 {
					return nil, errNoFilterNames
				}
			}
			if len(names.attribute) == 0 {
				return nil, errNoFilterNames
			}
			return names, nil
		}
	}
	return nil, errNoFilterNames
}
