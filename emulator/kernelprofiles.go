package emulator

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/KishanBagaria/ipswrun/dyldcache"
	"github.com/blacktop/go-macho"
)

// The sandbox profiles a kernel has by name are in its kernelcache: the sandbox extension holds
// a collection of compiled profiles, and a daemon that asks for one by name (opendirectoryd) is
// given it by the kernel, where any other is compiled from a file of the release's. Which names
// those are is read from the release's own kernelcache, by the collection's shape and not by
// where a release has it or how long its parts are:
//
//	the number 0x8000, the number of nodes, and among the next few numbers that of profiles;
//	a record of one length for each profile, which begins with where its name is, and whose
//	numbers past the first few are each one of the nodes;
//	8 bytes for each node; and, from the next multiple of 8, the strings, each a length (with
//	its closing zero) and then the bytes, a name's place being counted in eights.
//
// On macOS 27.2.1 this gives the 14 names a Mac's kernel was measured to have, of 63,433 it was
// asked about, and no other.

const (
	sandboxExtension        = "com.apple.security.sandbox"
	collectionMagic         = 0x8000
	loadFilesetEntry        = 0x80000035 // LC_FILESET_ENTRY
	machHeader64            = 0xFEEDFACF
	machFileset             = 0xC // MH_FILESET
	maxProfiles             = 4096
	maxProfileRecord        = 8192
	maxCollectionStart      = 64
	maxLargeCollectionStart = 8192
	fewestProfiles          = 2
	recordHead              = 8 // of a record: its name's place and what else is not a node
)

// profilesReading names what kernelProfiles makes of a kernelcache, for keeping it between
// runs: a change to how the names are read is a change to the number here.
const profilesReading = "sandbox profile names, 3"

var errNoProfiles = errors.New("no collection of sandbox profiles was found in the kernelcache")

// kernelProfiles is the names of the sandbox profiles a kernel gives by name: those of the first
// collection in its sandbox extension. The newest releases have a second after it, of profiles
// for the extension's own tests, which a Mac's kernel was measured not to give by name (macOS
// 27.2.1). A collection that can be read as one in two ways, each with a name the other has not,
// is an error.
func kernelProfiles(kc []byte) ([]string, error) {
	c, err := kernelProfileCollection(kc)
	if err != nil {
		return nil, err
	}
	return c.names, nil
}

type profileCollection struct {
	b                      []byte
	names                  []string
	start, record, strings int
	ambiguous              bool
}

// namedProfileEntry opens the same collection used for the kernel's profile names.
// The operation table ends at the record boundary. The node array is aligned
// to eight bytes immediately after the last record and shared by every profile.
func namedProfileEntry(kc []byte, profile, operation string) (*classMap, error) {
	from, to := sandboxExtensionRange(kc)
	op, ok := operationNumber(kc[from:to], operation)
	if !ok {
		return nil, fmt.Errorf("kernel sandbox operation %q not found", operation)
	}
	c, err := kernelProfileCollection(kc)
	if err != nil {
		return nil, err
	}
	i := slices.Index(c.names, profile)
	if i < 0 {
		return nil, fmt.Errorf("kernel sandbox profile %q not found", profile)
	}
	operations := int(c.b[4])
	head := c.record - 2*operations
	if c.ambiguous || head < 4 || head > recordHead || op >= operations {
		return nil, fmt.Errorf("unsupported kernel sandbox profile layout for %q", profile)
	}
	count := int(le.Uint16(c.b[2:]))
	table := c.start + i*c.record + head
	entry := int(le.Uint16(c.b[table+2*op:]))
	if entry >= count {
		return nil, fmt.Errorf("invalid %s entry in kernel sandbox profile %q", operation, profile)
	}
	return &classMap{b: c.b, nodes: c.strings - count*nodeBytes, count: count, strings: c.strings, entry: entry}, nil
}

func kernelProfileCollection(kc []byte) (*profileCollection, error) {
	from, to := sandboxExtensionRange(kc)
	for q := from; q+maxCollectionStart < to; q += 2 {
		if le.Uint16(kc[q:]) != collectionMagic {
			continue
		}
		readings := collectionsAt(kc[q:to])
		if len(readings) == 0 {
			continue
		}
		// The many ways tried may read some of a collection's own records as a shorter one (the
		// last two of macOS 12.0.1's fourteen are so read): the reading with the most names is
		// the collection if every other has only names of its. Two that each have a name the
		// other lacks are two ways of reading it, and an error.
		most := slices.MaxFunc(readings, func(a, b profileCollection) int { return len(a.names) - len(b.names) })
		for _, reading := range readings {
			names := reading.names
			if len(names) == len(most.names) && (most.start != reading.start || most.record != reading.record) {
				most.ambiguous = true
			}
			for _, name := range names {
				if !slices.Contains(most.names, name) {
					return nil, fmt.Errorf("what looks like the kernelcache's collection of sandbox profiles reads two ways (%d names: %v; or %d: %v)", len(most.names), most.names, len(names), names)
				}
			}
		}
		return &most, nil
	}
	return nil, errNoProfiles
}

// sandboxExtensionRange is where in a kernelcache the sandbox extension is, if the kernelcache
// is a set of files that names its parts (as those of every Mac with Apple's chips are, and an
// iPhone's since iOS 16); otherwise it is all of it.
func sandboxExtensionRange(kc []byte) (from, to int) {
	if len(kc) < 32 || le.Uint32(kc) != machHeader64 || le.Uint32(kc[12:]) != machFileset {
		return 0, len(kc)
	}
	type entry struct {
		at   int
		name string
	}
	var entries []entry
	at := 32
	for range le.Uint32(kc[16:]) { // ncmds
		if at+8 > len(kc) {
			break
		}
		cmd, size := le.Uint32(kc[at:]), int(le.Uint32(kc[at+4:]))
		if size < 8 || at+size > len(kc) {
			break
		}
		if cmd == loadFilesetEntry && size >= 32 { // vmaddr, fileoff, the name's place, reserved
			name := kc[at+int(le.Uint32(kc[at+24:])) : at+size]
			if end := bytes.IndexByte(name, 0); end >= 0 {
				name = name[:end]
			}
			entries = append(entries, entry{int(le.Uint64(kc[at+16:])), string(name)})
		}
		at += size
	}
	slices.SortFunc(entries, func(a, b entry) int { return a.at - b.at })
	for i, e := range entries {
		if e.name != sandboxExtension || e.at >= len(kc) {
			continue
		}
		if i+1 < len(entries) && entries[i+1].at <= len(kc) {
			return e.at, entries[i+1].at
		}
		return e.at, len(kc)
	}
	return 0, len(kc)
}

// collectionsAt is the names of the profiles of a collection that begins at the start of c, as
// each way of reading what is there as one gives them: none if it is not one. Every profile's
// record must lead to a name, and no two to the same.
//
// macOS builtin collections have small pre-profile tables (start <= 64); iOS builtin collections
// carry larger regex, variable, state and entitlement tables before the profile records (e.g.
// start = 504 on iOS 14.0, start = 730 on iOS 27.2.1), where byte 4 is the per-profile operation
// count so each record is head + 2*c[4] bytes for a small record header (4..8 bytes across releases).
func collectionsAt(c []byte) []profileCollection {
	var found []profileCollection
	nodes := int(le.Uint16(c[2:]))
	if nodes == 0 {
		return nil
	}
	sbOps := int(c[4])
	for field := 4; field < 20; field += 2 { // which of the numbers after is how many profiles
		count := int(le.Uint16(c[field:]))
		if count < fewestProfiles || count > maxProfiles {
			continue
		}
		for start := field + 2; start <= maxCollectionStart; start += 2 { // where the records begin
			if start+count*4+nodes*8 >= len(c) {
				break
			}
			for record := 4; record <= maxProfileRecord; record += 2 { // how long each is
				strings := (start + count*record + nodes*8 + 7) &^ 7
				if strings >= len(c) {
					break
				}
				if names := profileNames(c, start, record, count, nodes, strings); names != nil {
					found = append(found, profileCollection{b: c, names: names, start: start, record: record, strings: strings})
				}
			}
		}
		if sbOps >= 16 {
			minRecord := 2 + 2*sbOps
			for start := maxCollectionStart + 2; start <= maxLargeCollectionStart; start += 2 {
				if start+count*minRecord+nodes*8 >= len(c) {
					break
				}
				if int(le.Uint16(c[start+recordHead:])) >= nodes {
					continue
				}
				for head := 2; head <= 16; head += 2 {
					record := head + 2*sbOps
					strings := (start + count*record + nodes*8 + 7) &^ 7
					if strings >= len(c) {
						break
					}
					if names := profileNames(c, start, record, count, nodes, strings); names != nil {
						found = append(found, profileCollection{b: c, names: names, start: start, record: record, strings: strings})
					}
				}
			}
		}
	}
	return found
}

func profileNames(c []byte, start, record, count, nodes, strings int) []string {
	// Reject non-collections quickly by checking the first profile's name before scanning all records.
	at0 := strings + 8*int(le.Uint16(c[start:]))
	if at0+3 > len(c) {
		return nil
	}
	l0 := int(le.Uint16(c[at0:]))
	if l0 < 2 || at0+2+l0 > len(c) || c[at0+2+l0-1] != 0 {
		return nil
	}
	names := make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	for i := range count {
		at := strings + 8*int(le.Uint16(c[start+i*record:]))
		if at+3 > len(c) {
			return nil
		}
		length := int(le.Uint16(c[at:]))
		if length < 2 || at+2+length > len(c) || c[at+2+length-1] != 0 {
			return nil
		}
		name := c[at+2 : at+2+length-1]
		for _, b := range name {
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '.' || b == '-' || b == '_') {
				return nil
			}
		}
		s := string(name)
		if _, dup := seen[s]; dup {
			return nil
		}
		seen[s] = struct{}{}
		for p := start + i*record + recordHead; p < start+(i+1)*record; p += 2 {
			if int(le.Uint16(c[p:])) >= nodes {
				return nil
			}
		}
		names = append(names, s)
	}
	return names
}

// profileDirectories are where a release keeps the sandbox profiles that are files.
var profileDirectories = []string{"/System/Library/Sandbox/Profiles", "/usr/share/sandbox"}

// kernelHasProfile is Sandbox 22's answer: whether the kernel has a sandbox profile by a name.
// It has none that is a file of the release's (a Mac's kernel was asked of all 610 that are, on
// macOS 27.2.1, and had none), so those are told apart without the kernelcache, which is read
// for the others, once. Were that not so of another release, a guest would be told its kernel has
// no such profile and compile the file instead.
func (p *Process) kernelHasProfile(name string, a []uint64) bool {
	m := p.m
	if m.cfg.KernelReading == nil {
		return false
	}
	for _, dir := range profileDirectories {
		if t, ok := p.resolve(dir + "/" + name + ".sb"); ok && t.kind != dirFD {
			return false
		}
	}
	if m.profiles == nil && m.profilesErr == nil {
		m.profiles, m.profilesErr = away(m.clock, func() ([]string, error) { // the host's work, not the guest's time
			// The names, each with a zero after it, as they are kept between runs.
			names, err := m.cfg.KernelReading(profilesReading, func(kc []byte) ([]byte, error) {
				names, err := kernelProfiles(kc)
				return []byte(strings.Join(names, "\x00") + "\x00"), err
			})
			if err != nil {
				return nil, err
			}
			return strings.Split(strings.TrimSuffix(string(names), "\x00"), "\x00"), nil
		})
		p.note("  the kernel's sandbox profiles: %v %v", m.profiles, m.profilesErr)
	}
	if m.profilesErr != nil {
		p.unimplemented("a sandbox profile by name, of a kernel whose profiles could not be read ("+m.profilesErr.Error()+")", a)
		return false
	}
	return slices.Contains(m.profiles, name)
}

const (
	rootlessSetClassReading = "sandbox rootless set storage class call, 1"
	libSystemSandboxPath    = "/usr/lib/system/libsystem_sandbox.dylib"
)

func readCacheAt(c *dyldcache.Cache, addr uint64, n int) ([]byte, error) {
	m := c.Mapping(addr)
	if m == nil || n <= 0 {
		return nil, nil
	}
	off := addr - m.Address
	if off >= m.Size {
		return nil, nil
	}
	want := min(uint64(n), m.Size-off)
	return m.File.Pread(int64(m.Offset+off), int64(want))
}

func cacheHasString(c *dyldcache.Cache, addr uint64, want string) bool {
	b, err := readCacheAt(c, addr, len(want)+1)
	return err == nil && len(b) == len(want)+1 && string(b[:len(want)]) == want && b[len(want)] == 0
}

func readULEB128(b []byte) (uint64, int, bool) {
	var v uint64
	var shift uint
	for i, c := range b {
		if shift >= 64 {
			return 0, 0, false
		}
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, i + 1, true
		}
		shift += 7
	}
	return 0, 0, false
}

// lookupExportTrie resolves a regular (non-reexport, non-resolver) symbol offset from a Mach-O
// LC_DYLD_EXPORTS_TRIE / LC_DYLD_INFO export trie.
func lookupExportTrie(trie []byte, name string) (uint64, bool) {
	var node uint64
	rem := name
	for {
		if node >= uint64(len(trie)) {
			return 0, false
		}
		p := int(node)
		termSize, n, ok := readULEB128(trie[p:])
		if !ok {
			return 0, false
		}
		p += n
		if uint64(p)+termSize > uint64(len(trie)) {
			return 0, false
		}
		if rem == "" {
			if termSize == 0 {
				return 0, false
			}
			term := trie[p : p+int(termSize)]
			flags, fn, ok := readULEB128(term)
			if !ok || flags&0x1B != 0 { // require REGULAR (0), not REEXPORT (0x8) or STUB_AND_RESOLVER (0x10)
				return 0, false
			}
			addr, _, ok := readULEB128(term[fn:])
			return addr, ok
		}
		p += int(termSize)
		if p >= len(trie) {
			return 0, false
		}
		children := int(trie[p])
		p++
		matched := false
		for range children {
			end := bytes.IndexByte(trie[p:], 0)
			if end < 0 {
				return 0, false
			}
			edge := string(trie[p : p+end])
			p += end + 1
			child, cn, ok := readULEB128(trie[p:])
			if !ok {
				return 0, false
			}
			p += cn
			if len(edge) > 0 && strings.HasPrefix(rem, edge) {
				rem = rem[len(edge):]
				node = child
				matched = true
				break
			}
		}
		if !matched {
			return 0, false
		}
	}
}

// cacheRootlessSetStorageClassCall inspects the release's own /usr/lib/system/libsystem_sandbox.dylib
// in the dyld shared cache and reads the exact __mac_syscall("Sandbox", N, ...) call number passed by
// _rootless_convert_to_datavault (260 on macOS 11-12 and iOS 14-15; 261 on macOS 13+ and iOS 16+).
// This works uniformly on both macOS and iOS, including stripped iOS kernelcaches and pre-MH_FILESET
// iOS 14, without needing to fetch the kernelcache. Returns 0 if indeterminate.
func cacheRootlessSetStorageClassCall(c *dyldcache.Cache) (uint32, error) {
	return cacheSandboxCallOf(c, "_rootless_convert_to_datavault")
}

// cacheSandboxCallOf is the number of the first __mac_syscall("Sandbox", N, ...) that a
// function the release's libsystem_sandbox.dylib exports makes, read from its instructions;
// 0 if the library has no such function or the number cannot be told.
func cacheSandboxCallOf(c *dyldcache.Cache, symbol string) (uint32, error) {
	if c == nil {
		return 0, nil
	}
	libAddr, err := c.ImageAddress(libSystemSandboxPath)
	if err != nil || libAddr == 0 {
		return 0, err
	}
	hdr, err := readCacheAt(c, libAddr, 32)
	if err != nil || len(hdr) < 32 || le.Uint32(hdr[0:]) != machHeader64 {
		return 0, err
	}
	ncmds, sizeofcmds := le.Uint32(hdr[16:]), le.Uint32(hdr[20:])
	if sizeofcmds == 0 || sizeofcmds > 1<<20 {
		return 0, nil
	}
	cmds, err := readCacheAt(c, libAddr, 32+int(sizeofcmds))
	if err != nil || len(cmds) < 32+int(sizeofcmds) {
		return 0, err
	}
	var expOff, expSize uint32
	var leVM, leFileOff uint64
	off := uint32(32)
	for range ncmds {
		if off+8 > uint32(len(cmds)) {
			break
		}
		cmd, size := le.Uint32(cmds[off:]), le.Uint32(cmds[off+4:])
		if size < 8 || off+size > uint32(len(cmds)) {
			break
		}
		switch cmd {
		case 0x19: // LC_SEGMENT_64
			if size >= 72 && strings.TrimRight(string(cmds[off+8:off+24]), "\x00") == "__LINKEDIT" {
				leVM = le.Uint64(cmds[off+24:])
				leFileOff = le.Uint64(cmds[off+40:])
			}
		case 0x80000033: // LC_DYLD_EXPORTS_TRIE
			if size >= 16 {
				expOff = le.Uint32(cmds[off+8:])
				expSize = le.Uint32(cmds[off+12:])
			}
		case 0x22, 0x80000022: // LC_DYLD_INFO / LC_DYLD_INFO_ONLY
			if size >= 48 && expSize == 0 {
				expOff = le.Uint32(cmds[off+40:])
				expSize = le.Uint32(cmds[off+44:])
			}
		}
		off += size
	}
	if leVM == 0 || expSize == 0 || expSize > 4<<20 || uint64(expOff) < leFileOff {
		return 0, nil
	}
	leMap := c.Mapping(leVM)
	if leMap == nil {
		return 0, nil
	}
	trieOffInMap := (leVM - leMap.Address) + (uint64(expOff) - leFileOff)
	if trieOffInMap+uint64(expSize) > leMap.Size {
		return 0, nil
	}
	trie, err := leMap.File.Pread(int64(leMap.Offset+trieOffInMap), int64(expSize))
	if err != nil || len(trie) < int(expSize) {
		return 0, err
	}
	symOff, ok := lookupExportTrie(trie, symbol)
	if !ok {
		return 0, nil
	}
	fnAddr := libAddr + symOff
	code, err := readCacheAt(c, fnAddr, 256)
	if err != nil {
		return 0, err
	}
	var pages [31]uint64
	var x0IsSandbox bool
	var w1Imm uint32
	for i := 0; i+4 <= len(code); i += 4 {
		w := le.Uint32(code[i:])
		pc := fnAddr + uint64(i)
		rd := w & 0x1F
		switch {
		case w&0x9F000000 == 0x90000000 && rd < 31: // ADRP Xd, #imm
			immlo := uint64((w >> 29) & 3)
			immhi := uint64((w >> 5) & 0x7FFFF)
			imm := int64((immhi<<2)|immlo) << 12
			if imm&(1<<32) != 0 {
				imm |= ^int64((1 << 33) - 1)
			}
			pages[rd] = uint64(int64(pc&^0xFFF) + imm)
			if rd == 0 {
				x0IsSandbox = false
			}
		case w&0x9F00001F == 0x10000000: // ADR X0, #imm
			immlo := uint64((w >> 29) & 3)
			immhi := uint64((w >> 5) & 0x7FFFF)
			imm := int64((immhi << 2) | immlo)
			if imm&(1<<20) != 0 {
				imm |= ^int64((1 << 21) - 1)
			}
			x0IsSandbox = cacheHasString(c, uint64(int64(pc)+imm), "Sandbox")
		case w&0xFF80001F == 0x91000000: // ADD X0, Xn, #imm12{, LSL #12}
			rn := (w >> 5) & 0x1F
			if rn < 31 && pages[rn] != 0 {
				imm12 := uint64((w >> 10) & 0xFFF)
				if (w>>22)&1 != 0 {
					imm12 <<= 12
				}
				x0IsSandbox = cacheHasString(c, pages[rn]+imm12, "Sandbox")
			} else {
				x0IsSandbox = false
			}
		case w&0x7FE0001F == 0x52800001: // MOVZ W1/X1, #imm16 (hw=0)
			w1Imm = (w >> 5) & 0xFFFF
		case w&0xFC000000 == 0x94000000: // BL #imm
			if x0IsSandbox && w1Imm != 0 {
				return w1Imm, nil
			}
			pages = [31]uint64{}
			x0IsSandbox = false
			w1Imm = 0
		case w == 0xD65F03C0 || w == 0xD65F0BFF || w == 0xD65F0FFF: // RET / RETAA / RETAB
			return 0, nil
		}
	}
	return 0, nil
}

// kernelRootlessSetStorageClassCall inspects the release's own com.apple.security.sandbox kext
// symbol table to determine which __mac_syscall number maps to _syscall_rootless_set_storage_class:
// macOS 11-12 put it at 260 (0x104); macOS 13+ inserted _syscall_rootless_protected_volume_fd at
// 260, shifting _syscall_rootless_set_storage_class to 261 (0x105). Returns 0 if indeterminate.
func kernelRootlessSetStorageClassCall(kc []byte) (uint32, error) {
	mf, err := macho.NewFile(bytes.NewReader(kc))
	if err != nil {
		return 0, err
	}
	sub, err := mf.GetFileSetFileByName(sandboxExtension)
	if err != nil {
		return 0, err
	}
	if sub.Symtab == nil {
		return 0, nil
	}
	var hasSet, hasProtectedFD bool
	for _, s := range sub.Symtab.Syms {
		switch s.Name {
		case "_syscall_rootless_set_storage_class":
			hasSet = true
		case "_syscall_rootless_protected_volume_fd":
			hasProtectedFD = true
		}
	}
	if !hasSet {
		return 0, nil
	}
	if hasProtectedFD {
		return 261, nil
	}
	return 260, nil
}

// sandboxSetStorageClassCall returns the release's Sandbox __mac_syscall number for
// _syscall_rootless_set_storage_class (260 on macOS 11-12 / iOS 14-15, 261 on macOS 13+ / iOS 16+),
// derived from the release's own libsystem_sandbox.dylib in the dyld shared cache (falling back to
// the kernelcache symbol table when no cache image is present). When neither says, it is 0: the
// number is not known, and a call of 260 or 261 stops the run and names itself.
func (p *Process) sandboxSetStorageClassCall() uint32 {
	m := p.m
	if m.sandboxSetClassDone {
		return m.sandboxSetClassCall
	}
	m.sandboxSetClassDone = true
	if m.cfg.Cache != nil {
		n, err := away(m.clock, func() (uint32, error) {
			return cacheRootlessSetStorageClassCall(m.cfg.Cache)
		})
		if err == nil && n != 0 {
			m.sandboxSetClassCall = n
			p.note("  sandbox rootless set_storage_class call (from libsystem_sandbox): %d", n)
			return n
		}
	}
	if m.cfg.KernelReading == nil {
		return 0
	}
	raw, err := away(m.clock, func() ([]byte, error) {
		return m.cfg.KernelReading(rootlessSetClassReading, func(kc []byte) ([]byte, error) {
			n, err := kernelRootlessSetStorageClassCall(kc)
			if err != nil {
				return nil, err
			}
			return []byte(strconv.FormatUint(uint64(n), 10)), nil
		})
	})
	if err == nil {
		if n, perr := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 32); perr == nil {
			m.sandboxSetClassCall = uint32(n)
		}
	}
	p.note("  sandbox rootless set_storage_class call: %d (%v)", m.sandboxSetClassCall, err)
	return m.sandboxSetClassCall
}

// sandboxBastionCall is the release's Sandbox call by which a bastion profile is registered
// and taken away (68 on macOS 27.2.1), read from what its libsystem_sandbox.dylib's
// sandbox_unregister_bastion_profile asks; 0 where the library has none or it cannot be told.
func (p *Process) sandboxBastionCall() uint32 {
	m := p.m
	if !m.sandboxBastionDone && m.cfg.Cache != nil {
		m.sandboxBastionDone = true
		if n, err := away(m.clock, func() (uint32, error) {
			return cacheSandboxCallOf(m.cfg.Cache, "_sandbox_unregister_bastion_profile")
		}); err == nil {
			m.sandboxBastionCall = n
		}
		p.note("  sandbox bastion profile call (from libsystem_sandbox): %d", m.sandboxBastionCall)
	}
	return m.sandboxBastionCall
}

// sandboxBastion is the Sandbox call {bytes, size, 0, 0} by which syspolicyd gives the kernel
// the one profile XProtect watches every process by (its "bastion"), and with no bytes takes
// it away. As measured in a virtual machine (macOS 27.2) of a probe signed with the
// entitlement, a user's and root's alike: without the entitlement it is refused (EPERM);
// bytes that are nowhere are EFAULT; a profile is taken, over the one there was if any; and
// taking away is ENOENT where there is none. The profile is kept and nothing is watched by it:
// no process here is reported to XProtect. Bytes that are no profile, which a Mac refuses
// (EINVAL), are not told apart, a compiled profile not being read here.
func (p *Process) sandboxBastion(a []uint64) int64 {
	const entitlement, most = "com.apple.private.security.register-xprotect-profile", 16 << 20
	if !strings.Contains(p.entitlements, entitlement) {
		return -ePERM
	}
	args := p.read(a[2], 32)
	data, size := le.Uint64(args), le.Uint64(args[8:])
	switch {
	case le.Uint64(args[16:]) != 0 || le.Uint64(args[24:]) != 0 || size > most || data == 0 && size != 0:
		p.unimplemented("a bastion profile registered in a way that was not measured", a)
		return -eNOSYS
	case data == 0:
		if p.m.bastion == nil {
			return -eNOENT
		}
		p.m.bastion = nil
		return 0
	case !p.readableAll(data, size):
		return -eFAULT
	}
	p.m.bastion = append([]byte{}, p.read(data, size)...)
	return 0
}

// protectedVolumeCalls are the release's Sandbox call numbers of rootless_protected_volume and
// rootless_protected_volume_fd, read from its own libsystem_sandbox.dylib; 0 for one it has not.
func (p *Process) protectedVolumeCalls() (byPath, byFD uint32) {
	m := p.m
	if !m.protectedVolumeDone && m.cfg.Cache != nil {
		m.protectedVolumeDone = true
		for i, symbol := range []string{"_rootless_protected_volume", "_rootless_protected_volume_fd"} {
			if n, err := away(m.clock, func() (uint32, error) { return cacheSandboxCallOf(m.cfg.Cache, symbol) }); err == nil {
				m.protectedVolumeCalls[i] = n
			}
		}
		p.note("  sandbox protected volume calls (from libsystem_sandbox): %v", m.protectedVolumeCalls)
	}
	return m.protectedVolumeCalls[0], m.protectedVolumeCalls[1]
}

// protectedVolume is rootless_protected_volume and rootless_protected_volume_fd, the Sandbox
// calls {a path or a descriptor, &answer}: whether the volume a file is on is one System
// Integrity Protection guards, an answer of 64 bits. As measured on macOS 27.2.1, the same of
// a user and, in a virtual machine with the protection off, of root: a file of the system,
// data or Preboot volume is on one (1), whatever it is, and one of /dev is not (0), which a
// path through /dev/fd is whatever its descriptor is of; a volume of a disk image, APFS or
// HFS+, is not either, and no guest has one. A path is followed through its links, and one
// that names nothing fails as stat does, before the answer is looked for; a descriptor that
// is none is EBADF, and one of no file (a pipe, a socket, a kqueue, shared memory) ENOTSUP.
// No arguments, no path, and after those nowhere for the answer are EFAULT, and an answer is
// written only where the call succeeds. Stopping: an iPhone, a file under a mount of the
// run's own, which is no volume of a Mac's, and a descriptor of a kind that was not measured.
func (p *Process) protectedVolume(a []uint64, byFD bool) int64 {
	if a[2] == 0 {
		return -eFAULT
	}
	w := p.read(a[2], 16)
	subject, answer := le.Uint64(w), le.Uint64(w[8:])
	var path string
	if byFD {
		f := p.fds[uint64(uint32(subject))]
		switch f.(type) {
		case nil:
			return -eBADF
		case *shmFile:
			return -eNOTSUP
		default:
			switch {
			case isNoFileFD(f):
				return -eNOTSUP
			case f.base().path == "":
				p.unimplemented("whether the volume of a descriptor that is of no file on one is protected", a)
				return -eNOSYS
			}
		}
		path = f.base().path
	} else {
		if subject == 0 {
			return -eFAULT
		}
		name := p.cstr(subject)
		if name == "" {
			return -eNOENT
		}
		if pathTooLong(name) {
			return -eNAMETOOLONG
		}
		t, _, errno := p.describePath("rootless_protected_volume", name, true)
		if errno != 0 {
			return errno
		}
		if path = t.path; under(p.absolute(name), "/dev") { // whatever a descriptor named there is of
			path = "/dev"
		}
	}
	if answer == 0 {
		return -eFAULT
	}
	protected := uint64(1)
	if under(path, "/dev") {
		protected = 0
	} else {
		for _, mt := range p.mounts {
			if under(path, mt.guest) && mt.dataOn == 0 && !mt.isPreboot() {
				p.unimplemented("whether a mount of the run's own is a protected volume: "+path, a)
				return -eNOSYS
			}
		}
	}
	p.write(answer, le64(protected))
	return 0
}

// pathTooLong reports whether path exceeds Darwin's PATH_MAX (1024 including NUL) or has any
// path component longer than NAME_MAX (255), matching XNU copyinstr/lookup ENAMETOOLONG checks.
func pathTooLong(path string) bool {
	if len(path) >= 1024 {
		return true
	}
	for rest := path; rest != ""; {
		comp, after, _ := strings.Cut(rest, "/")
		if len(comp) > 255 {
			return true
		}
		rest = after
	}
	return false
}
