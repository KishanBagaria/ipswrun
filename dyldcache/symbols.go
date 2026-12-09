package dyldcache

import (
	"errors"
	"sort"
)

// symbol is one defined symbol of an image's own symbol table: its unslid address, and where
// its name is in the string table.
type symbol struct {
	address uint64
	strx    uint32
}

// imageSymbols is what Symbol keeps of an image once it has read its symbol table.
type imageSymbols struct {
	syms    []symbol // sorted by address
	strings uint64   // the cache address of the string table
	size    uint32   // and its size
	names   map[uint32]string
}

// Symbol names the symbol of the image's own symbol table that the unslid address addr is in:
// the image's install name, the symbol's name, and how far past it addr is (past the image's
// start when there is no symbol). The table a cache keeps in each image is of its exported
// symbols; those of its own the build moved out to the cache's .symbols file are not read, so an
// address in a function that is not exported is named by the exported one before it.
func (c *Cache) Symbol(addr uint64) (path, name string, offset uint64, err error) {
	path, offset, err = c.Image(addr)
	if path == "" || err != nil {
		return path, "", offset, err
	}
	header := addr - offset
	c.symbolsMu.Lock()
	defer c.symbolsMu.Unlock()
	s := c.symbols[header]
	if s == nil {
		if s, err = c.readSymbols(header); err != nil {
			return path, "", offset, err
		}
		if c.symbols == nil {
			c.symbols = map[uint64]*imageSymbols{}
		}
		c.symbols[header] = s
	}
	j := sort.Search(len(s.syms), func(j int) bool { return s.syms[j].address > addr }) - 1
	if j < 0 || s.syms[j].address < header || s.syms[j].strx >= s.size {
		return path, "", offset, nil
	}
	sym := s.syms[j]
	name, ok := s.names[sym.strx]
	if !ok {
		b, err := c.read(s.strings+uint64(sym.strx), min(256, uint64(s.size-sym.strx)))
		if err != nil {
			return path, "", offset, err
		}
		name = cstring(b)
		s.names[sym.strx] = name
	}
	return path, name, addr - sym.address, nil
}

// read reads n bytes at an unslid cache address as the file has them, without fixups; a read
// that runs past the end of the mapping is cut there.
func (c *Cache) read(addr, n uint64) ([]byte, error) {
	m := c.Mapping(addr)
	if m == nil {
		return nil, errors.New("address outside cache")
	}
	n = min(n, m.Address+m.Size-addr)
	return m.File.Pread(int64(m.Offset+addr-m.Address), int64(n))
}

// readSymbols reads the defined symbols of the image whose Mach-O header is at header, by its
// load commands: its symbol table is in its __LINKEDIT, at the offsets LC_SYMTAB gives from where
// that segment's file offset is.
func (c *Cache) readSymbols(header uint64) (*imageSymbols, error) {
	h, err := c.read(header, 32)
	if err != nil {
		return nil, err
	}
	if len(h) < 32 || le.Uint32(h) != 0xFEEDFACF {
		return nil, errors.New("no 64-bit Mach-O header")
	}
	ncmds, sizeofcmds := le.Uint32(h[16:]), le.Uint32(h[20:])
	cmds, err := c.read(header+32, uint64(min(sizeofcmds, 1<<20)))
	if err != nil {
		return nil, err
	}
	var linkeditAddr, linkeditOff uint64
	var symoff, nsyms, stroff, strsize uint32
	for k := uint32(0); k < ncmds && len(cmds) >= 8; k++ {
		cmd, size := le.Uint32(cmds), le.Uint32(cmds[4:])
		if size < 8 || int(size) > len(cmds) {
			break
		}
		switch {
		case cmd == 0x19 && size >= 72 && cstring(cmds[8:24]) == "__LINKEDIT": // LC_SEGMENT_64
			linkeditAddr, linkeditOff = le.Uint64(cmds[24:]), le.Uint64(cmds[40:])
		case cmd == 0x2 && size >= 24: // LC_SYMTAB
			symoff, nsyms, stroff, strsize = le.Uint32(cmds[8:]), le.Uint32(cmds[12:]), le.Uint32(cmds[16:]), le.Uint32(cmds[20:])
		}
		cmds = cmds[size:]
	}
	s := &imageSymbols{names: map[uint32]string{}}
	if linkeditAddr == 0 || nsyms == 0 {
		return s, nil
	}
	base := linkeditAddr - linkeditOff
	table, err := c.read(base+uint64(symoff), uint64(nsyms)*16)
	if err != nil {
		return nil, err
	}
	s.syms, s.strings, s.size = definedSymbols(table), base+uint64(stroff), strsize
	return s, nil
}

// definedSymbols are the symbols of an nlist_64 table that are defined in a section, by address.
func definedSymbols(table []byte) []symbol {
	out := make([]symbol, 0, len(table)/16)
	for ; len(table) >= 16; table = table[16:] {
		if typ := table[4]; typ&0xE0 == 0 && typ&0x0E == 0x0E { // not a debugging entry, and N_SECT
			out = append(out, symbol{address: le.Uint64(table[8:]), strx: le.Uint32(table)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].address < out[j].address })
	return out
}
