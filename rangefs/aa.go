package rangefs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	aaMagic01 = "AA01"
	aaMagicY1 = "YAA1"
)

// aaEntry is one parsed header from an AA01 or YAA1 Apple Archive stream.
type aaEntry struct {
	typ       byte // 'F' file, 'D' dir, 'L' symlink, 'M' metadata, ...
	yop       byte // 'M' manifest, 'E' entry blob, 'O' directory/object list
	path      string
	link      string
	mode      uint32
	uid, gid  uint32
	flags     uint32
	mtime     int64 // nanoseconds since 1970
	ctime     int64
	btime     int64
	datOff    int64 // offset of DAT blob relative to end of header
	datSize   int64 // size of DAT blob
	blobTotal int64 // total size of all blobs (DAT, XAT, ACL, ...) following header
	hdrLen    int64 // header size in bytes
}

// parseAAHeader decodes one AA01/YAA1 header buffer (including its 6-byte magic+length prefix).
func parseAAHeader(buf []byte) (aaEntry, error) {
	if len(buf) < 6 {
		return aaEntry{}, io.ErrUnexpectedEOF
	}
	if magic := string(buf[:4]); magic != aaMagic01 && magic != aaMagicY1 {
		return aaEntry{}, fmt.Errorf("unexpected Apple Archive magic %q", magic)
	}
	e := aaEntry{hdrLen: int64(len(buf))}
	pos := 6
	// take returns the next n bytes of the header.
	take := func(n int) ([]byte, error) {
		if pos+n > len(buf) {
			return nil, io.ErrUnexpectedEOF
		}
		b := buf[pos : pos+n]
		pos += n
		return b, nil
	}
	// uintLE decodes the next n-byte (1, 2, 4 or 8) little-endian integer.
	uintLE := func(n int) (uint64, error) {
		b, err := take(n)
		if err != nil {
			return 0, err
		}
		var v uint64
		for i := n - 1; i >= 0; i-- {
			v = v<<8 | uint64(b[i])
		}
		return v, nil
	}
	for pos+4 <= len(buf) {
		key := string(buf[pos : pos+3])
		ft := buf[pos+3]
		pos += 4
		switch ft {
		case '1', '2', '4', '8':
			v, err := uintLE(int(ft - '0'))
			if err != nil {
				return e, err
			}
			switch key {
			case "TYP":
				e.typ = byte(v)
			case "YOP":
				e.yop = byte(v)
			case "UID":
				e.uid = uint32(v)
			case "GID":
				e.gid = uint32(v)
			case "MOD":
				e.mode = uint32(v)
			case "FLG":
				e.flags = uint32(v)
			}
		case 'P':
			n, err := uintLE(2)
			if err != nil {
				return e, err
			}
			b, err := take(int(n))
			if err != nil {
				return e, err
			}
			switch key {
			case "PAT":
				e.path = string(b)
			case "LNK":
				e.link = string(b)
			}
		case 'A', 'B', 'C':
			sz, err := uintLE(map[byte]int{'A': 2, 'B': 4, 'C': 8}[ft])
			if err != nil {
				return e, err
			}
			if sz > uint64(math.MaxInt64) || int64(sz) > math.MaxInt64-e.blobTotal {
				return e, fmt.Errorf("Apple Archive blob %q size overflow (%d)", key, sz)
			}
			if key == "DAT" {
				e.datOff = e.blobTotal
				e.datSize = int64(sz)
			}
			e.blobTotal += int64(sz)
		case 'S', 'T':
			sec, err := uintLE(8)
			if err != nil {
				return e, err
			}
			var nsec uint64
			if ft == 'T' {
				if nsec, err = uintLE(4); err != nil {
					return e, err
				}
			}
			e.setTime(key, int64(sec)*1e9+int64(nsec))
		case 'H', 'I', 'J', 'K':
			if _, err := take(map[byte]int{'H': 4, 'I': 20, 'J': 32, 'K': 48}[ft]); err != nil {
				return e, err
			}
		case 'F':
			// 0-byte flag
		default:
			return e, fmt.Errorf("unknown Apple Archive field %q type %q", key, ft)
		}
	}
	return e, nil
}

func (e *aaEntry) setTime(key string, ns int64) {
	switch key {
	case "MTM":
		e.mtime = ns
	case "CTM":
		e.ctime = ns
	case "BTM":
		e.btime = ns
	}
}

// readAAHeaderAt reads one AA01/YAA1 header from r at off, within limit.
func readAAHeaderAt(r io.ReaderAt, off, limit int64) (aaEntry, error) {
	if off+6 > limit {
		return aaEntry{}, io.EOF
	}
	e, err := readAAHeaderStream(io.NewSectionReader(r, off, limit-off))
	if err != nil {
		return aaEntry{}, fmt.Errorf("at %#x: %w", off, err)
	}
	return e, nil
}

// readAAHeaderStream reads one AA01/YAA1 header sequentially from r.
func readAAHeaderStream(r io.Reader) (aaEntry, error) {
	var prefix [6]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return aaEntry{}, io.EOF
		}
		return aaEntry{}, err
	}
	hlen := int(binary.LittleEndian.Uint16(prefix[4:6]))
	if hlen < 6 {
		return aaEntry{}, fmt.Errorf("invalid Apple Archive header length %d", hlen)
	}
	buf := make([]byte, hlen)
	copy(buf[:6], prefix[:])
	if _, err := io.ReadFull(r, buf[6:]); err != nil {
		return aaEntry{}, fmt.Errorf("Apple Archive header of %d bytes: %w", hlen, err)
	}
	return parseAAHeader(buf)
}

// aaFile is one regular file inside a random-access outer AA01 container (an .aea OTA).
type aaFile struct {
	name    string
	dataOff int64
	size    int64
}

// aaArchive indexes the files inside an outer AA01 container (both flat AA01 and chunked YOP='E'
// OTA containers) by seeking past file data blobs over a random-access ReaderAt.
type aaArchive struct {
	source io.ReaderAt
	files  []aaFile
	byName map[string]aaFile
}

func openAAArchive(source io.ReaderAt, size int64) (*aaArchive, error) {
	a := &aaArchive{source: source, byName: map[string]aaFile{}}
	if err := a.scan(0, size, true); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *aaArchive) scan(start, end int64, topLevel bool) error {
	for off := start; off+6 <= end; {
		e, err := readAAHeaderAt(a.source, off, end)
		if err != nil {
			return err
		}
		dataStart := off + e.hdrLen + e.datOff
		next := off + e.hdrLen + e.blobTotal
		if next > end {
			return fmt.Errorf("Apple Archive entry %q extends past archive end", e.path)
		}
		switch {
		case topLevel && e.typ == 'M' && e.yop == 'E' && e.datSize > 0:
			// Chunked OTA AA01 container: each YOP='E' blob is itself an AA01 stream of files/dirs.
			if err := a.scan(dataStart, dataStart+e.datSize, false); err != nil {
				return err
			}
		case e.typ == 'F' && e.path != "":
			f := aaFile{name: e.path, dataOff: dataStart, size: e.datSize}
			a.files = append(a.files, f)
			a.byName[e.path] = f
		}
		off = next
	}
	return nil
}

// member finds a file by name.
func (a *aaArchive) member(name string) (aaFile, error) {
	f, ok := a.byName[name]
	if !ok {
		return aaFile{}, fmt.Errorf("no archive member %s", name)
	}
	return f, nil
}

func (a *aaArchive) readFile(name string, max int64) ([]byte, error) {
	f, err := a.member(name)
	if err != nil {
		return nil, err
	}
	if f.size > max {
		return nil, fmt.Errorf("%s is %d bytes (limit %d)", name, f.size, max)
	}
	buf := make([]byte, f.size)
	if err := readExactAt(a.source, buf, f.dataOff); err != nil {
		return nil, err
	}
	return buf, nil
}
