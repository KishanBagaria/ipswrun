package emulator

import (
	"fmt"
	"path"
	"strings"
	"time"
)

// searchfsRestart asks bsd to reissue the syscall. Searchfs has no
// positive return values.
const searchfsRestart = 1

// sysSearchfs follows XNU's searchfs in vfs_syscalls.c. Only the filesystem's
// errors come back with a match count and the updated search state.
func sysSearchfs(p *Process, a []uint64) int64 {
	if p.cache != nil && p.cache.Platform.Embedded() { // CONFIG_SEARCHFS is off in MASTER.arm64.iPhoneOS
		return -eNOTSUP
	}
	b := p.read(a[1], 104) // user64_fssearchblock
	n1, n2 := le.Uint64(b[56:]), le.Uint64(b[72:])
	if n1 > 4096 || n2 > 4096 { // SEARCHFS_MAX_SEARCHPARMS
		return -eINVAL
	}
	first := p.read(le.Uint64(b[48:]), n1)
	second := p.read(le.Uint64(b[64:]), n2)
	want, _ := p.attrList(le.Uint64(b)) // APFS ignores bitmapcount, as measured
	state := p.read(a[5], 556)
	options := uint32(a[4])
	if options&1 != 0 { // SRCHFS_START
		clear(state[4:8])
	} else {
		options |= le.Uint32(state)
	}
	clear(state[:4])

	criteria := le.Uint32(b[84:])
	var name string
	if criteria&1 != 0 { // ATTR_CMN_NAME follows the length word
		// macOS 27.2.1 checks both references, even for a zero match limit.
		var ok bool
		if name, ok = searchName(first); !ok {
			return -eINVAL
		}
		if _, ok = searchName(second); !ok {
			return -eINVAL
		}
	}
	// XNU tests FSOPT_NOFOLLOW here, which shares the SRCHFS_START bit.
	t, _, errno := p.describePath("searchfs", p.cstr(a[0]), options&1 == 0)
	if errno != 0 {
		return errno
	}

	var count uint64
	if maxMatches := le.Uint64(b[24:]); maxMatches != 0 {
		switch {
		case under(t.path, "/dev"):
			errno = -eNOTSUP
		case le.Uint64(b[16:]) == 0 || options&^0x800003ff != 0:
			errno = -eINVAL
		case options&^0x8000000f != 0, uint32(a[3]) != 0,
			criteria&^1 != 0, le.Uint64(b[88:]) != 0, le.Uint64(b[96:]) != 0,
			want[0]&^1 != 0, want[1]|want[2]|want[3]|want[4] != 0:
			p.unimplemented(fmt.Sprintf("searchfs options %#x, script code %d, criteria %#x %#x %#x, attributes %#x", options, uint32(a[3]), criteria, le.Uint64(b[88:]), le.Uint64(b[96:]), want), a)
			return -eNOSYS
		default:
			s := volumeSearch{
				p: p, mount: p.volumeAt(t.path).mount, options: options,
				matchName: criteria&1 != 0, name: name, want: want,
				buf: le.Uint64(b[8:]), size: le.Uint64(b[16:]), max: uint32(maxMatches),
			}
			limit := time.Duration(le.Uint64(b[32:]))*time.Second + time.Duration(int32(le.Uint32(b[40:])))*time.Microsecond
			if limit > 0 {
				s.deadline = p.m.clock.now().Add(limit)
			}
			if options&1 != 0 {
				clear(state[8:])
			}
			root := s.mount
			if root == dataMount {
				root = "" // the data volume appears at multiple paths in the guest
			}
			errno = s.walk(root, state[8:])
			count = s.count
		}
	}
	p.write(a[5], state)
	// suulong stores eight bytes even though the public prototype says uint32_t *.
	if !p.writes(a[2], le64(count)) {
		// suulong returns -1 on a fault, which XNU treats as ERESTART.
		// Measured with a page made writable by a second thread.
		return searchfsRestart
	}
	return errno
}

func searchName(param []byte) (string, bool) {
	if len(param) < 12 {
		return "", false
	}
	at, size := 4+uint64(le.Uint32(param[4:])), uint64(le.Uint32(param[8:]))
	if size > 1024 || at+size > uint64(len(param)) {
		return "", false
	}
	name, _, _ := strings.Cut(string(param[at:at+size]), "\x00")
	return name, true
}

type volumeSearch struct {
	p                *Process
	mount, name      string
	options, max     uint32
	matchName        bool
	want             [5]uint32
	buf, size, count uint64
	deadline         time.Time
	progress         bool
}

// limit(diverge): searchfs folds case with Go Unicode tables, without APFS normalization.
func (s *volumeSearch) matches(name string, dir bool) bool {
	if dir && s.options&4 == 0 || !dir && s.options&8 == 0 {
		return false
	}
	match := true
	if s.matchName {
		match = strings.EqualFold(name, s.name)
		if s.options&2 != 0 {
			match = strings.Contains(strings.ToLower(name), strings.ToLower(s.name))
		}
	}
	return match != (s.options&0x80000000 != 0)
}

// The home and the guest's writable paths are parts of a single volume
// mounted at different points in the system tree. Walk each just once.
func (s *volumeSearch) dataRoots() []string {
	roots := []string{dataMount}
mount:
	for _, m := range s.p.mounts {
		if m.dataOn == 0 || under(m.guest, dataMount) {
			continue
		}
		for _, parent := range s.p.mounts {
			if parent.dataOn != 0 && m.guest != parent.guest && under(m.guest, parent.guest) {
				continue mount
			}
		}
		roots = append(roots, m.guest)
	}
	return roots
}

func (s *volumeSearch) emit(c *attrContext) int64 {
	// XNU tests maxmatches at full width but passes only its low word
	// to APFS. A truncated zero refuses the first match (searchfs.c).
	if s.max == 0 {
		return -eNOBUFS
	}
	record, _ := packAttrs(c, s.want, 0)
	// A buffer that fits the first record exactly is still short, as measured.
	if uint64(len(record)) >= s.size {
		if s.count == 0 {
			return -eNOBUFS
		}
		return -eAGAIN
	}
	if !s.p.writes(s.buf, record) {
		return -eFAULT
	}
	s.count++
	s.buf += uint64(len(record))
	s.size -= uint64(len(record))
	return 0
}

// limit(diverge): searchfs uses guest listing order, elapsed time and directory indices instead of APFS catalog positions. Concurrent changes can move the next match.
// Each level holds the next index, with the high bit set while inside that directory.
func (s *volumeSearch) walk(dir string, cursor []byte) int64 {
	p := s.p
	if len(cursor) < 4 {
		p.unimplemented("searchfs cursor depth", nil)
		return -eNOSYS
	}
	var names []string
	if dir == "" {
		names = s.dataRoots()
	} else {
		t, info, errno := p.describePath("searchfs", dir, false)
		if errno != 0 {
			return errno
		}
		if !p.permits(info, 5) {
			return 0
		}
		starts := p.starts
		defer func() { p.starts = starts }()
		var listing dirCursor
		if errno := listing.list(p, dir, func() (target, bool) { return t, t.kind == dirFD }); errno != 0 {
			return errno
		}
		names = listing.names[2:]
	}
	const inside = 1 << 31
	at := le.Uint32(cursor)
	for i := int(at &^ inside); i < len(names); i++ {
		if s.progress && !s.deadline.IsZero() && !p.m.clock.now().Before(s.deadline) {
			return -eAGAIN
		}
		child := path.Join(dir, names[i])
		if !under(child, "/dev") && p.volumeAt(child).mount == s.mount {
			_, info, errno := p.describePath("searchfs", child, false)
			if errno == 0 {
				c := attrContext{fileInfo: info, p: p, path: child}
				if child != s.mount && at&inside == 0 && s.matches(path.Base(child), c.isDir()) {
					if errno := s.emit(&c); errno != 0 {
						return errno
					}
				}
				if c.isDir() {
					le.PutUint32(cursor, uint32(i)|inside)
					if s.count != 0 && s.count == uint64(s.max) {
						return -eAGAIN
					}
					if errno := s.walk(child, cursor[4:]); errno != 0 {
						return errno
					}
				}
			}
		}
		s.progress = true
		at = uint32(i + 1)
		le.PutUint32(cursor, at)
		if s.count != 0 && s.count == uint64(s.max) {
			return -eAGAIN
		}
	}
	clear(cursor)
	return 0
}
