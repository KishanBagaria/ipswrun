package emulator

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// searchfsRestart asks bsd to reissue the syscall. Searchfs has no
// positive return values.
const searchfsRestart = 1

const (
	srchfsStart             = 0x1        // SRCHFS_START
	srchfsMatchPartialNames = 0x2        // SRCHFS_MATCHPARTIALNAMES
	srchfsMatchDirs         = 0x4        // SRCHFS_MATCHDIRS
	srchfsMatchFiles        = 0x8        // SRCHFS_MATCHFILES
	srchfsSkipInvisible     = 0x20       // SRCHFS_SKIPINVISIBLE
	srchfsSkipPackages      = 0x40       // SRCHFS_SKIPPACKAGES
	srchfsSkipInappropriate = 0x80       // SRCHFS_SKIPINAPPROPRIATE
	srchfsNegateParams      = 0x80000000 // SRCHFS_NEGATEPARAMS

	// searchfsOptions are those whose effect was measured. APFS refuses SRCHFS_SKIPLINKS to a
	// user, EINVAL or EPERM by what else is asked, and takes it from root.
	searchfsOptions = srchfsStart | srchfsMatchPartialNames | srchfsMatchDirs | srchfsMatchFiles |
		srchfsSkipInvisible | srchfsSkipPackages | srchfsSkipInappropriate | srchfsNegateParams

	attrName   = 0x1       // ATTR_CMN_NAME
	attrFileID = 0x2000000 // ATTR_CMN_FILEID
)

// searchfsRefused are the attributes APFS refuses to return, by group (common, volume,
// directory, file, fork), as measured on macOS 27.3: EINVAL before anything is looked at, even
// in a search that matches nothing. searchfsUnpacked are those it takes but fails to pack, EINVAL
// at the first match: the tag, group, access mask and the user's access. It gives the rest of
// the common ones (the name, device, volume, type, object and parent numbers, script code, the
// five times, Finder info, owner, flags, file number and parent's), the three directory ones
// and ten of the file ones, and leaves out the volume ones whichever are asked.
var (
	searchfsRefused  = [5]uint32{0xf9d80000, 0, ^uint32(0x7), ^uint32(0x363f), ^uint32(0x10)}
	searchfsUnpacked = [5]uint32{0x00230010}
)

// sysSearchfs follows XNU's searchfs in vfs_syscalls.c. Only the filesystem's
// errors come back with a match count and the updated search state.
func sysSearchfs(p *Process, a []uint64) int64 {
	// CONFIG_SEARCHFS is off in MASTER.arm64.iPhoneOS: iOS 27.2.1's kernel answers ENOTSUP and nothing else.
	if p.cache != nil && p.cache.Platform.Embedded() {
		return -eNOTSUP
	}
	b := p.read(a[1], 104) // user64_fssearchblock
	n1, n2 := le.Uint64(b[56:]), le.Uint64(b[72:])
	if n1 > 4096 || n2 > 4096 { // SEARCHFS_MAX_SEARCHPARMS
		return -eINVAL
	}
	first := p.read(le.Uint64(b[48:]), n1)
	second := p.read(le.Uint64(b[64:]), n2)
	list := p.read(le.Uint64(b), 24)
	want, _ := p.attrList(le.Uint64(b)) // APFS ignores bitmapcount, as measured
	state := p.read(a[5], 556)
	options := uint32(a[4])
	if options&srchfsStart != 0 {
		clear(state[4:8])
	} else {
		options |= le.Uint32(state)
	}
	clear(state[:4])

	criteria := le.Uint32(b[84:])
	var name string
	if criteria&attrName != 0 { // ATTR_CMN_NAME follows the length word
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
	t, _, errno := p.describePath("searchfs", p.cstr(a[0]), options&srchfsStart == 0)
	if errno != 0 {
		return errno
	}

	var count uint64
	if maxMatches := le.Uint64(b[24:]); maxMatches != 0 {
		// XNU copies both parameter blocks, the return list and the state into one
		// buffer, so a block of no bytes begins where the next one does.
		params := slices.Concat(first, second, list)
		switch {
		case under(t.path, "/dev"):
			errno = -eNOTSUP
		case le.Uint64(b[16:]) == 0 || options&^0x800003ff != 0:
			errno = -eINVAL
		case options&^searchfsOptions != 0, criteria&attrName != 0 && uint32(a[3]) != 0,
			criteria&^(attrName|attrFileID) != 0, le.Uint64(b[88:]) != 0, le.Uint64(b[96:]) != 0:
			p.unimplemented(fmt.Sprintf("searchfs options %#x, script code %#x, criteria %#x %#x %#x, attributes %#x", options, uint32(a[3]), criteria, le.Uint64(b[88:]), le.Uint64(b[96:]), want), a)
			return -eNOSYS
		case anyAttr(want, searchfsRefused):
			errno = -eINVAL
		case want[4] != 0:
			p.unimplemented(fmt.Sprintf("searchfs attributes %#x", want), a) // the one taken, ATTR_CMNEXT_LINKID, is not packed
			return -eNOSYS
		case criteria&attrFileID != 0 && (le.Uint32(params) == 0 || le.Uint32(params[n1:]) == 0):
			// A file number is matched with a block whose length word is zero by none.
			errno = -eINVAL
		default:
			want[1] = 0 // APFS packs no volume attributes and refuses none
			s := volumeSearch{
				p: p, mount: p.volumeAt(t.path).mount, options: options,
				matchName: criteria&attrName != 0, name: name, want: want,
				buf: le.Uint64(b[8:]), size: le.Uint64(b[16:]), max: uint32(maxMatches),
			}
			limit := time.Duration(le.Uint64(b[32:]))*time.Second + time.Duration(int32(le.Uint32(b[40:])))*time.Microsecond
			if limit > 0 {
				s.deadline = p.m.clock.now().Add(limit)
			}
			if options&srchfsStart != 0 {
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

func anyAttr(want, of [5]uint32) bool {
	for g, bits := range want {
		if bits&of[g] != 0 {
			return true
		}
	}
	return false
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
// A file number criterion is no test: APFS matches every object whatever the bounds.
func (s *volumeSearch) matches(name string, dir bool) bool {
	if dir && s.options&srchfsMatchDirs == 0 || !dir && s.options&srchfsMatchFiles == 0 {
		return false
	}
	match := true
	if s.matchName {
		match = strings.EqualFold(name, s.name)
		if s.options&srchfsMatchPartialNames != 0 {
			match = strings.Contains(strings.ToLower(name), strings.ToLower(s.name))
		}
	}
	return match != (s.options&srchfsNegateParams != 0)
}

// skips says whether a search passes over an object and everything under it (an invisible one,
// by its Finder flags), and whether it looks at it but not at what it holds (a package, by the
// extensions LaunchServices gave the kernel, or a folder called System: the names
// vn_searchfs_inappropriate_name refuses). Measured on macOS 27.3 at every depth below.
func (s *volumeSearch) skips(c *attrContext) (object, contents bool) {
	if s.options&srchfsSkipInvisible != 0 {
		if info := attrFinderInfo(c); len(info) > 8 && info[8]&0x40 != 0 { // kIsInvisible
			return true, true
		}
	}
	base := path.Base(c.path)
	return false, s.options&srchfsSkipPackages != 0 && s.p.m.packageExts.isPackage([]byte(base)) ||
		s.options&srchfsSkipInappropriate != 0 && base == "System"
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
	if s.want[0]&searchfsUnpacked[0] != 0 {
		return -eINVAL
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

// limit(diverge): searchfs uses guest listing order, elapsed time and directory indices instead of APFS catalog positions (file numbers, with the volume's last object given twice when it matches). Concurrent changes can move the next match.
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
				skip, closed := s.skips(&c)
				if !skip && child != s.mount && at&inside == 0 && s.matches(path.Base(child), c.isDir()) {
					if errno := s.emit(&c); errno != 0 {
						return errno
					}
				}
				if c.isDir() && !closed {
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
