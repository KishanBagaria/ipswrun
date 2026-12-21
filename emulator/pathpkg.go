package emulator

import "bytes"

// F_PATHPKG_CHECK requires a vnode but never looks up the supplied path.
// XNU copies at most MAXPATHLEN bytes including the terminator. Only
// touch the next page if no terminator has been seen on this one.
func (p *Process) pathPackageCheck(f fd, addr uint64) int64 {
	if _, errno := vnodeForControl(f); errno != 0 {
		return errno
	}
	path, errno := p.copyPathBytes(addr)
	if errno != 0 {
		return errno
	}
	if len(path) == 0 || path[0] != '/' {
		return -eINVAL
	}
	// Return a successful -1 as a low word, like F_GETOWN.
	return int64(uint32(p.m.packageExts.component(path)))
}

func (p *Process) copyPathBytes(addr uint64) ([]byte, int64) {
	var path [1024]byte
	for used := 0; used < len(path); {
		at := addr + uint64(used)
		n := min(len(path)-used, int(pageSize-at&(pageSize-1)))
		if !p.readableAll(at, uint64(n)) {
			return nil, -eFAULT
		}
		part := path[used : used+n]
		p.readInto(part, at)
		if i := bytes.IndexByte(part, 0); i >= 0 {
			return path[:used+i], 0
		}
		used += n
	}
	return nil, -eNAMETOOLONG
}

// vn_path_package_check counts nonempty components, including "." and
// "..", and tests each name's last extension against the table from lsd.
func (exts packageExtensions) component(path []byte) int {
	index := 0
	for name := range bytes.SplitSeq(path, []byte("/")) {
		if len(name) == 0 {
			continue
		}
		if exts.isPackage(name) {
			return index
		}
		index++
	}
	return -1
}

// isPackage is is_package_name: a name of more than three bytes, not beginning with a dot, whose
// last extension is in the table.
func (exts packageExtensions) isPackage(name []byte) bool {
	if len(name) <= 3 || name[0] == '.' {
		return false
	}
	dot := bytes.LastIndexByte(name, '.')
	return dot >= 0 && exts.contains(name[dot+1:])
}

// strncasecmp folds ASCII bytes, not Unicode code points.
func packageLower(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func (exts packageExtensions) contains(suffix []byte) bool {
rows:
	for rows := exts.Names; exts.Width > 0 && len(rows) >= exts.Width; rows = rows[exts.Width:] {
		ext, _, _ := bytes.Cut(rows[:exts.Width], []byte{0})
		if len(suffix) != len(ext) {
			continue
		}
		for i, b := range ext {
			if packageLower(b) != packageLower(suffix[i]) {
				continue rows
			}
		}
		return true
	}
	return false
}
