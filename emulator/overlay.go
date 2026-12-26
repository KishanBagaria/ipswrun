package emulator

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const overlayFileName = "overlay.json"

type overlayManifest struct {
	Whiteouts []string `json:"whiteouts,omitempty"`
	Opaque    []string `json:"opaque,omitempty"`
}

func openRootParent(root *os.Root, rel string) (*os.File, string, error) {
	rel = pathpkg.Clean(rel)
	dirRel := pathpkg.Dir(rel)
	if dirRel == "" {
		dirRel = "."
	}
	dir, err := beneathOpen(root, dirRel)
	if err != nil {
		return nil, "", err
	}
	return dir, pathpkg.Base(rel), nil
}

// copyFileSparse copies srcRel in srcRoot to dstRel in dstRoot, preserving holes when a block
// of data is entirely zero so deferred placeholders stay sparse across non-CoW filesystems.
func copyFileSparse(srcRoot *os.Root, srcRel string, dstRoot *os.Root, dstRel string, mode os.FileMode) error {
	src, err := beneathOpen(srcRoot, srcRel)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	dst, err := beneathOpenFile(dstRoot, dstRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	var pos int64
	var wroteData bool
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if isAllZero(chunk) {
				pos += int64(n)
			} else {
				if _, werr := dst.WriteAt(chunk, pos); werr != nil {
					dst.Close()
					_ = dstRoot.Remove(dstRel)
					return werr
				}
				wroteData = true
				pos += int64(n)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			dst.Close()
			_ = dstRoot.Remove(dstRel)
			return rerr
		}
	}
	if !wroteData || pos != st.Size() {
		if err := dst.Truncate(st.Size()); err != nil {
			dst.Close()
			_ = dstRoot.Remove(dstRel)
			return err
		}
	}
	if err := dst.Chmod(mode); err != nil {
		dst.Close()
		_ = dstRoot.Remove(dstRel)
		return err
	}
	return dst.Close()
}

// modTime is a host file's time of last modification.
func modTime(st *syscall.Stat_t) time.Time {
	_, change := hostTimes(st)
	return time.Unix(0, change)
}

func isAllZero(b []byte) bool {
	for len(b) > 0 {
		n := min(len(b), len(zeroPage))
		if !bytes.Equal(b[:n], zeroPage[:n]) {
			return false
		}
		b = b[n:]
	}
	return true
}

// CloneDataDir copies or APFS/reflink-clones a populated data directory src into a fresh dst
// directory, remapping recorded host inodes in the destination's "filled" log so src remains
// completely unmodified and dst is a clean independent copy.
func CloneDataDir(src, dst string) error {
	_, err := cloneDataDirRemap(src, dst)
	return err
}

func cloneDataDirRemap(src, dst string) (map[hostFile]hostFile, error) {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return nil, err
	}
	// A data directory keeps the data volume in volume and Preboot in preboot, and what was
	// said of their files in filled; anything else is copied as a tree of its own.
	var parts []string
	for _, part := range []string{"volume", prebootDir} {
		if st, err := os.Stat(filepath.Join(src, part)); err == nil && st.IsDir() {
			parts = append(parts, part)
		}
	}
	if len(parts) == 0 {
		return cloneMountTree(src, dst)
	}
	remap := map[hostFile]hostFile{}
	for _, part := range parts {
		r, err := cloneMountTree(filepath.Join(src, part), filepath.Join(dst, part))
		if err != nil {
			return nil, err
		}
		maps.Copy(remap, r)
	}
	if err := rewriteFilledRecord(filepath.Join(src, "filled"), filepath.Join(dst, "filled"), remap); err != nil {
		return nil, err
	}
	return remap, nil
}

func cloneMountTree(srcDir, dstDir string) (map[hostFile]hostFile, error) {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, err
	}
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		return nil, err
	}
	defer srcRoot.Close()
	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		return nil, err
	}
	defer dstRoot.Close()

	var srcSt, dstSt syscall.Stat_t
	if err := statInRoot(srcRoot, ".", false, &srcSt); err != nil {
		return nil, err
	}
	if err := statInRoot(dstRoot, ".", false, &dstSt); err != nil {
		return nil, err
	}
	remap := map[hostFile]hostFile{
		hostFileOf(&srcSt): hostFileOf(&dstSt),
	}
	var dirModes []dirMode
	if err := cloneSubtree(srcRoot, dstRoot, ".", remap, &dirModes); err != nil {
		return nil, err
	}
	applyDirModes(dstRoot, dirModes)
	return remap, nil
}

// dirMode is a copied directory's mode and mtime, set once everything inside it is copied.
type dirMode struct {
	rel  string
	mode os.FileMode
	mtim time.Time
}

// applyDirModes sets each directory's mode and mtime, innermost first.
func applyDirModes(root *os.Root, ds []dirMode) {
	for _, d := range slices.Backward(ds) {
		_ = root.Chmod(d.rel, d.mode)
		_ = root.Chtimes(d.rel, time.Time{}, d.mtim)
	}
}

func cloneSubtree(srcRoot, dstRoot *os.Root, rel string, remap map[hostFile]hostFile, dirModes *[]dirMode) error {
	f, err := beneathOpen(srcRoot, rel)
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, name := range names {
		child := name
		if rel != "." {
			child = pathpkg.Join(rel, name)
		}
		var srcSt syscall.Stat_t
		if err := statInRoot(srcRoot, child, false, &srcSt); err != nil {
			return err
		}
		oldID := hostFileOf(&srcSt)
		mtim := modTime(&srcSt)
		switch srcSt.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			if err := dstRoot.Mkdir(child, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			var dstSt syscall.Stat_t
			if err := statInRoot(dstRoot, child, false, &dstSt); err != nil {
				return err
			}
			remap[oldID] = hostFileOf(&dstSt)
			*dirModes = append(*dirModes, dirMode{child, os.FileMode(srcSt.Mode & 0o7777), mtim})
			if err := cloneSubtree(srcRoot, dstRoot, child, remap, dirModes); err != nil {
				return err
			}
		case syscall.S_IFLNK:
			to, err := beneathReadlink(srcRoot, child)
			if err != nil {
				return err
			}
			if err := dstRoot.Symlink(to, child); err != nil {
				return err
			}
			_ = linkTimes(target{root: dstRoot, rel: child}, time.Time{}, mtim)
			var dstSt syscall.Stat_t
			if err := statInRoot(dstRoot, child, false, &dstSt); err == nil {
				remap[oldID] = hostFileOf(&dstSt)
			}
		case syscall.S_IFREG:
			if err := cloneFileCoW(srcRoot, child, dstRoot, child, os.FileMode(srcSt.Mode&0o7777)); err != nil {
				return err
			}
			_ = dstRoot.Chtimes(child, time.Time{}, mtim)
			var dstSt syscall.Stat_t
			if err := statInRoot(dstRoot, child, false, &dstSt); err == nil {
				remap[oldID] = hostFileOf(&dstSt)
			}
		}
	}
	return nil
}

// filledInodeField is, for each kind of filled-record line that names a host inode,
// the line's field count and the inode's field.
var filledInodeField = map[string][2]int{ownerLine: {7, 5}, deferredLine: {4, 2}, materializedLine: {3, 2}}

func rewriteFilledRecord(srcPath, dstPath string, remap map[hostFile]hostFile) error {
	in, err := os.Open(srcPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer in.Close()

	byIno := make(map[uint64]uint64, len(remap))
	for oldID, newID := range remap {
		byIno[oldID.ino] = newID.ino
	}

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	sc := bufio.NewScanner(in)
	bw := bufio.NewWriter(out)
	for sc.Scan() {
		raw := sc.Text()
		kind, _, _ := strings.Cut(raw, "\t")
		at, ok := filledInodeField[kind]
		fields := strings.SplitN(raw, "\t", at[0])
		if ok && len(fields) == at[0] {
			if ino, err := strconv.ParseUint(fields[at[1]], 10, 64); err == nil {
				if mapped, ok := byIno[ino]; ok {
					fields[at[1]] = strconv.FormatUint(mapped, 10)
					fmt.Fprintln(bw, strings.Join(fields, "\t"))
					continue
				}
			}
		}
		fmt.Fprintln(bw, raw)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return bw.Flush()
}

// keptToUpper has what the record says of a folder of the base say it of the same folder in the
// upper, where the upper has one made for it before the run (the mount's own, and those on the
// way to the mounts beneath it), so that it is not taken for another.
func (m *mounted) keptToUpper() {
	if !m.hasOverlay() {
		return
	}
	for rel, k := range m.kept {
		if m.opaque[cleanRel(rel)] || m.masked(rel) {
			continue // made anew over the base's: not the folder the record is of
		}
		var base, upper syscall.Stat_t
		if statInRoot(m.base, rel, false, &base) != nil || uint64(base.Ino) != k.ino || base.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			continue
		}
		if statInRoot(m.root, rel, false, &upper) == nil && upper.Mode&syscall.S_IFMT == syscall.S_IFDIR {
			k.ino = uint64(upper.Ino)
			// The upper directories were made under the host's umask.
			// Where the record left the mode to the base inode, carry
			// it over just as we do the owner and flags.
			if !k.said && base.Mode&0o7777 != upper.Mode&0o7777 {
				k.mode, k.said = uint16(base.Mode&0o7777), true
			}
			m.kept[rel] = k
		}
	}
}

func (m *mounted) hasOverlay() bool { return m != nil && m.base != nil }

func (m *mounted) inUpper(rel string) bool {
	if m == nil || m.root == nil {
		return false
	}
	_, err := beneathLstat(m.root, cleanRel(rel))
	return err == nil
}

func cleanRel(rel string) string {
	rel = pathpkg.Clean(rel)
	if rel == "" || rel == "/" {
		return "."
	}
	return strings.TrimPrefix(rel, "/")
}

func (m *mounted) masked(rel string) bool {
	if !m.hasOverlay() {
		return false
	}
	rel = cleanRel(rel)
	if m.whiteouts[rel] {
		return true
	}
	if len(m.whiteouts) == 0 && len(m.opaque) == 0 {
		return false
	}
	for dir := pathpkg.Dir(rel); dir != "." && dir != "" && dir != "/"; dir = pathpkg.Dir(dir) {
		if m.whiteouts[dir] || m.opaque[dir] {
			return true
		}
	}
	if rel != "." && (m.whiteouts["."] || m.opaque["."]) {
		return true
	}
	return false
}

func (m *mounted) hasUnmaskedBase(rel string) bool {
	if !m.hasOverlay() {
		return false
	}
	rel = cleanRel(rel)
	if m.masked(rel) {
		return false
	}
	_, err := beneathLstat(m.base, rel)
	return err == nil
}

func (m *mounted) loadOverlay() error {
	if m.overlayPath == "" {
		return nil
	}
	data, err := os.ReadFile(m.overlayPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var man overlayManifest
	if err := json.Unmarshal(data, &man); err != nil {
		return err
	}
	if len(man.Whiteouts) > 0 && m.whiteouts == nil {
		m.whiteouts = map[string]bool{}
	}
	for _, w := range man.Whiteouts {
		m.whiteouts[cleanRel(w)] = true
	}
	if len(man.Opaque) > 0 && m.opaque == nil {
		m.opaque = map[string]bool{}
	}
	for _, o := range man.Opaque {
		m.opaque[cleanRel(o)] = true
	}
	return nil
}

func (m *mounted) saveOverlay() {
	if m == nil || m.overlayPath == "" {
		return
	}
	var man overlayManifest
	for k, v := range m.whiteouts {
		if v {
			man.Whiteouts = append(man.Whiteouts, k)
		}
	}
	for k, v := range m.opaque {
		if v {
			man.Opaque = append(man.Opaque, k)
		}
	}
	slices.Sort(man.Whiteouts)
	slices.Sort(man.Opaque)
	data, err := json.Marshal(man)
	if err != nil {
		return
	}
	_ = os.WriteFile(m.overlayPath, data, 0o600)
}

func (m *mounted) setWhiteout(rel string) {
	rel = cleanRel(rel)
	if m.whiteouts == nil {
		m.whiteouts = map[string]bool{}
	}
	m.whiteouts[rel] = true
	delete(m.opaque, rel)
	m.saveOverlay()
}

func (m *mounted) clearWhiteout(rel string) {
	rel = cleanRel(rel)
	if m.whiteouts[rel] {
		delete(m.whiteouts, rel)
		m.saveOverlay()
	}
}

func (m *mounted) setOpaque(rel string) {
	rel = cleanRel(rel)
	if m.opaque == nil {
		m.opaque = map[string]bool{}
	}
	m.opaque[rel] = true
	delete(m.whiteouts, rel)
	m.saveOverlay()
}

func (m *mounted) lstat(rel string) (os.FileInfo, error) {
	rel = cleanRel(rel)
	fi, err := beneathLstat(m.root, rel)
	if err == nil || !m.hasOverlay() || !errors.Is(err, fs.ErrNotExist) {
		return fi, err
	}
	if m.masked(rel) {
		return nil, fs.ErrNotExist
	}
	return beneathLstat(m.base, rel)
}

func (m *mounted) readlink(rel string) (string, error) {
	rel = cleanRel(rel)
	if _, err := beneathLstat(m.root, rel); err == nil {
		return beneathReadlink(m.root, rel)
	}
	if !m.hasOverlay() || m.masked(rel) {
		return beneathReadlink(m.root, rel)
	}
	return beneathReadlink(m.base, rel)
}

func (m *mounted) openRead(rel string) (*os.File, error) {
	rel = cleanRel(rel)
	f, err := beneathOpen(m.root, rel)
	if err == nil || !m.hasOverlay() || !errors.Is(err, fs.ErrNotExist) {
		return f, err
	}
	if m.masked(rel) {
		return nil, fs.ErrNotExist
	}
	return beneathOpen(m.base, rel)
}

func (m *mounted) readFile(rel string) ([]byte, error) {
	rel = cleanRel(rel)
	b, err := m.root.ReadFile(rel)
	if err == nil || !m.hasOverlay() || !errors.Is(err, fs.ErrNotExist) {
		return b, err
	}
	if m.masked(rel) {
		return nil, fs.ErrNotExist
	}
	return m.base.ReadFile(rel)
}

func (m *mounted) statRaw(rel string, follow bool, st *syscall.Stat_t) error {
	rel = cleanRel(rel)
	if !m.hasOverlay() {
		return statInRoot(m.root, rel, follow, st)
	}
	cur := rel
	for hops := 0; hops < 16; hops++ {
		layer, at := m.root, rel // an absolute link in the upper layer is followed from rel
		if statInRoot(m.root, cur, false, st) != nil {
			if m.masked(cur) {
				return fs.ErrNotExist
			}
			if err := statInRoot(m.base, cur, false, st); err != nil {
				return err
			}
			layer, at = m.base, cur
		}
		if !follow || st.Mode&syscall.S_IFMT != syscall.S_IFLNK {
			return nil
		}
		to, err := layer.Readlink(cur)
		if err != nil {
			return err
		}
		if strings.HasPrefix(to, "/") {
			return statInRoot(layer, at, follow, st)
		}
		cur = cleanRel(pathpkg.Join(pathpkg.Dir(cur), to))
	}
	return syscall.ELOOP
}

func (m *mounted) readDir(rel string, said map[hostFile]uint16) ([]string, map[string]listedEntry, error) {
	rel = cleanRel(rel)
	if !m.hasOverlay() {
		names, listed, searched, err := readDirInRoot(m.root, rel, said)
		if searched {
			listed = nil
		}
		return names, listed, err
	}
	var st syscall.Stat_t
	if err := m.statRaw(rel, false, &st); err != nil {
		return nil, nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return nil, nil, syscall.ENOTDIR
	}
	includeKinds := true
	if mode, odd := said[hostFileOf(&st)]; st.Mode&0o100 != 0 && (!odd || mode&0o100 != 0) {
		includeKinds = false
	}
	seen := map[string]bool{}
	var names []string
	var kinds map[string]listedEntry
	if includeKinds {
		kinds = map[string]listedEntry{}
	}
	readLayer := func(root *os.Root, filterWhiteout bool) error {
		f, err := beneathOpen(root, rel)
		if err != nil {
			return err
		}
		defer f.Close()
		ns, lk, err := hostDirList(f)
		if err != nil {
			return err
		}
		for _, name := range ns {
			if seen[name] {
				continue
			}
			if filterWhiteout {
				child := name
				if rel != "." {
					child = pathpkg.Join(rel, name)
				}
				if m.whiteouts[child] {
					continue
				}
			}
			seen[name] = true
			names = append(names, name)
			if includeKinds {
				if k, ok := lk[name]; ok {
					kinds[name] = k
				}
			}
		}
		return nil
	}
	inU := m.inUpper(rel)
	if inU {
		if err := readLayer(m.root, false); err != nil {
			return nil, nil, err
		}
	}
	if !m.opaque[rel] && !m.masked(rel) {
		if bfi, err := beneathLstat(m.base, rel); err == nil && bfi.IsDir() {
			if err := readLayer(m.base, true); err != nil && !inU {
				return nil, nil, err
			}
		}
	}
	return names, kinds, nil
}

func (m *mounted) isDirEmpty(rel string, said map[hostFile]uint16) (bool, error) {
	names, _, err := m.readDir(rel, said)
	if err != nil {
		return false, err
	}
	return len(names) == 0, nil
}

func (m *mounted) ensureParentUpper(mach *Machine, rel string) error {
	if !m.hasOverlay() {
		return nil
	}
	rel = cleanRel(rel)
	dir := cleanRel(pathpkg.Dir(rel))
	if dir == "." {
		return nil
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		if m.inUpper(cur) {
			continue
		}
		if m.masked(cur) {
			return fs.ErrNotExist
		}
		var baseSt syscall.Stat_t
		if err := statInRoot(m.base, cur, false, &baseSt); err != nil {
			return err
		}
		if baseSt.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return syscall.ENOTDIR
		}
		if err := m.root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		_ = m.root.Chmod(cur, os.FileMode(baseSt.Mode&0o7777))
		_ = m.root.Chtimes(cur, time.Time{}, modTime(&baseSt))
		var upperSt syscall.Stat_t
		if err := statInRoot(m.root, cur, false, &upperSt); err == nil && mach != nil {
			mach.migrateHostFile(m, hostFileOf(&baseSt), hostFileOf(&upperSt), cur, true)
		}
	}
	return nil
}

func (m *mounted) ensureUpper(mach *Machine, rel string) error {
	if !m.hasOverlay() {
		return nil
	}
	rel = cleanRel(rel)
	if rel == "." {
		return nil
	}
	if m.inUpper(rel) { // and so are its parents
		return nil
	}
	if err := m.ensureParentUpper(mach, rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if m.masked(rel) {
		return nil
	}
	var baseSt syscall.Stat_t
	if err := statInRoot(m.base, rel, false, &baseSt); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	oldID := hostFileOf(&baseSt)
	mtim := modTime(&baseSt)
	switch baseSt.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		if err := m.root.Mkdir(rel, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		_ = m.root.Chmod(rel, os.FileMode(baseSt.Mode&0o7777))
		_ = m.root.Chtimes(rel, time.Time{}, mtim)
		var upperSt syscall.Stat_t
		if err := statInRoot(m.root, rel, false, &upperSt); err == nil && mach != nil {
			mach.migrateHostFile(m, oldID, hostFileOf(&upperSt), rel, true)
		}
	case syscall.S_IFLNK:
		to, err := beneathReadlink(m.base, rel)
		if err != nil {
			return err
		}
		if err := m.root.Symlink(to, rel); err != nil {
			return err
		}
		_ = linkTimes(target{root: m.root, rel: rel}, time.Time{}, mtim)
		var upperSt syscall.Stat_t
		if err := statInRoot(m.root, rel, false, &upperSt); err == nil && mach != nil {
			mach.migrateHostFile(m, oldID, hostFileOf(&upperSt), rel, false)
		}
	case syscall.S_IFREG:
		if aliasRel, ok := m.upperAliases[oldID]; ok && aliasRel != rel {
			if err := m.root.Link(aliasRel, rel); err == nil {
				var upperSt syscall.Stat_t
				if err := statInRoot(m.root, rel, false, &upperSt); err == nil && mach != nil {
					mach.migrateHostFile(m, oldID, hostFileOf(&upperSt), rel, false)
				}
				return nil
			}
		}
		if err := cloneFileCoW(m.base, rel, m.root, rel, os.FileMode(baseSt.Mode&0o7777)); err != nil {
			return err
		}
		_ = m.root.Chtimes(rel, time.Time{}, mtim)
		var upperSt syscall.Stat_t
		if err := statInRoot(m.root, rel, false, &upperSt); err == nil {
			if m.upperAliases == nil {
				m.upperAliases = map[hostFile]string{}
			}
			m.upperAliases[oldID] = rel
			if mach != nil {
				// Copy-up is invisible to the guest. Preserve both times,
				// even if a freshly restored base happened to have them.
				t := mach.visibleTimes(oldID, fileTimes(&baseSt))
				mach.keepTimes(hostFileOf(&upperSt), fileTimes(&upperSt), t[1], t[2])
				delete(mach.mappedTimes, oldID)
				mach.migrateHostFile(m, oldID, hostFileOf(&upperSt), rel, false)
			}
		}
	}
	return nil
}

// copySubtreeUpper materializes rel and (if it is a directory) every visible descendant under
// it into upper so rename/link mutations inside upper see all base children.
func (m *mounted) copySubtreeUpper(mach *Machine, rel string) error {
	if !m.hasOverlay() {
		return nil
	}
	rel = cleanRel(rel)
	if err := m.ensureUpper(mach, rel); err != nil {
		return err
	}
	fi, err := m.lstat(rel)
	if err != nil || !fi.IsDir() {
		return err
	}
	var said map[hostFile]uint16
	if mach != nil {
		said = mach.said
	}
	names, _, err := m.readDir(rel, said)
	if err != nil {
		return err
	}
	for _, name := range names {
		child := name
		if rel != "." {
			child = pathpkg.Join(rel, name)
		}
		if err := m.copySubtreeUpper(mach, child); err != nil {
			return err
		}
	}
	return nil
}

func (m *mounted) overlayOpenRead(rel string, flags int) (int, error) {
	rel = cleanRel(rel)
	if m.inUpper(rel) {
		return openInRoot(m.root, rel, flags, 0)
	}
	if !m.hasOverlay() || m.masked(rel) {
		return openInRoot(m.root, rel, flags, 0)
	}
	return openInRoot(m.base, rel, flags, 0)
}

func (t target) lstat() (os.FileInfo, error) {
	if t.mt.hasOverlay() {
		return t.mt.lstat(t.rel)
	}
	return beneathLstat(t.root, t.rel)
}

func (t target) statRaw(follow bool, st *syscall.Stat_t) error {
	if t.mt.hasOverlay() {
		return t.mt.statRaw(t.rel, follow, st)
	}
	return statInRoot(t.root, t.rel, follow, st)
}

func (t target) readlink() (string, error) {
	if t.mt.hasOverlay() {
		return t.mt.readlink(t.rel)
	}
	return beneathReadlink(t.root, t.rel)
}

func (t target) openReadFile() (*os.File, error) {
	if t.mt.hasOverlay() {
		return t.mt.openRead(t.rel)
	}
	return beneathOpen(t.root, t.rel)
}

func (t target) readFile() ([]byte, error) {
	if t.mt.hasOverlay() {
		return t.mt.readFile(t.rel)
	}
	return t.root.ReadFile(t.rel)
}

func (t target) ensureUpper(p *Process) error {
	if !t.mt.hasOverlay() {
		return nil
	}
	return t.mt.ensureUpper(p.m, t.rel)
}

// copyUp is ensureUpper, saying whether the file may have moved to the upper layer (and so
// changed host identity): false when there is no overlay or it is already there.
func (t target) copyUp(p *Process) (bool, error) {
	if !t.mt.hasOverlay() || t.mt.inUpper(t.rel) {
		return false, nil
	}
	return true, t.mt.ensureUpper(p.m, t.rel)
}

func (t target) ensureParentUpper(p *Process) error {
	if !t.mt.hasOverlay() {
		return nil
	}
	return t.mt.ensureParentUpper(p.m, t.rel)
}

func (t target) copySubtreeUpper(p *Process) error {
	if !t.mt.hasOverlay() {
		return nil
	}
	return t.mt.copySubtreeUpper(p.m, t.rel)
}

// migrateHostFile moves/copies all Machine and mounted state keyed by oldID (from read-only base)
// to newID (the newly created copy-up inode in upper) and updates open host FDs / vnode watches.
func (mach *Machine) migrateHostFile(mt *mounted, oldID, newID hostFile, rel string, isDir bool) {
	if oldID == newID || oldID == (hostFile{}) {
		return
	}
	if v, ok := mach.owners[oldID]; ok {
		mach.owners[newID] = v
	}
	if v, ok := mach.flags[oldID]; ok {
		mach.flags[newID] = v
	}
	if v, ok := mach.said[oldID]; ok {
		mach.said[newID] = v
	}
	if v, ok := mach.classes[oldID]; ok {
		mach.classes[newID] = v
	}
	if v, ok := mach.acls[oldID]; ok {
		mach.acls[newID] = v
	}
	if v, ok := mach.xattrs[oldID]; ok {
		cp := make(map[string][]byte, len(v))
		for k, b := range v {
			cp[k] = slices.Clone(b)
		}
		mach.xattrs[newID] = cp
	}
	if mach.containers[oldID] {
		mach.containers[newID] = true
	}
	if v, ok := mach.purgeable[oldID]; ok {
		mach.purgeable[newID] = v
	}
	if mach.fifos[oldID] {
		mach.fifos[newID] = true
	}
	if v, ok := mach.sockets[oldID]; ok {
		mach.sockets[newID] = v
	}
	if v, ok := mach.fifoPipes[oldID]; ok {
		delete(mach.fifoPipes, oldID)
		v.named = newID
		mach.fifoPipes[newID] = v
	}
	if v, ok := mach.ranges[oldID]; ok {
		mach.ranges[newID] = v
		delete(mach.ranges, oldID)
	}
	if v, ok := mach.fileChanges[oldID]; ok {
		mach.fileChanges[newID] = v
	}
	if o := mach.openRegular[oldID]; o != nil {
		o.promoteHandles(mt.root, rel, newID)
		delete(mach.openRegular, oldID)
		o.id = newID
		mach.openRegular[newID] = o
	}
	if mf, ok := mach.mappedFiles[oldID]; ok {
		mf.id = newID
		mach.mappedFiles[newID] = mf
		delete(mach.mappedFiles, oldID)
		if newF, err := beneathOpenFile(mt.root, rel, int(os.O_RDWR), 0); err == nil {
			pos, _ := syscall.Seek(mf.host, 0, io.SeekCurrent)
			_, _ = syscall.Seek(int(newF.Fd()), pos, io.SeekStart)
			if dupErr := unix.Dup2(int(newF.Fd()), mf.host); dupErr == nil {
				syscall.CloseOnExec(mf.host)
			}
			newF.Close()
		}
	}
	for _, p := range mach.procs { // a private mapping of the base's file keeps the copy in use (see openonce.go)
		for _, r := range p.regions {
			if r.mapsFile == oldID {
				r.mapsFile = newID
			}
		}
	}
	if d, ok := mt.deferred[oldID.ino]; ok {
		mt.deferred[newID.ino] = d
		delete(mt.deferred, oldID.ino)
		mt.appendRecord(strings.Join([]string{deferredLine, mt.guest, strconv.FormatUint(newID.ino, 10), rel}, "\t"))
	}
	if k, ok := mt.kept[rel]; ok && k.ino == oldID.ino {
		k.ino = newID.ino
		if mt.record != nil {
			mt.writeOwner(rel, k)
		} else {
			mt.kept[rel] = k
		}
	}

	// Update any live vnode watches pointing at oldID.
	if mach.vnodeFiles[oldID] {
		mach.vnodeFiles[newID] = true
	}
	mach.vnodeWatches(func(w *vnodeWatch) {
		if w.file == oldID {
			w.file = newID
		}
	})
	if !isDir {
		return // Regular files, including queued rights, moved above.
	}
	for _, p := range mach.procs {
		for _, f := range p.fds {
			hf, ok := f.(*hostFileFD)
			if !ok {
				continue
			}
			var fst syscall.Stat_t
			if syscall.Fstat(hf.host, &fst) != nil || hostFileOf(&fst) != oldID {
				continue
			}
			df, err := beneathOpen(mt.root, rel)
			if err != nil {
				continue
			}
			newH, err := syscall.Dup(int(df.Fd()))
			df.Close()
			if err == nil {
				pos, _ := syscall.Seek(hf.host, 0, io.SeekCurrent)
				_, _ = syscall.Seek(newH, pos, io.SeekStart)
				if unix.Dup2(newH, hf.host) == nil {
					syscall.CloseOnExec(hf.host)
				}
				hf.idKnown = false
				syscall.Close(newH)
			}
		}
	}
}

// ensureFDUpper ensures an open hostFileFD whose backing file sits in a read-only overlay base is
// copied up into upper before metadata or contents mutations are applied via hf.host.
func (p *Process) ensureFDUpper(f fd) (copied bool) {
	hf, ok := f.(*hostFileFD)
	if !ok || hf.path == "" {
		return false
	}
	for i := range p.mounts {
		mt := &p.mounts[i]
		if !mt.hasOverlay() || !under(hf.path, mt.guest) {
			continue
		}
		var fst syscall.Stat_t
		if syscall.Fstat(hf.host, &fst) != nil {
			return false
		}
		rel := mt.rel(hf.path)
		var baseSt syscall.Stat_t
		if mt.inUpper(rel) || mt.masked(rel) {
			return false
		}
		if statInRoot(mt.base, rel, false, &baseSt) == nil && hostFileOf(&baseSt) == hostFileOf(&fst) {
			_ = mt.ensureUpper(p.m, rel)
			return true
		}
		return false
	}
	return false
}

// unp_internalize keeps the fileglob until receipt or discard. A handle
// in the socket queue need not appear in any process descriptor table.
// Reopen once per status and dup the result onto every other descriptor.
func (o *openRegular) promoteHandles(root *os.Root, rel string, newID hostFile) {
	reopened := make(map[*status]int)
	for f := range o.handles {
		src, shared := reopened[f.state]
		if !shared {
			flags := int(f.accessMode()) | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
			if f.state.flags&flagAppend != 0 {
				flags |= syscall.O_APPEND
			}
			h, err := openInRoot(root, rel, flags, 0)
			if err != nil {
				stopf("reopening a promoted file %s: %v", rel, err)
			}
			if id, _, ok := fileOf(h); !ok || id != newID {
				syscall.Close(h)
				stopf("promoted file %s changed before it was reopened", rel)
			}
			pos, err := syscall.Seek(f.host, 0, io.SeekCurrent)
			if err == nil {
				_, err = syscall.Seek(h, pos, io.SeekStart)
			}
			if err != nil {
				syscall.Close(h)
				stopf("seeking a promoted file %s: %v", rel, err)
			}
			src = h
			reopened[f.state] = f.host
		}
		err := unix.Dup2(src, f.host)
		if !shared {
			syscall.Close(src)
		}
		if err != nil {
			stopf("replacing an open handle of promoted file %s: %v", rel, err)
		}
		syscall.CloseOnExec(f.host)
		f.id, f.idKnown = newID, true
	}
}
