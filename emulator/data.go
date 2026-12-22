package emulator

import (
	"bufio"
	"cmp"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// A device keeps what changes on a volume of its own, beside the sealed one the system is on:
// the data volume. A macOS release says which paths are that volume's (/usr/share/firmlinks:
// /Library, /private, /Users and more) and what a newly installed Mac's has in it
// (/System/Library/Templates/Data). A run that is given a directory for one (Run.Data) has
// those paths as mounts into it, each read through to the template: a directory of the volume
// is given what the template has in it, once, the first time a path leads into it. From then on
// it is the host's directory, and what a guest makes, changes or removes there stays so, for the
// next run too.

// TemplateEntry is what the template of a data volume has at a path.
type TemplateEntry struct {
	Dir   bool
	Names []string // of a directory: what is in it
	Link  string   // of a symbolic link: its text
	// Of a file: its size and what it holds.
	Size int64
	Read func() ([]byte, error)
	// Inode is who owns it and what they may do, as the template has it.
	Inode *Inode
}

// deferredFile is a regular file from the template whose placeholder has been created with its
// metadata and size, waiting to have its contents read from the template on first access.
type deferredFile struct {
	rel  string
	read func() ([]byte, error)
}

// populate gives the directories on the way to a path under a mount, and the path itself if it
// is one, what the template has in them, where that has not been done before, and materializes
// any deferred template file reached by the path when materialize is true.
func (m *Machine) populate(mt *mounted, rel string, materialize bool) {
	m.populateThrough(mt, rel, materialize, 0)
}

func (m *Machine) populateThrough(mt *mounted, rel string, materialize bool, links int) {
	if mt.template == nil {
		return
	}
	dir := "."
	var rest []string
	if rel != "." {
		rest = strings.Split(rel, "/")
	}
	for {
		if !mt.populated[dir] {
			m.fill(mt, dir)
		}
		if dir != "." && links < 16 {
			if st, err := mt.lstat(dir); err == nil && st.Mode()&os.ModeSymlink != 0 {
				if to, err := mt.readlink(dir); err == nil && !strings.HasPrefix(to, "/") {
					target := pathpkg.Join(append([]string{pathpkg.Dir(dir), to}, rest...)...)
					if target != ".." && !strings.HasPrefix(target, "../") {
						m.populateThrough(mt, target, materialize, links+1)
						return
					}
				}
			}
		}
		if len(rest) == 0 {
			if materialize {
				m.materialize(mt, rel)
			}
			return
		}
		dir, rest = pathpkg.Join(dir, rest[0]), rest[1:]
	}
}

// fill copies into a directory of a mount what the template has in it and it has not. Regular
// files are created as sparse placeholders of their template size and materialized on demand.
func (m *Machine) fill(mt *mounted, dir string) {
	if st, err := mt.lstat(dir); err != nil || !st.IsDir() {
		return // nothing to fill, or not yet
	}
	failed := func(what string, err error) {
		stopf("the data volume: %s %s: %v", what, pathpkg.Join(mt.guest, dir), err)
	}
	entry, err := away(m.clock, func() (TemplateEntry, error) { return mt.template(dir) })
	if err != nil {
		failed("reading the template of", err)
	}
	if dir == "." {
		m.inherit(mt, dir, entry.Inode) // the path of the volume itself, which was made for the mount
	}
	for _, name := range entry.Names {
		child := pathpkg.Join(dir, name)
		if mt.masked(child) {
			continue
		}
		if fi, err := mt.lstat(child); err == nil {
			// A folder made on the host on the way to another mount's (the data volume's
			// System and System/Library for /System/Library/AssetsV2) is the template's
			// still, made before the mount was filled.
			if fi.IsDir() && m.onTheWayToMount(mt, child) {
				e, err := away(m.clock, func() (TemplateEntry, error) { return mt.template(child) })
				if err != nil {
					failed("reading the template of", err)
				}
				if e.Dir {
					m.inherit(mt, child, e.Inode)
				}
			}
			continue
		}
		if mt.hasOverlay() {
			if err := mt.ensureParentUpper(m, child); err != nil {
				failed("filling", err)
			}
		}
		e, err := away(m.clock, func() (TemplateEntry, error) { return mt.template(child) })
		switch {
		case err != nil:
		case e.Dir:
			if err = mt.root.Mkdir(child, 0o755); err == nil {
				m.inherit(mt, child, e.Inode)
			}
		case e.Link != "":
			if err = mt.root.Symlink(e.Link, child); err == nil {
				m.inherit(mt, child, e.Inode)
			}
		case e.Read != nil:
			var f *os.File
			if f, err = beneathOpenFile(mt.root, child, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600); err == nil {
				if e.Size > 0 {
					err = f.Truncate(e.Size)
				}
				err = cmp.Or(err, f.Close())
			}
			if err == nil {
				m.inherit(mt, child, e.Inode)
				var st syscall.Stat_t
				if err = statInRoot(mt.root, child, false, &st); err == nil {
					ino := uint64(st.Ino)
					if mt.deferred == nil {
						mt.deferred = map[uint64]deferredFile{}
					}
					mt.deferred[ino] = deferredFile{rel: child, read: e.Read}
					if mt.record != nil {
						line := strings.Join([]string{deferredLine, mt.guest, strconv.FormatUint(ino, 10), child}, "\t")
						if _, werr := mt.record.WriteString(line + "\n"); werr != nil {
							failed("recording", werr)
						}
					}
				}
			}
		}
		if err != nil {
			failed("filling", err)
		}
	}
	mt.populated[dir] = true
	if mt.record != nil {
		if _, err := mt.record.WriteString(mt.guest + "\t" + dir + "\n"); err != nil {
			failed("recording", err)
		}
	}
}

// materialize fills a deferred template file with its bytes from the template if it is still the
// placeholder inode created by fill.
func (m *Machine) materialize(mt *mounted, rel string) {
	if len(mt.deferred) == 0 || rel == "." {
		return
	}
	var st syscall.Stat_t
	if err := mt.statRaw(rel, true, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return
	}
	ino := uint64(st.Ino)
	d, ok := mt.deferred[ino]
	if !ok {
		return
	}
	if mt.hasOverlay() && !mt.inUpper(rel) {
		if err := mt.ensureUpper(m, rel); err != nil {
			stopf("the data volume: copying up %s: %v", pathpkg.Join(mt.guest, d.rel), err)
		}
		if err := statInRoot(mt.root, rel, true, &st); err != nil {
			stopf("the data volume: filling %s: %v", pathpkg.Join(mt.guest, d.rel), err)
		}
		ino = uint64(st.Ino)
		d = mt.deferred[ino]
	}
	failed := func(what string, err error) {
		stopf("the data volume: %s %s: %v", what, pathpkg.Join(mt.guest, d.rel), err)
	}
	read := d.read
	if read == nil {
		e, err := away(m.clock, func() (TemplateEntry, error) { return mt.template(d.rel) })
		if err != nil {
			failed("reading the template of", err)
		}
		read = e.Read
	}
	if read == nil {
		failed("filling", errors.New("template entry has no content"))
	}
	data, err := away(m.clock, read)
	if err != nil {
		failed("filling", err)
	}
	f, err := beneathOpenFile(mt.root, rel, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		failed("filling", err)
	}
	_, werr := f.Write(data)
	if err := cmp.Or(werr, f.Close()); err != nil {
		failed("filling", err)
	}
	delete(mt.deferred, ino)
	if mt.record != nil {
		line := strings.Join([]string{materializedLine, mt.guest, strconv.FormatUint(ino, 10)}, "\t")
		if _, err := mt.record.WriteString(line + "\n"); err != nil {
			failed("recording", err)
		}
	}
}

// kept is what the template says of a file of the data volume that the host's file cannot say
// for it: whom it belongs to and, where they differ from the host file's, its permissions (mode
// is then set), with the host's number for the file it was said of, as a file a guest has since
// put in its place is its own.
type kept struct {
	Owner
	mode   uint16
	flags  uint32
	said   bool
	ino    uint64
	mark   string // the class of storage it is marked with, if marked (see sandboxStorageClass)
	marked bool
}

// worthKeeping says whether the record has anything to say of a file that the host's does not.
func (k kept) worthKeeping(user Owner) bool {
	return k.said || k.flags != 0 || k.marked || k.Owner != user
}

// hostBeneath is where inner's host folder is in outer's, when it is beneath it (a firmlink's
// folder in the data volume's own), as a path relative to outer's.
func hostBeneath(outer, inner *mounted) (string, bool) {
	if outer == inner || outer.upperDir == "" || inner.upperDir == "" {
		return "", false
	}
	rel, err := filepath.Rel(outer.upperDir, inner.upperDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// onTheWayToMount says whether rel of mt is a folder above another mount's host folder.
func (m *Machine) onTheWayToMount(mt *mounted, rel string) bool {
	for i := range m.mounts {
		if at, ok := hostBeneath(mt, &m.mounts[i]); ok && strings.HasPrefix(at, rel+"/") {
			return true
		}
	}
	return false
}

// ownerLine, deferredLine, and materializedLine start record lines for template metadata;
// other lines name a directory that was filled.
const (
	ownerLine        = "owner"
	deferredLine     = "deferred"
	materializedLine = "materialized"
)

// inherit gives what was just made from the template the owner and permissions the template
// has for it. They are said to whoever asks and refuse nobody: the host's file is left for the
// host's user to read and write (and a directory to fill), with the template's other permission
// bits where it is not a link, and what the template says beyond that is kept beside it, and in
// the record for the next run.
func (m *Machine) inherit(mt *mounted, rel string, inode *Inode) {
	if inode == nil {
		return
	}
	failed := func(what string, err error) {
		stopf("the data volume: %s %s: %v", what, pathpkg.Join(mt.guest, rel), err)
	}
	fi, err := beneathLstat(mt.root, rel)
	if err != nil {
		failed("looking at", err)
	}
	k := kept{Owner: Owner{inode.UID, inode.GID}, mode: inode.Mode & 0o7777, flags: inode.Flags, mark: inode.Mark, marked: inode.Marked}
	if fi.Mode()&os.ModeSymlink == 0 {
		host := os.FileMode(k.mode&0o777) | 0o600
		if fi.IsDir() {
			host |= 0o700
		}
		if err := mt.root.Chmod(rel, host); err != nil {
			failed("setting the mode of", err)
		}
		k.said = uint16(host) != k.mode
	}
	var st syscall.Stat_t
	if err := statInRoot(mt.root, rel, false, &st); err != nil {
		failed("looking at", err)
	}
	k.ino = uint64(st.Ino)
	m.keep(hostFileOf(&st), k)
	if mt.record != nil && k.worthKeeping(Owner{m.user.uid, m.user.gid}) {
		mt.writeOwner(rel, k)
	}
}

// keep has a host file be said to be whose and as the template has it.
func (m *Machine) keep(id hostFile, k kept) {
	m.own(id, k.Owner)
	if k.flags != 0 {
		m.flags[id] = k.flags
	}
	if k.marked {
		m.mark(id, k.mark)
	}
	if k.said {
		m.said[id] = k.mode
		m.changed()
	}
}

// claim says again what the record says of the files of a volume kept from an earlier run. A
// file is known by the host's number for it, which a copy of the volume does not keep: what was
// copied is then the user's, as every file of the host's is that nothing more is known of. What
// the record says of a file that is no longer there, or is another, is forgotten, and a record
// that is mostly of such files, or says the same file over and over, is written again without
// them (see compact).
func (m *Machine) claim(mt *mounted) {
	for rel, k := range mt.kept {
		var st syscall.Stat_t
		if mt.statRaw(rel, false, &st) != nil || uint64(st.Ino) != k.ino {
			delete(mt.kept, rel)
			continue
		}
		if k.worthKeeping(Owner{m.user.uid, m.user.gid}) {
			m.keep(hostFileOf(&st), k)
		} else if st.Nlink <= 1 || st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
			// Keep hard-link names available for a later flag change.
			delete(mt.kept, rel)
		}
	}
	shared := slices.ContainsFunc(m.mounts, func(other mounted) bool {
		return other.root != mt.root && other.record != nil && mt.record != nil && other.record.Name() == mt.record.Name()
	})
	if mt.record != nil && !shared && mt.ownerLines > 2*len(mt.kept)+compactAbove {
		if err := mt.compact(); err != nil {
			stopf("the data volume: writing its record again: %v", err)
		}
	}
}

// compactAbove is how many lines of owners a record may have beyond twice those that still say
// something before it is written again.
const compactAbove = 1024

// ownerText is a line of the record that says whom a file belongs to and, where the host's file
// does not say it, its mode.
func (mt *mounted) ownerText(rel string, k kept) string {
	said := "-"
	if k.said {
		said = strconv.FormatUint(uint64(k.mode), 8)
	}
	// Older records have just the octal mode or "-". Keep the inode
	// column stable for copy-up, data clones and snapshot relocation.
	if k.flags != 0 || k.marked || strings.ContainsAny(rel, "\r\n") {
		said += ":" + strconv.FormatUint(uint64(k.flags), 16)
		if k.marked { // m and the class in hex, which may be empty
			said += ":m" + hex.EncodeToString([]byte(k.mark))
		}
		rel = strconv.Quote(rel)
	}
	return strings.Join([]string{ownerLine, mt.guest, strconv.FormatUint(uint64(k.UID), 10), strconv.FormatUint(uint64(k.GID), 10), said, strconv.FormatUint(k.ino, 10), rel}, "\t")
}

// compact writes the record again with one line for each file of this mount it still says an
// owner of, and every other line as it is: beside it first, and then in its place. The record
// is opened again, as the one that was open is no longer the file of that name, which is why a
// record that another mount keeps too is left as it is (see claim).
func (mt *mounted) compact() error {
	path := mt.record.Name()
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var out []byte
	for line := range strings.Lines(string(old)) {
		if strings.HasPrefix(line, ownerLine+"\t") {
			continue
		}
		out = append(out, line...)
	}
	for _, rel := range slices.Sorted(maps.Keys(mt.kept)) {
		out = append(out, mt.ownerText(rel, mt.kept[rel])+"\n"...)
	}
	beside := path + ".new"
	if err := os.WriteFile(beside, out, 0o666); err != nil {
		return err
	}
	if err := os.Rename(beside, path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0o666)
	if err != nil {
		return err
	}
	mt.record.Close()
	mt.record, mt.ownerLines = f, len(mt.kept)
	return nil
}

// recordOwner writes into the record of the volume a file is on whom it belongs to now and what
// mode it is said to have, where that is a kept data volume, for claim to say again in the next
// run: a file a guest's root gave away, or one a process of another user made, is that user's
// from then on, as on a Mac. A later line for the same path is what is kept; one whose file has
// since been moved or put in another's place is the user's, as claim finds the host's number
// for it changed.
func (m *Machine) recordOwner(t target, id hostFile) {
	k := kept{Owner: m.owned(id), ino: id.ino, flags: m.flags[id]}
	k.mode, k.said = m.said[id]
	if mark, marked := m.xattrs[id][rootlessAttribute]; marked {
		k.mark, k.marked = string(mark), true
	}
	// A descriptor may have outlived a rename. Try its current name
	// when the original path no longer names the same host inode.
	for _, candidate := range []target{t, {path: m.seen[fileID{volumeOf(t.path).dev, id.ino & 0xffffffff}]}} {
		for i := range m.mounts {
			mt := &m.mounts[i]
			rel := candidate.rel
			if candidate.root == nil {
				if !under(candidate.path, mt.guest) {
					continue
				}
				rel = mt.rel(candidate.path)
			} else if candidate.root != mt.root {
				continue
			}
			if mt.record == nil {
				// A hard link on the data volume can also have a name in the home.
				if t.root != nil {
					return
				}
				break
			}
			name, aliases := mt.recordName(rel, id)
			if name != "" {
				mt.writeOwner(name, k)
				if !aliases {
					return
				}
				m.recordAliases(id, k)
				return
			}
			break
		}
	}
	m.recordAliases(id, k)
}

// Resolve directory links so removing a symlink cannot orphan a record.
// Leave the last name literal for renames and lchflags.
func (mt *mounted) recordPath(rel string, follow bool) string {
	dir := "."
	for links := 0; links <= 32; {
		part, rest, more := strings.Cut(rel, "/")
		name := pathpkg.Join(dir, part)
		if name == ".." || strings.HasPrefix(name, "../") {
			return ""
		}
		if !more && !follow {
			return name
		}
		var st syscall.Stat_t
		if mt.statRaw(name, false, &st) != nil {
			return ""
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
			text, err := mt.readlink(name)
			if err != nil || pathpkg.IsAbs(text) {
				return ""
			}
			rel = text
			if more {
				rel += "/" + rest
			}
			links++
			continue
		}
		if !more {
			return name
		}
		dir, rel = name, rest
	}
	return ""
}

func (mt *mounted) recordName(rel string, id hostFile) (string, bool) {
	name := mt.recordPath(rel, false)
	var st syscall.Stat_t
	if name == "" || mt.statRaw(name, false, &st) != nil {
		return "", false
	}
	if hostFileOf(&st) != id && st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		name = mt.recordPath(name, true)
		if name == "" || mt.statRaw(name, false, &st) != nil {
			return "", false
		}
	}
	if hostFileOf(&st) != id {
		return "", false
	}
	return name, st.Mode&syscall.S_IFMT != syscall.S_IFDIR && st.Nlink > 1
}

func (m *Machine) recordAliases(id hostFile, k kept) {
	// Every recorded hard link must agree, even after a clear. An old
	// alias could otherwise restore stale metadata in the next run.
	for i := range m.mounts {
		mt := &m.mounts[i]
		if mt.record == nil {
			continue
		}
		for rel, old := range mt.kept {
			if old.ino != id.ino || old == k {
				continue
			}
			var st syscall.Stat_t
			if mt.statRaw(rel, false, &st) == nil && hostFileOf(&st) == id {
				mt.writeOwner(rel, k)
			}
		}
	}
}

func (mt *mounted) writeOwner(rel string, k kept) {
	mt.kept[rel] = k
	mt.ownerLines++
	if _, err := mt.record.WriteString(mt.ownerText(rel, k) + "\n"); err != nil {
		stopf("the data volume: recording the owner of %s: %v", pathpkg.Join(mt.guest, rel), err)
	}
}

// recordMoved has the record of a kept data volume say of a file that was given another name,
// and of everything under it if it is a directory, what it said of them by the name they had:
// the record knows a file by its path and the host's number for it, and the next run would
// else find nothing said of the path a file is now at, and take it for the user's (a directory
// dirhelper makes for another user by one name and then gives its own, say).
func (m *Machine) recordMoved(t1, t2 target) {
	var from, to *mounted
	for i := range m.mounts {
		if mt := &m.mounts[i]; mt.record != nil {
			if mt.root == t1.root {
				from = mt
			}
			if mt.root == t2.root {
				to = mt
			}
		}
	}
	if from == nil {
		return
	}
	t1.rel = from.recordPath(t1.rel, false)
	if t1.rel == "" {
		return
	}
	if to != nil {
		t2.rel = to.recordPath(t2.rel, false)
		if t2.rel == "" {
			return
		}
	}
	moved := map[string]kept{}
	for rel, k := range from.kept {
		if rest, under := strings.CutPrefix(rel, t1.rel); under && (rest == "" || rest[0] == '/') {
			moved[rest] = k
			delete(from.kept, rel)
		}
	}
	if to == nil {
		return
	}
	for _, rest := range slices.Sorted(maps.Keys(moved)) {
		rel := t2.rel + rest
		to.writeOwner(rel, moved[rest])
	}
}

func (m *Machine) recordFlags(path string, id hostFile) {
	m.recordOwner(target{path: path}, id)
}

// modeChanged is a file given a mode: where the record says something of the file, or the mode
// is one the host's file does not say, the record is told, so that the next run does not say
// the mode the record had.
func (m *Machine) modeChanged(t target, id hostFile) {
	for i := range m.mounts {
		mt := &m.mounts[i]
		if mt.root != t.root || mt.record == nil {
			continue
		}
		_, recorded := mt.kept[t.rel]
		if _, said := m.said[id]; recorded || said {
			m.recordOwner(t, id)
		}
		return
	}
}

func (mt *mounted) appendRecord(line string) {
	if mt != nil && mt.record != nil {
		_, _ = mt.record.WriteString(line + "\n")
	}
}

// openRecord reads which directories of a mount were filled in earlier runs and whom what they
// were filled with belongs to, from the file that is kept of that, and opens it to add to.
func (mt *mounted) openRecord(path string) error {
	mt.populated = map[string]bool{}
	mt.deferred = map[uint64]deferredFile{}
	mt.kept = map[string]kept{}
	if mt.baseRecord != "" {
		bf, err := os.Open(mt.baseRecord)
		if err != nil {
			return err
		}
		mt.scanRecord(bf)
		bf.Close()
	}
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o666)
	if err != nil {
		return err
	}
	mt.scanRecord(f)
	mt.record = f
	return nil
}

func (mt *mounted) scanRecord(f *os.File) {
	for lines := bufio.NewScanner(f); lines.Scan(); {
		line := lines.Text()
		// What an owner's or deferred file's line says comes before the path, which may have anything in it.
		switch {
		case strings.HasPrefix(line, ownerLine+"\t"):
			if fields := strings.SplitN(line, "\t", 7); len(fields) == 7 {
				uid, err1 := strconv.ParseUint(fields[2], 10, 32)
				gid, err2 := strconv.ParseUint(fields[3], 10, 32)
				ino, err3 := strconv.ParseUint(fields[5], 10, 64)
				k := kept{Owner: Owner{uint32(uid), uint32(gid)}, ino: ino}
				modeText, flags, encoded := strings.Cut(fields[4], ":")
				if encoded {
					flags, mark, marked := strings.Cut(flags, ":")
					bits, err := strconv.ParseUint(flags, 16, 32)
					rel, pathErr := strconv.Unquote(fields[6])
					var class []byte
					var markErr error
					if marked {
						if !strings.HasPrefix(mark, "m") {
							continue
						}
						class, markErr = hex.DecodeString(mark[1:])
					}
					if err != nil || pathErr != nil || markErr != nil {
						continue
					}
					k.flags, k.mark, k.marked = uint32(bits), string(class), marked
					fields[6] = rel
				}
				if modeText != "-" {
					mode, err := strconv.ParseUint(modeText, 8, 16)
					k.mode, k.said, err1 = uint16(mode), true, cmp.Or(err1, err)
				}
				if fields[1] == mt.guest && err1 == nil && err2 == nil && err3 == nil {
					mt.kept[fields[6]] = k
					mt.ownerLines++
				}
			}
		case strings.HasPrefix(line, deferredLine+"\t"):
			if fields := strings.SplitN(line, "\t", 4); len(fields) == 4 && fields[1] == mt.guest {
				if ino, err := strconv.ParseUint(fields[2], 10, 64); err == nil {
					mt.deferred[ino] = deferredFile{rel: fields[3]}
				}
			}
		case strings.HasPrefix(line, materializedLine+"\t"):
			if fields := strings.SplitN(line, "\t", 3); len(fields) == 3 && fields[1] == mt.guest {
				if ino, err := strconv.ParseUint(fields[2], 10, 64); err == nil {
					delete(mt.deferred, ino)
				}
			}
		default:
			if guest, dir, ok := strings.Cut(line, "\t"); ok && guest == mt.guest {
				mt.populated[dir] = true
			}
		}
	}
}

// rootFolders are the per-user folders of root, which every Mac that has started has (measured
// on macOS 27.2.1 and on 27.2 in a virtual machine, where they were made in the first second of
// the first start, and are root's and wheel's): the folder itself, named as Libc names it from
// the user's number and identifier, which for root is the same on every Mac, and in it what is
// kept for the user, its caches, its temporary files and one more, each marked as dirhelper marks
// a folder it makes (see sandboxStorageClass). A release's template has
// /private/var/folders empty, as a Mac's is before it has first started.
var rootFolders = []struct {
	rel  string
	mode uint16
}{
	{"var/folders/zz", 0o755}, {"var/folders/zz/zyxvpxvq6csfxvn_n0000000000000", 0o755},
	{"var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/0", 0o755}, {"var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/C", 0o700},
	{"var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T", 0o700}, {"var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/X", 0o755},
}

// setUp has a Mac's data volume say its owner has been through the setting up, as every Mac in
// use says: an empty /var/db/.AppleSetupDone, root's and wheel's and for root alone to read, with
// no flags and no attributes (measured on two Macs of macOS 27.2). Setup Assistant is no program
// here to have left it, and a daemon that finds none holds its work until there is one
// (CSCSupportd). What an iPhone keeps of the same was not measured, and it is given none.
func (m *Machine) setUp(mt *mounted) {
	const rel = "var/db/.AppleSetupDone"
	if m.cfg.Cache == nil || m.cfg.Cache.Platform.Embedded() {
		return
	}
	m.populate(mt, "var/db", false)
	if st, err := mt.lstat("var/db"); err != nil || !st.IsDir() {
		return // a release whose template has no such directory
	}
	if _, err := mt.lstat(rel); err == nil {
		return
	}
	if err := mt.ensureParentUpper(m, rel); err != nil {
		stopf("the data volume: making %s: %v", pathpkg.Join(mt.guest, rel), err)
	}
	f, err := beneathOpenFile(mt.root, rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		stopf("the data volume: making %s: %v", pathpkg.Join(mt.guest, rel), err)
	}
	f.Close()
	m.inherit(mt, rel, &Inode{Mode: 0o400})
}

// bootEmptied are the directories of a Mac's data volume that hold nothing from before it
// started, as measured (macOS 27.2: nothing in /private/var/run, at any depth, or in
// /private/tmp is older than the boot, and the directories themselves are). A daemon keeps
// there what is to last as long as the machine is up: logind's mark that it has run this boot
// (/var/run/com.apple.logind.didRunThisBoot), without which it starts the login window.
// limit(unmeasured): what empties /private/var/run and /private/tmp when a Mac starts was not looked for, and a machine here has them emptied before its first process; an iPhone's were not measured and are left as they are
var bootEmptied = []string{"var/run", "tmp"}

// emptyAtBoot takes out of a directory of a data volume kept from an earlier run all that is in
// it, as a Mac's start does (see bootEmptied): the template's own first, so that it is not put
// back, and through an overlay what its base has is hidden and not removed.
func (m *Machine) emptyAtBoot(mt *mounted, rel string) {
	failed := func(name string, err error) {
		stopf("the data volume: emptying %s for the machine's start: %v", pathpkg.Join(mt.guest, rel, name), err)
	}
	m.populate(mt, rel, false)
	if st, err := mt.lstat(rel); err != nil || !st.IsDir() {
		return
	}
	names, _, err := mt.readDir(rel, m.said)
	if err != nil {
		failed("", err)
	}
	for _, name := range names {
		at := pathpkg.Join(rel, name)
		if !mt.hasOverlay() || mt.inUpper(at) {
			if err := mt.root.RemoveAll(at); err != nil {
				failed(name, err)
			}
		}
		if mt.hasOverlay() && mt.hasUnmaskedBase(at) {
			mt.setWhiteout(at)
		}
	}
}

// boot gives a data volume what a Mac that has started has and its template has not: root's
// per-user folders. launchd is no program here to have made them, and a daemon that finds them
// missing asks dirhelper for them, which asks opendirectoryd who root is: opendirectoryd, asking
// for its own, would wait on itself.
func (m *Machine) boot(mt *mounted) {
	if mt.template == nil || mt.guest != "/private" {
		return
	}
	m.setUp(mt)
	for _, rel := range bootEmptied {
		m.emptyAtBoot(mt, rel)
	}
	m.populate(mt, "var/folders", false)
	if st, err := mt.lstat("var/folders"); err != nil || !st.IsDir() {
		return // a release whose template has no such directory
	}
	for _, f := range rootFolders {
		if _, err := mt.lstat(f.rel); err == nil {
			var st syscall.Stat_t
			if mt.statRaw(f.rel, false, &st) == nil {
				m.mark(hostFileOf(&st), "folders")
				m.flags[hostFileOf(&st)] |= flagNoUnlink
			}
			continue
		}
		if err := mt.ensureParentUpper(m, f.rel); err != nil {
			stopf("the data volume: making %s: %v", pathpkg.Join(mt.guest, f.rel), err)
		}
		if err := mt.root.Mkdir(f.rel, 0o755); err != nil {
			stopf("the data volume: making %s: %v", pathpkg.Join(mt.guest, f.rel), err)
		}
		m.inherit(mt, f.rel, &Inode{Mode: f.mode})
		var st syscall.Stat_t
		if statInRoot(mt.root, f.rel, false, &st) == nil { // marked as dirhelper marks what it makes
			m.mark(hostFileOf(&st), "folders")
			m.flags[hostFileOf(&st)] |= flagNoUnlink
		}
	}
}
