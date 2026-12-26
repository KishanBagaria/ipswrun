package emulator

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"syscall"
)

// A regular file missing from the flattened mounts has no name in the
// snapshot. Its former path can already name a completely different file.
// Save one inode for all its open descriptions, mappings and locks.
type snapUnlinkedFile struct {
	ID    snapHostFile
	Mode  uint32
	Times [4]int64
	Size  int64
	Pages []snapFilePage
}

type snapFilePage struct {
	Off  int64
	Blob int32
}

func (e *snapEncoder) unlinkedFile(id snapHostFile, host int) {
	if e.unlinked == nil {
		e.unlinked = make(map[snapHostFile]int)
	}
	// A second open may be our only reader. Wait for the entire
	// descriptor queue, including files in transit, before reading.
	if _, ok := e.unlinked[id]; !ok || hostAccessMode(host) != syscall.O_WRONLY {
		e.unlinked[id] = host
	}
}

func (e *snapEncoder) saveUnlinked(sm *snapshotMachine) error {
	for id, host := range e.unlinked {
		var st syscall.Stat_t
		if err := syscall.Fstat(host, &st); err != nil {
			return err
		}
		hf := hostFileOf(&st)
		if toSnapHostFile(hf) != id || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return errors.New("unlinked file changed during snapshot")
		}
		file := snapUnlinkedFile{
			ID: id, Mode: uint32(st.Mode & 07777), Size: st.Size,
			Times: e.m.visibleTimes(hf, fileTimes(&st)),
		}
		if mf := e.m.mappedFiles[hf]; mf != nil {
			// storeMapped flushed this inode before the snapshot. The
			// pager's shadow already contains all its bytes.
			if int64(len(mf.shadow)) != st.Size {
				return errors.New("unlinked mapping changed size during snapshot")
			}
		} else if st.Size > 0 {
			if o := e.m.openRegular[hf]; o != nil && o.reader != nil {
				host = int(o.reader.Fd())
			}
			// limit(snapshot): An externally unlinked or host-unreadable file with only write-only opens may have no reader for the snapshot.
			if hostAccessMode(host) == syscall.O_WRONLY {
				return errors.New("cannot snapshot a nonempty unlinked file open only for writing")
			}
			page := make([]byte, pageSize)
			for off := int64(0); off < file.Size; off += pageSize {
				want := min(int64(pageSize), file.Size-off)
				for at := int64(0); at < want; {
					n, err := syscall.Pread(host, page[at:want], off+at)
					if err == syscall.EINTR {
						continue
					}
					if err != nil {
						return err
					}
					if n == 0 {
						return io.ErrUnexpectedEOF
					}
					at += int64(n)
				}
				clear(page[want:])
				if blob := e.pages.add(page); blob >= 0 {
					file.Pages = append(file.Pages, snapFilePage{Off: off, Blob: blob})
				}
			}
		}
		sm.UnlinkedFiles = append(sm.UnlinkedFiles, file)
	}
	return nil
}

func (id snapHostFile) unlinkedName() string {
	return fmt.Sprintf("%x-%x", id.Dev, id.Ino)
}

// Before snapshots saved unlinked inodes, an anonymous mapping
// still had a complete pager shadow. Recreate its private backing too.
// Keep the snapshot reusable across concurrent instantiations.
func (sm *snapshotMachine) unlinkedFiles() []snapUnlinkedFile {
	files := slices.Clip(sm.UnlinkedFiles)
	if len(sm.MappedFiles) == 0 {
		return files
	}
	known := make(map[snapHostFile]bool, len(files))
	for _, file := range files {
		known[file.ID] = true
	}
	for _, mf := range sm.MappedFiles {
		if mf.HostLoc.Unresolved && !known[mf.HostID] {
			files = append(files, snapUnlinkedFile{ID: mf.HostID, Size: int64(len(mf.Shadow))})
		}
	}
	return files
}

// Give every saved inode a private name just long enough to reopen
// independent descriptions with their own access modes and offsets.
// All users of remapHF must see the new inode from the outset.
func (d *snapDecoder) prepareUnlinked(files []snapUnlinkedFile) error {
	sm := &d.snap.state
	shadows := make(map[snapHostFile][]byte)
	for _, mf := range sm.MappedFiles {
		if mf.HostLoc.Unresolved {
			shadows[mf.HostID] = mf.Shadow
		}
	}
	for _, file := range files {
		name := file.ID.unlinkedName()
		f, err := d.unlinked.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		err = d.populateUnlinked(f, &file, shadows)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func (d *snapDecoder) populateUnlinked(f *os.File, file *snapUnlinkedFile, shadows map[snapHostFile][]byte) error {
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if shadow, ok := shadows[file.ID]; ok {
		if int64(len(shadow)) != file.Size || len(file.Pages) != 0 {
			return errors.New("inconsistent unlinked mapping")
		}
		if _, err := f.Write(shadow); err != nil {
			return err
		}
	} else {
		if err := f.Truncate(file.Size); err != nil {
			return err
		}
		for _, pg := range file.Pages {
			if pg.Off < 0 || pg.Off >= file.Size || pg.Off%pageSize != 0 || pg.Blob < 0 || int(pg.Blob) >= len(d.snap.pageData)/pageSize {
				return errors.New("invalid page of an unlinked file")
			}
			data := d.snap.pageBytes(pg.Blob)[:min(pageSize, file.Size-pg.Off)]
			if _, err := f.WriteAt(data, pg.Off); err != nil {
				return err
			}
		}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	d.baseRemap[fromSnapHostFile(file.ID)] = hostFileOf(&st)
	return nil
}

// Wait until even a pending O_TRUNC has its private writer. The mode
// may no longer permit another open. Capture ctime after the last unlink.
func (d *snapDecoder) detachUnlinked(file *snapUnlinkedFile, hasMetadata bool) error {
	name := file.ID.unlinkedName()
	f, err := d.unlinked.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := d.unlinked.Remove(name); err != nil {
		return err
	}
	host := int(f.Fd())
	if hasMetadata {
		if err := syscall.Fchmod(host, file.Mode&01777); err != nil {
			return err
		}
		if err := setFileTimes(host, file.Times[0], file.Times[1]); err != nil {
			return err
		}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(host, &st); err != nil {
		return err
	}
	id := hostFileOf(&st)
	if _, ok := d.m.said[id]; !ok && file.Mode&06000 != 0 {
		d.m.said[id] = uint16(file.Mode & 07777)
	}
	o := d.m.regularFile(id)
	o.unlinked = true
	if o.writeOnly {
		reader, err := syscall.Dup(host)
		if err != nil {
			return err
		}
		syscall.CloseOnExec(reader)
		o.reader = os.NewFile(uintptr(reader), name)
	}
	if hasMetadata {
		d.m.keepTimes(id, fileTimes(&st), file.Times[1], file.Times[2])
	}
	if mf := d.m.mappedFiles[id]; mf != nil {
		mf.remember(&st)
	}
	return nil
}

func (d *snapDecoder) reopenUnlinked(fd *snapFD, flags int) (int, error) {
	name := fd.UnlinkID.unlinkedName()
	legacy := fd.UnlinkID == (snapHostFile{})
	if legacy {
		// Old descriptors have bytes but no identity linking them to
		// other opens. A duplicate still has the shared status ID.
		if fd.Access&3 == syscall.O_WRONLY && len(fd.Unlinked) != 0 {
			return -1, errors.New("legacy snapshot could not read a write-only file")
		}
		name = fmt.Sprintf("old-%d", fd.ID)
		if err := d.unlinked.WriteFile(name, fd.Unlinked, 0600); err != nil {
			return -1, err
		}
	}
	h, err := openInRoot(d.unlinked, name, flags, 0)
	if err != nil {
		return -1, err
	}
	if _, err = syscall.Seek(h, fd.SeekPos, io.SeekStart); err == nil && legacy {
		err = d.detachLegacyFile(h, name, fd)
	}
	if err != nil {
		syscall.Close(h)
		return -1, err
	}
	return h, nil
}

func (d *snapDecoder) detachLegacyFile(host int, name string, fd *snapFD) error {
	id, _, ok := fileOf(host)
	if !ok {
		return errors.New("missing legacy file")
	}
	o := d.m.regularFile(id)
	o.unlinked = true
	if fd.Access&3 == syscall.O_WRONLY {
		reader, err := d.unlinked.Open(name)
		if err != nil {
			return err
		}
		o.reader = reader
	}
	if err := d.unlinked.Remove(name); err != nil {
		return err
	}
	if fd.OpenMode&06000 != 0 {
		d.m.said[id] = uint16(fd.OpenMode & 07777)
	}
	return syscall.Fchmod(host, fd.OpenMode&01777)
}
