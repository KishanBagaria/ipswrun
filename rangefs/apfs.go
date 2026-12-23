package rangefs

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	apfs "github.com/KishanBagaria/go-apfs"
	"github.com/KishanBagaria/go-apfs/types"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type apfsVolume struct {
	*apfs.Reader
	member          string     // the restore image's disk image it is in
	aea             *aeaReader // what decrypts that, if it is encrypted
	info            SystemVolumeInfo
	disk            *io.SectionReader // whole media, before selecting the APFS partition
	diskErr         error             // the APFS partition may be usable on its own
	source          io.ReaderAt
	size            int64
	inodes          *inodeSource
	normalize, fold bool
}

// OpenReader selects one volume and reads its superblock, but does not
// export its identity or comparison flags. Observe that block during open only.
// Checkpoints with conflicting volume features are ambiguous.
type volumeSource struct {
	io.ReaderAt
	opening, seen, conflict bool
	normalize, fold         bool
	info                    SystemVolumeInfo
}

func (s *volumeSource) ReadAt(p []byte, off int64) (int, error) {
	n, err := s.ReaderAt.ReadAt(p, off)
	if !s.opening || n != len(p) {
		return n, err
	}
	var header types.ObjPhysT
	size, e := binary.Decode(p, binary.LittleEndian, &header)
	if e != nil || header.GetType() != types.OBJECT_TYPE_FS || !types.VerifyChecksum(p) {
		return n, err
	}
	var sb types.ApfsSuperblockT
	if _, e := binary.Decode(p[size:], binary.LittleEndian, &sb); e == nil && sb.Magic.String() == types.APFS_MAGIC {
		fold := sb.IncompatibleFeatures&types.APFS_INCOMPAT_CASE_INSENSITIVE != 0
		normalize := fold || sb.IncompatibleFeatures&types.APFS_INCOMPAT_NORMALIZATION_INSENSITIVE != 0
		if s.seen && (fold != s.fold || normalize != s.normalize) {
			s.conflict = true
		}
		name, _, terminated := strings.Cut(string(sb.VolumeName[:]), "\x00")
		info := SystemVolumeInfo{UUID: sb.VolumeUUID, Name: name}
		// Ambiguous or malformed identity must not prevent reading files.
		if !terminated || !utf8.ValidString(name) || (s.seen && s.info != info) {
			info = SystemVolumeInfo{}
		}
		s.info = info
		s.seen, s.fold, s.normalize = true, fold, normalize
	}
	return n, err
}

func openVolume(src io.ReaderAt, size int64) (*apfsVolume, error) {
	s := &volumeSource{ReaderAt: src, opening: true}
	r, err := apfs.OpenReader(s, size)
	s.opening = false
	if err != nil {
		return nil, err
	}
	if !s.seen || s.conflict {
		return nil, fmt.Errorf("cannot determine APFS name comparison flags")
	}
	return &apfsVolume{Reader: r, source: src, size: size, normalize: s.normalize, fold: s.fold, info: s.info}, nil
}

// XNU bsd/vfs/vfs_unicode.c compares canonical decompositions, with
// full case folding on case-insensitive volumes.
// limit(diverge): Name comparison uses the Unicode tables in x/text across releases. ASCII-only lookups do not scan for equivalent non-ASCII names.
func nameKey(name string, fold bool) string {
	name = norm.NFD.String(name)
	if fold {
		name = norm.NFD.String(cases.Fold().String(name))
	}
	return name
}

// Reader.Lookup currently reports absence with an untyped diagnostic.
// Preserve other failures, including offline misses and corrupt blocks.
func lookupResult(entry apfs.Entry, err error) (apfs.Entry, error) {
	if err != nil && strings.HasPrefix(err.Error(), "APFS path component missing: ") {
		return apfs.Entry{}, nil
	}
	return entry, err
}

// The reader hashes ASCII names, but compares non-ASCII bytes exactly.
// On a miss, recover the stored spelling of each non-ASCII component.
func (v *apfsVolume) lookup(path string) (apfs.Entry, error) {
	entry, err := lookupResult(v.Lookup(path))
	if err != nil || entry.ID != 0 || !v.normalize || len(path) == utf8.RuneCountInString(path) || !utf8.ValidString(path) {
		return entry, err
	}
	var prefix string
	for component := range strings.SplitSeq(path, "/") {
		if component == "" {
			continue
		}
		if len(component) != utf8.RuneCountInString(component) {
			parent, err := lookupResult(v.Lookup(prefix))
			if err != nil || parent.Type != uint16(types.DT_DIR) {
				return apfs.Entry{}, err
			}
			children, err := v.ReadDirID(parent.ID)
			if err != nil {
				return apfs.Entry{}, err
			}
			component = storedName(children, component, v.fold)
			if component == "" {
				return apfs.Entry{}, nil
			}
		}
		prefix += "/" + component
	}
	return lookupResult(v.Lookup(prefix))
}

func storedName(children []apfs.Entry, name string, fold bool) string {
	key := nameKey(name, fold)
	for _, child := range children {
		if utf8.ValidString(child.Name) && nameKey(child.Name, fold) == key {
			return child.Name
		}
	}
	return ""
}
