package rangefs

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/blacktop/lzfse-cgo"
	"github.com/xi2/xz"
)

const (
	otaIndexMagic = "IOTA0002"
	pbzxMagic     = "pbzx" // chunks of xz or LZFSE
	pbzmMagic     = "pbzm" // the same with LZRaven, since the 27 systems
)

var (
	xzMagic    = []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}
	otaChunkRe = regexp.MustCompile(`^AssetData/payloadv2/payload\.(\d+)$`)
)

// otaRecord is one entry in a cached OTA filesystem index.
type otaRecord struct {
	path     string // relative to root, no leading "/" ("" for root)
	kind     Kind
	target   string // symlink target
	mode     uint32
	uid, gid uint32
	flags    uint32
	mtime    int64
	ctime    int64
	btime    int64
	dataOff  int64
	size     int64
}

// otaVolume serves Stat, Open and ReadDir from a cached OTA payloadv2 index + data blob.
type otaVolume struct {
	lockFile *os.File // shared flock on cache dir's "lock" file, nil for temp dir
	data     *os.File
	entries  map[string]otaRecord
	children map[string][]string
}

func (v *otaVolume) Close() error {
	var errs []error
	if v.data != nil {
		errs = append(errs, v.data.Close())
		v.data = nil
	}
	if v.lockFile != nil {
		errs = append(errs, v.lockFile.Close())
		v.lockFile = nil
	}
	return errors.Join(errs...)
}

// otaKey is p's key in an OTA index: cleaned, with no leading "/" ("" for the root).
func otaKey(p string) string { return strings.TrimPrefix(path.Clean("/"+p), "/") }

func (v *otaVolume) stat(vol, p string) Entry {
	rec, ok := v.entries[otaKey(p)]
	if !ok {
		return Entry{Kind: Missing}
	}
	ctime := rec.ctime
	if ctime == 0 {
		ctime = rec.mtime
	}
	btime := rec.btime
	if btime == 0 {
		btime = rec.mtime
	}
	out := Entry{
		Kind:   rec.kind,
		Target: rec.target,
		Mode:   rec.mode & 0o7777,
		UID:    rec.uid,
		GID:    rec.gid,
		Flags:  rec.flags,
		Times:  [4]int64{rec.mtime, rec.mtime, ctime, btime},
	}
	if rec.kind == Regular {
		out.File = &File{
			reader: io.NewSectionReader(v.data, rec.dataOff, rec.size),
			size:   rec.size,
			name:   vol + ":" + p,
		}
	}
	return out
}

func (v *otaVolume) readDir(p string) []string {
	key := otaKey(p)
	rec, ok := v.entries[key]
	if !ok || rec.kind != Directory {
		return nil
	}
	return v.children[key]
}

// pbzxReader streams the decompressed bytes of one pbzx or pbzm chunk file.
type pbzxReader struct {
	r        io.Reader
	started  bool
	lzraven  bool // the file is pbzm
	cur      bytes.Reader
	comp     []byte // reused compressed-chunk buffer
	out      []byte // reused decompressed-chunk buffer
	lzfseTmp []byte // LZFSE decoder scratch
}

func (p *pbzxReader) Read(dst []byte) (int, error) {
	for p.cur.Len() == 0 {
		if err := p.nextChunk(); err != nil {
			return 0, err
		}
	}
	return p.cur.Read(dst)
}

func (p *pbzxReader) nextChunk() error {
	if !p.started {
		var hdr [12]byte
		if _, err := io.ReadFull(p.r, hdr[:]); err != nil {
			return err
		}
		switch string(hdr[:4]) {
		case pbzxMagic:
		case pbzmMagic:
			p.lzraven = true
		default:
			return fmt.Errorf("expected pbzx or pbzm magic, got %q", hdr[:4])
		}
		p.started = true
	}
	var ch [16]byte
	if _, err := io.ReadFull(p.r, ch[:]); err != nil {
		return err
	}
	uncompSize := binary.BigEndian.Uint64(ch[0:8])
	compSize := binary.BigEndian.Uint64(ch[8:16])
	if compSize == 0 {
		return io.EOF
	}
	const maxChunk = 256 << 20
	if compSize > maxChunk || uncompSize > maxChunk {
		return fmt.Errorf("pbzx chunk too large: %d bytes (%d decompressed)", compSize, uncompSize)
	}
	p.comp = slices.Grow(p.comp[:0], int(compSize))[:compSize]
	comp := p.comp
	if _, err := io.ReadFull(p.r, comp); err != nil {
		return err
	}
	// One spare byte lets the LZFSE decoder report output longer than declared.
	p.out = slices.Grow(p.out[:0], int(uncompSize)+1)[:uncompSize+1]
	out := p.out[:uncompSize]
	switch {
	case p.lzraven && compSize == uncompSize:
		out = comp // it did not compress
	case p.lzraven:
		n, err := lzravenDecode(out, comp)
		if err != nil {
			return fmt.Errorf("pbzm chunk: %w", err)
		}
		if n != len(out) {
			return fmt.Errorf("pbzm chunk: got %d bytes, want %d", n, uncompSize)
		}
	case bytes.HasPrefix(comp, xzMagic):
		xr, err := xz.NewReader(bytes.NewReader(comp), 0)
		if err != nil {
			return fmt.Errorf("pbzx xz: %w", err)
		}
		if _, err := io.ReadFull(xr, out); err != nil {
			return fmt.Errorf("pbzx xz read: %w", err)
		}
	case len(comp) >= 4 && (string(comp[:4]) == "bvx2" || string(comp[:4]) == "bvxn" || string(comp[:4]) == "bvx-"):
		if p.lzfseTmp == nil {
			p.lzfseTmp = make([]byte, lzfse.DecodeScratchSize())
		}
		if n := lzfse.DecodeBufferWithScratch(comp, p.out, p.lzfseTmp); n != int(uncompSize) {
			return fmt.Errorf("pbzx lzfse chunk: got %d bytes, want %d", n, uncompSize)
		}
	case compSize <= uncompSize:
		// Uncompressed pbzx chunk (exact match or trailing chunk under the 8 MiB flag).
		out = comp
	default:
		return fmt.Errorf("pbzx: unsupported chunk (comp=%d > uncomp=%d)", compSize, uncompSize)
	}
	p.cur.Reset(out)
	return nil
}

// otaChunk is one AssetData/payloadv2/payload.NNN member.
type otaChunk struct {
	num  int
	name string
	size int64
}

// otaPayloadChunks returns the archive's payloadv2 chunks, numerically sorted.
func (m *Image) otaPayloadChunks() []otaChunk {
	var chunks []otaChunk
	for name, size := range m.members() {
		sub := otaChunkRe.FindStringSubmatch(name)
		if sub == nil {
			continue
		}
		if n, err := strconv.Atoi(sub[1]); err == nil {
			chunks = append(chunks, otaChunk{n, name, size})
		}
	}
	slices.SortFunc(chunks, func(a, b otaChunk) int {
		return cmp.Or(cmp.Compare(a.num, b.num), strings.Compare(a.name, b.name))
	})
	return chunks
}

func (m *Image) isOTA() bool { return len(m.otaChunks) > 0 }

// otaVolumeFor returns the OTA filesystem for vol, which must be FileSystem: an OTA has no cryptex.
func (m *Image) otaVolumeFor(vol string) (*otaVolume, error) {
	switch vol {
	case FileSystem:
		return m.openOTAVolume()
	case SystemOS, AppOS:
		return nil, ErrNoCryptex
	}
	return nil, fmt.Errorf("unknown volume %q", vol)
}

func (m *Image) openOTAVolume() (*otaVolume, error) {
	if m.otaVol != nil {
		return m.otaVol, nil
	}
	if len(m.otaChunks) == 0 {
		return nil, errors.New("OTA has no payloadv2 chunks")
	}
	var totalComp int64
	key := m.Build() + "\x00" + m.Device() + "\x00"
	for _, c := range m.otaChunks {
		totalComp += c.size
		key += fmt.Sprintf("%s:%d\n", c.name, c.size)
	}

	dir := m.cacheDir
	temp := dir == ""
	var lockFile *os.File
	if temp {
		var err error
		if dir, err = os.MkdirTemp("", "ipswrun-ota-*"); err != nil {
			return nil, err
		}
	} else {
		dir = urlCachePath(dir, "ota-", key, "")
		var err error
		if lockFile, err = lockInUse(dir, false); err != nil {
			return nil, err
		}
	}
	keepLock := false
	defer func() {
		if !keepLock && lockFile != nil {
			lockFile.Close()
		}
	}()
	idxPath := filepath.Join(dir, "index")
	datPath := filepath.Join(dir, "data")
	// load adopts the cached index and data, keeping the in-use lock for the volume's lifetime.
	load := func() (*otaVolume, error) {
		v, err := loadOTAVolume(idxPath, datPath, lockFile)
		if err == nil {
			keepLock = true
			m.otaVol = v
		}
		return v, err
	}

	if !temp {
		if v, err := load(); err == nil {
			return v, nil
		}
	}

	if !m.streaming {
		return nil, fmt.Errorf("OTA payload (%d bytes across %d chunks) %w", totalComp, len(m.otaChunks), ErrCompressedMember)
	}

	// Coordinate concurrent extraction into the same cache directory under an exclusive build lock.
	if !temp {
		buildLock, err := os.OpenFile(filepath.Join(dir, "build.lock"), os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			return nil, err
		}
		defer buildLock.Close()
		if err := syscall.Flock(int(buildLock.Fd()), syscall.LOCK_EX); err != nil {
			return nil, err
		}
		defer syscall.Flock(int(buildLock.Fd()), syscall.LOCK_UN)
		if v, err := load(); err == nil {
			return v, nil
		}
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if m.remote != nil {
		m.remote.streamTotal.Store(totalComp)
		m.remote.streamDone.Store(0)
		defer func() {
			m.remote.streamTotal.Store(0)
			m.remote.streamDone.Store(0)
		}()
	}

	datTmp, err := os.CreateTemp(dir, "data-*.tmp")
	if err != nil {
		return nil, err
	}
	datTmpPath := datTmp.Name()
	cleanupDat := true
	defer func() {
		if cleanupDat {
			datTmp.Close()
			os.Remove(datTmpPath)
		}
	}()

	var readers []io.Reader
	var closers []io.Closer
	defer func() {
		for _, c := range closers {
			c.Close()
		}
	}()
	for _, c := range m.otaChunks {
		rc, err := m.openRawMemberStream(c.name)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", c.name, err)
		}
		closers = append(closers, rc)
		var r io.Reader = rc
		if m.remote != nil {
			r = &countingReader{Reader: rc, n: &m.remote.streamDone}
		}
		readers = append(readers, &pbzxReader{r: r})
	}

	records, err := extractYAA1(io.MultiReader(readers...), datTmp)
	if err != nil {
		return nil, fmt.Errorf("extract OTA payload: %w", err)
	}
	if err := datTmp.Close(); err != nil {
		return nil, err
	}

	if temp {
		f, err := os.Open(datTmpPath)
		if err != nil {
			return nil, err
		}
		os.Remove(datTmpPath)
		cleanupDat = false
		os.Remove(dir)
		m.otaVol = buildOTAVolume(f, nil, records)
		return m.otaVol, nil
	}

	if err := os.Rename(datTmpPath, datPath); err != nil {
		return nil, err
	}
	cleanupDat = false
	idxBytes, err := marshalOTAIndex(records)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(dir, "index-*.tmp", idxPath, idxBytes); err != nil {
		return nil, err
	}
	return load()
}

// extractYAA1 reads a concatenated YAA1 stream, writing regular file DAT blobs into datOut and
// returning the parsed records.
func extractYAA1(r io.Reader, datOut *os.File) ([]otaRecord, error) {
	br := bufio.NewReaderSize(r, 256<<10)
	bw := bufio.NewWriterSize(datOut, 256<<10)
	var records []otaRecord
	var dataPos int64
	for {
		e, err := readAAHeaderStream(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		// Skip any blobs before DAT (e.g. XAT).
		if e.datOff > 0 {
			if _, err := io.CopyN(io.Discard, br, e.datOff); err != nil {
				return nil, err
			}
		}
		var rec otaRecord
		rec.path = strings.TrimPrefix(path.Clean("/"+e.path), "/")
		if e.path == "" || e.path == "." || e.path == "/" {
			rec.path = ""
		}
		rec.mode, rec.uid, rec.gid, rec.flags = e.mode, e.uid, e.gid, e.flags
		rec.mtime, rec.ctime, rec.btime = e.mtime, e.ctime, e.btime
		dat := io.Discard
		switch e.typ {
		case 'D':
			rec.kind = Directory
		case 'L':
			rec.kind = Symlink
			rec.target = e.link
		case 'F':
			rec.kind = Regular
			rec.dataOff = dataPos
			rec.size = e.datSize
			dat = bw
			dataPos += e.datSize
		}
		if rec.kind != 0 {
			records = append(records, rec)
		}
		if e.datSize > 0 {
			if _, err := io.CopyN(dat, br, e.datSize); err != nil {
				return nil, err
			}
		}
		// Skip any trailing blobs after DAT.
		if rem := e.blobTotal - (e.datOff + e.datSize); rem > 0 {
			if _, err := io.CopyN(io.Discard, br, rem); err != nil {
				return nil, err
			}
		}
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	return records, nil
}

// An index record is kind (1), mode, uid, gid, flags (4 each), mtime, ctime, btime, dataOff, size
// (8 each), then a 2-byte length and bytes for each of path and symlink target; all little-endian.
const otaIndexMinRecordBytes = 1 + 4*4 + 5*8 + 2 + 2

func marshalOTAIndex(records []otaRecord) ([]byte, error) {
	le := binary.LittleEndian
	buf := le.AppendUint32([]byte(otaIndexMagic), uint32(len(records)))
	for _, r := range records {
		if len(r.path) > math.MaxUint16 || len(r.target) > math.MaxUint16 {
			return nil, fmt.Errorf("OTA index path or symlink target exceeds 65535 bytes: %q", r.path)
		}
		buf = append(buf, byte(r.kind))
		for _, v := range [...]uint32{r.mode, r.uid, r.gid, r.flags} {
			buf = le.AppendUint32(buf, v)
		}
		for _, v := range [...]int64{r.mtime, r.ctime, r.btime, r.dataOff, r.size} {
			buf = le.AppendUint64(buf, uint64(v))
		}
		buf = append(le.AppendUint16(buf, uint16(len(r.path))), r.path...)
		buf = append(le.AppendUint16(buf, uint16(len(r.target))), r.target...)
	}
	return buf, nil
}

func loadOTAVolume(idxPath, datPath string, lockFile *os.File) (*otaVolume, error) {
	raw, err := os.ReadFile(idxPath)
	if err != nil {
		return nil, err
	}
	if len(raw) < 12 || string(raw[:8]) != otaIndexMagic {
		return nil, errors.New("bad OTA index magic")
	}
	le := binary.LittleEndian
	count := int(le.Uint32(raw[8:12]))
	if count < 0 || count > (len(raw)-12)/otaIndexMinRecordBytes {
		return nil, errors.New("corrupt OTA index count")
	}
	errShort := errors.New("truncated OTA index")
	b := raw[12:]
	str := func() (string, bool) {
		if len(b) < 2 {
			return "", false
		}
		n := int(le.Uint16(b))
		if len(b) < 2+n {
			return "", false
		}
		s := string(b[2 : 2+n])
		b = b[2+n:]
		return s, true
	}
	records := make([]otaRecord, 0, count)
	for range count {
		if len(b) < otaIndexMinRecordBytes-4 {
			return nil, errShort
		}
		rec := otaRecord{
			kind:    Kind(b[0]),
			mode:    le.Uint32(b[1:]),
			uid:     le.Uint32(b[5:]),
			gid:     le.Uint32(b[9:]),
			flags:   le.Uint32(b[13:]),
			mtime:   int64(le.Uint64(b[17:])),
			ctime:   int64(le.Uint64(b[25:])),
			btime:   int64(le.Uint64(b[33:])),
			dataOff: int64(le.Uint64(b[41:])),
			size:    int64(le.Uint64(b[49:])),
		}
		b = b[57:]
		var ok1, ok2 bool
		rec.path, ok1 = str()
		rec.target, ok2 = str()
		if !ok1 || !ok2 {
			return nil, errShort
		}
		records = append(records, rec)
	}
	f, err := os.Open(datPath)
	if err != nil {
		return nil, err
	}
	return buildOTAVolume(f, lockFile, records), nil
}

func buildOTAVolume(data, lockFile *os.File, records []otaRecord) *otaVolume {
	v := &otaVolume{
		lockFile: lockFile,
		data:     data,
		entries:  make(map[string]otaRecord, len(records)+1),
		children: make(map[string][]string),
	}
	v.entries[""] = otaRecord{path: "", kind: Directory, mode: 0o755}
	for _, r := range records {
		v.entries[r.path] = r
	}
	// Link each path into its parent; once a path is linked, so are all its ancestors.
	linked := make(map[string]bool, len(v.entries))
	for p := range v.entries {
		for cur := p; cur != "" && !linked[cur]; {
			linked[cur] = true
			parent := path.Dir(cur)
			if parent == "." {
				parent = ""
			}
			v.children[parent] = append(v.children[parent], path.Base(cur))
			if _, ok := v.entries[parent]; !ok {
				v.entries[parent] = otaRecord{path: parent, kind: Directory, mode: 0o755}
			}
			cur = parent
		}
	}
	for parent := range v.children {
		slices.Sort(v.children[parent])
	}
	return v
}
