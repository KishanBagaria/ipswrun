package rangefs

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
	pbzxMagic     = "pbzx"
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

func (v *otaVolume) stat(vol, p string) Entry {
	key := strings.TrimPrefix(path.Clean("/"+p), "/")
	rec, ok := v.entries[key]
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
	key := strings.TrimPrefix(path.Clean("/"+p), "/")
	rec, ok := v.entries[key]
	if !ok || rec.kind != Directory {
		return nil
	}
	return v.children[key]
}

// pbzxReader streams the decompressed bytes of one pbzx chunk file.
type pbzxReader struct {
	r       io.Reader
	started bool
	cur     *bytes.Reader
}

func newPBZXReader(r io.Reader) *pbzxReader {
	return &pbzxReader{r: r}
}

func (p *pbzxReader) Read(dst []byte) (int, error) {
	for {
		if p.cur != nil && p.cur.Len() > 0 {
			return p.cur.Read(dst)
		}
		if err := p.nextChunk(); err != nil {
			return 0, err
		}
	}
}

func (p *pbzxReader) nextChunk() error {
	if !p.started {
		var hdr [12]byte
		if _, err := io.ReadFull(p.r, hdr[:]); err != nil {
			return err
		}
		if string(hdr[:4]) != pbzxMagic {
			return fmt.Errorf("expected pbzx magic, got %q", hdr[:4])
		}
		p.started = true
	}
	var ch [16]byte
	if _, err := io.ReadFull(p.r, ch[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return io.EOF
		}
		return err
	}
	uncompSize := binary.BigEndian.Uint64(ch[0:8])
	compSize := binary.BigEndian.Uint64(ch[8:16])
	if compSize == 0 {
		return io.EOF
	}
	if compSize > 256<<20 {
		return fmt.Errorf("pbzx chunk too large: %d bytes", compSize)
	}
	comp := make([]byte, compSize)
	if _, err := io.ReadFull(p.r, comp); err != nil {
		return err
	}
	var out []byte
	switch {
	case bytes.HasPrefix(comp, xzMagic):
		xr, err := xz.NewReader(bytes.NewReader(comp), 0)
		if err != nil {
			return fmt.Errorf("pbzx xz: %w", err)
		}
		out, err = io.ReadAll(xr)
		if err != nil {
			return fmt.Errorf("pbzx xz read: %w", err)
		}
	case len(comp) >= 4 && (string(comp[:4]) == "bvx2" || string(comp[:4]) == "bvxn" || string(comp[:4]) == "bvx-"):
		out = lzfse.DecodeBuffer(comp)
		if len(out) == 0 && len(comp) > 0 {
			return errors.New("pbzx lzfse decode failed")
		}
	case compSize <= uncompSize:
		// Uncompressed pbzx chunk (exact match or trailing chunk under the 8 MiB flag).
		out = comp
	default:
		return fmt.Errorf("pbzx: unsupported chunk (comp=%d > uncomp=%d)", compSize, uncompSize)
	}
	p.cur = bytes.NewReader(out)
	return nil
}

type progressReader struct {
	r      io.Reader
	onRead func(int64)
}

func (p *progressReader) Read(dst []byte) (int, error) {
	n, err := p.r.Read(dst)
	if n > 0 && p.onRead != nil {
		p.onRead(int64(n))
	}
	return n, err
}

// otaPayloadChunks returns the numerically sorted AssetData/payloadv2/payload.NNN member names
// and their sizes.
func (m *Image) otaPayloadChunks() ([]string, []int64) {
	type chunk struct {
		num  int
		name string
		size int64
	}
	var chunks []chunk
	add := func(name string, size int64) {
		sub := otaChunkRe.FindStringSubmatch(name)
		if sub == nil {
			return
		}
		n, err := strconv.Atoi(sub[1])
		if err != nil {
			return
		}
		chunks = append(chunks, chunk{n, name, size})
	}
	if m.aa != nil {
		for _, f := range m.aa.files {
			add(f.name, f.size)
		}
	} else if m.archive != nil {
		for _, f := range m.archive.File {
			add(f.Name, int64(f.CompressedSize64))
		}
	}
	slices.SortFunc(chunks, func(a, b chunk) int {
		return cmp.Or(cmp.Compare(a.num, b.num), strings.Compare(a.name, b.name))
	})
	names := make([]string, len(chunks))
	sizes := make([]int64, len(chunks))
	for i, c := range chunks {
		names[i], sizes[i] = c.name, c.size
	}
	return names, sizes
}

func (m *Image) isOTA() bool {
	names, _ := m.otaPayloadChunks()
	return len(names) > 0
}

func (m *Image) openOTAVolume() (*otaVolume, error) {
	if m.otaVol != nil {
		return m.otaVol, nil
	}
	names, sizes := m.otaPayloadChunks()
	if len(names) == 0 {
		return nil, errors.New("OTA has no payloadv2 chunks")
	}
	var totalComp int64
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00", m.Build(), m.Device())
	for i, name := range names {
		totalComp += sizes[i]
		fmt.Fprintf(h, "%s:%d\n", name, sizes[i])
	}
	tag := hex.EncodeToString(h.Sum(nil)[:8])

	dir := m.cacheDir
	temp := false
	var lockFile *os.File
	if dir == "" {
		var err error
		if dir, err = os.MkdirTemp("", "ipswrun-ota-*"); err != nil {
			return nil, err
		}
		temp = true
	} else {
		dir = filepath.Join(dir, "ota-"+tag)
		var err error
		if lockFile, err = lockInUse(dir); err != nil {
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

	if !temp {
		if v, err := loadOTAVolume(idxPath, datPath, lockFile); err == nil {
			keepLock = true
			m.otaVol = v
			return v, nil
		}
	}

	if !m.streaming {
		return nil, fmt.Errorf("OTA payload (%d bytes across %d chunks) %w", totalComp, len(names), ErrCompressedMember)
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
		if v, err := loadOTAVolume(idxPath, datPath, lockFile); err == nil {
			keepLock = true
			m.otaVol = v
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
	for _, name := range names {
		rc, err := m.openRawMemberStream(name)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", name, err)
		}
		closers = append(closers, rc)
		var r io.Reader = rc
		if m.remote != nil {
			r = &progressReader{r: rc, onRead: func(n int64) { m.remote.streamDone.Add(n) }}
		}
		readers = append(readers, newPBZXReader(r))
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
		v := buildOTAVolume(f, nil, records)
		m.otaVol = v
		return v, nil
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
	v, err := loadOTAVolume(idxPath, datPath, lockFile)
	if err != nil {
		return nil, err
	}
	keepLock = true
	m.otaVol = v
	return v, nil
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
		switch e.typ {
		case 'D':
			rec.kind = Directory
			if e.datSize > 0 {
				if _, err := io.CopyN(io.Discard, br, e.datSize); err != nil {
					return nil, err
				}
			}
			records = append(records, rec)
		case 'L':
			rec.kind = Symlink
			rec.target = e.link
			if e.datSize > 0 {
				if _, err := io.CopyN(io.Discard, br, e.datSize); err != nil {
					return nil, err
				}
			}
			records = append(records, rec)
		case 'F':
			rec.kind = Regular
			rec.dataOff = dataPos
			rec.size = e.datSize
			if e.datSize > 0 {
				if _, err := io.CopyN(bw, br, e.datSize); err != nil {
					return nil, err
				}
				dataPos += e.datSize
			}
			records = append(records, rec)
		default:
			if e.datSize > 0 {
				if _, err := io.CopyN(io.Discard, br, e.datSize); err != nil {
					return nil, err
				}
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

const otaIndexMinRecordBytes = 1 + 4*4 + 5*8 + 2 + 2

func marshalOTAIndex(records []otaRecord) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(otaIndexMagic)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(records)))
	for _, r := range records {
		if len(r.path) > math.MaxUint16 || len(r.target) > math.MaxUint16 {
			return nil, fmt.Errorf("OTA index path or symlink target exceeds 65535 bytes: %q", r.path)
		}
		buf.WriteByte(byte(r.kind))
		_ = binary.Write(&buf, binary.LittleEndian, r.mode)
		_ = binary.Write(&buf, binary.LittleEndian, r.uid)
		_ = binary.Write(&buf, binary.LittleEndian, r.gid)
		_ = binary.Write(&buf, binary.LittleEndian, r.flags)
		_ = binary.Write(&buf, binary.LittleEndian, r.mtime)
		_ = binary.Write(&buf, binary.LittleEndian, r.ctime)
		_ = binary.Write(&buf, binary.LittleEndian, r.btime)
		_ = binary.Write(&buf, binary.LittleEndian, r.dataOff)
		_ = binary.Write(&buf, binary.LittleEndian, r.size)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(r.path)))
		buf.WriteString(r.path)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(r.target)))
		buf.WriteString(r.target)
	}
	return buf.Bytes(), nil
}

func loadOTAVolume(idxPath, datPath string, lockFile *os.File) (*otaVolume, error) {
	raw, err := os.ReadFile(idxPath)
	if err != nil {
		return nil, err
	}
	if len(raw) < 12 || string(raw[:8]) != otaIndexMagic {
		return nil, errors.New("bad OTA index magic")
	}
	count := int(binary.LittleEndian.Uint32(raw[8:12]))
	if count < 0 || count > (len(raw)-12)/otaIndexMinRecordBytes {
		return nil, errors.New("corrupt OTA index count")
	}
	r := bytes.NewReader(raw[12:])
	records := make([]otaRecord, 0, count)
	for range count {
		var rec otaRecord
		var kind byte
		var plen, tlen uint16
		if err := binary.Read(r, binary.LittleEndian, &kind); err != nil {
			return nil, err
		}
		rec.kind = Kind(kind)
		if err := binary.Read(r, binary.LittleEndian, &rec.mode); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &rec.uid); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &rec.gid); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &rec.flags); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &rec.mtime); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &rec.ctime); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &rec.btime); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &rec.dataOff); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &rec.size); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &plen); err != nil {
			return nil, err
		}
		pb := make([]byte, plen)
		if _, err := io.ReadFull(r, pb); err != nil {
			return nil, err
		}
		rec.path = string(pb)
		if err := binary.Read(r, binary.LittleEndian, &tlen); err != nil {
			return nil, err
		}
		tb := make([]byte, tlen)
		if _, err := io.ReadFull(r, tb); err != nil {
			return nil, err
		}
		rec.target = string(tb)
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
	seenChild := make(map[string]map[string]bool)
	addChild := func(parent, name string) {
		if seenChild[parent] == nil {
			seenChild[parent] = map[string]bool{}
		}
		if !seenChild[parent][name] {
			seenChild[parent][name] = true
			v.children[parent] = append(v.children[parent], name)
		}
	}
	for p := range v.entries {
		if p == "" {
			continue
		}
		cur := p
		for cur != "" {
			parent := path.Dir(cur)
			if parent == "." {
				parent = ""
			}
			addChild(parent, path.Base(cur))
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
