package rangefs

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/KishanBagaria/go-apfs/pkg/disk/dmg"
	"github.com/KishanBagaria/go-apfs/pkg/disk/gpt"
	"github.com/KishanBagaria/go-apfs/types"
)

// Volumes of a restore image.
const (
	FileSystem = "fs"  // the system volume
	SystemOS   = "sys" // the SystemOS cryptex
	AppOS      = "app" // the App cryptex (Safari and what goes with it)
)

// ErrNoCryptex is in the error of a cryptex's read on a restore image that has no such cryptex:
// every release before macOS 13 and iOS 16, which keep everything in the system volume.
var ErrNoCryptex = errors.New("cryptex not found")

// Image is a remote or local restore image (IPSW or MobileAsset OTA) whose volumes are opened on first use.
type Image struct {
	remote         *rangeReader // nil for a local file
	source         io.ReaderAt
	file           *os.File // local restore image, closed by Close
	cacheDir       string
	archive        *zip.Reader // non-nil for ZIP IPSWs and ZIP OTAs
	aa             *aaArchive  // non-nil for AEA/AA01 OTAs
	manifestPrefix string      // "" for IPSW, "AssetData/boot/" for OTA
	manifest       *buildManifest
	device         string
	offline        bool
	identities     []buildIdentity // cached device-filtered identities
	streaming      bool            // see AllowStreaming
	volumeMu       sync.Mutex      // serialize first opens shared by filesystem and disk access
	volumes        map[string]*apfsVolume
	otaChunks      []otaChunk // payloadv2 chunks in order; empty for an IPSW
	otaVol         *otaVolume
	opened         []*os.File // inflated members, closed by Close
	decodedMu      sync.Mutex
	decoded        map[string]*decodedFile // by disk image and inode; nil unless KeepDecoded
	decodedDir     string                  // where they are kept
}

// Open reads the archive directory and build manifest of the restore image at location, which may
// be an HTTP(S) URL or a local file path (optionally prefixed with file://). device is the
// BuildManifest product type or device class used to choose disk images; cacheDir, when not
// empty, keeps what was downloaded or inflated between runs.
func Open(location, cacheDir, device string) (*Image, error) {
	return openImage(location, cacheDir, device, false)
}

// OpenOffline opens a local restore image or a previously cached remote image without making any
// network requests. Any remote metadata, range, or AEA key absent from cacheDir fails with
// ErrOfflineMiss.
func OpenOffline(location, cacheDir, device string) (*Image, error) {
	return openImage(location, cacheDir, device, true)
}

func openImage(location, cacheDir, device string, offline bool) (*Image, error) {
	if !IsRemote(location) {
		return OpenFile(strings.TrimPrefix(location, "file://"), cacheDir, device)
	}
	remote, err := newRangeReaderMode(location, cacheDir, offline)
	if err != nil {
		return nil, err
	}
	m, err := openArchive(remote, remote.size, cacheDir, offline)
	if err != nil {
		remote.Close()
		return nil, err
	}
	m.remote, m.source, m.device, m.offline = remote, remote, device, offline
	return m, nil
}

// IsRemote reports whether Open fetches location over HTTP(S), rather than reading a local file.
func IsRemote(location string) bool {
	return strings.HasPrefix(location, "https://") || strings.HasPrefix(location, "http://")
}

// OpenFile opens a local restore image (.ipsw, .aea or .zip OTA) from disk. Deflate-compressed
// disk image members and OTA payloads are inflated on demand without needing AllowStreaming, as
// nothing is downloaded for them.
func OpenFile(path, cacheDir, device string) (*Image, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.IsDir() {
		f.Close()
		return nil, fmt.Errorf("%s is a directory", path)
	}
	m, err := openArchive(f, st.Size(), cacheDir, false)
	if err != nil {
		f.Close()
		return nil, err
	}
	m.source, m.file, m.device, m.streaming = f, f, device, true
	return m, nil
}

// openArchive reads a restore image's archive directory (ZIP, or AEA1 wrapping AA01/ZIP) and
// build manifest, returning an Image with the archive fields set.
func openArchive(source io.ReaderAt, size int64, cacheDir string, offline bool) (*Image, error) {
	source, size, err := unwrapAEA(source, size, cacheDir, offline)
	if err != nil {
		return nil, err
	}
	m := &Image{cacheDir: cacheDir, volumes: map[string]*apfsVolume{}}
	magic := make([]byte, 4)
	if size >= 4 {
		if err := readExactAt(source, magic, 0); err != nil {
			return nil, err
		}
	}
	if string(magic) == aaMagic01 || string(magic) == aaMagicY1 {
		if m.aa, err = openAAArchive(source, size); err != nil {
			return nil, err
		}
	} else if m.archive, err = zip.NewReader(source, size); err != nil {
		return nil, err
	}
	if m.manifest, m.manifestPrefix, err = m.parseBuildManifest(); err != nil {
		return nil, err
	}
	m.otaChunks = m.otaPayloadChunks()
	return m, nil
}

// unwrapAEA returns the decrypted plaintext of source when it is an AEA1 archive, and source
// itself otherwise.
func unwrapAEA(source io.ReaderAt, size int64, cacheDir string, offline bool) (io.ReaderAt, int64, error) {
	magic := make([]byte, 4)
	if size < 4 {
		return source, size, nil
	}
	if err := readExactAt(source, magic, 0); err != nil {
		return nil, 0, err
	}
	if string(magic) != aeaMagic {
		return source, size, nil
	}
	metadata, err := readAEAMetadata(source, size)
	if err != nil {
		return nil, 0, err
	}
	key, err := resolveAEAKeyMode(metadata, cacheDir, offline)
	if err != nil {
		return nil, 0, fmt.Errorf("resolve AEA key: %w", err)
	}
	reader, err := openAEA(source, size, key)
	if err != nil {
		return nil, 0, err
	}
	return reader, reader.Size(), nil
}

// FreeMemory lets go of what is kept in memory of the image only so as not to decode it again: up to some
// 500 MB after a run has started its daemons, when little more of the image is read.
func (m *Image) FreeMemory() {
	m.volumeMu.Lock()
	var aeas []*aeaReader
	for _, v := range m.volumes {
		if v.aea != nil {
			aeas = append(aeas, v.aea)
		}
	}
	m.volumeMu.Unlock()
	for _, aea := range aeas {
		aea.mu.Lock() // which one that is fetching holds, for as long as that takes
		aea.cache.Purge()
		aea.spare, aea.dataBuf = nil, nil
		aea.mu.Unlock()
	}
}

// Close releases any local image file, disk cache file, and inflated member files opened for this image.
func (m *Image) Close() error {
	var errs []error
	if m.otaVol != nil {
		errs = append(errs, m.otaVol.Close())
		m.otaVol = nil
	}
	for _, f := range m.opened {
		errs = append(errs, f.Close())
	}
	m.opened = nil
	if m.file != nil {
		errs = append(errs, m.file.Close())
		m.file = nil
	}
	errs = append(errs, m.closeDecoded())
	if m.remote != nil {
		errs = append(errs, m.remote.Close())
	}
	return errors.Join(errs...)
}

// Version is the product version in the build manifest, e.g. "15.6.1".
func (m *Image) Version() string { return m.manifest.ProductVersion }

// Build is the product build version in the build manifest, e.g. "24G90".
func (m *Image) Build() string { return m.manifest.ProductBuildVersion }

// Device is the BuildManifest product type or device class used to pick disk images.
func (m *Image) Device() string { return m.device }

// Board is the device class of the build identity Device picks, as the system reports it in
// hw.model: "D321AP" for an iPhone11,2. Empty when the manifest names none.
func (m *Image) Board() string {
	identities, err := m.deviceIdentities()
	if err != nil {
		return ""
	}
	for _, identity := range identities {
		if class := identity.Info.DeviceClass; class != "" {
			return strings.ToUpper(class)
		}
	}
	return ""
}

// DeviceTree is the device tree the restore image has for Device, as the boot loader is given
// it: flattened, with the values the boot loader fills in still to be filled. The error is
// ErrEncrypted's for a tree only the device can decrypt.
func (m *Image) DeviceTree() ([]byte, error) {
	return m.firmware("DeviceTree", "device tree", maxDeviceTreeSize)
}

// TXM is the Trusted Execution Monitor Device boots with, where its kernel has one.
func (m *Image) TXM() ([]byte, error) {
	return m.firmware("Ap,TrustedExecutionMonitor", "trusted execution monitor", maxTXMSize)
}

// SPTM is the Secure Page Table Monitor Device boots with, where its kernel has one.
func (m *Image) SPTM() ([]byte, error) {
	return m.firmware("Ap,SecurePageTableMonitor", "secure page table monitor", maxTXMSize)
}

const maxTXMSize = 16 << 20

// ChipBoard is the chip and board the restore image's manifest names for Device: what the boot loader
// puts in the device tree's /chosen as chip-id and board-id (on a Mac15,9, 0x6031 and 0x46, as its
// manifest has). Zero for each is a manifest that names none, or several.
func (m *Image) ChipBoard() (chip, board uint32, err error) {
	identities, err := m.deviceIdentities()
	if err != nil {
		return 0, 0, err
	}
	var chips, boards []string
	for _, identity := range identities {
		if strings.Contains(identity.Info.Variant, "Recovery") || strings.Contains(identity.Info.Variant, "Research") {
			continue
		}
		chips, boards = append(chips, identity.ApChipID), append(boards, identity.ApBoardID)
	}
	one := func(values []string) uint32 {
		slices.Sort(values)
		if values = slices.Compact(values); len(values) != 1 {
			return 0
		}
		n, err := strconv.ParseUint(values[0], 0, 32)
		if err != nil {
			return 0
		}
		return uint32(n)
	}
	return one(chips), one(boards), nil
}

// KernelCache is the kernel the restore image has for Device, with the extensions it starts
// with, unpacked. The error is ErrEncrypted's for one only the device can decrypt.
func (m *Image) KernelCache() ([]byte, error) {
	return m.firmware("KernelCache", "kernelcache", maxKernelCacheSize)
}

const maxKernelCacheSize = 256 << 20

// KernelReading is what read makes of the kernelcache, under a name for what that is. Unpacking
// a kernelcache takes a second or so, so where there is a cache directory the reading is kept
// there, for this kernelcache (the release's build, and its file in the restore image by name, size and checksum) and
// this name, and a later run is given it without the kernelcache being read at all. A name
// says how the reading is made as well as what it is of: one made another way has another name.
func (m *Image) KernelReading(name string, read func(kernelcache []byte) ([]byte, error)) ([]byte, error) {
	memberName, memberSize, memberTag, err := m.firmwareInfo("KernelCache", "kernelcache")
	if err != nil {
		return nil, err
	}
	kept := ""
	if m.cacheDir != "" {
		kept = urlCachePath(m.cacheDir, "kept-", fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%08x", name, m.Build(), memberName, memberSize, memberTag), "")
		// A reading is kept with its checksum before it: a file that is cut short or is not
		// what was written is no reading, and the kernelcache is read again.
		if file, err := os.ReadFile(kept); err == nil && len(file) >= sha256.Size {
			if reading := file[sha256.Size:]; sha256.Sum256(reading) == [sha256.Size]byte(file[:sha256.Size]) {
				return reading, nil
			}
		}
	}
	kernelcache, err := m.KernelCache()
	if err != nil {
		return nil, err
	}
	reading, err := read(kernelcache)
	if err == nil && kept != "" {
		if err := os.MkdirAll(m.cacheDir, 0o755); err == nil {
			sum := sha256.Sum256(reading)
			_ = writeFileAtomic(m.cacheDir, "kept-*.tmp", kept, append(sum[:], reading...)) // kept if it can be: the reading is good either way
		}
	}
	return reading, err
}

// firmware is the payload of the file the restore image's manifest has for Device under a key.
func (m *Image) firmware(key, what string, max int) ([]byte, error) {
	name, err := m.firmwarePath(key, what)
	if err != nil {
		return nil, err
	}
	raw, err := m.readArchiveMember(name, int64(max))
	if err != nil {
		return nil, err
	}
	data, err := im4pPayloadData(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return data, nil
}

// firmwarePath is the archive member path the manifest names for Device under key.
func (m *Image) firmwarePath(key, what string) (string, error) {
	identities, err := m.deviceIdentities()
	if err != nil {
		return "", err
	}
	var name string
	for _, identity := range identities {
		p := identity.Manifest[key].Info.Path
		// A restore image has a kernel and the rest for more than one way of installing: what a
		// device is recovered with, and from iOS 16 or so a variant for security research
		// ("Research Customer Erase Install"), whose kernel is another. A device as sold runs
		// neither.
		if strings.Contains(identity.Info.Variant, "Recovery") || strings.Contains(identity.Info.Variant, "Research") || p == "" {
			continue
		}
		if name != "" && name != p {
			return "", fmt.Errorf("several %ss for %s (%s, %s)", what, m.device, name, p)
		}
		name = p
	}
	if name == "" {
		return "", fmt.Errorf("the restore image names no %s for %s", what, m.device)
	}
	return m.manifestPrefix + name, nil
}

func (m *Image) firmwareInfo(key, what string) (name string, size uint64, tag uint32, err error) {
	name, err = m.firmwarePath(key, what)
	if err != nil {
		return "", 0, 0, err
	}
	if m.aa != nil {
		f, err := m.aa.member(name)
		if err != nil {
			return "", 0, 0, err
		}
		return name, uint64(f.size), uint32(f.dataOff), nil
	}
	f, err := m.zipMember(name)
	if err != nil {
		return "", 0, 0, err
	}
	return name, f.UncompressedSize64, f.CRC32, nil
}

// members yields each archive member's name and stored (compressed) size, in archive order.
func (m *Image) members() iter.Seq2[string, int64] {
	return func(yield func(string, int64) bool) {
		if m.aa != nil {
			for _, f := range m.aa.files {
				if !yield(f.name, f.size) {
					return
				}
			}
			return
		}
		if m.archive != nil {
			for _, f := range m.archive.File {
				if !yield(f.Name, int64(f.CompressedSize64)) {
					return
				}
			}
		}
	}
}

// zipMember finds a ZIP member by name.
func (m *Image) zipMember(name string) (*zip.File, error) {
	if m.archive != nil {
		for _, f := range m.archive.File {
			if f.Name == name {
				return f, nil
			}
		}
	}
	return nil, fmt.Errorf("no archive member %s", name)
}

func (m *Image) readArchiveMember(name string, max int64) ([]byte, error) {
	if m.aa != nil {
		return m.aa.readFile(name, max)
	}
	f, err := m.zipMember(name)
	if err != nil {
		return nil, err
	}
	return readMember(f, int(max))
}

func (m *Image) openRawMemberStream(name string) (io.ReadCloser, error) {
	if m.aa != nil {
		f, err := m.aa.member(name)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(io.NewSectionReader(m.aa.source, f.dataOff, f.size)), nil
	}
	f, err := m.zipMember(name)
	if err != nil {
		return nil, err
	}
	return f.Open()
}

// Stats reports the range requests made so far and the bytes they returned.
func (m *Image) Stats() (requests, bytes int64) {
	if m.remote == nil {
		return 0, 0
	}
	return m.remote.requests.Load(), m.remote.bytes.Load()
}

// StreamProgress reports bytes downloaded and total compressed bytes while a deflate-compressed
// ZIP member is being streamed; total is 0 when no member is streaming.
func (m *Image) StreamProgress() (done, total int64) {
	if m.remote == nil {
		return 0, 0
	}
	total = m.remote.streamTotal.Load()
	if total <= 0 {
		return 0, 0
	}
	return min(m.remote.streamDone.Load(), total), total
}

// image opens a disk image member as an APFS container, through AEA, UDIF and GPT as needed.
func (m *Image) image(name string) (*apfsVolume, error) {
	if m.archive == nil {
		return nil, errors.New("not a ZIP restore image")
	}
	member, err := m.zipMember(name)
	if err != nil {
		return nil, err
	}
	source, size, err := m.openMember(member)
	if err != nil {
		return nil, err
	}
	if source, size, err = unwrapAEA(source, size, m.cacheDir, m.offline); err != nil {
		return nil, err
	}
	aea, _ := source.(*aeaReader)
	disk := io.NewSectionReader(source, 0, size)
	var diskErr error
	if size >= 512 {
		footer := make([]byte, 4)
		if _, err := source.ReadAt(footer, size-512); err != nil {
			return nil, err
		}
		if string(footer) == "koly" {
			image, err := dmg.NewDMG(io.NewSectionReader(source, 0, size))
			if err != nil {
				return nil, err
			}
			if err := image.Load(); err != nil {
				return nil, err
			}
			disk, diskErr = udifDisk(image)
			source, size = image, int64(image.GetSize())
		}
	}
	if source, size, err = apfsPartition(source, size); err != nil {
		return nil, err
	}
	v, err := openVolume(source, size)
	if err != nil {
		return nil, err
	}
	v.disk, v.diskErr, v.member, v.aea = disk, diskErr, name, aea
	return v, nil
}

// apfsPartition narrows a GPT image to its APFS partition; a bare container is returned unchanged.
func apfsPartition(source io.ReaderAt, size int64) (io.ReaderAt, int64, error) {
	at, size, err := APFSPartition(source, size)
	if err != nil {
		return nil, 0, err
	}
	return io.NewSectionReader(source, at, size), size, nil
}

// APFSPartition is where in a disk of size bytes its APFS container is, and how large: its APFS
// partition in a GPT disk, or the whole of one that has no partition table.
func APFSPartition(source io.ReaderAt, size int64) (at, length int64, err error) {
	var header gpt.Header
	if err := binary.Read(io.NewSectionReader(source, gpt.SectorSize, gpt.SectorSize), binary.LittleEndian, &header); err != nil {
		return 0, 0, err
	}
	if string(header.Signature[:]) != gpt.Signature {
		return 0, size, nil
	}
	sectors := uint64(size / gpt.SectorSize)
	if header.EntriesStart > sectors || header.EntriesCount > 4096 || header.EntriesSize < 128 || header.EntriesSize > 4096 ||
		uint64(header.EntriesCount)*uint64(header.EntriesSize) > uint64(size)-header.EntriesStart*gpt.SectorSize {
		return 0, 0, errors.New("unsupported GPT table")
	}
	table := make([]byte, header.EntriesCount*header.EntriesSize)
	if _, err := source.ReadAt(table, int64(header.EntriesStart*gpt.SectorSize)); err != nil {
		return 0, 0, err
	}
	for ; len(table) > 0; table = table[header.EntriesSize:] {
		var partition gpt.Partition
		if err := binary.Read(bytes.NewReader(table), binary.LittleEndian, &partition); err != nil {
			return 0, 0, err
		}
		if partition.Type.String() != gpt.Apple_APFS {
			continue
		}
		if partition.StartingLBA > partition.EndingLBA || partition.EndingLBA >= sectors {
			return 0, 0, errors.New("invalid APFS GPT partition")
		}
		return int64(partition.StartingLBA * gpt.SectorSize), int64((partition.EndingLBA - partition.StartingLBA + 1) * gpt.SectorSize), nil
	}
	return 0, 0, errors.New("no APFS partition in GPT")
}

// deviceIdentities is the build manifest's identities for Device, read once.
func (m *Image) deviceIdentities() ([]buildIdentity, error) {
	if m.identities == nil {
		var files []*zip.File
		if m.archive != nil {
			files = m.archive.File
		}
		ids, err := m.manifest.forDevice(m.device, files)
		if err != nil {
			return nil, err
		}
		m.identities = ids
	}
	return m.identities, nil
}

func (m *Image) volume(kind string) (*apfsVolume, error) {
	m.volumeMu.Lock()
	defer m.volumeMu.Unlock()
	if v, ok := m.volumes[kind]; ok {
		return v, nil
	}
	identities, err := m.deviceIdentities()
	if err != nil {
		return nil, err
	}
	var name string
	switch kind {
	case FileSystem:
		name, err = fileSystemDmg(identities)
	case SystemOS:
		name, err = cryptexDmg(identities, "Cryptex1,SystemOS")
	case AppOS:
		name, err = cryptexDmg(identities, "Cryptex1,AppOS")
	default:
		err = fmt.Errorf("unknown volume %q", kind)
	}
	if err != nil {
		return nil, err
	}
	v, err := m.image(name)
	if err != nil {
		return nil, fmt.Errorf("%s volume %s: %w", kind, name, err)
	}
	m.volumes[kind] = v
	return v, nil
}

// Kind is what a path in a volume names.
type Kind int

const (
	Missing   Kind = iota // nothing, or something that is not a file, directory or symlink
	Regular               // a regular file
	Directory             // a directory
	Symlink               // a symbolic link, not followed
)

// Entry describes a path in a volume. File is set for regular files only.
type Entry struct {
	// APFS object numbers are shared by hard links and local to a volume.
	// Archive entries without an APFS record leave these fields zero.
	Volume   string
	ObjectID uint64
	Links    uint32 // number of names of a non-directory APFS inode
	Kind     Kind
	Target   string
	File     *File
	// Mode is its permission bits, with the sticky and set-id bits, and UID and GID its owner, as
	// its inode has them.
	Mode     uint32
	UID, GID uint32
	// Flags is the flags its inode carries beside its mode (st_flags), and Times when it was
	// last read, last written, last changed and made, in nanoseconds since 1970.
	Flags uint32
	Times [4]int64
}

// File is a regular file inside a volume.
type File struct {
	reader io.ReaderAt
	size   int64
	name   string
}

// Stat looks a path up without following a final symlink. An error means the volume could not be
// opened or read; a path that does not exist is Missing.
func (m *Image) Stat(vol, path string) (Entry, error) {
	fail := func(err error) (Entry, error) { return Entry{}, fmt.Errorf("%s:%s: %w", vol, path, err) }
	if m.isOTA() {
		v, err := m.otaVolumeFor(vol)
		if err != nil {
			return fail(err)
		}
		return v.stat(vol, path), nil
	}
	v, err := m.volume(vol)
	if err != nil {
		return fail(err)
	}
	entry, err := v.lookup(path)
	if err != nil {
		return fail(err)
	}
	out := Entry{Kind: Missing}
	switch entry.Type {
	case uint16(types.DT_DIR):
		out.Kind = Directory
	case uint16(types.DT_LNK):
		out.Kind = Symlink
		if out.Target, err = v.Readlink(entry.ID); err != nil {
			return fail(err)
		}
	case uint16(types.DT_REG):
		f, err := v.OpenFileID(entry.ID)
		if err != nil {
			return fail(err)
		}
		out.Kind, out.File = Regular, &File{reader: f, size: f.Size, name: vol + ":" + path}
		out.Mode, out.UID, out.GID = uint32(f.Mode.Perm()), f.UID, f.GID
		for _, bit := range []struct {
			named fs.FileMode
			bit   uint32
		}{{fs.ModeSticky, 0o1000}, {fs.ModeSetgid, 0o2000}, {fs.ModeSetuid, 0o4000}} {
			if f.Mode&bit.named != 0 {
				out.Mode |= bit.bit
			}
		}
	default:
		return out, nil
	}
	info, links, err := v.statID(entry.ID)
	if err != nil {
		return fail(err)
	}
	out.Volume, out.ObjectID, out.Links = vol, entry.ID, links
	out.Mode, out.UID, out.GID = uint32(info.RawMode)&0o7777, info.UID, info.GID
	out.Flags, out.Times = info.Flags, [4]int64{info.Accessed, info.Modified, info.Changed, info.Created}
	if f := out.File; f != nil && info.Flags&flagCompressed != 0 {
		f.reader = m.decodedOf(v.member, entry.ID, f.size, f.reader)
	}
	return out, nil
}

// Open returns the regular file at path, or nil when there is none.
func (m *Image) Open(vol, path string) (*File, error) {
	entry, err := m.Stat(vol, path)
	return entry.File, err
}

// ErrNoXattrs says the extended attributes of an image's files are not read: an OTA's.
var ErrNoXattrs = errors.New("the extended attributes of an OTA's files are not read")

// Xattr is the value of the extended attribute name of what path is in vol, and whether it has
// one; nothing there has none. Of an OTA it is ErrNoXattrs.
func (m *Image) Xattr(vol, path, name string) ([]byte, bool, error) {
	if m.isOTA() {
		return nil, false, ErrNoXattrs
	}
	v, err := m.volume(vol)
	if err != nil {
		return nil, false, fmt.Errorf("%s:%s: %w", vol, path, err)
	}
	entry, err := v.lookup(path)
	if err != nil || entry.ID == 0 {
		return nil, false, err
	}
	return v.Xattr(entry.ID, name)
}

// ReadDir returns the sorted entry names of a directory in vol, or nil when path is not a directory.
func (m *Image) ReadDir(vol, path string) ([]string, error) {
	if m.isOTA() {
		v, err := m.otaVolumeFor(vol)
		if err != nil {
			return nil, fmt.Errorf("%s:%s: %w", vol, path, err)
		}
		return v.readDir(path), nil
	}
	v, err := m.volume(vol)
	if err != nil {
		return nil, fmt.Errorf("%s:%s: %w", vol, path, err)
	}
	entry, err := v.lookup(path)
	if err != nil {
		return nil, fmt.Errorf("%s:%s: %w", vol, path, err)
	}
	if entry.Type != uint16(types.DT_DIR) {
		return nil, nil
	}
	children, err := v.ReadDirID(entry.ID)
	if err != nil {
		return nil, fmt.Errorf("%s:%s: %w", vol, path, err)
	}
	names := make([]string, 0, len(children))
	for _, child := range children {
		names = append(names, child.Name)
	}
	return names, nil
}

// Size is the file's length in bytes.
func (f *File) Size() int64 { return f.size }

// ReadAt implements io.ReaderAt.
func (f *File) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("%s: read out of bounds", f.name)
	}
	if off >= f.size {
		return 0, io.EOF
	}
	short := int64(len(p)) > f.size-off
	if short {
		p = p[:f.size-off]
	}
	if n, err := f.reader.ReadAt(p, off); err != nil && !errors.Is(err, io.EOF) {
		return n, fmt.Errorf("%s: %w", f.name, err)
	}
	if short {
		return len(p), io.EOF
	}
	return len(p), nil
}

// Pread returns up to n bytes at off; fewer only at the end of the file.
func (f *File) Pread(off, n int64) ([]byte, error) {
	n = max(0, min(n, f.size-off))
	out := make([]byte, n)
	if n == 0 {
		return out, nil
	}
	if _, err := f.ReadAt(out, off); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return out, nil
}

// ReadAll returns the whole file.
func (f *File) ReadAll() ([]byte, error) { return f.Pread(0, f.size) }

// TrustCaches are the lists the restore image has for Device of the code its kernel takes on
// trust (the hashes of the code directories of the programs and libraries of the release), each
// under the manifest's key for it. A list only the device can decrypt is left out.
func (m *Image) TrustCaches() (map[string][]byte, error) {
	identities, err := m.deviceIdentities()
	if err != nil {
		return nil, err
	}
	caches := map[string][]byte{}
	for _, identity := range identities {
		if strings.Contains(identity.Info.Variant, "Recovery") || strings.Contains(identity.Info.Variant, "Research") {
			continue
		}
		for key, entry := range identity.Manifest {
			if !strings.HasSuffix(key, "TrustCache") || entry.Info.Path == "" || caches[key] != nil {
				continue
			}
			raw, err := m.readArchiveMember(m.manifestPrefix+entry.Info.Path, maxTrustCacheSize)
			if err != nil {
				return nil, err
			}
			data, err := im4pPayloadData(raw)
			if errors.Is(err, ErrEncrypted) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", entry.Info.Path, err)
			}
			caches[key] = data
		}
	}
	return caches, nil
}

const maxTrustCacheSize = 16 << 20
