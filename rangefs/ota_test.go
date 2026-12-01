package rangefs

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/blacktop/lzfse-cgo"
)

func buildAAEntry(magic string, typ byte, fields func(b *bytes.Buffer), blobs ...[]byte) []byte {
	var body bytes.Buffer
	body.WriteString("TYP1")
	body.WriteByte(typ)
	if fields != nil {
		fields(&body)
	}
	hlen := 6 + body.Len()
	var out bytes.Buffer
	out.WriteString(magic)
	_ = binary.Write(&out, binary.LittleEndian, uint16(hlen))
	out.Write(body.Bytes())
	for _, blob := range blobs {
		out.Write(blob)
	}
	return out.Bytes()
}

func aaStr(b *bytes.Buffer, key, val string) {
	b.WriteString(key)
	b.WriteByte('P')
	_ = binary.Write(b, binary.LittleEndian, uint16(len(val)))
	b.WriteString(val)
}

func aaBlob4(b *bytes.Buffer, key string, n int) {
	b.WriteString(key)
	b.WriteByte('B')
	_ = binary.Write(b, binary.LittleEndian, uint32(n))
}

func buildPBZXRaw(payload []byte) []byte {
	var out bytes.Buffer
	out.WriteString(pbzxMagic)
	_ = binary.Write(&out, binary.BigEndian, uint64(0x800000))
	_ = binary.Write(&out, binary.BigEndian, uint64(len(payload)))
	_ = binary.Write(&out, binary.BigEndian, uint64(len(payload)))
	out.Write(payload)
	return out.Bytes()
}

func syntheticOTAPayload() (manifest, chunk0, chunk1 []byte) {
	manifest = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>ProductVersion</key><string>26.0</string>
<key>ProductBuildVersion</key><string>23R352</string>
<key>SupportedProductTypes</key><array><string>Watch7,1</string></array>
<key>BuildIdentities</key><array><dict>
<key>Ap,ProductType</key><string>Watch7,1</string>
<key>Info</key><dict><key>DeviceClass</key><string>n207sap</string><key>Variant</key><string>Customer Upgrade Install</string></dict>
<key>Manifest</key><dict></dict>
</dict></array>
</dict></plist>`)

	var yaa bytes.Buffer
	// Root directory
	yaa.Write(buildAAEntry(aaMagicY1, 'D', func(b *bytes.Buffer) {
		aaStr(b, "PAT", "")
		b.WriteString("MOD2")
		_ = binary.Write(b, binary.LittleEndian, uint16(0o755))
	}))
	// Regular file with XAT blob before DAT blob (tests blob offset skipping!)
	fileData := []byte("hello from OTA payload")
	xatData := []byte("xattr-ignored-bytes")
	yaa.Write(buildAAEntry(aaMagicY1, 'F', func(b *bytes.Buffer) {
		aaStr(b, "PAT", "usr/lib/hello.txt")
		b.WriteString("UID2")
		_ = binary.Write(b, binary.LittleEndian, uint16(0))
		b.WriteString("GID2")
		_ = binary.Write(b, binary.LittleEndian, uint16(0))
		b.WriteString("MOD2")
		_ = binary.Write(b, binary.LittleEndian, uint16(0o644))
		aaBlob4(b, "XAT", len(xatData))
		aaBlob4(b, "DAT", len(fileData))
	}, xatData, fileData))
	// Symlink
	yaa.Write(buildAAEntry(aaMagicY1, 'L', func(b *bytes.Buffer) {
		aaStr(b, "PAT", "usr/lib/link.txt")
		aaStr(b, "LNK", "hello.txt")
		b.WriteString("MOD2")
		_ = binary.Write(b, binary.LittleEndian, uint16(0o777))
	}))

	// Split the YAA1 stream right in the middle across two pbzx chunks!
	raw := yaa.Bytes()
	mid := len(raw) / 2
	return manifest, buildPBZXRaw(raw[:mid]), buildPBZXRaw(raw[mid:])
}

func TestOTAArchiveAA01AndCache(t *testing.T) {
	manifest, chunk0, chunk1 := syntheticOTAPayload()

	// Build a chunked outer AA01 container (YOP='E' blobs), matching real Apple .aea OTAs.
	var blob0 bytes.Buffer
	blob0.Write(buildAAEntry(aaMagic01, 'F', func(b *bytes.Buffer) {
		aaStr(b, "PAT", "AssetData/boot/BuildManifest.plist")
		aaBlob4(b, "DAT", len(manifest))
	}, manifest))
	var blob1 bytes.Buffer
	blob1.Write(buildAAEntry(aaMagic01, 'F', func(b *bytes.Buffer) {
		aaStr(b, "PAT", "AssetData/payloadv2/payload.000")
		aaBlob4(b, "DAT", len(chunk0))
	}, chunk0))
	blob1.Write(buildAAEntry(aaMagic01, 'F', func(b *bytes.Buffer) {
		aaStr(b, "PAT", "AssetData/payloadv2/payload.001")
		aaBlob4(b, "DAT", len(chunk1))
	}, chunk1))

	var outer bytes.Buffer
	for _, sub := range [][]byte{blob0.Bytes(), blob1.Bytes()} {
		outer.Write(buildAAEntry(aaMagic01, 'M', func(b *bytes.Buffer) {
			b.WriteString("YOP1E")
			aaStr(b, "LBL", "main")
			aaBlob4(b, "DAT", len(sub))
		}, sub))
	}

	tmp := t.TempDir()
	otaPath := filepath.Join(tmp, "test.aea")
	if err := os.WriteFile(otaPath, outer.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(tmp, "cache")

	verify := func() {
		t.Helper()
		img, err := OpenFile(otaPath, cacheDir, "Watch7,1")
		if err != nil {
			t.Fatal(err)
		}
		defer img.Close()
		if img.Version() != "26.0" || img.Build() != "23R352" || img.Board() != "N207SAP" {
			t.Fatalf("got version=%q build=%q board=%q", img.Version(), img.Build(), img.Board())
		}
		if _, err := img.Open(SystemOS, "/System/Library/dyld"); err == nil {
			t.Fatalf("expected ErrNoSystemOS for SystemOS on OTA")
		}
		f, err := img.Open(FileSystem, "/usr/lib/hello.txt")
		if err != nil || f == nil {
			t.Fatalf("Open hello.txt: f=%v err=%v", f, err)
		}
		got, err := f.ReadAll()
		if err != nil || string(got) != "hello from OTA payload" {
			t.Fatalf("ReadAll = %q (%v)", got, err)
		}
		st, err := img.Stat(FileSystem, "/usr/lib/link.txt")
		if err != nil || st.Kind != Symlink || st.Target != "hello.txt" {
			t.Fatalf("Stat symlink = %+v (%v)", st, err)
		}
		names, err := img.ReadDir(FileSystem, "/usr/lib")
		if err != nil || !slices.Equal(names, []string{"hello.txt", "link.txt"}) {
			t.Fatalf("ReadDir /usr/lib = %v (%v)", names, err)
		}
	}

	// First run extracts and caches; second run reads from locked ota-<hash>/ cache.
	verify()
	verify()

	// While open, PruneCache skips the in-use OTA cache directory; after Close, it removes it.
	img, err := OpenFile(otaPath, cacheDir, "Watch7,1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := img.Open(FileSystem, "/usr/lib/hello.txt"); err != nil {
		t.Fatal(err)
	}
	removed, inUse, _, err := PruneCache(cacheDir)
	if err != nil || removed != 0 || inUse != 1 {
		t.Fatalf("PruneCache while open: removed=%d inUse=%d err=%v", removed, inUse, err)
	}
	img.Close()
	removed, inUse, freed, err := PruneCache(cacheDir)
	if err != nil || removed != 1 || inUse != 0 || freed == 0 {
		t.Fatalf("PruneCache after close: removed=%d inUse=%d freed=%d err=%v", removed, inUse, freed, err)
	}
}

func TestOTANumericChunkOrderAndOverflowGuard(t *testing.T) {
	// Numeric sort: payload.2 must come before payload.10.
	m := &Image{aa: &aaArchive{files: []aaFile{
		{name: "AssetData/payloadv2/payload.10", size: 10},
		{name: "AssetData/payloadv2/payload.2", size: 2},
		{name: "AssetData/payloadv2/payload.0", size: 1},
	}}}
	var names []string
	for _, c := range m.otaPayloadChunks() {
		names = append(names, c.name)
	}
	want := []string{"AssetData/payloadv2/payload.0", "AssetData/payloadv2/payload.2", "AssetData/payloadv2/payload.10"}
	if !slices.Equal(names, want) {
		t.Fatalf("otaPayloadChunks = %v, want %v", names, want)
	}

	// Overflow guard: a 64-bit DAT blob size > MaxInt64 must be rejected, not wrap negative.
	bad := buildAAEntry(aaMagic01, 'F', func(b *bytes.Buffer) {
		b.WriteString("DATC")
		_ = binary.Write(b, binary.LittleEndian, uint64(1)<<63)
	})
	if _, err := parseAAHeader(bad); err == nil {
		t.Fatal("expected overflow error for 2^63 blob size")
	}
}

func TestOTAArchiveZIP(t *testing.T) {
	manifest, chunk0, chunk1 := syntheticOTAPayload()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{
		"AssetData/boot/BuildManifest.plist": manifest,
		"AssetData/payloadv2/payload.000":    chunk0,
		"AssetData/payloadv2/payload.001":    chunk1,
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	otaPath := filepath.Join(t.TempDir(), "test-ota.zip")
	if err := os.WriteFile(otaPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	img, err := OpenFile(otaPath, "", "Watch7,1")
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	f, err := img.Open(FileSystem, "/usr/lib/hello.txt")
	if err != nil || f == nil {
		t.Fatalf("Open: %v %v", f, err)
	}
	got, err := f.ReadAll()
	if err != nil || string(got) != "hello from OTA payload" {
		t.Fatalf("ReadAll = %q (%v)", got, err)
	}
}

func TestPBZXCompressedChunks(t *testing.T) {
	xzChunk, _ := hex.DecodeString("fd377a585a0000016922de3604c01814210116000000000000000000fadb09f501001368656c6c6f2070627a7820787a206368756e6b0a00a68cac6d00013014a5571ae59042990d010000000001595a")
	xzPlain := []byte("hello pbzx xz chunk\n")
	lzPlain := bytes.Repeat([]byte("lzfse chunk "), 1000)
	lzChunk := lzfse.EncodeBuffer(lzPlain)

	var s bytes.Buffer
	s.WriteString(pbzxMagic)
	_ = binary.Write(&s, binary.BigEndian, uint64(8<<20))
	for _, c := range []struct{ comp, plain []byte }{{xzChunk, xzPlain}, {lzChunk, lzPlain}} {
		_ = binary.Write(&s, binary.BigEndian, uint64(len(c.plain)))
		_ = binary.Write(&s, binary.BigEndian, uint64(len(c.comp)))
		s.Write(c.comp)
	}
	got, err := io.ReadAll(&pbzxReader{r: &s})
	if err != nil {
		t.Fatal(err)
	}
	if want := append(slices.Clone(xzPlain), lzPlain...); !bytes.Equal(got, want) {
		t.Fatalf("pbzx decoded %d bytes, want %d", len(got), len(want))
	}
}
