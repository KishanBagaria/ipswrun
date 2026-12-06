package rangefs

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseBuildManifestCache(t *testing.T) {
	manifestXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>ProductBuildVersion</key>
	<string>26B131</string>
	<key>ProductVersion</key>
	<string>27.2.1</string>
	<key>SupportedProductTypes</key>
	<array>
		<string>Macmini9,1</string>
	</array>
	<key>BuildIdentities</key>
	<array>
		<dict>
			<key>Ap,ProductType</key>
			<string>Macmini9,1</string>
			<key>ApChipID</key>
			<string>0x8103</string>
			<key>ApBoardID</key>
			<string>0x22</string>
			<key>Info</key>
			<dict>
				<key>DeviceClass</key>
				<string>j274ap</string>
				<key>Variant</key>
				<string>Customer Erase Install (IPSW)</string>
			</dict>
			<key>Manifest</key>
			<dict>
				<key>OS</key>
				<dict>
					<key>Info</key>
					<dict>
						<key>Path</key>
						<string>001-00001-001.dmg</string>
					</dict>
				</dict>
			</dict>
		</dict>
	</array>
</dict>
</plist>
`
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, err := zw.Create("AssetData/boot/BuildManifest.plist")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(manifestXML)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	zr, err := zip.NewReader(bytes.NewReader(zbuf.Bytes()), int64(zbuf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := t.TempDir()
	img := &Image{
		archive:  zr,
		cacheDir: cacheDir,
	}

	bm1, prefix1, err := img.parseBuildManifest()
	if err != nil {
		t.Fatalf("first parseBuildManifest: %v", err)
	}
	if prefix1 != "AssetData/boot/" {
		t.Fatalf("prefix = %q, want AssetData/boot/", prefix1)
	}
	if bm1.ProductBuildVersion != "26B131" || len(bm1.BuildIdentities) != 1 || bm1.BuildIdentities[0].ApProductType != "Macmini9,1" {
		t.Fatalf("unexpected decoded manifest: %+v", bm1)
	}

	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	var keptPath string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "kept-") {
			keptPath = filepath.Join(cacheDir, e.Name())
		}
	}
	if keptPath == "" {
		t.Fatalf("expected kept-* cache file in %s, got %v", cacheDir, entries)
	}

	// Second parse should hit the cache without reading from the zip data.
	// Zeroing the underlying zip bytes guarantees any archive read would fail.
	zipBytes := append([]byte(nil), zbuf.Bytes()...)
	zr2, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatal(err)
	}
	clear(zipBytes) // any archive member read will now fail CRC / corrupt data
	imgHit := &Image{
		archive:  zr2,
		cacheDir: cacheDir,
	}
	bm2, prefix2, err := imgHit.parseBuildManifest()
	if err != nil {
		t.Fatalf("cached parseBuildManifest: %v", err)
	}
	if prefix2 != prefix1 || !reflect.DeepEqual(bm2, bm1) {
		t.Fatalf("cached manifest mismatch:\ngot  %+v (%q)\nwant %+v (%q)", bm2, prefix2, bm1, prefix1)
	}

	// Corrupting the kept-* file must fall back cleanly to decoding from the archive.
	if err := os.WriteFile(keptPath, []byte("corrupt-cache-bytes-with-more-than-32-bytes-for-sha256"), 0o644); err != nil {
		t.Fatal(err)
	}
	bm3, prefix3, err := img.parseBuildManifest()
	if err != nil {
		t.Fatalf("fallback parseBuildManifest after corrupt cache: %v", err)
	}
	if prefix3 != prefix1 || !reflect.DeepEqual(bm3, bm1) {
		t.Fatalf("fallback manifest mismatch:\ngot  %+v\nwant %+v", bm3, bm1)
	}
}
