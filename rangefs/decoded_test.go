package rangefs

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
)

type decodingReader struct {
	io.ReaderAt
	reads int
}

func (c *decodingReader) ReadAt(p []byte, off int64) (int, error) {
	c.reads++
	return c.ReaderAt.ReadAt(p, off)
}

func TestDecodedFile(t *testing.T) {
	const size = 5*decodedBlock + 100
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(rand.Uint32())
	}
	dir := t.TempDir()
	open := func() (*decodedFile, *decodingReader) {
		kept, err := openDiskCache(dir, "x", 6*decodedRecord, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { kept.close() })
		source := &decodingReader{ReaderAt: bytes.NewReader(content)}
		return &decodedFile{source: source, size: size, kept: kept}, source
	}
	check := func(d *decodedFile, off, n int) {
		t.Helper()
		p := make([]byte, n)
		got, err := d.ReadAt(p, int64(off))
		want := content[min(off, size):min(off+n, size)]
		if !bytes.Equal(p[:got], want) || (err != nil) != (got < n) || err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("[%d, +%d): %d bytes, %v", off, n, got, err)
		}
	}

	d, source := open()
	check(d, 2*decodedBlock+5, 10) // one block out of order, then all
	check(d, 0, size)
	check(d, size-50, 100)
	check(d, size, 1)
	if source.reads != 6 {
		t.Errorf("%d blocks were decoded, not 6", source.reads)
	}

	again, source := open()
	check(again, 0, size)
	if source.reads != 0 {
		t.Errorf("%d blocks were decoded again", source.reads)
	}

	// A block that is not what was written is decoded again, and kept.
	data, err := os.OpenFile(filepath.Join(d.kept.dir, "data"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	s, _ := findSpan(d.kept.spans, 3*decodedRecord, 4*decodedRecord)
	if _, err := data.WriteAt([]byte("damage"), s.fileOff+3*decodedRecord-s.off+77); err != nil {
		t.Fatal(err)
	}
	again.kept.index = nil // as after the index was compacted: it is read anew
	check(again, 0, size)
	third, thirdSource := open()
	check(third, 0, size)
	if source.reads != 1 || thirdSource.reads != 0 {
		t.Errorf("after damage to one block, %d were decoded and then %d", source.reads, thirdSource.reads)
	}

	// Nor is another block taken for it, whatever the index says.
	record := make([]byte, decodedRecord)
	if _, sound := third.read(record, 1); !sound || checksum(record, 1) == checksum(record, 2) {
		t.Error("a block's checksum does not say which it is")
	}
}
