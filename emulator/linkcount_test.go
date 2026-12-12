package emulator

import (
	"bytes"
	"syscall"
	"testing"
)

func TestFileLinkCountAttributes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    uint16
		links   uint32
		counted bool
		want    uint32
		stat    uint16
	}{
		{"image", syscall.S_IFREG, 10, false, 10, 10},
		{"large", syscall.S_IFREG, 70000, false, 70000, 65535},
		{"synthetic", syscall.S_IFREG, 0, false, 1, 1},
		{"writable", syscall.S_IFREG, 2, true, 2, 2},
		{"unlinked", syscall.S_IFREG, 0, true, 0, 0},
		{"directory", syscall.S_IFDIR, 7, false, 1, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testFile(tc.mode)
			c.links, c.counted = tc.links, tc.counted
			if n := le.Uint16(statBuf(c.fileInfo, user{})[6:]); n != tc.stat {
				t.Errorf("st_nlink = %d, want %d", n, tc.stat)
			}
			got, ok := packAttrs(c, [5]uint32{0, 0, 1, 1, 0}, 0)
			if !ok || !bytes.Equal(got, le32(8, tc.want)) {
				t.Fatalf("link count attributes %x, want %x", got, le32(8, tc.want))
			}
		})
	}
}
