package emulator

import (
	"os"
	"path/filepath"
	"testing"
)

// What an earlier run left is found by its number before anything looks at it: the folders the
// mounts are of, the caller's own executable by the number others have for it, and what is on
// Preboot, but not what is in a directory the run was given.
func TestKeptObjects(t *testing.T) {
	library, home, pre, given := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	for _, dir := range []string{library, home, pre, given} {
		if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const tool = "/Users/guest/file"
	p := testMountsProcess(t, "", []Mount{
		{Guest: "/Library", Host: library, Data: true, TemplateAt: dataTemplate + "/Library"},
		{Guest: "/Users/guest", Host: home, Data: true},
		{Guest: preboot, Host: pre, TemplateAt: preboot},
		{Guest: "/given", Host: given},
	})
	p.m.mounts = p.mounts
	p.path, p.inodes[tool] = tool, exeInode
	other := *p
	other.path, other.inodes = GuestExe, map[string]uint64{}
	for _, tc := range []struct {
		dev  uint32
		host string
		want string
	}{
		{deviceID, library, "/Library"},
		{deviceID, filepath.Join(library, "file"), "/Library/file"},
		{deviceID, home, "/Users/guest"},
		{deviceID, filepath.Join(home, "file"), tool},
		{volumeOf(preboot).dev, filepath.Join(pre, "file"), preboot + "/file"},
		{deviceID, filepath.Join(given, "file"), ""},
	} {
		for _, asks := range []*Process{p, &other} {
			got, errno := asks.objectByID(tc.dev, hostInode(t, tc.host), true)
			if got != tc.want || (errno == 0) != (tc.want != "") {
				t.Errorf("%s: %q, errno %d, want %q", tc.host, got, errno, tc.want)
			}
		}
	}
	// The program's looking at its own executable does not take that number from the others.
	if _, info, errno := p.describePath("stat", tool, true); errno != 0 || info.ino != exeInode {
		t.Fatalf("the executable's own number: %#x, errno %d", info.ino, errno)
	}
	if got, errno := other.objectByID(deviceID, hostInode(t, filepath.Join(home, "file")), true); got != tool {
		t.Errorf("after the program looked at itself: %q, errno %d", got, errno)
	}
}
