package emulator

import (
	"slices"
	"testing"
)

// A rename moves the names seen under what was renamed, even where a directory between was
// never seen itself, and no name of another that only begins the same way.
func TestRenamedMovesSeenNamesUnder(t *testing.T) {
	m := &Machine{}
	ids := map[string]fileID{}
	for i, name := range []string{"/a/b", "/a/b/c/d", "/a/b/e", "/a/bc", "/a/bc/f", "/x"} {
		ids[name] = fileID{1, uint64(i + 10)}
		m.saw(ids[name], name)
	}
	m.renamed("/a/b", "/y/z")
	want := map[string]fileID{
		"/y/z": ids["/a/b"], "/y/z/c/d": ids["/a/b/c/d"], "/y/z/e": ids["/a/b/e"],
		"/a/bc": ids["/a/bc"], "/a/bc/f": ids["/a/bc/f"], "/x": ids["/x"],
	}
	if len(m.seenAt) != len(want) {
		t.Fatalf("names after the rename: %v, want %v", m.seenAt, want)
	}
	for name, id := range want {
		if m.seenAt[name] != id || m.seen[id] != name {
			t.Errorf("%s: seenAt %v, seen %q; want %v", name, m.seenAt[name], m.seen[id], id)
		}
	}
	// What is under the new name is found again, and nothing is left under the old.
	if got := m.seenUnder("/a/b"); len(got) != 0 {
		t.Errorf("under /a/b after it was renamed: %v", got)
	}
	got := m.seenUnder("/y")
	slices.Sort(got)
	if !slices.Equal(got, []string{"/y/z", "/y/z/c/d", "/y/z/e"}) {
		t.Errorf("under /y: %v", got)
	}
	// A name that went is passed over, and one seen again where it was is found.
	m.unsaw("/y/z/e", true)
	m.saw(fileID{1, 99}, "/a/b/g")
	m.renamed("/y", "/w")
	if _, ok := m.seenAt["/w/z/e"]; ok {
		t.Errorf("a name that went came back with the rename")
	}
	if m.seenAt["/w/z/c/d"] != ids["/a/b/c/d"] || m.seenAt["/a/b/g"] != (fileID{1, 99}) {
		t.Errorf("after the second rename: %v", m.seenAt)
	}
}
