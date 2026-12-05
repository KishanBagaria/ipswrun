package emulator

import (
	"encoding/hex"
	"testing"
)

// The patterns and regular expressions here are what macOS 27.2's libsandbox compiled of the
// profile text beside each (sandbox_compile_string), so what holds of a path is what the text
// says.
func TestClassPatterns(t *testing.T) {
	c := &classMap{vars: []string{"any_user_home", "any_uuid", "any_path_component"}}
	ask := classAsk{homeLen: len("/users/emu"), home: func(path []byte, at int) (bool, error) {
		return string(path[at:min(len(path), at+len("/users/emu"))]) == "/users/emu", nil
	}}
	for _, tc := range []struct {
		text, pattern, path string
		holds               bool
	}{
		{`(regex #"/pictures/")`, "032f0f4870696374757265732f0f0a", "/a/pictures/b", true},
		{`(regex #"/pictures/")`, "032f0f4870696374757265732f0f0a", "/a/b/c/pictures/", true},
		{`(regex #"/pictures/")`, "032f0f4870696374757265732f0f0a", "/a/pictures", false},
		{`(regex #"^[^/]*/pictures/")`, "022f0f4870696374757265732f0f0a", "ab/pictures/x", true},
		{`(regex #"^[^/]*/pictures/")`, "022f0f4870696374757265732f0f0a", "a/b/pictures/x", false},
		{`(regex #"^/a/[^/]+$")`, "422f612f0f0b0130ff002e0f0b8130ff002e000f0a", "/a/bc", true},
		{`(regex #"^/a/[^/]+$")`, "422f612f0f0b0130ff002e0f0b8130ff002e000f0a", "/a/", false},
		{`(regex #"^/a/[^/]+$")`, "422f612f0f0b0130ff002e0f0b8130ff002e000f0a", "/a/b/c", false},
		{`(regex #"^/a/[a-c]*x")`, "422f612f0f0b80616340780f0a", "/a/abcx", true},
		{`(regex #"^/a/[a-c]*x")`, "422f612f0f0b80616340780f0a", "/a/abdx", false},
		{`(regex #"^/a/[^/]?x")`, "422f612f0f064078800a050b0130ff002e0f40780f0a", "/a/x", true},
		{`(regex #"^/a/[^/]?x")`, "422f612f0f064078800a050b0130ff002e0f40780f0a", "/a/bx", true},
		{`(regex #"^/a/[^/]?x")`, "422f612f0f064078800a050b0130ff002e0f40780f0a", "/a/bcx", false},
		{`(regex #"^/a(/|$)")`, "412f610f402f800a000f0a", "/a", true},
		{`(regex #"^/a(/|$)")`, "412f610f402f800a000f0a", "/a/b", true},
		{`(regex #"^/a(/|$)")`, "412f610f402f800a000f0a", "/ab", false},
		{`(subpath "/Volumes/${ANY_UUID}/x")`, "482f766f6c756d65732f0f110f412f780f402f800a000f0a", "/volumes/01234567-89ab-cdef-0123-456789abcdef/x/y", true},
		{`(subpath "/Volumes/${ANY_UUID}/x")`, "482f766f6c756d65732f0f110f412f780f402f800a000f0a", "/volumes/01234567-89ab-cdef-0123-456789abcdeg/x", false},
		{`(prefix "${ANY_USER_HOME}/Pictures/")`, "100f492f70696374757265732f0f0a", "/users/emu/pictures/x", true},
		{`(prefix "${ANY_USER_HOME}/Pictures/")`, "100f492f70696374757265732f0f0a", "/users/other/pictures/x", false},
	} {
		b, _ := hex.DecodeString(tc.pattern)
		holds, err := c.pattern(b, []byte(tc.path), ask)
		if err != nil || holds != tc.holds {
			t.Errorf("%s of %s: %v %v, want %v", tc.text, tc.path, holds, err, tc.holds)
		}
	}
	if _, err := c.pattern([]byte{0x07, 0x0f, 0x0a}, []byte("/a"), ask); err == nil {
		t.Error("a step that is not known was taken")
	}
}

func TestClassRegex(t *testing.T) {
	const photos = `/pictures/[^/]+\.photoslibrary(backup)?(/|$)`
	b, _ := hex.DecodeString("00000003" + "5a00" + "2f5600022f02700269026302740275027202650273022f1b302e2f20000a1700022e02700268026f0274026f0273026c0269026202720261027202792f4b00026202610263026b027502702f5200022f1500290a5000090a0000")
	for path, want := range map[string]bool{
		"/users/emu/pictures/a.photoslibrary":         true,
		"/users/emu/pictures/a.photoslibrary/x":       true,
		"/users/emu/pictures/a.photoslibrarybackup/x": true,
		"/users/emu/pictures/a.photoslibraryx":        false,
		"/users/emu/pictures/.photoslibrary":          false,
		"/users/emu/pictures/a/b.photoslibrary":       false,
	} {
		if holds, err := regexHolds(b, []byte(path)); err != nil || holds != want {
			t.Errorf("%s of %s: %v %v, want %v", photos, path, holds, err, want)
		}
	}
	if _, err := regexHolds([]byte{0, 0, 0, 3, 1, 0, 0x30}, []byte("/a")); err == nil {
		t.Error("a step that is not known was taken")
	}
}
