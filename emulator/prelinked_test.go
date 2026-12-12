package emulator

import (
	"io"
	"maps"
	"strings"
	"testing"
)

func TestPrelinkedFilter(t *testing.T) {
	const query = `<dict><key>Kext Request Arguments</key><dict>
	<key>CFBundleIdentifier</key><array><string>one</string></array>
	<key>Kext Request Info Keys</key><array><string>OSBundleTextUUID</string>
	<string>OSBundleAllPrelinked</string></array></dict>
	<key>Kext Request Predicate</key><string>Get Loaded Kext Info</string></dict>`
	q, ok := parsePrelinkedQuery(query)
	if !ok || !q.ids["one"] || len(q.ids) != 1 || !q.keys["OSBundleTextUUID"] {
		t.Fatalf("bad query: %+v", q)
	}
	for _, bad := range []string{
		strings.Replace(query, "OSBundleAllPrelinked", "OSBundleLoadAddress", 1),
		strings.Replace(query, "OSBundleTextUUID", "UnknownKey", 1),
		strings.Replace(query, "CFBundleIdentifier", "UnknownFilter", 1),
		strings.Replace(query, "<string>one</string>", "<true/>", 1),
	} {
		if _, ok := parsePrelinkedQuery(bad); ok {
			t.Errorf("accepted unsupported request %s", bad)
		}
	}
}

func TestPrelinkedInterfaceUUID(t *testing.T) {
	q := prelinkedQuery{keys: map[string]bool{"OSBundleTextUUID": true}}
	var out kextXML
	out.kernelUUID = make([]byte, 16)
	out.dict()
	bundle := map[string]any{"OSKernelResource": true, "OSBundleUUID": []byte("image identifier")}
	for _, id := range []string{"one", "two", "three"} {
		if id == "three" {
			bundle["_PrelinkInterfaceUUID"] = []byte("other identifier")
		}
		if err := q.bundle(&out, id, bundle, nil); err != nil {
			t.Fatal(err)
		}
	}
	got := out.String()
	for _, want := range []string{`<data ID="3">AAAAAAAAAAAAAAAAAAAAAA==</data>`, `<reference IDREF="3"/>`, `<data ID="8">b3RoZXIgaWRlbnRpZmllcg==</data>`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "OSBundleLoadAddress") {
		t.Errorf("unrequested address in %s", got)
	}
}

func TestBuiltinModuleBounds(t *testing.T) {
	const canonical uint64 = 0xfffffff000012000
	for _, raw := range []uint64{canonical, canonical&((1<<43)-1) | 3<<51} {
		if got := builtinAddress(raw); got != canonical {
			t.Errorf("address %#x decoded as %#x", raw, got)
		}
	}
	table := builtinTable{starts: le64(canonical, canonical+4096)}
	for _, index := range []int64{-1, 1, 1 << 62} {
		if _, err := table.image(nil, nil, index); err == nil {
			t.Errorf("accepted module index %d", index)
		}
	}
}

func TestLogCatalogCacheScope(t *testing.T) {
	m := &Machine{clock: newClock()}
	m.cfg.KernelReading = func(key string, read func([]byte) ([]byte, error)) ([]byte, error) {
		if key != "prelinked log catalog, 1" {
			t.Fatalf("unexpected reading %q", key)
		}
		return []byte("catalog"), nil
	}
	m.cfg.KernelCache = func() ([]byte, error) { return nil, io.ErrUnexpectedEOF }
	q := prelinkedQuery{keys: maps.Clone(logCatalogKeys)}
	if got, err := m.prelinkedInfo(q); err != nil || got != "catalog" {
		t.Fatalf("full catalog %q, %v", got, err)
	}
	q.ids = map[string]bool{"__kernel__": true}
	if _, err := m.prelinkedInfo(q); err != io.ErrUnexpectedEOF {
		t.Fatalf("filtered query returned %v", err)
	}
	q.ids = nil
	delete(q.keys, "OSBundleTextUUID")
	if _, err := m.prelinkedInfo(q); err != io.ErrUnexpectedEOF {
		t.Fatalf("partial projection returned %v", err)
	}
}
