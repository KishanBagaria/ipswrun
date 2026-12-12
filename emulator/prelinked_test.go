package emulator

import (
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
