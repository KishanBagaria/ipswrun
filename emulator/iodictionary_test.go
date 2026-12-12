package emulator

import (
	"encoding/hex"
	"reflect"
	"testing"
)

func TestIODictionaryNativeMatching(t *testing.T) {
	// IOCFSerialize(..., kIOCFSerializeToBinary) on macOS 27.2.1.
	wire, err := hex.DecodeString(
		"d30000000200008110000008494f50726f7669646572436c61737300" +
			"09000009494f5365727669636500000010000008494f50726f70657274794d6174636800" +
			"020000820200000105000008666c6167000000000100000b050000086e616d65000000000300008961626300" +
			"0200008105000008666c6167000000000000000b050000086e616d65000000000300008961626300")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"IOProviderClass": "IOService",
		"IOPropertyMatch": []any{
			map[string]any{"name": "abc", "flag": true},
			map[string]any{"name": "abc", "flag": false},
		},
	}
	if got, ok := ioDictionary(wire); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("matching dictionary = %#v, %v", got, ok)
	}
	for i := range wire {
		if _, ok := ioDictionary(wire[:i]); ok {
			t.Fatalf("accepted truncated input of %d bytes", i)
		}
	}
}

func TestIODictionaryMatchingBounds(t *testing.T) {
	// Objects 0 and 1 are the dictionary and its key. Object 2 is its value.
	dict := func(words ...uint32) []byte {
		return append(le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|2, 'x'), le32(words...)...)
	}
	const array = ioArrayType << 24
	const ref = ioRefType << 24
	wire := dict(ioLast|array|2, ioDictionaryType<<24|1, ref|1, ioLast|ioSerializeData<<24|2, 0x0201, ioLast|ref|3)
	child := map[string]any{"x": []byte{1, 2}}
	if got, ok := ioDictionary(wire); !ok || !reflect.DeepEqual(got["x"], []any{child, child}) {
		t.Fatalf("shared key and dictionary: %#v, %v", got, ok)
	}

	// Each array refers to its previous sibling once or twice, so a
	// shallow wire encoding can hide linear depth or exponential work.
	chain := func(n, copies int) []byte {
		out := dict(ioLast|array|uint32(n+1), array)
		for i := range n {
			head := uint32(array | copies)
			if i == n-1 {
				head |= ioLast
			}
			out = append(out, le32(head)...)
			for j := range copies {
				word := uint32(ref | (3 + i))
				if j == copies-1 {
					word |= ioLast
				}
				out = append(out, le32(word)...)
			}
		}
		return out
	}
	if _, ok := ioDictionary(chain(3, 2)); !ok {
		t.Fatal("rejected small shared arrays")
	}
	payload := func(n int) []byte {
		return append(dict(ioLast|ioSerializeData<<24|uint32(n)), make([]byte, n)...)
	}
	room := ioInbandMax - len(payload(0))
	if _, ok := ioDictionary(payload(room)); !ok {
		t.Fatal("rejected a matching dictionary exactly one in-band message long")
	}
	for name, bad := range map[string][]byte{
		"empty":               nil,
		"overlong":            payload(room + 4),
		"trailing":            append(wire, le32(0)...),
		"symbol length":       le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, ioSymbolType<<24|0xffffff),
		"array length":        dict(ioLast | array | 0xffffff),
		"string length":       dict(ioLast | ioStringType<<24 | 0xffffff),
		"bad key":             le32(ioSerializeMagic, ioLast|ioDictionaryType<<24|1, array, ioLast|array),
		"nonfinal":            dict(array),
		"early end":           dict(ioLast|array|2, ioLast|array, ioLast|array),
		"set":                 dict(ioLast | ioSetType<<24),
		"cycle":               dict(ioLast | ref),
		"forward":             dict(ioLast | ref | 3),
		"deep references":     chain(40, 1),
		"repeated references": chain(23, 2),
	} {
		if _, ok := ioDictionary(bad); ok {
			t.Errorf("accepted %s", name)
		}
	}
}
