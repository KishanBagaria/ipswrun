package rangefs

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"
	"unsafe"

	"github.com/ebitengine/purego"
)

// TestLZRavenApple holds the decoder to this Mac's own: what its encoder makes, and that damaged,
// where Apple's may take a block whose end does not check out but never the other way around.
func TestLZRavenApple(t *testing.T) {
	lib, err := purego.Dlopen("/usr/lib/libcompression.dylib", purego.RTLD_NOW)
	if err != nil {
		t.Fatal(err)
	}
	const algorithm = 0xd05 // COMPRESSION_LZRAVEN
	var encode, decode func(dst unsafe.Pointer, size uint, src unsafe.Pointer, length uint, scratch unsafe.Pointer, algorithm uint32) uint
	purego.RegisterLibFunc(&encode, lib, "compression_encode_buffer")
	purego.RegisterLibFunc(&decode, lib, "compression_decode_buffer")
	stream := make([]byte, 4<<20)
	pack := func(plain []byte) []byte {
		n := encode(unsafe.Pointer(&stream[0]), uint(len(stream)), unsafe.Pointer(&plain[0]), uint(len(plain)), nil, algorithm)
		return stream[:n]
	}
	if len(pack([]byte("x"))) == 0 {
		t.Skip("LZRaven needs macOS 27")
	}

	r := rand.New(rand.NewPCG(1, 2))
	code := ravenPlain()
	plains := [][]byte{code}
	for range 200 {
		// Pieces of code, text and noise, some of them again.
		var p []byte
		for range 1 + r.IntN(20) {
			from, n := r.IntN(len(code)-20000), r.IntN(20000)
			switch r.IntN(3) {
			case 0:
				p = append(p, code[from:from+n]...)
			case 1:
				for range n / 8 {
					p = append(p, byte(r.Uint32()>>r.IntN(8)))
				}
			case 2:
				from := r.IntN(len(p) + 1)
				p = append(p, p[from:min(len(p), from+n)]...)
			}
		}
		if len(p) > 0 {
			plains = append(plains, p)
		}
	}
	unpack := func(dst, s []byte) int {
		return int(decode(unsafe.Pointer(&dst[0]), uint(len(dst)), unsafe.Pointer(&s[0]), uint(len(s)), nil, algorithm))
	}
	for i := range 64 {
		// Branches of every kind, near and far, at every phase, and in a block's odd end.
		code := make([]byte, lzravenBlockSize+r.IntN(5000))
		for j := range code {
			code[j] = byte(r.Uint32())
			if r.IntN(3) == 0 {
				code[j] = [...]byte{0x90, 0x94, 0x97, 0xb0, 0xd0, 0xe8, 0xe9, 0xf0, 0, 0xff}[r.IntN(10)]
			}
		}
		s := ravenFiltered(code, uint32(i>>2%4)<<1|uint32(i%4)<<10)
		ours, apples := make([]byte, len(code)), make([]byte, len(code))
		n, err := lzravenDecode(ours, s)
		if m := unpack(apples, s); err != nil || n != m || !bytes.Equal(ours, apples) {
			t.Fatalf("filtered code %d: decoded %d bytes (%v), Apple's %d, or others", i, n, err, m)
		}
	}
	// A stored block of more than 512 KiB.
	long := bytes.Repeat([]byte{0, 0, 0, 0x94}, (lzravenBlockSize+4096)/4)
	s := binary.LittleEndian.AppendUint32(ravenFiltered(nil, 0)[:8], uint32(len(long))<<12|lzravenARM64|lzravenStored)
	s = append(append(s, long...), 0, 0, 0, 0)
	ours, apples := make([]byte, len(long)), make([]byte, len(long))
	n, err := lzravenDecode(ours, s)
	if m := unpack(apples, s); err != nil || n != m || !bytes.Equal(ours, apples) {
		t.Errorf("a long stored block: decoded %d bytes (%v), Apple's %d, or others", n, err, m)
	}
	refused, taken := 0, 0
	for i, plain := range plains {
		s := pack(plain)
		ours, apples := make([]byte, len(plain)+1), make([]byte, len(plain)+1)
		if n, err := lzravenDecode(ours, s); err != nil || !bytes.Equal(ours[:n], plain) {
			t.Fatalf("input %d: decoded %d bytes (%v), want %d", i, n, err, len(plain))
		}
		if len(plain) > 200000 {
			continue
		}
		for range 50 {
			bad := bytes.Clone(s)
			bad[r.IntN(len(bad))] ^= 1 << r.IntN(8)
			n, err := lzravenDecode(ours, bad)
			if err != nil {
				refused++
				continue
			}
			taken++
			m := unpack(apples, bad)
			if m != n || !bytes.Equal(ours[:n], apples[:m]) {
				t.Fatalf("input %d, damaged: decoded %d bytes, Apple's %d, or others", i, n, m)
			}
		}
	}
	t.Logf("of the damaged, %d refused and %d as Apple's", refused, taken)
}
