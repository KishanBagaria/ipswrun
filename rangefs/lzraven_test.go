package rangefs

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"os"
	"slices"
	"testing"
)

// ravenPlain is what testdata/code.lzraven was made from: more than two blocks of what an
// executable has, of arm64 and then of x86-64, and text.
func ravenPlain() []byte {
	r := rand.New(rand.NewPCG(27, 0xecca002b))
	le := binary.LittleEndian
	var out []byte
	// Apple's encoder filters calls of x86-64 only if some are of under 64 KiB.
	common := []uint32{0xd503201f, 0xd65f03c0, 0x910003fd} // nop, ret, mov x29, sp
	near := func(at int) uint32 { return uint32(at&^0xffff + r.IntN(3)*0x2344 - at) }
	for len(out) < lzravenBlockSize {
		at := len(out)
		w := common[at/4%3]
		switch at / 4 % 8 {
		case 3:
			w = 0x94000000 | uint32(int32(near(at))>>2)&(1<<26-1) // bl
		case 6:
			page := uint32(r.IntN(2) + 200 - at>>12)
			w = 0x90000000 | page&3<<29 | page>>2&(1<<19-1)<<5 // adrp
		}
		out = le.AppendUint32(out, w)
	}
	for len(out) < 2*lzravenBlockSize {
		at := len(out)
		out = le.AppendUint32(append(out, 0xe8), near(at+5)) // call
		out = append(out, "\x48\x89\xe5\x90\x90\x90\x90\x90\x90\x90\x90"...)
	}
	words := []string{"launchd ", "dyld ", "shared ", "cache ", "libSystem.B.dylib\n"}
	for range 1000 {
		out = append(out, words[r.IntN(len(words))]...)
	}
	return out
}

// ravenFiltered is a stream of code stored in blocks that say it is filtered.
func ravenFiltered(code []byte, flags uint32) []byte {
	le := binary.LittleEndian
	s := le.AppendUint32(nil, lzravenMagic)
	s = le.AppendUint32(s, 0)
	for len(code) > 0 {
		n := min(len(code), lzravenBlockSize)
		s = le.AppendUint32(s, uint32(n)<<12|flags|lzravenStored)
		s = append(s, code[:n]...)
		code = code[n:]
	}
	return le.AppendUint32(s, 0)
}

// Apple's encoder leaves ravenPlain's arm64 as it is, so these are instructions in a stream made here,
// and what Apple's decoder makes of them.
func TestLZRavenARM64(t *testing.T) {
	code := make([]byte, lzravenBlockSize+64)
	words := code[lzravenBlockSize:]
	for i, w := range []uint32{0x94000000, 0x97ffffff, 0x95000000, 0x14000000, 0x90000001, 0xf0ffffe2, 0x90800003, 0xb0000104} {
		binary.LittleEndian.PutUint32(words[8+4*i:], w)
	}
	if _, err := lzravenDecode(code, ravenFiltered(code, lzravenARM64)); err != nil {
		t.Fatal(err)
	}
	var got []uint32
	for i := range 8 {
		got = append(got, binary.LittleEndian.Uint32(words[8+4*i:]))
	}
	want := []uint32{0x97fdfffe, 0x97fdfffc, 0x95000000, 0x14000000, 0x90fffc01, 0xf0fffbe2, 0x90800003, 0x901ffc44}
	if !slices.Equal(got, want) {
		t.Errorf("got %#x, want %#x", got, want)
	}
}

// Apple's encoder (macOS 27.3.1's libcompression) made both streams.
func TestLZRaven(t *testing.T) {
	coded, err := os.ReadFile("testdata/code.lzraven")
	if err != nil {
		t.Fatal(err)
	}
	plain := ravenPlain()
	stored := []byte("\x2b\x00\xca\xec\x00\x00\x00\x00\x01\x80\x02\x00hello hello hello hello from OTA payload\x00\x00\x00\x00")
	storedPlain := stored[12 : len(stored)-4]

	var flags uint32
	for at := 8; ; {
		head := binary.LittleEndian.Uint32(coded[at:])
		if head>>12 == 0 {
			break
		}
		flags |= head & 0xfff
		at += 4 + int(head>>12)
	}
	if flags != lzravenX86 {
		t.Errorf("the blocks have flags %#x, want the filter of x86-64 alone", flags)
	}

	for _, c := range []struct{ stream, plain []byte }{{coded, plain}, {stored, storedPlain}} {
		out := make([]byte, len(c.plain)+1)
		if n, err := lzravenDecode(out, c.stream); err != nil || !bytes.Equal(out[:n], c.plain) {
			t.Errorf("decoded %d bytes (%v), want %d", n, err, len(c.plain))
		}
		if n, err := lzravenDecode(out[:len(c.plain)-1], c.stream); err == nil {
			t.Errorf("%d of %d bytes and no error with too little room", n, len(c.plain))
		}
		for _, cut := range []int{0, 7, 8, 11, 13, len(c.stream) / 2, len(c.stream) - 1} {
			if n, err := lzravenDecode(out, c.stream[:cut]); err == nil {
				t.Errorf("%d bytes and no error from a stream cut at %d", n, cut)
			}
		}
	}

	// As an OTA has them: a chunk that does not compress is there as it is, whatever it looks like.
	pbzm := buildPBZ(pbzmMagic, pbzChunk{coded, plain}, pbzChunk{stored, stored}, pbzChunk{xzMagic, xzMagic})
	got, err := io.ReadAll(&pbzxReader{r: bytes.NewReader(pbzm)})
	if want := slices.Concat(plain, stored, xzMagic); err != nil || !bytes.Equal(got, want) {
		t.Errorf("pbzm decoded %d bytes (%v), want %d", len(got), err, len(want))
	}
}
