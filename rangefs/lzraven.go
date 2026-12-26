package rangefs

import (
	"encoding/binary"
	"errors"
)

// LZRaven (COMPRESSION_LZRAVEN) is the compression of an OTA's payload since the 27 systems.
// Apple publishes neither its source nor its format, and its own decoder comes only with macOS 27
// and later, so this is a port to Go of the decoder of liblzraven (0BSD, commit 700b88c), whose
// SPEC.md describes the format: https://github.com/anat0m1a/liblzraven. The tests hold it to
// Apple's.
//
// A stream is a magic and a word of parameters, then blocks, each a word (the payload's size and
// 12 bits of flags) and its payload, up to a word of zero. A block is 512 KiB of the output but
// for the last, and stored or coded: LZ77 with LZMA's kind of states and repeated distances, its
// symbols of 4 bits with adaptive probabilities, in eight interleaved rANS states. The model and
// the window go on from block to block.

const (
	lzravenMagic     = 0xecca002b
	lzravenBlockSize = 512 << 10
	lzravenTail      = 32 // a coded block's last bytes, which are what is left of the rANS states

	// A block's flags.
	lzravenStored = 1 << 0
	lzravenARM64  = 1 << 1 // arm64 branches were made absolute; bits 10 and 11 are where words begin
	lzravenX86    = 1 << 2 // x86 calls and jumps were
)

var errLZRaven = errors.New("corrupt LZRaven stream")

// ravenCDF is the probabilities of a 4-bit symbol, 16 bits each and the first lowest: s's is that
// of a symbol up to s, of 1<<14.
type ravenCDF [4]uint64

func (c *ravenCDF) at(s uint32) uint64 { return c[s>>2&3] >> (s & 3 * 16) & 0xffff }

// ravenEach times a number of 16 bits is four of it, as a ravenCDF holds them.
const ravenEach = 0x0001_0001_0001_0001

// ravenModel is what a stream's blocks learn and hand on.
type ravenModel struct {
	isMatch     [14][4]uint16 // by state and position: the probability of a match, of 1<<14
	cmd         [14]ravenCDF
	matchedHigh [3][4][16]ravenCDF // a literal soon after a match, by the byte at the last distance
	matchedLow  [3][16]ravenCDF
	litHigh     [4][4]ravenCDF // by position and the previous byte's top bits
	litLow      [4][4][16]ravenCDF
	repShort    [4]ravenCDF
	repFirst    [4]ravenCDF
	repLen      ravenLengths
	matchFirst  [7][4]ravenCDF // by distance class and position
	matchLen    ravenLengths
	dist        [7][2]ravenCDF // by distance class
	reps        [4]int         // the last distances, most recent first, each at most the position
	size        uint32         // of the previous coded block
	state       uint8
}

// ravenLengths is the model of a length after its first symbol.
type ravenLengths struct {
	second  [4]ravenCDF // by position
	after10 ravenCDF
	after14 ravenCDF
}

func newRavenModel() *ravenModel {
	var u ravenCDF // of 16 symbols as likely
	for i := range u {
		u[i] = 1024 * (0x0004_0003_0002_0001 + 4*uint64(i)*ravenEach)
	}
	u4 := [4]ravenCDF{u, u, u, u}
	var u16 [16]ravenCDF
	for i := range u16 {
		u16[i] = u
	}
	lengths := ravenLengths{second: u4, after10: u, after14: u}
	m := &ravenModel{
		matchedLow: [3][16]ravenCDF{u16, u16, u16},
		litHigh:    [4][4]ravenCDF{u4, u4, u4, u4},
		repShort:   u4,
		repFirst:   u4,
		repLen:     lengths,
		matchLen:   lengths,
		reps:       [4]int{1, 1, 1, 1},
	}
	for s := range m.isMatch {
		m.isMatch[s] = [4]uint16{1 << 13, 1 << 13, 1 << 13, 1 << 13}
		// States up to 8 follow a literal, the others a match: each expects other commands.
		likely := uint(1<<0 | 1<<7 | 1<<8)
		if s > 8 {
			likely = 1<<0 | 1<<1 | 1<<2
		}
		sum := uint64(0)
		for i := range 16 {
			sum += 256
			if likely>>i&1 != 0 {
				sum += 16 * 256
			}
			m.cmd[s][i/4] |= sum << (i % 4 * 16)
		}
	}
	for i := range m.matchedHigh {
		m.matchedHigh[i] = [4][16]ravenCDF{u16, u16, u16, u16}
	}
	for i := range m.litLow {
		m.litLow[i] = [4][16]ravenCDF{u16, u16, u16, u16}
	}
	for i := range m.dist {
		m.matchFirst[i] = u4
		m.dist[i] = [2]ravenCDF{u, u}
	}
	return m
}

// ravenMatched is, by state, how many literals have followed the last match, up to 4: below 3 a
// literal is told by the byte at the last distance too.
var ravenMatched = [14]uint8{4, 3, 3, 2, 1, 2, 1, 2, 1, 0, 0, 0, 0, 0}

// ravenAfterLiteral is the state a literal leads to.
var ravenAfterLiteral = [14]uint8{0, 0, 0, 2, 3, 1, 5, 1, 7, 4, 6, 8, 6, 8}

// ravenAfterCommand is the state a command leads to.
func ravenAfterCommand(cmd uint32, state uint8) uint8 {
	switch {
	case cmd <= 6 && state <= 8:
		return 11
	case cmd <= 6:
		return 13
	case state > 8:
		return 12
	case cmd == 7:
		return 9
	}
	return 10
}

// ravenCoder reads a block's symbols, each from the next of the eight states in turn.
type ravenCoder struct {
	states [8]uint64
	words  []byte // what is left of the payload, in little-endian words
	next   uint
	short  bool // the payload ended early
}

// refill is state i with at least 32 bits in it.
func (c *ravenCoder) refill(i uint) uint64 {
	x := c.states[i&7]
	if x>>32 == 0 {
		if len(c.words) < 4 {
			c.short = true
			return x
		}
		x = x<<32 | uint64(binary.LittleEndian.Uint32(c.words))
		c.words = c.words[4:]
	}
	return x
}

// bitsOf is n (up to 32) plain bits of state i.
func (c *ravenCoder) bitsOf(i, n uint) uint64 {
	x := c.refill(i)
	c.states[i&7] = x >> n
	return x & (1<<n - 1)
}

func (c *ravenCoder) bits(n uint) uint64 {
	i := c.next
	c.next++
	return c.bitsOf(i, n)
}

// bit is a symbol of one bit; zero is the probability that it is 0.
func (c *ravenCoder) bit(zero *uint16) bool {
	i := c.next
	c.next++
	x := c.refill(i)
	low, p := x&(1<<14-1), uint64(*zero)
	if low < p {
		*zero += (1<<14 - *zero) >> 5
		c.states[i&7] = p*(x>>14) + low
		return false
	}
	*zero -= *zero >> 5
	c.states[i&7] = (1<<14-p)*(x>>14) + low - p
	return true
}

// symbol is a symbol of 4 bits, whose probabilities then move toward it by 1/64 or 1/128 (rate 6
// or 7). They are at most 1<<14, so in all of this none carries into the next.
func (c *ravenCoder) symbol(cdf *ravenCDF, rate uint) uint32 {
	i := c.next
	c.next++
	x := c.refill(i)
	low := x & (1<<14 - 1)

	// The symbol is how many are not above low: with the top bit set, those above keep it when
	// low+1 is taken away. The multiplication adds up a word's four counts in its top one.
	const top = 1 << 15 * ravenEach
	var above [4]uint64
	n := uint64(0)
	for j, v := range cdf {
		above[j] = ((v | top) - (low+1)*ravenEach) & top >> 15
		n += above[j]
	}
	s := uint32(16-n*ravenEach>>48) & 15

	from := uint64(0)
	if s > 0 {
		from = cdf.at(s - 1)
	}
	c.states[i&7] = (cdf.at(s)-from)*(x>>14) + low - from

	// A symbol keeps a probability of at least 32: up to one below s goes toward 32 for each
	// symbol so far, and from s on toward all but 32 for each to come (rounded up, so that the
	// last stays 1<<14). The top bit keeps each difference positive until it is divided.
	toward := uint64(32 * 0x0004_0003_0002_0001)
	rest := uint64(1<<14 - 32*16 + 1<<rate - 1)
	for j, v := range cdf {
		diff := (toward + above[j]*rest | top) - v
		cdf[j] = v + diff>>rate&(0xffff>>rate*ravenEach) - (1<<15>>rate)*ravenEach
		toward += 32 * 4 * ravenEach
	}
	return s
}

// length is a length less the least of its kind: 0 to 330.
func (c *ravenCoder) length(first *ravenCDF, l *ravenLengths, at int) int {
	s := c.symbol(first, 6)
	switch {
	case s <= 9:
		return int(s)
	case s == 10:
		return 10 + int(c.symbol(&l.after10, 6))
	case s == 15:
		return 330
	case s == 14:
		s += c.symbol(&l.after14, 6)
	}
	return int(16*s+c.symbol(&l.second[at], 6)) - 150
}

// start reads the states from the head of a payload.
func (c *ravenCoder) start(payload []byte) bool {
	if len(payload) < 8 {
		return false
	}
	le := binary.LittleEndian
	*c = ravenCoder{words: payload[8 : len(payload)&^3]}
	c.states[0] = uint64(le.Uint32(payload))<<32 | uint64(le.Uint32(payload[4:]))
	for i := 1; i < 8; i++ {
		low := c.bitsOf(0, 32)
		n := uint(c.bitsOf(0, 5))
		c.states[i] = (1<<n|c.bitsOf(0, n))<<32 | low
	}
	return !c.short
}

// block decodes a coded block to out[pos:], and is where it ends. Matches reach back into all of
// out before it.
func (m *ravenModel) block(payload, out []byte, pos int) (int, error) {
	var c ravenCoder
	if !c.start(payload) {
		return 0, errLZRaven
	}
	// The size is told by how it differs from the last block's.
	diff := uint32(0)
	if n := uint(c.bits(5)); n > 0 {
		diff = uint32(c.bits(n) + 1<<n - 1)
	}
	m.size += diff>>1 ^ -(diff & 1)
	if c.short || m.size < 2*lzravenTail || m.size > lzravenBlockSize || int(m.size) > len(out)-pos {
		return 0, errLZRaven
	}
	end := pos + int(m.size)
	coded := end - lzravenTail
	if pos == 0 {
		out[0] = byte(c.bits(8))
		pos = 1
	}
	for pos < coded {
		if c.short {
			return 0, errLZRaven
		}
		at, state := pos&3, m.state
		if c.bit(&m.isMatch[state][at]) {
			top := out[pos-1] >> 6
			var high, low uint32
			if after := ravenMatched[state]; after < 3 {
				was := uint32(out[pos-m.reps[0]])
				if high = c.symbol(&m.matchedHigh[after][top][was>>4], 6); high == was>>4 {
					low = c.symbol(&m.matchedLow[after][was&15], 6)
				} else {
					low = c.symbol(&m.litLow[at][top][high], 7)
				}
			} else {
				high = c.symbol(&m.litHigh[at][top], 7)
				low = c.symbol(&m.litLow[at][top][high], 7)
			}
			out[pos] = byte(high<<4 | low)
			pos++
			m.state = ravenAfterLiteral[state]
			continue
		}

		cmd := c.symbol(&m.cmd[state], 6)
		var length int
		var dist int
		switch {
		case cmd <= 6: // a new distance, of this class
			length = 2 + c.length(&m.matchFirst[cmd][at], &m.matchLen, at)
			d := int(c.symbol(&m.dist[cmd][0], 7))
			low := int(c.symbol(&m.dist[cmd][1], 7))
			if cmd == 0 {
				dist = d<<4 + low + 1
			} else {
				n := uint(d>>2) + 4*uint(cmd)
				dist = (4|d&3)<<(n+2) + int(c.bits(n-2))<<4 + low + 1
			}
			if dist > pos {
				return 0, errLZRaven
			}
			m.reps = [4]int{dist, m.reps[0], m.reps[1], m.reps[2]}
		case cmd == 7: // one byte from the last distance
			length, dist = 1, m.reps[0]
		default: // one of the last four distances again, a short length or a long one
			slot := cmd & 3
			dist = m.reps[slot]
			if cmd < 12 {
				length = 2 + int(c.symbol(&m.repShort[at], 6))
			} else {
				length = 18 + c.length(&m.repFirst[at], &m.repLen, at)
			}
			copy(m.reps[1:slot+1], m.reps[:slot])
			m.reps[0] = dist
		}
		if length > coded-pos {
			return 0, errLZRaven
		}
		// A match may reach into what it writes: each copy doubles what can be copied next.
		from, to := pos-dist, pos+length
		for pos < to {
			pos += copy(out[pos:to], out[from:pos])
		}
		m.state = ravenAfterCommand(cmd, state)
	}
	// The encoder began each state as 1<<32 and four bytes of the tail. That they are such again,
	// and all of the payload is read, is the only check a block has.
	if c.short || len(c.words) != 0 {
		return 0, errLZRaven
	}
	for i, x := range c.states {
		if x>>32 != 1 {
			return 0, errLZRaven
		}
		binary.LittleEndian.PutUint32(out[coded+4*i:], uint32(x))
	}
	return end, nil
}

// lzravenDecode decodes a stream into out and is how many bytes it had. A stream longer than out
// is an error.
func lzravenDecode(out, stream []byte) (int, error) {
	le := binary.LittleEndian
	if len(stream) < 8 || le.Uint32(stream) != lzravenMagic || le.Uint32(stream[4:])<<6 != 0 {
		return 0, errLZRaven
	}
	stream = stream[8:]
	m := newRavenModel()
	type filtered struct {
		start int
		flags uint32
	}
	var filters []filtered
	pos := 0
	for {
		if len(stream) < 4 {
			return 0, errLZRaven
		}
		head := le.Uint32(stream)
		size, flags := int(head>>12), head&0xfff
		stream = stream[4:]
		if size == 0 {
			break
		}
		if size > len(stream) || pos%lzravenBlockSize != 0 {
			return 0, errLZRaven
		}
		if flags&(lzravenARM64|lzravenX86) != 0 {
			filters = append(filters, filtered{pos, flags})
		}
		if flags&lzravenStored != 0 {
			if size > len(out)-pos {
				return 0, errLZRaven
			}
			pos += copy(out[pos:], stream[:size])
		} else {
			var err error
			if pos, err = m.block(stream[:size], out, pos); err != nil {
				return 0, err
			}
		}
		stream = stream[size:]
	}
	// Matches are of the filtered bytes, so the filters are undone only now. A last block that is
	// stored may be longer than others: only as much as they have is filtered, by Apple's decoder too.
	for _, f := range filters {
		block := out[f.start:min(f.start+lzravenBlockSize, pos)]
		if len(block) < 64 {
			continue
		}
		if f.flags&lzravenX86 != 0 {
			relativeX86(block, uint32(f.start))
		}
		if f.flags&lzravenARM64 != 0 {
			relativeARM64(block, uint32(f.start), int(f.flags>>10&3))
		}
	}
	return pos, nil
}

// relativeARM64 makes the targets of BL and ADRP relative again in code that is at base in the
// output and whose words begin phase bytes in. Only those of up to 24 and 20 bits were changed.
func relativeARM64(code []byte, base uint32, phase int) {
	le := binary.LittleEndian
	for i := phase; i+4 <= len(code); i += 4 {
		w, at := le.Uint32(code[i:]), base+uint32(i)
		switch {
		case w>>26 == 0x25 && (w+1<<23)&(3<<24) == 0:
			target := int32((w-at>>2)<<8) >> 8
			le.PutUint32(code[i:], 0x25<<26|uint32(target)&(1<<26-1))
		case w&0x9f000000 == 0x90000000 && (w+1<<22)&(1<<23) == 0:
			// The low two of the 20 bits are held where the instruction has them, but as the top.
			page := uint32(int32(((w>>29&3)<<18|w>>5&(1<<18-1))-at>>12) << 12 >> 12)
			le.PutUint32(code[i:], w&0x9000001f|page&3<<29|page>>2&(1<<19-1)<<5)
		}
	}
}

// relativeX86 is the same of CALL and JMP with a target of 25 bits, held big-endian with its sign
// in the last byte.
func relativeX86(code []byte, base uint32) {
	for i := 0; i+5 <= len(code); {
		if code[i]&0xfe != 0xe8 {
			i++
			continue
		}
		field := code[i+1 : i+5]
		if field[3] != 0 && field[3] != 0xff {
			i += 4
			continue
		}
		target := uint32(field[3]&1)<<24 | uint32(field[0])<<16 | uint32(field[1])<<8 | uint32(field[2])
		binary.LittleEndian.PutUint32(field, uint32(int32((target-base-uint32(i+1))<<7)>>7))
		i += 5
	}
}
