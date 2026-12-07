package emulator

import (
	"crypto/aes"
	"crypto/cipher"
)

// The virtual platform's AES engine (aes,s8000; Virtualization's AppleAesEngine, as its VM
// service carries it out, read from its code, macOS 27.2): two pages of registers, the engine's
// and the power manager's security register, and a command FIFO the guest pushes words to,
// each command carried out, in order, within the write that completes it while the engine runs.
//
// The engine's registers, 32 bits each: 0x08 control (bit 0 runs it, bit 1 stops it), 0x0c
// status (0x3f80 from reset, bit 6 while it runs), 0x18 interrupt status (written ones clear),
// 0x1c interrupt enable, 0x20 watermark (its low byte), 0x24 the FIFO's state (bit 1 empty, bit
// 2 full, bits 8-15 the words it holds, 16-22 and 24-30 where it is read and written), 0x30
// the last flag, and 0x200 the FIFO. Interrupt status bit 0 is whether the FIFO holds fewer
// words than the watermark, bit 5 that a flag asked to interrupt; the line is raised while
// status and enable share a bit. The security register (offset 0 of its page) keeps the bits
// written to it, which disable hardware keys; the host does not consult them.
//
// Commands, by their first word's top four bits: 1 a key for one of two slots (bit 27), a
// hardware key (bits 24-26: 1 UID, 2 GID0, 3 GID1, CBC only) or the guest's own of 128, 192 or
// 256 bits (bits 22-23) in the words that follow, to encrypt (bit 20) or decrypt in ECB, CBC
// or CTR (bits 16-17); 2 an IV for one of four contexts (bits 26-27); 3 the descrambler's key; 5
// to encrypt or decrypt a length (bits 0-23, a multiple of 16) from one physical address to
// another, each of 40 bits, with a key slot (bit 27) and an IV context (bits 25-26), which the
// operation does not change; 6 to store an IV context (bits 16-17) to memory; and 8 a flag
// (bits 0-15, to register 0x30), which interrupts if bit 27 is set. Anything else the host
// does not carry out, and stops the machine; so does the run here.
//
// The keys: a VM without a key of its own stored with it has UID 01 then 31 zeros, GID0 02 and
// GID1 03 likewise; the host's own descrambler (function 1) is the host's hardware's, which no
// model here has.

const (
	aesEngineSize    = 0x4000
	aesStatusReset   = 0x3f80
	aesStatusRunning = 0x40
	aesFIFOWords     = 128
	aesIntFIFO       = 1 << 0
	aesIntFlag       = 1 << 5
)

type avpAESSlot struct {
	key     []byte
	encrypt bool
	mode    uint32 // 0 ECB, 1 CBC, 2 CTR
	fn      uint32
}

type avpAES struct {
	k                     *kextHost
	status, intStatus     uint32
	intEnable, watermarks uint32
	flag, disable         uint32
	fifo                  [aesFIFOWords]uint32
	rd, wr, level         uint32
	uid, gid0, gid1, dsb  [32]byte
	slots                 [2]avpAESSlot
	ivs                   [4][16]byte
	irq                   bool // the line's level
	line                  int  // its interrupt, the device tree's (-1 if it gives none)
}

func newAVPAES(k *kextHost) *avpAES {
	d := &avpAES{k: k, status: aesStatusReset, line: -1}
	if device := k.m.device(); device != nil {
		if io := device.child("arm-io"); io != nil {
			if aes := io.child("aes"); aes != nil {
				if raw, ok := property(aes.loaded, "interrupts"); ok && len(raw) >= 4 {
					d.line = int(le.Uint32(raw))
				}
			}
		}
	}
	d.uid[0], d.gid0[0], d.gid1[0] = 1, 2, 3
	return d
}

// avpAESSecurity is the power manager's security register page.
type avpAESSecurity struct{ d *avpAES }

func (s avpAESSecurity) read(off uint64, size int) uint64 {
	if off != 0 || size != 4 {
		s.d.unhandled("read", off, size)
	}
	return uint64(s.d.disable)
}

func (s avpAESSecurity) write(off uint64, size int, v uint64) {
	if off != 0 || size != 4 {
		s.d.unhandled("write", off, size)
	}
	// limit(diverge): VirtualMac2,1 AES security register records hardware-key disable bits without consulting them.
	s.d.disable |= uint32(v) & 0xf
}

func (d *avpAES) unhandled(what string, off uint64, size int) {
	stopKind(StopUnimplemented, "kext the virtual platform's AES engine: a %s of %d bytes of register %#x, which the host does not handle\n%s", what, size, off, d.k.backtrace())
}

func (d *avpAES) fifoStatus() uint32 {
	s := d.level<<8 | d.rd<<16 | d.wr<<24
	if d.level == 0 {
		s |= 1 << 1
	}
	if d.level == aesFIFOWords {
		s |= 1 << 2
	}
	return s
}

func (d *avpAES) read(off uint64, size int) uint64 {
	if size != 4 {
		d.unhandled("read", off, size)
	}
	switch off {
	case 0x0c:
		return uint64(d.status)
	case 0x18:
		return uint64(d.intStatus)
	case 0x1c:
		return uint64(d.intEnable)
	case 0x20:
		return uint64(d.watermarks)
	case 0x24:
		return uint64(d.fifoStatus())
	case 0x30:
		return uint64(d.flag)
	}
	d.unhandled("read", off, size)
	return 0
}

func (d *avpAES) write(off uint64, size int, v uint64) {
	if size != 4 {
		d.unhandled("write", off, size)
	}
	w := uint32(v)
	switch off {
	case 0x08:
		if w&0xc != 0 {
			d.unhandled("write of control bits 2 and 3", off, size)
		}
		if w&2 != 0 {
			d.status &^= aesStatusRunning
		}
		if w&1 != 0 {
			d.status |= aesStatusRunning
			d.update()
			d.drain()
		}
	case 0x18:
		d.intStatus &^= w
		d.update()
	case 0x1c:
		d.intEnable = w
		d.update()
	case 0x20:
		d.watermarks = w
		d.update()
		d.drain()
	case 0x200:
		if d.level == aesFIFOWords {
			d.unhandled("push to a full FIFO", off, size)
		}
		d.fifo[d.wr] = w
		d.wr = (d.wr + 1) % aesFIFOWords
		d.level++
		d.update()
		d.drain()
	default:
		d.unhandled("write", off, size)
	}
}

// update recomputes interrupt status bit 0 and the line.
func (d *avpAES) update() {
	d.intStatus &^= aesIntFIFO
	if d.level < d.watermarks&0xff {
		d.intStatus |= aesIntFIFO
	}
	d.irq = d.intStatus&d.intEnable != 0
	if d.k.gic != nil && d.line >= 0 && d.line < gicLines {
		d.k.gic.setLevel(d.line, d.irq)
	} else if d.irq {
		stopKind(StopUnimplemented, "kext the virtual platform's AES engine: its interrupt is raised, and the device tree gives it no line the host's GIC has\n%s", d.k.backtrace())
	}
}

// drain carries out the complete commands the FIFO holds while the engine runs.
func (d *avpAES) drain() {
	for d.status&aesStatusRunning != 0 {
		words := d.next()
		if words == nil {
			return
		}
		d.rd = (d.rd + uint32(len(words))) % aesFIFOWords
		d.level -= uint32(len(words))
		d.execute(words)
		d.update()
	}
}

// next is the command at the FIFO's head, if all its words are there.
func (d *avpAES) next() []uint32 {
	// The host finds the next command where the FIFO is read up to where it is written: full,
	// they meet, and it finds none.
	if d.level == 0 || d.level == aesFIFOWords {
		return nil
	}
	h := d.fifo[d.rd]
	var n uint32
	switch h >> 28 {
	case 1:
		if h>>24&7 != 0 {
			n = 1
		} else {
			if h>>21&1 != 0 {
				stopKind(StopUnimplemented, "kext the virtual platform's AES engine: a wrapped key of the guest's own, which the host does not carry out\n%s", d.k.backtrace())
			}
			switch h >> 22 & 3 {
			case 0:
				n = 5
			case 1:
				n = 7
			case 2:
				n = 9
			default:
				stopKind(StopUnimplemented, "kext the virtual platform's AES engine: a key of length 3, which the host does not carry out\n%s", d.k.backtrace())
			}
		}
	case 2:
		n = 5
	case 3:
		n = 9
	case 5:
		n = 4
	case 6:
		n = 2
	case 8:
		n = 1
	default:
		stopKind(StopUnimplemented, "kext the virtual platform's AES engine: command %d, which the host does not carry out\n%s", h>>28, d.k.backtrace())
	}
	if d.level < n {
		return nil
	}
	words := make([]uint32, n)
	for i := range words {
		words[i] = d.fifo[(d.rd+uint32(i))%aesFIFOWords]
	}
	return words
}

func wordsBytes(words []uint32) []byte {
	b := make([]byte, 0, 4*len(words))
	for _, w := range words {
		b = le.AppendUint32(b, w)
	}
	return b
}

func (d *avpAES) execute(words []uint32) {
	k := d.k
	h := words[0]
	switch h >> 28 {
	case 1:
		slot := &d.slots[h>>27&1]
		bits := [...]int{128, 192, 256, 0}[h>>22&3]
		mode, fn := h>>16&3, h>>18&3
		slot.encrypt = h>>20&1 != 0
		switch sel := h >> 24 & 7; sel {
		case 0:
			if mode == 3 || fn&1 != 0 {
				stopKind(StopUnimplemented, "kext the virtual platform's AES engine: a key in mode %d, function %d, which the host does not carry out\n%s", mode, fn, k.backtrace())
			}
			slot.key = wordsBytes(words[1:])[:bits/8]
			slot.mode, slot.fn = mode, fn/2
		case 1, 2, 3:
			if mode != 1 || fn != 0 {
				stopKind(StopUnimplemented, "kext the virtual platform's AES engine: a hardware key in mode %d, function %d, which the host does not carry out\n%s", mode, fn, k.backtrace())
			}
			key := [...]*[32]byte{nil, &d.uid, &d.gid0, &d.gid1}[sel]
			slot.key = append([]byte(nil), key[:bits/8]...)
			slot.mode, slot.fn = 1, 0
		default:
			stopKind(StopUnimplemented, "kext the virtual platform's AES engine: key select %d, which the host does not carry out\n%s", sel, k.backtrace())
		}
	case 2:
		copy(d.ivs[h>>26&3][:], wordsBytes(words[1:5]))
	case 3:
		copy(d.dsb[:], wordsBytes(words[1:9]))
	case 5:
		n := uint64(h & 0xffffff)
		if n == 0 || n%16 != 0 {
			stopKind(StopUnimplemented, "kext the virtual platform's AES engine: a length of %#x, which the host does not carry out\n%s", n, k.backtrace())
		}
		src := uint64(words[1]>>16&0xff)<<32 | uint64(words[2])
		dst := uint64(words[1]&0xff)<<32 | uint64(words[3])
		slot, iv := &d.slots[h>>27&1], d.ivs[h>>25&3]
		if slot.fn != 0 {
			stopKind(StopUnimplemented, "kext the virtual platform's AES engine: the descrambler, which is the host's own hardware's\n%s", k.backtrace())
		}
		in, err := k.dmaRead(src, n)
		if err != nil {
			stopKind(StopUnimplemented, "kext the virtual platform's AES engine: %v\n%s", err, k.backtrace())
		}
		block, err := aes.NewCipher(slot.key)
		if err != nil {
			stopKind(StopUnimplemented, "kext the virtual platform's AES engine: a key of %d bytes\n%s", len(slot.key), k.backtrace())
		}
		out := make([]byte, n)
		switch slot.mode {
		case 0:
			for i := uint64(0); i < n; i += 16 {
				if slot.encrypt {
					block.Encrypt(out[i:], in[i:])
				} else {
					block.Decrypt(out[i:], in[i:])
				}
			}
		case 1:
			if slot.encrypt {
				cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(out, in)
			} else {
				cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(out, in)
			}
		case 2:
			cipher.NewCTR(block, iv[:]).XORKeyStream(out, in)
		}
		if err := k.dmaWrite(dst, out); err != nil {
			stopKind(StopUnimplemented, "kext the virtual platform's AES engine: %v\n%s", err, k.backtrace())
		}
	case 6:
		to := uint64(h&0xff)<<32 | uint64(words[1])
		if err := k.dmaWrite(to, d.ivs[h>>16&3][:]); err != nil {
			stopKind(StopUnimplemented, "kext the virtual platform's AES engine: %v\n%s", err, k.backtrace())
		}
	case 8:
		if h>>26&1 != 0 {
			stopKind(StopUnimplemented, "kext the virtual platform's AES engine: a flag with bit 26, which the host does not carry out\n%s", k.backtrace())
		}
		d.flag = h & 0xffff
		if h>>27&1 != 0 {
			d.intStatus |= aesIntFlag
		}
	}
}

// avpAESAt is where each device's AES engine and its security register are in physical memory:
// the virtual platform's, as its VM service places them.
var avpAESAt = map[string][2]uint64{"VirtualMac2,1": {0x30220000, 0x30230000}}
