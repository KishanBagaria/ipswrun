package emulator

import (
	"bytes"
	"fmt"
	"path"
	"slices"
	"strings"
)

// CrashMessage is something an image of a process that crashed had left for the crash reporter.
type CrashMessage struct {
	Image   string `json:"image"`
	Message string `json:"message"`
}

// CrashInfo is what the images of the process had left for the crash reporter when a signal of a
// crash ended it. A Mac's crash report takes its "Application Specific Information" from the same
// place, and leaves some of it out: macOS 27.3's has libdispatch's message and cause and abort's,
// and not an assertion's, an exception's or Swift's.
func (p *Process) CrashInfo() []CrashMessage { return p.crashInfo }

const (
	crashTextLimit  = 16 << 10 // of one message; a Swift or Objective-C one may hold a backtrace
	crashImageLimit = 1 << 13  // of dyld's list, which a process that crashed may have written over
)

// crashSignal says whether a signal is one a crash ends a process with.
func crashSignal(sig int) bool {
	switch sig {
	case sigIll, sigTrap, sigAbort, sigEmt, sigFpe, sigBus, sigSegv, sigSys:
		return true
	}
	return false
}

// keepCrashInfo reads, of a process that a crash on t ends, what its images left for the crash
// reporter. A library that gives up says why in its __crash_info section before it traps or
// aborts (CRSetCrashLogMessage): Swift's fatal errors, libdispatch's and malloc's bugs of the
// client, abort() and the like.
//
// Nothing here is a touch of the guest's: no page comes in by it, so that what the run says of
// its memory is the same. A message that was left is in a page that was written, and so is
// there. An image's header need not be, and one of the shared cache's may have to be fetched, so
// only the images on the thread's stack are looked up in the build; of the rest, those whose
// header the process has.
func (p *Process) keepCrashInfo(t *thread) {
	if p.crashInfo != nil || p.imageInfo[0] == 0 {
		return
	}
	// dyld_all_image_infos: version, infoArrayCount, infoArray, notification, two flags, dyld's address.
	infos, ok := p.peek(p.imageInfo[0], 40)
	if !ok {
		return
	}
	onStack := p.stackImages(t)
	look := func(load uint64, name string) {
		if !p.isMapped(load) && !onStack[load] {
			return
		}
		for _, text := range p.crashMessages(load) {
			if m := (CrashMessage{name, text}); !slices.Contains(p.crashInfo, m) {
				p.crashInfo = append(p.crashInfo, m)
			}
		}
	}
	if count, array := uint64(le.Uint32(infos[4:])), le.Uint64(infos[8:]); array != 0 && count <= crashImageLimit {
		list, _ := p.peek(array, count*24) // dyld_image_info: address, path, date
		for ; len(list) >= 24; list = list[24:] {
			name := "?"
			if s, ok := p.peekString(le.Uint64(list[8:]), 1024); ok {
				name = path.Base(s)
			}
			look(le.Uint64(list)&tbiMask, name)
		}
	}
	if dyld := le.Uint64(infos[32:]) & tbiMask; dyld != 0 {
		look(dyld, "dyld")
	}
	for _, m := range p.crashInfo {
		p.note("%s told the crash reporter: %s", m.Image, m.Message)
	}
}

// stackImages are the addresses of the shared cache's images that t's stack goes through.
func (p *Process) stackImages(t *thread) map[uint64]bool {
	reg := p.uc.reg
	if t != p.current && t.ctx != 0 {
		reg = func(id int) uint64 { return p.uc.contextReg(t.ctx, id) }
	}
	images := map[uint64]bool{}
	for _, at := range append([]uint64{reg(regPC), reg(regLR) & 0xFFFFFFFFFFFF}, p.frames(reg(regX29), 64)...) {
		if r := p.findRegion(at); r == nil || r.kind != cacheRegion || p.cache == nil {
			continue
		}
		offset, err := away(p.m.clock, func() (uint64, error) {
			image, offset, err := p.cache.Image(at - p.slide)
			if image == "" {
				offset = 0
			}
			return offset, err
		})
		if err == nil && offset != 0 {
			images[at-offset] = true
		}
	}
	return images
}

// crashMessages are the messages the image at load left in its __crash_info, if any.
func (p *Process) crashMessages(load uint64) []string {
	section, size := p.crashInfoSection(load)
	// crashreporter_annotations_t: version, message, signature, backtrace, message2, thread,
	// dialog mode and, from version 5, the abort's cause. All are 64 bits wide.
	if size < 40 || !p.isMapped(section) {
		return nil
	}
	a, ok := p.peek(section, min(size, 64))
	if !ok {
		return nil
	}
	var said []string
	for _, off := range []int{8, 16, 32} {
		at := le.Uint64(a[off:])
		if at == 0 {
			continue
		}
		if s, ok := p.peekString(at, crashTextLimit); ok {
			if s = strings.TrimSpace(s); s != "" && !slices.Contains(said, s) {
				said = append(said, s)
			}
		}
	}
	if len(a) == 64 && le.Uint64(a) >= 5 {
		if cause := le.Uint64(a[56:]); cause != 0 {
			said = append(said, fmt.Sprintf("Abort Cause %d", cause)) // in a Mac's crash report's words
		}
	}
	return said
}

// crashInfoSection is where the __crash_info section of the image at load is, and how long, by
// the image's load commands; 0 and 0 if it has none.
func (p *Process) crashInfoSection(load uint64) (addr, size uint64) {
	h, ok := p.peek(load, 32)
	if !ok || le.Uint32(h) != 0xFEEDFACF {
		return 0, 0
	}
	cmds, ok := p.peek(load+32, uint64(min(le.Uint32(h[20:]), 1<<20)))
	if !ok {
		return 0, 0
	}
	var text uint64
	for n := le.Uint32(h[16:]); n > 0 && len(cmds) >= 8; n-- {
		cmd, length := le.Uint32(cmds), le.Uint32(cmds[4:])
		if length < 8 || uint64(length) > uint64(len(cmds)) {
			break
		}
		if cmd == 0x19 && length >= 72 { // LC_SEGMENT_64
			if fixedString(cmds[8:24]) == "__TEXT" {
				text = le.Uint64(cmds[24:])
			}
			for s := cmds[72:length]; len(s) >= 80; s = s[80:] {
				if fixedString(s[:16]) == "__crash_info" {
					addr, size = le.Uint64(s[32:]), le.Uint64(s[40:])
				}
			}
		}
		cmds = cmds[length:]
	}
	if size == 0 {
		return 0, 0
	}
	return addr + load - text, size
}

// fixedString is a name in a field of a fixed length, which it may fill.
func fixedString(b []byte) string {
	name, _, _ := bytes.Cut(b, []byte{0})
	return string(name)
}

// peek is the guest's memory as the process would read it, without its being read: a page it has
// not touched is looked up in what backs it and stays untouched. False where there is no memory,
// or what backs it cannot be had.
func (p *Process) peek(addr, n uint64) ([]byte, bool) {
	addr &= tbiMask
	if n > vaLimit || addr+n > vaLimit {
		return nil, false
	}
	out := make([]byte, 0, n)
	for n > 0 {
		in := addr & (pageSize - 1)
		k := min(n, pageSize-in)
		if p.isMapped(addr) {
			b, err := p.uc.memRead(addr, int(k))
			if err != nil {
				return nil, false
			}
			out = append(out, b...)
		} else {
			page, ok := p.peekPage(addr - in)
			if !ok {
				return nil, false
			}
			out = append(out, page[in:in+k]...)
		}
		addr, n = addr+k, n-k
	}
	return out, true
}

// peekPage is what a page the process has not touched would hold if it did.
func (p *Process) peekPage(page uint64) ([]byte, bool) {
	r := p.findRegion(page)
	if r == nil {
		return nil, false
	}
	var data []byte
	var err error
	switch off := r.off + (page - r.start); {
	case r.kind == cacheRegion:
		key := cachePage{p.cache, page - p.slide, p.slide}
		if data = p.m.cachePages[key]; data == nil {
			data, err = away(p.m.clock, func() ([]byte, error) { return p.cache.Page(key.addr, pageSize, key.slide) })
		}
	case r.kind != fileRegion:
		return nil, false // memory nothing was put in, or that others share: nothing a message is in
	case r.file != nil:
		data, err = away(p.m.clock, func() ([]byte, error) { return r.file.Pread(int64(off), pageSize) })
	case off < uint64(len(r.data)):
		data = r.data[off:min(off+pageSize, uint64(len(r.data)))]
	}
	if err != nil {
		return nil, false
	}
	if len(data) < pageSize {
		data = append(slices.Clone(data), make([]byte, pageSize-len(data))...)
	}
	return data, true
}

// peekString is the string at addr, cut at limit bytes.
func (p *Process) peekString(addr uint64, limit int) (string, bool) {
	var out []byte
	for len(out) < limit {
		at := addr + uint64(len(out))
		b, ok := p.peek(at, min(uint64(limit-len(out)), pageSize-at&(pageSize-1)))
		if !ok {
			return "", false
		}
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return strings.ToValidUTF8(string(append(out, b[:i]...)), "�"), true
		}
		out = append(out, b...)
	}
	return strings.ToValidUTF8(string(out), "�") + "…", true
}
