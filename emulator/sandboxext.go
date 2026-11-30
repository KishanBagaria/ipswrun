package emulator

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	pathpkg "path"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"
)

// A sandbox extension is leave to use a file, which one process has the kernel write out as a
// text (a token) and hands to another, and which that one gives back to the kernel to have the
// leave (sandbox_extension_issue_file, sandbox_extension_consume, sandbox_extension_release):
// how a program that asks cfprefsd for the preferences in a file of its own lets the daemon
// read it. They are the sandbox extension's calls 5, 6 and 7, in no source, and were measured
// on macOS 27.2 (tests/kernel/system/sandboxext.c).
//
// No process here is confined (see limits.md), so the leave changes nothing: what is kept is
// what a process can ask about, which is whether a token is one this kernel wrote, and, of a
// process that has put a profile on, which tokens it holds.

// extensions are the tokens a process that has put on a sandbox profile holds, each under the
// number it was told, and how many times it holds it. A process that has put none on has
// none of this and is told 0 for any token. A copy of the process, and the program it becomes,
// hold them with it and not each their own: what one lets go of the other holds no more, as
// measured, and a program it starts beside itself likewise.
type extensions struct {
	last int64
	held map[int64]*heldExtension
}

type heldExtension struct {
	token string
	times int
}

// confine is a process putting a sandbox profile on, which confines nothing here: from then
// on it holds the tokens it takes.
func (p *Process) confine() {
	if p.extensions == nil {
		p.extensions = &extensions{held: map[int64]*heldExtension{}}
	}
}

// extensionKey is what this kernel signs its tokens with. A Mac's kernel has one of its own
// that no process sees.
var extensionKey = sha256.Sum256([]byte("ipswrun sandbox extension"))

func signed(text string) string {
	mac := hmac.New(sha256.New, extensionKey[:])
	mac.Write([]byte(text))
	return hex.EncodeToString(mac.Sum(nil)) + ";" + text
}

// written says whether a token is one this kernel wrote, whole and unchanged.
func written(token string) bool {
	return len(token) > 65 && token[64] == ';' && signed(token[65:]) == token
}

// text is the bytes at a place in a process's memory up to the one that ends them, as they
// are, and whether that one was found within so many.
func (p *Process) text(addr, most uint64) ([]byte, bool) {
	var out []byte
	for uint64(len(out)) < most {
		at := addr + uint64(len(out))
		chunk := p.read(at, min(most-uint64(len(out)), pageSize-at&(pageSize-1)))
		if i := bytes.IndexByte(chunk, 0); i >= 0 {
			return append(out, chunk[:i]...), true
		}
		if len(chunk) == 0 {
			break
		}
		out = append(out, chunk...)
	}
	return out, false
}

// guarded are the folders of a home that a Mac's token says something else of than of any
// other (see sandboxIssue), and the one it gives no token for.
var guarded = []string{"Documents", "Desktop", "Downloads", "Movies", "Music", "Library/Mobile Documents", ".Trash"}

// sandboxIssue is the sandbox's call 5, {a class, a kind, what it is of, flags, where the token
// goes (16368 bytes, which the call is not told), a pid, its version}: a token for a file. As
// measured of a process that is not confined: any class of at most 254 bytes is taken, even
// none (ENAMETOOLONG of a longer one); the file need not be there if the directory it would
// be in is (ENOENT otherwise, of no path, and of a name that is not there and is written as a
// directory); no arguments is EFAULT, no class or no path EINVAL, a kind there is not (9)
// EINVAL, the flag 4 ENOTSUP, a path of more than 1100 bytes ENAMETOOLONG (taken to be so
// from 1024, as of every path), and nowhere to write the token EFAULT, which is looked at last.
//
// The token is a text of fields with semicolons between them, which a program hands on and
// does not read: a signature of the rest in 64 hex digits, 00, the flags, two fields of
// nothing, the length of the class and the class, whether the file is there (01, 00), the
// device and the number of the file, or of its directory if it is not there, as stat says them
// of a file of the data volume, a field that is 01 of most files there, and the path with its
// links followed, its letters taken apart from their accents and made small. That one field
// is something else (3a, 7a, 5c, 7f, 80, 63) of the folders of a home that are guarded, 02 or
// 1f of a file with the flag not to be unlinked, 03 of the system volume, where the device is
// not what stat says either, and 0a under /private/var/empty, by rules that were not found:
// those stop, as do a path with a link in it (a Mac's token names where it leads) or with a
// letter that is not ASCII, the other kinds (which are not of files), other flags, and a
// token for another process.
func (p *Process) sandboxIssue(a []uint64) int64 {
	if a[2] == 0 {
		return -eFAULT
	}
	w := p.read(a[2], 56)
	class, kind, subject, flags, buffer, pid, version := le.Uint64(w), le.Uint64(w[8:]), le.Uint64(w[16:]), le.Uint64(w[24:]), le.Uint64(w[32:]), le.Uint64(w[40:]), le.Uint64(w[48:])
	switch {
	case kind == 9, class == 0, subject == 0:
		return -eINVAL
	case kind != 0:
		p.unimplemented(fmt.Sprintf("a sandbox extension of kind %d, which is not for a file", kind), a)
		return -eNOSYS
	case flags == 4:
		return -eNOTSUP
	case flags != 0 && flags != 0x10 || pid != 0 || version != 0:
		p.unimplemented(fmt.Sprintf("a sandbox extension with flags %#x for the process %d", flags, int64(pid)), a)
		return -eNOSYS
	}
	name, ended := p.text(class, 255)
	named, short := p.text(subject, 1024)
	path := string(named)
	switch {
	case !ended, !short:
		return -eNAMETOOLONG
	case path == "":
		return -eNOENT
	case !utf8.ValidString(path) || strings.ContainsFunc(path, func(r rune) bool { return r >= 0x80 }):
		p.unimplemented("a sandbox extension for a path with a letter that is not ASCII", a)
		return -eNOSYS
	}
	there := "01"
	of := path
	_, _, errno := p.changeable(path, true)
	if errno == -eNOENT { // not there: its directory is what the token is of
		if asDirectory(path) {
			return errno
		}
		there, of = "00", pathpkg.Dir(p.absolute(path))
		if _, _, errno = p.changeable(of, true); errno == -eNOENT {
			return errno
		}
	}
	if errno == -eNOTDIR {
		return errno
	}
	t, info, described := p.describePath("stat", of, true)
	whole := p.absolute(path)
	switch {
	case errno != 0, described != 0, info.flags != 0, t.root == nil:
		p.unimplemented("a sandbox extension for a file that is not the guest's own, or has flags: "+path, a)
		return -eNOSYS
	case slices.ContainsFunc(guarded, func(folder string) bool { return under(whole, p.m.user.home+"/"+folder) }):
		p.unimplemented("a sandbox extension for a file in a folder of the home that a Mac guards: "+path, a)
		return -eNOSYS
	}
	for step := t.rel; step != "." && step != "/" && step != ""; step = pathpkg.Dir(step) { // no link on the way, nor at its end
		var st syscall.Stat_t
		if statInRoot(t.root, step, false, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
			p.unimplemented("a sandbox extension for a path with a link in it: "+path, a)
			return -eNOSYS
		}
	}
	if buffer == 0 {
		return -eFAULT
	}
	token := signed(fmt.Sprintf("00;00000000;00000000;00000000;%016x;%s;%s;%08x;%016x;01;%s", len(name), name, there, info.dev, info.ino, strings.ToLower(whole)))
	p.write(buffer, str(token))
	return 0
}

// sandboxConsume is the sandbox's call 6, {a token, its length with the byte that ends it,
// where the number it is held under goes}. As measured: a token that this kernel did not write,
// or that was changed or cut short, is EINVAL; a length that does not reach its end
// ENAMETOOLONG, and nothing past its end is read; no length is EINVAL, as is one from 1<<27,
// and one from 1<<31 ENOMEM (between 1<<26, which is taken, and 1<<27 it was not found where
// the one becomes the other: such a length stops); no arguments, and nowhere for the number of
// a token that is one, EFAULT. Whether its file is still there is not asked. A process that is
// not confined is told 0. One that has put a profile on is told a number, from 1 and each new
// one the next; a token it holds already is held once more under the same number.
func (p *Process) sandboxConsume(a []uint64) int64 {
	if a[2] == 0 {
		return -eFAULT
	}
	w := p.read(a[2], 24)
	length, out := le.Uint64(w[8:]), le.Uint64(w[16:])
	switch {
	case length == 0:
		return -eINVAL
	case length >= 1<<31:
		return -eNOMEM
	case length >= 1<<27:
		return -eINVAL
	case length > 1<<26:
		p.unimplemented("a sandbox extension taken with a length between 1<<26 and 1<<27", a)
		return -eNOSYS
	}
	text, ended := p.text(le.Uint64(w), length)
	switch {
	case !ended:
		return -eNAMETOOLONG
	case !written(string(text)):
		return -eINVAL
	case out == 0:
		return -eFAULT
	}
	token, number := string(text), int64(0)
	if e := p.extensions; e != nil {
		for n, h := range e.held {
			if h.token == token {
				number = n
				h.times++
			}
		}
		if number == 0 {
			e.last++
			number = e.last
			e.held[number] = &heldExtension{token, 1}
		}
	}
	p.write(out, le64(uint64(number)))
	return 0
}

// sandboxRelease is the sandbox's call 7, {a number}: a token held under it is held once less.
// As measured: of a process that is not confined any number is taken; of one that is, 0 is
// taken and a number it holds nothing under is EINVAL; no arguments is EFAULT.
func (p *Process) sandboxRelease(a []uint64) int64 {
	if a[2] == 0 {
		return -eFAULT
	}
	number := int64(p.u64(a[2]))
	e := p.extensions
	if e == nil || number == 0 {
		return 0
	}
	h := e.held[number]
	if h == nil {
		return -eINVAL
	}
	if h.times--; h.times == 0 {
		delete(e.held, number)
	}
	return 0
}
