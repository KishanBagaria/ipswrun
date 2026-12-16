package emulator

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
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
// File access is not confined here (see limits.md), so the leave changes nothing: what is kept is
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

// The profile belongs to the process. Its extension table may be shared.
func (p *Process) confine(profile sandboxProfile) {
	p.regRules = nil
	if p.extensions == nil {
		p.extensions = &extensions{held: map[int64]*heldExtension{}}
		p.profile = profile
	} else {
		p.profile = sandboxProfile{Multiple: true}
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

// trash is the folder of a home that a Mac gave no token for where the others it guards
// (Documents, Desktop, Downloads, Movies, Music, the cloud's) were given theirs, and gave one
// for where the asker had leave to all the disk: so it stops.
const trash = ".Trash"

// firstClassNumber is the number the first storage class met is given here. A Mac numbers the
// classes as it first meets them after it starts (as measured where the system's protection is
// off: classes not met before were given the next numbers in the order asked, by a user and by
// root, and one class had two numbers on two starts), and has met many by the time a program
// can ask, so that what a Mac just started would give the first is not known: 01 is of a file
// with no class, and 02 and 03 were of files the map gives none (with flags, and of the
// system volume) on every start, so here they go on from those.
const firstClassNumber = 4

// storageClass is the field of a file's token that numbers its storage class: 01 of a file
// with none. Which class a path is of is the kernel's own map (see storageclass.go), and what
// the map asks of a file is answered as it was measured on macOS 27.2.1, with the system's
// protection on and as a user, by the tokens of files that differ in one thing:
//
//	the home is the asker's own, as a user. What root is told of its own home and of a
//	user's could be measured only with the protection off, where no home is one to the map
//	(a user's Documents and a group's container are of no class there, to the user and to
//	root): so root is told of no home;
//	the path from where its volume is mounted is the path itself, but for one of the data
//	volume by where that is mounted (/System/Volumes/Data/.Trashes is the Trash's as /.Trashes
//	is);
//	a file of the Mac's own disk is of a local file system, and of no disk image, removable
//	disk, backup, enterprise volume or file provider;
//	a file is in an app's container if a folder it is in, or is, was made one (see
//	containers.go). On a Mac a real container's Data folder and what is in it are, and the
//	container's own folder, its list of what it is and a folder beside Data are not, nor is a
//	folder nothing made one, even shaped and marked as one; and the folder the release's
//	containermanagerd makes a container of is that Data folder. Making one could not be done
//	natively where the protection is on, so the two were not seen in one place;
//	a folder named as an app is one or is not, by what was not found (one of two apps
//	installed was), and stops if the class hangs on it;
//	no file was under an app's data protection.
//
// Anything else the map asks is asked both ways, and stops only if the class hangs on it. With
// the protection on a Mac was also seen to say 00 of some classes (of an app's bundle, of the
// files an administrator keeps, of a few daemons' folders), to a user's own program and to
// Apple's, where one with it off numbered the same classes: what decides that is not known,
// and here every class is numbered. On an iPhone none of this could be measured, nor of a
// kernel whose map is none or is not as the one read (macOS 11 and 12): there a path in a
// container or a guarded folder of the home stops, and any other is of no class.
func (p *Process) storageClass(whole, of string, a []uint64) (int, bool) {
	stop := func(why string) (int, bool) {
		p.unimplemented("a sandbox extension for a file whose storage class is not known ("+why+"): "+whole, a)
		return 0, false
	}
	m := p.m
	unmeasured := func(where string) (int, bool) { // as before the map was read: 01, but where a Mac with a map says something else
		for _, folder := range []string{"Documents", "Desktop", "Downloads", "Movies", "Music", "Library/Mobile Documents", "Library/Containers", "Library/Group Containers", "Library/Daemon Containers"} {
			if under(whole, m.user.home+"/"+folder) {
				return stop("not measured " + where)
			}
		}
		return 1, true
	}
	if p.cache.Platform.Embedded() {
		return unmeasured("on an iPhone")
	}
	if !m.classMapRead {
		m.classMapRead = true
		m.classMap, m.classMapErr = away(m.clock, func() (*classMap, error) { // the host's work, not the guest's time
			if m.cfg.KernelReading == nil {
				return nil, errNoClassMap
			}
			names, err := cacheFilterNames(m.cfg.Cache)
			if err != nil {
				return nil, err
			}
			kept, err := m.cfg.KernelReading(storageClassReading, func(kc []byte) ([]byte, error) { return kernelClassMap(kc, names) })
			if err != nil {
				return nil, err
			}
			return openClassMap(kept, names)
		})
		p.note("  the kernel's map of storage classes: %v", m.classMapErr)
	}
	if m.classMap == nil { // none, or one that is not as the one read (macOS 11 and 12)
		return unmeasured("of a kernel whose map of storage classes was not read")
	}
	lower := strings.ToLower(whole)
	ownMount := func() bool { // on a mount of the run's own, which is no volume of a Mac's
		for _, mt := range p.mounts {
			if under(whole, mt.guest) {
				return mt.dataOn == 0 && !mt.isPreboot()
			}
		}
		return false
	}()
	home := strings.ToLower(m.user.home)
	name, err := m.classMap.class([]byte(lower), classAsk{
		homeLen: len(home),
		home: func(path []byte, at int) (bool, error) {
			return p.uid == m.user.uid && strings.HasPrefix(string(path[at:]), home), nil
		},
		relative: func() ([]byte, error) {
			if ownMount {
				return nil, unknownClass{"where a mount of the run's own is mounted"}
			}
			for _, mount := range []string{strings.ToLower(dataMount), strings.ToLower(preboot)} {
				if rest, ok := strings.CutPrefix(lower, mount+"/"); ok {
					return []byte("/" + rest), nil
				}
			}
			return []byte(lower), nil
		},
		attribute: func(name string) (bool, error) {
			switch name {
			case "local-filesystem":
				if !ownMount {
					return true, nil
				}
			case "time-machine-backup", "time-machine-device", "removable-media", "removable-device", "disk-image", "disk-image-device", "disk-image-backing-store", "apfs-enterprise-volume", "fileprovider-owned":
				if !ownMount {
					return false, nil
				}
			case "app-data-protection":
				return false, nil
			case "app-container":
				return p.inContainer(of), nil
			case "app-bundle":
				if !strings.Contains(lower+"/", ".app/") {
					return false, nil
				}
			}
			return false, unknownClass{"whether the file is " + name}
		},
	})
	switch {
	case err != nil:
		return stop(err.Error())
	case name == "":
		return 1, true
	}
	if m.classNumbers == nil {
		m.classNumbers = map[string]int{}
	}
	n, met := m.classNumbers[name]
	if !met {
		if n = firstClassNumber + len(m.classNumbers); n > 0xff {
			return stop("more classes met than were seen numbered")
		}
		m.classNumbers[name] = n
		p.note("  the storage class %s is numbered %#x", name, n)
	}
	return n, true
}

// toProcess are the flags of a token for a process by its pid and version (an audit token's,
// sandbox_extension_issue_file_to_process), which a Mac's token says back after the 00.
const toProcess = 0x30000

// canonicalPath is SANDBOX_EXTENSION_CANONICAL: the path must be the file's own as written.
// It is not said in the token (as measured).
const canonicalPath = 0x2

// noStorageClass is the flag (0x40, which iconservicesagent gives) that leaves the file's storage
// class out of the token: its field is 00, of a file of the data volume, the system volume, an
// app, Documents and one that is not there, for the caller and for a process by its audit token,
// as measured (macOS 27.3, tests/kernel/system/sandboxflags.c).
const noStorageClass = 0x40

// systemClassNumber is the class field of a token for a file of the system volume (see
// firstClassNumber).
const systemClassNumber = 3

// linksIn says whether a name on the way to an absolute path is a symbolic link, and whether
// the last one is.
func (p *Process) linksIn(path string) (through, last bool) {
	walk := ""
	names := strings.Split(strings.Trim(path, "/"), "/")
	for i, name := range names {
		if name == "" || name == "." {
			continue
		}
		walk += "/" + name
		if _, info, errno := p.describePath("lstat", walk, false); errno == 0 && info.mode&syscall.S_IFMT == syscall.S_IFLNK {
			if i == len(names)-1 {
				return through, true
			}
			through = true
		}
	}
	return through, last
}

// tokenWhom is the token's fields of the process it is for: its flags, pid and version, or
// nothing of a token for the caller.
func (p *Process) tokenWhom(to *Process, byPid bool) string {
	switch {
	case to != nil:
		return fmt.Sprintf("%08x;%08x;%08x", toProcess, to.pid, to.version)
	case byPid:
		return fmt.Sprintf("%08x;%08x;%08x", toProcess, 0, 0)
	}
	return "00000000;00000000;00000000"
}

// toPid are the flags of a token asked for a process by its pid alone
// (sandbox_extension_issue_file_to_process_by_pid).
const toPid = 0x10000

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
// 1f of a file with the flag not to be unlinked (of /private/var/folders 02, and 1f of a user's
// folder there, its T and C and a name not there in it, where a file or folder without the
// flag in T is 01: the flag, not the path, as measured on macOS 27.2.1), 03 of the system volume, where the device is
// not what stat says either, and 0a under /private/var/empty, by rules that were not found:
// those stop, as do a path with a link in it (a Mac's token names where it leads) or with a
// letter that is not ASCII, the other kinds (which are not of files), and other flags.
//
// A token for a process by its pid and the version of it (sandbox_extension_issue_file_to_process,
// whose library asks with the flags 0x30000 whatever flags it is given) says those flags, the
// pid and the version, in 8 hex digits each, where a token for the caller has nothing; a
// version that is not the process's is ESRCH. As measured, of the caller itself and of a child,
// for a user and for root (tests/kernel/system/sandboxto.c). Taken to be ESRCH too, and not
// measured: a pid no process has. Stopping: a user's token for another user's process.
//
// A token for a process by its pid alone (sandbox_extension_issue_file_to_process_by_pid, the
// flags 0x10000, with or without 0x10) says the same of it as one by its audit token, whatever
// version is given with it and whoever's the process is; a pid no process has is ESRCH, and
// no pid at all is taken and said as it is, with no version
// (tests/kernel/system/sandboxto.c).
func (p *Process) sandboxIssue(a []uint64) int64 {
	if a[2] == 0 {
		return -eFAULT
	}
	w := p.read(a[2], 56)
	class, kind, subject, flags, buffer, pid, version := le.Uint64(w), le.Uint64(w[8:]), le.Uint64(w[16:]), le.Uint64(w[24:]), le.Uint64(w[32:]), le.Uint64(w[40:]), le.Uint64(w[48:])
	flags &^= 0x20 // changes nothing of the token, alone or with any of the others: as measured
	asWritten := flags&canonicalPath != 0
	unclassed := flags&noStorageClass != 0
	flags &^= canonicalPath | noStorageClass
	byPid := flags&^0x10 == toPid
	switch {
	case kind == 9, class == 0, subject == 0:
		return -eINVAL
	case kind != 0:
		p.unimplemented(fmt.Sprintf("a sandbox extension of kind %d, which is not for a file", kind), a)
		return -eNOSYS
	case flags == 4:
		return -eNOTSUP
	case byPid:
	case flags == 0x20000 && version == 0, flags == toPid|1 && pid != 0 && version == 0:
		return -eINVAL // as measured: half of the flags of a token by an audit token, and the flag 1 with a pid
	case pid == 0 && (flags != 0 && flags != 0x10 || version != 0), pid != 0 && flags != toProcess:
		name, _ := p.text(class, 255)
		named, _ := p.text(subject, 1024)
		p.unimplemented(fmt.Sprintf("a sandbox extension of class %q for %q with flags %#x for the process %d, version %d", name, named, flags, int64(pid), version), a)
		return -eNOSYS
	}
	var to *Process // the process it is for, of a token for another (or by its own pid)
	if pid != 0 {
		if to = p.m.process(uint32(pid)); to == nil || !byPid && to.version != uint32(version) {
			return -eSRCH
		}
		// Whoever's it is: a user's for root's or another user's is issued as for its own, as
		// measured (macOS 27.2, uid 501 for 0 and 502).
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
	whole := p.absolute(path)
	through, last := false, false
	if strings.HasPrefix(path, "/") {
		through, last = p.linksIn(path)
	}
	if asWritten && last && !through && path == whole {
		p.unimplemented("a sandbox extension that is to be of the path as written, for a link: "+path, a)
		return -eNOSYS
	}
	if asWritten && (path != whole || through) {
		// SANDBOX_EXTENSION_CANONICAL: a path that is not the file's own as it is written is
		// refused, of a link on the way (/tmp) and of a step up (/private/tmp/../tmp), as
		// measured. One relative, or with a letter of another case, was not measured.
		if !strings.HasPrefix(path, "/") || !goesUp(path) && pathpkg.Clean(path) != path {
			p.unimplemented("a sandbox extension that is to be of the path as written, for "+path, a)
			return -eNOSYS
		}
		return -ePERM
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
	if t.root == nil && described == 0 && p.volumeAt(whole).fsid == systemFSID {
		// Of the system volume: the volume's own id, which statfs says and stat does not,
		// the file's number as stat says it (or its directory's, if it is not there), and
		// 03 for its class, whatever the kernel's map says of it (an app's bundle too). As
		// measured of files, folders and an app there (macOS 27.2, the protection off). A
		// path with a link in it on that volume was not measured, and stops.
		if through || last {
			p.unimplemented("a sandbox extension for a path of the system volume with a link in it: "+path, a)
			return -eNOSYS
		}
		if buffer == 0 {
			return -eFAULT
		}
		number := systemClassNumber
		if unclassed {
			number = 0
		}
		token := signed(fmt.Sprintf("00;%s;%016x;%s;%s;%08x;%016x;%02x;%s", p.tokenWhom(to, byPid), len(name), name, there, uint32(systemFSID), info.ino, number, strings.ToLower(whole)))
		p.write(buffer, str(token))
		return 0
	}
	switch {
	case errno != 0, described != 0, info.flags != 0 && there == "01", t.root == nil: // a flagged folder says 01 of a file that would be in it, as measured (tests/kernel/system/tokennotthere.c)
		p.unimplemented("a sandbox extension for a file that is not the guest's own, or has flags: "+path, a)
		return -eNOSYS
	case under(whole, p.m.user.home+"/"+trash):
		p.unimplemented("a sandbox extension for what is in the Trash: "+path, a)
		return -eNOSYS
	}
	number, numbered := 0, true
	if !unclassed {
		number, numbered = p.storageClass(whole, of, a)
	}
	if !numbered {
		return -eNOSYS
	}
	for step := t.rel; step != "." && step != "/" && step != ""; step = pathpkg.Dir(step) { // no link on the way, nor at its end
		var st syscall.Stat_t
		stepTarget := target{root: t.root, mt: t.mt, rel: step}
		if stepTarget.statRaw(false, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
			p.unimplemented("a sandbox extension for a path with a link in it: "+path, a)
			return -eNOSYS
		}
	}
	if buffer == 0 {
		return -eFAULT
	}
	token := signed(fmt.Sprintf("00;%s;%016x;%s;%s;%08x;%016x;%02x;%s", p.tokenWhom(to, byPid), len(name), name, there, info.dev, info.ino, number, strings.ToLower(whole)))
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

// sandboxUserTable holds the embedded (iOS) Sandbox kext's per-uid container user-state items
// managed by containermanagerd via Sandbox 15 (sandbox_user_state_item_buffer_send) and queried
// via Sandbox 16 (sb_inspect_subsystem subsystem 2 / sandbox_user_state_iterate_items).
type sandboxUserTable struct {
	foregroundUID uint32
	users         map[uint32]*sandboxUser
	sysContainers map[string]string
	sysGroups     map[string]string
}

type sandboxPersonaKey struct {
	persona uint32
	key     string
}

type sandboxUser struct {
	uid    uint32
	home   string
	temp   string
	groups map[string]string            // tag 4 -> tag 5
	data   map[sandboxPersonaKey]string // tag 18 + tag 7 -> tag 8
}

func (m *Machine) sandboxUserState() *sandboxUserTable {
	if m.sandboxUsers == nil {
		// Embedded Sandbox kext initializes uid 501 (mobile, foreground) and uid 0 (root) at boot
		// before containermanagerd starts (verified in iOS 27.2.1 com.apple.security.sandbox).
		m.sandboxUsers = &sandboxUserTable{
			foregroundUID: guestUID,
			users: map[uint32]*sandboxUser{
				0: {
					uid:    0,
					home:   "/private/var/root",
					temp:   "/private/var/tmp",
					groups: map[string]string{},
					data:   map[sandboxPersonaKey]string{},
				},
				guestUID: {
					uid:    guestUID,
					home:   "/private/var/mobile",
					temp:   "/private/var/mobile/tmp",
					groups: map[string]string{},
					data:   map[sandboxPersonaKey]string{},
				},
			},
			sysContainers: map[string]string{},
			sysGroups:     map[string]string{},
		}
	}
	return m.sandboxUsers
}

// sandboxUserStateSend is Sandbox 15 (sandbox_user_state_item_buffer_send): {bufPtr, bufSize}.
// On macOS, measured natively on macOS 27.2.1 to unconditionally return ENOTSUP (even for NULL).
// On embedded platforms (iOS), derived from iOS 27.2.1's com.apple.security.sandbox kext (not
// measured on an iPhone): requires com.apple.private.security.container-manager (EPERM), copies
// in {bufPtr, bufSize} (1..512 KiB, 8-byte aligned sb_packbuff ending in 8-byte zero sentinel),
// and applies the packed user-state items to m.sandboxUsers.
func (p *Process) sandboxUserStateSend(a []uint64) int64 {
	if p.cache == nil || !p.cache.Platform.Embedded() {
		return -eNOTSUP
	}
	if !p.hasBoolEntitlement("com.apple.private.security.container-manager") {
		return -ePERM
	}
	if a[2] == 0 {
		return -eFAULT
	}
	w := p.read(a[2], 16)
	bufPtr, bufSize := le.Uint64(w[0:8]), le.Uint64(w[8:16])
	if bufSize == 0 || bufSize > 0x80000 || bufSize < 8 || bufSize%8 != 0 {
		return -eINVAL
	}
	if bufPtr == 0 {
		return -eFAULT
	}
	data := p.read(bufPtr, bufSize)
	if le.Uint16(data[bufSize-8:]) != 0 {
		return -eINVAL
	}

	tbl := p.m.sandboxUserState()
	off := uint64(0)
	readU32 := func() (uint32, bool) {
		if off+8 >= bufSize || le.Uint16(data[off:]) != 1 {
			return 0, false
		}
		v := le.Uint32(data[off+4:])
		off += 8
		return v, true
	}
	readStr := func() (string, bool) {
		if off+8 >= bufSize || le.Uint16(data[off:]) != 2 {
			return "", false
		}
		n := uint64(le.Uint32(data[off+4:]))
		step := 8 + align(n, 8)
		if n == 0 || step < 8 || off+step > bufSize-8 {
			return "", false
		}
		raw := data[off+8 : off+8+n]
		if raw[n-1] != 0 {
			return "", false
		}
		off += step
		return string(raw[:n-1]), true
	}
	readPair := func(wantTag uint16) (string, string, bool) {
		k, ok := readStr()
		if !ok || off+8 >= bufSize || le.Uint16(data[off:]) != 2 || le.Uint16(data[off+2:]) != wantTag {
			return "", "", false
		}
		v, ok := readStr()
		return k, v, ok
	}

	uid := uint32(0x7fffffff)
	var cur *sandboxUser
	var pendingHome, pendingTemp string
	var pendingFG uint32
	persona := uint32(0)

	for off+8 <= bufSize {
		itemType := le.Uint16(data[off:])
		if itemType == 0 {
			break
		}
		tag := le.Uint16(data[off+2:])
		if tag >= 3 && tag <= 15 && cur == nil {
			return -eINVAL
		}
		switch tag {
		case 0: // select user by uid
			v, ok := readU32()
			if !ok {
				return -eINVAL
			}
			if cur != nil && cur.uid != v {
				return -eINVAL
			}
			if uid != v {
				pendingHome, pendingTemp, pendingFG = "", "", 0
			}
			uid = v
			cur = tbl.users[uid]
		case 1: // foreground user flag
			v, ok := readU32()
			if !ok {
				return -eINVAL
			}
			if cur == nil {
				pendingFG = v
			} else if v == 1 {
				tbl.foregroundUID = cur.uid
			} else if v == 0 && tbl.foregroundUID == cur.uid {
				tbl.foregroundUID = guestUID
			}
		case 2: // home directory
			s, ok := readStr()
			if !ok {
				return -eINVAL
			}
			pendingHome = s
		case 3: // invalidate/remove user state
			v, ok := readU32()
			if !ok || v != 0 {
				return -eINVAL
			}
			if tbl.foregroundUID == cur.uid {
				tbl.foregroundUID = guestUID
			}
			delete(tbl.users, cur.uid)
			cur = nil
			pendingHome, pendingTemp, pendingFG = "", "", 0
		case 4: // set group container (tag 4 key, tag 5 path)
			k, v, ok := readPair(5)
			if !ok {
				return -eINVAL
			}
			cur.groups[k] = v
		case 6: // remove group container
			k, ok := readStr()
			if !ok {
				return -eINVAL
			}
			delete(cur.groups, k)
		case 7: // set data container (tag 7 key, tag 8 path, under current persona)
			k, v, ok := readPair(8)
			if !ok {
				return -eINVAL
			}
			cur.data[sandboxPersonaKey{persona, k}] = v
		case 9: // remove data container (under current persona)
			k, ok := readStr()
			if !ok {
				return -eINVAL
			}
			delete(cur.data, sandboxPersonaKey{persona, k})
		case 10: // set system container (uid 0 only; tag 10 key, tag 11 path)
			k, v, ok := readPair(11)
			if !ok || cur.uid != 0 {
				return -eINVAL
			}
			tbl.sysContainers[k] = v
		case 12: // remove system container (uid 0 only)
			k, ok := readStr()
			if !ok || cur.uid != 0 {
				return -eINVAL
			}
			delete(tbl.sysContainers, k)
		case 13: // set system group container (uid 0 only; tag 13 key, tag 14 path)
			k, v, ok := readPair(14)
			if !ok || cur.uid != 0 {
				return -eINVAL
			}
			tbl.sysGroups[k] = v
		case 15: // remove system group container (uid 0 only)
			k, ok := readStr()
			if !ok || cur.uid != 0 {
				return -eINVAL
			}
			delete(tbl.sysGroups, k)
		case 16: // temp directory
			s, ok := readStr()
			if !ok {
				return -eINVAL
			}
			pendingTemp = s
		case 17: // create user state entry
			v, ok := readU32()
			if !ok || v != 0 || cur != nil || uid == 0x7fffffff {
				return -eINVAL
			}
			if uid >= guestUID && pendingHome != "" && pendingTemp == "" {
				return -eINVAL
			}
			temp := pendingTemp
			if temp == "" && uid < guestUID {
				temp = "/private/var/tmp"
			}
			if pendingHome == "" || temp == "" {
				return -eINVAL
			}
			cur = &sandboxUser{
				uid:    uid,
				home:   pendingHome,
				temp:   temp,
				groups: map[string]string{},
				data:   map[sandboxPersonaKey]string{},
			}
			tbl.users[uid] = cur
			if pendingFG == 1 {
				tbl.foregroundUID = uid
			}
			pendingHome, pendingTemp, pendingFG = "", "", 0
		case 18: // persona id for subsequent tag 7/9 items
			v, ok := readU32()
			if !ok {
				return -eINVAL
			}
			if v == ^uint32(0) {
				v = 0
			}
			persona = v
		default:
			return -eINVAL
		}
	}
	return 0
}

// sandboxInspect is Sandbox 16 (sb_inspect_subsystem): {subsystem, target, bufPtr, bufCap,
// &outLen}. On macOS, measured natively on macOS 27.2.1: NULL -> EFAULT; subsystem 1 -> EPERM
// for unentitled callers (stops for root/entitled); all other subsystems -> ENOTSUP.
// On embedded platforms (iOS), derived from iOS 27.2.1's com.apple.security.sandbox kext (not
// measured on an iPhone): subsystem 2 (sandbox_user_state_iterate_items) validates target <=
// 0xffffffff (EINVAL) and com.apple.private.security.container-manager (EPERM), looks up uid
// (or all users for 0xffffffff, ESRCH if absent), packs matching user-state items in sb_packbuff
// format, writes *outLen, and copies out (ENAMETOOLONG if len > bufCap).
func (p *Process) sandboxInspect(a []uint64) int64 {
	if a[2] == 0 {
		return -eFAULT
	}
	w := p.read(a[2], 40)
	subsystem, target := le.Uint64(w[0:8]), le.Uint64(w[8:16])
	bufPtr, bufCap, outLenPtr := le.Uint64(w[16:24]), le.Uint64(w[24:32]), le.Uint64(w[32:40])
	embedded := p.cache != nil && p.cache.Platform.Embedded()

	switch subsystem {
	case 1:
		if p.uid != 0 && !p.hasEntitlementPrefix("com.apple.private.security") {
			return -ePERM
		}
		p.unimplemented("Sandbox 16 subsystem 1 inspect by root or entitled caller", a)
		return -eNOSYS
	case 2:
		if !embedded {
			return -eNOTSUP
		}
		if target>>32 != 0 {
			return -eINVAL
		}
		if !p.hasBoolEntitlement("com.apple.private.security.container-manager") {
			return -ePERM
		}
		tbl := p.m.sandboxUserState()
		if len(tbl.users) == 0 {
			return -eSRCH
		}
		uid := uint32(target)
		var matched []*sandboxUser
		if uid == ^uint32(0) {
			for _, id := range slices.Sorted(maps.Keys(tbl.users)) {
				matched = append(matched, tbl.users[id])
			}
		} else if u := tbl.users[uid]; u != nil {
			matched = []*sandboxUser{u}
		} else {
			return -eSRCH
		}
		var out []byte
		packU32 := func(tag uint16, v uint32) {
			var rec [8]byte
			le.PutUint16(rec[0:2], 1)
			le.PutUint16(rec[2:4], tag)
			le.PutUint32(rec[4:8], v)
			out = append(out, rec[:]...)
		}
		packStr := func(tag uint16, s string) {
			n := uint32(len(s) + 1)
			padded := align(uint64(n), 8)
			rec := make([]byte, 8+padded)
			le.PutUint16(rec[0:2], 2)
			le.PutUint16(rec[2:4], tag)
			le.PutUint32(rec[4:8], n)
			copy(rec[8:], s)
			out = append(out, rec...)
		}
		for _, u := range matched {
			packU32(0, u.uid)
			packU32(1, uint32(truth(u.uid == tbl.foregroundUID)))
			packStr(2, u.home)
			packStr(16, u.temp)
			for _, k := range slices.Sorted(maps.Keys(u.groups)) {
				packStr(4, k)
				packStr(5, u.groups[k])
			}
			dataKeys := slices.Collect(maps.Keys(u.data))
			slices.SortFunc(dataKeys, func(a, b sandboxPersonaKey) int {
				if c := cmp.Compare(a.persona, b.persona); c != 0 {
					return c
				}
				return cmp.Compare(a.key, b.key)
			})
			for _, pk := range dataKeys {
				packU32(18, pk.persona)
				packStr(7, pk.key)
				packStr(8, u.data[pk])
			}
			if u.uid == 0 {
				for _, k := range slices.Sorted(maps.Keys(tbl.sysContainers)) {
					packStr(10, k)
					packStr(11, tbl.sysContainers[k])
				}
				for _, k := range slices.Sorted(maps.Keys(tbl.sysGroups)) {
					packStr(13, k)
					packStr(14, tbl.sysGroups[k])
				}
			}
		}
		out = append(out, make([]byte, 8)...) // sb_packbuff zero terminator

		if outLenPtr != 0 {
			p.write(outLenPtr, le64(uint64(len(out))))
		}
		// Matches iOS Sandbox kext copyout (bufPtr == 0 || bufCap == 0 returns 0 after writing *outLen).
		if bufPtr == 0 || bufCap == 0 {
			return 0
		}
		if uint64(len(out)) > bufCap {
			return -eNAMETOOLONG
		}
		p.write(bufPtr, out)
		return 0
	case 4:
		if !embedded {
			return -eNOTSUP
		}
		p.unimplemented("Sandbox 16 subsystem 4 container paths inspect", a)
		return -eNOSYS
	default:
		return -eNOTSUP
	}
}
