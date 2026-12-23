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
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"
)

// A sandbox extension is leave to use a file (or to look up a Mach service, or open an IOKit
// class: see sandboxIssueNamed), which one process has the kernel write out as a
// text (a token) and hands to another, and which that one gives back to the kernel to have the
// leave (sandbox_extension_issue_file, sandbox_extension_consume, sandbox_extension_release):
// how a program that asks cfprefsd for the preferences in a file of its own lets the daemon
// read it. They are the sandbox extension's calls 5, 6 and 7, in no source, and were measured
// on macOS 27.2 (tests/kernel/system/sandboxext.c).
//
// File access is not confined here, nor looking up or opening (see limits.md), so the leave
// changes nothing: what is kept is what a process can ask about, which is whether a token is one
// this kernel wrote, and, of a process that has put a profile on, which tokens it holds.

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
	out, errno := p.copyText(addr, most, false)
	return out, errno == 0
}

// textIn is a string a call is given, as the kernel copies one in: its bytes up to the one that
// ends it, EFAULT if one before that cannot be read, and ENAMETOOLONG if none of so many ends it.
func (p *Process) textIn(addr, most uint64) ([]byte, int64) {
	return p.copyText(addr, most, true)
}

// copyText is text, and with checked textIn: the bytes read up to the one that ends them, or
// as many as were read and ENAMETOOLONG; with checked, EFAULT of a page that cannot be read.
func (p *Process) copyText(addr, most uint64, checked bool) ([]byte, int64) {
	var out []byte
	for uint64(len(out)) < most {
		at := addr + uint64(len(out))
		n := min(most-uint64(len(out)), pageSize-at&(pageSize-1))
		if checked && !p.readableAll(at, n) {
			return nil, -eFAULT
		}
		chunk := p.read(at, n)
		if i := bytes.IndexByte(chunk, 0); i >= 0 {
			return append(out, chunk[:i]...), 0
		}
		out = append(out, chunk...)
	}
	return out, -eNAMETOOLONG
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
	return p.classNumber(name, whole, a)
}

// classNumber is the number a token says of a class of storage: the kernel numbers each as it
// first meets it, and so does this.
func (p *Process) classNumber(name, whole string, a []uint64) (int, bool) {
	m := p.m
	if m.classNumbers == nil {
		m.classNumbers = map[string]int{}
	}
	n, met := m.classNumbers[name]
	if !met {
		if n = firstClassNumber + len(m.classNumbers); n > 0xff {
			p.unimplemented("a sandbox extension for a file whose storage class is not known (more classes met than were seen numbered): "+whole, a)
			return 0, false
		}
		m.classNumbers[name] = n
		p.note("  the storage class %s is numbered %#x", name, n)
	}
	return n, true
}

// markedClass is the class of storage a restricted file of the data volume is of: that which it,
// or the nearest folder above it, is marked with (com.apple.rootless), and 03 of an empty mark,
// as of the system volume. As measured (macOS 27.2.1, VirtualMac2,1, the protection on):
// /System/Library/AssetsV2, marked MobileAsset, and its unmarked folders and files are of one
// class (3a there), its downloadDir, marked MobileAssetDownload, and what is in it of another
// (3b), and /Library/Apple, marked with nothing, 03. A file with no mark above it stops.
//
// limit(diverge): of a data volume filled before its files' marks were kept, a path's mark is what the release's template has at that path, whatever the file there now is.
func (p *Process) markedClass(whole string, a []uint64) (int, bool) {
	for at := whole; ; at = pathpkg.Dir(at) {
		mark, marked := []byte(nil), false
		if _, id, errno := p.changeableMeta(at, false); errno == 0 {
			mark, marked = p.m.xattrs[id][rootlessAttribute]
		}
		if !marked {
			mark, marked = p.templateMark(at)
		}
		switch {
		case marked && len(mark) == 0:
			return systemClassNumber, true
		case marked:
			return p.classNumber(string(mark), whole, a)
		case at == "/" || at == ".":
			p.unimplemented("a sandbox extension for a restricted file marked with no class of storage, nor any folder above it: "+whole, a)
			return 0, false
		}
	}
}

// templateMark is the class of storage the release's template of the data volume marks a path
// with, if it marks it.
func (p *Process) templateMark(path string) ([]byte, bool) {
	for i := range p.mounts {
		mt := &p.mounts[i]
		if mt.template == nil || !under(path, mt.guest) {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(path, mt.guest), "/")
		entry, err := mt.template(rel)
		if err != nil || entry.Inode == nil || !entry.Inode.Marked {
			return nil, false
		}
		return []byte(entry.Inode.Mark), true
	}
	return nil, false
}

// toProcess are the flags of a token for a process by its pid and version (an audit token's,
// sandbox_extension_issue_file_to_process), which a Mac's token says back after the 00.
const toProcess = toPid | withVersion

// withVersion is the flag that, with toPid, has the version given checked as well.
const withVersion = 0x20000

// canonicalPath is SANDBOX_EXTENSION_CANONICAL: the path must be the file's own as written.
// It is not said in the token (as measured).
const canonicalPath = 0x2

// noStorageClass is the flag (0x40, which iconservicesagent gives) that leaves the file's storage
// class out of the token: its field is 00, of a file of the data volume, the system volume, an
// app, Documents and one that is not there, for the caller and for a process by its audit token,
// as measured (macOS 27.3, tests/kernel/system/sandboxflags.c).
const noStorageClass = 0x40

// saidFlag is a flag (0x4000) that AppKit's open and save panel service gives a token for the
// app it saves for, of the file to be saved and its folder: the token says it among its flags,
// and is otherwise as it would be without it; without the storage class (0x40) the token says
// neither, and one for the caller is EINVAL. As measured (macOS 27.2, a file of the home that is
// there, a folder, one that is not there). Its meaning is not known; with a pid alone it was not
// measured, and stops.
const saidFlag = 0x4000

// noUnlinkClass is the class field of a token for a folder of the data volume with the flag not
// to be unlinked (SF_NOUNLINK), whatever the kernel's map says of its path: of the volume's root
// (/System/Volumes/Data), /Users, /Applications, /Library, /private, /private/var,
// /private/var/db, /private/var/folders and /usr/local, as measured (macOS 27.2), with the flag
// alone, hidden too, or a firmlink's. The folders below /private/var/folders, in any case of its
// letters, differ (1f of a user's T and C) by rules that were not found, and stop; so does a path
// through the volume's own mount but its root that no firmlink names otherwise (one a firmlink
// names, /System/Volumes/Data/Library, is its name, /Library, by then: see mergedPath). Folders
// with the flag on other volumes (the run's own mounts) or on an iPhone were not measured, and
// stop; a Mac's Preboot volume is issued for as the system volume is (see sandboxIssue).
const noUnlinkClass = 2

// noUnlinkFolder is whether a file is a folder of the data volume whose token's class is
// noUnlinkClass, whole its path as absolute gives it.
func noUnlinkFolder(whole string, info fileInfo) bool {
	const firmlink, hidden = 0x800000, 0x8000 // SF_FIRMLINK, UF_HIDDEN
	lower := strings.ToLower(whole)
	return info.mode&syscall.S_IFMT == syscall.S_IFDIR && info.flags&flagNoUnlink != 0 && info.flags&^(flagNoUnlink|firmlink|hidden) == 0 &&
		!strings.HasPrefix(lower, "/private/var/folders/") && !strings.HasPrefix(lower, strings.ToLower(dataMount)+"/")
}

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

// tokenFor is the process a token is for, by its pid and version: none of a token for whoever
// takes it, or of one for pid 0.
type tokenFor struct{ pid, version uint32 }

// tokenTarget is the process a token is asked for by its pid, if one has it: launchd too.
func (p *Process) tokenTarget(pid uint64) (tokenFor, bool) {
	if pid>>32 != 0 {
		return tokenFor{}, false
	}
	if uint32(pid) == launchdPID {
		return tokenFor{launchdPID, launchdLineage.version}, true
	}
	if q := p.m.process(uint32(pid)); q != nil {
		return tokenFor{q.pid, q.version}, true
	}
	return tokenFor{}, false
}

// tokenWhom is the token's fields of the process it is for: its flags (with those it says
// besides), pid and version, or nothing of a token for the caller.
func tokenWhom(to tokenFor, forOne bool, said, html uint64) string {
	if forOne {
		return fmt.Sprintf("%08x;%08x;%08x", toProcess|said|html, to.pid, to.version)
	}
	return fmt.Sprintf("%08x;00000000;00000000", html)
}

// htmlFolder is the flag a token says of itself when it is of the folder of an HTML file it was
// asked for (see htmlName).
const htmlFolder = 0x8000

// htmlName is whether a path, as it is written, names an HTML file by its last name: one ending
// in .html or .htm, in small letters. The token for such a file that is there and no folder is
// that of the folder it is in, with htmlFolder among its flags, for a process or for whoever
// takes it, by a user or by root: as measured on macOS 27.3 of files of the data volume
// (index.html of /Library/WebServer and by /System/Volumes/Data, x.htm, a.b.htm, .html, f.html
// written so of a file named f.HTML, a link named link.html to a file beside it), where a
// folder named d.html, and f.HTML, G.HTML, f.xhtml, f.shtml, f.mhtml, f.txt, a hard link
// hard.txt to an HTML file, and a name.html that is not there are of themselves.
func htmlName(path string) bool {
	name := pathpkg.Base(path)
	return strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".htm")
}

// tokenFileFlags are the flags of a file (and no folder) of the data volume that change nothing
// of its token: UF_NODUMP, UF_IMMUTABLE, UF_COMPRESSED and UF_HIDDEN, as measured on macOS 27.3
// (a user's files with each, and files of the release's that are compressed, as a user and as
// root).
const tokenFileFlags = 0x1 | 0x2 | 0x20 | 0x8000

// toPid are the flags of a token asked for a process by its pid alone
// (sandbox_extension_issue_file_to_process_by_pid).
const toPid = 0x10000

// sandboxIssue is the sandbox's call 5, {a class, a kind, what it is of, flags, where the token
// goes (16368 bytes, which the call is not told), a pid, its version}: a token for a file. As
// measured of a process that is not confined: any class of at most 254 bytes is taken, even
// none (ENAMETOOLONG of a longer one); the file need not be there if the directory it would
// be in is (ENOENT otherwise, of no path, and of a name that is not there and is written as a
// directory); no arguments is EFAULT, no class or no path EINVAL, a kind there is not (7 and
// on) EINVAL before anything else, the flag 4 ENOTSUP, a path of more than 1100 bytes
// ENAMETOOLONG (taken to be so from 1024, as of every path), and nowhere to write the token
// EFAULT, which is looked at last.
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
// letter that is not ASCII, the kinds 4 to 6, and other flags. The kinds 1 to 3, which are not
// of files, are sandboxIssueNamed's.
//
// A token for a process by its pid and the version of it (sandbox_extension_issue_file_to_process,
// whose library asks with the flags 0x30000 whatever flags it is given) says those flags, the
// pid and the version, in 8 hex digits each, where a token for the caller has nothing; a
// version that is not the process's is ESRCH, in all its 64 bits (macOS 27.3: its own version
// with 1<<32 added is ESRCH, as is its pid so). As measured, of the caller itself and of a child,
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
	switch {
	case kind >= 7: // before anything else, as measured of 7 to 13 and of kinds past 32 bits
		return -eINVAL
	case kind == machExtension, kind == iokitExtension, kind == genericExtension:
		return p.sandboxIssueNamed(kind, class, subject, flags, buffer, pid, version)
	}
	flags &^= 0x20 // changes nothing of the token, alone or with any of the others: as measured
	asWritten := flags&canonicalPath != 0
	unclassed := flags&noStorageClass != 0
	flags &^= canonicalPath | noStorageClass
	said := flags & saidFlag
	if said != 0 && flags&^saidFlag == toProcess && pid != 0 {
		flags &^= saidFlag
		if unclassed {
			said = 0 // as measured: a token without the storage class says neither
		}
	}
	byPid := flags&^0x10 == toPid
	switch {
	case class == 0, subject == 0:
		return -eINVAL
	case kind != 0:
		// limit(unmeasured): kinds 4 to 6 are EPERM to a user's process with no entitlement, after the class, the name, the flags and the pid are looked at (macOS 27.3); which entitlement or user may have them is not known, so they stop
		p.unimplemented(fmt.Sprintf("a sandbox extension of kind %d", kind), a)
		return -eNOSYS
	case flags == 4:
		return -eNOTSUP
	case byPid, flags == toProcess && pid == 0 && version == 0: // the second as measured (macOS 27.3)
	case flags == saidFlag && pid == 0 && version == 0: // as measured, of a file there and one that is not
		return -eINVAL
	case flags == withVersion && version == 0, flags == toPid|1 && pid != 0 && version == 0:
		return -eINVAL // as measured: half of the flags of a token by an audit token, and the flag 1 with a pid
	case pid == 0 && (flags != 0 && flags != 0x10 || version != 0), pid != 0 && flags != toProcess:
		name, _ := p.text(class, 255)
		named, _ := p.text(subject, 1024)
		p.unimplemented(fmt.Sprintf("a sandbox extension of class %q for %q with flags %#x for the process %d, version %d", name, named, flags, int64(pid), version), a)
		return -eNOSYS
	}
	var to tokenFor // the process it is for, of a token for another (or by its own pid)
	forOne := byPid || flags == toProcess
	if pid != 0 {
		var found bool
		if to, found = p.tokenTarget(pid); !found || !byPid && uint64(to.version) != version {
			return -eSRCH
		}
		// Whoever's it is: a user's for root's or another user's is issued as for its own, as
		// measured (macOS 27.2, uid 501 for 0 and 502).
	}
	name, ended := p.text(class, 255)
	named, short := p.text(subject, 1024)
	path := string(named)
	if ended && short {
		// The path after /.nofollow or /.resolve/<flags> is what the token is of, and is refused
		// as of any call (tests/kernel/system/tokenprefix.c, macOS 27.3.1).
		calling := p.calling
		p.calling = "sandbox_extension_issue"
		path = p.unprefixed(path)
		p.calling = calling
		if p.prefixRefused != 0 {
			return -p.prefixRefused
		}
	}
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
	linked := path
	if !strings.HasPrefix(path, "/") { // the links of a relative one are on the way from the working directory
		linked = whole
	}
	through, last := p.linksIn(linked)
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
	system := t.root == nil && p.volumeAt(whole).fsid == systemFSID
	html := uint64(0)
	if there == "01" && described == 0 && info.mode&syscall.S_IFMT != syscall.S_IFDIR && htmlName(path) {
		if system || t.dataOn == 0 || under(whole, preboot) || last || p.cache.Platform.Embedded() {
			p.unimplemented("a sandbox extension for an HTML file that is not of the data volume, is named by a link, or is on an iPhone: "+path, a)
			return -eNOSYS
		}
		of, whole = pathpkg.Dir(p.absolute(of)), pathpkg.Dir(whole)
		html = htmlFolder
		t, info, described = p.describePath("stat", of, true)
	}
	if described == 0 && (system || under(whole, preboot) && !p.cache.Platform.Embedded()) {
		// Of the system volume: the volume's own id, which statfs says and stat does not,
		// the file's number as stat says it (or its directory's, if it is not there), and
		// 03 for its class, whatever the kernel's map says of it (an app's bundle too). As
		// measured of files, folders and an app there (macOS 27.2, the protection off). Of
		// the Preboot volume the same, with the volume's id as stat says it, which statfs says
		// too: as measured (macOS 27.3, as a user and as root) of a cryptex's app, a file in it,
		// the cryptex, its folder, the volume's root, a name not there, and the folders the
		// system writes there (tests/kernel/system/tokenpreboot.c). Through a link (Safari's
		// in /Applications) a Mac's token is of the path the links lead to; that is not built
		// here, and stops, as a link on the system volume, which was not measured, does.
		if through || last {
			p.unimplemented("a sandbox extension for a path of the system or Preboot volume with a link in it: "+path, a)
			return -eNOSYS
		}
		if buffer == 0 {
			return -eFAULT
		}
		number := systemClassNumber
		if unclassed {
			number = 0
		}
		dev := uint32(systemFSID)
		if !system {
			dev = uint32(info.dev)
		}
		token := signed(fmt.Sprintf("00;%s;%016x;%s;%s;%08x;%016x;%02x;%s", tokenWhom(to, forOne, said, html), len(name), name, there, dev, info.ino, number, strings.ToLower(whole)))
		p.write(buffer, str(token))
		return 0
	}
	// A file of the data volume that the system's protection restricts (SF_RESTRICTED), and is
	// flagged with nothing else, is of the class it, or the nearest folder above it, is marked
	// with (see markedClass).
	restricted := info.flags == flagRestricted && t.root != nil && t.dataOn != 0
	unmeasured := t.dataOn == 0 || p.cache.Platform.Embedded()
	flagged := info.flags != 0 && there == "01" && !restricted && // a flagged folder says 01 of a file that would be in it, as measured (tests/kernel/system/tokennotthere.c)
		(info.mode&syscall.S_IFMT == syscall.S_IFDIR || info.flags&^tokenFileFlags != 0 || unmeasured)
	// The data volume's root is no folder of the guest's, and its token is as the folders' of the
	// volume with the flag, but for its number: the root's own (2), and not the marked one stat
	// says (dataRootInode), as measured (macOS 27.2) of the root however it is written and of a
	// name in it that is not there.
	dataRoot := p.absolute(of) == dataMount && info.ino == dataRootInode && info.flags&flagNoUnlink != 0
	if dataRoot {
		info.ino = rootInode
	}
	switch {
	case errno != 0 && !dataRoot, described != 0, t.root == nil && !dataRoot,
		flagged && (t.dataOn == 0 && !dataRoot || p.cache.Platform.Embedded() || !noUnlinkFolder(whole, info)):
		p.note("  sandbox extension of %s: errno %d, described %d, of a root %v, flags %#x, mode %#o", path, errno, described, t.root != nil, info.flags, info.mode)
		p.unimplemented("a sandbox extension for a file that is not the guest's own, or has flags: "+path, a)
		return -eNOSYS
	case under(whole, p.m.user.home+"/"+trash):
		p.unimplemented("a sandbox extension for what is in the Trash: "+path, a)
		return -eNOSYS
	}
	number, numbered := 0, true
	switch {
	case unclassed:
	case flagged:
		number = noUnlinkClass
	case restricted:
		number, numbered = p.markedClass(whole, a)
	default:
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
	token := signed(fmt.Sprintf("00;%s;%016x;%s;%s;%08x;%016x;%02x;%s", tokenWhom(to, forOne, said, html), len(name), name, there, info.dev, info.ino, number, strings.ToLower(whole)))
	p.write(buffer, str(token))
	return 0
}

// The kinds of extension that are not of a file: leave to look up a Mach service by its name
// (sandbox_extension_issue_mach), to open an IOKit user client by its class
// (sandbox_extension_issue_iokit_registry_entry_class), and one of no name, which a profile's
// every (extension "class") takes as held (sandbox_extension_issue_generic). As measured of a
// process that put a profile on (macOS 27.3): a Mach service's is of that one name alone, in
// its case and not as a pattern; an IOKit one is of the user client's class and not of the
// service's; a generic one lets it look up and open what a rule with its class allows; and
// letting go of each takes the leave away again. Looking up and opening are not confined here
// (see limits.md), so holding one changes nothing but what the process is told it holds.
const (
	machExtension    = 1
	iokitExtension   = 2
	genericExtension = 3
)

// sandboxIssueNamed is the sandbox's call 5 of a kind that is not of a file, as measured on
// macOS 27.3 of a user's process that is not confined (tests/kernel/system/sandboxnamed.c). In
// order: no class is EINVAL; a class that cannot be read EFAULT, and one of 255 bytes or more
// ENAMETOOLONG; no name EINVAL but of the generic kind, which has none and reads one only if it
// is given; a name that cannot be read EFAULT, and one of 1024 bytes or more ENAMETOOLONG; the
// flag 8 ENOTSUP; with the flag 0x10000, a pid no process has ESRCH, or with 0x20000 too, a
// version that is not the process's (where pid 0 is taken with version 0 and said as it is);
// any flag but 2, 4, 0x10, 0x20, 0x40, 0x10000 and 0x20000 with it EINVAL; the flag 4 EPERM of
// a process that has put a profile on; and nowhere to write the token EFAULT. Without the flag
// 0x10000 the pid and version are not looked at.
//
// The token is the signature, the kind in 2 hex digits, the flags it keeps (0x30000 of a token
// for a process, and 4: the others are dropped), the pid and version of the process it is for
// (that process's version, by its pid alone), the class's length in 16 hex digits and the class,
// and the name as it was given, of any letters and with any semicolons in it; none of the
// generic kind. A user's token for another user's process (launchd's) is issued as any other.
func (p *Process) sandboxIssueNamed(kind, class, subject, flags, buffer, pid, version uint64) int64 {
	if class == 0 {
		return -eINVAL
	}
	name, errno := p.textIn(class, 255)
	if errno != 0 {
		return errno
	}
	var named []byte
	if subject != 0 {
		if named, errno = p.textIn(subject, 1024); errno != 0 {
			return errno
		}
	} else if kind != genericExtension {
		return -eINVAL
	}
	if flags&8 != 0 {
		return -eNOTSUP
	}
	var to tokenFor
	if flags&toPid != 0 && (pid != 0 || flags&withVersion != 0 && version != 0) {
		var found bool
		if to, found = p.tokenTarget(pid); !found || flags&withVersion != 0 && version != uint64(to.version) {
			return -eSRCH
		}
	}
	if flags&^(2|prefixMatch|0x10|0x20|0x40|toProcess) != 0 || flags&toProcess == withVersion {
		return -eINVAL
	}
	if flags&prefixMatch != 0 && p.extensions != nil {
		return -ePERM // of a process that has put a profile on: as measured
	}
	if buffer == 0 {
		return -eFAULT
	}
	kept := flags & prefixMatch
	if flags&toPid != 0 {
		kept |= toProcess
	}
	text := fmt.Sprintf("%02x;%08x;%08x;%08x;%016x;%s", kind, kept, to.pid, to.version, len(name), name)
	if kind != genericExtension {
		text += ";" + string(named)
	}
	p.write(buffer, str(signed(text)))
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
// one the next; a token it holds already is held once more under the same number. A token for a
// process that is not this one is EPERM (see tokenIsFor), before nowhere for the number is
// looked at.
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
	token := string(text)
	if !ended {
		return -eNAMETOOLONG
	}
	if !written(token) {
		return -eINVAL
	}
	fields, _ := parseToken(token) // one this kernel wrote is always whole
	switch {
	case !p.tokenIsFor(fields):
		return -ePERM
	case p.extensions != nil && fields.kind == genericExtension && fields.flags&prefixMatch != 0:
		// limit(unmeasured): a generic token with the flag 4, taken by a process that has put a profile on, is EINVAL before nowhere for the number is looked at
		return -eINVAL
	case out == 0:
		return -eFAULT
	}
	number := int64(0)
	if e := p.extensions; e != nil {
		key := heldAs(token)
		for n, h := range e.held {
			if heldAs(h.token) == key {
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

// tokenIsFor says whether a token this kernel wrote may be taken by the process. One for a process
// (by its pid, or its pid and version) is for that process as it is and not as it was: a copy of
// it, and the program it becomes under the same pid, are refused it (EPERM), and one for pid 0
// is refused to every process. A file's token is refused so to any process, and a token of
// another kind only to one that has put a profile on: one that has not takes it (and is told 0),
// as measured on macOS 27.3 of the four kinds (tests/kernel/system/sandboxnamed.c).
func (p *Process) tokenIsFor(t tokenFields) bool {
	return t.flags&toProcess == 0 || t.kind != 0 && p.extensions == nil || t.pid == p.pid && t.version == p.version
}

// tokenFields are a token's fields after its signature: its kind, flags, pid and version, its
// class, and the rest after the class, from the semicolon before it.
type tokenFields struct {
	kind, flags, pid, version uint32
	class, rest               string
}

// parseToken is a token this kernel wrote, taken apart, and whether it could be.
func parseToken(token string) (tokenFields, bool) {
	if len(token) < 65 {
		return tokenFields{}, false
	}
	field := strings.SplitN(token[65:], ";", 6) // kind, flags, pid, version, the class's length, the rest
	if len(field) < 6 {
		return tokenFields{}, false
	}
	var n [5]uint64
	for i := range n {
		var err error
		if n[i], err = strconv.ParseUint(field[i], 16, 64); err != nil || i < 4 && n[i] > 0xffffffff {
			return tokenFields{}, false
		}
	}
	if n[4] > uint64(len(field[5])) {
		return tokenFields{}, false
	}
	return tokenFields{uint32(n[0]), uint32(n[1]), uint32(n[2]), uint32(n[3]), field[5][:n[4]], field[5][n[4]:]}, true
}

// prefixMatch is the flag 4, which a token of a kind that is not of a file keeps: one confined
// may not have it issued (EPERM), and takes a generic one with it as no token (EINVAL).
const prefixMatch = 4

// heldAs is what a confined process holds a token as: tokens that differ only in whom they are
// for, and of a file in its storage class, are held as one, under one number, as measured
// (macOS 27.3): of a Mach service's token for whoever takes it and for the process, of a
// file's with and without the flag 0x40, and of a folder's own and those of the HTML files in
// it, which are of the folder and say so (htmlFolder). Its class, its name, its file (and
// whether that is there), its kind, and of a Mach service's the flag 4, are each a token of its
// own.
func heldAs(token string) tokenFields {
	t, ok := parseToken(token)
	if !ok {
		return tokenFields{rest: token}
	}
	if t.kind == 0 { // ;there;device;number;storage class;path
		if f := strings.SplitN(t.rest, ";", 6); len(f) == 6 {
			t.rest = strings.Join(slices.Delete(f, 4, 5), ";")
		}
	}
	// limit(unmeasured): a token issued with the flag 0x4000 (saidFlag) is held under the same number as one without it of the same file, as the flags but prefixMatch are taken not to tell held tokens apart; whether a Mac's kernel holds them apart was not measured
	t.flags &= prefixMatch
	t.pid, t.version = 0, 0
	return t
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

// sandboxNoteCall is Sandbox 3, sandbox_note(text): {&text}, which a process puts in what its
// sandbox reports of it. As measured on macOS 27.3, as a user and as root: what it is given that
// cannot be read is EFAULT; a process in no sandbox is EINVAL, whatever it notes; in one, no text
// at all is no error, and a text is EFAULT if it runs into memory that cannot be read before it
// ends and ENAMETOOLONG if it does not end within 1024 bytes. A note may follow another. Nothing
// here reports what the sandbox refuses, so nothing reads it.
func (p *Process) sandboxNoteCall(a []uint64) int64 {
	if !p.readableAll(a[2], 8) {
		return -eFAULT
	}
	if p.extensions == nil {
		return -eINVAL
	}
	at := p.u64(a[2])
	if at == 0 { // whether it takes a note away is not known: nothing reads one
		return 0
	}
	text, errno := p.textIn(at, 1024)
	if errno != 0 {
		return errno
	}
	p.sandboxNote = string(text)
	return 0
}
