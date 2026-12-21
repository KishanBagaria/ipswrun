package emulator

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// The calls of before a file's number had 64 bits say what the calls after them say, in the
// structures of then (tests/kernel/files/oldcalls.c holds them against a Mac).
func TestLegacyStatFamily(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		home := p.mounts[0].root.Name()
		if err := os.WriteFile(filepath.Join(home, "f"), []byte("hello"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("f", filepath.Join(home, "l")); err != nil {
			t.Fatal(err)
		}
		const path, now, old, size, sec uint64 = dataAddr, dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x300, dataAddr + 0x400
		check := func(what string) {
			t.Helper()
			n, o := p.read(now, 144), p.read(old, 128)
			if !bytes.Equal(o[0:4], n[0:4]) || !bytes.Equal(o[4:8], n[8:12]) || !bytes.Equal(o[8:12], n[4:8]) || !bytes.Equal(o[12:24], n[16:28]) ||
				!bytes.Equal(o[24:72], n[32:80]) || !bytes.Equal(o[72:120], n[96:144]) {
				t.Errorf("%s: the status of then is not the one of now:\n%x\n%x", what, o, n)
			}
			if !bytes.Equal(o[120:], bytes.Repeat([]byte{0xaa}, 8)) {
				t.Errorf("%s wrote past 120 bytes: %x", what, o[120:])
			}
		}
		fill := func() { p.write(old, bytes.Repeat([]byte{0xaa}, 128)) }
		for _, c := range []struct{ name, then, at string }{{"stat64", "stat", "f"}, {"stat64", "stat", "l"}, {"lstat64", "lstat", "l"}} {
			p.write(path, str(GuestHome+"/"+c.at))
			fill()
			if a, b := p.result(t, c.name, path, now), p.result(t, c.then, path, old); a != 0 || b != 0 {
				t.Fatalf("%s, %s of %s = %d, %d", c.name, c.then, c.at, a, b)
			}
			check(c.then + " of " + c.at)
		}
		fd := uint64(p.doOpen(GuestHome+"/f", 0, 0))
		fill()
		if a, b := p.result(t, "fstat64", fd, now), p.result(t, "fstat", fd, old); a != 0 || b != 0 {
			t.Fatalf("fstat64, fstat = %d, %d", a, b)
		}
		check("fstat")
		p.write(path, str(GuestHome+"/l"))
		fill()
		const cwd = ^uint64(1) // AT_FDCWD
		if a, b := p.result(t, "fstatat64", cwd, path, now, 0x20), p.result(t, "fstatat", cwd, path, old, 0x20); a != 0 || b != 0 {
			t.Fatalf("fstatat64, fstatat = %d, %d", a, b)
		}
		check("fstatat of a link")
		p.write(size, le64(256))
		fill()
		p.result(t, "stat64", path, now)
		if got := p.result(t, "stat_extended", path, old, sec, size); got != 0 || p.u64(size) != 44 || p.u32(sec) != 0x012cc16d {
			t.Errorf("stat_extended = %d, security of %d bytes starting %#x", got, p.u64(size), p.u32(sec))
		}
		check("stat_extended")
		p.write(size, le64(256))
		if got := p.result(t, "fstat_extended", fd, old, sec, size); got != 0 || p.u64(size) != 44 {
			t.Errorf("fstat_extended = %d, security of %d bytes", got, p.u64(size))
		}
		p.write(size, le64(256))
		if got := p.result(t, "lstat_extended", path, old, sec, size); got != 0 || p.u64(size) != 44 {
			t.Errorf("lstat_extended = %d, security of %d bytes", got, p.u64(size))
		}
		p.write(path, str(GuestHome+"/nothing"))
		for name, want := range map[string]int64{"stat": -eNOENT, "lstat": -eNOENT, "statfs": -eNOENT} {
			if got := p.result(t, name, path, 0); got != want { // nothing to nowhere: the file is looked for first
				t.Errorf("%s of nothing = %d, want %d", name, got, want)
			}
		}
		p.write(path, str(GuestHome+"/f"))
		if got := p.result(t, "stat", path, 0); got != -eFAULT {
			t.Errorf("stat to nowhere = %d, want EFAULT", got)
		}
		if got := p.result(t, "fstat", 99, old); got != -eBADF {
			t.Errorf("fstat of no descriptor = %d, want EBADF", got)
		}

		// The volume: 303 bytes of 336 from statfs and fstatfs, all of them from getfsstat.
		const fs = dataAddr + 0x1000
		big := func() { p.write(fs, bytes.Repeat([]byte{0xaa}, 3*oldStatfsSize)) }
		for _, name := range []string{"statfs", "fstatfs"} {
			big()
			arg := path
			if name == "fstatfs" {
				arg = fd
			}
			if got := p.result(t, name, arg, fs); got != 0 {
				t.Fatalf("%s = %d", name, got)
			}
			b := p.read(fs, oldStatfsSize)
			if b[oldStatfsWritten-1] != 0 || b[oldStatfsWritten] != 0xaa {
				t.Errorf("%s did not write %d bytes: % x", name, oldStatfsWritten, b[296:312])
			}
			if le.Uint64(b[8:]) != volumeBlockSize || le.Uint16(b[78:]) != fsTypeAPFS || le.Uint16(b[76:]) != 1 || string(b[104:108]) != "apfs" ||
				string(bytes.TrimRight(b[119:209], "\x00")) != dataMount {
				t.Errorf("%s: block size %d, type %d, flavor %d, kind %q, on %q", name, le.Uint64(b[8:]), le.Uint16(b[78:]), le.Uint16(b[76:]), b[104:108], bytes.TrimRight(b[119:209], "\x00"))
			}
		}
		if got := p.result(t, "fstatfs", 99, fs); got != -eBADF {
			t.Errorf("fstatfs of no descriptor = %d, want EBADF", got)
		}
		for _, c := range []struct {
			size uint64
			want int64
		}{{oldStatfsSize - 1, 0}, {oldStatfsSize, 1}, {2*oldStatfsSize - 1, 1}, {3 * oldStatfsSize, 3}, {^uint64(4), -eINVAL}} {
			big()
			if got := p.result(t, "getfsstat", fs, c.size, 2); got != c.want {
				t.Errorf("getfsstat with %d bytes = %d, want %d", int64(c.size), got, c.want)
			}
			if c.want == 1 {
				if b := p.read(fs, oldStatfsSize+1); b[119] != '/' || b[120] != 0 || b[oldStatfsSize-1] != 0 || b[oldStatfsSize] != 0xaa {
					t.Errorf("getfsstat's first is on %q, and ends % x", b[119:121], b[oldStatfsSize-1:])
				}
			}
		}
		if a, b := p.result(t, "getfsstat", 0, 0, 2), p.result(t, "getfsstat64", 0, 0, 2); a != b || a != 4 {
			t.Errorf("getfsstat, getfsstat64 with no buffer = %d, %d, want 4", a, b)
		}
		if got := p.result(t, "getfsstat", 0, ^uint64(4), 2); got != -eINVAL { // the size is looked at first (xnu's source)
			t.Errorf("getfsstat with no buffer and a size below nothing = %d, want EINVAL", got)
		}

		// A directory's names.
		for _, name := range []string{"a", "bb"} {
			if err := os.WriteFile(filepath.Join(home, "d", name), nil, 0o600); err != nil {
				if err := os.MkdirAll(filepath.Join(home, "d"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(home, "d", name), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		const ents, base = dataAddr + 0x2000, dataAddr + 0x2800
		dir := uint64(p.doOpen(GuestHome+"/d", 0, 0))
		if got := p.result(t, "getdirentries", dir, ents, 23, base); got != -eINVAL {
			t.Errorf("getdirentries from the start with room for one = %d, want EINVAL", got)
		}
		p.write(base, le64(77))
		if got := p.result(t, "getdirentries", dir, ents, 24, base); got != 24 || p.u64(base) != 0 {
			t.Errorf("getdirentries with room for two = %d read from %d, want 24 from 0", got, p.u64(base))
		}
		if b := p.read(ents, 24); le.Uint16(b[4:]) != 12 || b[6] != 4 || b[7] != 1 || b[8] != '.' || b[12+7] != 2 || string(b[12+8:12+10]) != ".." {
			t.Errorf("getdirentries' first two: % x", b)
		}
		if got := p.result(t, "getdirentries", dir, ents, 11, base); got != 0 {
			t.Errorf("getdirentries further on with room for none = %d, want 0", got)
		}
		if got := p.result(t, "getdirentries", dir, ents, 1024, base); got != 24 || p.u64(base) != 2 {
			t.Errorf("getdirentries of the rest = %d read from %d, want 24 from 2", got, p.u64(base))
		}
		if b := p.read(ents, 12); le.Uint32(b[0:]) == 0 || b[6] != 8 || b[7] != 1 && b[7] != 2 || b[8] != 'a' && b[8] != 'b' {
			t.Errorf("getdirentries' third: % x", b)
		}
		if got := p.result(t, "getdirentries", dir, ents, 1024, 0); got != -eFAULT {
			t.Errorf("getdirentries with nowhere to say from where = %d, want EFAULT", got)
		}
		for _, name := range []string{"getdirentries", "getdirentries64"} {
			if got := p.result(t, name, fd, ents, 1024, base); got != -eINVAL {
				t.Errorf("%s of a file = %d, want EINVAL", name, got)
			}
			if got := p.result(t, name, 99, ents, 1024, base); got != -eBADF {
				t.Errorf("%s of no descriptor = %d, want EBADF", name, got)
			}
		}
	})
}

// Calls a kernel keeps for those it trusts refuse a user, and stop for root or a process with
// private entitlements where what those are told was not measured
// (tests/kernel/system/gated.c holds a user's answers against a Mac).
func TestGatedCalls(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		home := p.mounts[0].root.Name()
		if err := os.WriteFile(filepath.Join(home, "f"), []byte("hello"), 0o640); err != nil {
			t.Fatal(err)
		}
		const path, mac, names uint64 = dataAddr, dataAddr + 0x100, dataAddr + 0x200
		p.write(path, str(GuestHome+"/f"))
		for name, want := range map[string]int64{
			"undelete": -ePERM, "coalition": -ePERM, "usrctl": -ePERM, "pivot_root": -ePERM, "system_override": -ePERM, "proc_trace_log": -ePERM,
			"fs_snapshot": -ePERM, "stack_snapshot_with_config": -ePERM, "microstackshot": -ePERM, "grab_pgo_data": -ePERM, "tracker_action": -ePERM,
			"graftdmg": -ePERM, "ungraftdmg": -ePERM, "kas_info": -ePERM, "audit": -ePERM, "auditctl": -ePERM, "getfh": -ePERM, "fhopen": -ePERM,
			"proc_uuid_policy": -ePERM, "coalition_ledger": -ePERM, "socket_delegate": -eACCES,
			"psynch_rw_longrdlock": -eSRCH, "psynch_rw_yieldwrlock": -eSRCH, "psynch_rw_downgrade": 0, "psynch_rw_upgrade": 0, "psynch_rw_unlock2": -eNOTSUP, "peeloff": 0,
		} {
			if got := p.result(t, name, 0, 0, 0, 0); got != want {
				t.Errorf("%s = %d, want %d", name, got, want)
			}
		}
		// Root, where root was answered otherwise, and whoever holds a private entitlement stop.
		stops := func(name string, want bool) {
			t.Helper()
			if _, _, stopped := p.trap(number(t, name), 0, 0, 0, 0); (stopped != "") != want {
				t.Errorf("%s stopped %q, want a stop: %v", name, stopped, want)
			}
		}
		p.uid = 0
		for _, name := range []string{"kas_info", "audit", "auditctl", "getfh", "fhopen", "proc_uuid_policy", "coalition_ledger", "socket_delegate"} {
			stops(name, true)
		}
		for _, name := range []string{"undelete", "coalition", "usrctl", "pivot_root", "system_override", "fs_snapshot", "graftdmg"} {
			stops(name, false)
		}
		p.uid = p.m.user.uid
		p.entitlements = "<plist><dict><key>com.apple.private.kernel.something</key><true/></dict></plist>"
		for _, name := range []string{"fs_snapshot", "kas_info", "stack_snapshot_with_config"} {
			stops(name, true)
		}
		stops("undelete", false)
		stops("system_override", false) // a private entitlement but not the call's own
		p.entitlements = "<plist><dict><key>com.apple.private.kernel.system-override</key><true/></dict></plist>"
		stops("system_override", true)
		p.entitlements = ""

		// settid_with_pid.
		self := uint64(p.pid)
		if a, b, c := p.result(t, "settid_with_pid", self, 1), p.result(t, "settid_with_pid", 1, 1), p.result(t, "settid_with_pid", 99999, 1); a != -ePERM || b != -ePERM || c != -eSRCH {
			t.Errorf("settid_with_pid by a user: of itself %d, of launchd %d, of no process %d", a, b, c)
		}
		if a, b := p.result(t, "settid_with_pid", 0, 1), p.result(t, "settid_with_pid", 99999, 0); a != -eSRCH || b != -ePERM {
			t.Errorf("settid_with_pid by a user: of the kernel %d, back of no process %d", a, b) // giving back looks no process up
		}
		p.uid = 0
		p.groups = []uint32{p.gid, 12, 80}
		if got := p.result(t, "settid_with_pid", self, 1); got != 0 || p.current.taken == nil || len(p.current.taken.groups) != 1 || p.current.taken.groups[0] != p.gid {
			t.Errorf("settid_with_pid by root = %d, taken %+v", got, p.current.taken)
		}
		if got := p.result(t, "settid_with_pid", self, 0); got != 0 || p.current.taken != nil {
			t.Errorf("settid_with_pid back = %d, taken %v", got, p.current.taken)
		}
		if _, _, stopped := p.trap(number(t, "settid_with_pid"), self, 0); stopped == "" {
			t.Errorf("settid_with_pid back with none taken did not stop")
		}
		if _, _, stopped := p.trap(number(t, "settid_with_pid"), 1, 1); stopped == "" {
			t.Errorf("settid_with_pid of launchd did not stop")
		}
		p.groups = nil
		p.uid = p.m.user.uid

		// pid_hibernate is no call of a Mac's: ENOSYS, and SIGSYS, which is not caught and ends it.
		p.cache = &dyldcache.Cache{Platform: dyldcache.IOS}
		if _, _, stopped := p.trap(number(t, "pid_hibernate"), 1); stopped == "" {
			t.Errorf("pid_hibernate on iOS did not stop")
		}
		if got := p.result(t, "audit", 0, 0); got != -eNOSYS {
			t.Errorf("audit on iOS = %d, want ENOSYS", got)
		}
		p.uid = 0
		if _, _, stopped := p.trap(number(t, "memorystatus_control"), 28, 1, 0, 0, 0); stopped == "" {
			t.Errorf("memorystatus_control cmd 28 of launchd on iOS did not stop")
		}
		p.uid = p.m.user.uid
		p.cache = &dyldcache.Cache{}

		// revoke, unmount, copyfile.
		p.write(path, str(GuestHome+"/f"))
		if got := p.result(t, "revoke", path); got != -eNOTSUP {
			t.Errorf("revoke of a file = %d, want ENOTSUP", got)
		}
		if got := p.result(t, "unmount", path, 0); got != -eINVAL {
			t.Errorf("unmount of a file = %d, want EINVAL", got)
		}
		fd := uint64(p.doOpen(GuestHome+"/f", 0, 0))
		if a, b := p.result(t, "funmount", fd, 0), p.result(t, "funmount", 99, 0); a != -eINVAL || b != -eBADF {
			t.Errorf("funmount of a file %d, of no descriptor %d", a, b)
		}
		p.write(path, str("/dev/null"))
		if got := p.result(t, "revoke", path); got != -ePERM {
			t.Errorf("revoke of /dev/null by a user = %d, want EPERM", got)
		}
		for _, mount := range []string{"/"} {
			p.write(path, str(mount))
			if got := p.result(t, "unmount", path, 0); got != -ePERM {
				t.Errorf("unmount of %s by a user = %d, want EPERM", mount, got)
			}
		}
		p.write(path, str(GuestHome+"/nothing"))
		if a, b := p.result(t, "revoke", path), p.result(t, "unmount", path, 0); a != -eNOENT || b != -eNOENT {
			t.Errorf("revoke, unmount of nothing = %d, %d", a, b)
		}
		const to = dataAddr + 0x80
		copyfile := func(from, onto string, flags uint64) int64 {
			p.write(path, str(GuestHome+"/"+from))
			p.write(to, str(GuestHome+"/"+onto))
			return p.result(t, "copyfile", path, to, 0, flags)
		}
		if err := os.Mkdir(filepath.Join(home, "dir"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			from, to string
			flags    uint64
			want     int64
		}{{"f", "new", 0, -eNOTSUP}, {"f", "f", 0, -eEXIST}, {"f", "f", 1, 0}, {"nothing", "new", 0, -eNOENT}, {"dir", "new", 0, -eISDIR},
			{"f", "dir", 0, -eEXIST}, {"f", "dir", 1, -eISDIR}, {"f", "nodir/new", 0, -eNOENT}, {"f", "new", 4, -eNOTSUP}, {"f", "f/new", 0, -eNOTDIR}} {
			if got := copyfile(c.from, c.to, c.flags); got != c.want {
				t.Errorf("copyfile %s to %s with %d = %d, want %d", c.from, c.to, c.flags, got, c.want)
			}
		}
		p.write(path, str(GuestHome+"/f"))
		p.write(to, str(""))
		if got := p.result(t, "copyfile", path, to, 0, 0); got != -eNOENT {
			t.Errorf("copyfile to empty path = %d, want ENOENT", got)
		}
		const pages = dataAddr + 0x300
		p.write(pages, le32(0xaaaaaaaa))
		if got := p.result(t, "vm_pressure_monitor", 0, 0, pages); got != 0 || p.u32(pages) != 0 {
			t.Errorf("vm_pressure_monitor = %d, pages %#x", got, p.u32(pages))
		}
		if _, _, stopped := p.trap(number(t, "vm_pressure_monitor"), 1, 0, pages); stopped == "" {
			t.Errorf("vm_pressure_monitor that waits did not stop")
		}

		// The labels of the kernel's policies.
		asked := func(length uint64, list string) {
			p.write(mac, le64(length, names))
			p.write(names, str(list))
		}
		for list, want := range map[string]int64{"": -eNOENT, "sandbox": -eNOENT, "?sandbox": 0, "*": 0, "?a,?b": 0, "?a,b": -eNOENT, "*,?x": 0} {
			asked(64, list)
			if got := p.result(t, "__mac_get_proc", mac); got != want {
				t.Errorf("__mac_get_proc of %q = %d, want %d", list, got, want)
			} else if want == 0 && p.read(names, 1)[0] != 0 {
				t.Errorf("__mac_get_proc of %q said %q", list, p.cstr(names))
			}
			asked(64, list)
			if got := p.result(t, "__mac_set_proc", mac); got != -eINVAL {
				t.Errorf("__mac_set_proc of %q = %d, want EINVAL", list, got)
			}
		}
		for text, want := range map[string]int64{"bad,missing/value": -eINVAL, "missing/value,bad": -eNOPOLICY} {
			asked(64, text)
			if got := p.result(t, "__mac_execve", 1, 1, 1, mac); got != want {
				t.Errorf("__mac_execve of %q with invalid path = %d, want %d", text, got, want)
			}
		}
		asked(64, "?sandbox")
		p.write(path, str(GuestHome+"/f"))
		for _, c := range []struct {
			name string
			arg  uint64
			want int64
		}{{"__mac_get_pid", self, 0}, {"__mac_get_pid", 1, 0}, {"__mac_get_pid", 99999, -eSRCH}, {"__mac_get_fd", fd, 0}, {"__mac_get_fd", 99, -eBADF},
			{"__mac_get_file", path, 0}, {"__mac_get_link", path, 0}, {"__mac_get_mount", path, 0}, {"__mac_set_fd", fd, -eINVAL}, {"__mac_set_fd", 99, -eBADF},
			{"__mac_set_file", path, -eINVAL}, {"__mac_set_link", path, -eINVAL}} {
			asked(64, "?sandbox")
			if got := p.result(t, c.name, c.arg, mac); got != c.want {
				t.Errorf("%s of %d = %d, want %d", c.name, c.arg, got, c.want)
			}
		}
		asked(64, "?sandbox")
		if got := p.result(t, "__mac_get_pid", 0, mac); got != 0 || p.read(names, 1)[0] != 0 {
			t.Errorf("__mac_get_pid of the kernel = %d, saying %q", got, p.cstr(names))
		}
		p.write(path, str(GuestHome+"/nothing"))
		if a, b := p.result(t, "__mac_get_mount", path, 0), p.result(t, "__mac_get_file", 0, 0); a != -eNOENT || b != -eFAULT {
			t.Errorf("__mac_get_mount of no file with nothing = %d, want ENOENT; __mac_get_file of nowhere = %d", a, b)
		}
		asked(0, "?sandbox")
		if got := p.result(t, "__mac_get_file", nowhere, mac); got != -eINVAL { // the struct is read before the path
			t.Errorf("__mac_get_file of nowhere in no room = %d, want EINVAL", got)
		}
		asked(64, "?sandbox")
		if a, b := p.result(t, "__mac_get_file", path, mac), p.result(t, "__mac_set_file", path, mac); a != -eNOENT || b != -eINVAL {
			t.Errorf("labels of no file = %d, set = %d", a, b)
		}
		for length, want := range map[uint64]int64{0: -eINVAL, 8: -eNAMETOOLONG, 9: 0, 8192: 0, 8193: -eINVAL} {
			asked(length, "?sandbox")
			if got := p.result(t, "__mac_get_proc", mac); got != want {
				t.Errorf("__mac_get_proc in %d bytes = %d, want %d", length, got, want)
			}
		}
		if got := p.result(t, "__mac_get_proc", 0); got != -eFAULT {
			t.Errorf("__mac_get_proc with nothing = %d, want EFAULT", got)
		}
		p.write(mac, le64(8, nowhere))
		if got := p.result(t, "__mac_get_proc", mac); got != -eFAULT {
			t.Errorf("__mac_get_proc with names nowhere = %d, want EFAULT", got)
		}
	})
}
