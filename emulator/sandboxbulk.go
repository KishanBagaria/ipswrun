package emulator

import (
	"fmt"
	"slices"
)

// sandboxCheckBulk is Sandbox 21, sandbox_check_bulk: {pid, pidversion, operation, flag word,
// count, items, results}, an item being a file's number and the id of its volume (fsid_t), 16
// bytes, and a result a byte for each, as libsystem_sandbox packs it and Spotlight's index asks
// it (file-read-data) of the files it would answer a client with. As measured on macOS 27.3
// (tests/kernel/system/sbbulk.c), of reading a file's data by a process in no sandbox: each
// result is 0, of a file of the user's, one only root may read, a folder, a file of the system
// volume, its root and Preboot's, 2 for a number the volume has no file for and 22 for a volume
// there is not; no operation, one that is not one, no items, no results or a count of 0 are
// EINVAL with nothing written, a process that is not there (by its number and version) is ESRCH,
// and the flag words libsystem_sandbox makes of its flags (0, 1, 0x10, 0x11) and the others tried
// (2, 4, 8, 0x20) change nothing. What a process in a sandbox is told is its profile's to say,
// which is not evaluated here, so that stops, as do other operations (writing a file's data is
// denied of the system volume's root, which the single check of "/" allows) and flag words.
func (p *Process) sandboxCheckBulk(a []uint64) int64 {
	w := p.read(a[2], 56)
	pid, version, op, word := le.Uint64(w), le.Uint64(w[8:]), le.Uint64(w[16:]), le.Uint64(w[24:])
	count, items, results := le.Uint64(w[32:]), le.Uint64(w[40:]), le.Uint64(w[48:])
	if op == 0 || count == 0 || items == 0 || results == 0 {
		return -eINVAL
	}
	name := p.cstr(op)
	switch {
	case slices.Contains(sandboxNotOperations, name):
		return -eINVAL
	case name != "file-read-data",
		!slices.Contains([]uint64{0, 1, 2, 4, 8, 0x10, 0x11, 0x20}, word):
		p.unimplemented(fmt.Sprintf("sandbox check of many files, of the operation %s with the flag word %#x", name, word), a)
		return -eNOSYS
	case count > 4096:
		// A count of -1 is ENOMEM and one past the items EFAULT, as measured; where between
		// the kernel stops allocating was not.
		p.unimplemented(fmt.Sprintf("sandbox check of %d files", count), a)
		return -eNOSYS
	}
	var target *Process
	for _, proc := range p.m.procs {
		if !proc.exited && uint64(proc.pid) == pid && uint64(proc.version) == version {
			target = proc
		}
	}
	// launchd is no process of the machine's list, and is in no sandbox.
	launchd := pid == launchdPID && version == uint64(launchdLineage.version)
	if target == nil && !launchd {
		return -eSRCH
	}
	if target != nil && target.extensions != nil {
		p.unimplemented(fmt.Sprintf("sandbox check of many files for pid %d, which is in a sandbox only its profile answers for", pid), a)
		return -eNOSYS
	}
	if !p.readableAll(items, count*16) {
		return -eFAULT
	}
	list := p.read(items, count*16)
	out := make([]byte, count)
	for i := range out {
		volume, number := le.Uint32(list[16*i+8:]), le.Uint64(list[16*i:])
		_, errno := p.objectByID(volume, number, true)
		if kind := le.Uint32(list[16*i+12:]); errno != -eNOTSUP && kind != fsTypeAPFS {
			// A volume's id was measured beside its type, as statfs gives the two, and beside
			// nothing when no volume has it.
			p.unimplemented(fmt.Sprintf("sandbox check of a file of the volume %#x said to be of the type %#x", volume, kind), a)
			return -eNOSYS
		}
		switch errno {
		case 0:
		case -eNOENT:
			out[i] = byte(eNOENT)
		case -eNOTSUP: // no volume has the id
			out[i] = byte(eINVAL)
		default:
			p.unimplemented(fmt.Sprintf("sandbox check of the file %d of the volume %#x (%d)", number, volume, -errno), a)
			return -eNOSYS
		}
	}
	if !p.writes(results, out) {
		return -eFAULT
	}
	return 0
}
