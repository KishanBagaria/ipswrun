package emulator

import (
	"bytes"
	"io"
	"slices"

	"github.com/blacktop/go-macho"
	"github.com/blacktop/go-macho/types"
)

// lineage is what tells a process from every other the machine has had, as a Mac's kernel was
// measured to keep it (tests/kernel/proc/unique.c): the UUID of its program, a number of its own that no
// later process is given, and a version that moves on with every new process and every program
// one becomes, with its parent's number and the version its parent had when it was made.
type lineage struct {
	uuid                   [16]byte
	unique, parentUnique   uint64
	version, parentVersion uint32
}

// launchd's are the first of each, and it has no parent.
var launchdLineage = lineage{unique: 1, version: 1}

// descend is what a new process of a program has, as the child of one.
func (m *Machine) descend(of lineage, uuid [16]byte) lineage {
	m.uniques++
	return lineage{uuid: uuid, unique: launchdLineage.unique + m.uniques, version: m.moveOn(), parentUnique: of.unique, parentVersion: of.version}
}

// moveOn is the next version, for a new process or for the program one becomes.
func (m *Machine) moveOn() uint32 {
	m.versions++
	return launchdLineage.version + m.versions
}

// uniqueInfo is a struct proc_uniqidentifierinfo.
func (l lineage) uniqueInfo() []byte {
	return slices.Concat(l.uuid[:], le64(l.unique, l.parentUnique), le32(l.version, l.parentVersion), make([]byte, 16))
}

// machoHeaders is a Mach-O's load commands without its symbol tables, which the kernel never
// reads to start a program (xnu's mach_loader.c has no case for LC_SYMTAB or LC_DYSYMTAB) and
// which are most of what parsing a large one takes. Whatever needs symbols (thread dumps) parses
// the whole file.
func machoHeaders(r io.ReaderAt) (*macho.File, error) {
	return macho.NewFile(r, macho.FileConfig{LoadExcluding: []types.LoadCmd{types.LC_SYMTAB, types.LC_DYSYMTAB}})
}

// uuidOf is the UUID a program's file has for itself, of the part of it that runs here; zeros
// for one that has none.
func uuidOf(program []byte) (uuid [16]byte, err error) {
	exe, err := thin(program, 0, cpuSubtypeARM64E)
	if err != nil {
		return uuid, err
	}
	f, err := machoHeaders(bytes.NewReader(exe))
	if err != nil {
		return uuid, err
	}
	if u := f.UUID(); u != nil {
		uuid = u.UUID
	}
	return uuid, nil
}

// machoPlatform returns the Darwin platform ID from a Mach-O's LC_BUILD_VERSION or
// LC_VERSION_MIN_* load commands, matching XNU bsd/kern/mach_loader.c:1682-1729 and 2730-2756.
func machoPlatform(f *macho.File) uint32 {
	if bvs := f.BuildVersions(); len(bvs) > 0 {
		return uint32(bvs[0].Platform)
	}
	if vm := f.VersionMin(); vm != nil {
		switch vm.LoadCmd {
		case types.LC_VERSION_MIN_MACOSX:
			return 1
		case types.LC_VERSION_MIN_IPHONEOS:
			return 2
		case types.LC_VERSION_MIN_TVOS:
			return 3
		case types.LC_VERSION_MIN_WATCHOS:
			return 4
		}
	}
	return 0
}

// platformOf returns the Mach-O platform ID of a program binary.
func platformOf(program []byte) (uint32, error) {
	exe, err := thin(program, 0, cpuSubtypeARM64E)
	if err != nil {
		return 0, err
	}
	f, err := machoHeaders(bytes.NewReader(exe))
	if err != nil {
		return 0, err
	}
	return machoPlatform(f), nil
}

// machoSDK returns the Mach-O SDK version from LC_BUILD_VERSION or LC_VERSION_MIN_*, matching
// XNU proc_sdk (bsd/kern/mach_loader.c).
func machoSDK(f *macho.File) uint32 {
	if bvs := f.BuildVersions(); len(bvs) > 0 {
		return uint32(bvs[0].Sdk)
	}
	if vm := f.VersionMin(); vm != nil {
		return uint32(vm.Sdk)
	}
	return 0
}
