package emulator

import (
	"fmt"
	"sync"
)

// trustCaches are the release's trust caches as a guest may ask of them: for each hash of a
// code directory, cut to 20 bytes, the restore image's key of the list that has it.
type trustCaches struct {
	once sync.Once
	in   map[[20]byte]string
	err  error
}

// trustCache reads the lists: a version (1 or 2), a UUID, a count, and so many entries in the
// order of their hashes, each a hash of 20 bytes, its kind and flags, and from version 2 two
// bytes more (xnu's osfmk/kern/trustcache.h has version 1; version 2 as the lists of macOS
// 27.2.1 are, where /bin/ls is on the static one and Safari on the app cryptex's).
func (m *Machine) trustCache() (map[[20]byte]string, error) {
	t := &m.trust
	t.once.Do(func() {
		if m.cfg.TrustCaches == nil {
			t.err = fmt.Errorf("no restore image to read them from")
			return
		}
		lists, err := m.cfg.TrustCaches()
		if err != nil {
			t.err = err
			return
		}
		t.in = map[[20]byte]string{}
		for key, list := range lists {
			if len(list) < 24 {
				t.err = fmt.Errorf("%s is %d bytes", key, len(list))
				return
			}
			version, count := le.Uint32(list), int(le.Uint32(list[20:]))
			size := map[uint32]int{1: 22, 2: 24}[version]
			if size == 0 || len(list) != 24+count*size {
				t.err = fmt.Errorf("%s is of version %d, with %d entries in %d bytes", key, version, count, len(list))
				return
			}
			for i := range count {
				hash := [20]byte(list[24+i*size:])
				if _, has := t.in[hash]; !has || key == staticTrustCache {
					t.in[hash] = key
				}
			}
		}
		if _, has := lists[staticTrustCache]; !has {
			t.err = fmt.Errorf("the restore image has no %s", staticTrustCache)
		}
	})
	return t.in, t.err
}

// The restore image's keys of the list of the system volume's code, which the kernel starts
// with, and of the app cryptex's, which is loaded as the system comes up.
const (
	eNODATA          = 96
	staticTrustCache = "StaticTrustCache"
	appTrustCache    = "Cryptex1,AppTrustCache"
)

// amfiTrusted is AMFI's call 95, {a hash of a code directory, its length, where the answer
// goes}: whether the kernel takes the code on trust, which Security asks before it checks a
// signature any other way. As measured on macOS 27.2.1: 1 of a hash on the static trust cache
// (/bin/ls), 2 of one on the app cryptex's (Safari), 0 of any other (a program built there);
// the first 20 bytes are the hash and a length of fewer is ERANGE; no hash is EFAULT and no
// arguments EINVAL. A hash that only another of the release's lists has stops: the system
// cryptex's, which was not measured, and those a running Mac may not have loaded.
func (p *Process) amfiTrusted(a []uint64) int64 {
	if a[2] == 0 {
		return -eINVAL
	}
	w := p.read(a[2], 16)
	hash, length := le.Uint64(w), le.Uint32(w[8:])
	if length < 20 {
		return -eRANGE
	}
	if hash == 0 {
		return -eFAULT
	}
	in, err := p.m.trustCache()
	if err != nil {
		p.unimplemented("whether code is on a trust cache, the release's trust caches being not to be had: "+err.Error(), a)
		return -eNOSYS
	}
	var answer uint64
	switch key := in[[20]byte(p.read(hash, 20))]; key {
	case "":
	case staticTrustCache:
		answer = 1
	case appTrustCache:
		answer = 2
	default:
		p.unimplemented("whether code is on a trust cache, of code on "+key, a)
		return -eNOSYS
	}
	p.write(a[2]+16, le64(answer))
	return 0
}

// sandboxProfileName is the sandbox's call 51, {0, a pid, its version, where the name goes, where
// the room for it is said} (sandbox_proc_getprofilename, by an audit token): the name of the
// profile a process is under. As measured on macOS 27.2.1: ENODATA of a process under none,
// and of one under a profile it gave as text, with nothing written; ESRCH of a pid no process
// has and of a version that is not the process's. A process under a profile stops: which of
// them have a name was not measured.
func (p *Process) sandboxProfileName(a []uint64) int64 {
	w := p.read(a[2], 24)
	of := p.m.process(uint32(le.Uint64(w[8:])))
	if of == nil || of.version != uint32(le.Uint64(w[16:])) {
		return -eSRCH
	}
	if of.extensions != nil {
		p.unimplemented("the name of the sandbox profile of a process that is under one", a)
		return -eNOSYS
	}
	return -eNODATA
}
