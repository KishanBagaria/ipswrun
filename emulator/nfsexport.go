package emulator

import "slices"

type nfsExport struct {
	FSPath, Subpath string
	FSID, ID        uint32
}

func (e nfsExport) path() string {
	if len(e.FSPath) > 1 && e.Subpath != "" {
		return e.FSPath + "/" + e.Subpath
	}
	return e.FSPath + e.Subpath
}

// limit(unmeasured): Privileged offline exports follow XNU bsd/nfs/nfs_subs.c (nfsrv_export). Host exports were left untouched.
func (p *Process) nfsExport(a []uint64) int64 {
	const (
		del      = 1
		add      = 2
		clearAll = 4
		offline  = 8
		check    = 16
	)
	if !p.readableAll(a[1], 40) {
		return -eFAULT
	}
	b := p.read(a[1], 40)
	flags := le.Uint32(b[24:])
	if flags != check && p.uid != 0 {
		return -ePERM
	}
	if flags&clearAll != 0 {
		p.m.nfsExports = nil
		return 0
	}
	path, err := p.copyPathBytes(le.Uint64(b[8:]))
	if err != 0 {
		return err
	}
	e := nfsExport{FSID: le.Uint32(b), ID: le.Uint32(b[4:]), FSPath: string(path)}
	exports := p.m.nfsExports
	first := slices.IndexFunc(exports, func(x nfsExport) bool { return x.FSID == e.FSID })
	if flags != check {
		if first < 0 && flags&add == 0 {
			return -eNOENT
		}
		if first >= 0 && exports[first].FSPath != e.FSPath {
			return -eEXIST
		}
	}
	if flags == check || first < 0 || flags&(add|offline) == add {
		t, _, errno := p.describePath("nfssvc", e.FSPath, true)
		if errno == 0 {
			if t.path == p.volumeAt(t.path).mount {
				// VFS_VPTOFH and VFC_VFSREADDIR_EXTENDED determine exportability.
				p.unimplemented("nfssvc", a)
				return -eNOSYS
			}
			errno = -eINVAL
		}
		if flags&offline == 0 {
			return errno
		}
	}
	sub := le.Uint64(b[16:])
	if sub == 0 {
		if flags&del != 0 {
			p.m.nfsExports = slices.DeleteFunc(exports, func(x nfsExport) bool { return x.FSID == e.FSID })
			return 0
		}
		p.unimplemented("nfssvc export without subpath", a)
		return -eNOSYS
	}
	name, err := p.copyPathBytes(sub)
	if err != 0 {
		return err
	}
	e.Subpath = string(name)
	i := slices.IndexFunc(exports, func(x nfsExport) bool { return x.FSID == e.FSID && x.ID == e.ID })
	if i >= 0 && exports[i].Subpath != e.Subpath {
		return -eEXIST
	}
	if i < 0 && flags&add == 0 {
		return -eNOENT
	}
	// Only a single offline default rule is represented. A zero count
	// leaves a new export without options, which XNU immediately drops.
	count := le.Uint32(b[28:])
	if count > 1 || flags&(del|add) == 0 {
		p.unimplemented("nfssvc export options", a)
		return -eNOSYS
	}
	if count == 1 {
		addr := le.Uint64(b[32:])
		// nfs_export_net_args: flags, xucred, two sockaddr_storage, nfs_sec.
		if !p.readableAll(addr, 360) {
			return -eFAULT
		}
		net := p.read(addr, 360)
		addrLen, addrFamily := net[80], net[81]
		maskLen, maskFamily := net[208], net[209]
		offlineDefault := le.Uint32(net) == 0x40 && addrFamily == 0 && maskLen == 0 && maskFamily == 0 && le.Uint32(net[336:]) == 0
		if addrLen != 0 || flags&add != 0 && !offlineDefault {
			p.unimplemented("nfssvc export network options", a)
			return -eNOSYS
		}
	}
	if i >= 0 && flags&del != 0 {
		if flags&add != 0 && count != 0 {
			// Replace the rule in place, preserving order among equal paths.
			p.m.nfsExports[i] = e
			return 0
		}
		exports = slices.Delete(exports, i, i+1)
		p.m.nfsExports = exports
		i = -1
	}
	if flags&add == 0 || count == 0 {
		return 0
	}
	if i >= 0 {
		return -eEXIST
	}
	// XNU orders filesystem groups and their subpaths in descending
	// byte order. Equal paths with different IDs retain insertion order.
	at := 0
	if first < 0 {
		for at < len(exports) && exports[at].FSPath >= e.FSPath {
			at++
		}
	} else {
		at = first
		for at < len(exports) && exports[at].FSID == e.FSID && exports[at].Subpath >= e.Subpath {
			at++
		}
	}
	p.m.nfsExports = slices.Insert(exports, at, e)
	return 0
}
