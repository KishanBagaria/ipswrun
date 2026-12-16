package emulator

import (
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// The home and the paths of the data volume (--data) are directories of the host's each, and
// one volume to a guest, as they are on a Mac: a file is moved, linked and cloned between them.
// That holds for those the host keeps on one file system of its own, which is where it can be
// done at all; one the host keeps elsewhere is a volume of its own, as any other mount is, and
// as the system's is. (What statfs says of a file's volume is volumeAt's: the home and those paths
// are a Mac's data volume there whatever the host keeps them on.)

// sameVolume says whether two files under the home or a mount are on one volume.
func sameVolume(t1, t2 target) bool {
	return t1.root != nil && t2.root != nil && (t1.root == t2.root || t1.dataOn != 0 && t1.dataOn == t2.dataOn)
}

// between does to a name under one directory of the host's and a name under another what the
// host does between two directories (renameat, linkat). Each directory is found inside its own
// root, so neither name leads out of it.
func (p *Process) between(t1, t2 target, op func(fromDir int, from string, toDir int, to string) error) int64 {
	if t1.rel == "." || t2.rel == "." {
		p.unimplemented("a move or a link of a directory the data volume is made of", nil)
		return -eNOSYS
	}
	from, name1, err := t1.parent()
	if err != nil {
		return hostErrno(err)
	}
	defer from.Close()
	to, name2, err := t2.parent()
	if err != nil {
		return hostErrno(err)
	}
	defer to.Close()
	err = op(int(from.Fd()), name1, int(to.Fd()), name2)
	return hostCall(err)
}

// parent is the directory of the host's that a file under the home or a mount is in, found
// inside its root, and the file's name in it: what the host's calls that take a directory and a
// name are given, so that a last name that is a link is not followed out of the root.
func (t target) parent() (*os.File, string, error) {
	dir, err := beneathOpen(t.root, filepath.Dir(t.rel))
	return dir, filepath.Base(t.rel), err
}

// renameHost moves a file to another name of its volume.
func (p *Process) renameHost(t1, t2 target) int64 {
	// A regular file moved to a new name or onto another regular file changes no directory's
	// way through (see searchable); a directory or a link moved, or one moved onto, may change any.
	var from, onto syscall.Stat_t
	plain := t1.root != nil && t1.statRaw(false, &from) == nil && from.Mode&syscall.S_IFMT == syscall.S_IFREG
	if plain && t2.root != nil && t2.statRaw(false, &onto) == nil {
		plain = onto.Mode&syscall.S_IFMT == syscall.S_IFREG
	}
	if plain {
		p.m.changedLinks()
	} else {
		p.m.changed()
	}
	var errno int64
	if t1.root == t2.root {
		errno = hostCall(t1.root.Rename(t1.rel, t2.rel))
		if errno == -eEXIST {
			// os.Root.Rename rejects replacing an existing directory before
			// asking the host. Darwin allows an empty one (diraclops.c).
			errno = p.between(t1, t2, unix.Renameat)
		}
	} else {
		errno = p.between(t1, t2, unix.Renameat)
	}
	if errno == 0 {
		p.m.recordMoved(t1, t2)
	}
	return errno
}

// linkHost gives a file another name on its volume.
func (p *Process) linkHost(t1, t2 target) int64 {
	p.m.changedLinks() // a name given a file, where a link may lead
	if t1.root == t2.root {
		return hostCall(t1.root.Link(t1.rel, t2.rel))
	}
	return p.between(t1, t2, func(fromDir int, from string, toDir int, to string) error {
		return unix.Linkat(fromDir, from, toDir, to, 0)
	})
}
