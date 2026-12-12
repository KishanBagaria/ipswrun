package emulator

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestFDDispatchTable pins the syscall contract (read, write, pread, pwrite, lseek, fsync,
// ftruncate, ioctl, fstat) for every concrete fd implementation so fdBase defaults cannot
// silently drift for existing or newly added descriptor types.
func TestFDDispatchTable(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		tmpPath := filepath.Join(t.TempDir(), "ro.txt")
		if err := os.WriteFile(tmpPath, []byte("hello"), 0o644); err != nil {
			t.Fatal(err)
		}
		roHost, err := syscall.Open(tmpPath, syscall.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = syscall.Close(roHost) })

		nullHost, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = syscall.Close(nullHost) })

		pipeR, pipeW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pipeR.Close(); pipeW.Close() })

		// Sentinel value meaning the call stops the run via p.unimplemented.
		const wantStop int64 = -0x7fffffff

		call := func(fn func() int64) (got int64) {
			defer func() {
				if r := recover(); r != nil {
					if _, ok := r.(stop); ok {
						got = wantStop
						return
					}
					panic(r)
				}
			}()
			return fn()
		}

		sockA := newLocalStreamSocket(&socketPair{id: 98}, false, false)
		sockB := newLocalStreamSocket(sockA.pair, true, false)
		sockA.peer, sockB.peer = sockB, sockA
		sockA.local().sends, sockA.local().takes = socketSize, socketSize
		sockB.local().sends, sockB.local().takes = socketSize, socketSize

		term := &terminal{id: 99, clock: p.m.clock, firsts: 1, seconds: 1, was: true}
		term.reset()
		deadTerm := &terminal{id: 100, clock: p.m.clock, firsts: 1, seconds: 1}
		deadTerm.reset()
		pipeQ := &pipe{id: 101, size: pipeSize, readers: 1, writers: 1}
		shm := &sharedMemory{mode: 0o600, refs: 1, data: []byte("abcd")}

		type row struct {
			name      string
			makeFD    func() fd
			read      int64
			write     int64
			pread     int64
			pwrite    int64
			lseek     int64
			fsync     int64
			ftruncate int64
			ioctl     int64
			fstat     int64
			skipFsync bool
			skipIoctl bool
		}

		rows := []row{
			{
				name: "hostFileFD(ro)",
				makeFD: func() fd {
					return &hostFileFD{fdBase: fdBase{path: "/Users/emu/ro.txt"}, host: roHost}
				},
				read: 4, write: -eBADF, pread: 4, pwrite: -eBADF, lseek: 4,
				fsync: 0, ftruncate: -eINVAL, ioctl: -eNOTTY, fstat: 0,
			},
			{
				name: "hostFileFD(/dev/null)",
				makeFD: func() fd {
					return &hostFileFD{fdBase: fdBase{path: "/dev/null"}, host: nullHost}
				},
				read: 0, write: -eBADF, pread: 0, pwrite: -eBADF, lseek: 0,
				fsync: 0, ftruncate: -eINVAL, ioctl: -eNODEV, fstat: 0,
			},
			{
				name:      "stdioFile(pipeW)",
				makeFD:    func() fd { return &stdioFile{host: int(pipeW.Fd())} },
				read:      -eBADF,
				write:     -eBADF,
				pread:     -eSPIPE,
				pwrite:    -eBADF,
				lseek:     -eSPIPE,
				fsync:     -eINVAL,
				ftruncate: -eBADF,
				ioctl:     -eNOTTY,
				fstat:     0,
			},
			{
				name:      "stdioFile(stdout)",
				makeFD:    func() fd { return &stdioFile{host: 1} },
				read:      -eBADF,
				write:     4,
				pread:     -eSPIPE,
				pwrite:    -eBADF,
				lseek:     -eSPIPE,
				ftruncate: -eBADF,
				fstat:     0,
				skipFsync: true, // depends on host test runner stdout
				skipIoctl: true, // depends on host test runner stdout
			},
			{
				name: "stdioFile(/dev/null)",
				makeFD: func() fd {
					return &stdioFile{host: nullHost}
				},
				read: -eBADF, write: -eBADF, pread: -eSPIPE, pwrite: -eBADF, lseek: -eSPIPE,
				ftruncate: -eBADF, ioctl: -eNODEV, fstat: 0,
				skipFsync: true, // host syscall.Fsync(/dev/null) differs between macOS (0) and Linux (EINVAL)
			},
			{
				name:      "dirFile",
				makeFD:    func() fd { return &dirFile{fdBase: fdBase{path: "/tmp"}} },
				read:      -eISDIR,
				write:     -eBADF,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     0,
				fsync:     0,
				ftruncate: -eBADF,
				ioctl:     -eNOTTY,
				fstat:     0,
			},
			{
				name: "dataFile",
				makeFD: func() fd {
					return &dataFile{memFile: memFile{fdBase: fdBase{path: "/etc/hosts"}}, data: []byte("abcdef")}
				},
				read:      4,
				write:     -eBADF,
				pread:     4,
				pwrite:    -eBADF,
				lseek:     4,
				fsync:     0,
				ftruncate: -eINVAL,
				ioctl:     -eNOTTY,
				fstat:     0,
			},
			{
				name: "cacheFile",
				makeFD: func() fd {
					return &cacheFile{memFile: memFile{fdBase: fdBase{path: "/usr/lib/dyld"}}, cache: &fakeCacheFile{data: []byte("abcdef")}}
				},
				read:      4,
				write:     -eBADF,
				pread:     4,
				pwrite:    -eBADF,
				lseek:     4,
				fsync:     0,
				ftruncate: -eINVAL,
				ioctl:     -eNOTTY,
				fstat:     0,
			},
			{
				name:      "pipeFD(read,nonblock)",
				makeFD:    func() fd { return &pipeFD{refFD: refFD{fdBase: fdBase{flags: flagNonblock}, refs: 1}, pipe: pipeQ} },
				read:      -eAGAIN,
				write:     -eBADF,
				pread:     -eSPIPE,
				pwrite:    -eSPIPE,
				lseek:     -eSPIPE,
				fsync:     -eINVAL,
				ftruncate: -eINVAL,
				ioctl:     -eNOTTY,
				fstat:     0,
			},
			{
				name:      "socketFD(local,nonblock)",
				makeFD:    func() fd { return newSocketFD(sockA, flagNonblock|2) },
				read:      -eAGAIN,
				write:     4,
				pread:     -eSPIPE,
				pwrite:    -eSPIPE,
				lseek:     -eSPIPE,
				fsync:     -eINVAL,
				ftruncate: -eINVAL,
				ioctl:     -eOPNOTSUPP,
				fstat:     0,
			},
			{
				name: "ttyFD(pty,nonblock)",
				makeFD: func() fd {
					return &ttyFD{refFD: refFD{fdBase: fdBase{flags: flagNonblock | 2}, refs: 1}, tty: term, first: true}
				},
				read:      -eAGAIN,
				write:     4,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     -eSPIPE,
				fsync:     0,
				ftruncate: -eBADF,
				ioctl:     0,
				fstat:     0,
			},
			{
				name: "ttyFD(dead)",
				makeFD: func() fd {
					return &ttyFD{refFD: refFD{fdBase: fdBase{flags: flagNonblock | 2}, refs: 1}, tty: deadTerm, dead: true}
				},
				read:      0,
				write:     -eIO,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     -eSPIPE,
				fsync:     0,
				ftruncate: -eBADF,
				ioctl:     -eNOTTY,
				fstat:     -eBADF, // ptyopen.c: revoked replica
			},
			{
				name:      "userKqueue",
				makeFD:    func() fd { return &userKqueue{} },
				read:      -eNXIO,
				write:     -eNXIO,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     -eSPIPE,
				fsync:     -eINVAL,
				ftruncate: -eINVAL,
				ioctl:     -eNOTTY,
				fstat:     0,
			},
			{
				name:      "shmFile",
				makeFD:    func() fd { return &shmFile{fdBase: fdBase{flags: 2}, shared: shm} },
				read:      -eNXIO,
				write:     -eNXIO,
				pread:     -eSPIPE,
				pwrite:    -eSPIPE,
				lseek:     -eSPIPE,
				fsync:     -eINVAL,
				ftruncate: 0,
				ioctl:     -eNOTTY,
				fstat:     0,
			},
			{
				name:      "semFD",
				makeFD:    func() fd { return &semFD{refFD: refFD{refs: 1}, sem: &namedSemaphore{}} },
				read:      -eNXIO,
				write:     -eBADF,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     -eSPIPE,
				fsync:     -eINVAL,
				ftruncate: -eINVAL,
				ioctl:     -eNOTTY,
				fstat:     -eBADF,
			},
			{
				name:      "necpSession",
				makeFD:    func() fd { return &necpSession{policies: map[uint32][]byte{}} },
				read:      wantStop,
				write:     wantStop,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     wantStop,
				fsync:     -eINVAL,
				ftruncate: -eINVAL,
				ioctl:     wantStop,
				fstat:     -eBADF,
			},
			{
				name: "necpClientFD",
				makeFD: func() fd {
					return &necpClientFD{clients: map[[16]byte]*necpClientEntry{}, flows: map[[16]byte]*necpClientEntry{}}
				},
				read:      -eNXIO,
				write:     -eNXIO,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     -eSPIPE,
				fsync:     -eINVAL,
				ftruncate: -eINVAL,
				ioctl:     -eNOTTY,
				fstat:     -eBADF,
			},
			{
				name: "nexusController",
				makeFD: func() fd {
					return &nexusController{providers: map[[16]byte]*nexusProvider{}, instances: map[[16]byte]*nexusProvider{}}
				},
				read:      -eNXIO,
				write:     -eNXIO,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     -eSPIPE,
				fsync:     -eINVAL,
				ftruncate: -eINVAL,
				ioctl:     -eNOTSUP,
				fstat:     -eBADF,
			},
			{
				name:      "fseWatcher",
				makeFD:    func() fd { return &fseWatcher{refFD: refFD{fdBase: fdBase{flags: flagNonblock}, refs: 1}} },
				read:      -eINVAL,
				write:     -eNXIO,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     -eSPIPE,
				fsync:     -eINVAL,
				ftruncate: -eINVAL,
				ioctl:     -eINVAL,
				fstat:     -eBADF,
			},
			{
				name:      "fseDeviceFD(ro)",
				makeFD:    func() fd { return &fseDeviceFD{refFD: refFD{refs: 1}} },
				read:      -eIO,
				write:     -eBADF,
				pread:     -eISDIR,
				pwrite:    -eBADF,
				lseek:     0,
				fsync:     0,
				ftruncate: -eINVAL,
				ioctl:     -eINVAL,
				fstat:     0,
			},
		}

		p.write(dataAddr, []byte("test"))
		for _, tc := range rows {
			f := tc.makeFD()
			n := p.newFD(f)
			check := func(op string, got, want int64) {
				if got != want {
					t.Errorf("%s %s = %d, want %d", tc.name, op, got, want)
				}
			}
			check("read", call(func() int64 { return sysRead(p, []uint64{n, dataAddr, 4}) }), tc.read)
			check("write", call(func() int64 { return sysWrite(p, []uint64{n, dataAddr, 4}) }), tc.write)
			check("pread", call(func() int64 { return sysPread(p, []uint64{n, dataAddr, 4, 0}) }), tc.pread)
			check("pwrite", call(func() int64 { return sysPwrite(p, []uint64{n, dataAddr, 4, 0}) }), tc.pwrite)
			check("lseek", call(func() int64 { return sysLseek(p, []uint64{n, 0, 1}) }), tc.lseek)
			if !tc.skipFsync {
				check("fsync", call(func() int64 { return sysFsync(p, []uint64{n}) }), tc.fsync)
			}
			check("ftruncate", call(func() int64 { return sysFtruncate(p, []uint64{n, 0}) }), tc.ftruncate)
			if !tc.skipIoctl {
				check("ioctl", call(func() int64 { return sysIoctl(p, []uint64{n, ioctlGetTerm, dataAddr}) }), tc.ioctl)
			}
			check("fstat", call(func() int64 { return sysFstat64(p, []uint64{n, dataAddr}) }), tc.fstat)
			delete(p.fds, n)
		}

		// Pin duplicateFD and inheritFD non-nil contracts and fork/exec filtering.
		dupPipe, err := duplicateFD(&pipeFD{refFD: refFD{refs: 1}, pipe: pipeQ})
		if err != nil || dupPipe == nil || dupPipe.(*pipeFD).refs != 2 {
			t.Fatalf("duplicateFD(pipeFD) = (%v, %v), want non-nil refs=2", dupPipe, err)
		}
		if d, keep, err := inheritFD(&userKqueue{}, false); err != nil || keep || d != nil {
			t.Errorf("inheritFD(userKqueue, fork) = (%v, %v, %v), want (nil, false, nil)", d, keep, err)
		}
		if d, keep, err := inheritFD(&userKqueue{}, true); err != nil || keep || d != nil {
			t.Errorf("inheritFD(userKqueue, exec) = (%v, %v, %v), want (nil, false, nil)", d, keep, err)
		}
		ns := &necpSession{policies: map[uint32][]byte{}}
		if d, keep, err := inheritFD(ns, false); err != nil || keep || d != nil {
			t.Errorf("inheritFD(necpSession, fork) = (%v, %v, %v), want (nil, false, nil)", d, keep, err)
		}
		if d, keep, err := inheritFD(ns, true); err != nil || !keep || d != ns {
			t.Errorf("inheritFD(necpSession, exec) = (%v, %v, %v), want (self, true, nil)", d, keep, err)
		}
		nc := &necpClientFD{clients: map[[16]byte]*necpClientEntry{}, flows: map[[16]byte]*necpClientEntry{}}
		if d, keep, err := inheritFD(nc, false); err != nil || keep || d != nil {
			t.Errorf("inheritFD(necpClientFD, fork) = (%v, %v, %v), want (nil, false, nil)", d, keep, err)
		}
		if d, keep, err := inheritFD(nc, true); err != nil || !keep || d != nc {
			t.Errorf("inheritFD(necpClientFD, exec) = (%v, %v, %v), want (self, true, nil)", d, keep, err)
		}
		// Closed host fd: duplicateFD must return an untyped nil interface, not a typed (*hostFileFD)(nil).
		badHost, err := syscall.Open(tmpPath, syscall.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = syscall.Close(badHost)
		if d, err := duplicateFD(&hostFileFD{host: badHost}); err == nil || d != nil {
			t.Errorf("duplicateFD(closed host) = (%#v, %v), want (nil, err)", d, err)
		}
		if d, keep, err := inheritFD(&hostFileFD{host: badHost}, false); err == nil || keep || d != nil {
			t.Errorf("inheritFD(closed host) = (%#v, %v, %v), want (nil, false, err)", d, keep, err)
		}
	})
}
