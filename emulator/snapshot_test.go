package emulator

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// TestSnapshotAllFieldsExported verifies via reflection that every struct reachable from
// snapshotMachine has only exported fields, guaranteeing encoding/gob preserves 100% of fields.
func TestSnapshotAllFieldsExported(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var walk func(rt reflect.Type, path string)
	walk = func(rt reflect.Type, path string) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Array {
			rt = rt.Elem()
		}
		if rt.Kind() == reflect.Map {
			walk(rt.Key(), path+".<key>")
			walk(rt.Elem(), path+".<val>")
			return
		}
		if rt.Kind() != reflect.Struct {
			return
		}
		if seen[rt] {
			return
		}
		seen[rt] = true
		for i := range rt.NumField() {
			f := rt.Field(i)
			if f.PkgPath != "" {
				t.Errorf("unexported field %s (%s.%s) breaks gob serialization", path+"."+f.Name, rt.Name(), f.Name)
			}
			walk(f.Type, path+"."+f.Name)
		}
	}
	walk(reflect.TypeOf(snapshotMachine{}), "snapshotMachine")
}

// TestSnapshotKextHandlerCoverage verifies every package-level KPI handler func(*kextHost)
// declared in the emulator package is registered in kextHandlers so snapshots rebind all traps.
func TestSnapshotKextHandlerCoverage(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var missing []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, decl := range af.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || !strings.HasPrefix(fd.Name.Name, "kpi") {
				continue
			}
			// Match func kpi*(k *kextHost) with 0 results.
			if fd.Type.Params == nil || len(fd.Type.Params.List) != 1 || fd.Type.Results != nil {
				continue
			}
			star, ok := fd.Type.Params.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			ident, ok := star.X.(*ast.Ident)
			if !ok || ident.Name != "kextHost" {
				continue
			}
			if _, ok := kextHandlers[fd.Name.Name]; !ok {
				missing = append(missing, fd.Name.Name+" ("+file+")")
			}
		}
	}
	if len(missing) > 0 {
		t.Fatalf("unregistered kpi handlers in kextHandlers: %v", missing)
	}
}

func testUnicornForBackend(t *testing.T, backend Backend) string {
	t.Helper()
	if backend != BackendUnicorn {
		return ""
	}
	base, err := os.UserCacheDir()
	if err != nil {
		t.Skip(err)
	}
	wantHash := unicornBuilds[runtime.GOOS+"/"+runtime.GOARCH].librarySHA256
	for _, dir := range []string{filepath.Join(base, "ipswrun", "cache"), filepath.Join(base, "ipswrun")} {
		p := unicornPath(dir)
		if library, err := os.ReadFile(p); err == nil && sha256Hex(library) == wantHash {
			return p
		}
	}
	t.Skip("no verified libunicorn in user cache directory; run ipswrun --setup")
	return ""
}

// setupTestProcessBacked creates a Machine with one test Process at m.procs[0] using clean code
// & data regions on the given Backend, plus writable Home and Data mounts.
func setupTestProcessBacked(t *testing.T, backend Backend, homeDir, dataDir, dataBaseDir string, extra ...Mount) (*Machine, *Process) {
	t.Helper()
	unicorn := testUnicornForBackend(t, backend)
	var m *Machine
	var p *Process
	var err error
	onMain(func() {
		mounts := append([]Mount{{Guest: "/var/mobile/test", Host: dataDir, Base: dataBaseDir, Data: true}}, extra...)
		m, err = NewMachine(Config{
			Backend: backend,
			Unicorn: unicorn,
			Cache:   &dyldcache.Cache{},
			Home:    homeDir,
			Mounts:  mounts,
			Dyld:    le32(0xFEEDFACF, cpuARM64, 0, 0, 0, 0, 0, 0),
			OS:      map[string]string{"build": "26B131", "version": "27.2.1"},
		})
		if err != nil {
			return
		}
		exe := filepath.Join(t.TempDir(), "guest")
		p, err = m.newProcess(exe, []byte("test"), GuestExe)
		if err != nil {
			m.Close()
			return
		}
		m.hasMain = true
		p.uc.memMap(codeAddr, pageSize, protAll)
		p.uc.memMap(dataAddr, pageSize, protAll)
		p.mapped[codeAddr/pageSize] = untrackedPage
		p.mapped[dataAddr/pageSize] = untrackedPage
		p.addRegion(&region{start: codeAddr, end: codeAddr + pageSize, name: "code"})
		p.addRegion(&region{start: dataAddr, end: dataAddr + pageSize, name: "data"})
	})
	if err != nil {
		t.Fatalf("setupTestProcessBacked(%s): %v", backend, err)
	}
	t.Cleanup(func() { onMain(m.Close) })
	return m, p
}

// copyTreePlain recursively copies a snapshot directory to a fresh location so files obtain new
// host dev/ino values (verifying relocated disk snapshot loading).
func copyTreePlain(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(out, info.Mode().Perm())
		case info.Mode()&os.ModeSymlink != 0:
			to, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(to, out)
		default:
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(out, b, info.Mode().Perm())
		}
	})
	if err != nil {
		t.Fatalf("copyTreePlain(%s -> %s): %v", src, dst, err)
	}
}

func TestSnapshotMappedChangeTime(t *testing.T) {
	t.Run("unicorn", func(t *testing.T) { testSnapshotMappedChangeTime(t, BackendUnicorn) })
	if backend := NativeBackend(); backend != "" && vmSetup() == nil {
		t.Run(string(backend), func(t *testing.T) { testSnapshotMappedChangeTime(t, backend) })
	}
}

func testSnapshotMappedChangeTime(t *testing.T, backend Backend) {
	data := t.TempDir()
	m, p := setupTestProcessBacked(t, backend, t.TempDir(), data, "")
	const file = "/var/mobile/test/alias"
	if err := os.WriteFile(filepath.Join(data, "reader"), []byte("r"), 0644); err != nil {
		t.Fatal(err)
	}
	var addr, fd, reader, readAddr uint64
	var change, readerChange int64
	onMain(func() {
		ro := p.doOpen("/var/mobile/test/reader", 0, 0)
		mapping := sysMmap(p, []uint64{0, pageSize, protRead, mapShared, uint64(ro), 0})
		if ro < 0 || mapping < 0 {
			t.Fatalf("read-only mapping: fd %d, mmap %d", ro, mapping)
		}
		reader, readAddr = uint64(ro), uint64(mapping)
		ri, errno := p.describeFD(p.fds[reader])
		if errno != 0 {
			t.Fatalf("reader stat: %d", errno)
		}
		readerChange = ri.times[2]
		n := p.doOpen(file, 0x602, 0600)
		if n < 0 || p.sysWrite(uint64(n), []byte("a")) != 1 {
			t.Fatal("create mapped file")
		}
		fd = uint64(n)
		if err := syscall.Ftruncate(p.fds[fd].(*hostFileFD).host, 2*pageSize); err != nil {
			t.Fatal(err)
		}
		at := sysMmap(p, []uint64{0, 2 * pageSize, protRead | protWrite, mapShared, fd, 0})
		if at < 0 {
			t.Fatalf("map: %d", at)
		}
		addr = uint64(at)
		p.read(addr+pageSize, 1) // materialize a page that a replacement can remove
		info, errno := p.describeFD(p.fds[fd])
		if errno != 0 {
			t.Fatalf("stat: %d", errno)
		}
		change = info.times[2]
		p.write(addr, []byte("b")) // the snapshot must write this back without advancing ctime
	})
	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	for _, mode := range []string{"copy", "same", "replacement", "edited"} {
		upper, want := t.TempDir(), byte('b')
		if mode == "same" || mode == "edited" {
			upper = data
		}
		if mode == "replacement" || mode == "edited" {
			want = 'c'
			if err := os.WriteFile(filepath.Join(upper, "alias"), []byte{want}, 0600); err != nil {
				t.Fatal(err)
			}
		}
		restored, err := snap.Instantiate(SnapshotRunConfig{
			Backend: backend, Unicorn: testUnicornForBackend(t, backend),
			Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: upper,
			Mounts: []Mount{{Guest: "/var/mobile/test", Host: upper, Data: true}},
		})
		if err != nil {
			t.Fatal(err)
		}
		onMain(func() {
			defer restored.Close()
			q := restored.Main()
			if q.sharedFileRegions != 2 {
				t.Errorf("%s: restored %d shared file regions, want 2", mode, q.sharedFileRegions)
			}
			if mode == "copy" {
				if _, err := os.Stat(filepath.Join(upper, "reader")); !os.IsNotExist(err) {
					t.Errorf("copied a read-only mapping into the writable layer: %v", err)
				}
				if info, errno := q.describeFD(q.fds[reader]); errno != 0 || info.times[2] != readerChange {
					t.Errorf("clean mapping ctime %d (errno %d), want %d", info.times[2], errno, readerChange)
				}
				f := restored.mappedOf(q.fds[reader].(*hostFileFD).host)
				if f == nil || f != q.findRegion(readAddr).shared.file || q.read(readAddr, 1)[0] != 'r' {
					t.Error("read-only descriptor and mapping lost their common backing")
				}
				rw := q.doOpen("/var/mobile/test/reader", 2, 0)
				if rw < 0 {
					t.Fatalf("open for writing after restore: %d", rw)
				}
				if info, errno := q.describeFD(q.fds[uint64(rw)]); errno != 0 || info.times[2] != readerChange {
					t.Errorf("copy-up changed ctime: %d (errno %d), want %d", info.times[2], errno, readerChange)
				}
				if q.sysWrite(uint64(rw), []byte("s")) != 1 || q.read(readAddr, 1)[0] != 's' {
					t.Error("write to promoted file missed a read-only mapping")
				}
				var b [1]byte
				if n, err := syscall.Pread(q.fds[reader].(*hostFileFD).host, b[:], 0); err != nil || n != 1 || b[0] != 's' {
					t.Errorf("reader missed the write after copy-up: %q, %v", b, err)
				}
				q.closeFD(uint64(rw))
			}
			if got := q.read(addr, 1)[0]; got != want {
				t.Errorf("%s: restored byte %c, want %c", mode, got, want)
			}
			info, errno := q.describeFD(q.fds[fd])
			wantChange := change
			if want == 'c' {
				if q.isMapped(addr + pageSize) {
					t.Errorf("%s: mapped a page beyond the live file", mode)
				}
				st := restored.mappedOf(q.fds[fd].(*hostFileFD).host).stat()
				wantChange = fileTimes(&st)[2]
			}
			if errno != 0 || info.times[2] != wantChange {
				t.Errorf("%s: ctime %d (errno %d), want %d", mode, info.times[2], errno, wantChange)
			}
		})
	}
}

func TestSnapshotRoundTripMemoryDiskAndRelocated(t *testing.T) {
	backends := []Backend{BackendUnicorn}
	if native := NativeBackend(); native != "" && vmSetup() == nil {
		backends = append(backends, native)
	}

	for _, backend := range backends {
		t.Run(string(backend), func(t *testing.T) {
			homeDir := t.TempDir()
			dataDir := t.TempDir()
			m, p := setupTestProcessBacked(t, backend, homeDir, dataDir, "")

			var expectedTag []byte
			var ordinaryHost, privilegedHost uint32
			var sharedAddr, fileAddr, taggedAddr, dirtyAddr, holeAddr uint64
			var portName, linkA, linkB, sendPort, notifyPort uint32
			var kqID uint64
			var shmFD uint64
			var openReadFD uint64
			var setupErr error

			onMain(func() {
				p.current.cancel = cancellation{Pending: true, Disabled: true}
				p.current.deaf = true
				m.initProcessors(m.clock.now(), []processorTime{{User: 11 * time.Millisecond, System: 24 * time.Millisecond}})
				m.loadCache = cpuLoadCache{Window: m.clock.ticks(), Remaining: 1, Ticks: [4]uint32{1, 2, 0, 0}}
				p.usage.events.Switches, p.usage.events.Signals = 7, 2
				p.childrenUsed = used{signals: 3, waits: 2, involuntary: 11}
				p.childUsage = childUsage{User: 300, System: 40, Pageins: 2, Elapsed: 900}
				p.current.load = threadLoad{Stamp: m.clock.ticks() / schedTick, Pending: 100, Usage: 11_000}
				p.current.timerSeen = [3]uint64{10, 22, 23}
				m.overrides = launchOverrides{System: map[string]bool{"job": true}, User: map[string]bool{"job": false}}
				m.powerFlags = map[string]bool{"SleepDisabled": true}
				m.powerSettings = map[string]any{"PowerByCalendarDate": []byte{1, 2}}
				m.queuedSleepUUID = "queued"
				m.interfaceOrder = []uint32{1}
				m.nfsExports = []nfsExport{{FSPath: "/offline", Subpath: "docs", FSID: 3, ID: 7}}
				p.networkUUID = [16]byte{7, 8, 9}
				expectedTag = m.necpApplicationTag(p.networkUUID)
				ordinaryHost = p.kernelSelf(&m.host, kindHost)
				privilegedHost = p.kernelSelf(&m.hostPriv, kindHostPriv)
				p.sfiManaged = true
				m.sfi.configure(0, 4, 600)
				m.sfi.configure(0, 0, 1000)
				// 1. ARM64 code + state paused mid-execution:
				//    codeAddr+0x00: mov x0, #10
				//    codeAddr+0x04: mov x1, #32      <-- snapshot stops right here!
				//    codeAddr+0x08: add x0, x0, x1   (resumed after snapshot -> x0 = 42)
				//    codeAddr+0x0C: str x0, [x2]     (writes 42 into dataAddr)
				code := le32(
					0xD2800140, // mov x0, #10
					0xD2800401, // mov x1, #32
					0x8B010000, // add x0, x0, x1
					0xF9000040, // str x0, [x2]
				)
				p.write(codeAddr, code)
				p.uc.setReg(regX0+2, dataAddr)
				p.uc.setReg(regPC, codeAddr)
				if err := p.uc.start(codeAddr, codeAddr+8, 5_000_000); err != nil {
					setupErr = fmt.Errorf("pre-snap start: %w", err)
					return
				}
				p.uc.save(p.current.ctx)
				// Ensure p.current registers reflect paused state.
				if got := p.uc.contextReg(p.current.ctx, regX0); got != 10 {
					setupErr = fmt.Errorf("pre-snap x0 = %d, want 10", got)
					return
				}

				// 2. Host file in overlay mount + xattr + open read-only FD at seek offset 6.
				if errno := p.doOpen("/var/mobile/test/greeting.txt", 0x602, 0o644); errno < 0 {
					setupErr = fmt.Errorf("create greeting.txt: %d", errno)
					return
				} else {
					fd := uint64(errno)
					if n := p.sysWrite(fd, []byte("hello-snap")); n != 10 {
						setupErr = fmt.Errorf("write greeting: %d", n)
						return
					}
					p.closeFD(fd)
				}
				if errno := p.doOpen("/var/mobile/test/greeting.txt", 0x0, 0); errno < 0 {
					setupErr = fmt.Errorf("reopen greeting.txt: %d", errno)
					return
				} else {
					openReadFD = uint64(errno)
					_, _ = syscall.Seek(p.fds[openReadFD].(*hostFileFD).host, 6, 0)
				}
				// Evict an already touched page. Restore must distinguish
				// an absent page from one whose cache state is unknown.
				hole := p.doOpen("/var/mobile/test/hole", 0x602, 0o600)
				if hole < 0 || p.sysWrite(uint64(hole), []byte("x")) != 1 {
					setupErr = fmt.Errorf("create hole: %d", hole)
					return
				}
				// Write permission belongs to the opening even when it has
				// no guest path. Snapshot lookup uses the host inode.
				p.fds[uint64(hole)].base().path = ""
				holeMap := sysMmap(p, []uint64{0, pageSize, 3, mapShared, uint64(hole), 0})
				if holeMap < 0 {
					setupErr = fmt.Errorf("map hole: %d", holeMap)
					return
				}
				holeAddr = uint64(holeMap)
				p.write(holeAddr, []byte("y"))
				p.write(dataAddr+64, le32(0, 0, 0, 0, 4096, 0))
				if errno := sysFcntl(p, []uint64{uint64(hole), 99, dataAddr + 64}); errno != 0 {
					setupErr = fmt.Errorf("punch hole: %d", errno)
					return
				}
				p.closeFD(uint64(hole))

				// Dirty a shared mapping without changing any bytes. A
				// snapshot cannot reconstruct this from the file contents.
				rw := p.doOpen("/var/mobile/test/greeting.txt", 2, 0)
				mapped := sysMmap(p, []uint64{0, pageSize, 3, mapShared, uint64(rw), 0})
				if rw < 0 || mapped < 0 {
					setupErr = fmt.Errorf("shared mapping: fd=%d mmap=%d", rw, mapped)
					return
				}
				dirtyAddr = uint64(mapped)
				p.write(dirtyAddr, []byte("h"))
				p.closeFD(uint64(rw))
				hfTarget, hf, errn := p.changeable("/var/mobile/test/greeting.txt", false)
				if errn != 0 || hfTarget.mt == nil {
					setupErr = fmt.Errorf("changeable greeting.txt: %d", errn)
					return
				}
				m.xattrs[hf] = map[string][]byte{"user.tag": []byte("warm-v1")}
				m.owners[hf] = Owner{UID: 501, GID: 501}

				// Keep a clean and a same-byte copied file page through restore.
				fileAddr, _ = p.alloc(2*pageSize, allocation{kind: fileRegion, data: make([]byte, 2*pageSize), name: "mmap:/sample"})
				p.findRegion(fileAddr).fileMap = true
				p.read(fileAddr, 1)
				p.write(fileAddr+pageSize, []byte{0})

				// A read fault leaves a clean, resident page in the named
				// object. A second page is first faulted by a zero store.
				tagged := m.newShared(2 * pageSize)
				tagged.owner = &memoryOwner{task: p, tag: ledgerMedia}
				taggedAddr, _ = p.alloc(2*pageSize, allocation{kind: sharedRegion, shared: tagged, name: "memory entry"})
				p.read(taggedAddr, 1)
				p.write(taggedAddr+pageSize, []byte{0})

				// 3. A sparse POSIX object with two touched pages, one
				// unmapped before the snapshot. Preserve both across restore.
				const high = 1<<30 + pageSize
				p.write(dataAddr+128, str("/snap-shm"))
				n := sysShmOpen(p, []uint64{dataAddr + 128, oCreate | 2, 0600})
				if n < 0 || sysFtruncate(p, []uint64{uint64(n), high + 1}) != 0 {
					setupErr = fmt.Errorf("create sparse shared memory: fd=%d", n)
					return
				}
				shmFD = uint64(n)
				if dup := p.dupFD(shmFD, 0, false); dup < 0 {
					setupErr = fmt.Errorf("duplicate shm: %d", dup)
					return
				}
				for _, off := range []uint64{0, high} {
					addr := sysMmap(p, []uint64{0, pageSize, 3, mapShared, shmFD, off})
					if addr < 0 {
						setupErr = fmt.Errorf("map sparse shared memory at %d: %d", off, addr)
						return
					}
					if off == 0 {
						p.write(uint64(addr), []byte("a"))
						p.unmap(uint64(addr), uint64(addr)+pageSize)
					} else {
						sharedAddr = uint64(addr)
						p.write(sharedAddr, []byte("shared-slab-payload"))
					}
				}

				// 4. Pipe with buffered unread bytes.
				pp := &pipe{id: 99, data: []byte("pipe-bytes"), size: 65536, readers: 1, writers: 1}
				rfd, wfd := p.allocFD(0), p.allocFD(1)
				p.fds[rfd] = &pipeFD{refFD: refFD{fdBase: fdBase{flags: 0, state: &status{descriptors: 1}}}, pipe: pp}
				p.fds[wfd] = &pipeFD{refFD: refFD{fdBase: fdBase{flags: 1, state: &status{flags: 1, descriptors: 1}}}, pipe: pp}

				// 5. Mach port + queued message + OOL bytes + service registration + receive right.
				q := &port{m: m, limit: 16}
				q.queue = append(q.queue, machMessage{
					data:   []byte("mach-hello"),
					memory: []outOfLine{{at: 20, data: []byte("ool-payload")}},
					sender: 501,
					audit:  [32]byte{0: 7, 20: 245, 21: 1, 31: 11},
				})
				portName = p.newPort()
				p.names[portName] = &right{port: q, receive: true, sends: 1}
				p.named[q] = portName
				m.services["com.test.service"] = &service{provider: p, port: q, active: true}

				p.checkInStream("com.test.service", &xpcDictionary{})
				p.setEvent("com.test.service", "subscription", (&xpcDictionary{}).set("Notification", "test"))
				p.eventToken("com.test.service", "subscription")
				p.pollEvents("com.test.service", p.takeIn(p.newReceive().name, makeSendOnce))
				p.eventsChanged("com.test.dirty")

				pair := migEventlinkCreate(p, append(make([]byte, 32), le32(1)...))
				linkA, linkB = le.Uint32(pair.body[4:]), le.Uint32(pair.body[16:])
				end := p.names[linkA].port.object.(*eventlink)
				end.associated, end.bound = true, p.current
				sysEventlinkSignal(p, []uint64{uint64(linkB), 1})

				// 6. User kqueue with active knote timer + named semaphore.
				kqID = 0x5555
				p.kqueues[kqID] = &kqueue{
					id:     kqID,
					timers: map[uint64]*timer{1: {event: kevent{ident: 1, filter: filterTimer}, deadline: m.clock.now().Add(time.Minute), armed: true}},
					users:  map[uint64]kevent{7: {ident: 7, filter: filterUser}},
				}
				if m.semaphores == nil {
					m.semaphores = map[string]*namedSemaphore{}
				}
				m.launchdCPU = 7 * time.Millisecond
				m.semaphores["/test-sem"] = &namedSemaphore{name: "/test-sem", id: 1, value: 3, mode: 0o600, uid: 501, gid: 501}

				// Suspend a send on a separate port with an explicit zero limit.
				sendPort = p.newPort()
				dst := &port{m: m, owner: p, name: sendPort, zeroLimit: true, sends: 1}
				p.names[sendPort] = &right{port: dst, receive: true, sends: 1}
				p.named[dst] = sendPort
				notifyPort = p.newReceive().name
				if kr := machPortRequestNotification(p, []uint64{0, uint64(sendPort), notifySendPossible, 1, uint64(notifyPort), makeSendOnce, dataAddr + 560}); kr != 0 {
					setupErr = fmt.Errorf("send-possible registration: %#x", kr)
					return
				}
				call := message{msg: dataAddr + 512, sendSize: 60, bits: bitsComplex | copySend, remote: sendPort, id: 19,
					option: machSendMsg, inline: true, aux: dataAddr + 608, auxSendSize: 4}
				const payload = dataAddr + 1024
				body := append(header(call.bits, 60, 0, 19), le32(2)...)
				body = append(body, portDescriptor(portName, copySend)...)
				body = append(body, memoryDescriptor(4)...)
				le.PutUint64(body[40:], payload)
				p.write(call.msg, append(body, "body"...))
				p.write(payload, []byte("held"))
				p.write(call.aux, []byte("side"))
				if r := p.doMsg(call); r != 0 || p.current.sending == nil || p.current.kind != waitSend {
					setupErr = fmt.Errorf("expected a blocked Mach send, got %#x, state %v", r, p.current.state)
				}
				p.write(payload, []byte("late"))
			})
			if setupErr != nil {
				t.Fatal(setupErr)
			}

			var snap *Snapshot
			var snapErr error
			onMain(func() {
				snap, snapErr = m.Snapshot()
			})
			if snapErr != nil {
				t.Fatalf("Snapshot: %v", snapErr)
			}
			t.Cleanup(func() { _ = snap.Close() })

			if stats := snap.Stats(); stats.ProcessCount != 1 || stats.UniquePages == 0 || !slices.Contains(stats.Services, "com.test.service") {
				t.Fatalf("unexpected SnapshotStats: %+v", stats)
			}

			// Save to disk AND copy to relocated path so BaseDev/BaseIno or directory inode changes.
			diskDir := filepath.Join(t.TempDir(), "snap-disk")
			if err := snap.Save(diskDir); err != nil {
				t.Fatalf("snap.Save: %v", err)
			}
			relocDir := filepath.Join(t.TempDir(), "snap-relocated")
			copyTreePlain(t, diskDir, relocDir)

			loadedDisk, err := LoadSnapshot(diskDir)
			if err != nil {
				t.Fatalf("LoadSnapshot(disk): %v", err)
			}
			t.Cleanup(func() { _ = loadedDisk.Close() })

			loadedReloc, err := LoadSnapshot(relocDir)
			if err != nil {
				t.Fatalf("LoadSnapshot(relocated): %v", err)
			}
			t.Cleanup(func() { _ = loadedReloc.Close() })

			verifyInstance := func(name string, src *Snapshot, upperHome, upperData string) {
				t.Helper()
				var m2 *Machine
				var ierr error
				unicorn := testUnicornForBackend(t, backend)
				onMain(func() {
					m2, ierr = src.Instantiate(SnapshotRunConfig{
						Backend: backend,
						Unicorn: unicorn,
						Cache:   &dyldcache.Cache{},
						Home:    upperHome,
						Data:    upperData,
						Mounts:  []Mount{{Guest: "/var/mobile/test", Host: upperData, Data: true}},
					})
				})
				if ierr != nil {
					t.Fatalf("%s Instantiate: %v", name, ierr)
				}
				t.Cleanup(func() { onMain(m2.Close) })

				var vErr error
				onMain(func() {
					p2 := m2.Main()
					if p2 == nil || len(p2.threads) != 1 {
						vErr = fmt.Errorf("%s invalid Main/threads: %v", name, p2)
						return
					}
					if p2.mapped[fileAddr/pageSize] != privateFilePage || p2.mapped[fileAddr/pageSize+1] != copiedFilePage ||
						p2.internalPages != p.internalPages || p2.externalPages != p.externalPages || p2.footprint != p.footprint {
						vErr = fmt.Errorf("%s lost file page accounting", name)
						return
					}
					if hole := m2.mappedOwner(p2.findRegion(holeAddr).shared); hole == nil || hole.writer == nil || hole.writer.path != "" {
						vErr = fmt.Errorf("%s lost unnamed writable mapping", name)
						return
					}
					if p2.mincorePage(holeAddr, nil) != 0 || p2.read(holeAddr, 1)[0] != 0 || p2.mincorePage(holeAddr, nil) != 3 {
						vErr = fmt.Errorf("%s punched page lost eviction or contents", name)
						return
					}
					mf := m2.mappedOwner(p2.findRegion(dirtyAddr).shared)
					if mf == nil || mf.writer == nil || mf.writer.path != p.fds[openReadFD].base().path || mf.host < 0 || mf.writer.host != mf.host {
						vErr = fmt.Errorf("%s lost writable mapping after its descriptor closed", name)
						return
					}
					if m2.mappedOf(mf.host) != mf || m2.mappedOf(p2.fds[openReadFD].(*hostFileFD).host) != mf {
						vErr = fmt.Errorf("%s descriptor and restored mapping are different files", name)
						return
					}
					if got := p2.mincorePage(dirtyAddr, nil); got != 7 {
						vErr = fmt.Errorf("%s restored shared page status %#x, want 7", name, got)
						return
					}
					if sysMsync(p2, []uint64{dirtyAddr, 1, 16}) != 0 || len(p2.msynced) != 1 ||
						p2.mincorePage(dirtyAddr, nil) != 3 || p2.mapped[dirtyAddr/pageSize] != sharedFilePage {
						vErr = fmt.Errorf("%s shared write mark was not consumed and rearmed", name)
						return
					}
					o := p2.findRegion(taggedAddr).shared.owner
					if o == nil || o.task != p2 || o.tag != ledgerMedia || len(o.pages) != 2 || o.pages[0] || !o.pages[pageSize] {
						vErr = fmt.Errorf("%s lost named memory ownership or page counts", name)
						return
					}
					p2.write(fileAddr+pageSize-1, []byte{0, 0})
					if p2.externalPages.Debit != p.externalPages.Debit+pageSize || p2.internalPages.Credit != p.internalPages.Credit+pageSize {
						vErr = fmt.Errorf("%s cross-page copyout charged the wrong pages", name)
						return
					}
					p2.unmap(taggedAddr, taggedAddr+2*pageSize)
					if p2.footprint.Tags.Charged[ledgerMedia] != 0 || p.footprint.Tags.Charged[ledgerMedia] != 2*pageSize {
						vErr = fmt.Errorf("%s released named memory from the wrong task", name)
						return
					}
					if m2.host == m2.hostPriv || p2.named[m2.host] != ordinaryHost || p2.named[m2.hostPriv] != privilegedHost ||
						m2.hostPriv.object.(kernelPort).at != &m2.hostPriv {
						vErr = fmt.Errorf("%s lost distinct host rights", name)
						return
					}
					if len(m2.nfsExports) != 1 || m2.nfsExports[0] != m.nfsExports[0] {
						t.Errorf("restored exports = %+v", m2.nfsExports)
					}
					if p2.networkUUID != p.networkUUID || !bytes.Equal(m2.necpApplicationTag(p2.networkUUID), expectedTag) {
						vErr = fmt.Errorf("%s lost NECP identity or boot key", name)
						return
					}
					alarm, _ := m2.powerSettings["PowerByCalendarDate"].([]byte)
					if !m2.powerFlags["SleepDisabled"] || !bytes.Equal(alarm, []byte{1, 2}) || m2.queuedSleepUUID != "queued" {
						vErr = fmt.Errorf("%s lost power settings", name)
						return
					}
					if !slices.Equal(m2.interfaceOrder, []uint32{1}) {
						vErr = fmt.Errorf("%s lost the interfaces' order", name)
						return
					}
					if !reflect.DeepEqual(m2.overrides, m.overrides) {
						vErr = fmt.Errorf("%s lost launchd overrides", name)
						return
					}
					// Each instantiation must have its own settings.
					delete(m2.overrides.User, "job")
					alarm[0] = 0
					m2.powerFlags["SleepDisabled"] = false
					if !p2.sfiManaged || m2.sfi != m.sfi {
						vErr = fmt.Errorf("%s lost forced idle state", name)
						return
					}
					if len(m2.processors) != 1 || m2.processors[0].used.User != 11*time.Millisecond ||
						m2.processors[0].used.System != 24*time.Millisecond || m2.loadCache != m.loadCache ||
						p2.usage.events.Switches != 7 || p2.usage.events.Signals != 2 || p2.childrenUsed != p.childrenUsed ||
						p2.childUsage != p.childUsage || p2.current.load != p.current.load || p2.current.timerSeen != p.current.timerSeen {
						vErr = fmt.Errorf("%s lost CPU, signal or child accounts", name)
						return
					}
					if !p2.current.deaf || p2.current.cancel != (cancellation{Pending: true, Disabled: true}) {
						vErr = fmt.Errorf("%s lost disabled cancellation request: %+v", name, p2.current.cancel)
						return
					}
					if !p2.streamActive("com.test.service") {
						vErr = fmt.Errorf("%s lost active event stream", name)
						return
					}
					stream := p2.eventPorts["com.test.service"].port
					if stream == p.eventPorts["com.test.service"].port || stream == p2.owned(portName) ||
						stream.owner != p2 || p2.owned(stream.name) != stream || stream.queueLimit() != 6 || stream.sends != 1 {
						vErr = fmt.Errorf("%s lost event stream receive right", name)
						return
					}
					token := p2.eventTokens["com.test.service"]["subscription"]
					poll := p2.eventPolls["com.test.service"].port
					if token == 0 || token != m2.nextEventToken || !p2.eventDirty["com.test.dirty"] || poll == nil || poll.owner != p2 {
						vErr = fmt.Errorf("%s lost event token, dirty stream or pending poll", name)
						return
					}
					p2.eventsChanged("com.test.service")
					if len(poll.queue) != 1 || len(p.eventPolls["com.test.service"].port.queue) != 0 {
						vErr = fmt.Errorf("%s failed to wake only the restored publisher", name)
						return
					}
					repeated := &xpcDictionary{}
					p2.checkInStream("com.test.service", repeated)
					if repeated.uint("error") != eALREADY {
						vErr = fmt.Errorf("%s accepted a duplicate event stream check-in", name)
						return
					}
					pending := p2.current.sending
					dst := p2.owned(sendPort)
					if pending == nil || dst == nil || pending.port != dst || dst.queueLimit() != 0 ||
						m2.sendWaiters != 1 || pending.call != p.current.sending.call || pending.sent.audit != p.current.sending.sent.audit ||
						pending.sent.from != p2 || !bytes.Equal(pending.sent.data, p.current.sending.sent.data) || string(pending.sent.aux) != "side" ||
						len(pending.sent.rights) != 1 || pending.sent.rights[0].port != p2.owned(portName) ||
						len(pending.sent.memory) != 1 || string(pending.sent.memory[0].data) != "held" {
						vErr = fmt.Errorf("%s lost pending Mach send: %+v", name, pending)
						return
					}
					dst.zeroLimit, dst.limit = false, 1
					m2.resumeSends(m2.clock.now())
					if p2.current.state != runnable || p2.current.sending != nil || m2.sendWaiters != 0 ||
						len(dst.queue) != 1 || string(dst.queue[0].data[56:]) != "body" || string(dst.queue[0].aux) != "side" {
						vErr = fmt.Errorf("%s failed to resume blocked Mach send", name)
						return
					}
					events := p2.owned(notifyPort)
					if events == nil || len(events.queue) != 0 || p2.hand(dst, message{rcvMsg: dataAddr + 640, rcvSize: 128, auxRcv: dataAddr + 800, auxRcvSize: 4}) != 0 ||
						len(events.queue) != 1 || le.Uint32(events.queue[0].data[20:]) != notifySendPossible || le.Uint32(events.queue[0].data[32:]) != sendPort {
						vErr = fmt.Errorf("%s lost send-possible notification", name)
						return
					}
					if p2.u32(dataAddr+640+28) != portName || string(p2.read(p2.u64(dataAddr+640+40), 4)) != "held" {
						vErr = fmt.Errorf("%s pending send lost its port or out-of-line data on delivery", name)
						return
					}
					p2.current.answer = nil
					if got := p2.eventlinkWait(linkA, 0, 0, 1, 1, false); got != 1 {
						vErr = fmt.Errorf("%s restored eventlink count = %d, want 1", name, got)
						return
					}
					p2.eventlinkWait(linkA, 1, 0, 1, 0, false)
					sysEventlinkSignal(p2, []uint64{uint64(linkB), 1})
					if p2.current.state != runnable || p2.current.answer == nil || p2.current.answer.x0 != 2 {
						vErr = fmt.Errorf("%s restored eventlink did not wake peer with count 2", name)
						return
					}
					p2.current.answer = nil
					// Resume ARM64 execution from paused PC (codeAddr+8 -> codeAddr+16)!
					curPC := p2.uc.contextReg(p2.current.ctx, regPC)
					if curPC != codeAddr+8 {
						vErr = fmt.Errorf("%s restored PC = %#x, want %#x", name, curPC, codeAddr+8)
						return
					}
					if err := p2.uc.start(curPC, codeAddr+16, 5_000_000); err != nil {
						vErr = fmt.Errorf("%s resume start: %w", name, err)
						return
					}
					if got := p2.x(0); got != 42 {
						vErr = fmt.Errorf("%s resumed x0 = %d, want 42", name, got)
						return
					}
					if val := le.Uint64(p2.read(dataAddr, 8)); val != 42 {
						vErr = fmt.Errorf("%s [dataAddr] = %d, want 42", name, val)
						return
					}
					if f, ok := p2.fds[shmFD].(*shmFile); !ok || f.shared.shmName != "/snap-shm" || f.status().shmAddr != sharedAddr || !f.isShared() ||
						f.shared.shmOpens != 2 || m2.shmReferences(f.shared) != 2 || len(f.shared.references) != 2 || f.shared.data[0] != 'a' {
						vErr = fmt.Errorf("%s lost shared memory descriptor metadata", name)
						return
					}
					// Shared memory visible in guest RAM + mutable per-instance without leaking back to snapshot.
					if got := string(p2.read(sharedAddr, 19)); got != "shared-slab-payload" {
						vErr = fmt.Errorf("%s shared VA = %q", name, got)
						return
					}
					p2.write(sharedAddr, []byte("mutated-"+name))

					// Verify open seeked FD & copy-on-write isolation in /var/mobile/test.
					var foundBuf [4]byte
					if f, ok := p2.fds[openReadFD].(*hostFileFD); !ok || f.host < 0 {
						vErr = fmt.Errorf("%s seeked FD missing or closed: %+v", name, p2.fds[openReadFD])
						return
					} else {
						n, rerr := syscall.Read(f.host, foundBuf[:])
						if n != 4 || rerr != nil {
							vErr = fmt.Errorf("%s seeked FD read n=%d err=%v", name, n, rerr)
							return
						}
					}
					if string(foundBuf[:]) != "snap" {
						vErr = fmt.Errorf("%s seeked FD read = %q, want \"snap\"", name, string(foundBuf[:]))
						return
					}
					// Verify xattr & owner preserved with relocated hostFile!
					_, hf2, errn := p2.changeableMeta("/var/mobile/test/greeting.txt", false)
					if errn != 0 {
						vErr = fmt.Errorf("%s changeableMeta: %d", name, errn)
						return
					}
					if string(m2.xattrs[hf2]["user.tag"]) != "warm-v1" {
						vErr = fmt.Errorf("%s xattr = %q, want warm-v1", name, string(m2.xattrs[hf2]["user.tag"]))
						return
					}
					if o := m2.owners[hf2]; o.UID != 501 || o.GID != 501 {
						vErr = fmt.Errorf("%s owner = %+v, want {501 501}", name, o)
						return
					}
					// Mutate greeting.txt in this instance's overlay and make sure snapshot stays untouched.
					if fd := p2.doOpen("/var/mobile/test/greeting.txt", 0x201, 0o644); fd < 0 { // O_WRONLY|O_TRUNC
						vErr = fmt.Errorf("%s open truncate overlay file: %d", name, fd)
						return
					} else {
						p2.sysWrite(uint64(fd), []byte("instance-only-"+name))
						p2.closeFD(uint64(fd))
					}

					// Verify pipe, kqueue, Mach message, named semaphore.
					var gotPipe []byte
					for _, f := range p2.fds {
						if pf, ok := f.(*pipeFD); ok && pf.pipe != nil {
							gotPipe = pf.pipe.data
						}
					}
					if string(gotPipe) != "pipe-bytes" {
						vErr = fmt.Errorf("%s pipe = %q", name, string(gotPipe))
						return
					}
					if r := p2.names[portName]; r == nil || !r.receive || len(r.port.queue) != 1 || string(r.port.queue[0].data) != "mach-hello" {
						vErr = fmt.Errorf("%s Mach port queue not restored cleanly: %+v", name, r)
						return
					} else if r.port.queue[0].audit != [32]byte{0: 7, 20: 245, 21: 1, 31: 11} {
						vErr = fmt.Errorf("%s queued audit token changed", name)
						return
					} else if len(r.port.queue[0].memory) != 1 || string(r.port.queue[0].memory[0].data) != "ool-payload" {
						vErr = fmt.Errorf("%s OOL memory not restored: %+v", name, r.port.queue[0].memory)
						return
					}
					if p2.kqueues[kqID] == nil {
						vErr = fmt.Errorf("%s kqueue missing", name)
						return
					}
					if m2.launchdCPU != 7*time.Millisecond {
						vErr = fmt.Errorf("%s launchd CPU time %v", name, m2.launchdCPU)
						return
					}
					if sem := m2.semaphores["/test-sem"]; sem == nil || sem.name != "/test-sem" || sem.value != 3 {
						vErr = fmt.Errorf("%s semaphore missing/mismatch: %+v", name, sem)
						return
					}
				})
				if vErr != nil {
					t.Fatal(vErr)
				}
			}

			verifyInstance("in-mem-A", snap, t.TempDir(), t.TempDir())
			verifyInstance("in-mem-B", snap, t.TempDir(), t.TempDir())
			verifyInstance("disk", loadedDisk, t.TempDir(), t.TempDir())
			verifyInstance("relocated", loadedReloc, t.TempDir(), t.TempDir())

			// Ensure none of the 4 runs polluted original snap's base greeting.txt.
			origBytes, err := os.ReadFile(filepath.Join(snap.mountsDir, "m0", "greeting.txt"))
			if err != nil || string(origBytes) != "hello-snap" {
				t.Fatalf("base snapshot mutated by instances! got=%q err=%v", string(origBytes), err)
			}
		})
	}
}

func TestSnapshotKextHostStateAndTraps(t *testing.T) {
	backends := []Backend{BackendUnicorn}
	if native := NativeBackend(); native != "" && vmSetup() == nil {
		backends = append(backends, native)
	}

	for _, backend := range backends {
		t.Run(string(backend), func(t *testing.T) {
			m, p := setupTestProcessBacked(t, backend, t.TempDir(), t.TempDir(), "")
			var k *kextHost
			var codePage, bufAddr, shAddr, hostIPC uint64
			var iterator uint32
			var sh *sharedMemory

			onMain(func() {
				k = newTestKextHost(t, p)
				m.kext = k
				if err := m.setKextServicePorts(); err != nil {
					t.Fatal(err)
				}

				// Register a KPI trap (`kpiMalloc`) + helper guest ARM64 code calling it!
				const mallocStub = kextStubStart + 0x100
				codePage = kextImageBase + 0x30000
				k.mapZero(codePage, pageSize, protAll)
				// Patch mallocStub as trap -> kpiMalloc.
				k.traps[mallocStub] = &kextTrap{name: "_IOMalloc", handler: kpiMalloc}
				k.nextStub = mallocStub + 8
				k.write(mallocStub, le32(arm64BRK(kextKPIImm), 0xD65F03C0))

				bufAddr = k.malloc(64)
				k.setX(0, kextHostPrivAddr)
				k.setX(2, 2)
				k.setX(3, bufAddr)
				kpiHostGetSpecialPort(k)
				hostIPC = k.u64(bufAddr)
				k.write(bufAddr, []byte("kext-heap-state-ok"))

				// Attach a kextUserClient connection port, sharedMap, memDesc, memMap, servicePort.
				sh = m.newShared(pageSize)
				copy(sh.data, []byte("kext-shared-surface"))
				shAddr = k.sharedNext
				k.sharedNext += pageSize
				k.uc.memMapHost(shAddr, sh.data, 0, pageSize, protAll)
				for vpn := shAddr / pageSize; vpn < (shAddr+pageSize)/pageSize; vpn++ {
					k.mapped[vpn] = protAll
				}
				k.sharedMaps[sh] = &kextSharedMap{addr: shAddr, size: pageSize, refs: 1}
				md := &kextMemDesc{shared: sh, kextAddr: shAddr, size: 128, capacity: 128, userProc: p, userAddr: dataAddr}
				mdKey := bufAddr
				k.memDescs[mdKey] = md
				k.services["IOSurfaceRoot"] = 0xfeedface00
				k.serviceNames["IOCoreSurfaceRoot"] = 0xfeedface00
				m.ioKextConns = map[string]int{"IOSurfaceRoot": 1}
				ucConn := &ioConnection{
					client:  &kextUserClient{k: k, proc: p, ptr: 0xdeadbeef00, service: "IOSurfaceRoot"},
					onClose: func() { m.ioKextConns["IOSurfaceRoot"]-- },
				}
				p.kernelRight(ucConn)
				iterator = p.kernelRight(&kextRegistryIterator{k: k, obj: bufAddr})
				k.installCredKPIs()
				k.credLabelRead = true
				k.unrefCred(k.credFor(nil))
				k.csIdentities = map[string]uint64{"app": k.allocCString("app")}
				k.loadedKexts["com.apple.iokit.IOSurface"] = true
				// The device tree as the boot loader handed it, which drivers are matched by and
				// find their registers in (the clocks, attachRTCs).
				m.ioRoot, _, _ = clockTree()
				// The EAN was formatted, and the keystore is yet to make the machine's keys.
				k.keysPending = true
			})

			var snap *Snapshot
			var ksnapErr error
			onMain(func() {
				snap, ksnapErr = m.Snapshot()
			})
			if ksnapErr != nil {
				t.Fatalf("kext Snapshot: %v", ksnapErr)
			}
			t.Cleanup(func() { _ = snap.Close() })

			// Save to disk and reload!
			dir := filepath.Join(t.TempDir(), "kext-snap")
			if err := snap.Save(dir); err != nil {
				t.Fatalf("kext Save: %v", err)
			}
			loaded, err := LoadSnapshot(dir)
			if err != nil {
				t.Fatalf("kext LoadSnapshot: %v", err)
			}
			t.Cleanup(func() { _ = loaded.Close() })

			var m2 *Machine
			var kierr error
			unicorn := testUnicornForBackend(t, backend)
			onMain(func() {
				m2, kierr = loaded.Instantiate(SnapshotRunConfig{
					Backend: backend,
					Unicorn: unicorn,
					Cache:   &dyldcache.Cache{},
					Home:    t.TempDir(),
					Data:    t.TempDir(),
					Mounts:  []Mount{{Guest: "/var/mobile/test", Host: t.TempDir(), Data: true}},
				})
			})
			if kierr != nil {
				t.Fatalf("kext Instantiate: %v", kierr)
			}
			t.Cleanup(func() { onMain(m2.Close) })

			var kvErr error
			onMain(func() {
				k2 := m2.kext
				if k2 == nil {
					kvErr = fmt.Errorf("restored m2.kext is nil")
					return
				}
				if !k2.keysPending {
					kvErr = fmt.Errorf("restored kernel forgot that the keystore is to make the machine's keys")
					return
				}
				if base, err := clockAt(m2.device(), "ARM,pl031"); err != nil || base != 0x20050000 {
					kvErr = fmt.Errorf("restored device tree puts the PL031 at %#x: %v", base, err)
					return
				}
				if c := k2.creds[k2.kernelCred]; c == nil || c.refs != 1 || k2.kernelCred == 0 {
					kvErr = fmt.Errorf("kernel credential lost on restore")
					return
				}
				if at := k2.csIdentities["app"]; at == 0 || k2.cstr(at) != "app" {
					kvErr = fmt.Errorf("signing identity lost on restore")
					return
				}
				right := m2.Main().names[iterator]
				if right == nil || right.port == nil {
					kvErr = fmt.Errorf("registry iterator port lost on restore")
					return
				}
				if it, ok := right.port.object.(*kextRegistryIterator); !ok || it.k != k2 || it.obj != bufAddr {
					kvErr = fmt.Errorf("registry iterator lost its kernel or cursor on restore")
					return
				}
				if m2.hostPriv == nil || k2.ipcPorts[hostIPC] != m2.hostPriv || k2.ipcSends[hostIPC] != 1 {
					kvErr = fmt.Errorf("restored kernel lost its privileged host send right")
					return
				}
				k2.setX(0, hostIPC)
				kpiIPCPortReleaseSend(k2)
				if m2.hostPriv != nil || m.hostPriv == nil || k.ipcSends[hostIPC] != 1 {
					kvErr = fmt.Errorf("restored kernel did not release its own host send right independently")
					return
				}
				if got := string(k2.read(bufAddr, 18)); got != "kext-heap-state-ok" {
					kvErr = fmt.Errorf("restored kext heap = %q", got)
					return
				}
				if got := string(k2.read(shAddr, 19)); got != "kext-shared-surface" {
					kvErr = fmt.Errorf("restored kext shared map = %q", got)
					return
				}
				// Execute live KPI trap (`kpiMalloc`) inside restored kextHost engine!
				newBuf := k2.call(kextStubStart+0x100, 128)
				if newBuf == 0 {
					kvErr = fmt.Errorf("restored kext kpiMalloc trap returned 0")
					return
				}
				k2.write(newBuf, []byte("after-restore"))
				if !bytes.Equal(k2.read(newBuf, 13), []byte("after-restore")) {
					kvErr = fmt.Errorf("restored kext malloc buffer not writable")
					return
				}
				// Verify ioConnection UserClient k pointer and onClose are wired to m2!
				var foundUC *ioConnection
				for _, r := range m2.Main().names {
					if r != nil && r.port != nil {
						if ic, ok := r.port.object.(*ioConnection); ok {
							foundUC = ic
						}
					}
				}
				if foundUC == nil {
					kvErr = fmt.Errorf("restored kextUserClient ioConnection missing")
					return
				}
				if uc := foundUC.client.(*kextUserClient); uc.k != k2 || uc.service != "IOSurfaceRoot" {
					kvErr = fmt.Errorf("restored kextUserClient mislinked: k=%v (want %v) service=%q", uc.k, k2, uc.service)
					return
				}
				foundUC.released()
				if m2.ioKextConns["IOSurfaceRoot"] != 0 {
					kvErr = fmt.Errorf("onClose failed to decrement ioKextConns: %d", m2.ioKextConns["IOSurfaceRoot"])
					return
				}
			})
			if kvErr != nil {
				t.Fatal(kvErr)
			}
		})
	}
}

func TestSnapshotDaemonPrewarmAttachMain(t *testing.T) {
	// Verify a snapshot captured with hasMain == false (e.g. after a warmup guest exits without
	// killing warmed daemons) cleanly accepts a newly attached Main process at index 0.
	m, dProc := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	var runErr error
	onMain(func() {
		m.hasMain = false
		m.warming = true
		q := &port{m: m, owner: dProc, limit: 8}
		pname := dProc.nextPort
		dProc.nextPort += 0x100
		dProc.names[pname] = &right{port: q, receive: true}
		dProc.named[q] = pname
		m.services["com.test.daemon"] = &service{provider: dProc, port: q, active: true}

		dProc.current.state = waiting
		dProc.current.kind = waitPort
		dProc.current.key = uint64(pname)

		// Also spawn a temporary warmup process that runs ARM64 exit(0):
		// mov x0, #0 (0xD2800000); mov x16, #1 (0xD2800030); svc #0x80 (0xD4001001).
		warmExe := filepath.Join(t.TempDir(), "warm-probe")
		warmP, err := m.newProcess(warmExe, []byte("warm"), GuestExe)
		if err != nil {
			runErr = err
			return
		}
		warmP.uc.memMap(codeAddr, pageSize, protAll)
		warmP.mapped[codeAddr/pageSize] = untrackedPage
		warmP.addRegion(&region{start: codeAddr, end: codeAddr + pageSize, name: "warm-code"})
		warmP.write(codeAddr, le32(0xD2800000, 0xD2800030, 0xD4001001))
		warmP.current.pc = codeAddr
		warmP.uc.save(warmP.current.ctx)
		warmP.uc.setContextReg(warmP.current.ctx, regPC, codeAddr)
		warmP.uc.restore(warmP.current.ctx)

		runErr = m.RunUntilIdle(2*time.Second, warmP)
		if runErr != nil {
			return
		}
		if dProc.exited {
			runErr = fmt.Errorf("daemon exited unexpectedly when warmup guest finished")
			return
		}
		warmP.Close()
		m.procs = slices.DeleteFunc(m.procs, func(x *Process) bool { return x == warmP })
		m.running = dProc
		m.hasMain = false
		m.warming = false
	})
	if runErr != nil {
		t.Fatalf("RunUntilIdle: %v", runErr)
	}

	var snap *Snapshot
	var snapErr error
	onMain(func() {
		snap, snapErr = m.Snapshot()
	})
	if snapErr != nil {
		t.Fatalf("Snapshot: %v", snapErr)
	}
	t.Cleanup(func() { _ = snap.Close() })

	if snap.state.HasMain {
		t.Fatal("expected daemon-only snapshot to have HasMain == false")
	}

	var m2 *Machine
	var ierr error
	unicorn := testUnicornForBackend(t, BackendUnicorn)
	onMain(func() {
		m2, ierr = snap.Instantiate(SnapshotRunConfig{
			Backend: BackendUnicorn,
			Unicorn: unicorn,
			Cache:   &dyldcache.Cache{},
			Home:    t.TempDir(),
			Data:    t.TempDir(),
			Mounts:  []Mount{{Guest: "/var/mobile/test", Host: t.TempDir(), Data: true}},
		})
	})
	if ierr != nil {
		t.Fatalf("Instantiate: %v", ierr)
	}
	t.Cleanup(func() { onMain(m2.Close) })

	var attachErr error
	onMain(func() {
		if m2.Main() != nil {
			attachErr = fmt.Errorf("expected Main() == nil before attaching main guest")
			return
		}
		mainExe := filepath.Join(t.TempDir(), "client")
		mainP, err := m2.newProcess(mainExe, []byte("client"), GuestExe)
		if err != nil {
			attachErr = err
			return
		}
		if len(m2.procs) != 2 {
			attachErr = fmt.Errorf("procs len = %d, want 2", len(m2.procs))
			return
		}
		copy(m2.procs[1:], m2.procs[:len(m2.procs)-1])
		m2.procs[0] = mainP
		m2.hasMain = true

		if m2.Main() != mainP {
			attachErr = fmt.Errorf("Main() = %v, want newly attached client process", m2.Main())
			return
		}
		if svc := m2.services["com.test.daemon"]; svc == nil || svc.provider != m2.procs[1] || svc.provider.exited {
			attachErr = fmt.Errorf("daemon service broken after attaching Main: %+v", svc)
			return
		}
		// Give newly attached Main valid ARM64 exit(7) code and execute m2.Run end-to-end alongside live daemon.
		mainP.uc.memMap(codeAddr, pageSize, protAll)
		mainP.mapped[codeAddr/pageSize] = untrackedPage
		mainP.addRegion(&region{start: codeAddr, end: codeAddr + pageSize, name: "main-code"})
		mainP.write(codeAddr, le32(0xD28000E0, 0xD2800030, 0xD4001001)) // mov x0, #7; mov x16, #1; svc #0x80
		mainP.current.pc = codeAddr
		mainP.uc.save(mainP.current.ctx)
		mainP.uc.setContextReg(mainP.current.ctx, regPC, codeAddr)
		mainP.uc.restore(mainP.current.ctx)
		if err := m2.Run(2 * time.Second); err != nil {
			attachErr = fmt.Errorf("m2.Run after attaching Main: %w", err)
			return
		}
		if mainP.exitCode != 7 {
			attachErr = fmt.Errorf("mainP.exitCode = %d, want 7", mainP.exitCode)
			return
		}
	})
	if attachErr != nil {
		t.Fatal(attachErr)
	}
}

func TestSnapshotCrossBackendRegisters(t *testing.T) {
	if NativeBackend() == "" || vmSetup() != nil {
		t.Skip("native backend unavailable")
	}
	unicorn := testUnicornForBackend(t, BackendUnicorn)

	pairs := [][2]Backend{
		{NativeBackend(), BackendUnicorn},
		{BackendUnicorn, NativeBackend()},
	}
	for _, pair := range pairs {
		srcBackend, dstBackend := pair[0], pair[1]
		t.Run(string(srcBackend)+"_to_"+string(dstBackend), func(t *testing.T) {
			homeDir, dataDir := t.TempDir(), t.TempDir()
			m, p := setupTestProcessBacked(t, srcBackend, homeDir, dataDir, "")
			defer onMain(m.Close)

			var th2 *thread
			var snap *Snapshot
			var setupErr error
			onMain(func() {
				// Populate distinct architectural state on thread 0 (live) and thread 1 (saved ctx).
				p.uc.setReg(regPC, codeAddr)
				p.uc.setReg(regSP, dataAddr+0x800)
				p.uc.setReg(regX29, 0x123456789ABCDEF0)
				p.uc.setReg(regLR, codeAddr+0x14)
				p.uc.setReg(regNZCV, 0xB0000000)
				p.current.amxUsed = true // cleared after an earlier SET
				p.uc.setReg(regTPIDRRO-1, 0x1122334455667788)
				p.uc.setReg(regTPIDRRO, 0x8877665544332211)
				p.uc.setReg(regFPCR, 0x00800000)
				p.uc.setReg(regFPSR, 0x08000000)
				for i := range 29 {
					p.uc.setReg(regX0+i, 0x1000_0000_0000_0000+uint64(i)*0x111)
				}
				for i := range 32 {
					var v [16]byte
					for b := range 16 {
						v[b] = byte(i*16 + b + 1)
					}
					p.uc.setRegBytes(regV0+i, v[:])
				}

				th2 = p.newThread()
				p.launch(th2, codeAddr+0x20, dataAddr+0x400, 0xAA, 0xBB)
				p.uc.setContextReg(th2.ctx, regNZCV, 0x60000000)
				p.uc.setContextReg(th2.ctx, regTPIDRRO-1, 0xDEAD_BEEF_CAFE_0001)
				p.uc.setContextReg(th2.ctx, regFPCR, 0x00400000)
				p.uc.setContextReg(th2.ctx, regFPSR, 0x00000010)
				var v2 [16]byte
				for b := range 16 {
					v2[b] = byte(0xF0 - b)
				}
				p.uc.setContextRegBytes(th2.ctx, regV0+5, v2[:])

				snap, setupErr = m.Snapshot()
			})
			if setupErr != nil {
				t.Fatalf("Snapshot: %v", setupErr)
			}
			defer func() { _ = snap.Close() }()

			var m2 *Machine
			var ierr error
			onMain(func() {
				m2, ierr = snap.Instantiate(SnapshotRunConfig{
					Backend: dstBackend,
					Unicorn: unicorn,
					Cache:   &dyldcache.Cache{},
					Home:    t.TempDir(),
					Data:    t.TempDir(),
					Mounts:  []Mount{{Guest: "/var/mobile/test", Host: t.TempDir(), Data: true}},
				})
			})
			if ierr != nil {
				t.Fatalf("Instantiate: %v", ierr)
			}
			defer onMain(m2.Close)

			var errs []string
			onMain(func() {
				p2 := m2.procs[0]
				chk := func(name string, got, want uint64) {
					if got != want {
						errs = append(errs, fmt.Sprintf("%s: got %#x, want %#x", name, got, want))
					}
				}
				chk("t0.PC", p2.uc.reg(regPC), codeAddr)
				chk("t0.SP", p2.uc.reg(regSP), dataAddr+0x800)
				chk("t0.X29", p2.uc.reg(regX29), 0x123456789ABCDEF0)
				chk("t0.LR", p2.uc.reg(regLR), codeAddr+0x14)
				chk("t0.NZCV", p2.uc.reg(regNZCV), 0xB0000000)
				if !p2.current.amxUsed || p2.current.amx != nil || p2.threads[1].amxUsed {
					errs = append(errs, "AMX use or enabled state changed on restore")
				}
				chk("t0.TPIDR", p2.uc.reg(regTPIDRRO-1), 0x1122334455667788)
				chk("t0.TPIDRRO", p2.uc.reg(regTPIDRRO), 0x8877665544332211)
				chk("t0.FPCR", p2.uc.reg(regFPCR), 0x00800000)
				chk("t0.FPSR", p2.uc.reg(regFPSR), 0x08000000)
				for i := range 29 {
					chk(fmt.Sprintf("t0.X%d", i), p2.uc.reg(regX0+i), 0x1000_0000_0000_0000+uint64(i)*0x111)
				}
				for i := range 32 {
					var got [16]byte
					p2.uc.regBytes(regV0+i, got[:])
					for b := range 16 {
						want := byte(i*16 + b + 1)
						if got[b] != want {
							errs = append(errs, fmt.Sprintf("t0.V%d[%d]: got %#x, want %#x", i, b, got[b], want))
							break
						}
					}
				}

				p2.switchTo(p2.threads[1])
				chk("t1.PC", p2.uc.reg(regPC), codeAddr+0x20)
				chk("t1.SP", p2.uc.reg(regSP), dataAddr+0x400)
				chk("t1.X0", p2.uc.reg(regX0), 0xAA)
				chk("t1.X1", p2.uc.reg(regX0+1), 0xBB)
				chk("t1.NZCV", p2.uc.reg(regNZCV), 0x60000000)
				chk("t1.TPIDR", p2.uc.reg(regTPIDRRO-1), 0xDEAD_BEEF_CAFE_0001)
				chk("t1.FPCR", p2.uc.reg(regFPCR), 0x00400000)
				chk("t1.FPSR", p2.uc.reg(regFPSR), 0x00000010)
				var gotV5 [16]byte
				p2.uc.regBytes(regV0+5, gotV5[:])
				for b := range 16 {
					want := byte(0xF0 - b)
					if gotV5[b] != want {
						errs = append(errs, fmt.Sprintf("t1.V5[%d]: got %#x, want %#x", b, gotV5[b], want))
						break
					}
				}
			})
			for _, msg := range errs {
				t.Error(msg)
			}
		})
	}
}

func TestSnapshotSkipSettleAndMetadata(t *testing.T) {
	m, dProc := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	var snap *Snapshot
	var userPort, systemPort uint32
	var snapErr error
	onMain(func() {
		m.hasMain = false
		m.cfg.Cache.Name = "dyld_shared_cache_arm64"
		m.mounts[1].templateAt = "/System/Library/Templates/Data/private/var/test"
		dProc.confine(sandboxProfile{Data: []byte("compiled")})
		dProc.initialDomain = bootstrapUser
		dProc.uid = 0
		userPort = dProc.sendRight(m.userBootstrap(m.user.uid))
		reply := &xpcDictionary{}
		dProc.bootstrapParent(userPort, reply)
		systemPort = reply.port("parent")
		// Register an EVFILT_SIGNAL watch for SIGTERM on the daemon so we can observe whether
		// Main exit delivers SIGTERM and enters settle.
		kq := dProc.kqueue(0)
		kq.signals[watchKey{ident: sigTERM}] = &signalWatch{
			event:    kevent{ident: sigTERM, filter: filterSignal},
			disabled: true,
		}
		dProc.current.state = waiting
		dProc.current.kind = waitPort
		dProc.current.key = 0x103
		snap, snapErr = m.Snapshot()
	})
	if snapErr != nil {
		t.Fatalf("Snapshot: %v", snapErr)
	}
	t.Cleanup(func() { _ = snap.Close() })

	dir := filepath.Join(t.TempDir(), "meta-snap")
	if err := snap.Save(dir); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := LoadSnapshot(dir)
	if err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	t.Cleanup(func() { _ = loaded.Close() })

	if got := loaded.state.Mounts[1].TemplateAt; got != "/System/Library/Templates/Data/private/var/test" {
		t.Fatalf("TemplateAt = %q, want /System/Library/Templates/Data/private/var/test", got)
	}
	if got := loaded.state.CacheName; got != "dyld_shared_cache_arm64" {
		t.Fatalf("CacheName = %q, want dyld_shared_cache_arm64", got)
	}

	unicorn := testUnicornForBackend(t, BackendUnicorn)
	for _, skip := range []bool{true, false} {
		t.Run(fmt.Sprintf("skipSettle=%v", skip), func(t *testing.T) {
			var m2 *Machine
			var ierr error
			onMain(func() {
				m2, ierr = loaded.Instantiate(SnapshotRunConfig{
					Backend:    BackendUnicorn,
					Unicorn:    unicorn,
					Cache:      &dyldcache.Cache{},
					Home:       t.TempDir(),
					Data:       t.TempDir(),
					SkipSettle: skip,
				})
			})
			if ierr != nil {
				t.Fatalf("Instantiate: %v", ierr)
			}
			t.Cleanup(func() { onMain(m2.Close) })

			if string(m2.procs[0].profile.Data) != "compiled" || m2.procs[0].extensions == nil {
				t.Fatal("sandbox profile missing after restore")
			}
			if m2.procs[0].initialDomain != bootstrapUser {
				t.Fatal("restored bootstrap domain changed with credentials")
			}
			if uid, system, ok := m2.procs[0].bootstrapDomain(userPort); !ok || system || uid != m.user.uid {
				t.Fatalf("restored user domain = %d system=%t known=%t", uid, system, ok)
			}
			if _, system, ok := m2.procs[0].bootstrapDomain(systemPort); !ok || !system {
				t.Fatal("lost system bootstrap port")
			}
			if got := m2.mounts[1].templateAt; got != loaded.state.Mounts[1].TemplateAt {
				t.Fatalf("restored template path = %q, want %q", got, loaded.state.Mounts[1].TemplateAt)
			}

			var runErr error
			var settlingSet bool
			var sigCount int64
			onMain(func() {
				// Attach a Main guest that exits immediately with code 0.
				mainExe := filepath.Join(t.TempDir(), "main-fast-exit")
				mainP, err := m2.newProcess(mainExe, []byte("main"), GuestExe)
				if err != nil {
					runErr = err
					return
				}
				mainP.uc.memMap(codeAddr, pageSize, protAll)
				mainP.mapped[codeAddr/pageSize] = untrackedPage
				mainP.addRegion(&region{start: codeAddr, end: codeAddr + pageSize, name: "main-code"})
				// mov x0, #0; mov x16, #1 (exit); svc #0x80
				mainP.write(codeAddr, le32(0xD2800000, 0xD2800030, 0xD4001001))
				mainP.current.pc = codeAddr
				mainP.uc.save(mainP.current.ctx)
				mainP.uc.setContextReg(mainP.current.ctx, regPC, codeAddr)
				mainP.uc.restore(mainP.current.ctx)

				// Put mainP at procs[0].
				copy(m2.procs[1:], m2.procs[:len(m2.procs)-1])
				m2.procs[0] = mainP
				m2.hasMain = true
				m2.running = mainP

				runErr = m2.Run(2 * time.Second)
				settlingSet = !m2.settling.IsZero()
				if q := m2.procs[1].kqueues[0]; q != nil {
					if sw := q.signals[watchKey{ident: sigTERM}]; sw != nil {
						sigCount = sw.count
					}
				}
			})
			if runErr != nil {
				t.Fatalf("Run: %v", runErr)
			}
			if skip && (settlingSet || sigCount != 0) {
				t.Fatalf("SkipSettle=true should not settle or send SIGTERM (settlingSet=%v sigCount=%d)", settlingSet, sigCount)
			}
			if !skip && (!settlingSet || sigCount != 1) {
				t.Fatalf("SkipSettle=false should settle and deliver SIGTERM (settlingSet=%v sigCount=%d)", settlingSet, sigCount)
			}
		})
	}
}

func (p *Process) sysWrite(fd uint64, data []byte) int64 {
	bufAddr := uint64(dataAddr) + 0x200
	p.write(bufAddr, data)
	return sysWrite(p, []uint64{fd, bufAddr, uint64(len(data))})
}

func TestSnapshotRejectsUntypedUlock(t *testing.T) {
	var snap Snapshot
	snap.state.Magic = snapshotMagic
	snap.state.Procs = []snapProcess{{PID: 42, Threads: []snapThread{{UlockAddr: 0x4000}}}}
	if _, err := snap.Instantiate(SnapshotRunConfig{}); err == nil || !strings.Contains(err.Error(), "missing ulock operation at 0x4000") {
		t.Fatalf("legacy ulock waiter: %v", err)
	}
}

// A snapshot whose machine made its device tree without an identity is not given one: the tree
// holds it, and the saved processes and the kernel read the tree. One that had not made it, or
// that has an identity, is not refused for it.
func TestSnapshotRefusesIdentityAfterDeviceTree(t *testing.T) {
	var snap Snapshot
	snap.state.Magic = snapshotMagic
	snap.state.IORootID = 1
	if _, err := snap.Instantiate(SnapshotRunConfig{Config: Config{Identity: &Identity{}}}); !errors.Is(err, errSnapshotBootedWithoutIdentity) {
		t.Fatalf("identity given to a snapshot whose device tree has none: %v", err)
	}
	snap.state.Identity = &Identity{}
	if err := snap.takesIdentity(); err != nil {
		t.Fatalf("snapshot saved with an identity: %v", err)
	}
	snap.state.Identity, snap.state.IORootID = nil, 0
	if err := snap.takesIdentity(); err != nil {
		t.Fatalf("snapshot whose machine had not made its device tree: %v", err)
	}
}

func TestSnapshotRejectsLegacyPendingSend(t *testing.T) {
	var snap Snapshot
	snap.state.Magic = snapshotMagic
	snap.state.Procs = []snapProcess{{PID: 42, Threads: []snapThread{{Sending: &snapPendingSend{PortID: 1}}}}}
	if _, err := snap.Instantiate(SnapshotRunConfig{}); err == nil || !strings.Contains(err.Error(), "pending Mach send predates message copy-in") {
		t.Fatalf("legacy pending send: %v", err)
	}
}

func TestSnapshotUDPQueueAccounting(t *testing.T) {
	m := &Machine{mbufs: layoutFor(288, 288)}
	u := &udp{kept: map[[2]uint64]uint32{}}
	for _, size := range []int{0, 3} {
		d := udpDatagram{data: make([]byte, size), overhead: u.recordOverhead(m)}
		u.enqueuePacket(m.fromSnapUDPDatagram(toSnapUDPDatagram(d)))
	}
	if total, payload := u.queuedBytes(); total != 51 || payload != 3 {
		t.Fatalf("restored UDP queue = %d bytes, %d payload, want 51 and 3", total, payload)
	}
	// A legacy snapshot can't tell whether the first record was saved
	// before or after flow tracking began.
	d := snapDecoder{snap: &Snapshot{}, m: &Machine{}}
	d.snap.state.Sockets = []snapSocket{{ID: 1, UDP: &snapUDP{Waiting: []snapUDPDatagram{{}}}}}
	if err := d.decode(); err == nil || !strings.Contains(err.Error(), "UDP queue metadata") {
		t.Fatalf("restoring a legacy UDP queue returned %v", err)
	}
}

func testSnapshotConfig(t *testing.T) SnapshotRunConfig {
	t.Helper()
	upper := t.TempDir()
	return SnapshotRunConfig{
		Backend: BackendUnicorn, Unicorn: testUnicornForBackend(t, BackendUnicorn),
		Cache: &dyldcache.Cache{}, Home: t.TempDir(), Data: upper,
		Mounts: []Mount{{Guest: "/var/mobile/test", Host: upper, Data: true}},
	}
}

func restoreTestSnapshot(t *testing.T, snap *Snapshot) *Machine {
	t.Helper()
	restored, err := snap.Instantiate(testSnapshotConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { onMain(restored.Close) })
	return restored
}

// A select retains a fileproc. A poll that lost a temporary knote
// must not start watching a new file at the old number on restore.
func TestSnapshotSelectAndPollClose(t *testing.T) {
	for _, name := range []string{"select", "poll"} {
		t.Run(name, func(t *testing.T) {
			m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
			var first, other, writer uint64
			onMain(func() {
				if r := sysSocketpair(p, []uint64{domainLocal, socketStream, 0, dataAddr}); r != 0 {
					t.Fatalf("socketpair = %d", r)
				}
				first = uint64(p.u32(dataAddr))
				other = uint64(p.makePipe(0))
				writer = p.xr(1)
				if name == "select" {
					p.write(dataAddr, le32(1<<first|1<<other))
					sysSelect(p, []uint64{other + 1, dataAddr, 0, 0, 0})
				} else {
					p.write(dataAddr, le32(uint32(first), pollIn, uint32(other), pollIn))
					sysPoll(p, []uint64{dataAddr, 2, 0xffffffff})
					if got := p.dupFD(other, first, true); got != int64(first) {
						t.Fatalf("dup2 = %d", got)
					}
				}
				if p.current.state != waiting {
					t.Fatal("call did not block")
				}
			})
			snap, err := m.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			defer snap.Close()
			q := restoreTestSnapshot(t, snap).Main()
			onMain(func() {
				if name == "select" {
					s := q.fds[first].(*socketFD).sock
					q.closeFD(first)
					if a := q.current.answer; a == nil || !a.carry || a.x0 != eBADF || !s.draining || q.u32(dataAddr) != 1<<first|1<<other {
						t.Fatalf("select on close = %+v draining=%t", a, s.draining)
					}
				} else {
					q.pipeWrite(q.fds[writer].(*pipeFD), []byte("x"))
					if a := q.current.answer; a == nil || a.carry || a.x0 != 1 || q.u32(dataAddr+4) != pollIn || q.u32(dataAddr+12) != pollIn|pollIn<<16 {
						t.Fatalf("poll on write = %+v entries %x", a, q.read(dataAddr, 16))
					}
				}
			})
		})
	}
}

func TestSnapshotPselectMask(t *testing.T) {
	for _, name := range []string{"direct", "indirect"} {
		t.Run(name, func(t *testing.T) {
			m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
			const before, during = 0x28000000, 0x40000000
			var reader, writer, ignored uint64
			onMain(func() {
				reader = uint64(p.makePipe(0))
				writer = p.xr(1)
				ignored = uint64(p.makePipe(0))
				p.current.sigmask = before
				p.write(dataAddr, le32(1<<reader, during))
				call := number(t, "pselect")
				args := []uint64{reader + 1, dataAddr, 0, 0, 0, dataAddr + 4}
				if name == "indirect" {
					args = append([]uint64{uint64(call)}, args...)
					call = 0
				}
				for i, a := range args {
					p.setX(i, a)
				}
				p.setX(16, uint64(call))
				p.bsd(call)
				w := p.current
				if w.state != waiting || w.selecting == nil || w.sigmask != during {
					t.Fatal("expected pselect with temporary mask")
				}
				// Legacy snapshots copied the whole final word. Include
				// both an open and a closed fd above nfds.
				le.PutUint32(w.selecting.asked[0], 1<<reader|1<<ignored|1<<23)
			})
			snap, err := m.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			defer snap.Close()
			q := restoreTestSnapshot(t, snap).Main()
			onMain(func() {
				q.closeFD(ignored)
				w := q.current
				if w.state != waiting || w.sigmask != during || q.u32(dataAddr) != 1<<reader {
					t.Fatalf("padding bit interrupted pselect, result %+v", w.answer)
				}
				q.pipeWrite(q.fds[writer].(*pipeFD), []byte("x"))
				if w.state != runnable || w.answer == nil || *w.answer != (result{x0: 1}) || w.sigmask != before || w.suspended != nil {
					t.Fatalf("pselect result %+v mask %#x", w.answer, w.sigmask)
				}
			})
		})
	}
}

func TestEmptySelectWaitsForSignal(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.current.sigmask = 0x28000000
		p.write(dataAddr, le32(0))
		sysSelect(p, []uint64{8, dataAddr, 0, 0, 0})
		until, live, stuck := p.m.sweep(p.m.clock.now())
		if !live || stuck || !until.IsZero() || p.current.sigmask != 0x28000000 {
			t.Fatalf("empty select live=%v stuck=%v deadline=%v mask=%#x", live, stuck, until, p.current.sigmask)
		}
	})
}

func TestSnapshotSocketReceiveTimeout(t *testing.T) {
	for _, name := range []string{"empty UDP", "empty ICMP", "partial TCP"} {
		t.Run(name, func(t *testing.T) {
			stream := name == "partial TCP"
			m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
			want := result{x0: eAGAIN, carry: true}
			onMain(func() {
				var s *socket
				var f *socketFD
				if stream {
					s = m.tcpEnd()
					s.tcpProto().state = tcpConnected
					s.tcpProto().gives[1] = time.Second
					s.data = []byte("ab")
					want = result{x0: 2}
				} else if name == "empty ICMP" {
					f = p.fds[uint64(p.icmpSocket(false, false, 1))].(*socketFD)
					f.sock.icmpProto().gives[1] = time.Second
				} else {
					s = m.udpEnd(false, false)
					s.udpProto().gives[1] = time.Second
				}
				if f == nil {
					f = newSocketFD(s, 2)
					p.newFD(f)
				}
				// MSG_WAITSTREAM starts copying before the wait.
				p.socketReceive(f, []stretch{{dataAddr, 8}}, 0x200)
				if p.current.state != waiting || p.current.deadline.IsZero() {
					t.Fatal("expected timed receive")
				}
			})
			snap, err := m.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			defer snap.Close()
			q := restoreTestSnapshot(t, snap).Main()
			onMain(func() {
				w := q.current
				if w.expired == nil {
					t.Fatal("missing receive timeout")
				}
				if got := w.expired(); got.x0 != want.x0 || got.carry != want.carry || w.pipeOp != nil {
					t.Fatalf("receive timeout %+v, want %+v", got, want)
				}
				if stream && string(q.read(dataAddr, 2)) != "ab" {
					t.Error("lost bytes copied before wait")
				}
			})
		})
	}
}

// A retry after restore can acquire a timeout that wasn't set at
// snapshot time. Closing a duplicate must not interrupt the sender.
func TestSnapshotBlockedDatagram(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const msg, dst, control, vec, data = dataAddr, dataAddr + 64, dataAddr + 96, dataAddr + 128, dataAddr + 160
	var fd, alias uint64
	onMain(func() {
		s := m.udpEnd(false, false)
		s.udpProto().sends = 18
		fd = p.newFD(newSocketFD(s, 2))
		alias = uint64(p.dupFD(fd, 20, false))
		p.write(msg, le64(dst, 16, vec, 1, control, 16))
		p.write(dst, tcpName(false, 50000))
		p.write(control, le32(16, 0, 3, 24))
		p.write(vec, le64(data, 3))
		p.write(data, []byte("abc"))
		p.setX(0, fd)
		p.setX(1, msg)
		p.setX(2, 0)
		p.bsd(number(t, "sendmsg"))
		if p.current.state != waiting || p.current.pipeOp == nil || !p.current.deadline.IsZero() {
			t.Fatal("sendmsg did not block indefinitely")
		}
	})
	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	for _, mode := range []string{"close", "timeout", "fault", "send"} {
		t.Run(mode, func(t *testing.T) {
			restored := restoreTestSnapshot(t, snap)
			onMain(func() {
				q := restored.Main()
				w := q.current
				s := q.fds[fd].(*socketFD).sock
				if q.closeFD(alias) != 0 || w.state != waiting || s.draining {
					t.Fatal("closing unused duplicate affected sender")
				}
				u := s.udpProto()
				switch mode {
				case "close":
					if q.closeFD(fd) != 0 || !s.draining || w.answer == nil || !w.answer.carry || w.answer.x0 != eBADF {
						t.Fatal("closing sending descriptor failed to drain socket")
					}
				case "timeout":
					u.gives[0] = time.Second
					s.tell(false, true)
					q.socketChanged(s)
					if w.state != waiting || w.deadline.IsZero() || w.expired == nil {
						t.Fatal("missing send timeout on retry")
					}
					if got := w.expired(); got.x0 != eAGAIN || !got.carry || w.pipeOp != nil {
						t.Fatalf("wrong expiry: %+v", got)
					}
				case "fault":
					if sysMunmap(q, []uint64{dataAddr, pageSize}) != 0 {
						t.Fatal("unmap sending buffer")
					}
					u.sends = 19
					s.tell(false, true)
					q.socketChanged(s)
					if w.answer == nil || !w.answer.carry || w.answer.x0 != eFAULT || u.port != 0 {
						t.Fatalf("unmapped payload: %+v", w.answer)
					}
				case "send":
					q.write(dst, make([]byte, 16))
					q.write(control, le32(16, 41, 99, 1))
					u.sends = 19
					s.tell(false, true)
					q.socketChanged(s)
					if w.answer == nil || w.answer.carry || w.answer.x0 != 3 || u.port == 0 {
						t.Fatalf("saved datagram did not resume: %+v", w.answer)
					}
				}
			})
		})
	}
}

func TestSnapshotThreadSignals(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const usr1, usr2, alarm = 30, 31, 14
	const one, two = 1 << (usr1 - 1), 1 << (usr2 - 1)
	onMain(func() {
		p.current.sigmask = one | two
		other := p.newThread()
		p.launch(other, codeAddr+0x20, dataAddr+0x400)
		other.sigmask = one
		p.sendSignal(pendingSignal{sig: usr1})
		p.sigactions[usr2].handler = codeAddr
		p.sendSignal(pendingSignal{sig: usr2})
		gone := p.newThread()
		gone.sigmask = one | 1<<(alarm-1)
		for _, sig := range []uint64{usr1, alarm} {
			p.sendSignal(pendingSignal{sig: sig, to: gone, threadOnly: true})
		}
		p.end(gone)
	})
	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	q := restoreTestSnapshot(t, snap).Main()
	onMain(func() {
		if q.execSignals != one || len(q.pending) != 2 || q.pending[0].to != q.current ||
			q.pending[1].to != q.threads[1] {
			t.Fatalf("saved %#x, pending %+v", q.execSignals, q.pending)
		}
		q.write(dataAddr, le32(one))
		if sysSigwait(q, []uint64{dataAddr, 0}) != 0 || len(q.pending) != 1 {
			t.Fatal("could not consume main thread signal")
		}
		sysSigpending(q, []uint64{dataAddr})
		if got := q.u32(dataAddr); got != 0 {
			t.Fatalf("another thread's signals visible before exec: %#x", got)
		}
		next := &Process{current: &thread{}}
		q.execPending(next)
		var set uint32
		for _, s := range next.pending {
			if s.to != next.current {
				t.Error("exec retained an old thread")
			}
			set |= 1 << (s.sig - 1)
		}
		if set != one|two || len(next.pending) != 2 {
			t.Fatalf("signals after exec: %#x %+v", set, next.pending)
		}
	})
}

func TestSnapshotConditionSignals(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const cv, sig = dataAddr + 0x80, 30
	onMain(func() {
		p.sigactions[sig] = sigAction{handler: codeAddr, flags: saRestart}
		main := p.current
		worker := p.newThread()
		p.launch(worker, codeAddr+0x20, dataAddr+0x400)
		sysPsynchCvwait(p, []uint64{cv, 0x100, 0, 0, 0, 0, 0, 0})
		p.switchTo(worker)
		sysPsynchCvwait(p, []uint64{cv, 0x200, 0, 0, 0, 0, 0, 0})
		p.sendSignal(pendingSignal{sig: sig, to: worker, threadOnly: true})
		if main.state != waiting || worker.answer == nil || *worker.answer != (result{x0: eINTR, carry: true}) {
			t.Fatalf("first interruption: main %d worker %+v", main.state, worker.answer)
		}
	})
	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	q := restoreTestSnapshot(t, snap).Main()
	onMain(func() {
		main := q.threads[0]
		q.sendSignal(pendingSignal{sig: sig, to: main, threadOnly: true})
		if main.state != runnable || main.answer == nil || *main.answer != (result{x0: 0x100 | eINTR, carry: true}) || q.conds[cv] != nil {
			t.Fatalf("last interruption: state %d result %+v queue %+v", main.state, main.answer, q.conds[cv])
		}
	})
}

func TestLegacySnapshotLockSignals(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const cv, sig = dataAddr + 0x80, 30
	onMain(func() {
		p.sigactions[sig].handler = codeAddr
		worker := p.newThread()
		p.launch(worker, codeAddr+0x20, dataAddr+0x400)
		// Four waits already completed, with two more registered.
		// Restore one direct call and one syscall(number, ...).
		call := uint64(number(t, "psynch_cvwait"))
		p.setX(16, call)
		p.setX(1, 0x40000000500)
		sysPsynchCvwait(p, []uint64{cv, p.x(1), 0, 0, 0, 0, 0, 0})
		p.switchTo(worker)
		p.setX(16, 0)
		p.setX(1, cv)
		p.setX(2, 0x40000000600)
		worker.arg0 = call
		sysPsynchCvwait(p, []uint64{cv, p.x(2), 0, 0, 0, 0, 1, 0})
	})
	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	ps := &snap.state.Procs[0]
	ps.CondSequences = nil
	ps.Pending = []snapPendingSignal{{Sig: sig, ToTID: ps.Threads[0].ID, ThreadOnly: true}}
	q := restoreTestSnapshot(t, snap).Main()
	onMain(func() {
		first, last := q.threads[0], q.threads[1]
		if first.state != runnable || first.answer == nil || *first.answer != (result{x0: eINTR, carry: true}) ||
			last.state != waiting || len(q.pending) != 1 || q.pending[0].to != first {
			t.Fatalf("restored signal: %+v, queue %+v", first.answer, q.conds[cv])
		}
		q.m.sweep(last.deadline.Add(time.Millisecond))
		if last.answer == nil || *last.answer != (result{x0: 0x100 | eTIMEDOUT, carry: true}) || q.conds[cv] != nil {
			t.Fatalf("last timeout: %+v, queue %+v", last.answer, q.conds[cv])
		}
	})
}

func TestSnapshotReservedMutex(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const lock, fair = dataAddr + 0x80, 0x60
	onMain(func() {
		main := p.current
		later := p.newThread()
		p.launch(later, codeAddr+0x20, dataAddr+0x400)
		p.switchTo(later)
		p.setX(16, uint64(number(t, "psynch_mutexwait")))
		p.setX(1, 0x303)
		sysPsynchMutexwait(p, []uint64{lock, 0x303, 0, 0, fair})
		p.switchTo(main)
		sysPsynchMutexdrop(p, []uint64{lock, 0x303, 0x100, 0, fair})
	})
	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	for _, legacy := range []bool{false, true} {
		if legacy {
			// Older snapshots kept the waiting thread's L only in X1.
			snap.state.Procs[0].Threads[1].MutexSeq = 0
		}
		q := restoreTestSnapshot(t, snap).Main()
		onMain(func() {
			later := q.threads[1]
			if later.state != waiting || later.mutexSeq != 0x300 {
				t.Fatalf("waiter state %d, sequence %#x", later.state, later.mutexSeq)
			}
			if got := sysPsynchMutexwait(q, []uint64{lock, 0x203, 0, 0, fair}); got != 0x303 || later.state != waiting {
				t.Fatalf("reserved acquisition returned %#x, later state %d", got, later.state)
			}
			sysPsynchMutexdrop(q, []uint64{lock, 0x303, 0x200, 0, fair})
			if later.state != runnable || later.answer == nil || *later.answer != (result{x0: 0x303}) || len(q.handoffs) != 0 {
				t.Fatalf("later acquisition: %+v, still reserved %+v", later.answer, q.handoffs)
			}
		})
	}
}

// A count-only grant could have gone to 0x300 before saving, or it
// could be taken by 0x300 on restore. Neither may strand 0x200.
func TestLegacySnapshotSkippedFairMutex(t *testing.T) {
	m, _ := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	const lock, fair = dataAddr + 0x80, 0x60
	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	ps := &snap.state.Procs[0]
	ps.ExactMutexes, ps.MutexHandoffs = false, nil
	for _, unclaimed := range []bool{false, true} {
		if unclaimed {
			ps.Handoffs = map[uint64]int{lock: 1}
		}
		for _, late := range []bool{false, true} {
			p := restoreTestSnapshot(t, snap).Main()
			onMain(func() {
				if unclaimed {
					if got := sysPsynchMutexwait(p, []uint64{lock, 0x303, 0, 0, fair}); got != 0x303 {
						t.Fatalf("unclaimed grant = %#x", got)
					}
				}
				if !late {
					main := p.current
					waiter := p.newThread()
					p.launch(waiter, codeAddr+0x20, dataAddr+0x400)
					p.switchTo(waiter)
					sysPsynchMutexwait(p, []uint64{lock, 0x203, 0, 0, fair})
					p.switchTo(main)
				}
			})
			second, err := p.m.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			q := restoreTestSnapshot(t, second).Main()
			second.Close()
			onMain(func() {
				sysPsynchMutexdrop(q, []uint64{lock, 0x303, 0x200, 0, fair})
				if late {
					if got := sysPsynchMutexwait(q, []uint64{lock, 0x203, 0, 0, fair}); got != 0x203 {
						t.Fatalf("late grant = %#x, unclaimed %t", got, unclaimed)
					}
				} else if w := q.threads[1]; w.state != runnable || w.answer == nil || *w.answer != (result{x0: 0x203}) {
					t.Fatalf("skipped waiter = %d/%+v, unclaimed %t", w.state, w.answer, unclaimed)
				}
				if len(q.handoffs) != 0 {
					t.Fatalf("still reserved %+v", q.handoffs)
				}
			})
		}
	}
}

// Save at each handoff, including the gap between the final reply and
// dispatch of the signal handler. A spent right must stay spent.
func TestSnapshotMachException(t *testing.T) {
	m, p := setupTestProcessBacked(t, BackendUnicorn, t.TempDir(), t.TempDir(), "")
	save := func(m *Machine) *Snapshot {
		t.Helper()
		s, err := m.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	fault := pendingSignal{sig: sigSegv, addr: 8, excCode: kernInvalidAddress, esr: 0x92000006, fault: true}
	onMain(func() {
		p.sigactions[sigSegv] = sigAction{handler: codeAddr + 128, tramp: codeAddr + 256}
		handler := func() *port {
			port := p.newReceive()
			port.sends++ // the exception action holds a send right
			return port
		}
		p.current.excPorts = map[int]excAction{
			excBadAccess: {port: handler(), behavior: excStateIdentity | excCodes, flavor: armThreadState64},
		}
		p.excPorts = map[int]excAction{excBadAccess: {port: handler(), behavior: excDefault}}
		if !p.deliverException(fault, codeAddr) {
			t.Fatal("exception was not delivered")
		}
	})
	first := save(m)
	q := restoreTestSnapshot(t, first).Main()
	onMain(func() {
		th := q.current
		if th.exc == nil || th.exc.reqID != 2407 || !th.exc.tryTask || !th.exc.withState || th.exc.sig != fault {
			t.Fatalf("restored thread exception %+v", th.exc)
		}
		r := th.excPorts[excBadAccess].port.queue[0].reply.port
		// KERN_SUCCESS without new_state must still fail a STATE reply.
		r.object.request(q, 2507, make([]byte, 36))
		task := q.excPorts[excBadAccess].port.queue
		if len(task) != 1 || le.Uint32(task[0].data[20:]) != 2401 || le.Uint32(task[0].data[72:]) != 8 {
			t.Fatalf("bad task exception message %+v", task)
		}
	})
	second := save(q.m)
	for _, success := range []bool{true, false} {
		r := restoreTestSnapshot(t, second).Main()
		onMain(func() {
			th := r.current
			notify(th.excPorts[excBadAccess].port.queue[0].reply.port, notifySendOnce, nil)
			if th.exc == nil || th.exc.reqID != 2401 || th.exc.tryTask || th.exc.withState {
				t.Fatalf("restored task exception %+v", th.exc)
			}
			port := r.excPorts[excBadAccess].port.queue[0].reply.port
			if success {
				port.object.request(r, 2501, make([]byte, 36))
			} else {
				notify(port, notifySendOnce, nil)
			}
			if th.state != runnable || th.exc != nil || (th.excFallback == nil) != success {
				t.Fatalf("after reply state %d exception %+v fallback %+v", th.state, th.exc, th.excFallback)
			}
		})
		if !success {
			th := restoreTestSnapshot(t, save(r.m)).Main().current
			if s := th.excFallback; s == nil || s.to != th || s.addr != fault.addr || s.esr != fault.esr || s.sig != fault.sig || !s.fault {
				t.Fatalf("restored signal %+v", s)
			}
		}
	}
	// Reaping an exited process discards its outstanding exception but
	// leaves the saved thread state. There is no reply left to resume.
	onMain(func() { m.exit(p, "exited with an outstanding exception") })
	exited := save(m)
	if got := restoreTestSnapshot(t, exited).Main(); !got.exited || got.current.exc != nil {
		t.Fatal("reaped thread revived on restore")
	}
	first.state.Procs[0].Threads[0].Exc = nil
	if restored, err := first.Instantiate(testSnapshotConfig(t)); err == nil {
		onMain(restored.Close)
		t.Fatal("accepted a legacy snapshot with an unrecoverable exception wait")
	} else if !strings.Contains(err.Error(), "pending Mach exception") {
		t.Fatal(err)
	}
}
