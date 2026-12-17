package emulator

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestMigPortExtractRight(t *testing.T) {
	p := newProcess(t)
	task := kernelPort{kind: kindTask, of: p}
	makeReq := func(name, msgt uint32) []byte {
		body := make([]byte, 40)
		le.PutUint32(body[20:], 3215)
		le.PutUint32(body[32:], name)
		le.PutUint32(body[36:], msgt)
		return body
	}
	call := func(name, msgt uint32) (migReply, bool) {
		return task.request(p, 3215, makeReq(name, msgt))
	}
	errCode := func(rep migReply) uint32 {
		if rep.complex || len(rep.body) < 12 {
			t.Fatalf("expected error reply, got complex=%v body=% x", rep.complex, rep.body)
		}
		return le.Uint32(rep.body[8:])
	}
	portReply := func(rep migReply) (name uint32, disp byte) {
		if !rep.complex || len(rep.body) < 16 || le.Uint32(rep.body[0:]) != 1 {
			t.Fatalf("expected complex 1-port reply, got complex=%v body=% x", rep.complex, rep.body)
		}
		return le.Uint32(rep.body[4:]), rep.body[4+10]
	}

	// Allocate a receive right.
	q := &port{m: p.m}
	pname := p.giveOut(carried{port: q, disposition: moveReceive}, nil)

	// Error cases (measured natively on macOS 27.2.1).
	if rep, ok := task.request(p, 3215, make([]byte, 32)); !ok || errCode(rep) != migBadArguments {
		t.Fatalf("short body: ok=%v code=%#x", ok, errCode(rep))
	}
	if rep, ok := call(pname, 99); !ok || errCode(rep) != 18 { // KERN_INVALID_VALUE
		t.Fatalf("bad msgt_name: ok=%v code=%d, want 18", ok, errCode(rep))
	}
	if rep, ok := call(0, makeSend); !ok || errCode(rep) != 17 { // KERN_INVALID_RIGHT
		t.Fatalf("null name: ok=%v code=%d, want 17", ok, errCode(rep))
	}
	if rep, ok := call(portDead, makeSend); !ok || errCode(rep) != 17 {
		t.Fatalf("dead name: ok=%v code=%d, want 17", ok, errCode(rep))
	}
	if rep, ok := call(0x123456, makeSend); !ok || errCode(rep) != kernInvalidName {
		t.Fatalf("missing name: ok=%v code=%d, want %d", ok, errCode(rep), kernInvalidName)
	}
	if rep, ok := call(pname, copySend); !ok || errCode(rep) != 17 {
		t.Fatalf("COPY_SEND on recv-only: ok=%v code=%d, want 17", ok, errCode(rep))
	}

	// MAKE_SEND -> returns same name, disposition=moveSend (17), srefs=1.
	rep, ok := call(pname, makeSend)
	if !ok {
		t.Fatal("MAKE_SEND unhandled")
	}
	outName, disp := portReply(rep)
	if outName != pname || disp != moveSend || p.names[pname].sends != 1 {
		t.Fatalf("MAKE_SEND: out=%#x disp=%d sends=%d, want %#x/%d/1", outName, disp, p.names[pname].sends, pname, moveSend)
	}

	// COPY_SEND -> same name, srefs=2.
	rep, _ = call(pname, copySend)
	outName, disp = portReply(rep)
	if outName != pname || disp != moveSend || p.names[pname].sends != 2 {
		t.Fatalf("COPY_SEND: out=%#x disp=%d sends=%d, want %#x/%d/2", outName, disp, p.names[pname].sends, pname, moveSend)
	}

	// MOVE_SEND -> net srefs unchanged (2).
	rep, _ = call(pname, moveSend)
	outName, disp = portReply(rep)
	if outName != pname || disp != moveSend || p.names[pname].sends != 2 {
		t.Fatalf("MOVE_SEND: out=%#x disp=%d sends=%d, want %#x/%d/2", outName, disp, p.names[pname].sends, pname, moveSend)
	}

	// MAKE_SEND_ONCE -> new name, disposition=moveSendOnce (18); then MOVE_SEND_ONCE.
	rep, _ = call(pname, makeSendOnce)
	soName, disp := portReply(rep)
	if soName == 0 || soName == pname || disp != moveSendOnce || !p.names[soName].once {
		t.Fatalf("MAKE_SEND_ONCE: out=%#x disp=%d", soName, disp)
	}
	rep, _ = call(soName, moveSendOnce)
	soName2, disp := portReply(rep)
	if soName2 == 0 || disp != moveSendOnce || p.names[soName] != nil || !p.names[soName2].once {
		t.Fatalf("MOVE_SEND_ONCE: out=%#x disp=%d", soName2, disp)
	}

	// MOVE_RECEIVE -> keeps receive right in task.
	rep, _ = call(pname, moveReceive)
	outName, disp = portReply(rep)
	if outName != pname || disp != moveReceive || !p.names[pname].receive {
		t.Fatalf("MOVE_RECEIVE: out=%#x disp=%d", outName, disp)
	}
}

func TestKeventReadMissingFDAndDeviceCamera(t *testing.T) {
	p := newProcess(t)
	wl := p.kqueue(0x1000)

	// Deleting a missing EVFILT_READ watch without EV_RECEIPT (as libdispatch does after close(fd))
	// must neither record an ignored filter nor enqueue an error.
	p.change(wl, []kevent{{ident: 99, filter: filterRead, flags: evDelete | evEnable | evDispatch}})
	if p.ignored[int(filterRead)] != 0 || len(wl.errors) != 0 {
		t.Fatalf("EV_DELETE missing fd without EV_RECEIPT: ignored=%d errors=%+v", p.ignored[int(filterRead)], wl.errors)
	}

	// With EV_RECEIPT, deleting a missing watch reports EV_ERROR + ENOENT.
	p.change(wl, []kevent{{ident: 99, filter: filterRead, flags: evDelete | evReceipt}})
	if len(wl.errors) != 1 || wl.errors[0].flags&evError == 0 || wl.errors[0].data != eNOENT {
		t.Fatalf("EV_DELETE missing fd with EV_RECEIPT: errors=%+v, want ENOENT", wl.errors)
	}
	wl.errors = nil

	// EV_ADD on a closed fd reports EV_ERROR + EBADF without counting as ignored.
	p.change(wl, []kevent{{ident: 99, filter: filterRead, flags: evAdd}})
	if p.ignored[int(filterRead)] != 0 || len(wl.errors) != 1 || wl.errors[0].flags&evError == 0 || wl.errors[0].data != eBADF {
		t.Fatalf("EV_ADD closed fd: ignored=%d errors=%+v, want EBADF", p.ignored[int(filterRead)], wl.errors)
	}

	// sandbox_check("device-camera") is a valid operation (measured on macOS 27.2.1).
	onMain(func() {
		buf := uint64(dataAddr)
		resAddr := buf
		opAddr := buf + 64
		argAddr := buf + 128
		p.write(resAddr, le64(999))
		p.write(opAddr, append([]byte("device-camera"), 0))
		p.write(argAddr, le64(resAddr, uint64(p.pid), opAddr, 0, 0, 0))
		if errno := p.sandboxCheck([]uint64{0, 2, argAddr}); errno != 0 {
			t.Fatalf("sandboxCheck(device-camera) errno = %d, want 0", errno)
		}
		if got := p.u64(resAddr); got != 0 {
			t.Fatalf("sandboxCheck(device-camera) result = %d, want 0", got)
		}
	})
}

func TestNfssvcExportAndFlags(t *testing.T) {
	p := newProcess(t)
	p.uid = 501
	onMain(func() {
		// Unentitled non-root gets EPERM on all flags.
		if got := sysNfssvc(p, []uint64{0x200, 0}); got != -ePERM {
			t.Fatalf("unentitled NFSSVC_EXPORT = %d, want -EPERM", got)
		}
		// Entitlement set to <false/> must not grant access.
		p.entitlements = `<plist><dict><key>com.apple.private.system-nfssvc</key><false/></dict></plist>`
		if got := sysNfssvc(p, []uint64{0x200, 0}); got != -ePERM {
			t.Fatalf("false-entitled NFSSVC_EXPORT = %d, want -EPERM", got)
		}

		// Entitled non-root (like /sbin/nfsd):
		p.entitlements = `<plist><dict><key>com.apple.private.system-nfssvc</key><true/></dict></plist>`
		// NFSSVC_NFSD and NFSSVC_ADDSOCK still require root (XNU bsd/nfs/nfs_syscalls.c:603).
		if got := sysNfssvc(p, []uint64{0x4, 0}); got != -ePERM {
			t.Fatalf("entitled non-root NFSSVC_NFSD = %d, want -EPERM", got)
		}
		if got := sysNfssvc(p, []uint64{0x8, 0}); got != -ePERM {
			t.Fatalf("entitled non-root NFSSVC_ADDSOCK = %d, want -EPERM", got)
		}
		// Unknown/zero flag -> EINVAL.
		if got := sysNfssvc(p, []uint64{0, 0}); got != -eINVAL {
			t.Fatalf("entitled flag=0 = %d, want -EINVAL", got)
		}
		if got := sysNfssvc(p, []uint64{0x1000, 0}); got != -eINVAL {
			t.Fatalf("entitled unknown flag = %d, want -EINVAL", got)
		}
		// NFSSVC_EXPORT with NULL argp -> EFAULT.
		if got := sysNfssvc(p, []uint64{0x200, 0}); got != -eFAULT {
			t.Fatalf("entitled NFSSVC_EXPORT NULL = %d, want -EFAULT", got)
		}
		// NFSSVC_EXPORT with NXA_DELETE_ALL (0x4) as non-root -> EPERM (XNU bsd/nfs/nfs_subs.c:1706).
		exportAddr := uint64(dataAddr)
		unxa := make([]byte, 40)
		le.PutUint32(unxa[24:28], 0x4) // NXA_DELETE_ALL
		p.write(exportAddr, unxa)
		if got := sysNfssvc(p, []uint64{0x200, exportAddr}); got != -ePERM {
			t.Fatalf("entitled non-root NFSSVC_EXPORT(NXA_DELETE_ALL) = %d, want -EPERM", got)
		}
		// NXA_CHECK needs a filesystem file handle at a mount root.
		p.write(dataAddr+64, []byte("/\x00"))
		le.PutUint64(unxa[8:], dataAddr+64)
		le.PutUint32(unxa[24:28], 0x10) // NXA_CHECK
		p.write(exportAddr, unxa)
		p.survey = true
		if got := sysNfssvc(p, []uint64{0x200, exportAddr}); got != -eNOSYS {
			t.Fatalf("entitled NFSSVC_EXPORT(NXA_CHECK) = %d, want -ENOSYS", got)
		}
		if len(p.missing) != 1 || p.missing[0].name != "nfssvc" {
			t.Fatalf("expected unimplemented nfssvc recorded, got %+v", p.missing)
		}
		// NFSSVC_SRVSTATS fills 488 zeroed bytes.
		statsAddr := uint64(dataAddr + 0x100)
		iovAddr := uint64(dataAddr + 0x400)
		p.write(statsAddr, make([]byte, 61*8))
		p.write(iovAddr, le64(statsAddr, 61*8, 0, 0))
		if got := sysNfssvc(p, []uint64{0x100, iovAddr}); got != 0 {
			t.Fatalf("entitled NFSSVC_SRVSTATS = %d, want 0", got)
		}
	})
}

func TestKextRequestLoadedFull(t *testing.T) {
	p := newProcess(t)
	machHeader := le32(machHeader64, cpuARM64, 0, 2, 0, 0, 0, 0)
	uuid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00}
	layout := make([]byte, 24)
	le.PutUint64(layout[0:8], 0xfffffe0007004000)
	le.PutUint32(layout[8:12], 0x01234000)
	le.PutUint64(layout[12:20], 0xfffffe0007800000)
	le.PutUint32(layout[20:24], 0x00800000)

	p.m.cfg.KernelReading = func(name string, _ func([]byte) ([]byte, error)) ([]byte, error) {
		switch name {
		case uuidReading:
			return uuid, nil
		case cpuReading:
			return le32(cpuARM64, 0xc0000002), nil
		case layoutReading:
			return layout, nil
		case kernelHeadersReading:
			return machHeader, nil
		}
		return nil, nil
	}
	p.os["release"] = "27.2.0"

	ask := func(q string) (migReply, bool) {
		var rep migReply
		var ok bool
		onMain(func() {
			qAddr := uint64(dataAddr)
			qBytes := append([]byte(q), 0)
			p.write(qAddr, qBytes)
			body := make([]byte, 60)
			le.PutUint64(body[28:], qAddr)
			le.PutUint32(body[40:], uint32(len(qBytes)))
			rep, ok = p.kextRequest(body, false)
		})
		return rep, ok
	}

	b64UUID := base64.StdEncoding.EncodeToString(uuid)
	for _, tc := range []struct {
		name string
		req  string
	}{
		{"loadedAll", "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>CFBundleIdentifier</key><array></array></dict></dict>"},
		{"loadedNoArgs", "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict></dict></dict>"},
		{"loadedKernelByID", "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>CFBundleIdentifier</key><array><string>__kernel__</string></array></dict></dict>"},
	} {
		rep, ok := ask(tc.req)
		if !ok || !rep.complex || len(rep.memory) != 2 {
			t.Fatalf("%s: ok=%v complex=%v mem=%d", tc.name, ok, rep.complex, len(rep.memory))
		}
		got := strings.TrimRight(string(rep.memory[0].data), "\x00")
		for _, want := range []string{
			`<key>__kernel__</key>`,
			`<key>CFBundleIdentifier</key><string ID="2">__kernel__</string>`,
			`<key>CFBundleVersion</key><string>27.2.0</string>`,
			`<key>OSBundleCPUType</key><integer size="32">0x100000c</integer>`,
			`<key>OSBundleCPUSubtype</key><integer size="32">0xc0000002</integer>`,
			`<key>OSBundleUUID</key><data>` + b64UUID + `</data>`,
			`<key>OSBundleTextUUID</key><data>` + b64UUID + `</data>`,
			`<key>OSBundleLoadTag</key><integer size="32">0x0</integer>`,
			`<key>OSBundleRetainCount</key><integer size="32">0x0</integer>`,
			`<key>OSBundleLoadAddress</key><integer size="64">0xfffffe0007004000</integer>`,
			`<key>OSBundleLoadSize</key><integer size="32">0x1234000</integer>`,
			`<key>OSBundleWiredSize</key><integer size="32">0x1234000</integer>`,
			`<key>OSBundleExecLoadAddress</key><integer size="64">0xfffffe0007800000</integer>`,
			`<key>OSBundleExecLoadSize</key><integer size="32">0x800000</integer>`,
			`<key>OSBundleStarted</key><true/>`,
			`<key>OSBundlePrelinked</key><false/>`,
			`<key>OSKernelResource</key><true/>`,
			`<key>OSBundleIsInterface</key><false/>`,
		} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: missing %q in %s", tc.name, want, got)
			}
		}
		if strings.Contains(got, "OSBundleExecutablePath") {
			t.Errorf("%s: __kernel__ must not fabricate OSBundleExecutablePath: %s", tc.name, got)
		}
	}

	// Non-kernel specific bundle ID still returns empty dict.
	rep, ok := ask("<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>CFBundleIdentifier</key><array><string>com.example.none</string></array></dict></dict>")
	if !ok || strings.TrimRight(string(rep.memory[0].data), "\x00") != `<dict ID="0"></dict>` {
		t.Fatalf("non-kernel query: ok=%v got=%q", ok, string(rep.memory[0].data))
	}

	// CoreSymbolication asks for the header bytes, not a full kextstat
	// record. The kernel has no bundle or executable path.
	const filtered = "<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array><string>OSBundleLoadAddress</string><string>OSBundleMachOHeaders</string><string>OSBundleExecutablePath</string><string>OSBundlePath</string><string>OSBundleUUID</string><string>CFBundleIdentifier</string></array></dict></dict>"
	rep, ok = ask(filtered)
	if !ok || len(rep.memory) != 2 {
		t.Fatalf("header query: %+v", rep)
	}
	xml := string(rep.memory[0].data)
	for _, want := range []string{"__kernel__", base64.StdEncoding.EncodeToString(machHeader), b64UUID, "0xfffffe0007004000"} {
		if !strings.Contains(xml, want) {
			t.Errorf("missing %q in %s", want, xml)
		}
	}
	for _, omit := range []string{"OSBundlePath", "OSBundleExecutablePath", "OSBundleLoadTag"} {
		if strings.Contains(xml, omit) {
			t.Errorf("unexpected %q in %s", omit, xml)
		}
	}
	// Unknown info-key filtered query must not match full-info branch.
	if _, ok := ask("<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>Kext Request Info Keys</key><array><string>OSBundleMachOHeaders</string><string>UnknownKey</string></array><key>CFBundleIdentifier</key><array><string>__kernel__</string></array></dict></dict>"); ok {
		t.Fatalf("filtered query with unknown key unexpectedly succeeded")
	}

	// When layout cannot be read, omit load address/size rather than fabricating 0x0.
	p.m.layout = nil
	p.m.layoutErr = nil
	p.m.cfg.KernelReading = func(name string, _ func([]byte) ([]byte, error)) ([]byte, error) {
		switch name {
		case uuidReading:
			return uuid, nil
		case cpuReading:
			return le32(cpuARM64, 0xc0000002), nil
		}
		return nil, nil
	}
	rep, ok = ask("<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>CFBundleIdentifier</key><array></array></dict></dict>")
	if !ok {
		t.Fatalf("loadedAll without layout failed")
	}
	got := strings.TrimRight(string(rep.memory[0].data), "\x00")
	if strings.Contains(got, "OSBundleLoadAddress") {
		t.Errorf("without layout, OSBundleLoadAddress should be omitted, got %s", got)
	}
}

func TestAMFIQueryBootargState(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		polAddr := uint64(dataAddr)
		outAddr := uint64(dataAddr + 64)
		p.write(polAddr, append([]byte("AMFI"), 0))
		// NULL output pointer -> EFAULT (measured on macOS 27.2.1).
		if got := sysMacSyscall(p, []uint64{polAddr, 96, 0}); got != -eFAULT {
			t.Fatalf("AMFI 96(NULL) = %d, want -EFAULT", got)
		}
		// Valid buffer -> writes exact 8-byte zero uint64_t leaving adjacent bytes intact.
		p.write(outAddr, le64(0xffffffffffffffff, 0x1122334455667788))
		if got := sysMacSyscall(p, []uint64{polAddr, 96, outAddr}); got != 0 {
			t.Fatalf("AMFI 96(buf) = %d, want 0", got)
		}
		if got := p.u64(outAddr); got != 0 {
			t.Fatalf("AMFI 96 out = %#x, want 0", got)
		}
		if adj := p.u64(outAddr + 8); adj != 0x1122334455667788 {
			t.Fatalf("AMFI 96 clobbered adjacent qword: %#x", adj)
		}
	})
}

func TestVirtualMacExclaves(t *testing.T) {
	p := &Process{os: map[string]string{"model": "VirtualMac2,1"}}
	for _, op := range []uint64{7 << 24, 1 << 24, 0} {
		if got := machExclaves(p, []uint64{0, op, 0, 0, 0, 0, 0, 0}); got != kernNotSupported {
			t.Fatalf("operation %#x returned %d", op, got)
		}
	}
}
