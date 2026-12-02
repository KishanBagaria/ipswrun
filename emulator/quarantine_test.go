package emulator

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestPersistentIDV0NativeVector(t *testing.T) {
	// Verified natively on macOS 27.2.1 (26B131) via Quarantine 182.
	guid, _ := hex.DecodeString("7d566e474fba4b9ea9820b2cbb946b9d")
	var g [16]byte
	copy(g[:], guid)
	got := derivePersistentIDV0(g, "com.google.antigravity", "EQHXZ8M8AV", false, "/Applications/Antigravity.app/Contents/MacOS/Antigravity", 0, "")
	const want = "2f56ef2f5d89510b6b9cd81cbe1ee8d64eb57c29511e4fbe77a49b2747ca034d"
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("derivePersistentIDV0 = %x, want %s", got, want)
	}
}

func TestQuarantine182Attribution(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const macSys = 381
		base, ok := p.alloc(0x8000, allocation{name: "q182-attr"})
		if !ok {
			t.Fatal("alloc failed")
		}
		qPol := base
		argAddr := base + 0x100
		tokOut := base + 0x200
		pathLen := base + 0x240
		pathBuf := base + 0x300
		binOff := base + 0x248
		teamLen := base + 0x250
		teamBuf := base + 0x700
		signLen := base + 0x258
		signBuf := base + 0x800
		userUUID := base + 0x260
		isPlat := base + 0x270
		entLen := base + 0x278
		entBuf := base + 0x1000
		hpathLen := base + 0x280
		hpathBuf := base + 0x1800
		persistID := base + 0x290
		platOut := base + 0x2b0
		sdkOut := base + 0x2b4
		csOut := base + 0x2b8
		fsidOut := base + 0x2c0
		fileIDOut := base + 0x2d0
		hteamLen := base + 0x2e0
		hteamBuf := base + 0x1900
		hasFileOut := base + 0x2f0

		p.write(qPol, str("Quarantine"))
		p.uid, p.gid = 501, 20
		p.path = "/usr/bin/demo"
		p.textOff = 0x4000
		p.team = ""
		p.identity = "com.apple.demo"
		p.signed = true
		p.platform = true
		p.platformID = 1
		p.sdk = 0x1b0200
		p.entitlements = `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.test</key><true/></dict></plist>`
		p.responsible = responsibleToken{uid: p.uid, gid: p.gid, pid: p.pid, version: p.version, unique: p.unique}

		fillFull := func(pid, ver uint64) {
			p.write(pathLen, le64(256))
			p.write(teamLen, le64(64))
			p.write(signLen, le64(64))
			p.write(entLen, le64(1024))
			p.write(hpathLen, le64(64))
			p.write(hteamLen, le64(64))
			p.write(argAddr, le64(
				pid, ver, tokOut,
				pathLen, pathBuf, binOff,
				teamLen, teamBuf, signLen, signBuf,
				userUUID, isPlat, entLen, entBuf,
				hpathLen, hpathBuf, persistID,
				platOut, sdkOut, csOut,
				fsidOut, fileIDOut, hteamLen, hteamBuf, hasFileOut,
			))
		}

		fillFull(uint64(p.pid), uint64(p.version))
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Fatalf("Q182 full attribution = carry:%v x0:%d, want 0", carry, x0)
		}
		if got := p.cstr(pathBuf); got != p.path {
			t.Errorf("path = %q, want %q", got, p.path)
		}
		if got := p.u64(binOff); got != 0x4000 {
			t.Errorf("binOff = %#x, want 0x4000", got)
		}
		if got := p.u64(teamLen); got != 0 {
			t.Errorf("empty teamLen = %d, want 0", got)
		}
		if got := p.cstr(signBuf); got != "com.apple.demo" {
			t.Errorf("signingID = %q, want com.apple.demo", got)
		}
		wantGUID := compatUserGUID(501)
		if got := p.read(userUUID, 16); !bytes.Equal(got, wantGUID[:]) {
			t.Errorf("userUUID = %x, want %x", got, wantGUID)
		}
		if got := p.u64(isPlat); got != 1 {
			t.Errorf("isPlatform = %d, want 1", got)
		}
		gotEntLen := p.u64(entLen)
		if gotEntLen < 12 || le.Uint32(p.read(entBuf, 4)) != ioSerializeMagic {
			t.Errorf("entitlements binary len=%d magic=%#x, want OSSerializeBinary", gotEntLen, le.Uint32(p.read(entBuf, 4)))
		}
		if got := p.u64(hpathLen); got != 0 {
			t.Errorf("hpathLen = %d, want 0", got)
		}
		if got := p.u64(hteamLen); got != 0 {
			t.Errorf("hteamLen = %d, want 0", got)
		}
		wantPID := derivePersistentIDV0(wantGUID, p.identity, p.team, p.platform, p.path, p.textOff, "")
		if got := p.read(persistID, 32); !bytes.Equal(got, wantPID[:]) {
			t.Errorf("persistentID = %x, want %x", got, wantPID)
		}
		if got := p.u32(platOut); got != 1 {
			t.Errorf("platform = %d, want 1", got)
		}
		if got := p.u32(sdkOut); got != 0x1b0200 {
			t.Errorf("sdk = %#x, want 0x1b0200", got)
		}
		if got := p.u64(csOut); got == 0 {
			t.Errorf("csFlags = 0, want nonzero")
		}
		// Empty path -> fsid=0, fileID=0, hasFile=0 (and exact 4/8/1-byte widths).
		sentinel := bytes.Repeat([]byte{0xaa}, 16)
		p.path = ""
		p.write(fsidOut, sentinel[:8])
		p.write(fileIDOut, sentinel[:16])
		p.write(hasFileOut, sentinel[:8])
		fillFull(uint64(p.pid), uint64(p.version))
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Fatalf("Q182 missing-file sentinel = carry:%v x0:%d", carry, x0)
		}
		if got := p.read(fsidOut, 8); !bytes.Equal(got, []byte{0, 0, 0, 0, 0xaa, 0xaa, 0xaa, 0xaa}) {
			t.Errorf("missing-file fsidOut = %x, want 4 zero bytes + 4 sentinel bytes", got)
		}
		if got := p.read(fileIDOut, 16); !bytes.Equal(got, append(make([]byte, 8), sentinel[:8]...)) {
			t.Errorf("missing-file fileIDOut = %x, want 8 zero bytes + 8 sentinel bytes", got)
		}
		if got := p.read(hasFileOut, 8); !bytes.Equal(got, append([]byte{0}, sentinel[:7]...)) {
			t.Errorf("missing-file hasFileOut = %x, want 1 zero byte + 7 sentinel bytes", got)
		}

		// Existing file in home -> nonzero fsid & fileID, hasFile=1, exact 4/8/1-byte widths.
		realHost := filepath.Join(p.m.cfg.Home, "demo_bin")
		if err := os.WriteFile(realHost, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		p.path = p.m.user.home + "/demo_bin"
		p.write(fsidOut, sentinel[:8])
		p.write(fileIDOut, sentinel[:16])
		p.write(hasFileOut, sentinel[:8])
		fillFull(uint64(p.pid), uint64(p.version))
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Fatalf("Q182 real-file = carry:%v x0:%d", carry, x0)
		}
		if got := p.read(fsidOut, 8); le.Uint32(got[:4]) == 0 || !bytes.Equal(got[4:], sentinel[:4]) {
			t.Errorf("real-file fsidOut = %x, want nonzero 4B + 4B sentinel", got)
		}
		if got := p.read(fileIDOut, 16); le.Uint64(got[:8]) == 0 || !bytes.Equal(got[8:], sentinel[:8]) {
			t.Errorf("real-file fileIDOut = %x, want nonzero 8B + 8B sentinel", got)
		}
		if got := p.read(hasFileOut, 8); got[0] != 1 || !bytes.Equal(got[1:], sentinel[:7]) {
			t.Errorf("real-file hasFileOut = %x, want 01 + 7B sentinel", got)
		}

		// *w[12] == 0 on an entitled binary is a no-op (returns 0, leaves *w[12] == 0 and buf untouched).
		p.write(entLen, le64(0))
		p.write(entBuf, sentinel[:8])
		var zeroEnt [25]uint64
		zeroEnt[0], zeroEnt[1], zeroEnt[12], zeroEnt[13] = uint64(p.pid), uint64(p.version), entLen, entBuf
		p.write(argAddr, le64(zeroEnt[:]...))
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Fatalf("Q182 entLen=0 = carry:%v x0:%d, want 0", carry, x0)
		}
		if p.u64(entLen) != 0 || !bytes.Equal(p.read(entBuf, 8), sentinel[:8]) {
			t.Errorf("Q182 entLen=0 mutated len=%d buf=%x", p.u64(entLen), p.read(entBuf, 8))
		}

		// File behind 0000 dir must not leak p.blocked onto a subsequent ERANGE.
		closedDir := filepath.Join(p.m.cfg.Home, "noaccess")
		if err := os.Mkdir(closedDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(closedDir, "bin"), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(closedDir, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(closedDir, 0o755)
		p.path = p.m.user.home + "/noaccess/bin"
		p.write(entLen, le64(8))
		var blockedArgs [25]uint64
		blockedArgs[0], blockedArgs[1] = uint64(p.pid), uint64(p.version)
		blockedArgs[12], blockedArgs[13] = entLen, entBuf
		blockedArgs[24] = hasFileOut
		p.write(argAddr, le64(blockedArgs[:]...))
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eRANGE {
			t.Fatalf("Q182 blocked path + short ent = carry:%v x0:%d, want ERANGE (must not leak EACCES)", carry, x0)
		}
		p.path = "/usr/bin/demo"

		// Short entitlements buffer -> ERANGE and writes required length to *inoutEntLen.
		p.write(entLen, le64(8))
		var shortArgs [25]uint64
		shortArgs[0], shortArgs[1], shortArgs[12], shortArgs[13] = uint64(p.pid), uint64(p.version), entLen, entBuf
		p.write(argAddr, le64(shortArgs[:]...))
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eRANGE {
			t.Fatalf("Q182 short ent = carry:%v x0:%d, want ERANGE", carry, x0)
		}
		if got := p.u64(entLen); got != gotEntLen {
			t.Errorf("Q182 short ent required len = %d, want %d", got, gotEntLen)
		}

		// Short path buffer -> ENAMETOOLONG and leaves *inoutPathLen untouched.
		p.write(pathLen, le64(4))
		var shortPath [25]uint64
		shortPath[0], shortPath[1], shortPath[3], shortPath[4] = uint64(p.pid), uint64(p.version), pathLen, pathBuf
		p.write(argAddr, le64(shortPath[:]...))
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eNAMETOOLONG {
			t.Fatalf("Q182 short path = carry:%v x0:%d, want ENAMETOOLONG", carry, x0)
		}
		if got := p.u64(pathLen); got != 4 {
			t.Errorf("Q182 short path mutated len = %d, want 4", got)
		}

		// Root querying pid 0 -> ENOMEM; root querying launchd -> full attribution.
		p.uid = 0
		fillFull(0, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eNOMEM {
			t.Fatalf("Q182 root pid 0 = carry:%v x0:%d, want ENOMEM", carry, x0)
		}
		fillFull(launchdPID, uint64(launchdLineage.version))
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Fatalf("Q182 root launchd = carry:%v x0:%d, want 0", carry, x0)
		}
		if got := p.cstr(pathBuf); got != "/sbin/launchd" {
			t.Errorf("launchd path = %q, want /sbin/launchd", got)
		}
		if got := p.cstr(signBuf); got != "com.apple.xpc.launchd" {
			t.Errorf("launchd signingID = %q, want com.apple.xpc.launchd", got)
		}
		p.uid = 501
	})
}

func TestQuarantine180(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		const macSys = 381
		base, ok := p.alloc(0x4000, allocation{name: "q180-test"})
		if !ok {
			t.Fatal("alloc failed")
		}
		qPol := base
		argAddr := base + 0x100
		pidOut := base + 0x200
		uniqOut := base + 0x208
		lenAddr := base + 0x210
		pathBuf := base + 0x300
		p.write(qPol, str("Quarantine"))

		// Give p distinct unique and version to ensure Quarantine 180 writes proc_uniqueid (not pidversion).
		p.unique = 12345
		p.version = 67890
		p.path = "/usr/bin/sample"
		p.responsible = responsibleToken{uid: p.uid, gid: p.gid, pid: p.pid, version: p.version, unique: p.unique}

		call180 := func(pid, outPid, outUniq, inoutLen, outPath uint64) (uint64, bool) {
			p.write(argAddr, le64(pid, outPid, outUniq, inoutLen, outPath))
			x0, carry, _ := p.trap(macSys, qPol, 180, argAddr)
			return x0, carry
		}

		// NULL arg -> EFAULT
		if x0, carry, _ := p.trap(macSys, qPol, 180, 0); !carry || x0 != eFAULT {
			t.Fatalf("Q180 NULL arg = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		// High-bit / negative pid -> ESRCH
		if x0, carry := call180(1<<32|uint64(p.pid), pidOut, uniqOut, 0, 0); !carry || x0 != eSRCH {
			t.Fatalf("Q180 high-bit pid = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		if x0, carry := call180(^uint64(0), pidOut, uniqOut, 0, 0); !carry || x0 != eSRCH {
			t.Fatalf("Q180 pid -1 = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// Self with path: verifies proc_uniqueid (12345) rather than pidversion (67890).
		p.write(lenAddr, le64(256))
		if x0, carry := call180(uint64(p.pid), pidOut, uniqOut, lenAddr, pathBuf); carry || x0 != 0 {
			t.Fatalf("Q180 self = carry:%v x0:%d, want 0", carry, x0)
		}
		if got := p.u64(pidOut); got != uint64(p.pid) {
			t.Errorf("Q180 self pid = %d, want %d", got, p.pid)
		}
		if got := p.u64(uniqOut); got != 12345 {
			t.Errorf("Q180 self unique = %d, want 12345", got)
		}
		if got := p.u64(lenAddr); got != uint64(len(p.path)+1) {
			t.Errorf("Q180 self pathLen = %d, want %d", got, len(p.path)+1)
		}
		if got := p.cstr(pathBuf); got != p.path {
			t.Errorf("Q180 self path = %q, want %q", got, p.path)
		}

		// Too-small path buffer -> ENAMETOOLONG and *inoutPathLen unchanged.
		p.write(lenAddr, le64(4))
		if x0, carry := call180(uint64(p.pid), pidOut, uniqOut, lenAddr, pathBuf); !carry || x0 != eNAMETOOLONG {
			t.Fatalf("Q180 short path = carry:%v x0:%d, want ENAMETOOLONG", carry, x0)
		}
		if got := p.u64(lenAddr); got != 4 {
			t.Errorf("Q180 short path mutated len = %d, want 4", got)
		}

		// Non-root querying pid 0 and launchd (pid 1) -> EPERM.
		p.uid = 501
		if x0, carry := call180(0, pidOut, uniqOut, 0, 0); !carry || x0 != ePERM {
			t.Fatalf("Q180 non-root pid 0 = carry:%v x0:%d, want EPERM", carry, x0)
		}
		if x0, carry := call180(launchdPID, pidOut, uniqOut, 0, 0); !carry || x0 != ePERM {
			t.Fatalf("Q180 non-root launchd = carry:%v x0:%d, want EPERM", carry, x0)
		}

		// Root querying pid 0 -> ENOMEM (kernproc has no executable vnode).
		p.uid = 0
		if x0, carry := call180(0, pidOut, uniqOut, 0, 0); !carry || x0 != eNOMEM {
			t.Fatalf("Q180 root pid 0 = carry:%v x0:%d, want ENOMEM", carry, x0)
		}
		// Root querying launchd (pid 1) -> pid=1, unique=1, path="/sbin/launchd".
		p.write(lenAddr, le64(256))
		if x0, carry := call180(launchdPID, pidOut, uniqOut, lenAddr, pathBuf); carry || x0 != 0 {
			t.Fatalf("Q180 root launchd = carry:%v x0:%d, want 0", carry, x0)
		}
		if got := p.u64(pidOut); got != launchdPID {
			t.Errorf("Q180 root launchd pid = %d, want %d", got, launchdPID)
		}
		if got := p.u64(uniqOut); got != launchdLineage.unique {
			t.Errorf("Q180 root launchd unique = %d, want %d", got, launchdLineage.unique)
		}
		if got := p.cstr(pathBuf); got != "/sbin/launchd" {
			t.Errorf("Q180 root launchd path = %q, want /sbin/launchd", got)
		}
		if got := p.u64(lenAddr); got != uint64(len("/sbin/launchd")+1) {
			t.Errorf("Q180 root launchd pathLen = %d, want %d", got, len("/sbin/launchd")+1)
		}
		p.uid = 501
	})
}
