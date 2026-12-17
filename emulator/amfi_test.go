package emulator

import (
	"bytes"
	"strings"
	"testing"
)

// DER encoding helpers for building CoreEntitlements LWCR blobs in tests.
func derTLV(tag byte, content []byte) []byte {
	var out []byte
	out = append(out, tag)
	n := len(content)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

func derInt(v int64) []byte {
	if v == 0 {
		return derTLV(0x02, []byte{0})
	}
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	start := 0
	for start < 7 && ((b[start] == 0 && b[start+1]&0x80 == 0) || (b[start] == 0xff && b[start+1]&0x80 != 0)) {
		start++
	}
	return derTLV(0x02, b[start:])
}

func derBool(v bool) []byte {
	if v {
		return derTLV(0x01, []byte{1})
	}
	return derTLV(0x01, []byte{0})
}

func derStr(s string) []byte            { return derTLV(0x0c, []byte(s)) }
func derSeq(elems ...[]byte) []byte     { return derTLV(0x30, bytes.Join(elems, nil)) }
func derPair(k string, v []byte) []byte { return derSeq(derStr(k), v) }
func derMap(pairs ...[]byte) []byte     { return derTLV(0xb0, bytes.Join(pairs, nil)) }
func derCE(dict []byte) []byte          { return derTLV(0x70, append(derInt(1), dict...)) }

func derLWCR(ccat int64, reqs []byte) []byte {
	return derCE(derMap(
		derPair("ccat", derInt(ccat)),
		derPair("comp", derInt(1)),
		derPair("reqs", reqs),
		derPair("vers", derInt(1)),
	))
}

func TestAMFI102LWCR(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.identity = "com.apple.testdaemon"
		p.team = ""
		p.platform = true
		p.signed = true
		p.cdhash = "0102030405060708090a0b0c0d0e0f1011121314"
		p.entitlements = `<plist><dict><key>com.apple.allow</key><true/><key>com.apple.roles</key><array><string>reader</string><string>admin</string></array><key>com.apple.level</key><integer>7</integer></dict></plist>`

		const (
			polAddr = dataAddr + 0x100
			argAddr = dataAddr + 0x140
			derAddr = dataAddr + 0x200
			errAddr = dataAddr + 0x1000
		)
		p.write(polAddr, []byte("AMFI\x00"))

		call102 := func(pid, pidver uint32, der []byte, errLen uint32) (int64, uint32, string) {
			p.write(derAddr, der)
			p.write(errAddr, bytes.Repeat([]byte{0xaa}, amfiErrBufMin))
			args := make([]byte, 64)
			copy(args[0:32], p.auditToken(p.uid, p.gid, pid, pidver, p.auditSessionOf()))
			le.PutUint64(args[32:40], derAddr)
			le.PutUint32(args[40:44], uint32(len(der)))
			if errLen > 0 {
				le.PutUint64(args[48:56], errAddr)
				le.PutUint32(args[56:60], errLen)
			}
			p.write(argAddr, args)
			r := sysMacSyscall(p, []uint64{polAddr, 102, argAddr})
			eb := p.read(errAddr, amfiErrBufMin)
			msg, _, _ := strings.Cut(string(eb[4:]), "\x00")
			return r, le.Uint32(eb[0:4]), msg
		}

		// Invalid DER -> EINVAL + code 2.
		if r, code, _ := call102(p.pid, p.version, []byte{1, 2, 3, 4}, amfiErrBufMin); r != -eINVAL || code != amfiLWCRInvalid {
			t.Errorf("invalid DER = (%d, %d), want (-EINVAL, 2)", r, code)
		}
		// Short err_len leaves buffer untouched.
		if r, code, _ := call102(p.pid, p.version, []byte{1, 2}, 4); r != -eINVAL || code != 0xaaaaaaaa {
			t.Errorf("short err_len = (%d, %#x), want (-EINVAL, untouched)", r, code)
		}
		// Non-zero ccat -> EINVAL + code 3.
		if r, code, _ := call102(p.pid, p.version, derLWCR(1, derMap()), amfiErrBufMin); r != -eINVAL || code != amfiLWCRUnsupportedCCat {
			t.Errorf("ccat=1 = (%d, %d), want (-EINVAL, 3)", r, code)
		}
		// Unknown PID / pidversion -> ESRCH + code 4.
		if r, code, _ := call102(999999, p.version, derLWCR(0, derMap()), amfiErrBufMin); r != -eSRCH || code != amfiLWCRNoProcess {
			t.Errorf("bad pid = (%d, %d), want (-ESRCH, 4)", r, code)
		}
		if r, code, _ := call102(p.pid, p.version+5, derLWCR(0, derMap()), amfiErrBufMin); r != -eSRCH || code != amfiLWCRNoProcess {
			t.Errorf("bad pidver = (%d, %d), want (-ESRCH, 4)", r, code)
		}
		// Empty reqs -> ret 0 + code 2 (measured on macOS 27.2.1).
		if r, code, _ := call102(p.pid, p.version, derLWCR(0, derMap()), amfiErrBufMin); r != 0 || code != amfiLWCRInvalid {
			t.Errorf("empty reqs = (%d, %d), want (0, 2)", r, code)
		}
		// Matching signing-identifier & validation-category.
		matchReq := derLWCR(0, derMap(
			derPair("signing-identifier", derStr("com.apple.testdaemon")),
			derPair("validation-category", derMap(derPair("$in", derSeq(derInt(1))))),
		))
		if r, code, msg := call102(p.pid, p.version, matchReq, amfiErrBufMin); r != 0 || code != amfiLWCROk || msg != "" {
			t.Errorf("matching sid+vcat = (%d, %d, %q), want (0, 0, \"\")", r, code, msg)
		}
		// Mismatched signing-identifier -> ret 0 + code 1.
		missReq := derLWCR(0, derMap(derPair("signing-identifier", derStr("com.apple.other"))))
		if r, code, _ := call102(p.pid, p.version, missReq, amfiErrBufMin); r != 0 || code != amfiLWCRNotMatched {
			t.Errorf("mismatch sid = (%d, %d), want (0, 1)", r, code)
		}
		// CoreEntitlements $query bytecode inside $or-array (appleaccountd / duetexpertd pattern).
		ceQueryOK := derLWCR(0, derMap(
			derPair("$or-array", derSeq(
				derSeq(derStr("$or"), derMap(derPair("entitlements", derMap(derPair("$query", derSeq(
					derSeq(derInt(1), derStr("com.apple.missing")),
					derSeq(derInt(5), derBool(true)),
				)))))),
				derSeq(derStr("$or"), derMap(derPair("entitlements", derMap(derPair("$query", derSeq(
					derSeq(derInt(1), derStr("com.apple.allow")),
					derSeq(derInt(5), derBool(true)),
				)))))),
			)),
		))
		if r, code, _ := call102(p.pid, p.version, ceQueryOK, amfiErrBufMin); r != 0 || code != amfiLWCROk {
			t.Errorf("CEQuery $or-array match = (%d, %d), want (0, 0)", r, code)
		}
		// CoreEntitlements $query opcode 6 (kCEOpStringValueAllowed) and 7 (kCEOpMatchInteger).
		ceArrayOK := derLWCR(0, derMap(
			derPair("entitlements", derMap(derPair("$query", derSeq(
				derSeq(derInt(1), derStr("com.apple.roles")),
				derSeq(derInt(6), derStr("admin")),
			)))),
		))
		if r, code, _ := call102(p.pid, p.version, ceArrayOK, amfiErrBufMin); r != 0 || code != amfiLWCROk {
			t.Errorf("CEQuery string-allowed = (%d, %d), want (0, 0)", r, code)
		}
		ceIntOK := derLWCR(0, derMap(
			derPair("entitlements", derMap(derPair("$query", derSeq(
				derSeq(derInt(1), derStr("com.apple.level")),
				derSeq(derInt(7), derInt(7)),
			)))),
		))
		if r, code, _ := call102(p.pid, p.version, ceIntOK, amfiErrBufMin); r != 0 || code != amfiLWCROk {
			t.Errorf("CEQuery match-int = (%d, %d), want (0, 0)", r, code)
		}
		// Backtracking kCEOpSelectKeyWithPrefix (opcode 9) across multiple prefixed keys.
		p.entitlements = `<plist><dict><key>com.apple.p.a</key><false/><key>com.apple.p.b</key><true/><key>com.apple.bin</key><data>AQID</data></dict></plist>`
		cePrefixBT := derLWCR(0, derMap(
			derPair("entitlements", derMap(derPair("$query", derSeq(
				derSeq(derInt(9), derStr("com.apple.p.")),
				derSeq(derInt(5), derBool(true)),
			)))),
		))
		if r, code, _ := call102(p.pid, p.version, cePrefixBT, amfiErrBufMin); r != 0 || code != amfiLWCROk {
			t.Errorf("CEQuery prefix backtracking = (%d, %d), want (0, 0)", r, code)
		}
		// XML <data> decoding with kCEOpMatchData (opcode 12).
		ceDataOK := derLWCR(0, derMap(
			derPair("entitlements", derMap(derPair("$query", derSeq(
				derSeq(derInt(1), derStr("com.apple.bin")),
				derSeq(derInt(12), derTLV(0x04, []byte{1, 2, 3})),
			)))),
		))
		if r, code, _ := call102(p.pid, p.version, ceDataOK, amfiErrBufMin); r != 0 || code != amfiLWCROk {
			t.Errorf("CEQuery match-data = (%d, %d), want (0, 0)", r, code)
		}
	})
}

func TestAdminAndNFSSyscalls(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		// acct & vfs_purge: EPERM for non-root.
		if got := sysAcct(p, []uint64{0}); got != -ePERM {
			t.Errorf("acct non-root = %d, want %d", got, -ePERM)
		}
		if got := sysVfsPurge(p, nil); got != -ePERM {
			t.Errorf("vfs_purge non-root = %d, want %d", got, -ePERM)
		}

		// auditon: EINVAL for len <= 0 or > 56; EPERM for 1..56 non-root.
		if got := sysAuditon(p, []uint64{37, dataAddr, 0}); got != -eINVAL {
			t.Errorf("auditon len=0 = %d, want %d", got, -eINVAL)
		}
		if got := sysAuditon(p, []uint64{37, dataAddr, 57}); got != -eINVAL {
			t.Errorf("auditon len=57 = %d, want %d", got, -eINVAL)
		}
		if got := sysAuditon(p, []uint64{37, dataAddr, 4}); got != -ePERM {
			t.Errorf("auditon len=4 non-root = %d, want %d", got, -ePERM)
		}
		if got := sysAuditon(p, []uint64{37, dataAddr, 56}); got != -ePERM {
			t.Errorf("auditon len=56 non-root = %d, want %d", got, -ePERM)
		}

		// quotactl: EFAULT on NULL, ENOENT on missing path, ENOTSUP on existing path.
		if got := sysQuotactl(p, []uint64{0, 0, 0, 0}); got != -eFAULT {
			t.Errorf("quotactl(NULL) = %d, want %d", got, -eFAULT)
		}
		p.write(dataAddr, []byte("/no-such-path-quota\x00"))
		if got := sysQuotactl(p, []uint64{dataAddr, 0x100, 0, 0}); got != -eNOENT {
			t.Errorf("quotactl(missing) = %d, want %d", got, -eNOENT)
		}
		p.write(dataAddr, []byte(GuestHome+"\x00"))
		if got := sysQuotactl(p, []uint64{dataAddr, 0x100, 0, 0}); got != -eOPNOTSUPP {
			t.Errorf("quotactl(home) = %d, want %d", got, -eOPNOTSUPP)
		}

		// nfssvc: unentitled non-root -> EPERM; entitled NFSSVC_SRVSTATS fills 488 zero bytes.
		if got := sysNfssvc(p, []uint64{0x100, dataAddr}); got != -ePERM {
			t.Errorf("nfssvc unentitled = %d, want %d", got, -ePERM)
		}
		p.entitlements = "<plist><dict><key>com.apple.private.system-nfssvc</key><true/></dict></plist>"
		const (
			iovAddr  = dataAddr + 0x100
			statAddr = dataAddr + 0x200
			lenAddr  = dataAddr + 0x600
		)
		// Query stat size with oldp == 0.
		p.write(iovAddr, append(le64(0, 0), le64(lenAddr, 8)...))
		if got := sysNfssvc(p, []uint64{0x100, iovAddr}); got != 0 || p.u64(lenAddr) != 488 {
			t.Errorf("nfssvc size query = (%d, size=%d), want (0, 488)", got, p.u64(lenAddr))
		}
		// Too small buffer -> ENOMEM and writes required size.
		p.write(lenAddr, le64(0))
		p.write(iovAddr, append(le64(statAddr, 64), le64(lenAddr, 8)...))
		if got := sysNfssvc(p, []uint64{0x100, iovAddr}); got != -eNOMEM || p.u64(lenAddr) != 488 {
			t.Errorf("nfssvc short buf = (%d, size=%d), want (-ENOMEM, 488)", got, p.u64(lenAddr))
		}
		// Full buffer -> 488 zero bytes written.
		p.write(statAddr, bytes.Repeat([]byte{0x55}, 488))
		p.write(iovAddr, append(le64(statAddr, 488), le64(lenAddr, 8)...))
		if got := sysNfssvc(p, []uint64{0x100, iovAddr}); got != 0 || !bytes.Equal(p.read(statAddr, 488), make([]byte, 488)) {
			t.Errorf("nfssvc full buf = %d, want 0 and 488 zero bytes", got)
		}

		// kext_request (425) for non-kernel bundle IDs (avbdiagnose) and Auxiliary collection (driverkitd).
		p.m.uuid = make([]byte, 16)
		p.m.cfg.KernelReading = func(string, func([]byte) ([]byte, error)) ([]byte, error) { return nil, nil }
		for _, xmlReq := range []string{
			`<dict><key>Kext Request Predicate</key><string>Get Loaded Kext Info</string><key>Kext Request Arguments</key><dict><key>CFBundleIdentifier</key><array><string>com.apple.driver.NoSuchKext</string></array></dict></dict>`,
			`<dict><key>Kext Request Predicate</key><string>Get Kexts in Collection</string><key>Kext Request Arguments</key><dict><key>Collection Type</key><string>Auxiliary</string></dict></dict>`,
		} {
			reqAddr := uint64(dataAddr + 0x700)
			p.write(reqAddr, append([]byte(xmlReq), 0))
			body := make([]byte, 64)
			le.PutUint64(body[28:36], reqAddr)
			le.PutUint32(body[40:44], uint32(len(xmlReq)+1))
			reply, ok := p.kextRequest(body, false)
			if !ok || len(reply.memory) < 1 || string(reply.memory[0].data) != "<dict ID=\"0\"></dict>\x00" {
				t.Errorf("kextRequest(%q) = (ok=%v, mem=%+v)", xmlReq, ok, reply.memory)
			}
			// What the kernel logged: an empty array with no log flags, and with some (kernelmanagerd's
			// 0xff2) the two arrays it gathered into, as measured on macOS 27.2.
			for flags, want := range map[uint32]string{0: `<array ID="0"></array>`, 0xff2: `<array ID="0"><array ID="1"></array><array ID="2"></array></array>`} {
				le.PutUint32(body[52:56], flags)
				reply, ok := p.kextRequest(body, false)
				if !ok || len(reply.memory) != 2 || string(reply.memory[1].data) != want+"\x00" {
					t.Errorf("kextRequest(%q) with log flags %#x = (ok=%v, mem=%+v), want log %s", xmlReq, flags, ok, reply.memory, want)
				}
			}
		}
	})
}
