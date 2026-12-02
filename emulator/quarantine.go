package emulator

import (
	"crypto/sha256"
	"encoding/binary"
)

// Quarantine responsibility syscalls (Quarantine 180 and 182) verified against macOS 27.2.1
// native measurements and com.apple.security.quarantine (_hook_policy_syscall,
// _identity_create_from_executable_vnode, _identity_derive_user_guid,
// _identity_derive_persistent_id_v0).

// compatUserGUID returns Quarantine's compatibility kauth_guid_t for a UID when Directory
// Services is unavailable (or for uid 0): FFFFEEEE-DDDD-CCCC-BBBB-AAAA<uid32_be>, verified
// against _generate_compatibility_guid_for_uid.user_compat_prefix in macOS 27.2.1 Quarantine.kext.
func compatUserGUID(uid uint32) [16]byte {
	var g [16]byte
	copy(g[:12], []byte{0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa})
	binary.BigEndian.PutUint32(g[12:16], uid)
	return g
}

// derivePersistentIDV0 computes Quarantine's 32-byte v0 persistent identifier SHA-256,
// matching _identity_derive_persistent_id_v0 in macOS 27.2.1 Quarantine.kext and verified
// bit-for-bit against native macOS 27.2.1 Quarantine 182 output.
func derivePersistentIDV0(userGUID [16]byte, signingID, teamID string, isPlatform bool, binaryPath string, binaryOffset uint64, hostedPath string) [32]byte {
	h := sha256.New()
	hashShort := func(s string) {
		if s == "" {
			h.Write([]byte{0})
			return
		}
		n := min(len(s), 0xff)
		h.Write([]byte{byte(n)})
		h.Write([]byte(s[:n]))
	}
	hashLong := func(s string) {
		var lenBuf [4]byte
		if s == "" {
			h.Write(lenBuf[:])
			return
		}
		n := min(len(s), 0xffffffff)
		le.PutUint32(lenBuf[:], uint32(n))
		h.Write(lenBuf[:])
		h.Write([]byte(s[:n]))
	}

	h.Write([]byte{0}) // version 0
	h.Write(userGUID[:])
	switch {
	case signingID != "":
		h.Write([]byte{'S'})
		hashShort(teamID)
		hashShort(signingID)
		h.Write([]byte{byte(truth(isPlatform))})
	case binaryPath != "":
		h.Write([]byte{'U'})
		h.Write(le64(binaryOffset))
		hashLong(binaryPath)
	default:
		h.Write([]byte{'R'})
		var zeros [32]byte
		h.Write(zeros[:])
	}
	hashLong(hostedPath)

	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// serializeDERVal encodes a parsed entitlement value (from targetEntitlements) in XNU's
// OSSerializeBinary format (matching Quarantine 182's _entitlements_serialize, measured on
// macOS 27.2.1).
func serializeDERVal(v any, last bool) []byte {
	var flag uint32
	if last {
		flag = ioLast
	}
	switch x := v.(type) {
	case bool:
		return le32(flag | ioBooleanType<<24 | uint32(truth(x)))
	case int64:
		return append(le32(flag|ioNumberType<<24|64), le64(uint64(x))...)
	case uint64:
		return append(le32(flag|ioNumberType<<24|64), le64(x)...)
	case string:
		return append(le32(flag|ioStringType<<24|uint32(len(x))), xpcPadded([]byte(x))...)
	case []byte:
		return serializedData(x, last)
	case []any:
		out := le32(flag | ioArrayType<<24 | uint32(len(x)))
		for i, elem := range x {
			out = append(out, serializeDERVal(elem, i == len(x)-1)...)
		}
		return out
	case derDict:
		out := le32(flag | ioDictionaryType<<24 | uint32(len(x)))
		for i, kv := range x {
			out = append(out, le32(ioSymbolType<<24|uint32(len(kv.key)+1))...)
			out = xpcPadded(append(out, str(kv.key)...))
			out = append(out, serializeDERVal(kv.val, i == len(x)-1)...)
		}
		return out
	}
	return nil
}

// serializeEntitlementsBinary encodes an entitlements dictionary in XNU OSSerializeBinary format.
func serializeEntitlementsBinary(d derDict) []byte {
	return append(le32(ioSerializeMagic), serializeDERVal(d, true)...)
}

// quarantineCopyOutCStr copies a NUL-terminated string into a Quarantine 180/182 {&inoutLen, buf}
// output pair, matching Quarantine.kext's copyoutstr handling:
//   - inoutLenAddr == 0 or *inoutLenAddr == 0: no-op (does not mutate *inoutLenAddr).
//   - s == "": writes 0 to *inoutLenAddr and returns 0.
//   - bufAddr == 0: returns -EFAULT.
//   - len(s)+1 > capLen: writes truncated prefix to bufAddr and returns -ENAMETOOLONG without
//     modifying *inoutLenAddr.
//   - otherwise: copies s+"\x00", writes len(s)+1 to *inoutLenAddr, and returns 0.
func (p *Process) quarantineCopyOutCStr(inoutLenAddr, bufAddr uint64, s string) int64 {
	if inoutLenAddr == 0 {
		return 0
	}
	capLen := p.u64(inoutLenAddr)
	if capLen == 0 {
		return 0
	}
	if s == "" {
		p.write(inoutLenAddr, le64(0))
		return 0
	}
	if bufAddr == 0 {
		return -eFAULT
	}
	raw := append([]byte(s), 0)
	if uint64(len(raw)) > capLen {
		p.write(bufAddr, raw[:capLen])
		return -eNAMETOOLONG
	}
	p.write(bufAddr, raw)
	p.write(inoutLenAddr, le64(uint64(len(raw))))
	return 0
}

// quarantineResponsibilityGet is Quarantine 180 (__qtn_syscall_responsibility_get, used by
// responsibility_get_pid_responsible_for_pid / responsibility_get_responsible_for_pid):
// a 40-byte (5 uint64) struct {pid, outPidAddr, outUniqueIDAddr, inoutPathLenAddr, outPathBuf}
// (measured on macOS 27.2.1 and verified against macOS 27.2.1 Quarantine.kext _hook_policy_syscall).
// Writes uint64 responsible pid and proc_uniqueid; if inoutPathLenAddr is non-null and
// *inoutPathLenAddr > 0, copies the NUL-terminated responsible executable path (returning
// ENAMETOOLONG if the buffer is too small, EFAULT if outPathBuf is null, or writing 0 if the
// identity has no path). For root querying launchd (pid 1), returns launchd's pid/uniqueid and
// "/sbin/launchd"; for root querying kernproc (pid 0), returns ENOMEM (derived from Quarantine.kext
// _identity_create_from_process where proc_getexecutablevnode(kernproc) == NULL, not measured as root).
func (p *Process) quarantineResponsibilityGet(a []uint64) int64 {
	if a[2] == 0 {
		return -eFAULT
	}
	w := p.read(a[2], 40)
	pid64 := le.Uint64(w[0:8])
	outPid, outUnique := le.Uint64(w[8:16]), le.Uint64(w[16:24])
	inoutPathLen, outPathBuf := le.Uint64(w[24:32]), le.Uint64(w[32:40])
	if pid64 > 0x7fffffff {
		return -eSRCH
	}
	pid := uint32(pid64)
	var (
		respPid    uint32
		respUnique uint64
		respPath   string
	)
	switch pid {
	case 0:
		if p.uid != 0 {
			return -ePERM
		}
		return -eNOMEM
	case launchdPID:
		if p.uid != 0 {
			return -ePERM
		}
		respPid, respUnique, respPath = launchdPID, launchdLineage.unique, "/sbin/launchd"
	default:
		target := p.m.process(pid)
		if target == nil {
			return -eSRCH
		}
		if p.uid != 0 && target.uid != p.uid {
			return -ePERM
		}
		r := target.responsible
		if r.pid == 0 {
			r = responsibleToken{uid: target.uid, gid: target.gid, pid: target.pid, version: target.version, unique: target.unique}
		}
		respPid, respUnique = r.pid, r.unique
		if respUnique == 0 {
			if rp := p.m.process(r.pid); rp != nil {
				respUnique = rp.unique
			} else {
				respUnique = target.unique
			}
		}
		respPath = target.path
		if rp := p.m.process(r.pid); rp != nil && rp.path != "" {
			respPath = rp.path
		}
	}
	if outPid == 0 {
		return -eFAULT
	}
	p.write(outPid, le64(uint64(respPid)))
	if outUnique == 0 {
		return -eFAULT
	}
	p.write(outUnique, le64(respUnique))
	return p.quarantineCopyOutCStr(inoutPathLen, outPathBuf, respPath)
}

// quarantineFileInfo looks up (va_fsid, va_fileid, hasFileInfo) for an executable path without
// leaking path-traversal state (blocked, starts, refusals, walks) onto the target or caller.
func (p *Process) quarantineFileInfo(path string) (uint32, uint64, bool) {
	if path == "" {
		return 0, 0, false
	}
	blocked, starts, refusals, walks := p.blocked, p.starts, p.refusals, p.walks
	p.blocked, p.starts, p.refusals, p.walks = 0, nil, nil, nil
	defer func() { p.blocked, p.starts, p.refusals, p.walks = blocked, starts, refusals, walks }()
	if _, info, errno := p.describePath("stat", path, true); errno == 0 {
		return info.dev, info.ino, true
	}
	return 0, 0, false
}

// quarantineResponsibilityGet3 is Quarantine 182 (__qtn_syscall_responsibility_get3, used by
// responsibility_get_responsible_audit_token_for_audit_token and
// responsibility_get_attribution_for_audittoken): a 200-byte (25 uint64) struct verified natively
// on macOS 27.2.1 and against macOS 27.2.1 Quarantine.kext _hook_policy_syscall:
//
//	[0]  pid                      [1]  pidversion
//	[2]  outAuditTokenAddr (32B)  [3]  inoutPathLenAddr       [4]  outPathBuf
//	[5]  outBinaryOffsetAddr (8B) [6]  inoutTeamIDLenAddr     [7]  outTeamIDBuf
//	[8]  inoutSigningIDLenAddr    [9]  outSigningIDBuf        [10] outUserUUIDAddr (16B)
//	[11] outIsPlatformAddr (8B)   [12] inoutEntLenAddr        [13] outEntBuf (OSSerializeBinary)
//	[14] inoutHostedPathLenAddr   [15] outHostedPathBuf       [16] outPersistentIDAddr (32B)
//	[17] outPlatformAddr (4B)     [18] outSDKAddr (4B)        [19] outCSFlagsAddr (8B)
//	[20] outFSIDAddr (4B)         [21] outFileIDAddr (8B)     [22] inoutHostedTeamIDLenAddr
//	[23] outHostedTeamIDBuf       [24] outHasFileInfoAddr (1B)
//
// Root querying launchd (pid 1) and kernproc (pid 0 -> ENOMEM) is derived from Quarantine.kext
// disassembly (not measured as root on live macOS).
func (p *Process) quarantineResponsibilityGet3(a []uint64) int64 {
	if a[2] == 0 {
		return -eFAULT
	}
	raw := p.read(a[2], 200)
	var w [25]uint64
	for i := range w {
		w[i] = le.Uint64(raw[8*i : 8*i+8])
	}
	pid64, ver64 := w[0], w[1]
	if pid64 > 0x7fffffff || int64(int32(ver64)) != int64(ver64) {
		return -eSRCH
	}
	pid, ver := uint32(pid64), uint32(ver64)

	type respAttr struct {
		tok         responsibleToken
		path        string
		textOff     uint64
		team        string
		signingID   string
		isPlatform  bool
		ents        derDict
		platformID  uint32
		sdk         uint32
		csFlags     uint64
		fsid        uint32
		fileID      uint64
		hasFileInfo bool
	}

	var attr respAttr
	switch pid {
	case 0:
		if ver != 0 {
			return -eSRCH
		}
		if p.uid != 0 {
			return -ePERM
		}
		return -eNOMEM
	case launchdPID:
		if ver != launchdLineage.version {
			return -eSRCH
		}
		if p.uid != 0 {
			return -ePERM
		}
		attr = respAttr{
			tok:        responsibleToken{uid: 0, gid: 0, pid: launchdPID, version: launchdLineage.version, unique: launchdLineage.unique},
			path:       "/sbin/launchd",
			signingID:  "com.apple.xpc.launchd",
			isPlatform: true,
			platformID: 1,
			csFlags:    0x26010b01, // standard platform-binary csops status measured on macOS 27.2.1
		}
		if w[20] != 0 || w[21] != 0 || w[24] != 0 {
			attr.fsid, attr.fileID, attr.hasFileInfo = p.quarantineFileInfo("/sbin/launchd")
		}
	default:
		target := p.m.process(pid)
		if target == nil || target.version != ver {
			return -eSRCH
		}
		if p.uid != 0 && target.uid != p.uid {
			return -ePERM
		}
		r := target.responsible
		if r.pid == 0 {
			r = responsibleToken{uid: target.uid, gid: target.gid, pid: target.pid, version: target.version, unique: target.unique}
		}
		rp := p.m.process(r.pid)
		if rp == nil {
			rp = target
		}
		var csFlags uint64
		if f, ok := rp.signatureStatus(); ok {
			csFlags = uint64(f)
		} else {
			csFlags = uint64(rp.signedFlags)
		}
		attr = respAttr{
			tok:        r,
			path:       rp.path,
			textOff:    rp.textOff,
			team:       rp.team,
			signingID:  rp.identity,
			isPlatform: rp.platform,
			platformID: rp.platformID,
			sdk:        rp.sdk,
			csFlags:    csFlags,
		}
		if w[12] != 0 {
			attr.ents = rp.targetEntitlements()
		}
		if (w[20] != 0 || w[21] != 0 || w[24] != 0) && rp.path != "" {
			attr.fsid, attr.fileID, attr.hasFileInfo = rp.quarantineFileInfo(rp.path)
		}
	}

	if w[2] != 0 {
		p.write(w[2], auditToken(attr.tok.uid, attr.tok.gid, attr.tok.pid, attr.tok.version))
	}
	if errno := p.quarantineCopyOutCStr(w[3], w[4], attr.path); errno != 0 {
		return errno
	}
	if w[5] != 0 {
		p.write(w[5], le64(attr.textOff))
	}
	if errno := p.quarantineCopyOutCStr(w[6], w[7], attr.team); errno != 0 {
		return errno
	}
	if errno := p.quarantineCopyOutCStr(w[8], w[9], attr.signingID); errno != 0 {
		return errno
	}
	var userGUID [16]byte
	if w[10] != 0 || w[16] != 0 {
		userGUID = compatUserGUID(attr.tok.uid)
	}
	if w[10] != 0 {
		p.write(w[10], userGUID[:])
	}
	if w[11] != 0 {
		p.write(w[11], le64(uint64(truth(attr.isPlatform))))
	}
	if w[12] != 0 {
		capLen := p.u64(w[12])
		if capLen > 0 {
			if len(attr.ents) == 0 {
				p.write(w[12], le64(0))
			} else {
				blob := serializeEntitlementsBinary(attr.ents)
				p.write(w[12], le64(uint64(len(blob))))
				if uint64(len(blob)) > capLen {
					return -eRANGE
				}
				if w[13] == 0 {
					return -eFAULT
				}
				p.write(w[13], blob)
			}
		}
	}
	if errno := p.quarantineCopyOutCStr(w[14], w[15], ""); errno != 0 {
		return errno
	}
	if errno := p.quarantineCopyOutCStr(w[22], w[23], ""); errno != 0 {
		return errno
	}
	if w[16] != 0 {
		pidHash := derivePersistentIDV0(userGUID, attr.signingID, attr.team, attr.isPlatform, attr.path, attr.textOff, "")
		p.write(w[16], pidHash[:])
	}
	if w[17] != 0 {
		p.write(w[17], le32(attr.platformID))
	}
	if w[18] != 0 {
		p.write(w[18], le32(attr.sdk))
	}
	if w[19] != 0 {
		p.write(w[19], le64(attr.csFlags))
	}
	if w[20] != 0 {
		p.write(w[20], le32(attr.fsid))
	}
	if w[21] != 0 {
		p.write(w[21], le64(attr.fileID))
	}
	if w[24] != 0 {
		p.write(w[24], []byte{byte(truth(attr.hasFileInfo))})
	}
	return 0
}
