package emulator

import (
	"bytes"
	"math"
	"slices"
	"testing"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

func TestProcPidPlatformInfo(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		p.cache.Platform = dyldcache.MacOS
		procInfo := number(t, "proc_info")
		procInfoExt := number(t, "proc_info_extended_id")
		const buf = dataAddr + 0x80

		// Live self: writes uint32(1) and returns 4
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidPlatformInfo, 0, buf, 4); carry || x0 != 4 || p.u32(buf) != 1 {
			t.Errorf("self platform = carry:%v x0:%d val:%d, want 4, 1", carry, x0, p.u32(buf))
		}
		// Short buffer -> ENOMEM even for missing pid or NULL buf (XNU checks size before proc_find)
		if x0, carry, _ := p.trap(procInfo, 2, 999999, pidPlatformInfo, 0, 0, 2); !carry || x0 != eNOMEM {
			t.Errorf("short buf missing pid = carry:%v x0:%d, want ENOMEM", carry, x0)
		}
		// Kernel (pid 0) -> 4, platform 0 (PLATFORM_UNKNOWN)
		p.write(buf, le32(99))
		if x0, carry, _ := p.trap(procInfo, 2, 0, pidPlatformInfo, 0, buf, 4); carry || x0 != 4 || p.u32(buf) != 0 {
			t.Errorf("kernel platform = carry:%v x0:%d val:%d, want 4, 0", carry, x0, p.u32(buf))
		}
		// NULL buffer with size >= 4 -> EFAULT
		if x0, carry, _ := p.trap(procInfo, 2, uint64(p.pid), pidPlatformInfo, 0, 0, 4); !carry || x0 != eFAULT {
			t.Errorf("NULL buf = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		// launchd (pid 1) allowed for non-root (NO_CHECK_SAME_USER)
		p.write(buf, le32(0))
		if x0, carry, _ := p.trap(procInfo, 2, launchdPID, pidPlatformInfo, 0, buf, 4); carry || x0 != 4 || p.u32(buf) != 1 {
			t.Errorf("launchd platform = carry:%v x0:%d val:%d, want 4, 1", carry, x0, p.u32(buf))
		}
		// Missing pid -> ESRCH
		if x0, carry, _ := p.trap(procInfo, 2, 999999, pidPlatformInfo, 0, buf, 4); !carry || x0 != eSRCH {
			t.Errorf("missing pid = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// Zombie process (findzomb = 1)
		z := siblingProcess(t, p, 501)
		z.cache.Platform = dyldcache.IOS
		z.exited = true
		if x0, carry, _ := p.trap(procInfo, 2, uint64(z.pid), pidPlatformInfo, 0, buf, 4); carry || x0 != 4 || p.u32(buf) != 2 {
			t.Errorf("zombie iOS platform = carry:%v x0:%d val:%d, want 4, 2", carry, x0, p.u32(buf))
		}
		// proc_info_extended_id version mismatch -> ESRCH
		if x0, carry, _ := p.trap(procInfoExt, 2, uint64(p.pid), pidPlatformInfo, 1, uint64(p.version+99), 0, buf, 4); !carry || x0 != eSRCH {
			t.Errorf("extended_id bad version = carry:%v x0:%d, want ESRCH", carry, x0)
		}
	})
}

func TestQuarantine182AndSandbox28(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.uid = 501
		p.gid = 20
		macSys := number(t, "__mac_syscall")
		const qPol, sbPol = dataAddr + 0x20, dataAddr + 0x40
		const argAddr, outAddr, optAddr = dataAddr + 0x100, dataAddr + 0x200, dataAddr + 0x280
		p.write(qPol, append([]byte("Quarantine"), 0))
		p.write(sbPol, append([]byte("Sandbox"), 0))
		writeQ182 := func(words ...uint64) {
			buf := make([]byte, 200)
			for i, w := range words {
				le.PutUint64(buf[i*8:], w)
			}
			p.write(argAddr, buf)
		}

		// Quarantine 182: valid self (w3=0) writes 32-byte audit_token_t
		writeQ182(uint64(p.pid), uint64(p.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Fatalf("Quarantine 182 (valid) = carry:%v x0:%d", carry, x0)
		}
		wantTok := auditToken(p.uid, p.gid, p.pid, p.version)
		if got := p.read(outAddr, 32); !bytes.Equal(got, wantTok) {
			t.Errorf("Quarantine 182 token = %x, want %x", got, wantTok)
		}
		// w3 pointing to 0 succeeds
		p.write(optAddr, le64(0))
		writeQ182(uint64(p.pid), uint64(p.version), outAddr, optAddr)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Errorf("Quarantine 182 (w3=&0) = carry:%v x0:%d", carry, x0)
		}
		// Bad version / missing pid -> ESRCH
		writeQ182(uint64(p.pid), uint64(p.version+1), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eSRCH {
			t.Errorf("Quarantine 182 (bad ver) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// NULL outTok is optional and succeeds (measured on macOS 27.2.1); unmapped outTok -> EFAULT
		writeQ182(uint64(p.pid), uint64(p.version), 0, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Errorf("Quarantine 182 (NULL out) = carry:%v x0:%d, want 0", carry, x0)
		}
		writeQ182(uint64(p.pid), uint64(p.version), 0x1000, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eFAULT {
			t.Errorf("Quarantine 182 (unmapped out) = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		// launchd (pid 1, launchdLineage.version) succeeds with uid=0/pid=1 audit token
		writeQ182(launchdPID, uint64(launchdLineage.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); carry || x0 != 0 {
			t.Errorf("Quarantine 182 (launchd) = carry:%v x0:%d", carry, x0)
		}
		wantLaunchd := auditToken(0, 0, launchdPID, launchdLineage.version)
		if got := p.read(outAddr, 32); !bytes.Equal(got, wantLaunchd) {
			t.Errorf("Quarantine 182 launchd token = %x, want %x", got, wantLaunchd)
		}
		// Zombie child -> ESRCH
		z := siblingProcess(t, p, 501)
		z.exited = true
		writeQ182(uint64(z.pid), uint64(z.version), outAddr, 0)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eSRCH {
			t.Errorf("Quarantine 182 (zombie) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		// Nonzero extra field (including past word 4) stops as unimplemented
		p.survey = true
		p.missing = nil
		writeQ182(uint64(p.pid), uint64(p.version), outAddr, 0, 0, outAddr)
		if x0, carry, _ := p.trap(macSys, qPol, 182, argAddr); !carry || x0 != eNOSYS || len(p.missing) == 0 {
			t.Errorf("Quarantine 182 (nonzero extra) = carry:%v x0:%d missing=%d, want ENOSYS", carry, x0, len(p.missing))
		}
		p.survey = false

		// Sandbox 28: unentitled or false entitlement -> EPERM even for missing pid
		p.write(argAddr, le64(999999, 1, optAddr))
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != ePERM {
			t.Errorf("Sandbox 28 (unentitled) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		p.entitlements = "<plist><dict><key>com.apple.private.security.sandbox-reference</key><false/></dict></plist>"
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != ePERM {
			t.Errorf("Sandbox 28 (false entitlement) = carry:%v x0:%d, want EPERM", carry, x0)
		}
		// Entitled: bad pid -> ESRCH, NULL outRef -> EFAULT, valid unconfined target -> ENOENT
		p.entitlements = "<plist><dict><key>com.apple.private.security.sandbox-reference</key><true/></dict></plist>"
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != eSRCH {
			t.Errorf("Sandbox 28 (entitled, missing) = carry:%v x0:%d, want ESRCH", carry, x0)
		}
		p.write(argAddr, le64(uint64(p.pid), uint64(p.version), 0))
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != eFAULT {
			t.Errorf("Sandbox 28 (entitled, NULL outRef) = carry:%v x0:%d, want EFAULT", carry, x0)
		}
		p.write(argAddr, le64(uint64(p.pid), uint64(p.version), optAddr))
		if x0, carry, _ := p.trap(macSys, sbPol, 28, argAddr); !carry || x0 != eNOENT {
			t.Errorf("Sandbox 28 (entitled, unconfined) = carry:%v x0:%d, want ENOENT", carry, x0)
		}
	})
}

func TestGetauditAddrRootAndDaemon(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.cache.Platform = dyldcache.MacOS
		ga := number(t, "getaudit_addr")
		const buf = dataAddr + 0x100

		// Regular user (matches m.user.uid)
		p.uid = p.m.user.uid
		if x0, carry, _ := p.trap(ga, buf, 48); carry || x0 != 0 {
			t.Fatalf("user getaudit_addr = carry:%v x0:%d", carry, x0)
		}
		got := p.read(buf, 48)
		if le.Uint32(got[0:]) != p.uid || le.Uint32(got[4:]) != ^uint32(0) || le.Uint64(got[40:]) != 0x6030 {
			t.Errorf("user auditinfo_addr = %x", got)
		}

		// Root daemon: ai_auid=-1, ai_mask={0,0}, ai_asid=auditSession, ai_flags=0
		p.uid = 0
		if x0, carry, _ := p.trap(ga, buf, 48); carry || x0 != 0 {
			t.Fatalf("root getaudit_addr = carry:%v x0:%d", carry, x0)
		}
		got = p.read(buf, 48)
		if le.Uint32(got[0:]) != ^uint32(0) || le.Uint32(got[4:]) != 0 || le.Uint32(got[8:]) != 0 || le.Uint32(got[36:]) != auditSession || le.Uint64(got[40:]) != 0 {
			t.Errorf("root auditinfo_addr = %x", got)
		}

		// Non-root system daemon (e.g. _distnote uid=241): ai_auid=-1, ai_mask={~0,~0}, ai_flags=0
		p.uid = 241
		if x0, carry, _ := p.trap(ga, buf, 48); carry || x0 != 0 {
			t.Fatalf("daemon getaudit_addr = carry:%v x0:%d", carry, x0)
		}
		got = p.read(buf, 48)
		if le.Uint32(got[0:]) != ^uint32(0) || le.Uint32(got[4:]) != ^uint32(0) || le.Uint32(got[8:]) != ^uint32(0) || le.Uint64(got[40:]) != 0 {
			t.Errorf("daemon auditinfo_addr = %x", got)
		}

		// NULL buffer: len 0 succeeds, len 48 faults
		if x0, carry, _ := p.trap(ga, 0, 0); carry || x0 != 0 {
			t.Errorf("getaudit_addr(NULL, 0) = carry:%v x0:%d, want 0", carry, x0)
		}
		if x0, carry, _ := p.trap(ga, 0, 48); !carry || x0 != eFAULT {
			t.Errorf("getaudit_addr(NULL, 48) = carry:%v x0:%d, want EFAULT", carry, x0)
		}

		// iOS -> ENOSYS
		p.cache.Platform = dyldcache.IOS
		if x0, carry, _ := p.trap(ga, buf, 48); !carry || x0 != eNOSYS {
			t.Errorf("iOS getaudit_addr = carry:%v x0:%d, want ENOSYS", carry, x0)
		}
	})
}

func TestLaunchdRoutine401AndXPCDouble(t *testing.T) {
	// Verify plistToXPC + xpcEncode/xpcDecode round-trip including float64 (xpcDouble).
	raw := map[string]any{
		"Priority": "Utility",
		"Interval": float64(86400.0),
		"Active":   true,
		"Count":    int64(7),
		"Groups":   []any{"privacy"},
	}
	cv, ok := plistToXPC(raw)
	if !ok {
		t.Fatalf("plistToXPC failed")
	}
	dict := cv.(*xpcDictionary)
	wire, ports := xpcEncode(dict)
	if len(ports) != 0 {
		t.Fatalf("unexpected ports: %v", ports)
	}
	dec, err := xpcDecode(wire, nil)
	if err != nil {
		t.Fatalf("xpcDecode failed: %v", err)
	}
	if dec.string("Priority") != "Utility" || !dec.bool("Active") || dec.uint("Count") != 7 {
		t.Errorf("decoded fields mismatch: %v", dec)
	}
	if got, ok := dec.values["Interval"].(float64); !ok || math.Abs(got-86400.0) > 1e-9 {
		t.Errorf("decoded Interval = %#v, want 86400.0", dec.values["Interval"])
	}
	if arr, ok := dec.values["Groups"].([]any); !ok || !slices.Equal(arr, []any{"privacy"}) {
		t.Errorf("decoded Groups = %#v, want [privacy]", dec.values["Groups"])
	}

	// Verify routine 401 (xpc_copy_event) through Machine.launchd.
	p := newProcess(t)
	onMain(func() {
		call401 := func(stream, name string) *xpcDictionary {
			replyPort := p.newReceive()
			req := (&xpcDictionary{}).set("stream", stream).set("name", name)
			payload, _ := xpcEncode(req)
			msg := message{
				bits:   makeSendOnce << 8,
				remote: bootstrapPort,
				local:  replyPort.name,
				id:     0x40000000 | routineEventCopy,
			}
			raw := append(header(0, 0, bootstrapPort, 0), payload...)
			if !p.m.launchd(p, msg, raw) {
				t.Fatalf("launchd(401) returned false")
			}
			if len(replyPort.queue) != 1 {
				t.Fatalf("expected 1 reply message, got %d", len(replyPort.queue))
			}
			answer := replyPort.queue[0]
			ports, body, _ := xpcBody(le.Uint32(answer.data), answer.data)
			out, err := xpcDecode(body, ports)
			if err != nil {
				t.Fatalf("xpcDecode reply: %v", err)
			}
			return out
		}

		// Non-demanded process -> error 113
		if got := call401("com.apple.xpc.activity", "daily").uint("error"); got != 113 {
			t.Errorf("non-demanded 401 error = %d, want 113", got)
		}

		// Demanded daemon with LaunchEvents -> returns event dict when found, error 3 when absent
		p.demanded = true
		p.plist = &Job{
			Label: "com.apple.secd",
			Events: map[string]any{
				"com.apple.xpc.activity": map[string]any{
					"com.apple.securityd.daily": raw,
				},
			},
		}
		repFound := call401("com.apple.xpc.activity", "com.apple.securityd.daily")
		if repFound.uint("error") != 0 {
			t.Errorf("demanded 401 (found) unexpected error = %d", repFound.uint("error"))
		}
		ev, ok := repFound.values["event"].(*xpcDictionary)
		if !ok || ev.string("Priority") != "Utility" {
			t.Errorf("demanded 401 event = %#v, want Priority=Utility dict", repFound.values["event"])
		}
		if got := call401("com.apple.xpc.activity", "com.apple.missing").uint("error"); got != noSuchService {
			t.Errorf("demanded 401 (absent) error = %d, want %d", got, noSuchService)
		}
		// Unsupported plist value in LaunchEvents returns false (stops as unhandled rather than lying with ESRCH)
		p.plist.Events["com.apple.xpc.activity"] = map[string]any{
			"com.apple.unsupported": map[string]any{"Bad": struct{}{}},
		}
		replyPort := p.newReceive()
		req, _ := xpcEncode((&xpcDictionary{}).set("stream", "com.apple.xpc.activity").set("name", "com.apple.unsupported"))
		if p.m.launchd(p, message{bits: makeSendOnce << 8, remote: bootstrapPort, local: replyPort.name, id: 0x40000000 | routineEventCopy}, append(header(0, 0, bootstrapPort, 0), req...)) {
			t.Errorf("launchd(401) unexpectedly succeeded on unsupported plist value")
		}
	})

	// Verify parseLaunchdJob preserves LaunchEvents.
	job, err := parseLaunchdJob(map[string]any{
		"Label":            "com.example.events",
		"ProgramArguments": []any{"/usr/libexec/example"},
		"LaunchEvents": map[string]any{
			"com.apple.xpc.activity": map[string]any{
				"com.example.daily": map[string]any{"Priority": "Utility"},
			},
		},
	}, false, plistEnv{})
	if err != nil {
		t.Fatalf("parseLaunchdJob: %v", err)
	}
	if sm, ok := job.LaunchEvents["com.apple.xpc.activity"].(map[string]any); !ok || sm["com.example.daily"] == nil {
		t.Errorf("parseLaunchdJob LaunchEvents = %#v", job.LaunchEvents)
	}
}
