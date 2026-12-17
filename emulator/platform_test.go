package emulator

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A process of an iOS build is told what an iPhone says of itself, and one of a macOS build what
// a Mac does.
func TestSysctlsByPlatform(t *testing.T) {
	for _, c := range []struct {
		platform              dyldcache.Platform
		product, board        string
		machine, model, type_ string
		variant               uint64
	}{
		{dyldcache.MacOS, "Macmini9,1", "J274AP", "arm64", "Macmini9,1", "J274", osVariantMac},
		{dyldcache.IOS, "iPhone11,2", "D321AP", "iPhone11,2", "D321AP", "D321", osVariantIOS},
		{dyldcache.TVOS, "AppleTV5,3", "J42DAP", "AppleTV5,3", "J42DAP", "J42D", osVariantIOS},
		{dyldcache.WatchOS, "Watch7,1", "N207sAP", "Watch7,1", "N207sAP", "N207s", osVariantIOS},
		{dyldcache.VisionOS, "RealityDevice14,1", "N301AP", "RealityDevice14,1", "N301AP", "N301", osVariantIOS},
	} {
		p := &Process{cache: &dyldcache.Cache{Platform: c.platform}, os: map[string]string{"model": c.product, "board": c.board}}
		for name, want := range map[string]any{"hw.machine": c.machine, "hw.model": c.model, "hw.targettype": c.type_, "kern.osvariant_status": c.variant} {
			if got, _ := p.sysctlValue(name); got != want {
				t.Errorf("%v: %s = %v, want %v", c.platform, name, got, want)
			}
		}
		// Values that differ by release or are not known for sure are left out;
		// hw.cpubrand is no kernel's.
		for _, name := range []string{"kern.osproductversioncompat", "kern.iossupportversion", "hw.cpubrand", "kern.version"} {
			if _, ok := p.sysctlValue(name); ok {
				t.Errorf("%v: %s is there", c.platform, name)
			}
		}
		if got, _ := p.sysctlValue("kern.maxfilesperproc"); got != uint64(10240) {
			t.Errorf("%v: kern.maxfilesperproc = %v, want 10240 for 8 GiB", c.platform, got)
		}
		if got, _ := p.sysctlValue("hw.perflevel0.physicalcpu_max"); got != uint64(1) {
			t.Errorf("%v: hw.perflevel0.physicalcpu_max = %v, want 1", c.platform, got)
		}
		_, caches := p.sysctlValue("hw.l2cachesize")
		if caches != (c.platform == dyldcache.MacOS) {
			t.Errorf("%v: hw.l2cachesize is there: %v; only Apple silicon Macs' are known", c.platform, caches)
		}
		_, perfL2 := p.sysctlValue("hw.perflevel0.l2cachesize")
		if perfL2 != (c.platform == dyldcache.MacOS) {
			t.Errorf("%v: hw.perflevel0.l2cachesize is there: %v; only Apple silicon Macs' are known", c.platform, perfL2)
		}
		if c.platform == dyldcache.WatchOS {
			if _, ok := p.sysctlValue("hw.cpusubfamily"); ok {
				t.Errorf("WatchOS: hw.cpusubfamily should be omitted for unknown chip")
			}
		}
	}
}

func TestSystemVersionSysctls(t *testing.T) {
	svMac27 := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>ProductVersion</key><string>27.2.1</string>
	<key>iOSSupportVersion</key><string>27.2</string>
</dict></plist>`)
	svMac15Compat := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>ProductVersion</key><string>10.16</string>
</dict></plist>`)
	svIOS := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>ProductVersion</key><string>27.2.1</string>
</dict></plist>`)

	readFrom := func(files map[string][]byte) func(string) ([]byte, bool, error) {
		return func(path string) ([]byte, bool, error) {
			b, ok := files[path]
			return b, ok, nil
		}
	}

	// macOS 27.2.1: SystemVersion.plist has iOSSupportVersion, no SystemVersionCompat.plist -> empty string.
	got27, err := loadSystemVersionSysctls(readFrom(map[string][]byte{
		"/System/Library/CoreServices/SystemVersion.plist": svMac27,
	}), false)
	if err != nil {
		t.Fatalf("macOS 27: %v", err)
	}
	if got27["iossupportversion"] != "27.2" || got27["osproductversioncompat"] != "" {
		t.Errorf("macOS 27: got %#v", got27)
	}
	if _, ok := got27["osproductversioncompat"]; !ok {
		t.Errorf("macOS 27: missing osproductversioncompat key")
	}
	p27 := &Process{cache: &dyldcache.Cache{Platform: dyldcache.MacOS}, os: got27}
	if v, ok := p27.sysctlValue("kern.iossupportversion"); !ok || v != "27.2" {
		t.Errorf("kern.iossupportversion = %v (%v), want 27.2", v, ok)
	}
	if v, ok := p27.sysctlValue("kern.osproductversioncompat"); !ok || v != "" {
		t.Errorf("kern.osproductversioncompat = %v (%v), want empty string", v, ok)
	}

	// macOS 15: SystemVersionCompat.plist present -> "10.16".
	got15, err := loadSystemVersionSysctls(readFrom(map[string][]byte{
		"/System/Library/CoreServices/SystemVersion.plist":       svMac27,
		"/System/Library/CoreServices/SystemVersionCompat.plist": svMac15Compat,
	}), false)
	if err != nil {
		t.Fatalf("macOS 15: %v", err)
	}
	if got15["osproductversioncompat"] != "10.16" {
		t.Errorf("macOS 15: osproductversioncompat = %q, want 10.16", got15["osproductversioncompat"])
	}

	// iOS: neither key is set.
	gotIOS, err := loadSystemVersionSysctls(readFrom(map[string][]byte{
		"/System/Library/CoreServices/SystemVersion.plist": svIOS,
	}), true)
	if err != nil {
		t.Fatalf("iOS: %v", err)
	}
	if len(gotIOS) != 0 {
		t.Errorf("iOS: expected empty map, got %#v", gotIOS)
	}
}

// A device is told the family of its own chip, the one its generation has unless the device is
// one of the few with another; a device not known has none.
func TestCPUFamilyByDevice(t *testing.T) {
	for model, family := range map[string]any{
		"iPhone8,1": uint64(0x92fb37c8), "iPhone10,3": uint64(0xe81e7ef6), "iPad7,5": uint64(0x67ceee93),
		"iPhone11,2": uint64(0x07d34b9f), "iPhone12,8": uint64(0x462504d2), "iPhone17,3": uint64(0x204526d0), "iPhone17,1": uint64(0x75d4acb9),
		"iPad15,7": uint64(0x8765edea), "iPad15,3": uint64(0xfa33415e), "iPad16,1": uint64(0x2876f5b5), "iPad16,3": uint64(0x6f5129ac),
		"AppleTV5,3": uint64(0x2c91a47e), "AppleTV11,1": uint64(0x07d34b9f), "AppleTV14,1": uint64(0xda33d83d),
		"RealityDevice14,1": uint64(0xda33d83d),
		"iPhone99,1":        nil, "Macmini9,1": uint64(cpuFamilyFirestorm), "Mac13,2": uint64(cpuFamilyFirestorm),
		"Mac14,2": uint64(cpuFamilyBlizzard), "Mac14,3": uint64(cpuFamilyBlizzard), "Mac14,14": uint64(cpuFamilyBlizzard),
		"Mac15,3": uint64(cpuFamilyIbiza), "Mac15,6": uint64(cpuFamilyLobos), "Mac15,9": uint64(cpuFamilyPalma), "Mac15,14": uint64(cpuFamilyPalma),
		"Mac16,1": uint64(cpuFamilyDonan), "Mac16,7": uint64(cpuFamilyBrava), "Mac16,5": uint64(cpuFamilyBrava),
		"Mac15,99": nil, "Mac16,99": nil, "Mac99,1": nil,
	} {
		platform := dyldcache.MacOS
		switch {
		case strings.HasPrefix(model, "iP"):
			platform = dyldcache.IOS
		case strings.HasPrefix(model, "AppleTV"):
			platform = dyldcache.TVOS
		case strings.HasPrefix(model, "RealityDevice"):
			platform = dyldcache.VisionOS
		}
		p := &Process{cache: &dyldcache.Cache{Platform: platform}, os: map[string]string{"model": model}}
		if got, _ := p.sysctlValue("hw.cpufamily"); got != family {
			t.Errorf("%s: hw.cpufamily = %#v, want %#v", model, got, family)
		}
	}
	// Verify hw.cpusubfamily and exact cache sizes across M1-M4 Macs and embedded chips.
	for _, tc := range []struct {
		model     string
		platform  dyldcache.Platform
		subfamily any
		pL2       any
	}{
		{"Macmini9,1", dyldcache.MacOS, uint64(cpuSubfamilyHG), uint64(12 << 20)},
		{"MacBookPro18,1", dyldcache.MacOS, uint64(cpuSubfamilyHS), uint64(12 << 20)},
		{"Mac13,2", dyldcache.MacOS, uint64(cpuSubfamilyHCHD), uint64(12 << 20)},
		{"Mac14,2", dyldcache.MacOS, uint64(cpuSubfamilyHG), uint64(16 << 20)},
		{"Mac14,9", dyldcache.MacOS, uint64(cpuSubfamilyHS), uint64(16 << 20)},
		{"Mac14,14", dyldcache.MacOS, uint64(cpuSubfamilyHCHD), uint64(16 << 20)},
		{"Mac15,3", dyldcache.MacOS, uint64(cpuSubfamilyHG), uint64(16 << 20)},
		{"Mac15,6", dyldcache.MacOS, uint64(cpuSubfamilyHS), uint64(16 << 20)},
		{"Mac15,9", dyldcache.MacOS, uint64(cpuSubfamilyHCHD), uint64(16 << 20)},
		{"Mac15,14", dyldcache.MacOS, uint64(cpuSubfamilyHCHD), uint64(16 << 20)},
		{"Mac16,1", dyldcache.MacOS, uint64(cpuSubfamilyHG), uint64(16 << 20)},
		{"Mac16,7", dyldcache.MacOS, uint64(cpuSubfamilyHS), uint64(16 << 20)},
		{"Mac16,5", dyldcache.MacOS, uint64(cpuSubfamilyHCHD), uint64(16 << 20)},
		{"Mac99,1", dyldcache.MacOS, nil, nil},
		{"iPhone15,2", dyldcache.IOS, uint64(cpuSubfamilyHP), nil},
		{"iPhone17,1", dyldcache.IOS, nil, nil}, // A18 not in public XNU cpuid.c
		{"iPad15,3", dyldcache.IOS, uint64(cpuSubfamilyHG), nil},
		{"iPad15,7", dyldcache.IOS, uint64(cpuSubfamilyHP), nil},
		{"iPad16,1", dyldcache.IOS, uint64(cpuSubfamilyHP), nil},
		{"iPad16,3", dyldcache.IOS, uint64(cpuSubfamilyHG), nil},
		{"RealityDevice14,1", dyldcache.VisionOS, uint64(cpuSubfamilyHG), nil},
	} {
		p := &Process{cache: &dyldcache.Cache{Platform: tc.platform}, os: map[string]string{"model": tc.model}}
		if got, _ := p.sysctlValue("hw.cpusubfamily"); got != tc.subfamily {
			t.Errorf("%s: hw.cpusubfamily = %#v, want %#v", tc.model, got, tc.subfamily)
		}
		if got, _ := p.sysctlValue("hw.perflevel0.l2cachesize"); got != tc.pL2 {
			t.Errorf("%s: hw.perflevel0.l2cachesize = %#v, want %#v", tc.model, got, tc.pL2)
		}
		if tc.pL2 != nil {
			for k, want := range map[string]any{
				"hw.l1icachesize":               uint64(128 << 10),
				"hw.l1dcachesize":               uint64(64 << 10),
				"hw.l2cachesize":                uint64(4 << 20),
				"hw.perflevel0.name":            "Performance",
				"hw.perflevel0.l1icachesize":    uint64(192 << 10),
				"hw.perflevel0.l1dcachesize":    uint64(128 << 10),
				"hw.perflevel0.cpusperl2":       uint64(1),
				"hw.perflevel0.physicalcpu_max": uint64(1),
			} {
				if got, _ := p.sysctlValue(k); got != want {
					t.Errorf("%s: %s = %#v, want %#v", tc.model, k, got, want)
				}
			}
		}
	}
	for _, tc := range []struct {
		model   string
		subtype uint64
		lse     uint64
		crc     uint64
		missing uint64 // commpage bits the chip lacks
	}{
		{"AppleTV5,3", cpuSubtypeARM64All, 0, 0, 0x007F_6F02_0600_4008},
		{"iPhone8,1", cpuSubtypeARM64All, 0, 0, 0x007F_6F02_0600_4008},
		{"iPhone9,1", cpuSubtypeARM64All, 0, 1, 0x007F_6702_0200_4008},
		{"iPhone10,3", cpuSubtypeARM64All, 1, 1, 0x006F_6702_0000_4000},
		{"iPhone11,2", cpuSubtypeARM64E, 1, 1, 0x0062_6700_0000_4000},
		{"iPhone12,1", cpuSubtypeARM64E, 1, 1, 0x0020_6200_0000_0000},
		{"iPhone13,2", cpuSubtypeARM64E, 1, 1, 0},
		{"Macmini9,1", cpuSubtypeARM64E, 1, 1, 0},
		{"iPhone99,1", cpuSubtypeARM64E, 1, 1, 0},
	} {
		p := &Process{cache: &dyldcache.Cache{Platform: dyldcache.IOS}, os: map[string]string{"model": tc.model}}
		if got, _ := p.sysctlValue("hw.cpusubtype"); got != tc.subtype {
			t.Errorf("%s: hw.cpusubtype = %v, want %v", tc.model, got, tc.subtype)
		}
		for _, k := range []string{"hw.optional.armv8_1_atomics", "hw.optional.arm.FEAT_LSE"} {
			if got, _ := p.sysctlValue(k); got != tc.lse {
				t.Errorf("%s: %s = %v, want %v", tc.model, k, got, tc.lse)
			}
		}
		for _, k := range []string{"hw.optional.armv8_crc32", "hw.optional.arm.FEAT_CRC32"} {
			if got, _ := p.sysctlValue(k); got != tc.crc {
				t.Errorf("%s: %s = %v, want %v", tc.model, k, got, tc.crc)
			}
		}
		if got := p.missingFeatures(); got != tc.missing {
			t.Errorf("%s: missing features %#x, want %#x", tc.model, got, tc.missing)
		}
	}
}

// iOS's Objective-C runtime keeps a class's data pointer in 39 bits: what it allocates must be
// below 512 GB, and above the largest shared region (at most 0x180000000 from 0x180000000).
func TestHeapByPlatform(t *testing.T) {
	if got := heapStart(dyldcache.MacOS); got != heapBase {
		t.Errorf("macOS heap at %#x", got)
	}
	if got := heapStart(dyldcache.IOS); got >= 1<<39 || got < 0x300000000 {
		t.Errorf("iOS heap at %#x", got)
	}
	for _, p := range []dyldcache.Platform{dyldcache.TVOS, dyldcache.WatchOS, dyldcache.VisionOS} {
		if got := heapStart(p); got != heapStart(dyldcache.IOS) {
			t.Errorf("%v heap at %#x, want %#x", p, got, heapStart(dyldcache.IOS))
		}
	}
}

// An embedded Darwin guest (iOS, tvOS, watchOS, visionOS) is the user mobile, with its home in
// /var/mobile; a macOS one emu.
func TestUserByPlatform(t *testing.T) {
	for _, c := range []struct {
		platform dyldcache.Platform
		home     string
		gid      uint32
		entry    string
	}{
		{dyldcache.MacOS, "/Users/emu", 20, "emu:*:501:20:emu:/Users/emu:/bin/zsh\n"},
		{dyldcache.IOS, "/var/mobile", 501, "mobile:*:501:501:mobile:/var/mobile:/bin/sh\n"},
		{dyldcache.TVOS, "/var/mobile", 501, "mobile:*:501:501:mobile:/var/mobile:/bin/sh\n"},
		{dyldcache.WatchOS, "/var/mobile", 501, "mobile:*:501:501:mobile:/var/mobile:/bin/sh\n"},
		{dyldcache.VisionOS, "/var/mobile", 501, "mobile:*:501:501:mobile:/var/mobile:/bin/sh\n"},
	} {
		if got := HomeOf(c.platform); got != c.home {
			t.Errorf("%v: home %s, want %s", c.platform, got, c.home)
		}
		if env := BaseEnv(HomeOf(c.platform)); !slices.Contains(env, "HOME="+c.home) || !slices.Contains(env, "TMPDIR="+c.home+"/tmp/") {
			t.Errorf("%v: environment %q", c.platform, env)
		}
		if env := BaseEnv(c.home); slices.Contains(env, "SHELL="+userOf(c.platform).shell) != (c.platform == dyldcache.MacOS) {
			t.Errorf("%v: unexpected login shell in %q", c.platform, env)
		}
		if got := passwd(userOf(c.platform), false); !strings.HasSuffix(got, c.entry) {
			t.Errorf("%v: passwd %q, want it to end in %q", c.platform, got, c.entry)
		}
		if st := statBuf(fileInfo{}, userOf(c.platform)); le.Uint32(st[16:]) != 501 || le.Uint32(st[20:]) != c.gid {
			t.Errorf("%v: files owned by %d:%d", c.platform, le.Uint32(st[16:]), le.Uint32(st[20:]))
		}
		if err := CheckMounts([]Mount{{Guest: c.home, Host: t.TempDir()}}, c.home); err == nil {
			t.Errorf("%v: a mount at the home is taken", c.platform)
		}
	}
}

func TestPasswdWithTemplate(t *testing.T) {
	// macOS template lacks emu -> appended to both passwd and master.passwd.
	macTmpl := []byte("nobody:*:-2:-2:Unprivileged User:/var/empty:/usr/bin/false\nroot:*:0:0:System Administrator:/var/root:/bin/sh\n")
	gotMac := passwdWithTemplate(macTmpl, userOf(dyldcache.MacOS), false)
	if !strings.HasPrefix(gotMac, string(macTmpl)) || !strings.HasSuffix(gotMac, "emu:*:501:20:emu:/Users/emu:/bin/zsh\n") {
		t.Errorf("macOS passwd = %q", gotMac)
	}
	macMaster := []byte("root:*:0:0::0:0:System Administrator:/var/root:/bin/sh") // no trailing newline
	gotMacMaster := passwdWithTemplate(macMaster, userOf(dyldcache.MacOS), true)
	wantMacMaster := "root:*:0:0::0:0:System Administrator:/var/root:/bin/sh\nemu:*:501:20::0:0:emu:/Users/emu:/bin/zsh\n"
	if gotMacMaster != wantMacMaster {
		t.Errorf("macOS master.passwd = %q, want %q", gotMacMaster, wantMacMaster)
	}

	// iOS template already contains mobile -> preserved verbatim without duplicating mobile.
	iosTmpl := []byte("root:/smx7MYTQIi2M:0:0:System Administrator:/var/root:/bin/sh\nmobile:/smx7MYTQIi2M:501:501:Mobile User:/var/mobile:/bin/sh\n")
	gotIOS := passwdWithTemplate(iosTmpl, userOf(dyldcache.IOS), false)
	if gotIOS != string(iosTmpl) {
		t.Errorf("iOS passwd = %q, want verbatim %q", gotIOS, string(iosTmpl))
	}

	// passwdTemplateReader prefers /System/Library/Templates/Data/private/etc/ and caches reads.
	calls := 0
	reader := passwdTemplateReader(func(path string) ([]byte, bool, error) {
		calls++
		switch path {
		case "/System/Library/Templates/Data/private/etc/passwd":
			return macTmpl, true, nil
		case "/private/etc/master.passwd":
			return macMaster, true, nil
		}
		return nil, false, nil
	})
	b1, err := reader(false)
	if err != nil || string(b1) != string(macTmpl) {
		t.Fatalf("reader(false) = %q, %v", b1, err)
	}
	b2, err := reader(false)
	if err != nil || string(b2) != string(macTmpl) || calls != 1 {
		t.Fatalf("cached reader(false) = %q, %v (calls=%d)", b2, err, calls)
	}
	m1, err := reader(true)
	if err != nil || string(m1) != string(macMaster) {
		t.Fatalf("reader(true) fallback = %q, %v", m1, err)
	}
}

func TestCommPageDiagnosticDefaultZero(t *testing.T) {
	p1 := newProcess(t)
	onMain(func() {
		if got := p1.u32(commPage + commPageDiagnostic); got != 0 {
			t.Errorf("_COMM_PAGE_ATM_DIAGNOSTIC_CONFIG default = %#x, want 0 (must not leak host live-stream flag)", got)
		}
		// Once host_set_atm_diagnostic_flag sets a value on the machine, new processes inherit it.
		want := uint32(0x1)
		p1.m.diagnostic = &want
		exe := filepath.Join(t.TempDir(), "guest2")
		if err := os.WriteFile(exe, []byte("not run"), 0o666); err != nil {
			t.Fatal(err)
		}
		p2, err := p1.m.newProcess(exe, []byte("not run"), GuestExe)
		if err != nil {
			t.Fatalf("newProcess: %v", err)
		}
		if got := p2.u32(commPage + commPageDiagnostic); got != want {
			t.Errorf("_COMM_PAGE_ATM_DIAGNOSTIC_CONFIG after set = %#x, want %#x", got, want)
		}
	})
}

func TestMonotonicClockSysctl(t *testing.T) {
	p := newProcess(t)
	if v, ok := p.sysctlValue("kern.monotonicclock_usecs"); !ok {
		t.Errorf("kern.monotonicclock_usecs missing on macOS")
	} else if b, isBytes := v.([]byte); !isBytes || len(b) != 16 {
		t.Errorf("kern.monotonicclock_usecs = %T len=%d, want 16-byte slice", v, len(b))
	}
	if v, ok := p.sysctlValue("kern.monotonicclock"); !ok {
		t.Errorf("kern.monotonicclock missing on macOS")
	} else if b, isBytes := v.([]byte); !isBytes || len(b) != 4 {
		t.Errorf("kern.monotonicclock = %T len=%d, want 4-byte slice", v, len(b))
	}
	if _, ok := p.sysctlValue("kern.monotonicclock_rate_usecs"); ok {
		t.Errorf("kern.monotonicclock_rate_usecs on a Mac it was not measured of")
	}
	// The virtual platform's, as measured in a virtual machine (macOS 27.2).
	p.os = map[string]string{"model": "VirtualMac2,1"}
	if v, ok := p.sysctlValue("kern.monotonicclock_rate_usecs"); !ok || v != uint64(1000000) {
		t.Errorf("kern.monotonicclock_rate_usecs of VirtualMac2,1 = %v", v)
	}
	if v, _ := p.sysctlValue("kern.monotonicclock"); len(v.([]byte)) != 8 {
		t.Errorf("kern.monotonicclock of VirtualMac2,1 = %x, want eight bytes", v)
	}
	v, _ := p.sysctlValue("kern.monotonicclock_usecs")
	if usecs := le.Uint64(v.([]byte)); time.Since(time.UnixMicro(int64(usecs))).Abs() > time.Minute {
		t.Errorf("kern.monotonicclock_usecs of VirtualMac2,1 = %d, want the time of day", usecs)
	}
	for _, tc := range []struct {
		buffer bool
		room   uint64
		want   int
	}{{false, 0, 8}, {false, 4, 8}, {false, 16, 16}, {true, 8, 8}, {true, 4, 16}, {true, 12, 16}, {true, 32, 16}} {
		if got := len(monotonicUsecsFor(v.([]byte), tc.buffer, tc.room)); got != tc.want {
			t.Errorf("buffer %v, room %d: %d bytes, want %d", tc.buffer, tc.room, got, tc.want)
		}
	}
	p.cache = &dyldcache.Cache{Platform: dyldcache.IOS}
	for _, name := range []string{"kern.monotonicclock_usecs", "kern.monotonicclock", "kern.monotonicclock_rate_usecs"} {
		if _, ok := p.sysctlValue(name); ok {
			t.Errorf("%s should be omitted on iOS", name)
		}
	}
}

func TestSysctlLimitWrites(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		for oid, name := range map[uint32]string{6: "kern.maxproc", 29: "kern.maxfilesperproc", 30: "kern.maxprocperuid"} {
			p.write(dataAddr, []byte(name))
			p.write(dataAddr+64, le32(1, oid))
			for _, call := range []struct {
				name         string
				addr, length uint64
			}{
				{"sysctlbyname", dataAddr, uint64(len(name))}, {"sysctl", dataAddr + 64, 2},
			} {
				p.uid = 501
				if got := p.result(t, call.name, call.addr, call.length, 0, 0, dataAddr+128, 4); got != -ePERM {
					t.Fatalf("%s %s: %d", call.name, name, got)
				}
				p.uid = 0
				if _, _, stop := p.trap(number(t, call.name), call.addr, call.length, 0, 0, dataAddr+128, 4); stop == "" {
					t.Fatalf("%s %s accepted root write", call.name, name)
				}
			}
		}
	})
}

func TestGuestSearchPath(t *testing.T) {
	for _, tc := range []struct {
		home    string
		changes []string
		want    string
	}{
		{GuestHome, nil, "PATH=/usr/bin:/bin:/usr/sbin:/sbin"},
		{GuestHome, []string{"PATH=/bin", "PATH=/usr/bin"}, "PATH=/usr/bin"},
		{GuestHome, []string{"PATH"}, ""},
		{GuestHomeIOS, nil, ""},
	} {
		var got []string
		for _, e := range guestEnv(tc.home, tc.changes) {
			if strings.HasPrefix(e, "PATH=") {
				got = append(got, e)
			}
		}
		if strings.Join(got, ",") != tc.want {
			t.Errorf("%s %v: got %v, want %q", tc.home, tc.changes, got, tc.want)
		}
	}
}
