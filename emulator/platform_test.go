package emulator

import (
	"slices"
	"strings"
	"testing"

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
		// Values that differ by release or by chip, and are not known for sure, are left out;
		// hw.cpubrand is no kernel's.
		for _, name := range []string{"kern.osproductversioncompat", "kern.iossupportversion", "hw.cpubrand", "kern.version",
			"kern.maxfilesperproc", "hw.cpusubfamily", "hw.perflevel0.l2cachesize"} {
			if _, ok := p.sysctlValue(name); ok {
				t.Errorf("%v: %s is there", c.platform, name)
			}
		}
		_, caches := p.sysctlValue("hw.l2cachesize")
		if caches != (c.platform == dyldcache.MacOS) {
			t.Errorf("%v: hw.l2cachesize is there: %v; only an M1's are known", c.platform, caches)
		}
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
		"iPhone99,1":        nil, "Macmini9,1": uint64(cpuFamilyFirestorm), "Mac13,2": uint64(cpuFamilyFirestorm), "Mac14,3": nil,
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
