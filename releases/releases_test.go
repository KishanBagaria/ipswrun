package releases

import (
	"cmp"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KishanBagaria/ipswrun/rangefs"
)

func TestOSOfDevice(t *testing.T) {
	for device, want := range map[string]string{
		"Macmini9,1": "", "MacBookPro18,3": "", "VirtualMac2,1": "",
		"iPhone11,2": IOS, "iPad13,1": IOS, "iPod9,1": IOS,
		"AppleTV5,3": TVOS, "AppleTV14,1": TVOS, "AudioAccessory5,1": TVOS, "HomeAccessory17,1": TVOS,
		"Watch7,1": WatchOS, "RealityDevice14,1": VisionOS,
	} {
		if got := OSOf(device); got != want {
			t.Errorf("OSOf(%q) = %q, want %q", device, got, want)
		}
	}
}

func TestSplitSelectorKeepsCommasOfImages(t *testing.T) {
	const ios = "https://updates.cdn-apple.com/x/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw"
	for selector, want := range map[string][]string{
		"15.2,27.2.1":                      {"15.2", "27.2.1"},
		ios:                                {ios},
		"15.2," + ios + ",latest":          {"15.2", ios, "latest"},
		"/tmp/iPhone15,2_27.2.1.ipsw,26.1": {"/tmp/iPhone15,2_27.2.1.ipsw", "26.1"},
		// A path that never ends in .ipsw is only up to its comma, as before.
		"/tmp/image,15.2": {"/tmp/image", "15.2"},
	} {
		if got := splitSelector(selector); !slices.Equal(got, want) {
			t.Errorf("splitSelector(%q) = %q, want %q", selector, got, want)
		}
	}
}

func TestIOSReleases(t *testing.T) {
	r := Release{Version: "17.7", Build: "21H16", OS: IOS}
	if r.Name() != "iOS 17.7 (21H16)" || (Release{Version: "15.6", Build: "24G84"}).Name() != "macOS 15.6 (24G84)" {
		t.Errorf("names: %q", r.Name())
	}
	for version, want := range map[string]bool{"15.8": false, "16.0": true, "17.7": true, "18.0": false, "26.1": false} {
		if got := (Release{Version: version, OS: IOS}).Compressed(); got != want {
			t.Errorf("iOS %s Compressed() = %v, want %v", version, got, want)
		}
	}
}

func TestReleasesByName(t *testing.T) {
	known := parseMacOS(macosText)
	builds := map[string]bool{}
	for _, r := range known {
		if builds[r.Build] {
			t.Errorf("macos.tsv: %s is listed twice", r.Build)
		}
		if !strings.HasPrefix(r.URL, "https://") || !strings.HasSuffix(r.URL, "_"+r.Version+"_"+r.Build+"_Restore.ipsw") {
			t.Errorf("macos.tsv: the URL of %s is not that release's image: %s", r.Name(), r.URL)
		}
		builds[r.Build] = true
	}
	// What Apple offers once a release newer than the list is out, and a feed that cannot be read.
	newer := Release{Version: "27.4", Build: "26D50", URL: "https://example.invalid/UniversalMac_27.4_26D50_Restore.ipsw"}
	const url = "https://example.invalid/UniversalMac_Restore.ipsw"
	const everything = "20B29 20G165 21A559 21G115 22A380 22G120 23A344 23G93 24A335 24G90 25A354 25G83 26A428 26C91"
	data, err := os.ReadFile("testdata/index.json") // api.ipsw.me's reply for Macmini9,1 of 2026-12-24, the fields read
	if err != nil {
		t.Fatal(err)
	}
	every, err := parseIndex(data)
	if err != nil || len(every) != 82 || every[0].Build != "20B29" || every[81].Build != "26C91" {
		t.Fatalf("the index parsed to %d releases (error %v), want 82 from 20B29 to 26C91", len(every), err)
	}
	// Built in is all the index had that day, in its order; "all" is the ends of each major version.
	if !slices.Equal(known, every) {
		t.Errorf("macos.tsv has %d releases, and they are not the %d of the index oldest first", len(known), len(every))
	}
	var ends []string
	for _, r := range sampled(known) {
		ends = append(ends, r.Build)
	}
	if strings.Join(ends, " ") != everything {
		t.Errorf("the first and last of each major version are %q, want %q", ends, everything)
	}
	for _, r := range every {
		if !onApple(r.URL) {
			t.Errorf("the index's %s is not taken to be on Apple's hosts", r.URL)
		}
	}
	// What the index has once a release newer than those built in has come and gone.
	every = append(every, Release{Version: "27.2.2", Build: "26B140", URL: "https://updates.cdn-apple.com/x/UniversalMac_27.2.2_26B140_Restore.ipsw"})
	for _, c := range []struct {
		selector, want             string
		asks, down, looks, noIndex bool
	}{
		{selector: "15.6.1", want: "24G90"},
		{selector: "24g90", want: "24G90"},
		{selector: "27,11.6,26C91", want: "26A428 26C91 26D50 20G165", asks: true},
		{selector: "11.0.1," + url, want: "20B29 " + url},
		{selector: "12.6,http://x/a"},
		{selector: "15.0,,27.0", asks: true},
		{selector: "1", asks: true},
		{selector: "sequoia", asks: true},
		{selector: "15", want: "24A335 24G90", asks: true},
		{selector: "27.4", want: "26D50", asks: true},
		{selector: "26d50", want: "26D50", asks: true},
		{selector: "latest", want: "26D50", asks: true},
		{selector: "latest,27.4,all", want: "26D50 " + everything, asks: true},
		{selector: "all", want: everything + " 26D50", asks: true},
		// A release neither the list nor the feed names is whichever the index says it is.
		{selector: "15.2", want: "24C101"},
		{selector: "24c101", want: "24C101"},
		{selector: "27.2", want: "26B123"},
		{selector: "15.2,24G90,24C101,26.3.1,15", want: "24C101 24G90 25D2128 24A335", asks: true},
		{selector: "27.2.2", want: "26B140", asks: true, looks: true},
		{selector: "26b140", want: "26B140", asks: true, looks: true},
		{selector: "11.0", want: "20B29", asks: true, looks: true},
		{selector: "27.2.2,15,11.0", want: "26B140 24A335 24G90 20B29", asks: true, looks: true},
		{selector: "9.9", asks: true, looks: true},
		{selector: "24Z999", asks: true, looks: true},
		{selector: "27.2.2", asks: true, looks: true, noIndex: true},
		// Without the feed the list still answers for what it has, and says what it went without.
		{selector: "all", want: everything, asks: true, down: true},
		{selector: "27", want: "26A428 26C91", asks: true, down: true},
		{selector: "27.4", asks: true, down: true, looks: true},
		{selector: "latest", asks: true, down: true},
		{selector: "27.2.1", want: "26B131", down: true},
		{selector: "27.3.1", want: "26C91", down: true},
		{selector: "27.2.2", want: "26B140", asks: true, down: true, looks: true},
	} {
		asked, looked := 0, 0
		selected, note, err := selectReleases(known, nil, c.selector, func() ([]Release, error) {
			asked++
			if c.down {
				return nil, errors.New("feed is down")
			}
			return []Release{newer}, nil
		}, func() ([]Release, error) {
			looked++
			if c.noIndex {
				return nil, errors.New("index is down")
			}
			return every, nil
		})
		var got []string
		for _, r := range selected {
			got = append(got, cmp.Or(r.Build, r.URL))
		}
		if strings.Join(got, " ") != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%s: selected %q (error %v), want %q", c.selector, got, err, c.want)
		}
		if asked > 1 || (asked == 1) != c.asks {
			t.Errorf("%s: Apple's feed was asked %d time(s), want asked %v", c.selector, asked, c.asks)
		}
		if looked > 1 || (looked == 1) != c.looks {
			t.Errorf("%s: the index was asked %d time(s), want asked %v", c.selector, looked, c.looks)
		}
		// The note is for a feed whose answer the releases selected could have depended on.
		unread := c.asks && c.down && !c.looks
		if err == nil && (note != nil) != unread {
			t.Errorf("%s: note %v, want one only for a feed that could not be read", c.selector, note)
		}
		if err != nil && c.asks && c.down && !strings.Contains(err.Error(), "feed is down") {
			t.Errorf("%s: the error does not say the feed could not be read: %v", c.selector, err)
		}
		// A name that could not be looked up is a failed run; a name nothing has is a bad command line.
		if err != nil && errors.Is(err, ErrSource) != (c.noIndex || c.selector == "latest") {
			t.Errorf("%s: wrong kind of error: %v", c.selector, err)
		}
	}
	// The index is someone else's: an image it places anywhere but on Apple's hosts is not fetched.
	for _, bad := range []string{"http://updates.cdn-apple.com/x.ipsw", "https://example.invalid/x.ipsw", "https://updates.cdn-apple.com.example.invalid/x.ipsw", "https://apple.com@example.invalid/x.ipsw"} {
		_, _, err := selectReleases(known, nil, "27.2.2", func() ([]Release, error) { return nil, nil },
			func() ([]Release, error) { return []Release{{Version: "27.2.2", Build: "26B140", URL: bad}}, nil })
		if err == nil || !strings.Contains(err.Error(), "not an https URL on a host of Apple's") {
			t.Errorf("%s from the index: error %v, want it refused", bad, err)
		}
	}
	if _, err := parseIndex([]byte(`{"status":404,"message":"not found"}`)); err == nil {
		t.Error("a reply with no restore images was accepted as the index")
	}
	if !(Release{Version: "13.6"}).Compressed() || !(Release{Version: "14.0"}).Compressed() || (Release{Version: "15.0"}).Compressed() || (Release{URL: url}).Compressed() {
		t.Error("only macOS 13 and 14 releases are skipped without --stream-compressed")
	}
}

func TestFeed(t *testing.T) {
	data, err := os.ReadFile("testdata/feed.xml") // Apple's feed of 2026-11-09, three devices of it
	if err != nil {
		t.Fatal(err)
	}
	for device, want := range map[string]string{
		"Macmini9,1": "27.2.1 26B131 https://updates.cdn-apple.com/2026FallFCS/c202a724-db7e-4d56-917b-110aa0226507/UniversalMac_27.2.1_26B131_Restore.ipsw",
		"Mac17,10":   "27.2.1 26B8132 https://updates.cdn-apple.com/2026FallFCS/ca5a1489-416d-4d75-a33a-0214da765fd7/UniversalMac_27.2.1_26B8132_Restore.ipsw",
		"Macmini1,1": "",
	} {
		got, err := parseFeed(data, device)
		if want == "" {
			if err == nil {
				t.Errorf("%s: %v, want an error for a model the feed does not have", device, got)
			}
			continue
		}
		if err != nil || len(got) != 1 || got[0].Version+" "+got[0].Build+" "+got[0].URL != want {
			t.Errorf("%s: %v (error %v), want %q", device, got, err, want)
		}
	}
	if _, err := parseFeed([]byte("<h1>not found</h1>"), "Macmini9,1"); err == nil {
		t.Error("a page that is not the feed was accepted")
	}
	// A release of the feed's that is already listed is not listed twice.
	known := parseMacOS(macosText)
	current, _ := parseFeed(data, "Macmini9,1")
	if all := withCurrent(known, current); len(all) != len(known) {
		t.Errorf("%d releases with the feed's, %d without", len(all), len(known))
	}
}

func TestIOSFeed(t *testing.T) {
	data, err := os.ReadFile("testdata/ios-feed.xml") // Apple's iOS feed of 2026-11-25, two devices of it
	if err != nil {
		t.Fatal(err)
	}
	for device, want := range map[string]string{
		"iPhone11,2": "18.7.12 22H390 https://updates.cdn-apple.com/2026WinterFCS/6cd704b1-a653-4be2-a909-507c6058dcbb/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw",
		"iPhone15,2": "27.2.1 24B156 https://updates.cdn-apple.com/2026FallFCS/c8706739-7c62-4ce1-82dd-5cae7bb63fbe/iPhone15,2_27.2.1_24B156_Restore.ipsw",
	} {
		// The image is listed under each build it restores over, and comes back once.
		got, err := parseFeed(data, device)
		if err != nil || len(got) != 1 || got[0].Version+" "+got[0].Build+" "+got[0].URL != want {
			t.Errorf("%s: %v (error %v), want %q", device, got, err, want)
		}
		// The current release is already the last one built in.
		known := parseByDevice(iosText, device)
		if len(known) == 0 || known[len(known)-1].URL != got[0].URL || len(withCurrent(known, got)) != len(known) {
			t.Errorf("%s: the last of %d releases built in is not the feed's", device, len(known))
		}
	}
}

func TestIOSBuiltIn(t *testing.T) {
	offline := func() ([]Release, error) {
		t.Fatal("a release built in was looked up")
		return nil, nil
	}
	known := parseByDevice(iosText, "iPhone11,2")
	got, _, err := selectReleases(known, nil, "15.7,18.0", offline, offline)
	if err != nil || len(got) != 2 || got[0].Build != "19H12" || got[1].Build != "22A3354" || !strings.Contains(got[0].URL, "iPhone11,2") {
		t.Errorf("15.7,18.0 on iPhone11,2: %v (error %v)", got, err)
	}
	for _, r := range parseByDevice(iosText, "") {
		t.Errorf("a release for no device: %v", r)
	}
	for _, line := range strings.Split(strings.TrimSpace(iosText), "\n")[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) != 4 || !onApple(fields[2]) || !supportedIOS(fields[0]) {
			t.Errorf("ios.tsv: %q", line)
		}
	}
}

func TestTVOSBuiltIn(t *testing.T) {
	offline := func() ([]Release, error) {
		t.Fatal("a release built in was looked up")
		return nil, nil
	}
	known := parseByDevice(tvosText, "AppleTV5,3")
	got, _, err := selectReleases(known, nil, "14.0,18.2", offline, offline)
	if err != nil || len(got) != 2 || got[0].Build != "18J386" || got[1].Build != "22K155" || !strings.Contains(got[1].URL, "AppleTV5,3") {
		t.Errorf("14.0,18.2 on AppleTV5,3: %v (error %v)", got, err)
	}
	hp := parseByDevice(tvosText, "AudioAccessory5,1")
	got, _, err = selectReleases(hp, nil, "14.2,27.2.1", offline, offline)
	if err != nil || len(got) != 2 || got[0].Build != "18K60" || got[1].Build != "24K157" || !strings.Contains(got[1].URL, "AudioAccessory5,1") {
		t.Errorf("14.2,27.2.1 on AudioAccessory5,1: %v (error %v)", got, err)
	}
	ha := parseByDevice(tvosText, "HomeAccessory17,1")
	got, _, err = selectReleases(ha, nil, "27.2.1", offline, offline)
	if err != nil || len(got) != 1 || got[0].Build != "24V553" {
		t.Errorf("27.2.1 on HomeAccessory17,1: %v (error %v)", got, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(tvosText), "\n")[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) != 4 || !onApple(fields[2]) || !supportedIOS(fields[0]) {
			t.Errorf("tvos.tsv: %q", line)
		}
	}
}

func TestVisionOSBuiltIn(t *testing.T) {
	offline := func() ([]Release, error) {
		t.Fatal("a release built in was looked up")
		return nil, nil
	}
	known := parseByDevice(visionosText, "RealityDevice14,1")
	got, _, err := selectReleases(known, nil, "1.0.2,27.2.1", offline, offline)
	if err != nil || len(got) != 2 || got[0].Build != "21N323" || got[1].Build != "24N124" {
		t.Errorf("1.0.2,27.2.1 on RealityDevice14,1: %v (error %v)", got, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(visionosText), "\n")[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) != 4 || !onApple(fields[2]) {
			t.Errorf("visionos.tsv: %q", line)
		}
	}
	if (Release{Version: "1.0.2", OS: VisionOS}).Compressed() {
		t.Errorf("visionOS 1.0.2 reported as compressed")
	}
	if (Release{Version: "26.0", OS: WatchOS}).Compressed() {
		t.Errorf("watchOS 26.0 IPSW reported as compressed")
	}
	if !(Release{Version: "26.0", OS: WatchOS, URL: "https://updates.cdn-apple.com/x/com_apple_MobileAsset_SoftwareUpdate/foo.aea"}).Compressed() {
		t.Errorf("watchOS 26.0 OTA not reported as compressed")
	}
}

func TestWatchOSBuiltIn(t *testing.T) {
	offline := func() ([]Release, error) {
		t.Fatal("a release built in was looked up")
		return nil, nil
	}
	known := parseByDevice(watchosText, "Watch7,1")
	got, _, err := selectReleases(known, nil, "26.0", offline, offline)
	if err != nil || len(got) != 1 || got[0].Build != "23R352" || !strings.HasSuffix(got[0].URL, ".aea") {
		t.Errorf("26.0 on Watch7,1: %v (error %v)", got, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(watchosText), "\n")[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) != 4 || !onApple(fields[2]) {
			t.Errorf("watchos.tsv: %q", line)
		}
	}
}

func TestEmptyKnownFallsBackToIndex(t *testing.T) {
	indexed := []Release{
		{Version: "14.0", Build: "18A373", URL: "https://updates.cdn-apple.com/a/iPhone8,1_14.0.ipsw"},
		{Version: "14.8", Build: "18H17", URL: "https://updates.cdn-apple.com/b/iPhone8,1_14.8.ipsw"},
		{Version: "15.8.3", Build: "19H386", URL: "https://updates.cdn-apple.com/c/iPhone8,1_15.8.3.ipsw"},
	}
	current := func() ([]Release, error) { return indexed[2:], nil }
	index := func() ([]Release, error) { return indexed, nil }
	for selector, wantBuilds := range map[string][]string{
		"all":  {"18A373", "18H17", "19H386"},
		"14":   {"18A373", "18H17"},
		"14.*": {"18A373", "18H17"},
	} {
		got, _, err := selectReleases(nil, nil, selector, current, index)
		if err != nil {
			t.Fatalf("%q: %v", selector, err)
		}
		var builds []string
		for _, r := range got {
			builds = append(builds, r.Build)
		}
		if !slices.Equal(builds, wantBuilds) {
			t.Errorf("%q = %v, want %v", selector, builds, wantBuilds)
		}
	}
}

// With nothing built in and the index unreadable, a wildcard falls back to the feed's release, as
// a major version does, and says why.
func TestEmptyKnownIndexDown(t *testing.T) {
	cur := []Release{{Version: "15.8.3", Build: "19H386", URL: "https://updates.cdn-apple.com/c/iPhone8,1_15.8.3.ipsw"}}
	current := func() ([]Release, error) { return cur, nil }
	index := func() ([]Release, error) { return nil, errors.New("down") }
	for _, selector := range []string{"15", "15.*", "all"} {
		got, note, err := selectReleases(nil, nil, selector, current, index)
		if err != nil || len(got) != 1 || got[0].Build != "19H386" || note == nil {
			t.Errorf("%q: %v, note %v, error %v", selector, got, note, err)
		}
	}
}

// A beta is one of those built in for the device, or an error: nothing is fetched for it.
func TestBetaSelectionOffline(t *testing.T) {
	offline := func() ([]Release, error) {
		t.Fatal("beta selection attempted a network lookup")
		return nil, nil
	}
	got, _, err := selectReleases(nil, parseByDevice(macosBetasText, "Macmini9,1"), "26c5047E", offline, offline)
	if err != nil || len(got) != 1 || got[0].Build != "26C5047e" || !onApple(got[0].URL) {
		t.Fatalf("beta selection returned %v, %v", got, err)
	}
	if _, _, err := selectReleases(nil, parseByDevice(macosBetasText, "unsupported"), "26C5047e", offline, offline); err == nil {
		t.Fatal("accepted a beta for an unsupported device")
	}
}

func TestLocalIPSWAndRangeSelection(t *testing.T) {
	offline := func() ([]Release, error) {
		t.Fatal("unexpected network lookup")
		return nil, nil
	}
	local := filepath.Join(t.TempDir(), "test.ipsw")
	if err := os.WriteFile(local, []byte("zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(local)
	for _, sel := range []string{local, "file://" + local} {
		got, _, err := selectReleases(nil, nil, sel, offline, offline)
		if err != nil || len(got) != 1 || got[0].URL != abs || !got[0].Local() {
			t.Fatalf("selectReleases(%q) = %+v, %v", sel, got, err)
		}
	}

	known := parseMacOS(macosText)
	got, _, err := selectReleases(known, nil, "15.0..15.2", offline, offline)
	if err != nil {
		t.Fatalf("15.0..15.2: %v", err)
	}
	var builds []string
	for _, r := range got {
		builds = append(builds, r.Build)
	}
	if len(builds) < 3 || builds[0] != "24A335" || builds[len(builds)-1] != "24C101" {
		t.Fatalf("15.0..15.2 selected %v", builds)
	}

	// Build-ID range works offline too.
	got2, _, err := selectReleases(known, nil, "24a335..24c101", offline, offline)
	if err != nil || !slices.Equal(got, got2) {
		t.Fatalf("24a335..24c101 = %v (err %v), want %v", got2, err, got)
	}

	// Wildcard major version 15.* returns every macOS 15 release in macos.tsv.
	all15, _, err := selectReleases(known, nil, "15.*", func() ([]Release, error) { return nil, nil }, offline)
	if err != nil || len(all15) <= 2 || all15[0].Build != "24A335" || all15[len(all15)-1].Build != "24G90" {
		t.Fatalf("15.* selected %d releases (%v), err %v", len(all15), all15, err)
	}

	// Beta build range resolves offline.
	betas := parseByDevice(macosBetasText, "Macmini9,1")
	if len(betas) >= 3 {
		bgot, _, err := selectReleases(known, betas, betas[0].Build+".."+betas[2].Build, offline, offline)
		if err != nil || len(bgot) != 3 {
			t.Fatalf("beta range returned %d releases, err %v", len(bgot), err)
		}
	}
}

func TestLookupOffline(t *testing.T) {
	for _, c := range []struct{ device, selector, want string }{
		{"Macmini9,1", "15.6.1", "macOS 15.6.1 (24G90)"},
		{"iPhone11,2", "18.0", "iOS 18.0 (22A3354)"},
		{"AppleTV5,3", "18.2", "tvOS 18.2 (22K155)"},
		{"RealityDevice14,1", "1.0.2", "visionOS 1.0.2 (21N323)"},
		{"Watch7,1", "26.0", "watchOS 26.0 (23R352)"},
	} {
		lookup := Lookup{Device: c.device, Offline: true}
		got, note, err := lookup.Select(c.selector)
		if err != nil || note != nil || len(got) != 1 || got[0].Name() != c.want {
			t.Errorf("%s on %s: %v (note %v, error %v), want %s", c.selector, c.device, got, note, err, c.want)
		} else if !slices.Contains(withOS(builtIn(c.device), c.device), got[0]) {
			t.Errorf("%s is not among those known for %s", c.want, c.device)
		}
		if _, _, err := lookup.Select("latest"); !errors.Is(err, ErrSource) || !errors.Is(err, rangefs.ErrOfflineMiss) {
			t.Errorf("latest on %s: error %v, want the feed skipped", c.device, err)
		}
		list, note, err := lookup.List()
		if err != nil || note == nil || len(list) == 0 || list[0].OS != OSOf(c.device) {
			t.Errorf("the list for %s: %v (note %v, error %v)", c.device, list, note, err)
		}
	}
	if _, _, err := Select("iPhone7,2", "latest"); err == nil || errors.Is(err, ErrSource) {
		t.Errorf("latest on an iPhone that is not supported: error %v", err)
	}
}
