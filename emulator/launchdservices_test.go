package emulator

import (
	"errors"
	"maps"
	"slices"
	"testing"
)

func TestLaunchServicePorts(t *testing.T) {
	data := []byte("# header\n\tsocks 1234/udp\n socks\t12345/tcp proxy alt#comment\r\n" +
		"proxy 54321/tcp other\nsocks 2/tcp\nlast 65535/tcp\n" +
		"bad\nno-proto 1\nnegative -1/tcp\noverflow 65536/tcp\nzero 0/tcp\nrange 1-3/tcp\n" +
		"udp 4/udp\nextra 5/tcp/extra\nfinal 00012/tcp")
	want := map[serviceKey]uint16{
		{"socks", "tcp"}: 12345, {"proxy", "tcp"}: 12345, {"alt", "tcp"}: 12345, {"other", "tcp"}: 54321, {"last", "tcp"}: 65535, {"final", "tcp"}: 12,
		{"socks", "udp"}: 1234, {"udp", "udp"}: 4,
	}
	if got := launchServicePorts(data); !maps.Equal(got, want) {
		t.Fatalf("service ports = %v, want %v", got, want)
	}
}

func TestLaunchServiceReader(t *testing.T) {
	const template = "/System/Library/Templates/Data/private/etc/services"
	const direct = "/private/etc/services"
	readErr := errors.New("image read failed")
	for _, tc := range []struct {
		name      string
		file      string
		err       error
		wantPaths []string
	}{
		{"template", template, nil, []string{template}},
		{"direct", direct, nil, []string{template, direct}},
		{"missing", "", nil, []string{template, direct}},
		{"error", template, readErr, []string{template}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var paths []string
			find := launchServiceReader(func(path string) ([]byte, bool, error) {
				paths = append(paths, path)
				if path != tc.file {
					return nil, false, nil
				}
				return []byte("sample 4567/tcp alias"), true, tc.err
			})
			if len(paths) != 0 {
				t.Fatal("loaded service database before first lookup")
			}
			for _, name := range []string{"sample", "alias", "http"} {
				port, ok, err := find(name, "tcp")
				found := tc.file != "" && tc.err == nil && name != "http"
				var want uint16
				if found {
					want = 4567
				}
				if port != want || ok != found || err != tc.err {
					t.Errorf("lookup(%q) = %d, %t, %v, want %d, %t, %v", name, port, ok, err, want, found, tc.err)
				}
			}
			if !slices.Equal(paths, tc.wantPaths) {
				t.Errorf("read paths = %q, want %q", paths, tc.wantPaths)
			}
		})
	}
}
