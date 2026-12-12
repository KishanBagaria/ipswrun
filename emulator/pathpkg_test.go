package emulator

import "testing"

func TestPathPackageCheck(t *testing.T) {
	// The extension list is installed by LaunchServices. An isolated
	// guest has no package names until that fsctl runs.
	exts := packageExtensions{Width: 7, Names: []byte("app\x00xxxBundle\x00x\x00xxxxx")}
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/", -1}, {"/A.app", 0}, {"/nonexistent/Test.APP/Contents", 1},
		{"///no///other//T.aPp///", 2}, {"/.hidden.app/X.app", 1},
		{"/./../X.tar.app/Y.bundle", 2}, {"/A.app.more", -1},
		{"/A.app/B.bundle", 0}, {"/foo.bundle", 0}, {"/.A.App", -1},
		{"/a.x", -1}, {"/ab.x", 0}, {"/ab", -1},
	} {
		if got := exts.component([]byte(tc.path)); got != tc.want {
			t.Errorf("%q: component %d, want %d", tc.path, got, tc.want)
		}
	}
	if got := (packageExtensions{}).component([]byte("/X.app")); got != -1 {
		t.Errorf("empty table: component %d", got)
	}
}

// The entitlement belongs to LaunchServices. Feed its fsctl to the guest
// kernel only and check that fcntl sees the last successfully copied table.
func TestPathPackageTable(t *testing.T) {
	p := newProcess(t)
	onMain(func() {
		p.system = func(path string) (SystemFile, error) {
			if path == "/" {
				return SystemFile{Dir: true, Inode: &Inode{Mode: 0755}}, nil
			}
			return SystemFile{}, nil
		}
		const (
			root  = dataAddr
			req   = dataAddr + 64
			table = dataAddr + 128
			path  = dataAddr + 256
		)
		p.write(root, str("/"))
		fd := p.result(t, "open", root, 0, 0)
		if fd < 0 {
			t.Errorf("open root: %d", fd)
			return
		}
		check := func(want int64) {
			t.Helper()
			x0, carry, stopped := p.trap(number(t, "fcntl"), uint64(fd), 52, path)
			if carry || stopped != "" || int64(x0) != want {
				t.Errorf("F_PATHPKG_CHECK = %d, carry %v, stop %q, want %d", int64(x0), carry, stopped, want)
			}
		}
		install := func(ptr uint64, count, width uint32, want int64) {
			t.Helper()
			p.write(req, append(le64(ptr), le32(count, width)...))
			if got := p.result(t, "fsctl", root, 0x80104102, req, 0); got != want {
				t.Errorf("FSIOC_SET_PACKAGE_EXTS(%#x, %d, %d) = %d, want %d", ptr, count, width, got, want)
			}
		}
		p.write(path, str("/a//X.APP/Y.bundle"))
		p.write(table, []byte("bundle\x00app\x00\x00\x00\x00"))
		const key = "<plist><dict><key>com.apple.private.kernel.set-package-extensions</key>"
		for _, value := range []string{"<false/>", "<string>true</string>"} {
			p.entitlements = key + value + "</dict></plist>"
			install(table, 2, 7, -ePERM)
			check(-1)
		}
		p.entitlements = key + "<true/></dict></plist>"
		install(table, 2, 7, 0)
		p.write(table+7, str("xyz"))
		check(1)
		install(1, 1, 7, -eFAULT)
		check(1)
		for _, dims := range [][2]uint32{{0, 1}, {1, 0}, {1025, 1}, {1, 256}} {
			install(table, dims[0], dims[1], -eINVAL)
			check(1)
		}
		install(table, 1, 7, 0)
		check(2)
	})
}
