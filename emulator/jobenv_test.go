package emulator

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/blacktop/go-plist"
)

// The folders confstr named on a Mac (macOS 27.2) for a user with a UUID of its own, for
// _nsurlsessiond, and for a user of the number 501 with the UUID made of it.
func TestUserFolder(t *testing.T) {
	for _, c := range []struct {
		uuid string
		uid  uint32
		want string
	}{
		{"E8D0C90E-068E-4C80-AC44-6815AE2AC56B", 501, "x3/8ck3h6js681b24d0_tw_p5dc0000gn"},
		{"FFFFEEEE-DDDD-CCCC-BBBB-AAAA000000F2", 242, "zz/zyxvpxvq6csfxvn_n00000y800007k"},
		{"FFFFEEEE-DDDD-CCCC-BBBB-AAAA000001F5", 501, "zz/zyxvpxvq6csfxvn_n00001ym0000gn"},
	} {
		if got, ok := userFolder(c.uuid, c.uid); !ok || got != c.want {
			t.Errorf("userFolder(%s, %d) = %q, %v; want %q", c.uuid, c.uid, got, ok, c.want)
		}
	}
	if _, ok := userFolder("not a uuid", 501); ok {
		t.Error("userFolder took a UUID that is not one")
	}
}

// A job is given the environment of the user it runs as, from the local directory's record of
// that user, and not the run's: a daemon of _nsurlsessiond's and an agent of demo's in a run whose
// own user is emu. A daemon of root's without a UserName has none of the user's variables.
func TestJobUserEnv(t *testing.T) {
	dir := t.TempDir()
	users := filepath.Join(dir, "db/dslocal/nodes/Default/users")
	if err := os.MkdirAll(users, 0o755); err != nil {
		t.Fatal(err)
	}
	record := func(name, uid, home, shell, uuid string) {
		data, err := plist.Marshal(map[string]any{"name": []string{name}, "uid": []string{uid}, "home": []string{home},
			"shell": []string{shell}, "generateduid": []string{uuid}, "jpegphoto": [][]byte{{1, 2}}}, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(users, name+".plist"), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	record("demo", "501", "/Users/demo", "/bin/zsh", "E8D0C90E-068E-4C80-AC44-6815AE2AC56B")
	record("_nsurlsessiond", "242", "/var/db/nsurlsessiond", "/usr/bin/false", "FFFFEEEE-DDDD-CCCC-BBBB-AAAA000000F2")
	record("nobody", "-2", "/var/empty", "/usr/bin/false", "FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	m := &Machine{user: macUser, mounts: []mounted{{guest: "/private/var", root: root}}}
	run := append(BaseEnv(GuestHome), "XPC_SERVICE_NAME=x")
	for _, c := range []struct {
		uid   uint32
		named bool
		want  []string
	}{
		{501, false, []string{"MallocNanoZone=0", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "XPC_SERVICE_NAME=x", "LOGNAME=demo", "USER=demo",
			"HOME=/Users/demo", "SHELL=/bin/zsh", "TMPDIR=/var/folders/x3/8ck3h6js681b24d0_tw_p5dc0000gn/T/"}},
		{242, true, []string{"MallocNanoZone=0", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "XPC_SERVICE_NAME=x", "LOGNAME=_nsurlsessiond",
			"USER=_nsurlsessiond", "HOME=/var/db/nsurlsessiond", "SHELL=/usr/bin/false", "TMPDIR=/var/folders/zz/zyxvpxvq6csfxvn_n00000y800007k/T/"}},
		{0xFFFFFFFE, true, []string{"MallocNanoZone=0", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "XPC_SERVICE_NAME=x", "LOGNAME=nobody",
			"USER=nobody", "HOME=/var/empty", "SHELL=/usr/bin/false", "TMPDIR=/var/folders/zz/zyxvpxvq6csfxvn_ngzzzzzvzzzzzy/T/"}},
		{0, false, []string{"MallocNanoZone=0", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "XPC_SERVICE_NAME=x"}},
	} {
		got, err := m.userEnv(run, c.uid, c.named, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("uid %d: got %q, want %q", c.uid, got, c.want)
		}
	}
	// What a job's own plist sets of them it keeps, the rest being the user's, as measured of an
	// agent and of a root daemon whose plists set HOME, TMPDIR and USER (macOS 27.2): the run's
	// own values, before the plist's in env, go.
	own := map[string]string{"HOME": "/tmp/myhome", "TMPDIR": "/tmp/mytmp/", "USER": "someone"}
	withOwn := append(slices.Clone(run), "HOME=/tmp/myhome", "TMPDIR=/tmp/mytmp/", "USER=someone")
	for _, c := range []struct {
		uid  uint32
		want []string
	}{
		{501, []string{"MallocNanoZone=0", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "XPC_SERVICE_NAME=x", "HOME=/tmp/myhome", "TMPDIR=/tmp/mytmp/",
			"USER=someone", "LOGNAME=demo", "SHELL=/bin/zsh"}},
		{0, []string{"MallocNanoZone=0", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "XPC_SERVICE_NAME=x", "HOME=/tmp/myhome", "TMPDIR=/tmp/mytmp/", "USER=someone"}},
	} {
		got, err := m.userEnv(withOwn, c.uid, false, own, false)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("uid %d with its own: got %q, want %q", c.uid, got, c.want)
		}
	}
	// A record changed is read again.
	record("demo", "501", "/Users/demo2", "/bin/zsh", "E8D0C90E-068E-4C80-AC44-6815AE2AC56B")
	future := time.Now().Add(time.Hour)
	os.Chtimes(filepath.Join(users, "demo.plist"), future, future)
	if a, ok, _ := m.accountOf(501); !ok || a.home != "/Users/demo2" {
		t.Errorf("a changed record: got %+v, %v", a, ok)
	}
	// A user not found then, whose record is then written in place, is found.
	if _, ok, _ := m.accountOf(77); ok {
		t.Fatal("found a user with no record")
	}
	stamp, _ := os.Stat(users)
	record("_later", "77", "/var/empty", "/usr/bin/false", "FFFFEEEE-DDDD-CCCC-BBBB-AAAA0000004D")
	os.Chtimes(users, stamp.ModTime(), stamp.ModTime())
	if a, ok, _ := m.accountOf(77); !ok || a.name != "_later" {
		t.Errorf("a record written after a miss: got %+v, %v", a, ok)
	}
	if got, _ := m.userEnv(run, 501, false, nil, true); !slices.Equal(got, run) {
		t.Errorf("an iPhone's job: got %q, want the run's %q", got, run)
	}
}
