package emulator

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	pathpkg "path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KishanBagaria/ipswrun/apfsdisk"
	"github.com/KishanBagaria/ipswrun/dyldcache"
	"github.com/KishanBagaria/ipswrun/rangefs"
	"github.com/blacktop/go-plist"
)

// CacheName is the file name of the arm64e dyld shared cache; subcaches add a suffix.
const CacheName = "dyld_shared_cache_arm64e"

// cacheNames are the shared cache file names tried in each directory, arm64e first.
var cacheNames = []string{CacheName, "dyld_shared_cache_arm64"}

// cacheLocations are where a restore image may keep its dyld shared cache, in the order they are
// looked in: macOS 13 and later and iOS 16 and later have it in the SystemOS cryptex, earlier
// releases on the system volume. macOS keeps it in /System/Library/dyld, iOS in the directory
// macOS used before 11.
var cacheLocations = []struct{ volume, dir string }{
	{rangefs.SystemOS, "/System/Library/dyld"}, {rangefs.SystemOS, "/System/Library/Caches/com.apple.dyld"},
	{rangefs.FileSystem, "/System/Library/dyld"}, {rangefs.FileSystem, "/System/Library/Caches/com.apple.dyld"},
}

// BaseEnv sets the guest's home and temporary directory. Leave preference
// routing to CoreFoundation and the release's cfprefsd.
func BaseEnv(home string) []string {
	env := []string{"MallocNanoZone=0", "HOME=" + home, "TMPDIR=" + home + "/tmp/"}
	if home == GuestHome {
		// getconf PATH on macOS. A command started from a shell inherits
		// a search path even when invoked by its absolute name.
		env = append(env, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "SHELL="+macUser.shell)
	}
	return env
}

func guestEnv(home string, changes []string) []string {
	env := BaseEnv(home)
	for _, change := range changes {
		name, _, set := strings.Cut(change, "=")
		env = slices.DeleteFunc(env, func(e string) bool { return strings.HasPrefix(e, name+"=") })
		if set {
			env = append(env, change)
		}
	}
	return env
}

// ClosedSystem is what a guest may read from the build's system volume when narrowed with --system minimal:
// the feature flags, the system version, ICU's data (locales, calendars, time zones), the
// Objective-C runtime's block trampolines, which are not in the shared cache, and the sandbox
// profiles, which a daemon that cannot read its own gives up over, and the programs, which a
// guest that starts one looks for first.
var ClosedSystem = []string{"/System/Library/FeatureFlags/", "/System/Library/CoreServices/SystemVersion.plist", "/usr/share/icu/",
	"/usr/lib/libobjc-trampolines.dylib", "/System/Library/Sandbox/Profiles/", "/usr/share/sandbox/",
	"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/"}

// SystemPrefix starts the name of an executable that is taken from the build's system volume
// and not from the host: system:/usr/libexec/dirhelper.
const SystemPrefix = "system:"

// Run describes one guest execution against a build.
type Run struct {
	Backend    Backend  // CPU backend (default BackendAuto: Hypervisor.framework / KVM when available, else Unicorn)
	CPUs       int      // number of virtual CPUs (0 or 1 = single core; >1 = parallel vCPUs on Hypervisor/KVM)
	Unicorn    string   // path of the verified libunicorn (see EnsureUnicorn), used when Backend resolves to BackendUnicorn
	Home       string   // host directory behind the guest's home (see HomeOf); a temporary one if empty
	Mounts     []Mount  // more host directories the guests may change (see CheckMounts)
	Data       string   // host directory that is the machine's data volume (see data.go); a new one for the run if empty
	NoData     bool     // the machine has no data volume, which no device is without: what needs one may wait for good
	DataBase   string   // optional read-only base data volume layered beneath Data as a copy-on-write overlay
	Services   []string // the Mach services the guest provides: the names it may check in with launchd
	Executable string   // host path of the guest Mach-O (arm64, linked against the cache), or with SystemPrefix its path in the build
	Dir        string   // initial working directory of the main guest (default /)
	Args       []string // guest arguments after argv[0]
	Root       bool     // the guest runs as root, as one started with sudo does
	// Daemons are more guests, started beside it to provide services: as root, as a daemon of
	// launchd's is, or as the guest's user, as an agent. Their environment is the guest's.
	Daemons     []Guest
	Drivers     []Driver      // the kernel's services, which guests reach through IOKit: none unless given
	Hooks       []Hook        // libraries dyld loads into programs of a name (see Hook)
	Env         []string      // for every guest: KEY=VALUE is added to BaseEnv, and KEY alone is taken out of it
	System      []string      // system-volume files and directory prefixes (ending in "/") the guest may read; all of it if empty
	Timeout     time.Duration // of the guests' time, for the whole run; none if zero, and the context's alone
	Trace       bool          // print every system call to stderr
	TraceFilter TraceConfig   // optional scoped or ring-buffered tracing (see trace.go)
	// OnDemand are the Mach services, by name or by pattern (as path.Match has them: "*" is
	// every one), that start the build's daemon or agent on the first message,
	// from its launchd plist. Those of alwaysOnDemand, and on macOS of macOnDemand and
	// macIdentityOnDemand, are started so without being named, and those of macIdentityAtLoad as
	// launchd loads them.
	OnDemand []string
	Survey   bool // answer calls nothing implements with an error instead of stopping (see Config.Survey)
	Network  bool // let the guests connect beyond the machine (see Config.Network)
	// Identity gives the device an identity of its own (see Identity), made up and kept in the
	// data volume's directory, which it needs.
	Identity bool
	// Disk is a raw disk image (its sectors, with no header) to be the machine's disk: a virtual
	// Mac's virtio block device, which Apple's own drivers read its partitions and its APFS
	// containers and volumes from, into the I/O Registry. The guests' files are not on it (see
	// Data); what the drivers write to it is written to the image.
	Disk string
	// RestoreDisk presents the build's system disk to the virtual Mac's
	// storage drivers read-only. It occupies the same slot as Disk.
	RestoreDisk bool
	// Input is what is done at the machine's keyboard and trackpad, and when (see ParseInput),
	// for a device that has them: a virtual Mac's.
	Input []InputEvent
	// Live, if not empty, is an address of this computer's own (127.0.0.1 and a port) at which
	// the run serves a page that shows the machine's display as it runs and takes what is done
	// at the page's keyboard and pointer (see live.go).
	Live string
	// Window gives the machine's display a window of the host's own, which shows each frame as
	// it is ready and whose keyboard and pointer are the machine's (a VirtualMac2,1's, on a Mac
	// with Apple silicon). The program's first thread is to be AppKit's: see WindowLoop.
	Window bool
	// Stdout and Stderr, if not nil, are given the guest's output as it writes it (see Config).
	Stdout, Stderr io.Writer
	// Stdin is the guest's standard input, as os/exec has it: nothing to read if nil, a *os.File
	// (os.Stdin, to share the program's own) as it is, and any other reader through a pipe. A pipe
	// or terminal is one machine's at a time: of two that wait for it, one would take what the
	// other was told of. A reader is read ahead of the guest, its error is the run's, and a Read
	// of it that does not return is left behind when the machine is closed: closing it is the
	// caller's part.
	Stdin      io.Reader
	Notes      io.Writer      // told about a cache location that could not be read, unless the release has none there; os.Stderr if nil
	Terminal   *HostTerminal  // attaches the main guest's controlling terminal to the host terminal (see hosttty.go)
	SkipSettle bool           // exit as soon as Main exits without sending SIGTERM to background daemons (safe for ephemeral runs)
	FastClock  bool           // warp virtual clock to next timer deadline whenever all threads are idle
	Stop       StopConditions // early event-driven stop conditions (see stopcond.go)
}

var leadingDigits = regexp.MustCompile(`^\d+`)

// inCacheDir says whether path is one of dirs or below one, other than / itself: whether it, or
// a symbolic link on its way, could lead into one.
func inCacheDir(dirs map[string]bool, path string) bool {
	for d := path; d != "/" && d != "."; d = pathpkg.Dir(d) {
		if dirs[d] {
			return true
		}
	}
	return false
}

// graft is a cryptex a Mac grafts on its Preboot volume, from a disk image of its own in the
// restore image: where it is, the system volume's link to it, and the image's volume.
type graft struct{ at, link, volume string }

var grafts = [...]graft{{cryptex, cryptexLink, rangefs.SystemOS}, {appCryptex, appCryptexLink, rangefs.AppOS}}

// grafted is a path with the system volume's link to a graft on the way followed.
// limit(diverge): /System/Cryptexes/OS and App are seen as the grafts' directories themselves, where a Mac has symbolic links to them.
// limit(diverge): an iPhone's cryptexes are at /System/Volumes/Preboot/Cryptexes as a Mac's are, where its system volume's links to them lead to /private/preboot/Cryptexes.
func grafted(path string) string {
	for _, g := range grafts {
		if under(path, g.link) {
			return g.at + path[len(g.link):]
		}
	}
	return path
}

// imagePath is the restore image's volume a canonical guest path of the system is on, and the
// path there: a cryptex's from its graft's root, and the system volume's.
func imagePath(path string) (vol, rel string) {
	for _, g := range grafts {
		if under(path, g.at) {
			return g.volume, "/" + strings.TrimPrefix(path[len(g.at):], "/")
		}
	}
	return rangefs.FileSystem, path
}

// inodeOf is what the volume's record of an entry says of its owner and permissions.
func inodeOf(e rangefs.Entry) *Inode {
	return &Inode{ObjectID: e.ObjectID, Links: e.Links, Cryptex: e.Volume == rangefs.SystemOS || e.Volume == rangefs.AppOS, App: e.Volume == rangefs.AppOS, Mode: uint16(e.Mode), UID: e.UID, GID: e.GID, Flags: e.Flags, Times: e.Times}
}

// realDirectory is the path of a directory of the system volume, or of a cryptex grafted on
// Preboot, with every symbolic link on the way to it followed; empty if there is no such directory.
// A path into a graft, or through the system volume's link to one, is walked from the graft's
// root, which is the cryptex's and not on the system volume, and only on a release that has it.
func realDirectory(image *rangefs.Image, path string) (string, error) {
	var real string
	var parts []string
	from := func(path string) error {
		real, parts = "", strings.Split(strings.TrimPrefix(path, "/"), "/")
		for _, g := range grafts {
			if path = grafted(path); under(path, g.at) {
				if _, err := image.Stat(g.volume, "/"); err != nil {
					return err
				}
				real, parts = g.at, strings.Split(strings.TrimPrefix(path[len(g.at):], "/"), "/")
				if parts[0] == "" {
					parts = nil
				}
			}
		}
		return nil
	}
	err := from(path)
	for links := 0; err == nil && len(parts) > 0; {
		next := real + "/" + parts[0]
		if grafted(next) != next || slices.ContainsFunc(grafts[:], func(g graft) bool { return next == g.at }) {
			err = from(pathpkg.Join(append([]string{next}, parts[1:]...)...))
			continue
		}
		var entry rangefs.Entry
		if entry, err = image.Stat(imagePath(next)); err != nil {
			break
		}
		switch entry.Kind {
		case rangefs.Directory:
			real, parts = next, parts[1:]
		case rangefs.Symlink:
			if links++; links > 16 {
				return "", nil
			}
			target := entry.Target
			if !strings.HasPrefix(target, "/") {
				target = real + "/" + target
			}
			err = from(pathpkg.Join(append([]string{pathpkg.Clean(target)}, parts[1:]...)...))
		default:
			return "", nil
		}
	}
	if errors.Is(err, rangefs.ErrNoCryptex) {
		return "", nil
	}
	return real, err
}

// visibleEntries lists a directory of the volume with only the entries visible says may be seen.
func visibleEntries(image *rangefs.Image, vol, dir string, visible func(string) bool) func() ([]string, error) {
	return sync.OnceValues(func() ([]string, error) { // the image does not change
		entries, err := image.ReadDir(vol, dir)
		if err != nil {
			return nil, err
		}
		var shown []string
		for _, name := range entries {
			if visible(pathpkg.Join(dir, name)) {
				shown = append(shown, name)
			}
		}
		return shown, nil
	})
}

// RunBuild starts the guest, and the daemons beside it, inside the userland of the build in image
// and runs them until the guest exits. The build may be of macOS or of iOS: which one is the
// returned cache's Platform. The machine is returned even when the run fails, for its
// diagnostics; the caller closes it.
type preparedBuild struct {
	overrides    *launchOverrides
	cache        *dyldcache.Cache
	guestDir     string
	dyld         []byte
	env          []string
	system       func(path string) (SystemFile, error)
	program      func(path string) ([]byte, bool, error)
	restart      func(service string, system bool) (*Guest, error)
	launch       func(service string, system bool) (*Guest, error)
	agent        func(label string) (*Guest, bool, error)
	appService   func(images []string, service string) (*Guest, error)
	extension    func(path string, service *xpcDictionary) (*Guest, string, error)
	submitted    func(plist *xpcDictionary) (*Guest, string, error)
	socketJobs   func() ([]SocketJob, error)
	portLookup   func(string, string) (uint16, bool, error)
	matchJobs    func() ([]MatchJob, error)
	allAtLoad    func() ([]LoadedJob, error)
	atLoad       func() ([]LoadedJob, error)
	identityLoad func() ([]LoadedJob, error) // those of atLoad started because the machine has an identity
	pathJobs     func() ([]PathJob, error)
	hostPort     func(uint32) (string, error)
	serviceOwner func(string) (ServiceOwner, error)
	jobsByLabel  jobLookup
	passwd       func(master bool) ([]byte, error)
	osInfo       map[string]string
	logsIn       bool
	readSystem   func(g Guest, cache map[string][]byte) (Guest, error)
}

func prepareBuild(image *rangefs.Image, run Run) (*preparedBuild, error) {
	return prepareBuildWithSnapshot(image, run, nil)
}

// On restore the saved mounts determine whether there is a data volume.
// Data only names an optional writable upper and DataBase is ignored.
func (run *Run) hasDataVolume(snap *Snapshot) bool {
	if snap == nil {
		return run.Data != "" || run.DataBase != ""
	}
	return slices.ContainsFunc(snap.state.Mounts, func(sm snapMount) bool { return !sm.HasHome && sm.Data })
}

// A restored snapshot has the identity it was saved with, asked for again or not (Instantiate),
// and one is made for it when it has none and the run asks (warmup).
func (run *Run) hasIdentity(snap *Snapshot) bool {
	return run.Identity || snap != nil && snap.state.Identity != nil
}

func prepareBuildWithSnapshot(image *rangefs.Image, run Run, snap *Snapshot) (*preparedBuild, error) {
	if run.Home != "" {
		if err := os.MkdirAll(filepath.Join(run.Home, "tmp"), 0o777); err != nil { // BaseEnv's TMPDIR
			return nil, err
		}
	}
	allowed := run.System
	if len(allowed) == 0 {
		allowed = []string{"/"} // all of it, as a Mac's and an iPhone's is to what runs on it
	}
	notes := run.Notes
	if notes == nil {
		notes = os.Stderr
	}
	var main *rangefs.File
	var volume, dir, guestDir, cacheName string
	var skipped []error
	if snap != nil && snap.state.CacheDir != "" {
		snapVol, snapDir := rangefs.FileSystem, snap.state.CacheDir
		if inCryptex, ok := strings.CutPrefix(snap.state.CacheDir, cryptex+"/"); ok {
			snapVol, snapDir = rangefs.SystemOS, "/"+inCryptex
		}
		snapName := snap.state.CacheName
		if snapName == "" {
			snapName = CacheName
		}
		if f, err := image.Open(snapVol, snapDir+"/"+snapName); err == nil && f != nil {
			main, volume, dir, guestDir, cacheName = f, snapVol, snapDir, snap.state.CacheDir, snapName
		}
	}
	if main == nil {
		for _, candidate := range cacheLocations {
			for _, name := range cacheNames {
				f, err := image.Open(candidate.volume, candidate.dir+"/"+name)
				if err != nil {
					// A release from before the cryptex has nothing to say about lacking one, and one
					// volume's failure is said once, not for each directory looked in there.
					if !errors.Is(err, rangefs.ErrNoCryptex) && !slices.ContainsFunc(skipped, func(e error) bool { return e.Error() == err.Error() }) {
						fmt.Fprintf(notes, "note: %v\n", err)
					}
					skipped = append(skipped, err)
					break
				}
				if f != nil {
					main, volume, dir, guestDir, cacheName = f, candidate.volume, candidate.dir, candidate.dir, name
					if volume == rangefs.SystemOS {
						guestDir = cryptex + dir
					}
					break
				}
			}
			if main != nil {
				break
			}
		}
	}
	if main == nil {
		return nil, &StopError{Message: "no arm64 or arm64e dyld shared cache readable by range in this restore image", Kind: StopNoCache,
			Cause: errors.Join(skipped...)}
	}
	cache, err := dyldcache.Open(func(suffix string) (dyldcache.File, error) {
		if suffix == "" {
			return main, nil
		}
		f, err := image.Open(volume, dir+"/"+cacheName+suffix)
		if err == nil && f == nil {
			err = fmt.Errorf("%s:%s/%s%s is missing", volume, dir, cacheName, suffix)
		}
		if err != nil {
			return nil, err
		}
		return f, nil
	})
	if err != nil {
		return nil, err
	}
	var dyld []byte
	if snap != nil && len(snap.state.Dyld) > 0 {
		dyld = snap.state.Dyld
	} else {
		dyldFile, err := image.Open(rangefs.FileSystem, guestDyld)
		if err == nil && dyldFile == nil {
			err = errors.New("fs:/usr/lib/dyld is missing")
		}
		if err != nil {
			return nil, err
		}
		dyld, err = dyldFile.ReadAll()
		if err != nil {
			return nil, err
		}
	}

	isAllowed := func(path string) bool {
		for _, prefix := range allowed {
			if path == "/" || strings.HasPrefix(path, prefix) || path+"/" == prefix || strings.HasPrefix(prefix, path+"/") {
				return true
			}
		}
		return false
	}
	// cacheDirs are the directories on the way to the shared cache's images, by their install
	// names, without symbolic links.
	cacheDirs := sync.OnceValues(func() (map[string]bool, error) {
		paths, err := cache.ImagePaths()
		if err != nil {
			return nil, err
		}
		dirs := map[string]bool{}
		for _, p := range paths {
			for d := pathpkg.Dir(p); d != "/" && d != "." && !dirs[d]; d = pathpkg.Dir(d) {
				dirs[d] = true
			}
		}
		return dirs, nil
	})
	reals := map[string]string{} // realDirectory, once for each path: walks share their directories
	realDir := func(path string) (string, error) {
		if real, ok := reals[path]; ok {
			return real, nil
		}
		real, err := realDirectory(image, path)
		if err == nil {
			reals[path] = real
		}
		return real, err
	}
	known := map[string]SystemFile{}
	var system func(path string) (SystemFile, error)
	system = func(path string) (SystemFile, error) {
		if f, ok := known[path]; ok {
			return f, nil
		}
		// What a cryptex has is under its graft, as dyld looks for the SystemOS cryptex's there
		// when it is not on the system volume (libobjc-trampolines.dylib from iOS 16), and a Mac
		// has Safari in the App cryptex's. The same paths of them are allowed as of the system
		// volume.
		vol, rel := imagePath(path)
		if !isAllowed(rel) && !(vol == rangefs.FileSystem && rel == guestDyld) {
			// A sealed system volume has the directories on the way to every image of the shared
			// cache, although the images' code is only in the cache, and dyld looks at them: it
			// finds a framework by its directory, and dlopen walks the path it is given, through
			// symbolic links (a framework inside another is reached through Frameworks, for
			// Versions/Current/Frameworks). Those directories are there, as the volume has them,
			// listing only what is allowed or leads to the cache; nothing else is.
			if vol != rangefs.FileSystem {
				return SystemFile{}, nil
			}
			dirs, err := cacheDirs()
			if err != nil {
				return SystemFile{}, err
			}
			real := ""
			if inCacheDir(dirs, path) {
				if real, err = realDir(path); err != nil {
					return SystemFile{}, err
				}
			}
			var f SystemFile
			if dirs[real] {
				f = SystemFile{Dir: true, ReadDir: visibleEntries(image, vol, real, func(p string) bool { return dirs[p] || isAllowed(p) })}
				if at, err := image.Stat(vol, real); err != nil {
					return SystemFile{}, err
				} else if at.Kind == rangefs.Directory {
					f.Inode = inodeOf(at)
				}
				if real != path {
					// Its last part may be a link itself, which those who walk the path see.
					parent, err := realDir(pathpkg.Dir(path))
					if err != nil {
						return SystemFile{}, err
					}
					entry, err := image.Stat(vol, pathpkg.Join(parent, pathpkg.Base(path)))
					if err != nil {
						return SystemFile{}, err
					}
					f.Real = real
					if entry.Kind == rangefs.Symlink {
						f.Link, f.LinkInode = entry.Target, inodeOf(entry)
					}
				}
			}
			known[path] = f
			return f, nil
		}
		entry, err := image.Stat(vol, rel)
		if errors.Is(err, rangefs.ErrNoCryptex) { // a release with no cryptex has nothing there
			known[path] = SystemFile{}
			return SystemFile{}, nil
		}
		if err != nil {
			return SystemFile{}, err
		}
		var f SystemFile
		switch entry.Kind {
		case rangefs.Directory:
			f = SystemFile{Dir: true, ReadDir: visibleEntries(image, vol, rel, isAllowed), Inode: inodeOf(entry)}
		case rangefs.Regular:
			f = SystemFile{File: entry.File, Inode: inodeOf(entry)}
		case rangefs.Symlink:
			// A link to a file, as /usr/bin/tar is to bsdtar: what it leads to, if a guest may
			// read that too, and the link's own text for those who ask what it is.
			to := entry.Target
			if !strings.HasPrefix(to, "/") {
				to = pathpkg.Join(pathpkg.Dir(path), to)
			}
			to = pathpkg.Clean(to)
			to = grafted(to)           // into a cryptex (/Applications/Safari.app)
			known[path] = SystemFile{} // a link that leads back to itself leads nowhere
			if f, err = system(to); err != nil {
				return SystemFile{}, err
			}
			f.Link, f.LinkInode = entry.Target, inodeOf(entry)
			if !f.Dir && f.File == nil {
				f = SystemFile{Link: f.Link, LinkInode: f.LinkInode, Leads: to} // off the volume: to the data volume, or nowhere
			}
			if (f.Dir || f.File != nil) && f.Real == "" {
				f.Real = to
			}
		default:
			// Nothing by that path as it is written: a directory on the way to it may be a link
			// (a framework inside another is under Frameworks, which is one to
			// Versions/Current/Frameworks), and it is then what is there by the path without them.
			if parent := pathpkg.Dir(path); parent != "/" {
				real, err := realDir(parent)
				if err != nil {
					return SystemFile{}, err
				}
				if real == "" {
					// Or a link on the way leads off the volume, and so does the path.
					up, err := system(parent)
					if err != nil {
						return SystemFile{}, err
					}
					if up.Leads != "" {
						f = SystemFile{Leads: pathpkg.Join(up.Leads, pathpkg.Base(path))}
					}
				}
				if real != "" && real != parent {
					through := pathpkg.Join(real, pathpkg.Base(path))
					known[path] = SystemFile{}
					if f, err = system(through); err != nil {
						return SystemFile{}, err
					}
					if (f.Dir || f.File != nil) && f.Real == "" {
						f.Real = through
					}
				}
			}
		}
		known[path] = f
		return f, nil
	}

	var openProgram programOpener = func(path string) (dyldcache.File, bool, error) {
		// The directories on the way may be links too, as a framework's are: a daemon's program
		// is named through them (coreservicesd's is a link into CarbonCore's framework).
		// A cryptex that cannot be read is an error, not a program that is not there.
		through := func(path string) (string, error) {
			real, err := realDirectory(image, pathpkg.Dir(path))
			if err != nil || real == "" {
				return path, err
			}
			return real + "/" + pathpkg.Base(path), nil
		}
		var entry rangefs.Entry
		path, err := through(path)
		if err == nil {
			entry, err = image.Stat(imagePath(path))
		}
		for links := 0; err == nil && entry.Kind == rangefs.Symlink && links < 16; links++ {
			if strings.HasPrefix(entry.Target, "/") {
				path = entry.Target
			} else {
				path = pathpkg.Join(pathpkg.Dir(path), entry.Target)
			}
			if path, err = through(path); err == nil {
				entry, err = image.Stat(imagePath(path))
			}
		}
		switch {
		case errors.Is(err, rangefs.ErrNoCryptex): // a release with no such cryptex has nothing there
			return nil, false, nil
		case err != nil:
			return nil, false, err
		case entry.Kind == rangefs.Directory:
			return nil, true, nil
		case entry.Kind != rangefs.Regular || entry.File == nil:
			return nil, false, nil
		}
		return entry.File, false, nil
	}

	env := guestEnv(HomeOf(cache.Platform), run.Env)
	logsIn := LogsIn(image.Device(), cache.Platform)
	// Restore launchd's boot state before rebuilding any of its indexes.
	overrides := &launchOverrides{}
	if snap != nil {
		*overrides = snap.state.Overrides
	}
	find, hostPort, serviceOwner, socketed, loaded, pathed, application, jobsByLabel, agentOf, extensionOf, submittedOf, matched := launcher(image, openProgram, env, cache.Platform.Embedded(), overrides)
	// A startup pattern can select a job by label even when it has no Mach service.
	// withIdentity is whether the jobs whose own start asks the kernel for the chip's identity or
	// for a device are started without being named.
	withIdentity := !cache.Platform.Embedded() && run.hasIdentity(snap) && devicesModelled(image.Device())
	provided := slices.Clone(run.Services)
	for _, d := range run.Daemons {
		provided = append(provided, d.Services...)
	}
	var identityNamed, bootWaited []string
	if withIdentity {
		identityNamed, bootWaited = macIdentityAtLoad, macIdentityBootWaited
	}
	atLoad := atBoot(startedAtLoad(loaded, append(slices.Clone(run.OnDemand), identityNamed...), provided), bootWaited)
	identityAtLoad := atBoot(startedAtLoad(loaded, identityNamed, provided), bootWaited)
	// The jobs launchd keeps alive by paths are those a pattern names, by their label or by a
	// service of theirs. A path of a user's agent that begins with a tilde is in the user's
	// home: as measured of a Mac's launchd (macOS 27.2).
	pathJobs := func() ([]PathJob, error) {
		if len(run.OnDemand) == 0 {
			return nil, nil
		}
		all, err := pathed()
		var named []PathJob
		for _, job := range all {
			if !slices.ContainsFunc(append([]string{job.Label}, job.services...), func(name string) bool {
				return matchesAny(run.OnDemand, name)
			}) {
				continue
			}
			job.expandPaths(HomeOf(cache.Platform))
			named = append(named, job.PathJob)
		}
		return named, err
	}
	selected := slices.Clone(run.OnDemand)
	if !cache.Platform.Embedded() {
		selected = append(selected, macOnDemand...)
		if withIdentity {
			selected = append(selected, macIdentityOnDemand...)
		}
	}
	patterns := append(slices.Clone(selected), alwaysOnDemand...)
	// The daemons launchd listens at sockets for are those the run or a Mac's own names by their
	// label. With none named the build's jobs are not read for them: those of iOS 15 have
	// variants that were not measured.
	socketJobs := func() ([]SocketJob, error) {
		if len(selected) == 0 {
			return nil, nil
		}
		all, err := socketed()
		var jobs []SocketJob
		for _, job := range all {
			if matchesAny(selected, job.Label) {
				jobs = append(jobs, job)
			}
		}
		return jobs, err
	}
	// Select launch event jobs by label, independently of Mach service lookup.
	matchJobs := func() ([]MatchJob, error) {
		if len(run.OnDemand) == 0 {
			return nil, nil
		}
		all, err := matched()
		var named []MatchJob
		for _, job := range all {
			if matchesAny(run.OnDemand, job.Label) {
				named = append(named, job)
			}
		}
		return named, err
	}
	// logd and its helper keep their trace stores under /private/var.
	// The default temporary data volume works too.
	if run.hasDataVolume(snap) {
		patterns = append(patterns, "com.apple.logd*")
	}
	if logsIn {
		patterns = append(patterns, loginServices...)
	}
	// The agent the login window has launchd start by its label is one a pattern names, by the
	// label or by a service of its.
	agent := func(label string) (*Guest, bool, error) {
		g, err := agentOf(label)
		if g == nil || err != nil {
			return nil, false, err
		}
		if !slices.ContainsFunc(append([]string{label}, g.Services...), func(name string) bool {
			return matchesAny(patterns, name)
		}) {
			return nil, true, nil
		}
		return g, true, nil
	}
	launch := func(service string, system bool) (*Guest, error) {
		for _, pattern := range patterns {
			if ok, _ := pathpkg.Match(pattern, service); ok {
				return find(service, system)
			}
		}
		return nil, nil
	}

	var osInfo map[string]string
	if snap != nil && len(snap.state.OS) > 0 {
		osInfo = maps.Clone(snap.state.OS)
	} else {
		build := image.Build()
		osInfo = map[string]string{"build": build, "version": image.Version(), "release": leadingDigits.FindString(build) + ".0.0", "model": image.Device(), "board": image.Board()}
		if sv, err := loadSystemVersionSysctls(func(path string) ([]byte, bool, error) {
			f, err := image.Open(rangefs.FileSystem, path)
			if err != nil || f == nil {
				return nil, false, err
			}
			data, err := f.ReadAll()
			return data, err == nil, err
		}, cache.Platform.Embedded()); err != nil {
			return nil, err
		} else {
			maps.Copy(osInfo, sv)
		}
	}
	readFile := func(path string) ([]byte, bool, error) {
		f, err := image.Open(rangefs.FileSystem, path)
		if err != nil || f == nil {
			return nil, false, err
		}
		data, err := f.ReadAll()
		return data, err == nil, err
	}
	return &preparedBuild{
		overrides:    overrides,
		cache:        cache,
		guestDir:     guestDir,
		dyld:         dyld,
		env:          env,
		system:       system,
		program:      openProgram.read,
		launch:       launch,
		restart:      find,
		agent:        agent,
		appService:   application,
		extension:    extensionOf,
		submitted:    submittedOf,
		socketJobs:   socketJobs,
		portLookup:   launchServiceReader(readFile),
		matchJobs:    matchJobs,
		allAtLoad:    loaded,
		atLoad:       atLoad,
		identityLoad: identityAtLoad,
		pathJobs:     pathJobs,
		hostPort:     hostPort,
		serviceOwner: serviceOwner,
		jobsByLabel:  jobsByLabel,
		passwd:       passwdTemplateReader(readFile),
		osInfo:       osInfo,
		logsIn:       logsIn,
		readSystem: func(g Guest, read map[string][]byte) (Guest, error) {
			if path, ok := strings.CutPrefix(g.Executable, SystemPrefix); ok {
				if read[path] == nil {
					f, err := image.Open(imagePath(grafted(path))) // a cryptex's by its graft or the link to it
					if err == nil && f == nil {
						err = fmt.Errorf("the system volume has no file %s", path)
					}
					if err == nil {
						read[path], err = f.ReadAll()
					}
					if err != nil {
						return g, fmt.Errorf("%s: %w", g.Executable, err)
					}
				}
				g.Image, g.Executable = read[path], path
			}
			return g, nil
		},
	}, nil
}

func (pb *preparedBuild) prepareMounts(image *rangefs.Image, run Run) ([]Mount, string, error) {
	mounts := run.Mounts
	var ownedOverlayDir string
	dataHost := run.Data
	if dataHost == "" && run.DataBase != "" {
		dir, err := os.MkdirTemp("", "ipswrun-overlay-*")
		if err != nil {
			return nil, "", err
		}
		dataHost, ownedOverlayDir = dir, dir
	}
	if dataHost != "" {
		volume, err := dataVolumeWithBase(image, dataHost, run.DataBase, pb.cache.Platform.Embedded())
		// The SystemOS graft lives on Preboot. Keep its writable siblings
		// separate from both the immutable image and Data's firmlinks.
		if err == nil && !pb.cache.Platform.Embedded() && under(pb.guestDir, cryptex) &&
			!slices.ContainsFunc(mounts, func(m Mount) bool { return under(preboot, canonical(m.Guest)) }) {
			var mt Mount
			mt, err = prebootMount(dataHost, run.DataBase)
			volume = append(volume, mt)
		}
		if err != nil {
			if ownedOverlayDir != "" {
				_ = os.RemoveAll(ownedOverlayDir)
			}
			return nil, "", err
		}
		mounts = append(slices.Clone(mounts), volume...)
	}
	return mounts, ownedOverlayDir, nil
}

func resolveRunIdentity(run Run, device, ownedOverlayDir string) (*Identity, error) {
	if !run.Identity {
		return nil, nil
	}
	dataDir := run.Data
	if dataDir == "" {
		dataDir = ownedOverlayDir
	}
	if dataDir == "" {
		return nil, fmt.Errorf("an identity is kept with the data volume, and there is none")
	}
	// An identity kept in a copy-on-write base and not yet in the upper is copied up, as the
	// guest's own writes to it are: what is kept with it later goes to the upper, and the base
	// is not changed.
	if run.DataBase != "" {
		if _, err := os.Stat(filepath.Join(dataDir, identityFile)); errors.Is(err, os.ErrNotExist) {
			if text, err := os.ReadFile(filepath.Join(run.DataBase, identityFile)); err == nil {
				if err := os.MkdirAll(dataDir, 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(dataDir, identityFile), text, 0o644); err != nil {
					return nil, err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
	}
	id, err := DataIdentity(dataDir, device)
	if err != nil {
		return nil, err
	}
	if _, card := avpPCIeAt[device]; card && run.Network {
		if err := keepCardMAC(dataDir, &id); err != nil {
			return nil, err
		}
	}
	return &id, nil
}

// machineConfig is the Config of a machine for run on image, with mounts.
func (pb *preparedBuild) machineConfig(image *rangefs.Image, run Run, mounts []Mount) Config {
	byLabel := func(label string) (*Job, bool, error) {
		daemon, agent, err := pb.jobsByLabel(label, false)
		return daemon, agent != nil, err
	}
	return Config{
		Backend:         run.Backend,
		CPUs:            run.CPUs,
		Unicorn:         run.Unicorn,
		Cache:           pb.cache,
		CacheDir:        pb.guestDir,
		Home:            run.Home,
		Data:            run.Data,
		DataBase:        run.DataBase,
		Mounts:          mounts,
		Dyld:            pb.dyld,
		Drivers:         run.Drivers,
		Hooks:           run.Hooks,
		DeviceTree:      image.DeviceTree,
		TXM:             image.TXM,
		SPTM:            image.SPTM,
		ChipBoard:       image.ChipBoard,
		KernelCache:     image.KernelCache,
		KernelReading:   image.KernelReading,
		TrustCaches:     image.TrustCaches,
		Stdin:           run.Stdin,
		Stdout:          run.Stdout,
		Stderr:          run.Stderr,
		System:          pb.system,
		systemPath:      image.SystemPath,
		Program:         pb.program,
		jobEnv:          pb.env,
		Passwd:          pb.passwd,
		Launch:          pb.launch,
		restart:         pb.restart,
		Agent:           pb.agent,
		AppService:      pb.appService,
		Extension:       pb.extension,
		Submitted:       pb.submitted,
		SocketJobs:      pb.socketJobs,
		launchService:   pb.portLookup,
		MatchJobs:       pb.matchJobs,
		allAtLoad:       pb.allAtLoad,
		AtLoad:          pb.atLoad,
		LoginWindow:     matchesAny(run.OnDemand, "com.apple.loginwindow"),
		PathJobs:        pb.pathJobs,
		HostSpecialPort: pb.hostPort,
		ServiceOwner:    pb.serviceOwner,
		jobsByLabel:     pb.jobsByLabel,
		JobByLabel:      byLabel,
		Trace:           run.Trace,
		TraceFilter:     run.TraceFilter,
		Survey:          run.Survey,
		Network:         run.Network,
		Disk:            run.Disk,
		Input:           run.Input,
		Live:            run.Live,
		Window:          run.Window,
		Terminal:        run.Terminal,
		SkipSettle:      run.SkipSettle,
		FastClock:       run.FastClock,
		Stop:            run.Stop,
		OS:              pb.osInfo,
	}
}

// newMachine makes the machine for run on image, with its mounts and identity, and no process yet.
func (pb *preparedBuild) newMachine(image *rangefs.Image, run Run) (*Machine, error) {
	var disk *io.SectionReader
	var root *volume
	if run.RestoreDisk {
		if run.Disk != "" {
			return nil, errors.New("the machine has only one disk slot")
		}
		var err error
		disk, err = image.SystemDisk()
		if err != nil {
			return nil, fmt.Errorf("restore disk: %w", err)
		}
		info, err := image.SystemVolume()
		if err != nil {
			return nil, fmt.Errorf("restore volume: %w", err)
		}
		v := volumeOf("/")
		v.device, v.name, v.uuid = "", info.Name, string(info.UUID[:])
		root = &v
	}
	mounts, ownedOverlayDir, err := pb.prepareMounts(image, run)
	if err != nil {
		return nil, err
	}
	removeOverlay := func() {
		if ownedOverlayDir != "" {
			_ = os.RemoveAll(ownedOverlayDir)
		}
	}
	identity, err := resolveRunIdentity(run, image.Device(), ownedOverlayDir)
	if err != nil {
		removeOverlay()
		return nil, err
	}
	var added []*volume
	if disk != nil && identity != nil {
		if disk, added, err = addRestoreVolumes(image, disk, identity); err != nil {
			removeOverlay()
			return nil, fmt.Errorf("restore disk: %w", err)
		}
	}
	cfg := pb.machineConfig(image, run, mounts)
	cfg.Identity = identity
	cfg.RestoreDisk = disk
	m, err := NewMachine(cfg)
	if err != nil {
		removeOverlay()
		return nil, err
	}
	if ownedOverlayDir != "" {
		m.ownedDirs = append(m.ownedDirs, ownedOverlayDir)
	}
	*pb.overrides = m.overrides
	m.restoreRoot = root
	if added != nil {
		m.restorePreboot, m.restoreData = added[0], added[1]
	}
	return m, nil
}

// apfsVersionPlist says which release of APFS's tools a system has (its SourceVersion).
const apfsVersionPlist = "/System/Library/Filesystems/apfs.fs/Contents/version.plist"

// addRestoreVolumes adds to the restore image's system disk a Preboot and a Data volume, empty,
// as a newly installed Mac has them beside its system volume in one container: the Data volume
// of the system's group, both of the device's identity, made when it says. The image is left as
// it is; the volumes' blocks are in memory. It gives back the disk, and the Preboot and Data
// volumes, which are bound to their media with the root.
// limit(diverge): the Data and Preboot volumes added to the restore disk are empty: the guest's files on them are the host's (Run.Data), not in their blocks; a Mac's Recovery, Update and VM volumes are not added, so Data is disk1s3, not the disk3s5 of a Mac.
func addRestoreVolumes(image *rangefs.Image, disk *io.SectionReader, id *Identity) (*io.SectionReader, []*volume, error) {
	group, prebootID := parseUUID(id.BootUUID), parseUUID(id.PrebootUUID)
	if group == nil || prebootID == nil {
		return nil, nil, errors.New("the identity has no boot-uuid or preboot-uuid")
	}
	key, err := apfsdisk.KeyOSVersion(image.Build())
	if err != nil {
		return nil, nil, err
	}
	f := apfsdisk.Format{KeyOSVersion: key, Time: time.Unix(0, id.Formatted)}
	copy(f.Group[:], group)
	// limit(unmeasured): a newly installed Mac's Preboot and Data volumes are taken to be made by the release's own newfs_apfs, named with its apfs.fs SourceVersion as newfs_apfs of macOS 27.3 names itself; an installed virtual Mac's were not read.
	if file, err := image.Open(rangefs.FileSystem, apfsVersionPlist); err == nil && file != nil {
		data, err := file.ReadAll()
		var v struct{ SourceVersion string }
		if err == nil {
			_, err = plist.Unmarshal(data, &v)
		}
		if version, ok := sourceVersion(v.SourceVersion); err == nil && ok {
			f.By = "newfs_apfs (" + version + ")"
		}
	}
	vols := []apfsdisk.Volume{{Name: "Preboot", Role: apfsdisk.RolePreboot}, {Name: "Data", Role: apfsdisk.RoleData, InGroup: true}}
	copy(vols[0].UUID[:], prebootID)
	copy(vols[1].UUID[:], group)
	at, size, err := rangefs.APFSPartition(disk, disk.Size()) // macOS 12's system disk is GPT
	if err != nil {
		return nil, nil, err
	}
	d, _, err := apfsdisk.AddVolumes(io.NewSectionReader(disk, at, size), size, f, vols)
	if err != nil {
		return nil, nil, err
	}
	pv, dv := volumeOf(preboot), dataFiles
	pv.device, pv.uuid = "", string(vols[0].UUID[:])
	dv.device, dv.uuid = "", string(vols[1].UUID[:])
	return io.NewSectionReader(d.On(disk, at), 0, disk.Size()), []*volume{&pv, &dv}, nil
}

// sourceVersion is a project's version from its SourceVersion, whose digits are its five parts
// with three digits for each but the first (3288060011000001 is 3288.60.11.0.1).
func sourceVersion(s string) (string, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || len(s) < 13 {
		return "", false
	}
	parts := make([]string, 5)
	for i := 4; i > 0; i-- {
		parts[i] = strconv.FormatUint(n%1000, 10)
		n /= 1000
	}
	parts[0] = strconv.FormatUint(n, 10)
	return strings.Join(parts, "."), true
}

// RunBuild runs a guest against the build of image until it exits, and gives back the machine it
// ran on, to be asked what became of it and then closed: also with an error, unless it is nil.
// Machines may run at the same time, each called from one goroutine at a time.
//
// The run ends with a StopError of StopCanceled when ctx is done; what is being fetched for the
// guests at that moment is waited for.
func RunBuild(ctx context.Context, image *rangefs.Image, run Run) (*Machine, *dyldcache.Cache, error) {
	if ctx.Err() != nil {
		return nil, nil, canceled(ctx, nil)
	}
	run.SkipSettle = run.SkipSettle || run.ephemeral()
	owned, err := run.ownDirs()
	if err != nil {
		return nil, nil, err
	}
	return onThread(run.Backend, owned, func() (*Machine, *dyldcache.Cache, error) { return runBuild(ctx, image, run) })
}

func runBuild(ctx context.Context, image *rangefs.Image, run Run) (*Machine, *dyldcache.Cache, error) {
	pb, err := prepareBuild(image, run)
	if err != nil {
		var cache *dyldcache.Cache
		if pb != nil {
			cache = pb.cache
		}
		return nil, cache, err
	}
	if ctx.Err() != nil {
		return nil, pb.cache, canceled(ctx, nil)
	}
	m, err := pb.newMachine(image, run)
	if err != nil {
		return nil, pb.cache, err
	}
	guests := []Guest{{Executable: run.Executable, Dir: run.Dir, Args: run.Args, Env: pb.env, Services: run.Services, Root: run.Root}}
	for _, d := range run.Daemons {
		d.Env = pb.env
		guests = append(guests, d)
	}
	read := map[string][]byte{} // the system's executables, each read once however many guests run it
	for _, g := range guests {
		if g, err = pb.readSystem(g, read); err != nil {
			return m, pb.cache, err
		}
		if _, err := m.Spawn(g); err != nil {
			return m, pb.cache, fmt.Errorf("%s: %w", g.Executable, err)
		}
	}
	if pb.logsIn { // the user logs in before the run's program starts (login.go)
		f, err := image.Open(rangefs.FileSystem, loginProgram)
		if err == nil && f == nil {
			err = fmt.Errorf("the system volume has no file %s", loginProgram)
		}
		var data []byte
		if err == nil {
			data, err = f.ReadAll()
		}
		if err == nil {
			err = m.LogIn(Guest{Executable: loginProgram, Image: data, Args: loginArgs(run.Home, pb.cache.Platform), Env: pb.env})
		}
		if err != nil {
			return m, pb.cache, fmt.Errorf("the user's login: %w", err)
		}
	}
	return m, pb.cache, m.runUntil(ctx, func() error { return m.Run(run.limit()) })
}

// The data volume, as a release has it: the list of the paths that are that volume's, each
// with where on the volume it is, and what a newly installed Mac's volume has in it.
const (
	firmlinks    = "/usr/share/firmlinks"
	dataTemplate = "/System/Library/Templates/Data"
)

// dataVolume is the mounts that make a host directory the machine's data volume. A macOS
// release has one for each path it says is that volume's and whose directory its template has,
// read through to the template. An embedded release (iOS, tvOS, visionOS, watchOS) has no
// firmlinks and no template: its data volume is /private/var, and what the release has there
// is what a new one is given.
func dataVolume(image *rangefs.Image, host string, embedded bool) ([]Mount, error) {
	return dataVolumeWithBase(image, host, "", embedded)
}

type dataVolumeEntry struct{ guest, at, rel string }

func dataVolumeEntries(image *rangefs.Image, embedded bool) ([]dataVolumeEntry, error) {
	if embedded {
		const at = "/private/var"
		if entry, err := image.Stat(rangefs.FileSystem, at); err != nil {
			return nil, fmt.Errorf("a data volume: %w", err)
		} else if entry.Kind != rangefs.Directory {
			return nil, fmt.Errorf("a data volume: the release has no directory %s", at)
		}
		return []dataVolumeEntry{{guest: at, at: at, rel: "private/var"}}, nil
	}
	f, err := image.Open(rangefs.FileSystem, firmlinks)
	if err == nil && f == nil {
		err = fmt.Errorf("the release has no %s to say which paths are its data volume's, as a macOS release has", firmlinks)
	}
	var list []byte
	if err == nil {
		list, err = f.ReadAll()
	}
	if err != nil {
		return nil, fmt.Errorf("a data volume: %w", err)
	}
	var out []dataVolumeEntry
	for _, line := range strings.Split(string(list), "\n") {
		guest, rel, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		at := dataTemplate + "/" + rel
		if entry, err := image.Stat(rangefs.FileSystem, at); err != nil {
			return nil, fmt.Errorf("a data volume: %w", err)
		} else if entry.Kind != rangefs.Directory {
			continue // a path of the volume that a new one does not have
		}
		out = append(out, dataVolumeEntry{guest: guest, at: at, rel: rel})
	}
	return out, nil
}

func volumeTemplate(image *rangefs.Image, at string) func(string) (TemplateEntry, error) {
	return func(sub string) (TemplateEntry, error) {
		path := pathpkg.Join(at, sub)
		entry, err := image.Stat(rangefs.FileSystem, path)
		switch {
		case err != nil:
			return TemplateEntry{}, err
		}
		inode := inodeOf(entry)
		// What the system's protection restricts may be marked with a class of storage, which
		// the template has as a Mac's data volume does (AssetsV2's MobileAsset, as measured).
		// An OTA's attributes are not read: its files are of no mark.
		if entry.Flags&flagRestricted != 0 && entry.Kind != rangefs.Symlink {
			mark, marked, err := image.Xattr(rangefs.FileSystem, path, rootlessAttribute)
			if err != nil && !errors.Is(err, rangefs.ErrNoXattrs) {
				return TemplateEntry{}, err
			}
			inode.Mark, inode.Marked = string(mark), marked
		}
		switch entry.Kind {
		case rangefs.Directory:
			names, err := image.ReadDir(rangefs.FileSystem, path)
			return TemplateEntry{Dir: true, Names: names, Inode: inode}, err
		case rangefs.Symlink:
			return TemplateEntry{Link: entry.Target, Inode: inode}, nil
		case rangefs.Regular:
			return TemplateEntry{Size: entry.File.Size(), Read: entry.File.ReadAll, Inode: inode}, nil
		}
		return TemplateEntry{}, nil
	}
}

func dataVolumeTemplates(image *rangefs.Image, embedded bool) (map[string]func(string) (TemplateEntry, error), error) {
	entries, err := dataVolumeEntries(image, embedded)
	if err != nil {
		return nil, err
	}
	templates := make(map[string]func(string) (TemplateEntry, error), len(entries))
	for _, e := range entries {
		templates[canonical(e.guest)] = volumeTemplate(image, e.at)
	}
	return templates, nil
}

func dataVolumeWithBase(image *rangefs.Image, host, base string, embedded bool) ([]Mount, error) {
	entries, err := dataVolumeEntries(image, embedded)
	if err != nil {
		return nil, err
	}
	mounts := make([]Mount, 0, len(entries))
	for _, e := range entries {
		mt := volumeMountWithBase(image, host, base, e.guest, e.at, e.rel)
		if err := os.MkdirAll(mt.Host, 0o777); err != nil {
			return nil, err
		}
		mounts = append(mounts, mt)
	}
	if !embedded {
		// The volume's own root, where a Mac has it mounted: what is on it and in none of the
		// paths above (Spotlight's .Spotlight-V100, .fseventsd), which root may make there. The
		// paths above are kept in it, so that it lists them as a Mac's does; they are reached
		// by their own mounts (see mergedPath).
		mounts = append(mounts, volumeMountWithBase(image, host, base, dataMount, dataTemplate, ""))
	}
	return mounts, nil
}

// Preboot's root is root:wheel 0755 on a Mac. The restore image
// supplies the graft, not the directories created by boot daemons.
// limit(diverge): Preboot contains only the cryptexes' grafts (OS and App) and files created by the guest. Other boot-generated contents are absent.
func prebootTemplate(rel string) (TemplateEntry, error) {
	if rel == "." {
		return TemplateEntry{Dir: true, Inode: &Inode{Mode: 0o755}}, nil
	}
	return TemplateEntry{}, nil
}

// prebootDir is where Preboot is kept in a data directory: beside the data volume's own folder,
// not in it, as a Mac's Preboot is a volume of its own and its data volume has nothing of it.
// oldPrebootDir is where builds before this kept it, in the data volume's folder.
const prebootDir = "preboot"

var oldPrebootDir = filepath.Join("volume", filepath.FromSlash(strings.TrimPrefix(preboot, "/")))

func prebootMount(host, base string) (Mount, error) {
	// Keep the backing tree in the set copied by CloneDataDir. Unlike a
	// firmlink it has its own filesystem identity and no Data template.
	root, err := os.OpenRoot(host)
	if err != nil {
		return Mount{}, err
	}
	defer root.Close()
	// A data directory of an earlier build has Preboot in its data volume's folder: it is moved
	// beside it, keeping its files' numbers (and so what the record says of them), and the
	// folders made on the way to it go where nothing else is in them.
	if _, err := root.Lstat(prebootDir); errors.Is(err, os.ErrNotExist) {
		if fi, err := root.Lstat(oldPrebootDir); err == nil && fi.IsDir() {
			if err := root.Rename(oldPrebootDir, prebootDir); err != nil {
				return Mount{}, err
			}
			for dir := filepath.Dir(oldPrebootDir); dir != "volume"; dir = filepath.Dir(dir) {
				if root.Remove(dir) != nil {
					break
				}
			}
		}
	}
	if err := root.MkdirAll(prebootDir, 0o755); err != nil {
		return Mount{}, err
	}
	mt := Mount{Guest: preboot, Host: filepath.Join(host, prebootDir), Record: filepath.Join(host, "filled")}
	if base != "" {
		// limit(diverge): a --data-base made by a build that kept Preboot in the data volume's folder still shows it in /System/Volumes/Data/System/Volumes/Preboot, as a base is not changed; Preboot is read from there
		for _, dir := range []string{prebootDir, oldPrebootDir} {
			if info, err := os.Stat(filepath.Join(base, dir)); err == nil && info.IsDir() {
				mt.Base = filepath.Join(base, dir)
				if _, err := os.Stat(filepath.Join(base, "filled")); err == nil {
					mt.BaseRecord = filepath.Join(base, "filled")
				}
				break
			}
		}
	}
	mt.Template, mt.TemplateAt = prebootTemplate, preboot
	return mt, nil
}

// volumeMount is the mount of a guest path of the data volume, kept at rel in the host's
// directory and read through to what the release has at the path at.
func volumeMount(image *rangefs.Image, host, guest, at, rel string) Mount {
	return volumeMountWithBase(image, host, "", guest, at, rel)
}

func volumeMountWithBase(image *rangefs.Image, host, base, guest, at, rel string) Mount {
	m := storedMount(host, base, guest, rel)
	m.Data, m.Template, m.TemplateAt = true, volumeTemplate(image, at), at
	return m
}

func storedMount(host, base, guest, rel string) Mount {
	dir := filepath.Join(host, "volume", filepath.FromSlash(rel))
	m := Mount{Guest: guest, Host: dir, Record: filepath.Join(host, "filled")}
	if base != "" {
		baseVol := filepath.Join(base, "volume", filepath.FromSlash(rel))
		if info, err := os.Stat(baseVol); err == nil && info.IsDir() {
			m.Base = baseVol
			baseFilled := filepath.Join(base, "filled")
			if _, err := os.Stat(baseFilled); err == nil {
				m.BaseRecord = baseFilled
			}
		}
	}
	return m
}

// launchdJob is what a launchd plist says of a daemon or an agent, of what is read here.
type launchdJob struct {
	Label                  string            `plist:"Label"`
	Program                string            `plist:"Program"`
	ProgramArguments       []string          `plist:"ProgramArguments"`
	MachServices           map[string]any    `plist:"MachServices"`
	EnvironmentVariables   map[string]string `plist:"EnvironmentVariables"`
	UserName               string            `plist:"UserName"`
	InitGroups             any               `plist:"InitGroups"`
	LimitLoadToSessionType any               `plist:"LimitLoadToSessionType"`
	Disabled               bool              `plist:"Disabled"`
	EnableTransactions     bool              `plist:"EnableTransactions"`
	KeepAlive              any               `plist:"KeepAlive"`
	RunAtLoad              bool              `plist:"RunAtLoad"`
	Sockets                map[string]any    `plist:"Sockets"`
	LaunchEvents           map[string]any    `plist:"LaunchEvents"`
	agent                  bool
	xpcService             bool                          // it is a service bundle of a framework's (see serviceBundles)
	application            bool                          // and of the type Application: each process that has the framework its own
	instances              bool                          // and one a process may have several of, each by an instance it names (_MultipleInstances)
	joins                  bool                          // and one whose process is in its client's audit session (JoinExistingSession)
	service                map[string]any                // and what its Info.plist has as XPCService
	bundleVersion          string                        // and its bundle's version (CFBundleVersion), if it says one
	path                   string                        // the plist it is of
	raw                    map[string]any                // the plist, with what it has conditions on settled
	jetsam                 func(app bool) (int64, error) // the priority the build's jetsam properties give it, as an app or as not one
	ext                    *extensionBundle              // it is an app extension a manager of processes gave launchd (see extensionOf)
	submitted              *xpcDictionary                // it is an app's job a manager of processes gave launchd whole: as it was given (see submittedOf)
	cdhashes               []string                      // and the code directory hashes its SpawnConstraint has its program be one of, in hex; none if it has no such constraint
}

// extensionBundle is what launchd says of an app extension's job that no plist of launchd's
// has: from the bundle's Info.plist and from what it was submitted with.
type extensionBundle struct {
	version  string         // the bundle's CFBundleVersion
	kind     uint64         // the kind of process it was submitted as (see launchdJob.kind)
	priority int64          // its jetsam priority
	more     *xpcDictionary // _AdditionalProperties, as submitted
	managed  []string       // the endpoints its manager manages (_ManagedBy_Services): the others are the extension's alone
	said     *xpcDictionary // its XPCService dictionary as its manager submitted it
}

// pathed is a job launchd keeps alive by paths, with the services a run may name it by.
type pathed struct {
	PathJob
	services []string
}

// A launch agent can name more than one session. Register only the
// subscription in the logged-in user's Aqua domain.
func aquaEventAgent(session any, embedded bool) bool {
	if embedded {
		return false
	}
	if list, ok := session.([]any); ok {
		return slices.Contains(list, any("Aqua"))
	}
	return session == nil || session == "Aqua"
}

// isSystemSession says whether a plist's LimitLoadToSessionType limits the job to the System session.
func isSystemSession(v any) bool { return isSession(v, "System") }

// isSession says whether a plist's LimitLoadToSessionType limits the job to one session, by name.
func isSession(v any, name string) bool {
	switch s := v.(type) {
	case string:
		return s == name
	case []any:
		return len(s) == 1 && s[0] == name
	}
	return false
}

// plistEnv evaluates launchd plist conditional directives (#IfFeatureFlagEnabled,
// #IfFeatureFlagDisabled, #IfVariant). Unknown directives or unmeasured shapes return an error
// rather than guessing.
type plistEnv struct {
	model     string
	overrides *launchOverrides
	flag      func(string) (bool, error)
	variant   func(string) (bool, error)
	angels    bool // a Mac's: the jobs of /System/Library/LaunchAngels are the user's (see parseLaunchdBundle)
}

// On macOS 27.2.1 launchd accepted a probe agent requiring HasFullLogging
// and rejected one for each of the other variants; on macOS 27.3 (SIP on) it
// rejected a system daemon requiring AllowsSecurityResearch or
// AllowsInternalSecurityPolicies and accepted one excluding either (as it
// does of a name no release has, so false is all that was measured). A list
// is an OR.
func customerVariant(name string) (bool, error) {
	switch name {
	case "HasFullLogging":
		return true, nil
	case "HasInternalContent", "IsDarwinOS", "HasFactoryContent", "IsRecovery", "AllowsSecurityResearch", "AllowsInternalSecurityPolicies":
		return false, nil
	}
	return false, fmt.Errorf("launchd plist #IfVariant %q is not measured", name)
}

// limit(unmeasured): Launch variant and model selection on iOS follows macOS. Hardware keys other than model are ignored.
func (env plistEnv) permitsJob(raw map[string]any) (bool, error) {
	for _, direction := range []string{"To", "From"} {
		exclude := direction == "From"
		hardware, _ := raw["LimitLoad"+direction+"Hardware"].(map[string]any)
		if models, ok := hardware["model"].([]any); ok && env.model != "" && slices.Contains(models, any(env.model)) == exclude {
			return false, nil
		}
		key := "_LimitLoad" + direction + "Variant"
		variants, set := raw[key]
		if !set {
			continue
		}
		names, ok := variants.([]any)
		if !ok {
			names = []any{variants}
		}
		match := false
		for _, value := range names {
			name, ok := value.(string)
			if !ok || env.variant == nil {
				return false, fmt.Errorf("launchd plist %s %v cannot be evaluated", key, value)
			}
			enabled, err := env.variant(name)
			if err != nil {
				return false, err
			}
			match = match || enabled
		}
		if match == exclude {
			return false, nil
		}
	}
	return true, nil
}

// resolvePlist evaluates launchd's #If* conditional dictionaries recursively. Any dictionary
// containing #-prefixed keys is treated as conditional syntax: mixing conditional keys with
// ordinary keys, using an unrecognized # key, or passing a non-string condition returns an error.
// A branch without #Then/#Else resolves to nil (key omitted).
func resolvePlist(v any, env plistEnv) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		var condKey string
		hasHash := false
		for k := range x {
			if strings.HasPrefix(k, "#") {
				hasHash = true
			}
		}
		if hasHash {
			for k := range x {
				switch k {
				case "#Then", "#Else":
				case "#IfFeatureFlagEnabled", "#IfFeatureFlagDisabled", "#IfVariant":
					if condKey != "" {
						return nil, fmt.Errorf("launchd plist conditional has multiple conditions (%s, %s)", condKey, k)
					}
					condKey = k
				default:
					return nil, fmt.Errorf("launchd plist has unsupported key %q in conditional dictionary", k)
				}
			}
			if condKey == "" {
				return nil, fmt.Errorf("launchd plist conditional dictionary missing #If* condition")
			}
			arg, ok := x[condKey].(string)
			if !ok {
				return nil, fmt.Errorf("launchd plist %s value has non-string type %T", condKey, x[condKey])
			}
			var take bool
			var err error
			switch condKey {
			case "#IfFeatureFlagEnabled":
				if env.flag == nil {
					return nil, fmt.Errorf("launchd plist %s %q: no feature-flag evaluator", condKey, arg)
				}
				take, err = env.flag(arg)
			case "#IfFeatureFlagDisabled":
				if env.flag == nil {
					return nil, fmt.Errorf("launchd plist %s %q: no feature-flag evaluator", condKey, arg)
				}
				take, err = env.flag(arg)
				take = !take
			case "#IfVariant":
				if env.variant == nil {
					return nil, fmt.Errorf("launchd plist %s %q: no variant evaluator", condKey, arg)
				}
				take, err = env.variant(arg)
			}
			if err != nil {
				return nil, err
			}
			if take {
				return resolvePlist(x["#Then"], env)
			}
			return resolvePlist(x["#Else"], env)
		}
		out := make(map[string]any, len(x))
		for k, val := range x {
			r, err := resolvePlist(val, env)
			if err != nil {
				return nil, err
			}
			if r != nil {
				out[k] = r
			}
		}
		return out, nil
	case []any:
		out := make([]any, 0, len(x))
		for _, elem := range x {
			r, err := resolvePlist(elem, env)
			if err != nil {
				return nil, err
			}
			if r != nil {
				out = append(out, r)
			}
		}
		return out, nil
	default:
		return v, nil
	}
}

// parseLaunchdJob decodes one launchd job dictionary after evaluating conditional directives.
func parseLaunchdJob(raw map[string]any, agent bool, env plistEnv) (*launchdJob, error) {
	resolved, err := resolvePlist(raw, env)
	if err != nil {
		return nil, err
	}
	m, ok := resolved.(map[string]any)
	if !ok {
		return nil, nil
	}
	label, _ := m["Label"].(string)
	disabled, set := env.overrides.domain(agent)[label]
	if !set {
		disabled, _ = m["Disabled"].(bool)
	}
	if disabled {
		return nil, nil
	}
	if allowed, err := env.permitsJob(m); !allowed || err != nil {
		return nil, err
	}
	job := &launchdJob{agent: agent, Label: label}
	job.Program, _ = m["Program"].(string)
	if args, ok := m["ProgramArguments"].([]any); ok {
		for _, a := range args {
			if s, ok := a.(string); ok {
				job.ProgramArguments = append(job.ProgramArguments, s)
			}
		}
	}
	if ms, ok := m["MachServices"].(map[string]any); ok {
		// macOS 27.2.1 accepted true and dictionaries. A string "YES"
		// and integer 1 left the names free, just like false.
		job.MachServices = make(map[string]any, len(ms))
		for name, value := range ms {
			if _, dictionary := value.(map[string]any); dictionary || value == true {
				job.MachServices[name] = value
			}
		}
	}
	if ev, ok := m["EnvironmentVariables"].(map[string]any); ok {
		job.EnvironmentVariables = make(map[string]string, len(ev))
		for k, v := range ev {
			if s, ok := v.(string); ok {
				job.EnvironmentVariables[k] = s
			}
		}
	}
	job.UserName, _ = m["UserName"].(string)
	job.InitGroups = m["InitGroups"]
	job.LimitLoadToSessionType = m["LimitLoadToSessionType"]
	job.EnableTransactions, _ = m["EnableTransactions"].(bool)
	job.KeepAlive = m["KeepAlive"]
	job.RunAtLoad, _ = m["RunAtLoad"].(bool)
	if socks, ok := m["Sockets"].(map[string]any); ok {
		job.Sockets = socks
	}
	if evs, ok := m["LaunchEvents"].(map[string]any); ok {
		job.LaunchEvents = evs
	}
	job.raw = m
	return job, nil
}

// A LoginWindow job may share a Mach name with a regular user agent.
// Keep the prelogin job accessible by label without letting its path
// sort it ahead of the logged-in user's provider.
func (job *launchdJob) indexServices(index map[string]*launchdJob) {
	for name := range job.MachServices {
		prev := index[name]
		if prev == nil || prev.agent && isSession(prev.LimitLoadToSessionType, "LoginWindow") && !isSession(job.LimitLoadToSessionType, "LoginWindow") {
			index[name] = job
		}
	}
}

// Use the same service ownership as the lookup index. On macOS 27.2.1
// a false sibling returned 1102 both before and after lookup of a true
// service. Private bundles and submitted jobs have their own namespace.
func (job *launchdJob) serviceNames(daemons, agents map[string]*launchdJob) []string {
	domain := daemons
	if job.agent {
		domain = agents
	}
	private := job.application || job.ext != nil || job.submitted != nil
	var names []string
	for name, v := range job.MachServices {
		if v != false && (private || domain[name] == job) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// parseLaunchdBundle splits a /System/Library/xpc/launchd.plist LaunchDaemons dictionary into
// daemon (*/LaunchDaemons/) and agent (*/LaunchAgents/, and a Mac's */LaunchAngels/) maps, skipping known angel/watch/developer
// sub-collections and failing on unrecognized key shapes or an empty result from a non-empty bundle.
func parseLaunchdBundle(ld map[string]any, env plistEnv, each ...func(*launchdJob)) (daemons, agents map[string]*launchdJob, err error) {
	daemons, agents = map[string]*launchdJob{}, map[string]*launchdJob{}
	for _, k := range slices.Sorted(maps.Keys(ld)) {
		raw, ok := ld[k].(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("launchd.plist: entry %q has non-dictionary value %T", k, ld[k])
		}
		var target map[string]*launchdJob
		var agent bool
		switch {
		case strings.Contains(k, "/LaunchDaemons/"):
			target, agent = daemons, false
		case strings.Contains(k, "/LaunchAgents/"):
			target, agent = agents, true
		case strings.Contains(k, "/LaunchAngels/") && env.angels:
			// A Mac's launchd has the jobs of /System/Library/LaunchAngels in the domain of
			// the user at the screen, with its agents: as launchctl prints all seven of them
			// of gui/501 and of no other domain (macOS 27.2, a virtual Mac at its desktop).
			target, agent = agents, true
		case strings.Contains(k, "/LaunchAngels/"),
			strings.Contains(k, "/NanoLaunchDaemons/"),
			strings.Contains(k, "/NanoLaunchDaemonsAltAccount/"),
			strings.Contains(k, "/DeveloperModeLaunchDaemons/"):
			continue
		default:
			return nil, nil, fmt.Errorf("launchd.plist: unrecognized LaunchDaemons key %q", k)
		}
		job, err := parseLaunchdJob(raw, agent, env)
		if err != nil {
			return nil, nil, fmt.Errorf("launchd.plist %s: %w", k, err)
		}
		if job == nil {
			continue
		}
		job.path = k
		for _, tell := range each { // every job, with services or without
			tell(job)
		}
		job.indexServices(target)
	}
	if len(ld) > 0 && len(daemons) == 0 && len(agents) == 0 {
		return nil, nil, fmt.Errorf("launchd.plist: LaunchDaemons (%d entries) yielded no jobs", len(ld))
	}
	return daemons, agents, nil
}

// serviceBundles adds the XPC services that frameworks carry and that are everyone's: a bundle
// whose Info.plist says its XPCService is of the type System is a job of the system's domain,
// run as root, and one of the type User a job of the user's, each providing the one service
// named as the bundle is (as launchctl prints com.apple.authd and com.apple.CodeSigningHelper
// of the system and com.apple.geod of a user, in a virtual machine, macOS 27.2). They are read
// from the bundle of launchd's own plists, where each framework lists its service bundles.
// Left out, what they come to not being known: a bundle that says more of its service than
// its type, how its main thread runs and its environment (whom it lets connect, the account
// it runs as, of one of the system's a session to join, or of one that is everyone's a sandbox profile); one named as another bundle or as a
// service a plist already provides; and the bundles that are an application's own, which
// only that application's processes find.
//
// A bundle of the type Application is each process's own and is in apps, by the framework's
// image that carries it and the service: as measured in a virtual machine (macOS 27.2, of
// UIFoundation's nsattributedstringagent), launchd finds it for the connection of a process
// that has told it it loaded that image, in the process's own domain (pid/<pid>), and for no
// other: not before the image is loaded, and not by bootstrap_look_up even after. Each process
// that connects is given a process of the service of its own, as its own user, an app by its
// kind (launchctl's spawn type 1) and with the environment of a System bundle's (see launcher).
// When the process ends, launchd ends it with SIGKILL.
func serviceBundles(tree map[string]any, env plistEnv, daemons, agents map[string]*launchdJob, apps map[string]map[string]*launchdJob) {
	seen, twice := map[string]*launchdJob{}, map[string]bool{}
	for _, at := range slices.Sorted(maps.Keys(tree)) {
		of, _ := tree[at].(map[string]any)
		list, _ := of["_serviceBundles"].([]any)
		for _, one := range list {
			b, _ := one.(map[string]any)
			program, _ := b["_executablePath"].(string)
			info, _ := b["_infoPlist"].(map[string]any)
			name, _ := info["CFBundleIdentifier"].(string)
			service, _ := info["XPCService"].(map[string]any)
			if service == nil {
				continue
			}
			// xpcservice.plist(5) defaults an omitted ServiceType to
			// Application. Keep the dictionary as written for routine 718.
			kind, _ := service["ServiceType"].(string)
			if _, present := service["ServiceType"]; !present {
				kind = "Application"
			}
			if program == "" || name == "" || kind != "System" && kind != "User" && kind != "Application" {
				continue
			}
			application := kind == "Application"
			job := &launchdJob{Label: name, Program: program, MachServices: map[string]any{name: true}, agent: kind != "System", xpcService: true, application: application, service: service, path: at}
			job.bundleVersion, _ = info["CFBundleVersion"].(string)
			known := true
			for key, v := range service {
				switch key {
				case "ServiceType", "RunLoopType":
				case "_AdditionalProperties":
					// What RunningBoard is told of the process: that it neither manages nor
					// is told of it, or that it is not to freeze it, for neither of which
					// there is anything for launchd to do.
					// limit(unmeasured): a service bundle that tells RunningBoard only not to freeze it (Metal's MTLCompilerService) is started as one RunningBoard has no part in; what RunningBoard does for a process it manages was not measured, and no guest has it running
					// Or that it manages it and is told of it, as of WebKit's processes, which
					// launchd starts as any other (see serviceBundleAttrs).
					known = known && application && (reflect.DeepEqual(v, map[string]any{"RunningBoard": map[string]any{"Managed": false, "Reported": false}}) ||
						reflect.DeepEqual(v, map[string]any{"RunningBoard": map[string]any{"Managed": true, "Reported": true}}) ||
						reflect.DeepEqual(v, map[string]any{"RunningBoard": map[string]any{"DisableFreezing": true}}))
				case "_ProcessType":
					// An app's, as launchctl says of WebKit's (spawn type app, macOS 27.3, a
					// virtual Mac), which is what any of an application's own is here.
					known = known && application && v == "App"
				case "_HighBitsASLR":
					// limit(diverge): a service bundle that asks for its address space to be laid out with high-bit ASLR (WebKit's web content) is laid out as any other, as nothing here is placed at random
					known = known && application && v == true
				case "_SandboxProfile":
					// The profile the service's process confines itself by: launchd tells it the
					// dictionary as it is written (routine 718) and the process's own libxpc
					// applies it as it starts, so there is nothing of it for launchd to do. Of
					// the bundles that are everyone's it is still left out, as not measured.
					_, ok := v.(string)
					known = known && ok && application
				case "_MultipleInstances":
					several, ok := v.(bool)
					known = known && ok && application
					job.instances = several
				case "JoinExistingSession":
					// Of an application's own bundle: the service's process is in its client's
					// audit session, where without it launchd makes it one of its own, of no
					// user (measured natively, macOS 27.2, of two service bundles of one app
					// that differ in this alone: the one's getaudit_addr said the app's
					// session, user and flags, the other's a new session, the user -1 and no
					// flags). Of a user's, it changes nothing launchd says of the job: as
					// launchctl prints the four that join (CursorUIViewService, CampoRemoteService,
					// ShortcutsViewService, RemoteGenerationViewService) and DistributionHelper,
					// which says false, they are of user/<uid> and its session, with the
					// environment and spawn type of one that does not say (geod, ColorSampler),
					// in a virtual machine, macOS 27.2.
					// limit(unmeasured): a bundle of the system's that says JoinExistingSession is left out; recoveryOS's lockout service, the one there is (false), was seen in the system domain but not run
					join, ok := v.(bool)
					known = known && ok && kind != "System"
					job.joins = join && application
				case "_JoinGUISession":
					// Of a user's: its process is in the audit session of the user's login at the
					// screen, with its access to the graphics, the console and the terminal, where
					// another of the user's bundles is in the session of its domain (user/<uid>):
					// as launchctl procinfo says of com.apple.iCloudHelper and com.apple.geod
					// (macOS 27.3, a virtual Mac at its desktop; launchctl print says "joins gui
					// session"). That login's session is the one a process of the user's is in here
					// (see userAuditSession).
					known = known && v == true && kind == "User"
				case "_RoleAccount":
					// The account the service runs as, which TrustedPeersHelper has only where a
					// feature flag is on: with it off it runs as the user, as ps says of it (macOS
					// 27.3, whose flags do not have it). One that has an account is left out.
					// limit(unmeasured): the XPCService dictionary launchd tells such a service of (routine 718) has the condition as it is written; what launchd makes of it there was not seen
					account, err := resolvePlist(v, env)
					known = known && err == nil && account == nil
				case "EnvironmentVariables":
					vars, _ := v.(map[string]any)
					job.EnvironmentVariables = map[string]string{}
					for k, value := range vars {
						text, ok := value.(string)
						known = known && ok
						job.EnvironmentVariables[k] = text
					}
				default:
					known = false
				}
			}
			if !known {
				continue
			}
			if application {
				if apps[at] == nil {
					apps[at] = map[string]*launchdJob{}
				}
				apps[at][name] = job
				continue
			}
			if seen[name] != nil {
				twice[name] = true
			}
			seen[name] = job
		}
	}
	for name, job := range seen {
		target := daemons
		if job.agent {
			target = agents
		}
		if !twice[name] && daemons[name] == nil && agents[name] == nil {
			target[name] = job
		}
	}
}

// evalFeatureFlagEntry evaluates one feature-flag dictionary against libsystem_featureflags rules
// verified across all 3,992 flags on macOS 27.2.1: DisclosureRequired must be disclosed in
// GlobalDisclosures.plist; Enabled (bool) takes precedence; otherwise DevelopmentPhase must be
// "FeatureComplete" (true) or "UnderDevelopment" (false). Unrecognized shapes return an error.
func evalFeatureFlagEntry(spec string, entry any, disclosed func(string) (bool, error)) (bool, error) {
	if entry == nil {
		return false, nil
	}
	fm, ok := entry.(map[string]any)
	if !ok {
		return false, fmt.Errorf("feature flag %q has non-dictionary entry %T", spec, entry)
	}
	if req, has := fm["DisclosureRequired"]; has {
		uuid, ok := req.(string)
		if !ok {
			return false, fmt.Errorf("feature flag %q has non-string DisclosureRequired %T", spec, req)
		}
		okDisc, err := disclosed(uuid)
		if err != nil {
			return false, err
		}
		if !okDisc {
			return false, nil
		}
	}
	if enRaw, has := fm["Enabled"]; has {
		en, ok := enRaw.(bool)
		if !ok {
			return false, fmt.Errorf("feature flag %q has non-bool Enabled %T", spec, enRaw)
		}
		return en, nil
	}
	if phaseRaw, has := fm["DevelopmentPhase"]; has {
		phase, ok := phaseRaw.(string)
		if !ok {
			return false, fmt.Errorf("feature flag %q has non-string DevelopmentPhase %T", spec, phaseRaw)
		}
		switch phase {
		case "FeatureComplete":
			return true, nil
		case "UnderDevelopment":
			return false, nil
		default:
			return false, fmt.Errorf("feature flag %q has unmeasured DevelopmentPhase %q", spec, phase)
		}
	}
	return false, fmt.Errorf("feature flag %q has unrecognized entry keys", spec)
}

// featureFlags reads /System/Library/FeatureFlags/{Unified/Domain,Domain,Global,GlobalDisclosures}.plist
// from image on demand to evaluate launchd plist feature-flag conditionals. Layer precedence is
// Unified/Domain < Domain < Global (verified with 0 mismatches across 3,992 flags on macOS 27.2.1).
func featureFlags(image *rangefs.Image) func(string) (bool, error) {
	readMap := func(path string) (map[string]any, error) {
		f, err := image.Open(rangefs.FileSystem, path)
		if err != nil || f == nil {
			return nil, err
		}
		data, err := f.ReadAll()
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if _, err := plist.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", path, err)
		}
		return m, nil
	}
	return featureFlagsFrom(readMap)
}

// featureFlagsFrom builds a feature-flag evaluator backed by readMap(path), which returns
// (nil, nil) when a plist file does not exist in the image.
func featureFlagsFrom(readMap func(string) (map[string]any, error)) func(string) (bool, error) {
	unified := map[string]map[string]any{}
	domains := map[string]map[string]any{}
	var global map[string]any
	globalLoaded := false
	var disclosures map[string]any
	disclosuresLoaded := false

	disclosed := func(uuid string) (bool, error) {
		if !disclosuresLoaded {
			var err error
			disclosures, err = readMap("/System/Library/FeatureFlags/GlobalDisclosures.plist")
			if err != nil {
				return false, err
			}
			disclosuresLoaded = true
		}
		if disclosures == nil {
			return false, nil
		}
		dm, ok := disclosures[uuid].(map[string]any)
		if !ok {
			return false, nil
		}
		b, _ := dm["Disclosed"].(bool)
		return b, nil
	}

	return func(spec string) (bool, error) {
		domain, feat, ok := strings.Cut(spec, "/")
		if !ok || domain == "" || feat == "" || domain == "." || domain == ".." || strings.ContainsAny(domain, "/\\") {
			return false, fmt.Errorf("invalid feature flag specifier %q", spec)
		}
		if _, loaded := unified[domain]; !loaded {
			m, err := readMap("/System/Library/FeatureFlags/Unified/Domain/" + domain + ".plist")
			if err != nil {
				return false, err
			}
			unified[domain] = m
		}
		if _, loaded := domains[domain]; !loaded {
			m, err := readMap("/System/Library/FeatureFlags/Domain/" + domain + ".plist")
			if err != nil {
				return false, err
			}
			domains[domain] = m
		}
		if !globalLoaded {
			m, err := readMap("/System/Library/FeatureFlags/Global.plist")
			if err != nil {
				return false, err
			}
			global = m
			globalLoaded = true
		}
		var entry any
		if um := unified[domain]; um != nil && um[feat] != nil {
			entry = um[feat]
		}
		if dm := domains[domain]; dm != nil && dm[feat] != nil {
			entry = dm[feat]
		}
		if global != nil {
			if gm, ok := global[domain].(map[string]any); ok && gm[feat] != nil {
				entry = gm[feat]
			}
		}
		return evalFeatureFlagEntry(spec, entry, disclosed)
	}
}

// hostSpecialPorts extracts HostSpecialPort -> MachService name mappings from parsed launchd jobs.
func hostSpecialPorts(daemons map[string]*launchdJob) map[uint32]string {
	out := map[uint32]string{}
	for _, service := range slices.Sorted(maps.Keys(daemons)) {
		job := daemons[service]
		if job == nil {
			continue
		}
		m, ok := job.MachServices[service].(map[string]any)
		if !ok {
			continue
		}
		var port uint32
		switch n := m["HostSpecialPort"].(type) {
		case uint64:
			if n > 7 && n <= hostMaxSpecialPort { // HOST_MAX_SPECIAL_KERNEL_PORT (7) < port <= HOST_MAX_SPECIAL_PORT (36)
				port = uint32(n)
			}
		case int64:
			if n > 7 && n <= hostMaxSpecialPort {
				port = uint32(n)
			}
		case int:
			if n > 7 && n <= hostMaxSpecialPort {
				port = uint32(n)
			}
		}
		if port != 0 && out[port] == "" {
			out[port] = service
		}
	}
	return out
}

// startedAtLoad lists the jobs of those loaded that launchd starts as it loads them: those named,
// less any one of whose services a guest of the run provides, which takes its place.
func startedAtLoad(loaded func() ([]LoadedJob, error), named, provided []string) func() ([]LoadedJob, error) {
	return func() ([]LoadedJob, error) {
		if len(named) == 0 {
			return nil, nil
		}
		all, err := loaded()
		all = slices.DeleteFunc(slices.Clone(all), func(job LoadedJob) bool {
			return slices.ContainsFunc(job.Services, func(name string) bool { return slices.Contains(provided, name) })
		})
		return selectedAtLoad(all, named), err
	}
}

// atBoot marks the jobs of list that names select as ones a Mac has started at boot, which the
// run's programs wait for (LoadedJob.Boot).
func atBoot(list func() ([]LoadedJob, error), names []string) func() ([]LoadedJob, error) {
	return func() ([]LoadedJob, error) {
		jobs, err := list()
		boot := selectedAtLoad(jobs, names)
		for i := range jobs {
			jobs[i].Boot = slices.ContainsFunc(boot, func(b LoadedJob) bool { return b.Label == jobs[i].Label && b.Agent == jobs[i].Agent })
		}
		return jobs, err
	}
}

// A service or the label selects the whole job once. Keep the matching
// service first for callers that supply only a Mach service loader.
func selectedAtLoad(all []LoadedJob, patterns []string) []LoadedJob {
	matches := func(name string) bool {
		return matchesAny(patterns, name)
	}
	var named []LoadedJob
	for _, job := range all {
		if i := slices.IndexFunc(job.Services, matches); i >= 0 {
			job.Services = []string{job.Services[i]}
		} else if !matches(job.Label) {
			continue
		}
		named = append(named, job)
	}
	return named
}

type programOpener func(path string) (dyldcache.File, bool, error)

func (open programOpener) read(path string) ([]byte, bool, error) {
	f, dir, err := open(path)
	if err != nil || f == nil {
		return nil, dir, err
	}
	data, err := f.Pread(0, f.Size())
	return data, false, err
}

// prepareProgram resolves scripts and interpreters at lookup, so a missing
// program or nested script still leaves the service unavailable. A port
// reservation only needs the bytes scriptLine examines. Fetch the rest
// when launchd starts the job, which may never happen.
func (g *Guest) prepareProgram(open programOpener, lazy bool) (bool, error) {
	for interpreter := false; ; interpreter = true {
		f, _, err := open(g.Executable)
		if err != nil || f == nil {
			return false, err
		}
		n := f.Size()
		if lazy {
			n = min(n, scriptLineBytes)
		}
		data, err := f.Pread(0, n)
		if err != nil || data == nil {
			return false, err
		}
		if words, script := scriptLine(data); script {
			if len(words) == 0 || interpreter {
				return false, nil
			}
			g.Args = append(append(slices.Clone(words[1:]), g.Executable), g.Args...)
			g.Executable = words[0]
			continue
		}
		if n == f.Size() {
			g.Image = data
		} else {
			g.readImage = func() ([]byte, error) { return f.Pread(0, f.Size()) }
		}
		return true, nil
	}
}

// launcher finds the build's provider of a Mach service among its launchd plists, which are read
// once, when the first service is asked for: the daemons, which run as root or as the user their
// plist names, and the agents, which run as the guests' user. A daemon of a user the build's
// password file does not know, or whose program the system volume does not have, is not started.
// On iOS and its kin, a daemon of a user is in the groups the build's /etc/group puts that user
// in, as launchd does unless the plist says InitGroups is false (launchd.plist(5)), the system's
// library reading users and groups from those files there. On a Mac they are opendirectoryd's
// to say, and it is in its own group only.
func launcher(image *rangefs.Image, openProgram programOpener, env []string, embedded bool, overrides *launchOverrides) (func(string, bool) (*Guest, error), func(uint32) (string, error), func(string) (ServiceOwner, error), func() ([]SocketJob, error), func() ([]LoadedJob, error), func() ([]pathed, error), func([]string, string) (*Guest, error), jobLookup, func(string) (*Guest, error), func(string, *xpcDictionary) (*Guest, string, error), func(*xpcDictionary) (*Guest, string, error), func() ([]MatchJob, error)) {
	var daemons, agents map[string]*launchdJob
	labelled := [2]map[string]*launchdJob{{}, {}} // the daemons and the agents by label, the first of each
	apps := map[string]map[string]*launchdJob{}   // the service bundles of the type Application, by image (see serviceBundles)
	var specialPorts map[uint32]string
	users := map[string]Owner{}
	var memberOf map[string][]uint32
	penv := plistEnv{model: image.Device(), overrides: overrides, flag: featureFlags(image), variant: customerVariant, angels: !embedded}
	// The priority launchd gives a job is the one the build's jetsam properties have for its
	// label, in whichever of their parts, or 40: as held against launchd's own account of 433
	// jobs of a Mac (macOS 27.2.1). A build has one such file on a Mac and one for each device
	// elsewhere, which was not measured: there, and where two parts disagree, it is not known.
	// A job that is an app is given what the part for apps overrides for its label, or 100, and
	// nothing of the other parts: as held against launchd's account of the 62 such jobs of a
	// Mac's own plists, and against what it said of eight of them that were running.
	readJetsam := sync.OnceValues(func() (map[string]any, error) {
		const dir = "/System/Library/LaunchDaemons"
		names, err := image.ReadDir(rangefs.FileSystem, dir)
		if err != nil {
			return nil, err
		}
		var files []string
		for _, name := range names {
			if strings.HasPrefix(name, "com.apple.jetsamproperties.") && strings.HasSuffix(name, ".plist") {
				files = append(files, name)
			}
		}
		var board string
		if embedded && len(files) > 1 {
			board = image.Board()
		}
		name, err := jetsamFilename(files, board, embedded)
		if err != nil || name == "" {
			return nil, err
		}
		f, err := image.Open(rangefs.FileSystem, dir+"/"+name)
		if err != nil || f == nil {
			return nil, fmt.Errorf("reading %s: %v", name, err)
		}
		data, err := f.ReadAll()
		var props map[string]any
		if err == nil {
			_, err = plist.Unmarshal(data, &props)
		}
		return props, err
	})
	jetsam := func(label string, app bool) (int64, error) {
		jetsamFile, err := readJetsam()
		if err != nil {
			return 0, err
		}
		if jetsamFile == nil {
			return 0, errors.New("no jetsam properties for job priority")
		}
		priority, found := int64(40), false
		if app {
			priority = 100
			for _, version := range slices.Sorted(maps.Keys(jetsamFile)) {
				parts, _ := jetsamFile[version].(map[string]any)
				apps, _ := parts["App"].(map[string]any)
				overrides, _ := apps["Override"].(map[string]any)
				entry, _ := overrides[label].(map[string]any)
				if raw, has := entry["JetsamPriority"]; has {
					n, ok := plistInt(raw)
					if !ok || found && n != priority {
						return 0, fmt.Errorf("the jetsam priority of the app %s is said twice or is no number", label)
					}
					priority, found = n, true
				}
			}
			return priority, nil
		}
		var walk func(v any) error
		walk = func(v any) error {
			m, ok := v.(map[string]any)
			if !ok {
				return nil
			}
			for _, k := range slices.Sorted(maps.Keys(m)) {
				if entry, ok := m[k].(map[string]any); ok && k == label {
					if raw, has := entry["JetsamPriority"]; has {
						n, ok := plistInt(raw)
						if !ok || found && n != priority {
							return fmt.Errorf("the jetsam priority of %s is said twice or is no number", label)
						}
						priority, found = n, true
					}
				}
				if err := walk(m[k]); err != nil {
					return err
				}
			}
			return nil
		}
		if err := walk(jetsamFile); err != nil {
			return 0, err
		}
		return priority, nil
	}
	label := func(job *launchdJob) {
		// Every job, one with no service among them (the Finder), has its priority.
		job.jetsam = func(app bool) (int64, error) { return jetsam(job.Label, app) }
		of := labelled[0]
		if job.agent {
			of = labelled[1]
		}
		if of[job.Label] == nil {
			of[job.Label] = job
		}
	}
	addJob := func(jobs map[string]*launchdJob, raw map[string]any, agent bool, path string) error {
		job, err := parseLaunchdJob(raw, agent, penv)
		if err != nil {
			return err
		}
		if job == nil {
			return nil
		}
		job.path = path
		job.jetsam = func(app bool) (int64, error) { return jetsam(job.Label, app) }
		label(job)
		job.indexServices(jobs)
		return nil
	}
	read := func(dir string, agent bool) (map[string]*launchdJob, error) {
		jobs := map[string]*launchdJob{}
		names, err := image.ReadDir(rangefs.FileSystem, dir)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			f, err := image.Open(rangefs.FileSystem, dir+"/"+name)
			if err != nil || f == nil || !strings.HasSuffix(name, ".plist") {
				continue
			}
			data, err := f.ReadAll()
			if err != nil {
				return nil, err
			}
			var raw map[string]any
			if _, err := plist.Unmarshal(data, &raw); err != nil {
				return nil, fmt.Errorf("parsing %s/%s: %w", dir, name, err)
			}
			if err := addJob(jobs, raw, agent, dir+"/"+name); err != nil {
				return nil, fmt.Errorf("%s/%s: %w", dir, name, err)
			}
		}
		return jobs, nil
	}
	readBundle := func() (map[string]*launchdJob, map[string]*launchdJob, bool, error) {
		f, err := image.Open(rangefs.FileSystem, "/System/Library/xpc/launchd.plist")
		if err != nil || f == nil {
			return nil, nil, false, err
		}
		data, err := f.ReadAll()
		if err != nil {
			return nil, nil, false, err
		}
		var root map[string]any
		if _, err := plist.Unmarshal(data, &root); err != nil {
			return nil, nil, false, fmt.Errorf("parsing /System/Library/xpc/launchd.plist: %w", err)
		}
		ld, ok := root["LaunchDaemons"].(map[string]any)
		if !ok {
			return nil, nil, false, fmt.Errorf("/System/Library/xpc/launchd.plist missing LaunchDaemons dictionary")
		}
		d, a, err := parseLaunchdBundle(ld, penv, label)
		if err != nil {
			return nil, nil, false, err
		}
		if tree, ok := root["SystemLibraryTreeState"].(map[string]any); ok {
			serviceBundles(tree, penv, d, a, apps)
		}
		for _, jobs := range []map[string]*launchdJob{d, a} {
			for name, job := range jobs {
				if job.xpcService && overrides.domain(job.agent)[job.Label] {
					delete(jobs, name)
					continue
				}
				job.jetsam = func(app bool) (int64, error) { return jetsam(job.Label, app) }
			}
		}
		for _, of := range apps {
			for _, job := range of {
				job.jetsam = func(app bool) (int64, error) { return jetsam(job.Label, app) }
			}
		}
		return d, a, true, nil
	}
	ensureLoaded := func() error {
		if daemons != nil {
			return nil
		}
		var err error
		var bundled bool
		if daemons, agents, bundled, err = readBundle(); err != nil {
			return err
		}
		if !bundled {
			if daemons, err = read("/System/Library/LaunchDaemons", false); err != nil {
				return err
			}
			if agents, err = read("/System/Library/LaunchAgents", true); err != nil {
				return err
			}
		}
		specialPorts = hostSpecialPorts(daemons)
		readFile := func(path string) ([]byte, bool, error) {
			f, err := image.Open(rangefs.FileSystem, path)
			if err != nil || f == nil {
				return nil, false, err
			}
			data, err := f.ReadAll()
			return data, err == nil, err
		}
		loadedUsers, err := loadPasswd(readFile)
		if err != nil {
			return err
		}
		users = loadedUsers
		if embedded {
			data, ok, err := readFile("/private/etc/group")
			if err != nil {
				return err
			}
			if ok {
				memberOf = groupMembers(data)
			}
		}
		return nil
	}
	hostPort := func(which uint32) (string, error) {
		if err := ensureLoaded(); err != nil {
			return "", err
		}
		return specialPorts[which], nil
	}
	var makeGuest func(job *launchdJob, lazy bool) (*Guest, error)
	find := func(service string, system bool) (*Guest, error) {
		if err := ensureLoaded(); err != nil {
			return nil, err
		}
		job := daemons[service]
		if a := agents[service]; a != nil && !system {
			job = a
		}
		if job == nil {
			return nil, nil
		}
		return makeGuest(job, true)
	}
	jobOf := func(job *launchdJob) *Job {
		if job == nil {
			return nil
		}
		path := job.Program
		if path == "" && len(job.ProgramArguments) > 0 {
			path = job.ProgramArguments[0]
		}
		always, _ := job.KeepAlive.(bool)
		session, _ := job.LimitLoadToSessionType.(string)
		return &Job{Label: job.Label, Program: path, Arguments: job.ProgramArguments, Transactions: job.EnableTransactions, KeepAlive: always, Sockets: len(job.Sockets) > 0, Agent: job.agent, Session: session, events: job.LaunchEvents, plist: job}
	}
	// A single label may identify jobs in both domains.
	byLabel := func(label string, bundles bool) (*Job, *Job, error) {
		if err := ensureLoaded(); err != nil {
			return nil, nil, err
		}
		daemon, agent := labelled[0][label], labelled[1][label]
		if bundles {
			if job := daemons[label]; daemon == nil && job != nil && job.xpcService {
				daemon = job
			}
			if job := agents[label]; agent == nil && job != nil && job.xpcService {
				agent = job
			}
		}
		return jobOf(daemon), jobOf(agent), nil
	}
	makeGuest = func(job *launchdJob, lazy bool) (*Guest, error) {
		args := job.ProgramArguments
		path := job.Program
		if path == "" && len(args) > 0 {
			path = args[0]
		}
		if len(args) > 0 {
			args = args[1:]
		}
		g := &Guest{Executable: path, Args: args, Root: !job.agent, SystemSession: isSystemSession(job.LimitLoadToSessionType), Services: job.serviceNames(daemons, agents)}
		g.Job = jobOf(job)
		// A job of a user's domain runs as that user, whatever its plist says: UserName is of
		// the system's domain alone (launchd.plist(5)), and a Mac runs AccessibilityUIServer,
		// whose plist says "mobile", a user a Mac has not, as the user at the screen (macOS
		// 27.2, in a virtual Mac). A build of the embedded kind has its agents as it had.
		if job.UserName != "" && job.UserName != "root" && (embedded || !job.agent) {
			owner, known := users[job.UserName]
			if !known {
				return nil, nil
			}
			g.Root, g.Owner = false, &owner
			if init, set := job.InitGroups.(bool); embedded && (!set || init) {
				for _, gid := range memberOf[job.UserName] {
					if gid != owner.GID {
						g.Groups = append(g.Groups, gid)
					}
				}
				g.Groups = g.Groups[:min(len(g.Groups), 15)] // NGROUPS (16), its own among them
			}
		}
		if path == "" {
			return nil, nil
		}
		if ok, err := g.prepareProgram(openProgram, lazy); !ok || err != nil {
			return nil, err
		}
		flags := "1"
		if job.xpcService {
			flags = "8019"
		}
		if job.ext == nil && job.submitted == nil && !job.application {
			jetsamFile, err := readJetsam()
			if err != nil {
				return nil, err
			}
			entries, err := job.launchEnvironment(jetsamFile)
			if err != nil {
				return nil, err
			}
			g.Job.environment = entries
			g.Env = jobExecEnv(env, entries, flags)
			return g, nil
		}
		// Application-scoped services and manager submissions have their
		// own settings. Keep them separate from installed launchd jobs.
		vars := map[string]string{}
		if job.xpcService {
			// What the build's jetsam properties say of the bundle's own label stands over
			// these: WebKit's web content runs with MallocSpaceEfficient=0, as they say and
			// launchctl print says of it (macOS 27.3, a virtual Mac).
			vars = map[string]string{"OSLogRateLimit": "64", "MallocSpaceEfficient": "1"}
			jetsamFile, err := readJetsam()
			if err != nil {
				return nil, err
			}
			for _, version := range slices.Sorted(maps.Keys(jetsamFile)) {
				parts, _ := jetsamFile[version].(map[string]any)
				part, _ := parts["XPCService"].(map[string]any)
				overrides, _ := part["Override"].(map[string]any)
				entry, _ := overrides[job.Label].(map[string]any)
				if err := applyJetsamEnv(vars, entry); err != nil {
					return nil, fmt.Errorf("jetsam settings for %s: %w", job.Label, err)
				}
			}
		}
		// The job's own variables stand over those, once each, as of an installed job's
		// (launchEnvironment).
		// limit(unmeasured): an application's own service bundle whose EnvironmentVariables name a variable its jetsam properties set has its own value, as an installed job has; no bundle that does was seen
		maps.Copy(vars, job.EnvironmentVariables)
		delete(vars, "XPC_FLAGS")
		vars["XPC_SERVICE_NAME"] = job.Label
		var entries []string
		for _, name := range slices.Sorted(maps.Keys(vars)) {
			entries = append(entries, name+"="+vars[name])
		}
		g.Env = jobExecEnv(env, entries, flags)
		return g, nil
	}
	guestOf := func(job *launchdJob) (*Guest, error) { return makeGuest(job, false) }
	owner := func(service string) (ServiceOwner, error) {
		if err := ensureLoaded(); err != nil {
			return NoJobs, err
		}
		if job := agents[service]; job.reservesService(embedded) {
			if serviceOptions(job.MachServices[service]).quiet {
				return QuietAgents, nil
			}
			return Agents, nil
		}
		if daemons[service].reservesService(embedded) {
			return Daemons, nil
		}
		return NoJobs, nil
	}
	sockets := func() ([]SocketJob, error) {
		if err := ensureLoaded(); err != nil {
			return nil, err
		}
		var list []SocketJob
		// Both plist readers index jobs without Mach services by label too.
		for _, domain := range labelled {
			for _, label := range slices.Sorted(maps.Keys(domain)) {
				job := domain[label]
				if len(job.Sockets) == 0 || job.agent && !aquaSockets(job, embedded) {
					continue
				}
				list = append(list, SocketJob{Label: label, Agent: job.agent, Sockets: job.Sockets, Start: func() (*Guest, error) { return guestOf(job) }})
			}
		}
		return list, nil
	}
	// Keep published events with the job even before its executable is loaded.
	matched := func() ([]MatchJob, error) {
		if err := ensureLoaded(); err != nil {
			return nil, err
		}
		var list []MatchJob
		for _, jobs := range labelled {
			for _, label := range slices.Sorted(maps.Keys(jobs)) {
				job := jobs[label]
				if job.agent && !aquaEventAgent(job.LimitLoadToSessionType, embedded) {
					continue
				}
				events, _ := job.LaunchEvents["com.apple.iokit.matching"].(map[string]any)
				if len(job.LaunchEvents) == 0 {
					continue
				}
				mj := MatchJob{Label: label, Agent: job.agent, Events: job.LaunchEvents, Start: func() (*Guest, error) { return guestOf(job) }}
				for _, name := range slices.Sorted(maps.Keys(events)) {
					matching, _ := events[name].(map[string]any)
					mj.Matching = append(mj.Matching, matching)
				}
				list = append(list, mj)
			}
		}
		return list, nil
	}
	atLoad := func() ([]LoadedJob, error) {
		if err := ensureLoaded(); err != nil {
			return nil, err
		}
		var list []LoadedJob
		for _, domain := range labelled {
			for _, job := range domain {
				keep, wait := job.restartPolicy(embedded)
				seconds, _ := plistInt(job.raw["StartInterval"])
				interval := time.Duration(uint32(seconds)) * time.Second
				calendar := job.raw["StartCalendarInterval"]
				if job.RunAtLoad || keep || interval != 0 || calendar != nil {
					list = append(list, LoadedJob{
						KeepAlive: keep, StartInterval: interval, calendar: calendar, waitForDemand: wait || !keep && !job.RunAtLoad,
						Label: job.Label, Agent: job.agent, Services: job.serviceNames(daemons, agents),
						Aqua:  job.agent && aquaEventAgent(job.LimitLoadToSessionType, embedded),
						Start: func() (*Guest, error) { return guestOf(job) },
					})
				}
			}
		}
		slices.SortStableFunc(list, func(a, b LoadedJob) int { return strings.Compare(a.Label, b.Label) })
		return list, nil
	}
	// PathState is an independent trigger, even alongside an exit condition.
	paths := func() ([]pathed, error) {
		if err := ensureLoaded(); err != nil {
			return nil, err
		}
		var list []pathed
		for _, jobs := range labelled {
			for _, label := range slices.Sorted(maps.Keys(jobs)) {
				job := jobs[label]
				when, _ := job.KeepAlive.(map[string]any)
				paths := keepAliveFlags(when["PathState"])
				other := keepAliveFlags(when["OtherJobEnabled"])
				queues := launchPaths(job.raw["QueueDirectories"])
				watches := launchPaths(job.raw["WatchPaths"])
				mount, _ := job.raw["StartOnMount"].(bool)
				if !mount && len(paths) == 0 && len(other) == 0 && len(queues) == 0 && len(watches) == 0 {
					continue
				}
				_, after := when["AfterInitialDemand"].(bool)
				// An agent of the login window's session alone is not a user's: the login window's
				// agents run as root (Apple's Technical Note TN2083, "pre-login trust agents").
				// limit(divergence): the login window's domain is the system's here: an agent of the login window's session alone that launchd starts by a path has its services where the daemons' are
				// limit(unmeasured): that the login window's agents run as root is Apple's documentation (TN2083), not a measurement
				login := job.agent && isSession(job.LimitLoadToSessionType, "LoginWindow")
				list = append(list, pathed{PathJob: PathJob{
					Label: label, Paths: paths, QueueDirectories: queues, WatchPaths: watches, StartOnMount: mount,
					OtherJobEnabled: other, afterDemand: after,
					User: job.agent && !login, loginWindow: login, Start: func() (*Guest, error) {
						g, err := guestOf(job)
						if g != nil && login {
							g.Root = true
						}
						return g, err
					}}, services: job.serviceNames(daemons, agents)})
			}
		}
		return list, nil
	}
	// The service of the type Application a process finds of the images it has told launchd of.
	// An app's own service bundles, in its Contents/XPCServices, launchd reads of the app when
	// the app tells of its image, as no app is in the build's tree of what the system has: of
	// Safari, which the App cryptex has, launchctl print pid/<pid> lists its
	// com.apple.Safari.SandboxBroker among the domain's services (macOS 27.3, a virtual Mac).
	// limit(unmeasured): an app's own service bundles are read only of an app of the restore image (the system volume or a cryptex), not of one on the data volume
	scanned := map[string]bool{}
	ownBundles := func(at string) error {
		bundle, _, found := strings.Cut(at, ".app/Contents/MacOS/")
		if !found || scanned[at] || apps[at] != nil {
			return nil
		}
		scanned[at] = true
		dir := bundle + ".app/Contents/XPCServices"
		real, err := realDirectory(image, grafted(dir))
		if err != nil || real == "" {
			return err
		}
		vol, rel := imagePath(real)
		names, err := image.ReadDir(vol, rel)
		if err != nil {
			return err
		}
		var list []any
		for _, name := range names {
			if !strings.HasSuffix(name, ".xpc") {
				continue
			}
			f, err := image.Open(vol, rel+"/"+name+"/Contents/Info.plist")
			if err != nil {
				return err
			}
			if f == nil {
				continue
			}
			data, err := f.ReadAll()
			if err != nil {
				return err
			}
			var info map[string]any
			if _, err := plist.Unmarshal(data, &info); err != nil {
				return fmt.Errorf("parsing %s/%s/Contents/Info.plist: %w", dir, name, err)
			}
			program, _ := info["CFBundleExecutable"].(string)
			if program == "" {
				continue
			}
			list = append(list, map[string]any{"_executablePath": dir + "/" + name + "/Contents/MacOS/" + program, "_infoPlist": info})
		}
		serviceBundles(map[string]any{at: map[string]any{"_serviceBundles": list}}, penv, map[string]*launchdJob{}, map[string]*launchdJob{}, apps)
		for _, job := range apps[at] {
			job.jetsam = func(app bool) (int64, error) { return jetsam(job.Label, app) }
		}
		return nil
	}
	application := func(images []string, service string) (*Guest, error) {
		if err := ensureLoaded(); err != nil {
			return nil, err
		}
		for _, at := range images {
			if err := ownBundles(at); err != nil {
				return nil, err
			}
			if job := apps[at][service]; job != nil {
				g, err := guestOf(job)
				if g != nil {
					g.instances, g.joins = job.instances, job.joins
				}
				return g, err
			}
		}
		return nil, nil
	}
	// The agent of a label, as launchd would start it: nil if no agent has the label.
	agentOf := func(label string) (*Guest, error) {
		if err := ensureLoaded(); err != nil {
			return nil, err
		}
		job := labelled[1][label]
		if job == nil {
			return nil, nil
		}
		return guestOf(job)
	}
	// The job launchd makes of an app extension that a manager of processes submits (routine
	// 1007): the program's path and what the manager says of its service. As a Mac's launchd
	// says of such jobs (macOS 27.2, launchctl print of WallpaperAgent's aerials extension and
	// of chronod's widgets in a virtual Mac, and routine 712 of two of them natively): the
	// job's label is the bundle's identifier and its path the bundle; it is of the domain of
	// the process it was submitted for; its endpoints are the label and the label with each
	// additional sub-service after a dot; its arguments and environment are those submitted,
	// with XPC_SERVICE_NAME; and its priority is 30 where the build's jetsam properties have
	// none for the extension point. The second answer is why it is not known, if it is not.
	// limit(unmeasured): what a manager of processes says of an extension's service is taken only as runningboardd was seen to say it (managed by it, joining its host's session, a profile named, which confines nothing here, no watchdog, abandoning its coalition, sandbox parameters left out), and the run stops at anything else. What launchd itself does with the profile and the container it is given is not known: the container in effect on a Mac is another (the user's, where the one submitted is root's), so the process is left to sandbox itself as any does. The environment is an XPC bundle's (XPC_FLAGS as authd's), which no probe could read of an extension
	extensionOf := func(path string, service *xpcDictionary) (*Guest, string, error) {
		if err := ensureLoaded(); err != nil {
			return nil, "", err
		}
		bundle, tail, cut := strings.Cut(path, ".appex/Contents/MacOS/")
		if !cut || tail == "" || strings.Contains(tail, "/") {
			return nil, "a program that is not an extension bundle's", nil
		}
		bundle += ".appex"
		data, _, err := openProgram.read(bundle + "/Contents/Info.plist")
		if err != nil || data == nil {
			return nil, "a bundle with no Info.plist", err
		}
		var info map[string]any
		if _, err := plist.Unmarshal(writtenPlist(data), &info); err != nil {
			return nil, "", fmt.Errorf("parsing %s/Contents/Info.plist: %w", bundle, err)
		}
		label, _ := info["CFBundleIdentifier"].(string)
		version, _ := info["CFBundleVersion"].(string)
		point := ""
		for _, key := range []string{"EXAppExtensionAttributes", "NSExtension"} {
			of, _ := info[key].(map[string]any)
			for _, name := range []string{"EXExtensionPointIdentifier", "NSExtensionPointIdentifier"} {
				if id, _ := of[name].(string); id != "" && point == "" {
					point = id
				}
			}
		}
		if label == "" || point == "" {
			return nil, "a bundle whose Info.plist has no identifier or extension point", nil
		}
		job := &launchdJob{Label: label, Program: path, MachServices: map[string]any{label: true}, agent: true, xpcService: true, application: true, path: bundle,
			ext: &extensionBundle{version: version, kind: 1024}}
		job.ext.said = service
		job.service, _ = info["XPCService"].(map[string]any)
		// An extension with no kind of process said is interactive (1024, the aerials
		// extension's); "AppNonUI" is 512 (a widget's), both as routine 712 says natively.
		is := func(key string, want any) bool { return reflect.DeepEqual(service.values[key], want) }
		subs := []string{label}
		var managed []string
		for _, key := range service.keys {
			known := false
			switch v := service.values[key]; key {
			case "ServiceType":
				known = is(key, "Application")
			case "_ManagedBy":
				known = is(key, "com.apple.runningboard")
			case "_SandboxProfile":
				// The profile the extension is confined by, by name ("application" of the
				// wallpaper's and the widgets', "settings-extensions" of System Settings'
				// panes): no profile confines anything here (see limits.md).
				_, known = v.(string)
			case "JoinExistingSession", "_OmitSandboxParameters", "_AbandonCoalition":
				known = is(key, true)
			case "_LaunchWatchdogTimeOut":
				known = is(key, int64(0)) || is(key, uint64(0))
			case "Platform":
				// The platform the process is spawned as, which the kernel asks of only for
				// a program that is iOS's own (xnu's exec_mach_imgact, read and not
				// measured): such a program is not started here (see below).
				_, signed := v.(int64)
				_, unsigned := v.(uint64)
				known = signed || unsigned
			case "RunLoopType", "_SandboxContainer":
				_, known = v.(string)
			case "_MultipleInstances":
				job.instances, known = v.(bool)
			case "_ProcessType":
				if known = is(key, "AppNonUI"); known {
					job.ext.kind = 512
				}
			case "_AdditionalProperties":
				job.ext.more, known = v.(*xpcDictionary)
			case "EnvironmentVariables":
				vars, ok := v.(*xpcDictionary)
				known = ok
				job.EnvironmentVariables = map[string]string{}
				for _, name := range vars.keysOrNone() {
					text, ok := vars.values[name].(string)
					known = known && ok
					job.EnvironmentVariables[name] = text
				}
			case "ProgramArguments":
				list, ok := v.([]any)
				known = ok && len(list) > 0
				for _, each := range list {
					text, ok := each.(string)
					known = known && ok
					job.ProgramArguments = append(job.ProgramArguments, text)
				}
				known = known && job.ProgramArguments[0] == path
			case "_AdditionalSubServices":
				of, ok := v.(*xpcDictionary)
				known = ok
				for _, name := range of.keysOrNone() {
					known = known && reflect.DeepEqual(of.values[name], true)
					subs = append(subs, label+"."+name)
					job.MachServices[label+"."+name] = true
				}
			case "_ManagedBy_Services":
				list, ok := v.([]any)
				known = ok
				for _, each := range list {
					text, ok := each.(string)
					known = known && ok
					managed = append(managed, text)
				}
			}
			if !known {
				return nil, fmt.Sprintf("a service whose %s is %v", key, service.values[key]), nil
			}
		}
		slices.Sort(subs)
		slices.Sort(managed)
		// Its manager manages its endpoints, or some of them (System Settings' panes have one
		// more, for their views, that the manager is not given).
		unmanaged := slices.ContainsFunc(managed, func(name string) bool { return !slices.Contains(subs, name) })
		job.ext.managed = managed
		// A PlugInKit extension's service names none it manages (_ManagedBy_Services): the
		// manager is given each endpoint's port (see extensionAttrs).
		// limit(unmeasured): which endpoints' ports launchd gives the manager of an extension whose service names none it manages is not known (no probe may manage jobs); all are given
		if unmanaged || len(job.ProgramArguments) == 0 || !is("ServiceType", "Application") || !is("_ManagedBy", "com.apple.runningboard") {
			return nil, fmt.Sprintf("a service managed for %v, with the endpoints %v", managed, subs), nil
		}
		// The priority: the build's jetsam properties' for the extension point, or 30.
		// limit(unmeasured): an extension's jetsam priority is 30 as measured of two (the aerials wallpaper's and a widget's, whose extension points the jetsam properties give none); one whose extension point the properties give a priority is given that, which was not measured
		job.ext.priority = 30
		jetsamFile, err := readJetsam()
		if err != nil {
			return nil, "", err
		}
		if jetsamFile == nil {
			return nil, "no jetsam properties for extension priority", nil
		}
		for _, version := range slices.Sorted(maps.Keys(jetsamFile)) {
			parts, _ := jetsamFile[version].(map[string]any)
			of, _ := parts["Extension"].(map[string]any)
			overrides, _ := of["Override"].(map[string]any)
			entry, _ := overrides[point].(map[string]any)
			if raw, has := entry["JetsamPriority"]; has {
				n, ok := plistInt(raw)
				if !ok {
					return nil, "an extension point whose jetsam priority is no number", nil
				}
				job.ext.priority = n
			}
		}
		g, err := guestOf(job)
		if g == nil || err != nil {
			return nil, "a program the build has not", err
		}
		if platform, err := platformOf(g.Image); err != nil || platform == 2 {
			return nil, "a program that is iOS's own, or whose platform is not read", err
		}
		g.instances = job.instances
		return g, "", nil
	}
	// The job launchd makes of an app that a manager of processes submits whole (routine 1000):
	// what runningboardd says of an app the Dock or the Finder opens, as it was seen to say it
	// of System Settings (macOS 27.2.1). A Mac's launchd has such a job in the user's domain by
	// the label it was given, "submitted by runningboardd", its program, arguments, working
	// directory and environment as given, of spawn type app and role ui (launchctl print of
	// System Settings in a virtual Mac, macOS 27.2). The second answer is why it is not known.
	// limit(unmeasured): what a manager of processes says of an app's job is taken only as runningboardd was seen to say it of an app opened from the Dock; anything else it says is not known and the job not made
	// limit(diverge): an app's job that is to wait for a debugger (WaitForDebugger, which a Mac's launchd starts suspended) is started running
	submittedOf := func(plist *xpcDictionary) (*Guest, string, error) {
		if err := ensureLoaded(); err != nil {
			return nil, "", err
		}
		job := &launchdJob{MachServices: map[string]any{}, agent: true, submitted: plist}
		is := func(key string, want any) bool { return reflect.DeepEqual(plist.values[key], want) }
		number := func(v any) bool {
			_, signed := v.(int64)
			_, unsigned := v.(uint64)
			return signed || unsigned
		}
		for _, key := range plist.keys {
			known := false
			switch v := plist.values[key]; key {
			case "ProcessType":
				known = is(key, "App")
			case "_ManagedBy":
				known = is(key, "com.apple.runningboard")
			case "EnableTransactions", "EnablePressuredExit":
				known = is(key, false)
			case "AbandonProcessGroup":
				known = is(key, true)
			case "WorkingDirectory":
				known = is(key, "/")
			case "Platform", "ThrottleInterval", "InitialTaskRole", "ExitTimeOut", "_LaunchType":
				known = number(v)
			case "_DisablePointerAuth", "WaitForDebugger", "MaterializeDatalessFiles":
				_, known = v.(bool)
			case "CFBundleIdentifier", "_ResourceCoalition", "_BundlePath":
				_, known = v.(string)
			case "BinaryOrderPreference":
				// The architectures of a universal program to start, in the order preferred
				// (posix_spawnattr_setarchpref_np's). One whose first is any CPU type
				// (CPU_TYPE_ANY, -1) the kernel grades as it does a spawn without one (xnu
				// kern_exec.c, exec_fat_imgact and exec_mach_imgact), as runningboardd was seen
				// to give it of Setup Assistant at a user's first login.
				list, ok := v.([]any)
				if ok && len(list) > 0 {
					first, _ := list[0].(*xpcDictionary)
					known = first != nil && len(first.keys) == 2 && reflect.DeepEqual(first.values["CPUType"], int64(-1)) && number(first.values["CPUSubtype"])
				}
			case "_AdditionalProperties":
				_, known = v.(*xpcDictionary)
			case "MachServices":
				of, ok := v.(*xpcDictionary)
				known = ok && len(of.keys) == 0
			case "LimitLoadToSessionType":
				list, ok := v.([]any)
				known = ok && slices.Contains(list, any("Aqua"))
			case "SpawnConstraint":
				// A launch constraint, of which the one form seen is read: the code directory
				// hash of what is started is to be one of those listed, {cdhash: {$in: [...]}}
				// (Apple's documentation of launch constraints; runningboardd submits Books,
				// Maps and Weather so, with a hash for each architecture of the app's program).
				if of, ok := v.(*xpcDictionary); ok && len(of.keys) == 1 {
					if in, ok := of.values["cdhash"].(*xpcDictionary); ok && len(in.keys) == 1 {
						list, _ := in.values["$in"].([]any)
						known = len(list) > 0
						for _, each := range list {
							hash, ok := each.([]byte)
							known = known && ok && len(hash) == 20
							job.cdhashes = append(job.cdhashes, hex.EncodeToString(hash))
						}
					}
				}
			case "Label":
				job.Label, known = v.(string)
			case "Program":
				job.Program, known = v.(string)
			case "EnvironmentVariables":
				vars, ok := v.(*xpcDictionary)
				known = ok
				job.EnvironmentVariables = map[string]string{}
				for _, name := range vars.keysOrNone() {
					text, ok := vars.values[name].(string)
					known = known && ok
					job.EnvironmentVariables[name] = text
				}
			case "ProgramArguments":
				list, ok := v.([]any)
				known = ok && len(list) > 0
				for _, each := range list {
					text, ok := each.(string)
					known = known && ok
					job.ProgramArguments = append(job.ProgramArguments, text)
				}
			}
			if !known {
				return nil, fmt.Sprintf("a job whose %s is %v", key, plist.values[key]), nil
			}
		}
		bundle, _ := plist.values["_BundlePath"].(string)
		if job.Label == "" || job.Program == "" || len(job.ProgramArguments) == 0 || job.ProgramArguments[0] != job.Program || !is("ProcessType", "App") ||
			!is("_ManagedBy", "com.apple.runningboard") || bundle == "" || !strings.HasPrefix(job.Program, bundle+"/") {
			return nil, "a job that is not an app's of a bundle, with its label, its program and its arguments", nil
		}
		job.path = bundle
		g, err := guestOf(job)
		if g == nil || err != nil {
			return nil, "a program the build has not", err
		}
		if platform, err := platformOf(g.Image); err != nil || platform == 2 {
			return nil, "a program that is iOS's own, or whose platform is not read", err
		}
		return g, "", nil
	}
	return find, hostPort, owner, sockets, atLoad, paths, application, byLabel, agentOf, extensionOf, submittedOf, matched
}

// loadSystemVersionSysctls reads kern.iossupportversion and kern.osproductversioncompat from the
// release's /System/Library/CoreServices/SystemVersion.plist (and SystemVersionCompat.plist on
// macOS). On macOS 26+ where SystemVersionCompat.plist is absent, kern.osproductversioncompat is
// an empty string (measured natively on macOS 27.2.1); on iOS the kernel does not expose it.
func loadSystemVersionSysctls(readFile func(string) ([]byte, bool, error), embedded bool) (map[string]string, error) {
	out := map[string]string{}
	if data, ok, err := readFile("/System/Library/CoreServices/SystemVersion.plist"); err != nil {
		return nil, err
	} else if ok {
		var sv map[string]any
		if _, err := plist.Unmarshal(data, &sv); err != nil {
			return nil, fmt.Errorf("parsing /System/Library/CoreServices/SystemVersion.plist: %w", err)
		}
		if s, _ := sv["iOSSupportVersion"].(string); s != "" {
			out["iossupportversion"] = s
		}
	}
	if !embedded {
		if data, ok, err := readFile("/System/Library/CoreServices/SystemVersionCompat.plist"); err != nil {
			return nil, err
		} else if ok {
			var compat map[string]any
			if _, err := plist.Unmarshal(data, &compat); err != nil {
				return nil, fmt.Errorf("parsing /System/Library/CoreServices/SystemVersionCompat.plist: %w", err)
			}
			s, _ := compat["ProductVersion"].(string)
			out["osproductversioncompat"] = s
		} else {
			out["osproductversioncompat"] = ""
		}
	}
	return out, nil
}

// passwdTemplateReader lazily reads and caches the release's template passwd or master.passwd from
// /System/Library/Templates/Data/private/etc/ (SSV macOS 11+), falling back to /private/etc/ (iOS
// and pre-SSV macOS).
func passwdTemplateReader(readFile func(string) ([]byte, bool, error)) func(bool) ([]byte, error) {
	var once [2]sync.Once
	var cached [2][]byte
	var cachedErr [2]error
	paths := [2][]string{
		{"/System/Library/Templates/Data/private/etc/passwd", "/private/etc/passwd"},
		{"/System/Library/Templates/Data/private/etc/master.passwd", "/private/etc/master.passwd"},
	}
	return func(master bool) ([]byte, error) {
		idx := 0
		if master {
			idx = 1
		}
		once[idx].Do(func() {
			for _, p := range paths[idx] {
				data, ok, err := readFile(p)
				if err != nil {
					cachedErr[idx] = err
					return
				}
				if ok {
					cached[idx] = data
					return
				}
			}
		})
		return cached[idx], cachedErr[idx]
	}
}

// groupMembers reads a group file: for each user, the groups that name it a member, in the
// file's order, as getgrouplist gives them after the user's own.
func groupMembers(data []byte) map[string][]uint32 {
	members := map[string][]uint32{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 || strings.HasPrefix(line, "#") {
			continue
		}
		gid, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || gid < 0 {
			continue
		}
		for _, name := range strings.Split(fields[3], ",") {
			if name = strings.TrimSpace(name); name != "" && !slices.Contains(members[name], uint32(gid)) {
				members[name] = append(members[name], uint32(gid))
			}
		}
	}
	return members
}

// loadPasswd reads the release's user table from /private/etc/passwd (iOS and pre-SSV macOS) or,
// on sealed-system-volume macOS (11+), /System/Library/Templates/Data/private/etc/passwd.
func loadPasswd(readFile func(string) ([]byte, bool, error)) (map[string]Owner, error) {
	users := map[string]Owner{}
	for _, passwdPath := range []string{"/private/etc/passwd", "/System/Library/Templates/Data/private/etc/passwd"} {
		data, ok, err := readFile(passwdPath)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if fields := strings.Split(line, ":"); len(fields) >= 4 && !strings.HasPrefix(line, "#") {
				uid, err1 := strconv.ParseUint(fields[2], 10, 32)
				gid, err2 := strconv.ParseUint(fields[3], 10, 32)
				if err1 == nil && err2 == nil {
					users[fields[0]] = Owner{uint32(uid), uint32(gid)}
				}
			}
		}
		break
	}
	return users, nil
}

// alwaysOnDemand names the services that system libraries and frameworks
// can message without a run opting in. The release's plists select the
// providers in each domain. iOS preferences also use the system daemon.
var alwaysOnDemand = []string{
	"com.apple.bsd.dirhelper",
	"com.apple.FSEvents",
	"com.apple.containermanagerd",
	"com.apple.containermanagerd.system",
	"com.apple.system.notification_center",
	"com.apple.distributed_notifications@*",
	"com.apple.fonts",
	"com.apple.fontservicesd",
	"com.apple.cfprefsd.*",
	"com.apple.systemstatus",
	"com.apple.systemstatus.publisher",
	"com.apple.systemstatus.activityattribution",
}

// macOnDemand names those of macOS's beside them. CoreServices opens a Disk Arbitration session,
// and diskarbitrationd needs configd's dynamic store before it can serve that session.
var macOnDemand = []string{
	"com.apple.CoreServices.coreservicesd",
	"com.apple.DiskArbitration.diskarbitrationd",
	"com.apple.SystemConfiguration.configd",
	"org.cups.cupsd",
}

// macIdentityOnDemand names those that start only on a Mac with an identity and its devices.
var macIdentityOnDemand = []string{
	"com.apple.authd",
	"com.apple.system.opendirectoryd.*", // users and groups
	"com.apple.PowerManagement.control",
	"com.apple.pasteboard.1",
	"com.apple.ctkd.*",
	"com.apple.mobile.keybagd.UserManager.xpc", // usermanagerd (keybagd is started at load)
	"com.apple.secinitd",
	"com.apple.trustd*",
	"com.apple.mDNSResponder*",
}

// macIdentityAtLoad names, by their labels, the jobs that launchd is to start as it loads them
// (RunAtLoad), as a Mac has at boot, on a Mac with an identity and its devices. keybagd's own start
// asks for the chip's identity. launchservicesd hands out the application numbers that an
// application's process asks for as it starts (AppSSOAgent, coreautha and NetAuthAgent abort
// without one); a Mac has started it at boot (launchctl print, macOS 27.2).
var macIdentityAtLoad = []string{"com.apple.mobile.keybagd", "com.apple.coreservices.launchservicesd"}

// macIdentityBootWaited names those of macIdentityAtLoad that the run's programs wait for
// (LoadedJob.Boot). keybagd takes messages before it has made the queue it hands them to, so one
// that a client it serves sent as it starts can end it by a signal. launchservicesd is not waited for: a message sent to it before it checks in waits for
// it in its port, as on a Mac.
var macIdentityBootWaited = []string{"com.apple.mobile.keybagd"}

// plistInt is a number of a plist, whichever kind of whole number it was read as.
func plistInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case uint64:
		return int64(n), true
	case int:
		return int64(n), true
	}
	return 0, false
}

// writtenPlist is a property list's bytes as the parser here takes them. Apple's reads an XML
// one whose text has control characters XML does not allow (plutil says NeptuneOneWallpaper's
// Info.plist, whose copyright line has a U+0003, is OK), which Go's XML does not, so they are
// left out of one written as XML. A binary one is as it is.
//
// limit(diverge): a control character in the text of a bundle's XML Info.plist, which Apple's parser keeps, is left out of what is read of it
func writtenPlist(data []byte) []byte {
	if !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n\xef\xbb\xbf"), []byte("<")) {
		return data
	}
	clean := func(b byte) bool { return b < 0x20 && b != '\t' && b != '\n' && b != '\r' }
	if bytes.IndexFunc(data, func(r rune) bool { return r < 0x80 && clean(byte(r)) }) < 0 {
		return data
	}
	out := make([]byte, 0, len(data))
	for _, b := range data {
		if !clean(b) {
			out = append(out, b)
		}
	}
	return out
}

// matchesAny is whether one of the patterns (path.Match's) matches name.
func matchesAny(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool { ok, _ := pathpkg.Match(pattern, name); return ok })
}
