package emulator

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
	"github.com/KishanBagaria/ipswrun/rangefs"
)

// WarmOptions configures what WarmBuild boots and exercises before capturing a Snapshot.
type WarmOptions struct {
	// Kexts preloads kernel extensions into kextHost before snapshotting (supported: "iosurface", "fairplay").
	Kexts []string
	// Services pre-launches launchd jobs providing these Mach service names and waits until idle.
	Services []string
	// Guest, when non-nil, runs as a temporary foreground warmup process (e.g. to trigger on-demand
	// daemons) and is removed after exit before capturing the Snapshot.
	Guest *Guest
}

// RunUntilIdle runs m in warmup mode until warmTarget (if non-nil) exits and all daemons and
// timers settle into an idle waiting state (no runnable threads and no pending timers within the
// short startup window).
func (m *Machine) RunUntilIdle(timeout time.Duration, warmTarget *Process) error {
	return m.run(timeout, true, warmTarget)
}

// WarmBuild boots daemons, services, kernel extensions, and an optional warmup guest on image,
// waits for the machine to settle cleanly into an idle state, captures a reusable Snapshot, and
// closes the transient warmup Machine.
func WarmBuild(image *rangefs.Image, run Run, opts WarmOptions) (*Snapshot, *dyldcache.Cache, error) {
	if run.Timeout <= 0 {
		run.Timeout = 30 * time.Second
	}
	var ownedHome string
	if run.Home == "" {
		d, err := os.MkdirTemp("", "ipswrun-warm-home-*")
		if err != nil {
			return nil, nil, err
		}
		ownedHome = d
		run.Home = d
		defer os.RemoveAll(ownedHome)
	}

	pb, err := prepareBuild(image, run)
	if err != nil {
		return nil, nil, err
	}
	mounts, ownedOverlayDir, err := pb.prepareMounts(image, run)
	if err != nil {
		return nil, pb.cache, err
	}
	identity, err := resolveRunIdentity(run, image.Device(), ownedOverlayDir)
	if err != nil {
		if ownedOverlayDir != "" {
			_ = os.RemoveAll(ownedOverlayDir)
		}
		return nil, pb.cache, err
	}
	cfg := pb.machineConfig(run, mounts)
	cfg.Identity = identity
	cfg.DeviceTree = image.DeviceTree
	cfg.ChipBoard = image.ChipBoard
	cfg.KernelCache = image.KernelCache
	cfg.KernelReading = image.KernelReading
	cfg.TrustCaches = image.TrustCaches

	m, err := NewMachine(cfg)
	if err != nil {
		if ownedOverlayDir != "" {
			_ = os.RemoveAll(ownedOverlayDir)
		}
		return nil, pb.cache, err
	}
	if ownedOverlayDir != "" {
		m.ownedDirs = append(m.ownedDirs, ownedOverlayDir)
	}
	defer m.Close()

	// Warm requested kernel extensions inside the EL0 kernelcache host.
	for _, kname := range opts.Kexts {
		switch strings.ToLower(strings.TrimSpace(kname)) {
		case "":
		case "iosurface":
			if k := m.ensureKext(nil); k == nil {
				return nil, pb.cache, errors.New("warm-kext iosurface: release has no compatible MH_FILESET kernelcache")
			}
		case "fairplay":
			k := m.ensureKext(nil)
			if k == nil {
				return nil, pb.cache, errors.New("warm-kext fairplay: release has no compatible MH_FILESET kernelcache")
			}
			var fpErr error
			func() {
				defer guard(&fpErr)
				m.startDriverOf(nil, "com_apple_driver_FairPlayIOKit")
			}()
			if fpErr != nil {
				return nil, pb.cache, fpErr
			}
		default:
			return nil, pb.cache, fmt.Errorf("unknown warm kext %q (supported: iosurface, fairplay)", kname)
		}
	}

	m.warming = true
	read := map[string][]byte{}
	startedLabels := map[string]bool{}

	for _, d := range run.Daemons {
		d.Env = pb.env
		if d, err = pb.readSystem(d, read); err != nil {
			return nil, pb.cache, err
		}
		if _, err := m.Spawn(d); err != nil {
			return nil, pb.cache, fmt.Errorf("%s: %w", d.Executable, err)
		}
		if d.Job != nil {
			startedLabels[d.Job.Label] = true
		}
	}

	// Pre-start explicitly requested launchd services in system/user domain.
	for _, svc := range opts.Services {
		if s := m.services[svc]; s != nil && s.provider != nil && !s.provider.exited {
			continue
		}
		g, lerr := pb.launch(svc, true)
		if lerr != nil {
			return nil, pb.cache, fmt.Errorf("warm service %s: %w", svc, lerr)
		}
		if g == nil {
			g, lerr = pb.launch(svc, false)
			if lerr != nil {
				return nil, pb.cache, fmt.Errorf("warm service %s: %w", svc, lerr)
			}
		}
		if g == nil {
			return nil, pb.cache, fmt.Errorf("warm service %s: no launchd provider found (check --on-demand)", svc)
		}
		if g.Job != nil && startedLabels[g.Job.Label] {
			continue
		}
		gg, rerr := pb.readSystem(*g, read)
		if rerr != nil {
			return nil, pb.cache, rerr
		}
		if _, err := m.Spawn(gg); err != nil {
			return nil, pb.cache, fmt.Errorf("warm service %s (%s): %w", svc, gg.Executable, err)
		}
		if g.Job != nil {
			startedLabels[g.Job.Label] = true
		}
	}

	var warmProc *Process
	if opts.Guest != nil && opts.Guest.Executable != "" {
		wg := *opts.Guest
		if len(wg.Env) == 0 {
			wg.Env = pb.env
		}
		if wg, err = pb.readSystem(wg, read); err != nil {
			return nil, pb.cache, err
		}
		if warmProc, err = m.Spawn(wg); err != nil {
			return nil, pb.cache, fmt.Errorf("warm guest %s: %w", wg.Executable, err)
		}
	}

	if err := m.RunUntilIdle(run.Timeout, warmProc); err != nil {
		return nil, pb.cache, err
	}

	// Detach temporary warmup process so instantiated runs start cleanly with their own Main guest.
	if warmProc != nil {
		warmProc.Close()
		m.procs = slices.DeleteFunc(m.procs, func(x *Process) bool { return x == warmProc })
		delete(m.jobHandles, warmProc)
		delete(m.jobMonitors, warmProc)
		if m.running == warmProc {
			if len(m.procs) > 0 {
				m.running = m.procs[0]
			} else {
				m.running = nil
			}
		}
	}
	m.hasMain = false
	m.warming = false

	snap, err := m.Snapshot()
	if err != nil {
		return nil, pb.cache, err
	}
	return snap, pb.cache, nil
}

// RunFromSnapshot instantiates a clean Machine from snap (backed by the build in image and an
// isolated CoW overlay over snap's base mounts/data), spawns run's Main guest (and any additional
// Daemons), and executes until Main exits. The returned Machine must be closed by the caller.
func RunFromSnapshot(image *rangefs.Image, run Run, snap *Snapshot) (*Machine, *dyldcache.Cache, error) {
	if snap == nil {
		return nil, nil, errors.New("RunFromSnapshot: nil snapshot")
	}
	pb, err := prepareBuildWithSnapshot(image, run, snap)
	if err != nil {
		return nil, nil, err
	}
	templates := make(map[string]func(string) (TemplateEntry, error), len(snap.state.Mounts))
	needFallbackTemplates := false
	for _, sm := range snap.state.Mounts {
		if !sm.HasHome && sm.Data {
			if sm.TemplateAt != "" {
				templates[canonical(sm.Guest)] = volumeTemplate(image, sm.TemplateAt)
			} else {
				needFallbackTemplates = true
			}
		}
	}
	if needFallbackTemplates {
		fallback, err := dataVolumeTemplates(image, pb.cache.Platform.Embedded())
		if err != nil {
			return nil, pb.cache, err
		}
		for g, fn := range fallback {
			if _, exists := templates[g]; !exists {
				templates[g] = fn
			}
		}
	}
	var identity *Identity
	if run.Identity && snap.state.Identity == nil {
		identity, err = resolveRunIdentity(run, image.Device(), "")
		if err != nil {
			return nil, pb.cache, err
		}
	}
	skipSettle := run.SkipSettle || (run.Home == "" && run.Data == "" && len(run.Mounts) == 0 && len(run.Daemons) == 0 && !run.Trace && !run.Network)
	scfg := SnapshotRunConfig{
		Backend:         run.Backend,
		CPUs:            run.CPUs,
		Unicorn:         run.Unicorn,
		Identity:        identity,
		Home:            run.Home,
		Data:            run.Data,
		Mounts:          run.Mounts,
		Hooks:           run.Hooks,
		Templates:       templates,
		SkipSettle:      skipSettle,
		Cache:           pb.cache,
		CacheDir:        pb.guestDir,
		Dyld:            pb.dyld,
		System:          pb.system,
		Program:         pb.program,
		Passwd:          pb.passwd,
		Launch:          pb.launch,
		AppService:      pb.appService,
		SocketJobs:      pb.socketJobs,
		AtLoad:          pb.atLoad,
		HostSpecialPort: pb.hostPort,
		ServiceOwner:    pb.serviceOwner,
		JobByLabel:      pb.jobByLabel,
		Drivers:         run.Drivers,
		DeviceTree:      image.DeviceTree,
		ChipBoard:       image.ChipBoard,
		KernelCache:     image.KernelCache,
		KernelReading:   image.KernelReading,
		TrustCaches:     image.TrustCaches,
		Stdout:          run.Stdout,
		Stderr:          run.Stderr,
		Trace:           run.Trace,
		Survey:          run.Survey,
		Network:         run.Network,
		Terminal:        run.Terminal,
		OS:              pb.osInfo,
	}

	m, err := snap.Instantiate(scfg)
	if err != nil {
		return nil, pb.cache, err
	}

	read := map[string][]byte{}
	if !m.hasMain {
		if run.Executable == "" {
			return m, pb.cache, errors.New("RunFromSnapshot: snapshot has no main process and run.Executable is empty")
		}
		mainGuest, rerr := pb.readSystem(Guest{
			Executable: run.Executable,
			Args:       run.Args,
			Env:        pb.env,
			Services:   run.Services,
			Root:       run.Root,
		}, read)
		if rerr != nil {
			return m, pb.cache, rerr
		}
		if _, err := m.Spawn(mainGuest); err != nil {
			return m, pb.cache, fmt.Errorf("%s: %w", mainGuest.Executable, err)
		}
	}
	for _, d := range run.Daemons {
		d.Env = pb.env
		if d, err = pb.readSystem(d, read); err != nil {
			return m, pb.cache, err
		}
		if _, err := m.Spawn(d); err != nil {
			return m, pb.cache, fmt.Errorf("%s: %w", d.Executable, err)
		}
	}

	return m, pb.cache, m.Run(run.Timeout)
}
