package emulator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/KishanBagaria/ipswrun/dyldcache"
	"github.com/KishanBagaria/ipswrun/rangefs"
)

var errRestoreDiskSnapshot = errors.New("snapshots do not preserve the restore disk attachment")

// errSnapshotBootedWithoutIdentity is a snapshot whose machine made its device tree with no
// identity, given one now: the boot loader puts a device's identity in the tree (its serial
// numbers, its UUID, made of the ECID), which the I/O Registry is and the kernel is handed, so
// what the saved processes, the platform expert and the drivers that started read of it has none,
// and AppleMobileFileIntegrity panics without it as it starts.
var errSnapshotBootedWithoutIdentity = errors.New("the snapshot's machine made its device tree without an identity, which the tree holds: save the snapshot with --identity, or run it without")

// takesIdentity says whether the snapshot can be given an identity it was saved without: only
// if its machine had not yet made the device tree.
func (s *Snapshot) takesIdentity() error {
	if s.state.Identity == nil && s.state.IORootID != 0 {
		return errSnapshotBootedWithoutIdentity
	}
	return nil
}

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
func (m *Machine) RunUntilIdle(timeout time.Duration, warmTarget *Process) (err error) {
	m.thread.do(func() { err = m.runThere(timeout, true, warmTarget) })
	return err
}

// WarmKexts are the kernel extensions WarmOptions.Kexts may name.
var WarmKexts = []string{"iosurface", "fairplay"}

// Use the same service reservations and check-in state as an on-demand
// launch. WarmBuild needs the initial process before RunUntilIdle.
func (m *Machine) warmService(name string, g *Guest) (err error) {
	defer guard(&err)
	user := g.Job != nil && g.Job.Agent
	for _, provided := range g.Services {
		if at := m.liveProvider(provided, user); at != nil {
			return fmt.Errorf("service %s already provided by %s", provided, at.exePath)
		}
	}
	m.demand(nil, name, g, user)
	m.flushDeferred()
	return nil
}

// WarmBuild boots daemons, services, kernel extensions, and an optional warmup guest on image,
// waits for the machine to settle cleanly into an idle state, captures a reusable Snapshot, and
// closes the transient warmup Machine. With no Timeout it has 30 seconds to settle. run.Stdin is
// opts.Guest's: with no such guest it is left for the runs the snapshot is for.
func WarmBuild(ctx context.Context, image *rangefs.Image, run Run, opts WarmOptions) (snap *Snapshot, cache *dyldcache.Cache, err error) {
	if ctx.Err() != nil {
		return nil, nil, canceled(ctx, nil)
	}
	if opts.Guest == nil {
		run.Stdin = nil
	}
	thread, err := threadFor(run.Backend)
	if err != nil {
		return nil, nil, err
	}
	defer thread.end()
	owned, err := run.ownDirs()
	if err != nil {
		return nil, nil, err
	}
	defer removeAll(owned) // the snapshot has its own copy of what is in them
	thread.do(func() { snap, cache, err = warmBuild(ctx, image, run, opts) })
	return snap, cache, err
}

func warmBuild(ctx context.Context, image *rangefs.Image, run Run, opts WarmOptions) (*Snapshot, *dyldcache.Cache, error) {
	if run.RestoreDisk {
		return nil, nil, errRestoreDiskSnapshot
	}
	if run.Timeout <= 0 {
		run.Timeout = 30 * time.Second
	}
	pb, err := prepareBuild(image, run)
	if err != nil {
		return nil, nil, err
	}
	if ctx.Err() != nil {
		return nil, pb.cache, canceled(ctx, nil)
	}
	m, err := pb.newMachine(image, run)
	if err != nil {
		return nil, pb.cache, err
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
			return nil, pb.cache, fmt.Errorf("unknown warm kext %q (supported: %s)", kname, strings.Join(WarmKexts, ", "))
		}
	}

	if ctx.Err() != nil {
		return nil, pb.cache, canceled(ctx, nil)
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
			startedLabels[jobKey(d.Job.Label, d.Job.Agent)] = true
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
		if g.Job != nil && g.Job.Agent {
			if s := m.userServices[svc]; s != nil && s.provider != nil && !s.provider.exited && s.provider.isJob(jobKey(g.Job.Label, true)) {
				continue
			}
		}
		if g.Job != nil && startedLabels[g.Job.key()] {
			continue
		}
		gg, rerr := pb.readSystem(*g, read)
		if rerr != nil {
			return nil, pb.cache, rerr
		}
		if err := m.warmService(svc, &gg); err != nil {
			return nil, pb.cache, fmt.Errorf("warm service %s (%s): %w", svc, gg.Executable, err)
		}
		if g.Job != nil {
			startedLabels[g.Job.key()] = true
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

	if err := m.runUntil(ctx, func() error { return m.RunUntilIdle(run.Timeout, warmProc) }); err != nil {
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
//
// The run ends when ctx is done, as RunBuild's does. An empty Home or Data is the snapshot's own.
func RunFromSnapshot(ctx context.Context, image *rangefs.Image, run Run, snap *Snapshot) (*Machine, *dyldcache.Cache, error) {
	if ctx.Err() != nil {
		return nil, nil, canceled(ctx, nil)
	}
	run.SkipSettle = run.SkipSettle || run.ephemeral()
	var owned []string
	if run.Identity && run.Data == "" && snap != nil && snap.state.Identity == nil && run.hasDataVolume(snap) {
		// The identity made for the snapshot is kept in the writable upper of its data volume.
		if err := newDir(&run.Data, "data", &owned); err != nil {
			return nil, nil, err
		}
	}
	return onThread(run.Backend, owned, func() (*Machine, *dyldcache.Cache, error) { return runFromSnapshot(ctx, image, run, snap) })
}

func runFromSnapshot(ctx context.Context, image *rangefs.Image, run Run, snap *Snapshot) (*Machine, *dyldcache.Cache, error) {
	if run.RestoreDisk {
		return nil, nil, errRestoreDiskSnapshot
	}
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
		if err := snap.takesIdentity(); err != nil {
			return nil, pb.cache, err
		}
		identity, err = resolveRunIdentity(run, image.Device(), "")
		if err != nil {
			return nil, pb.cache, err
		}
	}
	scfg := SnapshotRunConfig{Config: pb.machineConfig(image, run, run.Mounts), Templates: templates}
	scfg.Identity = identity

	if ctx.Err() != nil {
		return nil, pb.cache, canceled(ctx, nil)
	}
	m, err := snap.Instantiate(scfg)
	if err != nil {
		return nil, pb.cache, err
	}
	if identity != nil { // given now: the jobs that start because it has one are started as loaded
		if err := m.startLoadedToo(pb.identityLoad); err != nil {
			return m, pb.cache, err
		}
	}

	read := map[string][]byte{}
	if !m.hasMain {
		if run.Executable == "" {
			return m, pb.cache, errors.New("RunFromSnapshot: snapshot has no main process and run.Executable is empty")
		}
		mainGuest, rerr := pb.readSystem(Guest{
			Executable: run.Executable,
			Dir:        run.Dir,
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

	return m, pb.cache, m.runUntil(ctx, func() error { return m.Run(run.limit()) })
}
