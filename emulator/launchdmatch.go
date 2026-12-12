package emulator

import (
	"maps"
	"slices"
)

// A Mac's launchd starts some daemons when a service appears in the I/O Registry: a job's
// LaunchEvents of the com.apple.iokit.matching stream are matching dictionaries, and the job
// is started when a service matches one (AppleVirtualPlatformHIDBridge, when a virtual Mac's
// keyboard or trackpad is there). A run has launchd do so for the daemons it names
// (Config.MatchJobs).
//
// limit(diverge): on a Mac it is UserEventAgent's com.apple.iokit.matching plugin that watches
// the registry and hands launchd the event; here launchd starts the job itself, and the job is
// not handed the event (none of macOS 27.2 that matches a service of a kext asks for it).
// limit(diverge): a job is started once in a run; a Mac's is started again by a later match
// after it has exited.

// Validate before subscribing so unknown predicates never become class-only matches.
// limit(unmeasured): IOMatchAll=true does not change IOService property existence matching on a Mac. UserEventAgent event delivery with this flag was not measured.
func matchJobClass(matching map[string]any) (string, bool) {
	class, _ := matching["IOProviderClass"].(string)
	for key, v := range matching {
		switch key {
		case "IOProviderClass":
		case "IOPropertyExistsMatch":
			if name, ok := v.(string); !ok || name == "" {
				return "", false
			}
		case "IOMatchLaunchStream", "IOMatchAll":
			if on, ok := v.(bool); !ok || !on {
				return "", false
			}
		default:
			return "", false
		}
	}
	return class, class != ""
}

// loadMatchJobs has launchd know the daemons it starts by a match in the I/O Registry, once,
// as the first program starts, and starts those whose service is there already.
func (m *Machine) loadMatchJobs() {
	if m.matchLoaded || m.cfg.MatchJobs == nil {
		return
	}
	m.matchLoaded = true
	jobs, err := away(m.clock, m.cfg.MatchJobs)
	if err != nil {
		stopf("looking for the build's daemons that an I/O Registry match starts: %v", err)
	}
	for _, job := range jobs {
		for _, matching := range job.Matching {
			if _, ok := matchJobClass(matching); !ok {
				stopKind(StopUnimplemented, "launchd: %s has an unsupported I/O Registry match %v", job.Label, matching)
			}
		}
	}
	m.matchJobs = jobs
	m.resourcesRegistered(nil)
	if k := m.kext; k != nil {
		for _, obj := range slices.Sorted(maps.Keys(k.registered)) {
			m.serviceRegistered(k, obj)
		}
	}
}

// serviceRegistered is a service's registration (IOService::registerService): launchd starts
// the daemons that a match of it starts.
func (m *Machine) serviceRegistered(k *kextHost, obj uint64) {
	m.startMatching(k.caller, func(d map[string]any) bool {
		class := d["IOProviderClass"].(string)
		if class == resourcesClass || !k.isSubclassOf(obj, class) {
			return false
		}
		name, exists := d["IOPropertyExistsMatch"]
		if !exists {
			return true
		}
		// Let this release's IOService::passiveMatch obtain the properties
		// (including IOUserServiceProperties) from the actual service.
		passive := k.symByName["__ZN9IOService12passiveMatchEP12OSDictionaryb"]
		if passive == 0 {
			stopKind(StopUnimplemented, "launchd: IOService::passiveMatch unavailable for %v", d)
		}
		dict := k.goToOSObject(map[string]any{"IOProviderClass": class, "IOPropertyExistsMatch": name})
		if dict == 0 {
			stopKind(StopUnimplemented, "launchd: cannot build I/O Registry match %v", d)
		}
		defer k.releaseOSObject(dict)
		return k.call(passive, obj, dict, 0)&0xff != 0
	})
}

func (m *Machine) resourcesRegistered(p *Process) {
	m.startMatching(p, m.matchesResources)
}

func (m *Machine) startMatching(p *Process, matches func(map[string]any) bool) {
	for i := range m.matchJobs {
		job := &m.matchJobs[i]
		if m.matchStarted[job.Label] {
			continue
		}
		if !slices.ContainsFunc(job.Matching, matches) {
			continue
		}
		g, err := away(m.clock, job.Start)
		if err != nil || g == nil {
			stopf("starting %s for a match in the I/O Registry: %v", job.Label, err)
		}
		if m.matchStarted == nil {
			m.matchStarted = map[string]bool{}
		}
		m.matchStarted[job.Label] = true
		m.demand(p, job.Label, g, false)
	}
}

// matchStartedOf is the set of those labels, as a snapshot keeps the daemons started.
func matchStartedOf(labels []string) map[string]bool {
	if len(labels) == 0 {
		return nil
	}
	set := map[string]bool{}
	for _, label := range labels {
		set[label] = true
	}
	return set
}
