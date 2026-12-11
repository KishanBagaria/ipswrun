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

// matchJobClass is the class of the services a job's event matches, where the event's
// dictionary names only a class (IOProviderClass), with or without IOMatchLaunchStream.
func matchJobClass(matching map[string]any) (string, bool) {
	class, _ := matching["IOProviderClass"].(string)
	for key, v := range matching {
		switch key {
		case "IOProviderClass":
		case "IOMatchLaunchStream":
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
				stopKind(StopUnimplemented, "launchd: %s is started by a match of %v in the I/O Registry, and only a match of a class alone is modelled", job.Label, matching)
			}
		}
	}
	m.matchJobs = jobs
	if k := m.kext; k != nil {
		for _, obj := range slices.Sorted(maps.Keys(k.registered)) {
			m.serviceRegistered(k, obj)
		}
	}
}

// serviceRegistered is a service's registration (IOService::registerService): launchd starts
// the daemons that a match of it starts.
func (m *Machine) serviceRegistered(k *kextHost, obj uint64) {
	for i := range m.matchJobs {
		job := &m.matchJobs[i]
		if m.matchStarted[job.Label] {
			continue
		}
		if !slices.ContainsFunc(job.Matching, func(matching map[string]any) bool {
			class, _ := matchJobClass(matching)
			return k.isSubclassOf(obj, class)
		}) {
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
		m.demand(k.caller, job.Label, g, false)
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
