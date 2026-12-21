package emulator

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"time"
)

// A Mac's launchd starts some jobs when a service appears in the I/O Registry: a job's
// LaunchEvents of the com.apple.iokit.matching stream are matching dictionaries, and the job
// is started when a service matches one (AppleVirtualPlatformHIDBridge, when a virtual Mac's
// keyboard or trackpad is there). A run has launchd do so for the jobs it names
// (Config.MatchJobs).
//
// limit(diverge): Registry matches start jobs directly without UserEventAgent stream delivery. The stream port does not receive the matching event.
// limit(unmeasured): I/O Registry restarts use the interval measured for Mach and socket jobs.

// Validate before subscribing so unknown predicates never become class-only matches.
// The macOS IOKit matching plugin removes the two flags and the notification
// type before calling IOServiceAddMatchingNotification. A non-stream match
// sets the token state instead of firing a stream event. Both start the job.
// limit(ios-unmeasured): Launch event flags follow the macOS plugin on iOS.
func matchJobClass(d map[string]any) (string, bool) {
	class, _ := d["IOProviderClass"].(string)
	selector := false
	for key, v := range d {
		switch key {
		case "IOProviderClass", "IONameMatch", "IOPathMatch":
			if name, ok := v.(string); !ok || name == "" {
				return "", false
			}
			selector = true
		case "IOPropertyExistsMatch", "IOPropertyMatch":
			for _, test := range matchAlternatives(v) {
				if key == "IOPropertyMatch" {
					if _, ok := test.(map[string]any); !ok {
						return "", false
					}
				} else if name, ok := test.(string); !ok || name == "" {
					return "", false
				}
			}
			selector = true
		case "IOMatchLaunchStream", "IOMatchAll":
			if _, ok := v.(bool); !ok {
				return "", false
			}
		case "IONotificationType":
			switch v {
			case "IOServicePublish", "IOServiceFirstPublish", "IOServiceMatched", "IOServiceFirstMatch", "IOServiceTerminate":
			default:
				return "", false
			}
		case "IOParentMatch":
			if _, ok := v.(map[string]any); !ok || class == "" || class == resourcesClass {
				return "", false
			}
		case "IOClass", "IORegistryName":
			if name, ok := v.(string); !ok || name == "" {
				return "", false
			}
		case "DeviceUsagePairs", "DeviceUsagePage", "DeviceUsage", "VendorID", "ProductID", "ProductIDArray",
			"idVendor", "idProduct", "bInterfaceClass", "bInterfaceSubClass", "bDeviceClass", "bDeviceProtocol", "bDeviceSubClass":
			// Only the service's family can interpret these. Never discard
			// them or apply them to a synthetic service.
			if class == "" || class == resourcesClass || class == powerClass || class == deviceClass {
				return "", false
			}
		default:
			return "", false
		}
	}
	return class, selector
}

// XNU IOService::matchInternal accepts a single key or dictionary, or
// alternatives. All the entries within one dictionary must match.
func matchAlternatives(v any) []any {
	if list, ok := v.([]any); ok {
		return list
	}
	return []any{v}
}

func matchProperties(d map[string]any, get func(string) (any, bool)) bool {
	if keys, ok := d["IOPropertyExistsMatch"]; ok && !slices.ContainsFunc(matchAlternatives(keys), func(key any) bool {
		_, found := get(key.(string))
		return found
	}) {
		return false
	}
	props, ok := d["IOPropertyMatch"]
	return !ok || slices.ContainsFunc(matchAlternatives(props), func(test any) bool {
		for key, want := range test.(map[string]any) {
			got, found := get(key)
			if !found || !reflect.DeepEqual(got, want) {
				return false
			}
		}
		return true
	})
}

// Launch stream flags describe the subscription, not driver properties.
func servicePredicates(d map[string]any) map[string]any {
	table := maps.Clone(d)
	delete(table, "IOMatchAll")
	delete(table, "IOMatchLaunchStream")
	delete(table, "IONotificationType")
	return table
}

// loadMatchJobs registers selected launch events once,
// as the first program starts, and starts those whose service is there already.
func (m *Machine) loadMatchJobs() {
	if m.matchLoaded || m.cfg.MatchJobs == nil {
		return
	}
	jobs, err := away(m.clock, m.cfg.MatchJobs)
	if err != nil {
		stopf("looking for launch event jobs: %v", err)
	}
	if err := m.installMatchJobs(jobs); err != nil {
		stopKind(StopUnimplemented, "launchd: unsupported I/O Registry match for %v", err)
	}
	m.startMatching(nil, func(d map[string]any) bool {
		return wantsServiceEvent(d, true, false) && len(m.matchBuiltinProperties(d)) != 0
	})
	if k := m.kext; k != nil {
		for _, obj := range slices.Sorted(maps.Keys(k.registered)) {
			m.serviceEvent(k, obj, true, false)
		}
	}
}

// Restoring subscriptions must not replay the existing registry.
func (m *Machine) installMatchJobs(jobs []MatchJob) error {
	for _, job := range jobs {
		for _, matching := range job.Matching {
			if _, ok := matchJobClass(matching); !ok {
				return fmt.Errorf("%s: %v", job.Label, matching)
			}
		}
	}
	m.matchLoaded, m.matchJobs = true, jobs
	m.eventJobs = make(map[string]*eventJob, len(jobs))
	for i := range jobs {
		m.eventJobs[jobs[i].key()] = &eventJob{job: &jobs[i], tokens: map[string]map[string]uint64{}, ports: map[string]*service{}}
	}
	return nil
}

// XNU doInstallNotification enumerates existing matches for the publish and
// match kinds. Termination has no initial enumeration. A publish notification
// is sent at registration and a match one once matching has run; here both are
// sent at registration (serviceEvent).
func wantsServiceEvent(d map[string]any, first, terminating bool) bool {
	switch d["IONotificationType"] {
	case "IOServiceTerminate":
		return terminating
	case "IOServiceFirstPublish", "IOServiceFirstMatch":
		return first && !terminating
	case "IOServicePublish", "IOServiceMatched":
		return !terminating
	}
	return !terminating && (first || d["IOMatchAll"] == true)
}

// limit(diverge): Launchd observes registration before the kernel finishes matching drivers. A service that stalls during matching can start a job too early.
func (m *Machine) serviceEvent(k *kextHost, obj uint64, first, terminating bool) {
	m.startMatching(k.caller, func(d map[string]any) bool {
		if !wantsServiceEvent(d, first, terminating) {
			return false
		}
		class, _ := d["IOProviderClass"].(string)
		if class == resourcesClass || class != "" && !k.isSubclassOf(obj, class) {
			return false
		}
		table := servicePredicates(d)
		if class != "" && len(table) == 1 {
			return true
		}
		// Let this release's IOService::passiveMatch obtain the properties
		// (including IOUserServiceProperties) from the actual service.
		passive := k.symByName["__ZN9IOService12passiveMatchEP12OSDictionaryb"]
		if passive == 0 {
			stopKind(StopUnimplemented, "launchd: IOService::passiveMatch unavailable for %v", d)
		}
		dict := k.goToOSObject(table)
		if dict == 0 {
			stopKind(StopUnimplemented, "launchd: cannot build I/O Registry match %v", d)
		}
		defer k.releaseOSObject(dict)
		return k.call(passive, obj, dict, 0)&0xff != 0
	})
}

// matchBuiltinProperties is shared by initial job activation and guest
// searches. Only registered services participate, not arbitrary tree nodes.
func (m *Machine) matchBuiltinProperties(d map[string]any) []ioFound {
	if d["IOParentMatch"] != nil {
		return nil
	}
	var found []ioFound
	class, _ := d["IOProviderClass"].(string)
	if m.matchesResources(d) {
		found = append(found, ioResources{})
	}
	if d["IONameMatch"] != nil || d["IOPathMatch"] != nil {
		return found
	}
	if class == "" || class == deviceClass {
		if dev := m.device(); dev != nil && matchProperties(d, dev.propertyValue) {
			found = append(found, dev)
		}
	}
	if class == "" || class == powerClass {
		if matchProperties(d, func(name string) (any, bool) {
			for _, prop := range m.powerProperties() {
				if prop.name == name {
					return prop.val, true
				}
			}
			return nil, false
		}) {
			found = append(found, powerRoot{})
		}
	}
	return found
}

func (m *Machine) resourcesRegistered(p *Process) {
	m.startMatching(p, func(d map[string]any) bool {
		return wantsServiceEvent(d, false, false) && m.matchesResources(d)
	})
}

func (m *Machine) startMatching(p *Process, matches func(map[string]any) bool) {
	for i := range m.matchJobs {
		job := &m.matchJobs[i]
		key := job.key()
		if due, pending := m.activationDue[key]; pending && due.IsZero() {
			continue // a launch is already on its way
		}
		if m.pendingMatches[key] != nil || !slices.ContainsFunc(job.Matching, matches) {
			continue
		}
		if prev := m.lastJob(key, nil); prev != nil {
			if !prev.exited {
				continue
			}
			if due := prev.nextJobStart(); due.After(m.clock.now()) {
				// A matching event survives even if a socket or Mach
				// queue for the same job drains during the throttle.
				if m.pendingMatches == nil {
					m.pendingMatches = make(map[string]*MatchJob)
				}
				m.pendingMatches[key] = job
				m.scheduleActivation(key, due)
				continue
			}
		}
		m.launchMatchJob(p, job)
	}
}

func (m *Machine) launchMatchJob(p *Process, job *MatchJob) {
	g, err := away(m.clock, job.Start)
	if err != nil || g == nil {
		stopf("starting %s for a launch event: %v", job.Label, err)
	}
	// Even jobs without sockets or Mach services need a reservation
	// until the deferred launch runs.
	m.scheduleActivation(job.key(), time.Time{})
	m.demand(p, job.Label, g, job.Agent)
}
