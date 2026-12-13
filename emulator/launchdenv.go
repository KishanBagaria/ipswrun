package emulator

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// launchd uses a target-specific file or NonUI, never both. On the
// measured restores the targets were Mac and the iPhone board without AP.
func jetsamFilename(files []string, board string, embedded bool) (string, error) {
	switch len(files) {
	case 0:
		return "", nil
	case 1:
		return files[0], nil
	}
	target := "Mac"
	if embedded {
		target = strings.TrimSuffix(board, "AP")
	}
	name := "com.apple.jetsamproperties." + target + ".plist"
	if target != "" && slices.Contains(files, name) && !slices.Contains(files, "com.apple.jetsamproperties.NonUI.plist") {
		return name, nil
	}
	return "", fmt.Errorf("ambiguous jetsam properties: %v", files)
}

// App settings use the bundle identifier when present. The other
// installed jobs are indexed by their launchd label.
func (job *launchdJob) jetsamCategory() (string, string) {
	switch {
	case job.xpcService && !job.agent:
		return "SystemXPCService", job.Label
	case job.xpcService:
		return "XPCService", job.Label
	case strings.Contains(job.path, "/LaunchAngels/"):
		return "Angel", job.Label
	}
	_, kind, _ := job.kind()
	switch kind {
	case "App", "SystemApp":
		id, _ := job.raw["CFBundleIdentifier"].(string)
		if id == "" {
			id = job.Label
		}
		if platform, _ := plistInt(job.raw["Platform"]); kind == "App" && platform == 2 {
			kind = "iOSAppOnMac"
		}
		return kind, id
	case "Driver":
		return "DriverKit", job.Label
	}
	return "Daemon", job.Label
}

// launchctl print on macOS 27.2.1 shows these entries under "environment",
// separate from the inherited environment and the defaults of the domain.
// The release supplies logging and allocator settings in its jetsam file.
// All 863 installed Apple plist jobs checked on that Mac matched after
// resolving feature flags and applying the job's own settings.
// limit(unmeasured): iOS uses the macOS jetsam environment precedence. MallocMaxMagazines and MallocLargeCache conversions follow the launchd binary.
func (job *launchdJob) launchEnvironment(properties map[string]any) ([]string, error) {
	group, label := job.jetsamCategory()
	vars := map[string]string{}
	for _, version := range slices.Sorted(maps.Keys(properties)) {
		parts, _ := properties[version].(map[string]any)
		part, _ := parts[group].(map[string]any)
		for _, source := range []string{"Default", "Override"} {
			entries, _ := part[source].(map[string]any)
			for _, name := range []string{"Global", label} {
				entry, _ := entries[name].(map[string]any)
				if err := applyJetsamEnv(vars, entry); err != nil {
					return nil, fmt.Errorf("jetsam settings for %s: %w", name, err)
				}
			}
		}
	}
	maps.Copy(vars, job.EnvironmentVariables)
	delete(vars, "XPC_FLAGS")
	vars["XPC_SERVICE_NAME"] = job.Label
	var entries []string
	for _, k := range slices.Sorted(maps.Keys(vars)) {
		entries = append(entries, k+"="+vars[k])
	}
	return entries, nil
}

// Keep a single definition for each job variable. XPC_FLAGS is present at
// exec but absent from launchd's reply to routine 301.
func jobExecEnv(base, entries []string, flags string) []string {
	replaced := map[string]bool{"XPC_FLAGS": true}
	for _, entry := range entries {
		name, _, _ := strings.Cut(entry, "=")
		replaced[name] = true
	}
	env := make([]string, 0, len(base)+len(entries)+1)
	for _, entry := range base {
		if name, _, _ := strings.Cut(entry, "="); !replaced[name] {
			env = append(env, entry)
		}
	}
	env = append(env, entries...)
	return append(env, "XPC_FLAGS="+flags)
}

func applyJetsamEnv(vars map[string]string, entry map[string]any) error {
	for k, v := range entry {
		switch k {
		case "MallocSpaceEfficient", "MallocNanoZone", "MallocLargeCache", "MallocAggressiveMadvise", "MallocMediumZone":
			b, ok := v.(bool)
			if !ok {
				return fmt.Errorf("%s: %v", k, v)
			}
			vars[k] = strconv.Itoa(int(truth(b)))
		case "OSLogRateLimit", "MallocMaxMagazines":
			n, ok := plistInt(v)
			if !ok || n < 0 || n > 1<<32-1 || k == "OSLogRateLimit" && n > 1<<15-1 {
				return fmt.Errorf("%s: %v", k, v)
			}
			vars[k] = strconv.FormatInt(n, 10)
		}
	}
	return nil
}
