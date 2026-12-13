package emulator

import (
	"errors"
	"fmt"
	"maps"
	"os"

	"github.com/blacktop/go-plist"
)

// launchd reads these at boot. Both user and GUI queries consult the
// same per-uid file on macOS 27.2.1. A stored false enables even a job
// whose own plist says Disabled. Keep the two namespaces separate.
type launchOverrides struct {
	System, User map[string]bool
}

func (o launchOverrides) clone() launchOverrides {
	return launchOverrides{System: maps.Clone(o.System), User: maps.Clone(o.User)}
}

func (o *launchOverrides) domain(user bool) map[string]bool {
	if o == nil {
		return nil
	}
	if user {
		return o.User
	}
	return o.System
}

// limit(unmeasured): Override paths on iOS follow macOS. Shared XPC bundle filtering follows plist jobs. Nested Disabled dictionaries follow the macOS launchd binary.
func (m *Machine) readLaunchOverrides(name string) (disabled map[string]bool, err error) {
	defer guard(&err) // materializing the data template can stop the run
	path := "/private/var/db/com.apple.xpc.launchd/" + name
	for i := range m.mounts {
		mt := &m.mounts[i]
		if !under(path, mt.guest) {
			continue
		}
		rel := mt.rel(path)
		m.populate(mt, rel, true)
		st, err := mt.lstat(rel)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("launchd: %s is not a regular file", path)
		}
		data, err := mt.readFile(rel)
		if err != nil {
			return nil, err
		}
		var entries map[string]any
		if _, err := plist.Unmarshal(data, &entries); err != nil {
			return nil, fmt.Errorf("launchd: parsing %s: %w", path, err)
		}
		disabled = make(map[string]bool)
		for label, value := range entries {
			if dict, ok := value.(map[string]any); ok {
				value = dict["Disabled"]
			}
			if flag, ok := value.(bool); ok {
				disabled[label] = flag
			}
		}
		return disabled, nil
	}
	return nil, nil
}
