package emulator

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// unmountedFile is where in the data volume's directory the time of day the volume was last
// let go of is kept: the last time it was unmounted, which APFS keeps in the volume and
// SPOTLIGHT_IOC_GET_LAST_MTIME says.
const unmountedFile = "unmounted"

// dataVolumeDirs are the host directory the data volume is kept in and that of its read-only
// base, if it has one; none where the data volume is not one kept by a run (an APFS image's).
func (m *Machine) dataVolumeDirs() (dir, base string) {
	for _, mt := range m.mounts {
		if mt.record == nil {
			continue
		}
		dir = filepath.Dir(mt.record.Name())
		if mt.baseRecord != "" {
			base = filepath.Dir(mt.baseRecord)
		}
		return dir, base
	}
	return "", ""
}

// lastUnmounted is when the data volume was last unmounted, in seconds of the time of day: when
// the last run of it let it go, or, of a volume no run has, when it was made, as a new APFS
// volume says (newfs unmounts it once it is made), measured on macOS 27.2.1. ok is false where
// the data volume is not kept by a run.
func (m *Machine) lastUnmounted() (seconds uint32, ok bool) {
	dir, base := m.dataVolumeDirs()
	if dir == "" {
		return 0, false
	}
	for _, d := range []string{dir, base} {
		if d == "" {
			continue
		}
		if text, err := os.ReadFile(filepath.Join(d, unmountedFile)); err == nil {
			if n, err := strconv.ParseUint(strings.TrimSpace(string(text)), 10, 32); err == nil {
				return uint32(n), true
			}
		}
	}
	made := base
	if made == "" {
		made = dir
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Join(made, "volume"), &st); err != nil {
		return 0, false
	}
	return uint32(fileTimes(&st)[3] / 1e9), true
}

// keepUnmounted keeps the time of day the data volume is let go of now, for the next run's
// SPOTLIGHT_IOC_GET_LAST_MTIME.
// limit(diverge): the volume is let go of however the run ends, a stop included; a Mac's kernel keeps the time only when the volume is unmounted cleanly.
func (m *Machine) keepUnmounted() {
	dir, _ := m.dataVolumeDirs()
	if dir == "" || m.clock == nil {
		return
	}
	for _, owned := range m.ownedDirs {
		if rel, err := filepath.Rel(owned, dir); err == nil && !strings.HasPrefix(rel, "..") {
			return // removed with the run
		}
	}
	_ = os.WriteFile(filepath.Join(dir, unmountedFile), []byte(strconv.FormatInt(m.clock.wall().Unix(), 10)+"\n"), 0o644)
}
