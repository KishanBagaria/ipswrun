package emulator

import (
	"fmt"
	"os"
	pathpkg "path"
	"path/filepath"
	"slices"
	"strings"
)

// Hook is a library of the host's that dyld loads into every program of a name before the
// program's own code runs, by DYLD_INSERT_LIBRARIES, which dyld honours where AMFI's policy for
// it lets it (as it does here for a program that is not set-user-ID; see "AMFI 90"). A Mac whose
// AMFI is relaxed so does it to its own programs. What the library does to the program is the
// library's: nothing of a hook is in the emulator, which runs the program as shipped. It is how
// a run changes what a program of the release does, where the run asks for that and says so.
type Hook struct {
	Program string // the executable's name, or a pattern of names as path.Match has them
	Library string // host path of a dynamic library built for the guest's platform
}

// GuestPath is where the hook's library is inside the guest.
func (h Hook) GuestPath() string { return GuestHooks + filepath.Base(h.Library) }

// CheckHooks says what is wrong with a run's hooks, if anything: a pattern path.Match cannot
// read, a library that is not a file, or two libraries of one name.
func CheckHooks(hooks []Hook) error {
	seen := map[string]string{}
	for _, h := range hooks {
		if _, err := pathpkg.Match(h.Program, ""); err != nil || h.Program == "" {
			return fmt.Errorf("the hook %s=%s: %q is no name or pattern of a program's", h.Program, h.Library, h.Program)
		}
		if info, err := os.Stat(h.Library); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("the hook %s=%s: the library is not a file", h.Program, h.Library)
		}
		name := filepath.Base(h.Library)
		if other, ok := seen[name]; ok && other != h.Library {
			return fmt.Errorf("the hooks' libraries %s and %s have one name, %s", other, h.Library, name)
		}
		seen[name] = h.Library
	}
	return nil
}

// hookAt is the hook whose library is at path inside the guest, if one is.
func (m *Machine) hookAt(path string) *Hook {
	for i, h := range m.cfg.Hooks {
		if h.GuestPath() == path {
			return &m.cfg.Hooks[i]
		}
	}
	return nil
}

// hooked is env with the libraries of the hooks for the process's program among those dyld is
// to insert, after any it names already (as a parent's that a child inherits).
func (p *Process) hooked(env []string) []string {
	var libraries []string
	for _, h := range p.m.cfg.Hooks {
		if ok, _ := pathpkg.Match(h.Program, p.name); ok {
			libraries = append(libraries, h.GuestPath())
		}
	}
	if len(libraries) == 0 {
		return env
	}
	const key = "DYLD_INSERT_LIBRARIES="
	at := slices.IndexFunc(env, func(e string) bool { return strings.HasPrefix(e, key) })
	if at < 0 {
		return append(slices.Clone(env), key+strings.Join(libraries, ":"))
	}
	named := strings.Split(strings.TrimPrefix(env[at], key), ":")
	for _, l := range libraries {
		if !slices.Contains(named, l) {
			named = append(named, l)
		}
	}
	env = slices.Clone(env)
	env[at] = key + strings.Join(named, ":")
	return env
}
