package emulator

import (
	"os"
	pathpkg "path"
	"path/filepath"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// A Mac's user logs in before what they run starts, and with the password the user's login
// keychain is unlocked, or made at the first login: securityd loads the user's keybag from the
// home (applekeystored's ~/Library/Keychains/<uuid>/user.kb), or has it made, and unlocks it.
// Until then the items of the data-protection keychain cannot be had
// (errSecInteractionNotAllowed), as on a Mac whose user has not logged in. A run has no
// loginwindow, which needs WindowServer: its user, whose password is empty, logs in as the
// release's own security program does it (unlock-keychain, or create-keychain the first time),
// which securityd and applekeystored answer, as measured in a Virtualization.framework VM
// (macOS 27.2), and the run's first program starts once it has. It is done where the kernel's
// keystore runs whole: on a Mac whose devices, the Secure Enclave among them, are modelled
// (modelsDevices).

// loginKeychain is the user's login keychain, under the home.
const loginKeychain = "Library/Keychains/login.keychain-db"

// loginServices are the services of the daemons the login asks: securityd's and applekeystored's.
var loginServices = []string{"com.apple.SecurityServer", "com.apple.applekeystored"}

// loginProgram is the release's program that logs the user in.
const loginProgram = "/usr/bin/security"

// LogsIn says whether a machine of this model and platform has its user log in before a run.
func LogsIn(model string, platform dyldcache.Platform) bool {
	return devicesModelled(model) && !platform.Embedded()
}

// loginArgs are the login's arguments: the user's login keychain unlocked with the empty
// password, or, if the home (host) has none yet, made with it.
func loginArgs(hostHome string, platform dyldcache.Platform) []string {
	verb := "unlock-keychain"
	if _, err := os.Stat(filepath.Join(hostHome, filepath.FromSlash(loginKeychain))); os.IsNotExist(err) {
		verb = "create-keychain"
	}
	return []string{verb, "-p", "", pathpkg.Join(HomeOf(platform), loginKeychain)}
}

// LogIn starts the login, g, and holds the run's first program, which has not yet run, until it
// is done.
func (m *Machine) LogIn(g Guest) error {
	main := m.procs[0]
	p, err := m.start(g)
	if err != nil {
		return err
	}
	m.login, m.loginVerb = p, g.Args[0]
	m.holdForBoot(p)
	for _, t := range main.threads {
		t.suspendCount++
		main.quiet = false
	}
	return nil
}

// loggedIn is the end of the login: the run's first program goes on, or, if the login failed,
// the run stops.
func (m *Machine) loggedIn(p *Process, how string) {
	m.login = nil
	if p.exitCode != 0 || p.endSignal != 0 {
		stopf("the user's login (%s %s) exited %s: the user is not logged in", loginProgram, m.loginVerb, how)
	}
	main := m.procs[0]
	for _, t := range main.threads {
		if t.suspendCount > 0 {
			t.suspendCount--
			main.quiet = false
		}
		main.syncThread(t)
	}
	main.note("  the user has logged in (%s)", loginProgram)
}
