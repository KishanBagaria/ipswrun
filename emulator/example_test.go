package emulator_test

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/KishanBagaria/ipswrun/emulator"
	"github.com/KishanBagaria/ipswrun/rangefs"
	"github.com/KishanBagaria/ipswrun/releases"
)

// Run a program of the release's own against the current macOS, from another Go program.
func Example() {
	const device, cache = "Macmini9,1", "/var/cache/ipswrun" // what is fetched is kept in cache
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	found, _, err := releases.Select(device, "latest")
	if err != nil {
		log.Fatal(err)
	}
	image, err := rangefs.Open(found[0].URL, cache, device)
	if err != nil {
		log.Fatal(err)
	}
	defer image.Close()

	run := emulator.Run{
		Executable: emulator.SystemPrefix + "/usr/bin/tr",
		Args:       []string{"a-z", "A-Z"},
		Stdin:      strings.NewReader("hello\n"),
		Timeout:    time.Minute, // of the guest's time, which fetching does not count towards
	}
	if run.Backend, err = emulator.ResolveBackend(emulator.BackendAuto); err != nil {
		log.Fatal(err)
	}
	if run.Backend == emulator.BackendUnicorn {
		if run.Unicorn, err = emulator.EnsureUnicorn(cache); err != nil {
			log.Fatal(err)
		}
	}
	machine, _, err := emulator.RunBuild(ctx, image, run)
	if machine != nil {
		defer machine.Close()
	}
	if err != nil {
		log.Fatal(err)
	}
	code, _ := machine.Main().ExitCode()
	fmt.Println(machine.Main().Stdout(), code)
}
