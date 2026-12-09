//go:build !darwin

package main

import (
	"os"
	"syscall"
)

// dumpSignals ask for a dump of the guests' threads: Linux has no SIGINFO.
var dumpSignals = []os.Signal{syscall.SIGUSR1}
