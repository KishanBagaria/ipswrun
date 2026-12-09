package main

import (
	"os"
	"syscall"
)

// dumpSignals ask for a dump of the guests' threads: SIGINFO is what Ctrl-T sends on a Mac.
var dumpSignals = []os.Signal{syscall.SIGINFO, syscall.SIGUSR1}
