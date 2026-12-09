package main

import (
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/KishanBagaria/ipswrun/emulator"
)

// dumpOnSignal has dumpSignals (Ctrl-T, which is SIGINFO on a Mac, or SIGUSR1) write the state
// of every guest thread of the runs going on to w, and passes them on to the workers, whose dumps
// go to the parent's stderr too (see workerDumps).
func dumpOnSignal(w io.Writer) {
	emulator.SetDumpWriter(w)
	c := make(chan os.Signal, 1)
	signal.Notify(c, dumpSignals...)
	go func() {
		for sig := range c {
			emulator.AskThreadDumps()
			killWorkers(sig.(syscall.Signal))
		}
	}()
}

// workerDumpFD is the descriptor a worker is given its parent's stderr at, for its thread dumps:
// its own stderr is kept to be read once it is done.
const workerDumpFD = 3

// workerDumps is dumpOnSignal for a worker: its dumps go to its parent's stderr, or to its own
// for a worker that was not started with one.
func workerDumps() {
	var w io.Writer = os.NewFile(workerDumpFD, "parent stderr")
	if _, err := w.(*os.File).Stat(); err != nil {
		w = os.Stderr
	}
	dumpOnSignal(w)
}
