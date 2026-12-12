package emulator

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// waitsOver is the length from which a thread's wait is told of on the standard error as it
// ends (IPSWRUN_WAITS=<seconds>): when it began and ended on the machine's clock, the process
// and thread, what it waited for and the calls it waited in. A program that is slow to start
// for a wait that should not be, a lookup answered with a port nobody receives at, say, is
// found in one run so. Zero is that none is.
var waitsOver = func() time.Duration {
	seconds, err := strconv.ParseFloat(os.Getenv("IPSWRUN_WAITS"), 64)
	if err != nil || seconds <= 0 {
		return 0
	}
	return time.Duration(seconds * float64(time.Second))
}()

// longWait is a wait as it began: whose, when, for what and where from.
type longWait struct {
	p     *Process
	began time.Time
	kind  waitKind
	key   uint64
	chain []uint64
}

// waitsBegan is the time the first wait told of is counted from: that of the first wait.
var waitsBegan time.Time

// ended tells of the wait if it was long. Work queue threads with nothing to do are not waits
// of the program's, and are not told of.
func (w *longWait) ended(t *thread) {
	if waitsBegan.IsZero() {
		waitsBegan = w.began
	}
	now := w.p.m.clock.now()
	if now.Sub(w.began) < waitsOver {
		return
	}
	fmt.Fprintln(os.Stderr, w.line(t.id, now))
}

func (w *longWait) line(thread int, now time.Time) string {
	callers := make([]string, 0, len(w.chain))
	for _, pc := range w.chain {
		callers = append(callers, w.p.where(pc))
	}
	return fmt.Sprintf("waited %.1fs, from %.1fs to %.1fs: %s thread %d for %s (%#x)\n    in %s",
		now.Sub(w.began).Seconds(), w.began.Sub(waitsBegan).Seconds(), now.Sub(waitsBegan).Seconds(),
		w.p.label, thread, waitNames[w.kind], w.key, strings.Join(callers, " < "))
}
