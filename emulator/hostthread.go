package emulator

import (
	"runtime"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// hostThread is a thread of the host's that one machine's engine is used on. Unicorn needs it: the
// host lets a thread either write the memory translated code is in or run it, the engine keeps
// which of the two its thread may do, and a goroutine that moved to another thread between two
// of its calls would find that thread the other way (SIGBUS on Apple silicon). The virtual CPUs
// of a hypervisor have threads of their own (see vmDo), and a machine on them has none of these.
type hostThread struct {
	work   chan vmWork
	inside bool // work is being done: what it calls is on the thread already
}

// vmWork is something to do on another thread, which run does there and doOn waits for.
type vmWork struct {
	fn   func()
	done chan any // nil on a normal return, or the panic's value
}

func (w vmWork) run() {
	defer func() { w.done <- recover() }()
	w.fn()
}

// doOn has the thread that takes work do fn, and panics here if fn did there.
func doOn(work chan<- vmWork, fn func()) {
	done := make(chan any, 1)
	work <- vmWork{fn, done}
	if r := <-done; r != nil {
		panic(r)
	}
}

func newHostThread() *hostThread {
	t := &hostThread{work: make(chan vmWork)}
	go func() {
		runtime.LockOSThread() // and never unlocked: the thread ends with the goroutine
		for w := range t.work {
			w.run()
		}
	}()
	return t
}

// do does something on the thread, and comes back when it is done. With no thread, or on it,
// that is where the caller is. One caller at a time, as with a Machine.
func (t *hostThread) do(fn func()) {
	if t == nil || t.inside {
		fn()
		return
	}
	doOn(t.work, func() {
		t.inside = true
		defer func() { t.inside = false }()
		fn()
	})
}

func (t *hostThread) end() {
	if t != nil {
		close(t.work)
	}
}

// threadFor is the thread a machine of a backend is to be made and used on, nil if it needs none.
func threadFor(backend Backend) (*hostThread, error) {
	resolved, err := ResolveBackend(backend)
	if err != nil || resolved != BackendUnicorn {
		return nil, err
	}
	return newHostThread(), nil
}

// onThread has do make a machine for a backend and run it, on the thread it needs. That thread and
// the directories owned are then the machine's to end and to remove (Close).
func onThread(backend Backend, owned []string, do func() (*Machine, *dyldcache.Cache, error)) (m *Machine, cache *dyldcache.Cache, err error) {
	thread, err := threadFor(backend)
	if err != nil {
		removeAll(owned)
		return nil, nil, err
	}
	defer func() {
		if m == nil {
			thread.end()
			removeAll(owned)
		} else {
			m.thread, m.ownedDirs = thread, append(m.ownedDirs, owned...)
		}
	}()
	thread.do(func() { m, cache, err = do() })
	return m, cache, err
}
