//go:build (darwin && arm64) || (linux && arm64)

package emulator

import (
	"sync"
	"testing"
	"time"
)

// Two kext calls that wait for programs' replies, the second made on top of the first from
// another vCPU, go on in the order one CPU would have them: the first, whose reply comes
// first, waits until the second has had its own and returned.
func TestKextReplyWaitsGoOnLastFirst(t *testing.T) {
	m := &Machine{cpus: 2, backend: BackendHypervisor}
	m.schedCond = sync.NewCond(&m.mu)
	m.kext = &kextHost{m: m}
	outerPort, innerPort := &port{m: m}, &port{m: m}
	order := make(chan string, 2)

	m.mu.Lock()
	m.kext.callDepth = 1
	go func() { // the first call, waiting for its reply
		m.mu.Lock()
		defer m.mu.Unlock()
		if _, ok := m.mcWaitKextReply(nil, outerPort); !ok {
			t.Error("the first wait had no reply")
		}
		if m.kext.callDepth != 1 {
			t.Errorf("the first wait went on with %d calls under way", m.kext.callDepth)
		}
		order <- "outer"
	}()
	m.mu.Unlock()
	waitFor(t, &m.mu, func() bool { return m.kextRPCWaits == 1 })

	// A call made on top of it from another vCPU, which waits for a reply in turn.
	m.mu.Lock()
	m.kext.callDepth = 2
	go func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if _, ok := m.mcWaitKextReply(nil, innerPort); !ok {
			t.Error("the second wait had no reply")
		}
		order <- "inner"
		m.kext.callDepth = 1 // the call returns
		m.schedCond.Broadcast()
	}()
	m.mu.Unlock()
	waitFor(t, &m.mu, func() bool { return m.kextRPCWaits == 2 })

	// The first reply comes first: the first wait does not go on yet.
	m.mu.Lock()
	outerPort.queue = append(outerPort.queue, machMessage{data: make([]byte, 24)})
	m.schedCond.Broadcast()
	m.mu.Unlock()
	select {
	case got := <-order:
		t.Fatalf("%s went on while the call on top of it waited", got)
	case <-time.After(50 * time.Millisecond):
	}
	m.mu.Lock()
	innerPort.queue = append(innerPort.queue, machMessage{data: make([]byte, 24)})
	m.schedCond.Broadcast()
	m.mu.Unlock()
	for _, want := range []string{"inner", "outer"} {
		select {
		case got := <-order:
			if got != want {
				t.Fatalf("%s went on, want %s", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not go on", want)
		}
	}
}

func waitFor(t *testing.T, mu *sync.Mutex, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; {
		mu.Lock()
		ok := cond()
		mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}
