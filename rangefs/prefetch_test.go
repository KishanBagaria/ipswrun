package rangefs

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

func TestPrefetch(t *testing.T) {
	const chunk = 64 << 10 // parallelReader's
	o, url := serve(t, 40*chunk)
	r := parallelReader(t, url, t.TempDir())
	m := &Image{remote: r}
	if _, err := r.ReadAt(make([]byte, 5*chunk), 5*chunk); err != nil {
		t.Fatal(err)
	}
	if got, want := m.Reads(), []Range{{5 * chunk, 5 * chunk}}; !slices.Equal(got, want) {
		t.Fatalf("reads %v, want %v", got, want)
	}
	o.set(func() { o.ranges, o.delay, o.maxFly = nil, 20*time.Millisecond, 0 })

	// Around what is there, with a small part between two that is fetched too, and past the end.
	wanted := []Range{{2 * chunk, 10 * chunk}, {13 * chunk, chunk}, {39 * chunk, 9 * chunk}}
	var told []int64
	if err := m.Prefetch(t.Context(), wanted, func(done, total int64) {
		if total != 8*chunk {
			t.Errorf("%d chunks to fetch, not 8", total/chunk)
		}
		told = append(told, done)
	}); err != nil {
		t.Fatal(err)
	}
	if told[0] != 0 || told[len(told)-1] != 8*chunk || !slices.IsSorted(told) {
		t.Errorf("progress: %v", told)
	}
	checkPeak(t, o, 2, 4)

	// Nothing is fetched to read it, nor by doing it again.
	o.set(func() { o.ranges = nil })
	got := make([]byte, 10*chunk)
	if _, err := r.ReadAt(got, 2*chunk); err != nil || !bytes.Equal(got, o.data[2*chunk:12*chunk]) {
		t.Errorf("wrong bytes, %v", err)
	}
	if err := m.Prefetch(t.Context(), wanted, func(int64, int64) { t.Error("told of nothing") }); err != nil {
		t.Error(err)
	}
	if len(o.ranges) != 0 {
		t.Errorf("fetched again: %v", o.ranges)
	}

	r.Close()
	if err := m.Prefetch(t.Context(), wanted, nil); !errors.Is(err, os.ErrClosed) {
		t.Errorf("of a closed image: %v", err)
	}
}

func TestPrefetchStopped(t *testing.T) {
	const chunk = 64 << 10
	_, url := serve(t, 40*chunk)
	m := &Image{remote: parallelReader(t, url, t.TempDir())}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.Prefetch(ctx, []Range{{20 * chunk, 5 * chunk}}, nil); err == nil {
		t.Error("a stopped download gave no error")
	}
}

func TestJoinRange(t *testing.T) {
	var got []Range
	for _, r := range []Range{{10, 5}, {30, 5}, {20, 5}, {12, 2}, {15, 1}, {0, 3}, {24, 7}, {10, 6}} {
		got = joinRange(got, r)
	}
	if want := []Range{{0, 3}, {10, 6}, {20, 15}}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
