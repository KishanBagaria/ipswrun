package rangefs

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestOfflineModeAndInspectCache(t *testing.T) {
	payload := bytes.Repeat([]byte("abcdefgh"), 16*1024) // 128 KiB
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.ServeContent(w, r, "test.ipsw", time.Time{}, bytes.NewReader(payload))
	}))
	defer srv.Close()

	cacheDir := t.TempDir()

	// Before anything is cached: InspectCache reports uncached, offline open fails with ErrOfflineMiss without hitting server.
	st := InspectCache(srv.URL, cacheDir)
	if st.Local || st.Cached || st.TotalBytes != 0 {
		t.Fatalf("uncached InspectCache = %+v, want zero", st)
	}
	if _, err := newRangeReaderMode(srv.URL, cacheDir, true); !errors.Is(err, ErrOfflineMiss) {
		t.Fatalf("offline open uncached = %v, want ErrOfflineMiss", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("offline open hit server %d times", hits.Load())
	}

	// Online fetch first 4 KiB to warm cache.
	r, err := newRangeReader(srv.URL, cacheDir)
	if err != nil {
		t.Fatalf("online open: %v", err)
	}
	buf := make([]byte, 4096)
	if _, err := r.ReadAt(buf, 0); err != nil {
		t.Fatalf("online read: %v", err)
	}
	r.Close()
	hitsAfterOnline := hits.Load()

	// InspectCache now reports cached bytes and total size.
	st = InspectCache(srv.URL, cacheDir)
	if st.Local || !st.Cached || st.TotalBytes != int64(len(payload)) || st.CachedBytes < 4096 {
		t.Fatalf("warm InspectCache = %+v", st)
	}

	// Offline reader serves cached range with zero HTTP hits, and fails with ErrOfflineMiss on uncached range.
	off, err := newRangeReaderMode(srv.URL, cacheDir, true)
	if err != nil {
		t.Fatalf("offline open warm: %v", err)
	}
	defer off.Close()
	got := make([]byte, 4096)
	if _, err := off.ReadAt(got, 0); err != nil {
		t.Fatalf("offline cached read: %v", err)
	}
	if !bytes.Equal(got, payload[:4096]) {
		t.Fatalf("offline cached read mismatch")
	}
	if _, err := off.ReadAt(got, int64(len(payload))-4096); !errors.Is(err, ErrOfflineMiss) {
		t.Fatalf("offline uncached read = %v, want ErrOfflineMiss", err)
	}
	if hits.Load() != hitsAfterOnline {
		t.Fatalf("offline reader made %d unexpected HTTP hits", hits.Load()-hitsAfterOnline)
	}

	// Local file InspectCache.
	local := filepath.Join(t.TempDir(), "local.ipsw")
	if err := os.WriteFile(local, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	lst := InspectCache(local, cacheDir)
	if !lst.Local || !lst.Cached || lst.TotalBytes != 5 || lst.CachedBytes != 5 {
		t.Fatalf("local InspectCache = %+v", lst)
	}
}
