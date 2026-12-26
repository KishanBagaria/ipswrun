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

// An offline reader on a read-only mount must leave interrupted appends
// for the next writer to repair, while still guarding against a prune.
func TestOfflineReadOnlyCache(t *testing.T) {
	const url, size = "https://example.invalid/test.ipsw", 8192
	dir := t.TempDir()
	writeCachedSize(dir, url, size)
	root := cacheImageDir(dir, url, size)
	if r, err := newRangeReaderMode(url, dir, true); !errors.Is(err, ErrOfflineMiss) {
		if r != nil {
			r.Close()
		}
		t.Fatalf("only cached size: %v", err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("created an empty cache: %v", err)
	}
	w, err := openDiskCache(dir, url, size, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.put(123, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := w.close(); err != nil {
		t.Fatal(err)
	}
	// A copied cache may lack the empty lock file.
	if err := os.Remove(filepath.Join(root, "lock")); err != nil {
		t.Fatal(err)
	}
	saved := make(map[string][]byte)
	for _, name := range []string{"data", "index"} {
		path := filepath.Join(root, name)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		saved[path] = append(b, 1, 2, 3)
		if err := os.WriteFile(path, saved[path], 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0400); err != nil {
			t.Fatal(err)
		}
	}
	r, err := newRangeReaderMode(url, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b := make([]byte, 5)
	if n, err := r.ReadAt(b, 123); n != len(b) || err != nil || string(b) != "hello" {
		t.Fatalf("cached range: %q, %v", b[:n], err)
	}
	if _, err := r.ReadAt(b, 128); !errors.Is(err, ErrOfflineMiss) {
		t.Fatalf("unindexed bytes: %v", err)
	}
	if removed, busy, _, err := PruneCache(dir); err != nil || removed != 0 || busy != 1 {
		t.Fatalf("prune: removed %d, busy %d, err %v", removed, busy, err)
	}
	for path, want := range saved {
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			t.Errorf("modified %s during offline read: %v", path, err)
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// A writer replaces the torn index atomically. The offline reader
	// can find the appended range without reopening or losing old ones.
	w, err = openDiskCache(dir, url, size, false)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if err := w.put(128, []byte("world")); err != nil {
		t.Fatal(err)
	}
	b = make([]byte, 10)
	if n, err := r.ReadAt(b, 123); n != len(b) || err != nil || string(b) != "helloworld" {
		t.Fatalf("after repair: %q, %v", b[:n], err)
	}
}
