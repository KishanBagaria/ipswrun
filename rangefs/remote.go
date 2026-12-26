// Package rangefs reads files inside the disk images of a macOS or iOS restore image (IPSW),
// remote or on disk.
// Nothing is downloaded whole: the ZIP directory, the image containers (AEA, UDIF, GPT), APFS
// metadata and file contents are all read through HTTP range requests.
package rangefs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	smallRead        = 32 << 10  // a read this small that continues the previous one earns read-ahead
	readAhead        = 256 << 10 // what such a read fetches
	parallelChunk    = 4 << 20   // longest range asked for at once; large reads and streams split into these
	parallelMinBytes = 256 << 10 // minimum uncached bytes in one ReadAt before parallelizing multiple gaps
	parallelWorkers  = 6         // concurrent range requests per large ReadAt or streamed member
	memBytes         = 64 << 20  // fetched data kept in memory when no disk cache is used

	// A range is given up after this many requests in all, and never before this many in a row
	// have brought nothing.
	rangeRequests   = 32
	stalledRequests = 4
)

// A request that brings no byte is made again after a pause that doubles from stallPause up to
// stallPauseMax. The range is given up once stallBudget has passed since the first of them failed
// and stalledRequests of them have been made: a network that is gone for some seconds does not
// fail a guest's read. Every pause is one line on stallLog. A request that cannot be made at all
// for a reason asking again does not mend (see unmendable) ends the range at once: a host that
// has no network must not hold every read of what is not cached for the whole budget.
var (
	stallBudget             = 60 * time.Second
	stallPause              = time.Second
	stallPauseMax           = 8 * time.Second
	stallLog      io.Writer = os.Stderr
)

// byteRange is a half-open remote byte interval [start, end).
type byteRange struct {
	start, end int64
}

// inflightFetch tracks a remote range currently being fetched so concurrent ReadAt calls for
// overlapping ranges wait for the active fetch instead of downloading the same bytes twice.
type inflightFetch struct {
	byteRange
	done chan struct{}
}

// extent is a run of remote bytes held in memory without a writable disk cache.
type extent struct {
	off, n int64
	data   []byte
}

// rangeReader is an HTTP io.ReaderAt. A read fetches the bytes it asks for and no more, unless it
// is small and starts where the previous read ended: scattered lookups stay exact, and only a
// sequential stream of small reads is read ahead. Large reads and concurrent callers fetch
// disjoint ranges in parallel while committing contiguous chunks in offset order. A writable
// cache keeps fetched bytes in a packed data file with a compact binary index. Otherwise
// they are held in memory up to memBytes. A read-only mount can still supply cached ranges.
// A response that is not exactly the requested range is an error.
type rangeReader struct {
	mu          sync.Mutex
	client      *http.Client
	ctx         context.Context
	cancel      context.CancelFunc
	closed      bool
	url         string
	size        int64
	dir         string
	disk        *diskCache
	writeErr    error            // why an online reader could only open the disk cache for reading
	extents     []*extent        // in-memory extents by offset
	loaded      []*extent        // in-memory extents, oldest first
	inflight    []*inflightFetch // ranges currently being fetched over HTTP
	held        int64
	lastEnd     int64   // where the previous read ended
	reads       []Range // what was read (see Reads)
	offline     bool    // refuse any network fetch; serve only cached bytes
	chunkSize   int64   // parallelChunk, smaller in tests
	workers     int     // parallelWorkers, fewer in tests
	requests    atomic.Int64
	bytes       atomic.Int64
	streamDone  atomic.Int64 // compressed bytes read by the member being streamed
	streamTotal atomic.Int64 // its compressed size, or 0 when none is streaming
}

// StatusError is a restore image URL that did not answer the opening request with its size.
type StatusError struct {
	URL, Status string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("remote size unavailable: %s answered %s", e.URL, e.Status)
}

// ErrOfflineMiss is returned when an offline open or read needs remote metadata, bytes, or a key
// that are not present in the local cache.
var ErrOfflineMiss = errors.New("not in local cache (offline)")

func newRangeReader(url, cacheDir string) (*rangeReader, error) {
	return newRangeReaderMode(url, cacheDir, false)
}

func newRangeReaderMode(url, cacheDir string, offline bool) (*rangeReader, error) {
	transport := http.DefaultTransport
	if base, ok := transport.(*http.Transport); ok {
		cloned := base.Clone()
		cloned.MaxIdleConnsPerHost = max(cloned.MaxIdleConnsPerHost, parallelWorkers*2) // room for parallel requests
		transport = cloned
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &rangeReader{
		client:    &http.Client{Timeout: 5 * time.Minute, Transport: transport},
		ctx:       ctx,
		cancel:    cancel,
		url:       url,
		lastEnd:   -1,
		offline:   offline,
		chunkSize: parallelChunk,
		workers:   parallelWorkers,
	}
	fail := func(err error) (*rangeReader, error) {
		r.Close()
		return nil, err
	}
	if offline {
		cached, ok := readCachedSize(cacheDir, url)
		if !ok {
			return fail(fmt.Errorf("%w: no cached size for %s", ErrOfflineMiss, url))
		}
		r.size = cached
	} else {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
		if err != nil {
			return fail(err)
		}
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := r.client.Do(req)
		if err != nil {
			// Fall back to cached Content-Length so warm caches remain usable offline.
			if cached, ok := readCachedSize(cacheDir, url); ok {
				r.size = cached
			} else {
				return fail(err)
			}
		} else {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 {
				return fail(&StatusError{URL: url, Status: resp.Status})
			}
			if resp.Header.Get("Accept-Ranges") != "bytes" {
				return fail(errors.New("server does not advertise byte ranges"))
			}
			r.size = resp.ContentLength
			writeCachedSize(cacheDir, url, r.size)
		}
	}
	if cacheDir != "" {
		dc, err := openDiskCache(cacheDir, url, r.size, offline)
		if !offline && (errors.Is(err, syscall.EROFS) || errors.Is(err, os.ErrPermission)) {
			// A VM can share the host's warm cache read-only. Reopen
			// under the same prune lock and keep new ranges in memory.
			// Preserve the original error if there is no readable cache.
			if ro, readErr := openDiskCache(cacheDir, url, r.size, true); readErr == nil {
				r.writeErr, dc, err = err, ro, nil
			}
		}
		if offline && os.IsNotExist(err) {
			return fail(fmt.Errorf("%w: no cached ranges for %s", ErrOfflineMiss, url))
		}
		if err != nil {
			return fail(err)
		}
		r.disk, r.dir = dc, dc.dir
	}
	return r, nil
}

func (r *rangeReader) Close() error {
	r.cancel()
	r.client.CloseIdleConnections()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.disk == nil {
		return nil
	}
	err := r.disk.close()
	r.disk = nil
	return err
}

// add files e in the in-memory index unless a known extent already covers it, dropping those it covers.
func (r *rangeReader) add(e *extent) {
	i := sort.Search(len(r.extents), func(i int) bool { return r.extents[i].off >= e.off })
	if i > 0 && r.extents[i-1].off+r.extents[i-1].n >= e.off+e.n {
		return
	}
	if i < len(r.extents) && r.extents[i].off == e.off && r.extents[i].n >= e.n {
		return
	}
	j := i
	for j < len(r.extents) && r.extents[j].off+r.extents[j].n <= e.off+e.n {
		j++
	}
	r.extents = slices.Replace(r.extents, i, j, e)
}

func (r *rangeReader) drop(e *extent) {
	if i := slices.Index(r.extents, e); i >= 0 {
		r.extents = slices.Delete(r.extents, i, i+1)
	}
}

// find returns the in-memory extent holding the byte at pos, or nil and where the next extent begins.
func (r *rangeReader) find(pos int64) (*extent, int64) {
	i := sort.Search(len(r.extents), func(i int) bool { return r.extents[i].off > pos })
	if i > 0 && pos < r.extents[i-1].off+r.extents[i-1].n {
		return r.extents[i-1], 0
	}
	if i < len(r.extents) {
		return nil, r.extents[i].off
	}
	return nil, r.size
}

// hold keeps e's bytes in memory, releasing the oldest held to stay within memBytes.
func (r *rangeReader) hold(e *extent, b []byte) {
	e.data = b
	r.loaded = append(r.loaded, e)
	r.held += e.n
	for r.held > memBytes && len(r.loaded) > 1 {
		oldest := r.loaded[0]
		r.loaded = r.loaded[1:]
		r.held -= oldest.n
		r.drop(oldest)
	}
}

// storeLocked records fetched bytes [start, start+len(b)) in the disk or memory cache.
// Caller must hold r.mu.
func (r *rangeReader) storeLocked(start int64, b []byte) error {
	if r.closed {
		return os.ErrClosed
	}
	if r.disk != nil && r.writeErr == nil {
		if err := r.disk.put(start, b); err != nil {
			return fmt.Errorf("write cache: %w", err)
		}
		return nil
	}
	e := &extent{off: start, n: int64(len(b))}
	r.add(e)
	r.hold(e, b)
	return nil
}

func (r *rangeReader) overlappingInflightLocked(start, end int64) *inflightFetch {
	for _, f := range r.inflight {
		if f.start < end && start < f.end {
			return f
		}
	}
	return nil
}

func (r *rangeReader) removeInflightLocked(target *inflightFetch) {
	if i := slices.Index(r.inflight, target); i >= 0 {
		r.inflight = slices.Delete(r.inflight, i, i+1)
		close(target.done)
	}
}

// fetchRange downloads [start, end) using client and ctx without touching r.mu or caches.
func (r *rangeReader) fetchRange(ctx context.Context, client *http.Client, start, end int64) ([]byte, error) {
	b := make([]byte, end-start)
	body := r.open(ctx, client, start, end)
	_, err := io.ReadFull(body, b)
	body.Close()
	if err != nil {
		return nil, err
	}
	return b, nil
}

// cached copies into p what is already held at pos, or returns 0 and where the next held byte is.
func (r *rangeReader) cached(p []byte, pos int64) (int, int64) {
	e, next := r.find(pos)
	if e != nil {
		return copy(p, e.data[pos-e.off:]), 0
	}
	if r.disk != nil {
		n, diskNext := r.disk.read(p, pos)
		// A gap ends at the next extent in either cache.
		return n, min(next, diskNext)
	}
	return 0, next
}

type chunkResult struct {
	data []byte
	err  error
}

type chunkTask struct {
	byteRange
	ch chan chunkResult
}

// fetchOrdered downloads ranges using up to workers concurrent range requests with a bounded
// sliding window, calling deliver in strict index order as each chunk completes. The first error,
// from a fetch or from deliver, cancels the rest and is returned.
func (r *rangeReader) fetchOrdered(ctx context.Context, client *http.Client, ranges []byteRange, workers int, deliver func(i int, data []byte) error) error {
	workers = min(workers, len(ranges))
	if workers <= 1 {
		for i, br := range ranges {
			data, err := r.fetchRange(ctx, client, br.start, br.end)
			if err == nil {
				err = deliver(i, data)
			}
			if err != nil {
				return err
			}
		}
		return nil
	}

	fetchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var errMu sync.Mutex
	var firstErr error
	recordErr := func(err error) error {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		err = firstErr
		errMu.Unlock()
		cancel()
		return err
	}

	slots := make(chan chan chunkResult, min(len(ranges), workers*2))
	tasks := make(chan chunkTask)

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for task := range tasks {
				data, err := r.fetchRange(fetchCtx, client, task.start, task.end)
				if err != nil {
					recordErr(err)
				}
				task.ch <- chunkResult{data: data, err: err}
			}
		})
	}
	wg.Go(func() {
		defer close(tasks)
		defer close(slots)
		for _, br := range ranges {
			ch := make(chan chunkResult, 1)
			select {
			case <-fetchCtx.Done():
				return
			case slots <- ch:
			}
			select {
			case <-fetchCtx.Done():
				ch <- chunkResult{err: fetchCtx.Err()}
				return
			case tasks <- chunkTask{byteRange: br, ch: ch}:
			}
		}
	})

	var retErr error
	for i := range ranges {
		ch, ok := <-slots
		if !ok {
			retErr = recordErr(fetchCtx.Err())
			break
		}
		res := <-ch
		if res.err == nil {
			res.err = deliver(i, res.data)
		}
		if res.err != nil {
			retErr = recordErr(res.err)
			break
		}
	}
	cancel()
	wg.Wait()
	return retErr
}

func (r *rangeReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= r.size {
		return 0, io.EOF
	}
	end := min(off+int64(len(p)), r.size)
	if end == off {
		return 0, nil
	}

	remaining := []byteRange{{start: off, end: end}}
	firstPass := true
	// filled is how much of p is filled from its start when nothing before low is still pending.
	filled := func(low int64) int { return int(min(max(low, off), end) - off) }

	for len(remaining) > 0 {
		var toFetch []*inflightFetch
		var ranges, nextRemaining []byteRange
		var waitCh chan struct{}
		var fetchBytes int64

		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return filled(remaining[0].start), os.ErrClosed
		}
		ahead := firstPass && off == r.lastEnd && len(p) <= smallRead
		if firstPass {
			r.lastEnd = end
			r.reads = joinRange(r.reads, Range{Off: off, Len: end - off})
			firstPass = false
		}
		for _, rem := range remaining {
			for pos := rem.start; pos < rem.end; {
				c, next := r.cached(p[pos-off:rem.end-off], pos)
				if c > 0 {
					pos += int64(c)
					continue
				}
				gapEnd := min(rem.end, next)
				fetchStop := gapEnd
				if ahead {
					fetchStop = min(max(fetchStop, pos+readAhead), next)
					// Never let speculative read-ahead collide with an active fetch past gapEnd.
					for _, f := range r.inflight {
						if f.start >= gapEnd && f.start < fetchStop {
							fetchStop = f.start
						}
					}
				}
				if r.offline {
					// An offline reader never fetches, so nothing is in flight or registered yet.
					r.mu.Unlock()
					return filled(pos), fmt.Errorf("%w: range [%d, %d) of %s", ErrOfflineMiss, pos, min(pos+r.chunkSize, fetchStop), r.url)
				}
				for cs := pos; cs < fetchStop; {
					br := byteRange{start: cs, end: min(cs+r.chunkSize, fetchStop)}
					if f := r.overlappingInflightLocked(br.start, br.end); f != nil {
						if waitCh == nil {
							waitCh = f.done
						}
						if cs < gapEnd {
							nextRemaining = append(nextRemaining, byteRange{start: cs, end: min(br.end, gapEnd)})
						}
					} else {
						in := &inflightFetch{byteRange: br, done: make(chan struct{})}
						r.inflight = append(r.inflight, in)
						toFetch = append(toFetch, in)
						ranges = append(ranges, br)
						fetchBytes += br.end - br.start
					}
					cs = br.end
				}
				pos = gapEnd
			}
		}
		r.mu.Unlock()

		if len(toFetch) == 0 {
			if len(nextRemaining) == 0 {
				break
			}
			select {
			case <-waitCh:
			case <-r.ctx.Done():
				return filled(nextRemaining[0].start), r.ctx.Err()
			}
			remaining = nextRemaining
			continue
		}

		committed := 0
		deliver := func(i int, data []byte) error {
			in := toFetch[i]
			r.mu.Lock()
			err := r.storeLocked(in.start, data)
			r.removeInflightLocked(in)
			r.mu.Unlock()
			if err != nil {
				return err
			}
			if lo, hi := max(in.start, off), min(in.end, end); lo < hi {
				copy(p[lo-off:hi-off], data[lo-in.start:hi-in.start])
			}
			committed = i + 1
			return nil
		}
		workers := 1
		if fetchBytes >= parallelMinBytes {
			workers = r.workers
		}
		if err := r.fetchOrdered(r.ctx, r.client, ranges, workers, deliver); err != nil {
			low := end
			if len(nextRemaining) > 0 {
				low = nextRemaining[0].start
			}
			if committed < len(toFetch) {
				low = min(low, toFetch[committed].start)
				r.mu.Lock()
				for _, in := range toFetch[committed:] {
					r.removeInflightLocked(in)
				}
				r.mu.Unlock()
			}
			return filled(low), err
		}
		remaining = nextRemaining
	}

	n := int(end - off)
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// rangeBody reads the remote bytes [off, end) front to back. When a response body breaks partway
// it carries on from the byte reached with a new range request instead of starting over, as it
// does after a request that failed or met a server error. Every response has to be exactly the
// range asked for; one that is not ends the read at once.
type rangeBody struct {
	ctx      context.Context
	r        *rangeReader
	client   *http.Client
	off, end int64
	body     io.ReadCloser
	requests int
	stalled  int       // requests made since the last byte came
	since    time.Time // when the first of them failed
	refused  error     // an answer that was not the range asked for: final, never retried
}

func (r *rangeReader) open(ctx context.Context, client *http.Client, off, end int64) *rangeBody {
	return &rangeBody{ctx: ctx, r: r, client: client, off: off, end: end}
}

func (b *rangeBody) request() error {
	req, err := http.NewRequestWithContext(b.ctx, http.MethodGet, b.r.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", b.off, b.end-1))
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		resp.Body.Close()
		return fmt.Errorf("server answered %s", resp.Status)
	}
	want := fmt.Sprintf("bytes %d-%d/%d", b.off, b.end-1, b.r.size)
	if resp.StatusCode != http.StatusPartialContent || resp.Header.Get("Content-Range") != want ||
		(resp.ContentLength >= 0 && resp.ContentLength != b.end-b.off) {
		resp.Body.Close()
		b.refused = fmt.Errorf("server did not honor the range request (%s, %q, %d bytes): refusing a full download",
			resp.Status, resp.Header.Get("Content-Range"), resp.ContentLength)
		return b.refused
	}
	b.body = resp.Body
	b.r.requests.Add(1)
	return nil
}

func (b *rangeBody) Read(p []byte) (int, error) {
	for b.off < b.end {
		if b.refused != nil {
			return 0, b.refused
		}
		if err := b.ctx.Err(); err != nil {
			return 0, err
		}
		var n int
		var err error
		if b.body == nil {
			if b.requests == rangeRequests {
				return 0, fmt.Errorf("range request abandoned at byte %d", b.off)
			}
			b.requests++
			b.stalled++
			if err = b.request(); unmendable(err) {
				return 0, fmt.Errorf("range request failed at byte %d: %w", b.off, err)
			}
		}
		if err == nil {
			n, err = b.body.Read(p[:min(int64(len(p)), b.end-b.off)])
			b.off += int64(n)
			b.r.bytes.Add(int64(n))
		}
		if n > 0 {
			b.stalled = 0
		}
		if err != nil {
			b.Close()
			if cerr := b.ctx.Err(); cerr != nil {
				return n, cerr
			}
			if b.off < b.end && b.refused == nil {
				var waited time.Duration
				if b.stalled == 1 {
					b.since = time.Now()
				} else if b.stalled > 1 {
					waited = time.Since(b.since)
				}
				if b.requests == rangeRequests || b.stalled >= stalledRequests && waited >= stallBudget {
					if err == io.EOF {
						err = io.ErrUnexpectedEOF
					}
					return n, fmt.Errorf("range request failed at byte %d: %w", b.off, err)
				}
				if b.stalled > 0 { // a body that broke after bytes came is asked for again at once
					pause := min(stallPause<<min(b.stalled-1, 10), stallPauseMax)
					fmt.Fprintf(stallLog, "rangefs: no byte at %d for %s (%v): asking again in %s\n",
						b.off, waited.Round(time.Second), err, pause)
					timer := time.NewTimer(pause)
					select {
					case <-b.ctx.Done():
						timer.Stop()
						return n, b.ctx.Err()
					case <-timer.C:
					}
				}
			}
		}
		if n > 0 {
			return n, nil
		}
	}
	return 0, io.EOF
}

// unmendable is whether a request failed for a reason that asking again does not mend: the
// server's name is not known (not a lookup that timed out or was told to try again), or nothing
// takes connections where it is. A request that stalls, is slow, or meets a server error is asked
// again (see stallBudget).
func unmendable(err error) bool {
	var lookup *net.DNSError
	if errors.As(err, &lookup) {
		return !lookup.IsTimeout && !lookup.IsTemporary
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

func (b *rangeBody) Close() error {
	if b.body != nil {
		b.body.Close()
		b.body = nil
	}
	return nil
}
