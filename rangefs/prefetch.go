package rangefs

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sort"
)

// Range is a part of a restore image.
type Range struct{ Off, Len int64 }

// joinRange adds a range to ranges, which are in order and do not touch, and keeps them so.
func joinRange(ranges []Range, r Range) []Range {
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i].Off+ranges[i].Len >= r.Off })
	j, end := i, r.Off+r.Len
	for ; j < len(ranges) && ranges[j].Off <= end; j++ {
		r.Off, end = min(r.Off, ranges[j].Off), max(end, ranges[j].Off+ranges[j].Len)
	}
	r.Len = end - r.Off
	return slices.Replace(ranges, i, j, r)
}

// Reads is what has been read of a remote image since it was opened, whether it had to be fetched or was in
// the cache directory: in order, and adjoining parts as one. Another run that does the same can have it
// fetched at once with Prefetch. What KeepDecoded had kept is not in it, so it is to be recorded without that.
func (m *Image) Reads() []Range {
	if m.remote == nil {
		return nil
	}
	m.remote.mu.Lock()
	defer m.remote.mu.Unlock()
	return slices.Clone(m.remote.reads)
}

// Prefetch fetches the parts of a remote image that the cache directory does not have yet, several at once.
// A run fetches each part when a guest comes to need it, and the guest waits for it: where it is known
// what a run will need, having it first takes a fraction of the time. progress, if not nil, is told how many
// bytes of those to be fetched have been, first of none. It does nothing for a local image, or without a
// cache directory. A read-only cache that lacks a requested range returns its write error.
// When it is stopped by ctx or an error, what was fetched is kept.
func (m *Image) Prefetch(ctx context.Context, ranges []Range, progress func(done, total int64)) error {
	r := m.remote
	if r == nil || r.offline {
		return nil
	}
	var wanted []Range
	for _, want := range ranges {
		if want.Off < 0 || want.Len < 0 {
			return fmt.Errorf("prefetch %d bytes at %d", want.Len, want.Off)
		}
		if want.Off < r.size && want.Len > 0 {
			wanted = joinRange(wanted, Range{Off: want.Off, Len: min(want.Len, r.size-want.Off)})
		}
	}
	r.mu.Lock()
	if r.closed || r.disk == nil {
		defer r.mu.Unlock()
		if r.closed {
			return os.ErrClosed
		}
		return nil
	}
	r.disk.refresh()
	var missing []byteRange
	for _, want := range wanted {
		for _, gap := range gaps(r.disk.spans, want.Off, want.Off+want.Len) {
			// What little lies between two takes less time to fetch than another request.
			if n := len(missing) - 1; n >= 0 && gap.start-missing[n].end <= readAhead {
				missing[n].end = gap.end
			} else {
				missing = append(missing, gap)
			}
		}
	}
	r.mu.Unlock()
	if len(missing) == 0 {
		return nil
	}
	if r.writeErr != nil {
		return r.writeErr
	}
	var chunks []byteRange
	var done, total int64
	for _, gap := range missing {
		chunks = r.chunks(chunks, gap)
		total += gap.end - gap.start
	}
	if progress == nil {
		progress = func(int64, int64) {}
	}
	progress(0, total)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(r.ctx, cancel)() // the image is closed
	return r.fetchOrdered(ctx, r.client, chunks, r.workers, func(i int, data []byte) error {
		r.mu.Lock()
		err := r.storeLocked(chunks[i].start, data)
		r.mu.Unlock()
		done += int64(len(data))
		progress(done, total)
		return err
	})
}
