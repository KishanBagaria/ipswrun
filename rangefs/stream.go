package rangefs

import (
	"archive/zip"
	"compress/flate"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// AllowStreaming lets the image read deflate-compressed disk image members. A deflate stream has
// one exact entry point, its start, so such a member is downloaded front to back (fetching chunks
// in parallel through a bounded sliding window when larger than one chunk, resuming any broken
// chunk from the byte reached) and inflated to a file: kept in the cache directory when there is
// one (later opens reuse it), otherwise unlinked as soon as it is created.
func (m *Image) AllowStreaming() { m.streaming = true }

func (m *Image) inflate(member *zip.File) (*os.File, error) {
	if m.remote != nil {
		return m.remote.inflated(member)
	}
	dir := ""
	if m.cacheDir != "" {
		dir = filepath.Join(m.cacheDir, "local")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	return inflateStream(dir, member, func() (io.ReadCloser, error) { return member.Open() })
}

func (r *rangeReader) inflated(member *zip.File) (*os.File, error) {
	return inflateStream(r.dir, member, func() (io.ReadCloser, error) {
		if r.offline {
			return nil, fmt.Errorf("%w: compressed member %s of %s", ErrOfflineMiss, member.Name, r.url)
		}
		offset, err := member.DataOffset()
		if err != nil {
			return nil, err
		}
		total := int64(member.CompressedSize64)
		end := offset + total
		client := *r.client
		client.Timeout = 0 // gigabytes; the transfer is bounded by its length instead
		body := r.openStream(&client, offset, end)
		r.streamDone.Store(0)
		r.streamTotal.Store(total)
		counted := &countingReader{Reader: body, n: &r.streamDone}
		return &inflateBody{ReadCloser: flate.NewReader(counted), underlying: body, r: r}, nil
	})
}

// chunks appends to ranges the parts, of at most a chunk each, that a range is fetched in.
func (r *rangeReader) chunks(ranges []byteRange, all byteRange) []byteRange {
	for pos := all.start; pos < all.end; pos += r.chunkSize {
		ranges = append(ranges, byteRange{start: pos, end: min(pos+r.chunkSize, all.end)})
	}
	return ranges
}

// openStream reads [offset, end) in order. A span longer than one chunk is fetched by
// fetchOrdered, chunks in parallel, into a pipe; a shorter one is a single rangeBody.
func (r *rangeReader) openStream(client *http.Client, offset, end int64) io.ReadCloser {
	if end-offset <= r.chunkSize || r.workers <= 1 {
		return r.open(r.ctx, client, offset, end)
	}
	ranges := r.chunks(nil, byteRange{start: offset, end: end})
	ctx, cancel := context.WithCancel(r.ctx)
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pw.CloseWithError(r.fetchOrdered(ctx, client, ranges, r.workers, func(_ int, data []byte) error {
			_, err := pw.Write(data)
			return err
		}))
	}()
	return &pipeStream{PipeReader: pr, cancel: cancel, done: done}
}

// pipeStream is the reading end of openStream's pipe; closing it stops the fetches behind it.
type pipeStream struct {
	*io.PipeReader
	cancel context.CancelFunc
	done   chan struct{}
}

func (s *pipeStream) Close() error {
	s.cancel()
	s.PipeReader.Close()
	<-s.done
	return nil
}

// countingReader adds the bytes read through it to n.
type countingReader struct {
	io.Reader
	n *atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// inflateBody is a streamed member's inflater; closing it ends the stream's progress report.
type inflateBody struct {
	io.ReadCloser
	underlying io.Closer
	r          *rangeReader
}

func (b *inflateBody) Close() error {
	b.r.streamTotal.Store(0)
	return errors.Join(b.ReadCloser.Close(), b.underlying.Close())
}

func inflateStream(dir string, member *zip.File, open func() (io.ReadCloser, error)) (*os.File, error) {
	size := int64(member.UncompressedSize64)
	kept := ""
	if dir != "" {
		kept = filepath.Join(dir, fmt.Sprintf("member-%08x-%s", member.CRC32, strings.ReplaceAll(member.Name, "/", "_")))
		if f, err := os.Open(kept); err == nil {
			if st, err := f.Stat(); err == nil && st.Size() == size {
				return f, nil // verified before it was given this name
			}
			f.Close()
		}
	}
	src, err := open()
	if err != nil {
		return nil, err
	}
	defer src.Close()
	file, err := os.CreateTemp(dir, "member-*.partial")
	if err != nil {
		return nil, err
	}
	discard := func(err error) (*os.File, error) {
		file.Close()
		os.Remove(file.Name())
		return nil, err
	}
	sum := crc32.NewIEEE()
	written, err := io.Copy(io.MultiWriter(file, sum), src)
	if err != nil {
		return discard(err)
	}
	if written != size || sum.Sum32() != member.CRC32 {
		return discard(errors.New("inflated member does not match its declared size and CRC-32"))
	}
	if kept == "" {
		os.Remove(file.Name()) // lives only as long as it stays open
		return file, nil
	}
	if err := os.Rename(file.Name(), kept); err != nil {
		return discard(err)
	}
	return file, nil
}
