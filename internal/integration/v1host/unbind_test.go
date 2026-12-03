package v1host

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
)

// Unit tests of how Close, Reopen and Rebind end a bind that still serves
// a watch stream. They run SQLite hosts on loopback; no container.

// unitWatchPath is the watch route of closingWatch.
const unitWatchPath = "/watch-unit"

// closingWatch is a composition whose watch route sends one frame and then
// holds the stream until the composition closes, as the fence owner's
// watch ends on the owner's close; with ignoreClose (read at each bind) it
// holds the stream until its connection goes away. It records when
// Composed.Close ran and why and when each stream ended.
type closingWatch struct {
	mu          sync.Mutex
	ignoreClose bool
	closed      chan struct{} // of the current bind
	closeAt     []time.Time
	ends        []streamEnd
}

type streamEnd struct {
	at     time.Time
	reason string
}

func (w *closingWatch) config(grace time.Duration) HostConfig {
	return HostConfig{
		CloseGrace: grace,
		Compose: func(ctx context.Context, _ BindContext, c authzrpc.Config) (Composed, error) {
			comp, err := authzrpc.New(ctx, c)
			if err != nil {
				return Composed{}, err
			}
			closed := make(chan struct{})
			w.mu.Lock()
			w.closed = closed
			w.mu.Unlock()
			return Composed{Composition: comp, Close: func(context.Context) error {
				w.mu.Lock()
				w.closeAt = append(w.closeAt, time.Now())
				w.mu.Unlock()
				close(closed)
				return nil
			}}, nil
		},
		Watch: func(_ context.Context, b BindContext, _ *authzrpc.Composition, next http.Handler) (WatchTransport, http.Handler, error) {
			w.mu.Lock()
			closed, ignoreClose := w.closed, w.ignoreClose
			w.mu.Unlock()
			mux := http.NewServeMux()
			mux.Handle("/", next)
			mux.HandleFunc(unitWatchPath, func(rw http.ResponseWriter, r *http.Request) {
				rw.Header().Set("Content-Type", "application/x-ndjson")
				_, _ = io.WriteString(rw, "{\"frame\":1}\n")
				rw.(http.Flusher).Flush()
				end := streamEnd{reason: "client gone"}
				if ignoreClose {
					<-r.Context().Done()
				} else {
					select {
					case <-closed:
						end.reason = "composition close"
					case <-r.Context().Done():
					}
				}
				end.at = time.Now()
				w.mu.Lock()
				w.ends = append(w.ends, end)
				w.mu.Unlock()
			})
			return unitWatchTransport{url: b.URL}, mux, nil
		},
	}
}

func (w *closingWatch) setIgnoreClose(v bool) {
	w.mu.Lock()
	w.ignoreClose = v
	w.mu.Unlock()
}

func (w *closingWatch) observed() ([]time.Time, []streamEnd) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]time.Time(nil), w.closeAt...), append([]streamEnd(nil), w.ends...)
}

// unitWatchTransport opens the closingWatch route with the credential.
type unitWatchTransport struct{ url string }

func (u unitWatchTransport) Open(ctx context.Context, req WatchRequest) (WatchStream, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url+unitWatchPath, nil)
	if err != nil {
		return nil, err
	}
	if err := req.Credential.Authorize(r); err != nil {
		return nil, err
	}
	transport := &http.Transport{Proxy: nil, DisableCompression: true}
	resp, err := (&http.Client{Transport: transport}).Do(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, errors.New("watch route: " + resp.Status)
	}
	return &unitWatchStream{body: resp.Body, r: bufio.NewReader(resp.Body), transport: transport}, nil
}

type unitWatchStream struct {
	body      io.ReadCloser
	r         *bufio.Reader
	transport *http.Transport
	seq       uint64
}

func (s *unitWatchStream) Next(context.Context) (WatchFrame, error) {
	line, err := s.r.ReadBytes('\n')
	if err != nil {
		return WatchFrame{}, err
	}
	s.seq++
	return WatchFrame{Seq: s.seq, Bytes: line}, nil
}

func (s *unitWatchStream) Close() error {
	err := s.body.Close()
	s.transport.CloseIdleConnections()
	return err
}

// openUnitWatch opens one stream on h with a client deadline far beyond
// any transition and reads its first frame.
func openUnitWatch(t *testing.T, h *Host) WatchStream {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	stream, err := h.OpenWatch(ctx, "watch", h.Credential(RoleOwner), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	if _, err := stream.Next(ctx); err != nil {
		t.Fatalf("first watch frame: %v", err)
	}
	return stream
}

// TestUnbindLetsTheCompositionEndItsStreams keeps one watch stream open
// across Rebind, Reopen and Close. Composed.Close runs before the harness
// waits for active requests, so the composition's close ends the stream
// (cleanly, at once) and the transition returns promptly; no connection is
// forced.
func TestUnbindLetsTheCompositionEndItsStreams(t *testing.T) {
	for _, c := range []struct {
		name       string
		transition func(*Host)
	}{
		{"rebind", func(h *Host) { h.Rebind(t) }},
		{"reopen", func(h *Host) { h.Reopen(t) }},
		{"close", func(h *Host) {
			if err := h.Close(); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := newTestRecorder(t, "unit")
			w := &closingWatch{}
			h := OpenHost(t, newSQLiteEngine(t), rec, nil, w.config(0))
			stream := openUnitWatch(t, h)

			start := time.Now()
			c.transition(h)
			took := time.Since(start)
			if took >= DefaultCloseGrace {
				t.Fatalf("%s with a live watch stream took %s: the stream held the transition", c.name, took)
			}
			if _, err := stream.Next(context.Background()); !errors.Is(err, io.EOF) {
				t.Fatalf("after %s the stream ended with %v, want a clean end (io.EOF)", c.name, err)
			}
			closeAt, ends := w.observed()
			if len(closeAt) != 1 || len(ends) != 1 {
				t.Fatalf("composition closes %d, stream ends %d", len(closeAt), len(ends))
			}
			if ends[0].reason != "composition close" || ends[0].at.Before(closeAt[0]) {
				t.Fatalf("the stream ended by %q at +%s, the composition closed at +%s", ends[0].reason, ends[0].at.Sub(start), closeAt[0].Sub(start))
			}
			if note := lastNote(readJSONLines(t, filepath.Join(rec.Dir(), NotesFile)), "host-unbind-forced"); note != nil {
				t.Fatalf("a connection was forced closed: %v", note)
			}
			t.Logf("%s took %s; the composition closed at +%s and the stream ended at +%s", c.name, took.Round(time.Millisecond),
				closeAt[0].Sub(start).Round(time.Millisecond), ends[0].at.Sub(start).Round(time.Millisecond))
		})
	}
}

// TestUnbindForcesStreamsTheCompositionLeftOpen keeps open a watch stream
// that the composition's close does not end. The transition waits only the
// bind's CloseGrace, then the harness closes the connection, the handler
// returns, the stream ends with an error rather than at its client's
// deadline, and a host-unbind-forced note records it.
func TestUnbindForcesStreamsTheCompositionLeftOpen(t *testing.T) {
	const grace = 300 * time.Millisecond
	rec := newTestRecorder(t, "unit")
	w := &closingWatch{}
	w.setIgnoreClose(true)
	h := OpenHost(t, newSQLiteEngine(t), rec, nil, w.config(grace))
	stream := openUnitWatch(t, h)

	start := time.Now()
	h.Rebind(t)
	took := time.Since(start)
	if took < grace || took >= DefaultCloseGrace {
		t.Fatalf("Rebind took %s, want the grace of %s and little more", took, grace)
	}
	_, err := stream.Next(context.Background())
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the forced stream ended with %v, want a broken connection", err)
	}
	closeAt, ends := w.observed()
	if len(closeAt) != 1 || len(ends) != 1 || ends[0].reason != "client gone" || ends[0].at.Before(closeAt[0].Add(grace)) {
		t.Fatalf("composition closes %v, stream ends %+v", closeAt, ends)
	}
	note := lastNote(readJSONLines(t, filepath.Join(rec.Dir(), NotesFile)), "host-unbind-forced")
	if note == nil || note["active_connections"] != float64(1) || note["grace_ms"] != float64(grace.Milliseconds()) || note["generation"] != float64(0) {
		t.Fatalf("host-unbind-forced note: %v", note)
	}
	// A bind whose route honours the close ends its stream at the close.
	w.setIgnoreClose(false)
	h.Rebind(t)
	again := openUnitWatch(t, h)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := again.Next(context.Background()); !errors.Is(err, io.EOF) {
		t.Fatalf("the second stream ended with %v, want io.EOF", err)
	}
}
