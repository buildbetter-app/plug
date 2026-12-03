package v1host

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
)

// The watch hook. The stock fixed composition serves HTTP JSON only; on the
// integrated host the fence owner serves the watch stream, and a
// HostConfig.Watch mount supplies the transport that subscribes and reads
// it (see internal/integration/v1vertical/COMPOSITION.md). Without a mount,
// Host.Watch and Host.OpenWatch return ErrWatchNotMounted. With one, cells
// open streams with Host.OpenWatch, which records every frame as evidence.

// ErrWatchNotMounted is returned by Host.Watch and Host.OpenWatch when the
// host has no watch transport: HostConfig.Watch is nil until the fence
// leaf's transport is composed.
var ErrWatchNotMounted = errors.New("v1host: no watch transport is mounted")

// WatchFile is the evidence file of watch frames, next to wire.jsonl.
const WatchFile = "watch.jsonl"

// WatchFrame is one frame of a watch stream: its sequence in the stream
// and its exact bytes.
type WatchFrame struct {
	Seq   uint64
	Bytes []byte
}

// WatchStream is one open watch subscription. Next returns the next frame,
// or an error when the stream ends (io.EOF for a clean end) or ctx is done.
type WatchStream interface {
	Next(context.Context) (WatchFrame, error)
	Close() error
}

// WatchRequest is one watch open: the host-issued credential, the
// subscription parameters, and the cell step it belongs to. A transport
// that subscribes over JSON-RPC sends that call through a Client of the
// bind (NewClient(BindContext.Recorder, BindContext.URL, nil)) under this
// cell and step, so the subscription is a recorded public exchange.
type WatchRequest struct {
	Cell       *Cell
	Step       string
	Credential *Credential
	Params     map[string]any
}

// WatchTransport opens watch streams on a host's public route.
type WatchTransport interface {
	Open(ctx context.Context, req WatchRequest) (WatchStream, error)
}

// WatchMount mounts a watch transport on one bind. It runs after the
// composition is built and before HostConfig.WrapHandler, receives the
// composition and its public handler, and returns the transport and the
// handler to serve (the given one, or one that adds the watch route).
// BindContext.URL is the base URL the handler will be served on.
type WatchMount func(ctx context.Context, b BindContext, comp *authzrpc.Composition, handler http.Handler) (WatchTransport, http.Handler, error)

// OpenWatch opens a watch stream on the current bind's transport for step
// of the host's cell, with cred, and returns a stream that records every
// frame in watch.jsonl: the frame sequence, the redacted frame bytes
// (base64) and the SHA-256 of the original bytes; a redacted frame is
// logged in redactions.jsonl. The open and the close are notes
// (watch-open, watch-close). Frames are watch egress, not JSON-RPC
// exchanges, so they never count as a cell's public exchange. Without a
// mounted transport it returns ErrWatchNotMounted and records nothing.
func (h *Host) OpenWatch(ctx context.Context, step string, cred *Credential, params map[string]any) (WatchStream, error) {
	transport, err := h.Watch()
	if err != nil {
		return nil, err
	}
	if cred != nil {
		h.rec.AddCredential(cred)
	}
	open := watchNote{Step: step, Generation: h.generation}
	if cred != nil {
		open.Role, open.CredentialSHA256 = cred.Role, cred.SHA256
	}
	if data, err := encodeJSON(params, false); err == nil {
		open.ParamsSHA256 = sha256Hex(data)
	}
	stream, err := transport.Open(ctx, WatchRequest{Cell: h.cell, Step: step, Credential: cred, Params: params})
	if err == nil && nilValue(stream) {
		err = errors.New("v1host: the watch transport returned no stream")
	}
	if err != nil {
		open.Error = h.engine.scrub(err).Error()
		h.rec.RecordNote(h.cell, "watch-open", open)
		return nil, err
	}
	h.rec.RecordNote(h.cell, "watch-open", open)
	return &recordedStream{rec: h.rec, cell: h.cell, note: open, inner: stream}, nil
}

// watchNote is the notes.jsonl value of a watch open or close.
type watchNote struct {
	Step             string `json:"step"`
	Generation       int    `json:"generation"`
	Role             string `json:"role,omitempty"`
	CredentialSHA256 string `json:"credential_sha256,omitempty"`
	ParamsSHA256     string `json:"params_sha256,omitempty"`
	Frames           int    `json:"frames"`
	Error            string `json:"error,omitempty"`
}

// recordedStream records the frames of one watch stream.
type recordedStream struct {
	rec   *Recorder
	cell  *Cell
	inner WatchStream

	mu     sync.Mutex
	note   watchNote
	closed bool
}

func (s *recordedStream) Next(ctx context.Context) (WatchFrame, error) {
	f, err := s.inner.Next(ctx)
	if err != nil {
		return f, err
	}
	s.mu.Lock()
	s.note.Frames++
	s.mu.Unlock()
	s.rec.recordWatchFrame(s.cell, s.note.Step, s.note.Role, f)
	return f, nil
}

// Close closes the stream once and records the close with its frame count.
func (s *recordedStream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	err := s.inner.Close()
	s.mu.Lock()
	note := s.note
	s.mu.Unlock()
	note.Error = ""
	if err != nil {
		note.Error = err.Error()
	}
	s.rec.RecordNote(s.cell, "watch-close", note)
	return err
}

// watchLine is one watch.jsonl entry.
type watchLine struct {
	Cell        string `json:"cell"`
	Step        string `json:"step"`
	Role        string `json:"role,omitempty"`
	FrameSeq    uint64 `json:"frame_seq"`
	UTC         string `json:"utc"`
	FrameBytes  []byte `json:"frame_bytes"`
	FrameSHA256 string `json:"frame_sha256"`
	Redacted    bool   `json:"redacted"`
}

// recordWatchFrame appends one frame, its bytes redacted, to watch.jsonl
// and logs a redaction of the frame bytes in redactions.jsonl.
func (r *Recorder) recordWatchFrame(c *Cell, step, role string, f WatchFrame) {
	red := r.redactor.Redact(f.Bytes)
	r.mu.Lock()
	defer r.mu.Unlock()
	if red.Changed() {
		r.logRedactionLocked(c.ID(), step, "watch-frame", 0, red)
	}
	r.appendLocked(WatchFile, watchLine{
		Cell: c.ID(), Step: step, Role: role, FrameSeq: f.Seq, UTC: utcNow(),
		FrameBytes: red.Redacted, FrameSHA256: red.OriginalSHA256, Redacted: red.Changed(),
	})
}
