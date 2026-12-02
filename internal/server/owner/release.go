package owner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Public and trusted route paths.
const (
	// HealthPath answers whether this owner serves, without dispatch.
	HealthPath = "/healthz"
	// StopStatusPath is the non-data control route for a stop's status by
	// its status secret.
	StopStatusPath = "/control/v1/stop-status"
	// IssuerStopPath is the trusted host route for a signed issuer stop.
	IssuerStopPath = "/trusted/v1/issuer-stop"
	// RouteRPC and RouteWatch name the release routes in frames and traces.
	RouteRPC   = "rpc"
	RouteWatch = "watch"
	// maxControlBody bounds control route request bodies.
	maxControlBody = 16 << 10
)

func (o *Owner) newPublicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(httpjson.Path, o.serveRPC)
	mux.HandleFunc(HealthPath, o.serveHealth)
	mux.HandleFunc(StopStatusPath, o.serveStopStatus)
	o.mountWatch(mux)
	return mux
}

func (o *Owner) newTrustedHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(IssuerStopPath, o.serveIssuerStop)
	return mux
}

// bearer extracts the bearer credential exactly as presented. The transport's
// authenticator remains the only verifier; this only derives the stop key.
func bearer(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}

// responseBuffer captures the composition's complete response so no byte,
// status or header reaches the socket before fence admission. It exposes
// only the read-deadline control the JSON transport uses; it offers no
// Unwrap, Flush or Hijack path around the fence.
type responseBuffer struct {
	under  http.ResponseWriter
	header http.Header
	status int
	body   bytes.Buffer
}

func newResponseBuffer(w http.ResponseWriter) *responseBuffer {
	return &responseBuffer{under: w, header: http.Header{}}
}

func (b *responseBuffer) Header() http.Header { return b.header }

func (b *responseBuffer) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}

func (b *responseBuffer) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

func (b *responseBuffer) SetReadDeadline(deadline time.Time) error {
	return http.NewResponseController(b.under).SetReadDeadline(deadline)
}

func copyHeader(dst, src http.Header) {
	for key, values := range src {
		dst[key] = append([]string(nil), values...)
	}
}

// requestMethods returns the JSON-RPC method names of a request body and
// whether it is a batch. Malformed bodies return no names.
func requestMethods(body []byte) ([]string, bool) {
	body = bytes.TrimSpace(body)
	var calls []json.RawMessage
	batch := len(body) > 0 && body[0] == '['
	if batch {
		if json.Unmarshal(body, &calls) != nil {
			return nil, true
		}
	} else {
		calls = []json.RawMessage{body}
	}
	methods := make([]string, 0, len(calls))
	for _, raw := range calls {
		var envelope struct {
			Method string `json:"method"`
		}
		if json.Unmarshal(raw, &envelope) != nil {
			return nil, batch
		}
		methods = append(methods, envelope.Method)
	}
	return methods, batch
}

// rpcRequest is the request-scoped cell the dispatch seam fills with the
// validated request's method names.
type rpcRequest struct {
	methods []string
	batch   bool
}

type rpcRequestKey struct{}

// beforeDispatch is the owner's httpjson BeforeDispatch seam. It runs after
// authentication admission (including the stop-set check) and request
// validation, with the bytes the transport read under its own limits.
func (o *Owner) beforeDispatch(ctx context.Context, data []byte) context.Context {
	methods, batch := requestMethods(data)
	if cell, ok := ctx.Value(rpcRequestKey{}).(*rpcRequest); ok && cell != nil {
		cell.methods, cell.batch = methods, batch
	}
	keys := publication.KeysFrom(ctx)
	o.trace(publication.Event{Kind: EventDispatch, Route: RouteRPC, Connection: publication.ConnectionFrom(ctx), Stream: publication.RequestFrom(ctx), Keys: keys, Method: strings.Join(methods, ",")})
	if hook := o.cfg.Hooks.AfterAdmission; hook != nil {
		hook(ctx, keys, methods)
	}
	return ctx
}

// serveRPC admits dispatch only while the term is open, binds the request's
// stop key, connection and request identity, installs the ordinary commit
// check at the native pre-COMMIT callback, dispatches into a buffer, and
// releases a dispatch result only through the publication fence. It reads
// no request bytes itself: the transport authenticates first and reads the
// body under its own limits, deadline and concurrency slot.
func (o *Owner) serveRPC(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !o.fence.Serving() {
		o.trace(publication.Event{Kind: EventRefusedNew, Route: RouteRPC, Error: publication.Reason(publication.ErrNotServing)})
		o.refuse(w, publication.ErrNotServing)
		return
	}
	connection := publication.ConnectionFrom(ctx)
	if connection == "" {
		connection = publication.NewNonce()
		ctx = publication.WithConnection(ctx, connection)
	}
	request := publication.NewNonce()
	ctx = publication.WithRequest(ctx, request)
	var keys []publication.Key
	if token, ok := bearer(r); ok {
		keys = []publication.Key{publication.CredentialKey(token)}
		ctx = publication.WithKeys(ctx, keys...)
	}
	ctx = driver.WithWorkflowScopeAuthority(ctx, o.fence.CheckCommit)
	ctx = o.watchContext(ctx)
	cell := &rpcRequest{}
	ctx = context.WithValue(ctx, rpcRequestKey{}, cell)
	buffer := newResponseBuffer(w)
	o.comp.Handler.ServeHTTP(buffer, r.WithContext(ctx))
	status := buffer.status
	if status == 0 {
		status = http.StatusOK
	}
	if status != http.StatusOK || buffer.body.Len() == 0 {
		// Transport control responses (authentication, framing, limits,
		// notifications) carry no dispatch result and are written as is.
		copyHeader(w.Header(), buffer.header)
		w.WriteHeader(status)
		_, _ = w.Write(buffer.body.Bytes())
		return
	}
	frameKeys := keys
	if !cell.batch && len(cell.methods) == 1 && cell.methods[0] == StopMethod {
		// The initiating identity.stop request receives its minimal effect
		// status even though its own credential is now stopped. The status
		// carries no protected data and restores no authority.
		frameKeys = nil
	}
	o.releaseFrame(ctx, w, buffer.header, buffer.body.Bytes(), publication.Frame{Route: RouteRPC, Connection: connection, Stream: request, Sequence: 1, Keys: frameKeys})
}

// releaseFrame stages, admits and writes one complete response. A refusal
// writes only a typed refusal: none of the staged status, headers or bytes.
func (o *Owner) releaseFrame(ctx context.Context, w http.ResponseWriter, header http.Header, body []byte, frame publication.Frame) {
	frame.Bytes = body
	staged, err := o.fence.Stage(ctx, frame)
	if err != nil {
		o.refuse(w, err)
		return
	}
	admitted, err := staged.Admit(ctx)
	if err != nil {
		o.refuse(w, err)
		return
	}
	deadline := admitted.Info().Deadline
	err = admitted.Write(func(payload []byte) error {
		// The admitted lifetime bounds the socket write (K2 finite write
		// deadline), so a slow sink cannot hold the frame's reservation.
		controller := http.NewResponseController(w)
		_ = controller.SetWriteDeadline(deadline)
		defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()
		copyHeader(w.Header(), header)
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(payload); err != nil {
			return err
		}
		if err := controller.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return err
		}
		return nil
	})
	// A fence refusal at write start (expired lifetime, closed fence) wrote
	// zero bytes; answer with the typed refusal rather than an empty 200.
	if errors.Is(err, publication.ErrExpired) || errors.Is(err, publication.ErrNotServing) || errors.Is(err, publication.ErrInvalid) {
		o.refuse(w, err)
	}
}

// refuse writes a typed refusal that discloses nothing about a result.
func (o *Owner) refuse(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	var typed error
	switch {
	case errors.Is(err, publication.ErrStopped):
		status, typed = http.StatusUnauthorized, authn.ErrUnauthenticated
		w.Header().Set("WWW-Authenticate", "Bearer")
	case errors.Is(err, publication.ErrNotServing):
		typed = &model.Error{Message: "owner term is not open", Data: model.ErrorData{Code: "lease_not_held", Hint: "owner term is not open", Retryable: true}}
	case errors.Is(err, publication.ErrLatched):
		typed = &model.Error{Message: "owner admission is latched", Data: model.ErrorData{Code: "lease_not_held", Hint: "owner admission is latched pending reconciliation", Retryable: true}}
	case errors.Is(err, publication.ErrTooLarge):
		// The result exceeds the ordinary release lane; retrying cannot help.
		typed = &model.Error{Message: "result exceeds the release lane", Data: model.ErrorData{Code: "unsupported", Hint: "the result exceeds the ordinary release frame size"}}
	case errors.Is(err, publication.ErrDeadline), errors.Is(err, publication.ErrCapacity), errors.Is(err, publication.ErrExpired):
		typed = &model.Error{Message: "release refused", Data: model.ErrorData{Code: "busy", Hint: "release " + publication.Reason(err), Retryable: true}}
	case errors.Is(err, publication.ErrInvalid):
		status = http.StatusBadRequest
		typed = &model.Error{Message: "invalid request", Data: model.ErrorData{Code: "invalid_request"}}
	default:
		status = http.StatusInternalServerError
		typed = &model.Error{Message: "internal error", Data: model.ErrorData{Code: "internal_error"}}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(o.comp.RPC.TransportError(typed))
}

type healthResponse struct {
	Status  string `json:"status"`
	Serving bool   `json:"serving"`
	Phase   string `json:"phase"`
	Term    uint64 `json:"term"`
}

// serveHealth answers without dispatch or authentication, including for a
// refused second owner. It discloses no protected data.
func (o *Owner) serveHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	status := o.fence.Status()
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok", Serving: o.fence.Serving(), Phase: string(status.Phase), Term: status.Term})
}

type statusRequest struct {
	StatusSecret string `json:"statusSecret"`
}

// serveStopStatus returns one operation's stop status to the holder of its
// status secret. It is a control response: no bearer, no data.
func (o *Owner) serveStopStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var request statusRequest
	if err := decodeStrict(r, &request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	status, err := o.StatusBySecret(r.Context(), request.StatusSecret)
	switch {
	case errors.Is(err, ErrStatusDenied):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	case errors.Is(err, ErrContinuity):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "lease_not_held"})
		return
	case err != nil:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// IssuerNotice is a signed keyed stop notice from a trusted issuer.
type IssuerNotice struct {
	Issuer    string `json:"issuer"`
	Notice    string `json:"notice"`
	Key       string `json:"key"`
	Lifetime  string `json:"lifetime"`
	Signature string `json:"signature"`
}

// NoticeBytes is the canonical signed form of an issuer notice.
func NoticeBytes(notice IssuerNotice) []byte {
	var b bytes.Buffer
	for _, part := range []string{"plug.v1.owner.issuer-stop", notice.Issuer, notice.Notice, notice.Key, notice.Lifetime} {
		b.WriteString(part)
		b.WriteByte(0)
	}
	return b.Bytes()
}

// serveIssuerStop verifies a signed issuer notice outside every lock and
// commits the keyed stop with the same stop writer as identity.stop.
func (o *Owner) serveIssuerStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var notice IssuerNotice
	if err := decodeStrict(r, &notice); err != nil || !validIssuerID(notice.Issuer) || notice.Notice == "" || notice.Key == "" || notice.Lifetime == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	key, ok := o.cfg.Issuers[notice.Issuer]
	signature, err := hex.DecodeString(notice.Signature)
	if !ok || err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, NoticeBytes(notice), signature) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated"})
		return
	}
	status, err := o.Stop(r.Context(), StopRequest{RequestID: notice.Notice, Class: ClassIssuer, Key: publication.Key(notice.Key), Lifetime: notice.Lifetime, Issuer: notice.Issuer})
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, status)
	case errors.Is(err, ErrStopConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "conflict"})
	case errors.Is(err, ErrNotStarted), errors.Is(err, ErrContinuity):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "lease_not_held"})
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
	}
}

func decodeStrict(r *http.Request, target any) error {
	decoder := json.NewDecoder(io.LimitReader(r.Body, maxControlBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		status, data = http.StatusInternalServerError, []byte(`{"error":"internal_error"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
