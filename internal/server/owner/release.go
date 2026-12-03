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
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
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

// rpcCall is one JSON-RPC call of a request body: its raw id (nil when the
// call has none), its method name and the idempotency key of its
// params._meta ("" when it carries none).
type rpcCall struct {
	id             json.RawMessage
	method         string
	idempotencyKey string
}

// requestCalls returns the JSON-RPC calls of a request body and whether it
// is a batch. Malformed bodies return no calls.
func requestCalls(body []byte) ([]rpcCall, bool) {
	body = bytes.TrimSpace(body)
	var raws []json.RawMessage
	batch := len(body) > 0 && body[0] == '['
	if batch {
		if json.Unmarshal(body, &raws) != nil {
			return nil, true
		}
	} else {
		raws = []json.RawMessage{body}
	}
	calls := make([]rpcCall, 0, len(raws))
	for _, raw := range raws {
		var envelope struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(raw, &envelope) != nil {
			return nil, batch
		}
		calls = append(calls, rpcCall{id: envelope.ID, method: envelope.Method, idempotencyKey: metaIdempotencyKey(envelope.Params)})
	}
	return calls, batch
}

// metaIdempotencyKey returns the idempotency key of one call's params
// exactly as the dispatcher reads it: params._meta decoded into wire.Meta,
// keeping what decoded. It is "" when the params carry none.
func metaIdempotencyKey(params json.RawMessage) string {
	if len(params) == 0 {
		return ""
	}
	var envelope struct {
		Meta wire.Meta `json:"_meta"`
	}
	_ = json.Unmarshal(params, &envelope)
	return envelope.Meta.IdempotencyKey
}

// callMethods returns the method names of calls, nil for no calls (a
// malformed body).
func callMethods(calls []rpcCall) []string {
	if calls == nil {
		return nil
	}
	methods := make([]string, len(calls))
	for i, call := range calls {
		methods[i] = call.method
	}
	return methods
}

// rpcRequest is the request-scoped cell the dispatch seam fills with the
// validated request's calls. checked records that a commit of the request
// passed the owner's pre-COMMIT check (checkCommit, which marks it from the
// commit's own context).
type rpcRequest struct {
	calls   []rpcCall
	methods []string
	batch   bool
	checked atomic.Bool
}

// call returns the call that the response element with id answers: the
// single call of a request, or the batch call with the same raw id (the
// dispatcher echoes the request's id bytes). It is nil when none matches.
func (r *rpcRequest) call(id json.RawMessage) *rpcCall {
	if r == nil {
		return nil
	}
	if !r.batch && len(r.calls) == 1 {
		return &r.calls[0]
	}
	for i := range r.calls {
		if len(id) != 0 && bytes.Equal(bytes.TrimSpace(r.calls[i].id), bytes.TrimSpace(id)) {
			return &r.calls[i]
		}
	}
	return nil
}

// method names the call that the response element with id answers (call).
// Otherwise it names every method of the request.
func (r *rpcRequest) method(id json.RawMessage) string {
	if r == nil {
		return ""
	}
	if call := r.call(id); call != nil {
		return call.method
	}
	return strings.Join(r.methods, ",")
}

// commitChecked records that a commit of the request passed the owner's
// pre-COMMIT check. A nil cell (a commit outside an /rpc/v1 request)
// records nothing.
func (r *rpcRequest) commitChecked() {
	if r != nil {
		r.checked.Store(true)
	}
}

// publishedResult is the buffered result of a request whose commit was
// published.
type publishedResult struct {
	// methods names the calls whose response elements carry a result.
	methods string
	// idempotencyKey is the one idempotency key those calls carry: "" when
	// they carry none, or more than one.
	idempotencyKey string
}

// published reports the published result of a buffered response body (a
// single response object or a batch array): a commit of the request passed
// the owner's pre-COMMIT check, and at least one response element carries a
// result, not an error. A request whose commit never passed the check (a
// read, or a write refused before COMMIT), a response that carries only
// errors and a malformed body report nothing published.
func (r *rpcRequest) published(body []byte) (publishedResult, bool) {
	if r == nil || !r.checked.Load() {
		return publishedResult{}, false
	}
	body = bytes.TrimSpace(body)
	elements := []json.RawMessage{body}
	if len(body) > 0 && body[0] == '[' {
		if json.Unmarshal(body, &elements) != nil {
			return publishedResult{}, false
		}
	}
	var methods []string
	keys := map[string]bool{}
	for _, element := range elements {
		var response map[string]json.RawMessage
		if json.Unmarshal(element, &response) != nil {
			continue
		}
		if _, result := response["result"]; !result {
			continue
		}
		if _, failed := response["error"]; failed {
			continue
		}
		if method := r.method(response["id"]); !slices.Contains(methods, method) {
			methods = append(methods, method)
		}
		if call := r.call(response["id"]); call != nil && call.idempotencyKey != "" {
			keys[call.idempotencyKey] = true
		}
	}
	if len(methods) == 0 {
		return publishedResult{}, false
	}
	result := publishedResult{methods: strings.Join(methods, ",")}
	if len(keys) == 1 {
		for key := range keys {
			result.idempotencyKey = key
		}
	}
	return result, true
}

type rpcRequestKey struct{}

// requestCell returns the request cell serveRPC bound to ctx, or nil.
func requestCell(ctx context.Context) *rpcRequest {
	cell, _ := ctx.Value(rpcRequestKey{}).(*rpcRequest)
	return cell
}

// beforeDispatch is the owner's httpjson BeforeDispatch seam. It runs after
// authentication admission (including the stop-set check) and request
// validation, with the bytes the transport read under its own limits. It
// fills the request cell with the request's calls: their ids, methods and
// idempotency keys.
func (o *Owner) beforeDispatch(ctx context.Context, data []byte) context.Context {
	calls, batch := requestCalls(data)
	methods := callMethods(calls)
	if cell := requestCell(ctx); cell != nil {
		cell.calls, cell.methods, cell.batch = calls, methods, batch
	}
	keys := publication.KeysFrom(ctx)
	o.trace(publication.Event{Kind: EventDispatch, Route: RouteRPC, Connection: publication.ConnectionFrom(ctx), Stream: publication.RequestFrom(ctx), Keys: keys, Method: strings.Join(methods, ",")})
	if hook := o.cfg.Hooks.AfterAdmission; hook != nil {
		hook(ctx, keys, methods)
	}
	return ctx
}

// admissionRefusal returns nil while the owner serves. Otherwise it returns
// the typed refusal of a new request or stream: ErrLatched while data
// admission is latched (in any phase), and ErrNotServing while the term is
// simply not open.
func (o *Owner) admissionRefusal() error {
	if o.fence.Serving() {
		return nil
	}
	// One snapshot decides; it may show admission reopened since the check.
	status := o.fence.Status()
	switch {
	case status.Latched:
		return publication.ErrLatched
	case status.Phase != publication.PhaseOpen:
		return publication.ErrNotServing
	default:
		return nil
	}
}

// serveRPC admits dispatch only while the term is open and admission is not
// latched, binds the request's stop key, bearer credential (and with it the
// credential's watch session), connection and request identity, installs the
// ordinary commit check at the native pre-COMMIT callback (checkCommit, whose
// refusals are typed), dispatches into a buffer, and releases a dispatch
// result only through the publication fence (release). A buffered result
// that reports an unresolved indeterminate commit is never released: an
// ordinary commit latches admission until the owner has resolved it
// (resolveIndeterminate), and an identity.stop's journal publication already
// latched it. It reads no request bytes itself: the transport
// authenticates first and reads the body under its own limits, deadline and
// concurrency slot.
func (o *Owner) serveRPC(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := o.admissionRefusal(); err != nil {
		o.trace(publication.Event{Kind: EventRefusedNew, Route: RouteRPC, Connection: publication.ConnectionFrom(ctx), Error: publication.Reason(err)})
		o.refuse(w, err)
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
		// The bearer is re-admitted before its result is staged
		// (releaseFrame); the transport's own admission reports the
		// credential's expiry to its watch session (observeAdmission).
		credential := o.bearerCredential(keys[0], token)
		defer credential.release()
		ctx = withBearerCredential(ctx, credential)
	}
	ctx = driver.WithWorkflowScopeAuthority(ctx, o.checkCommit)
	ctx = o.watchContext(ctx)
	cell := &rpcRequest{}
	ctx = context.WithValue(ctx, rpcRequestKey{}, cell)
	buffer := newResponseBuffer(w)
	o.comp.Handler.ServeHTTP(buffer, r.WithContext(ctx))
	o.release(ctx, w, buffer, cell, publication.Frame{Route: RouteRPC, Connection: connection, Stream: request, Sequence: 1, Keys: keys})
}

// clientGone reports whether the request's context was cancelled. An HTTP
// server cancels a request when its client closes the connection (or a write
// on it failed), so nothing written afterwards reaches the client.
func clientGone(ctx context.Context) bool { return errors.Is(ctx.Err(), context.Canceled) }

// abandon ends a response whose client is gone without writing anything:
// no status line, no body and no default empty 200. The server recovers the
// panic and closes the connection.
func abandon() { panic(http.ErrAbortHandler) }

// release answers one buffered /rpc/v1 dispatch. A result that reports an
// unresolved indeterminate commit is replaced by a typed control response
// (answerIndeterminate) whose hint tells whether admission is still latched.
// When an unresolved element is an ordinary commit, admission is latched at
// once and the commit is resolved on the owner's own context
// (resolveIndeterminate: drain the native transaction, then reopen when
// nothing else holds the latch). An element that answers an identity.stop
// call (ordinaryCommit) raises no latch of its own: its unknown outcome is
// the owner journal's own publication, whose commit gate latched admission
// for it already and left it to the journal's resolution or Owner.Recover,
// so one outcome raises exactly one latch. A transport control response
// (authentication, framing, limits, notifications) carries no dispatch
// result and is written as is. The answer of a single identity.stop call is
// released through the fence's control lane (releaseControl). Any other
// result is staged, admitted and written through the fence as frame
// (releaseFrame). Nothing is written to a client that is gone (clientGone):
// the latch and its resolution still happen, but the response is abandoned.
func (o *Owner) release(ctx context.Context, w http.ResponseWriter, buffer *responseBuffer, cell *rpcRequest, frame publication.Frame) {
	if unresolved := unresolvedCommits(buffer.body.Bytes()); len(unresolved) != 0 {
		answer := unresolved[0]
		var latched bool
		if ordinary, ok := cell.ordinaryCommit(unresolved); ok {
			answer = ordinary
			latched = o.resolveIndeterminate(ctx, frame.Connection, frame.Stream, cell.method(ordinary.id), ordinary.idempotencyKey)
		} else {
			latched = o.fence.Status().Latched
		}
		if clientGone(ctx) {
			abandon()
		}
		o.answerIndeterminate(w, answer.idempotencyKey, latched)
		return
	}
	status := buffer.status
	if status == 0 {
		status = http.StatusOK
	}
	if status != http.StatusOK || buffer.body.Len() == 0 {
		// A definitive authentication refusal of the request's own bearer
		// ends the credential's watch session (transportRefused).
		o.transportRefused(ctx, status, buffer.body.Bytes())
		if clientGone(ctx) {
			abandon()
		}
		copyHeader(w.Header(), buffer.header)
		w.WriteHeader(status)
		_, _ = w.Write(buffer.body.Bytes())
		return
	}
	if !cell.batch && len(cell.methods) == 1 && cell.methods[0] == StopMethod {
		// The initiating identity.stop request receives its minimal effect
		// status even though its own credential is now stopped. The status
		// carries no protected data and restores no authority: it is released
		// as a control response, never refused by the data lane's capacity
		// or its ordinary admission budget (releaseControl).
		o.releaseControl(ctx, w, buffer.header, buffer.body.Bytes(), frame)
		return
	}
	o.releaseFrame(ctx, w, buffer.header, buffer.body.Bytes(), frame)
}

// releaseFrame stages, admits and writes one complete response. When
// serveRPC bound the request's bearer for one of the frame's keys, it first
// re-admits the bearer through the provider chain and stop guards and bounds
// the frame by the credential's reported expiry (Frame.NotAfter): a revoked,
// expired or stopped credential is refused with the typed authentication
// answer before anything is staged, and a frame is never admitted or written
// at or after the expiry. A refusal writes only a typed refusal: none of the
// staged status, headers or bytes. A stop, term or latch refusal takes
// precedence over a size or capacity refusal (stageRefusal). Admission and
// the write are bound to the request's context, so a caller that went away
// is refused as cancelled and receives nothing.
//
// An unavailable provider is answered with the bare retryable
// authn_unavailable refusal only when the request published nothing. When
// the request's commit was published (rpcRequest.published: a commit of the
// request passed the owner's pre-COMMIT check and the response carries a
// result), the bearer is re-admitted again with bounded backoff within the
// frame's own deadline (readmitPublished), and a provider that stays
// unavailable is answered with the typed committed-outcome control response
// (answerWithheld), never with a refusal that reads as if nothing happened.
func (o *Owner) releaseFrame(ctx context.Context, w http.ResponseWriter, header http.Header, body []byte, frame publication.Frame) {
	frame.Bytes = body
	if credential := bearerCredentialFrom(ctx); credential != nil && containsKey(frame.Keys, credential.key) {
		started := time.Now()
		notAfter, err := credential.readmit(ctx)
		var result publishedResult
		published := false
		if errors.Is(err, authn.ErrUnavailable) {
			if result, published = requestCell(ctx).published(body); published {
				notAfter, err = o.readmitPublished(ctx, credential, frame, started, err)
			}
		}
		if err != nil {
			o.trace(publication.Event{Kind: EventCredentialRefused, Route: frame.Route, Connection: frame.Connection, Stream: frame.Stream, Sequence: frame.Sequence, Keys: frame.Keys, Error: endReason(err)})
			if published && errors.Is(err, authn.ErrUnavailable) {
				o.trace(publication.Event{Kind: EventResultWithheld, Route: frame.Route, Connection: frame.Connection, Stream: frame.Stream, Sequence: frame.Sequence, Keys: frame.Keys,
					Method: result.methods, Error: endReason(err), Detail: result.idempotencyKey, WaitNanos: time.Since(started).Nanoseconds()})
				o.answerWithheld(w, result.idempotencyKey)
				return
			}
			o.refuse(w, err)
			return
		}
		if !notAfter.IsZero() && (frame.NotAfter.IsZero() || notAfter.Before(frame.NotAfter)) {
			frame.NotAfter = notAfter
		}
	}
	staged, err := o.fence.Stage(ctx, frame)
	if err != nil {
		o.refuse(w, o.stageRefusal(frame, err))
		return
	}
	admitted, err := staged.Admit(ctx)
	if err != nil {
		o.refuse(w, o.credentialExpired(frame.NotAfter, err))
		return
	}
	deadline := admitted.Info().Deadline
	begun := false
	err = admitted.WriteContext(ctx, func(payload []byte) error {
		begun = true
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
	// A fence refusal at write start (cancelled caller, expired lifetime or
	// credential, closed fence) wrote zero bytes; answer it with the typed
	// refusal (none for a cancelled caller) rather than an empty 200. A write
	// that began and failed already started the response: nothing more is
	// written.
	if err != nil && !begun {
		o.refuse(w, o.credentialExpired(frame.NotAfter, err))
	}
}

// EventResultWithheld reports an /rpc/v1 result whose commit was published
// and whose bearer the provider could still not re-admit when the frame's
// deadline passed: the owner withheld the result and answered the typed
// committed-outcome control response instead (answerWithheld). It follows
// the frame's EventCredentialRefused. Route, Connection, Stream (the request
// nonce) and Sequence name the frame, Keys its credential key, Method the
// calls whose response elements carried a result, Error the refusal
// ("authn_unavailable"), Detail the request's idempotency key ("" when it
// has none) and WaitNanos the time spent re-admitting the bearer. It carries
// no result bytes.
const EventResultWithheld = "result_withheld"

// Waits between the re-admissions of a published result (readmitPublished):
// the first wait, doubled after every unavailable answer up to the cap.
const (
	readmitBackoffFirst = 10 * time.Millisecond
	readmitBackoffCap   = 250 * time.Millisecond
)

// readmitPublished keeps re-admitting the bearer of a request whose commit
// was published, after its re-admission found the provider unavailable
// (err). It asks again after waits that double from readmitBackoffFirst up
// to readmitBackoffCap until an admission succeeds or is definitively
// refused, the caller goes away, or the frame's own deadline passes: the
// earlier of its NotAfter and its lifetime (its Lifetime, capped by the
// fence's FrameLifetime) counted from started, when the re-admission began.
// The deadline bounds every attempt, and none starts at or after it. It
// returns the last answer: authn.ErrUnavailable while the provider stays
// unavailable, publication.ErrCancelled for a caller that went away.
func (o *Owner) readmitPublished(ctx context.Context, credential *bearerCredential, frame publication.Frame, started time.Time, err error) (time.Time, error) {
	lifetime := o.fence.Config().FrameLifetime
	if frame.Lifetime > 0 && frame.Lifetime < lifetime {
		lifetime = frame.Lifetime
	}
	deadline := started.Add(lifetime)
	if !frame.NotAfter.IsZero() {
		// NotAfter is on the fence's clock, the waits on the wall clock.
		if end := time.Now().Add(frame.NotAfter.Sub(o.clock())); end.Before(deadline) {
			deadline = end
		}
	}
	bounded, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for wait := readmitBackoffFirst; errors.Is(err, authn.ErrUnavailable); wait = min(2*wait, readmitBackoffCap) {
		timer := time.NewTimer(wait)
		select {
		case <-bounded.Done():
			timer.Stop()
		case <-timer.C:
		}
		if bounded.Err() != nil {
			break
		}
		var notAfter time.Time
		if notAfter, err = credential.readmit(bounded); err == nil {
			return notAfter, nil
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return time.Time{}, publication.ErrCancelled
	}
	return time.Time{}, err
}

// withheldHint is the hint of the control response that replaces a
// published result whose bearer could not be re-admitted (answerWithheld).
const withheldHint = "commit published; its result was withheld because the credential could not be re-admitted; replay a keyed write with the same idempotency key to read its result; do not resend an unkeyed write"

// answerWithheld writes the typed control response that replaces the result
// of a request whose commit was published when its bearer could not be
// re-admitted because the provider stayed unavailable: HTTP 503 and the
// retryable authn_unavailable error (id null) an unavailable provider is
// answered with, whose details carry the committed outcome and the request's
// idempotency key (omitted when it has none) and whose hint (withheldHint)
// says that the commit was published and its result withheld. It is written
// as a control response, never through data admission, and carries no
// protected data: none of the buffered status, headers or bytes reach the
// socket. A client that resends only bare refusals (no hint, no details)
// does not resend it.
func (o *Owner) answerWithheld(w http.ResponseWriter, key string) {
	details := map[string]any{"outcome": "committed"}
	if key != "" {
		details["idempotencyKey"] = key
	}
	o.writeControl(w, http.StatusServiceUnavailable, &model.Error{
		Message: "commit published; result withheld",
		Data:    model.ErrorData{Code: model.ErrorCode(authn.ErrUnavailable), Retryable: true, Hint: withheldHint, Details: details},
	})
}

// Hints of the control response that replaces a result reporting an
// unresolved indeterminate commit: indeterminateHint while owner admission
// is still latched when the owner answers (the resolution could not reopen
// it, or another cause holds the latch), indeterminateRetryHint once the
// owner's resolution drained the commit's transaction and admission is open
// again.
const (
	indeterminateHint      = "commit outcome unknown; owner admission is latched pending reconciliation; retry the same request and idempotency key after recovery"
	indeterminateRetryHint = "commit outcome unknown; retry the same request and idempotency key"
)

// unresolvedCommit is a response element that reports an unresolved
// indeterminate commit.
type unresolvedCommit struct {
	// id is the element's raw JSON-RPC id.
	id json.RawMessage
	// idempotencyKey is the commit's idempotency key ("" when the error
	// carries none).
	idempotencyKey string
}

// indeterminateCommitCode is the JSON-RPC code of the catalog's busy error,
// which the dispatcher answers an unknown commit outcome with.
var indeterminateCommitCode = []byte("-32016")

// indeterminateCommit classifies a buffered JSON-RPC response body, a single
// response object or a batch array. It returns the first element that
// reports an unresolved indeterminate commit: error.code is -32016,
// error.data.code is "busy" and error.data.details.outcome is "unknown",
// and the details carry neither committedRevision nor responsePending (a
// busy error that carries either is determinate; a member whose value is
// null carries nothing). Member names match exactly. A malformed body or
// element matches nothing.
func indeterminateCommit(body []byte) (unresolvedCommit, bool) {
	unresolved := unresolvedCommits(body)
	if len(unresolved) == 0 {
		return unresolvedCommit{}, false
	}
	return unresolved[0], true
}

// unresolvedCommits returns every element of a buffered JSON-RPC response
// body that reports an unresolved indeterminate commit, in order, as
// indeterminateCommit classifies them.
func unresolvedCommits(body []byte) []unresolvedCommit {
	// The code is a JSON number literal, which has no escaped spelling: a
	// body without it cannot match, so ordinary results skip the parse.
	if !bytes.Contains(body, indeterminateCommitCode) {
		return nil
	}
	body = bytes.TrimSpace(body)
	elements := []json.RawMessage{body}
	if len(body) > 0 && body[0] == '[' {
		if json.Unmarshal(body, &elements) != nil {
			return nil
		}
	}
	var unresolved []unresolvedCommit
	for _, element := range elements {
		if commit, ok := unresolvedElement(element); ok {
			unresolved = append(unresolved, commit)
		}
	}
	return unresolved
}

// stopAnswer reports whether the response element with raw id answers an
// identity.stop call of the request, unambiguously: the single call of a
// request that is not a batch, or the one batch call whose raw id equals id
// (a null, missing or repeated id names no call).
func (r *rpcRequest) stopAnswer(id json.RawMessage) bool {
	if r == nil {
		return false
	}
	if !r.batch {
		return len(r.calls) == 1 && r.calls[0].method == StopMethod
	}
	id = bytes.TrimSpace(id)
	if len(id) == 0 || bytes.Equal(id, []byte("null")) {
		return false
	}
	matched, method := 0, ""
	for _, call := range r.calls {
		if bytes.Equal(bytes.TrimSpace(call.id), id) {
			matched, method = matched+1, call.method
		}
	}
	return matched == 1 && method == StopMethod
}

// ordinaryCommit returns the first of unresolved that reports an unresolved
// ordinary commit: an element that does not answer an identity.stop call
// (stopAnswer). identity.stop publishes only through the owner journal,
// whose every unknown outcome latches admission in the journal itself (the
// commit gate's Indeterminate, or a latch when the outcome is unknown
// outside the fence) before the call answers, so its element is not a new
// ordinary commit.
func (r *rpcRequest) ordinaryCommit(unresolved []unresolvedCommit) (unresolvedCommit, bool) {
	for _, element := range unresolved {
		if !r.stopAnswer(element.id) {
			return element, true
		}
	}
	return unresolvedCommit{}, false
}

func unresolvedElement(element json.RawMessage) (unresolvedCommit, bool) {
	var response, failure, data, details map[string]json.RawMessage
	var dataCode, outcome string
	if json.Unmarshal(element, &response) != nil || json.Unmarshal(response["error"], &failure) != nil ||
		!bytes.Equal(bytes.TrimSpace(failure["code"]), indeterminateCommitCode) ||
		json.Unmarshal(failure["data"], &data) != nil || json.Unmarshal(data["code"], &dataCode) != nil || dataCode != "busy" ||
		json.Unmarshal(data["details"], &details) != nil || json.Unmarshal(details["outcome"], &outcome) != nil || outcome != "unknown" {
		return unresolvedCommit{}, false
	}
	carries := func(name string) bool {
		value, ok := details[name]
		return ok && !bytes.Equal(bytes.TrimSpace(value), []byte("null"))
	}
	if carries("committedRevision") || carries("responsePending") {
		return unresolvedCommit{}, false
	}
	var key string
	if json.Unmarshal(details["idempotencyKey"], &key) != nil {
		key = ""
	}
	return unresolvedCommit{id: response["id"], idempotencyKey: key}, true
}

// answerIndeterminate writes the typed control response that replaces a
// result with an unresolved indeterminate commit: HTTP 503 and a retryable
// JSON-RPC busy error (id null) whose details carry the unknown outcome and
// the commit's idempotency key (omitted when it has none), with the latched
// hint while owner admission is latched and the retry hint otherwise. None
// of the buffered status, headers or bytes reach the socket.
func (o *Owner) answerIndeterminate(w http.ResponseWriter, key string, latched bool) {
	details := map[string]any{"outcome": "unknown"}
	if key != "" {
		details["idempotencyKey"] = key
	}
	hint := indeterminateRetryHint
	if latched {
		hint = indeterminateHint
	}
	o.writeControl(w, http.StatusServiceUnavailable, &model.Error{
		Message: "commit outcome unknown",
		Data:    model.ErrorData{Code: "busy", Retryable: true, Hint: hint, Details: details},
	})
}

// refuse writes a typed refusal that discloses nothing about a result. A
// cancelled refusal writes nothing at all: its client is gone, so the
// response is abandoned instead of answering a dead socket. A refused
// re-admission of the request's own bearer (an expired, revoked or unknown
// credential, or an unavailable provider) is answered exactly as the
// transport's authentication admission answers it.
func (o *Owner) refuse(w http.ResponseWriter, err error) {
	if errors.Is(err, publication.ErrCancelled) {
		abandon()
	}
	var failure authn.Failure
	if errors.As(err, &failure) {
		o.refuseAdmission(w, failure)
		return
	}
	if errors.Is(err, errSessionIdle) || errors.Is(err, errSessionReleased) {
		// The credential's watch session ended (after its idle TTL) before
		// the stream's first frame: the watch must be reopened.
		o.refuseWatchEnded(w)
		return
	}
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
	o.writeControl(w, status, typed)
}

// writeControl writes a typed control response: a JSON-RPC error envelope
// with id null, framed by the composition's catalog.
func (o *Owner) writeControl(w http.ResponseWriter, status int, typed error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(o.comp.RPC.TransportError(typed))
}

type healthResponse struct {
	Status  string `json:"status"`
	Serving bool   `json:"serving"`
	Latched bool   `json:"latched"`
	Phase   string `json:"phase"`
	Term    uint64 `json:"term"`
}

// serveHealth answers without dispatch or authentication, including for a
// refused second owner. It discloses no protected data. Serving and Latched
// come from one fence snapshot.
func (o *Owner) serveHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	status := o.fence.Status()
	writeJSON(w, http.StatusOK, healthResponse{
		Status: "ok", Serving: status.Phase == publication.PhaseOpen && !status.Latched, Latched: status.Latched,
		Phase: string(status.Phase), Term: status.Term,
	})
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

// IssuerConfig is one trusted notice issuer (fixture-only in V1).
type IssuerConfig struct {
	// Key verifies the issuer's Ed25519 notice signatures (NoticeBytes).
	Key ed25519.PublicKey
	// Namespace lists the credential issuer IDs (authn.Credential.Issuer)
	// whose credentials this notice issuer may stop. A key belongs to a
	// credential issuer when that issuer's credential admitted it at this
	// owner's authentication admission; a key no credential provider
	// attributed (for example one admitted only by a plain provider, or never
	// presented here) belongs to no namespace. At least one ID is required.
	Namespace []string
}

// IssuerNotice is a signed keyed stop notice from a trusted issuer. It is
// bound to one installation: a notice signed for another installation is
// refused even when the same issuer key is pinned there.
type IssuerNotice struct {
	Issuer       string `json:"issuer"`
	Installation string `json:"installation"`
	Notice       string `json:"notice"`
	Key          string `json:"key"`
	Lifetime     string `json:"lifetime"`
	Signature    string `json:"signature"`
}

// noticeDomain separates issuer notice signatures from every other
// signature. It names the installation-bound encoding.
const noticeDomain = "plug.v1.owner.issuer-stop-notice"

// NoticeBytes is the canonical signed form of an issuer notice: the domain,
// issuer, installation, notice ID, key and lifetime, each prefixed with its
// 32-bit big-endian length.
func NoticeBytes(notice IssuerNotice) []byte {
	var b bytes.Buffer
	for _, part := range []string{noticeDomain, notice.Issuer, notice.Installation, notice.Notice, notice.Key, notice.Lifetime} {
		n := uint32(len(part))
		b.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
		b.WriteString(part)
	}
	return b.Bytes()
}

// serveIssuerStop verifies a signed issuer notice outside every lock and
// commits the keyed stop with the same stop writer as identity.stop. It
// refuses, each without any journal write or floor call:
//   - a malformed notice, including a key or lifetime the floor registry
//     would refuse: 400 invalid_request;
//   - an unknown issuer or a bad signature: 401 unauthenticated;
//   - a notice signed for another installation: 403 forbidden;
//   - a key outside the issuer's credential namespace: 403 forbidden (the
//     stop writer checks it before its journal write and rechecks it in the
//     committing transaction).
func (o *Owner) serveIssuerStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var notice IssuerNotice
	if err := decodeStrict(r, &notice); err != nil || !validNotice(notice) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	issuer, ok := o.cfg.Issuers[notice.Issuer]
	signature, err := hex.DecodeString(notice.Signature)
	if !ok || err != nil || len(issuer.Key) != ed25519.PublicKeySize || !ed25519.Verify(issuer.Key, NoticeBytes(notice), signature) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated"})
		return
	}
	key := publication.Key(notice.Key)
	if notice.Installation != o.cfg.Binding.Installation {
		o.trace(publication.Event{Kind: EventIssuerStopRefused, Method: notice.Issuer, Keys: []publication.Key{key}, Error: "installation"})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	status, err := o.Stop(r.Context(), StopRequest{RequestID: notice.Notice, Class: ClassIssuer, Key: key, Lifetime: notice.Lifetime, Issuer: notice.Issuer})
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, status)
	case errors.Is(err, ErrInvalidStop):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
	case errors.Is(err, ErrIssuerNamespace):
		o.trace(publication.Event{Kind: EventIssuerStopRefused, Method: notice.Issuer, Keys: []publication.Key{key}, Error: "namespace"})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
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
