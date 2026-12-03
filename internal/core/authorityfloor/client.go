package authorityfloor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// Floor call kinds: the Kind of each client trace event, and the kind of
// each stored registry operation (read is never stored).
const (
	KindOpen   = "open"
	KindAppend = "append"
	KindClose  = "close"
	KindRead   = "read"
)

// DefaultClientTimeout bounds one client call when the caller's context has
// no earlier deadline.
const DefaultClientTimeout = 5 * time.Second

// maxResponseBytes bounds a registry response (a complete floor read).
const maxResponseBytes = 32 << 20

// ClientConfig configures the owner-side registry client.
type ClientConfig struct {
	// Addr is the registry's loopback IP literal host:port (for example the
	// content of Run's address file).
	Addr string
	// Keys maps each installation the client acts for to its capability key.
	Keys map[string][]byte
	// Verifier is the operator-pinned registry identity and public key.
	Verifier Verifier
	// Timeout bounds each call when ctx has no earlier deadline. Zero uses
	// DefaultClientTimeout.
	Timeout time.Duration
	// Tracer receives exactly one publication.SourceFloor event per call
	// (optional).
	Tracer publication.Tracer
	// Transport replaces the HTTP transport (tests). The default transport
	// uses no proxy and dials only the configured loopback address.
	Transport http.RoundTripper
}

// Client implements API over the loopback HTTP interface. It authenticates
// every request with the installation's capability MAC and verifies every
// result with the pinned Verifier, and its binding to the request, before
// returning it. Network errors, timeouts, 5xx, malformed and mismatched
// results return an error wrapping ErrUnavailable; a result whose
// signature, chain or root does not verify returns an error wrapping both
// ErrSignature and ErrUnavailable. Typed refusals return the exact sentinel
// (ErrTermOpen, ErrForeign, ErrRollback, ErrSkipped, ErrConflict, ErrInvalid,
// ErrUnauthenticated).
type Client struct {
	mu       sync.RWMutex
	base     string
	keys     map[string][]byte
	verifier Verifier
	timeout  time.Duration
	tracer   publication.Tracer
	http     *http.Client
}

var _ API = (*Client)(nil)

// NewClient builds a client for the registry at config.Addr.
func NewClient(config ClientConfig) (*Client, error) {
	address, err := loopbackAddress(config.Addr)
	if err != nil {
		return nil, err
	}
	if !config.Verifier.valid() {
		return nil, errors.New("authority floor: a pinned registry verifier is required")
	}
	keys := make(map[string][]byte, len(config.Keys))
	for installation, key := range config.Keys {
		if !validField(installation) || len(key) < MinCapabilityKeyBytes {
			return nil, fmt.Errorf("authority floor: invalid capability for installation %q", installation)
		}
		keys[installation] = append([]byte(nil), key...)
	}
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = DefaultClientTimeout
	}
	transport := config.Transport
	if transport == nil {
		transport = &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
			MaxIdleConns:          4,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       30 * time.Second,
			ResponseHeaderTimeout: timeout,
			DisableCompression:    true,
		}
	}
	verifier := Verifier{Registry: config.Verifier.Registry, Key: append([]byte(nil), config.Verifier.Key...)}
	return &Client{
		base: "http://" + address, keys: keys, verifier: verifier, timeout: timeout, tracer: config.Tracer,
		http: &http.Client{
			Transport: transport,
			// A registry never redirects; a redirect is an unverifiable answer.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// SetAddr points the client at the registry's new loopback address, for
// example after the registry process restarted on its same file and key
// with a new port, and drops idle connections to the old address. Calls
// already in flight finish against the old address.
func (c *Client) SetAddr(addr string) error {
	address, err := loopbackAddress(addr)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.base = "http://" + address
	c.mu.Unlock()
	c.http.CloseIdleConnections()
	return nil
}

// Addr returns the registry address the client calls.
func (c *Client) Addr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.base[len("http://"):]
}

// OpenTerm opens the next term and verifies the signed open receipt binds
// the request.
func (c *Client) OpenTerm(ctx context.Context, request OpenRequest) (TermReceipt, error) {
	started := time.Now()
	receipt, err := c.openTerm(ctx, request)
	term := request.Predecessor + 1
	if err == nil {
		term = receipt.Term
	}
	c.trace(publication.Event{Kind: KindOpen, Route: PathOpen, Stream: request.OperationID, Term: term}, started, err)
	return receipt, err
}

func (c *Client) openTerm(ctx context.Context, request OpenRequest) (TermReceipt, error) {
	var receipt TermReceipt
	if err := c.call(ctx, PathOpen, request.Installation, request, &receipt); err != nil {
		return TermReceipt{}, err
	}
	if err := c.verifier.Term(receipt); err != nil {
		return TermReceipt{}, unverified(err)
	}
	if receipt.Status != StatusOpen || receipt.Installation != request.Installation || receipt.Lineage != request.Lineage ||
		receipt.Incarnation != request.Incarnation || receipt.Owner != request.Owner || receipt.Operation != request.OperationID ||
		receipt.Term != request.Predecessor+1 || receipt.Sequence != 0 {
		return TermReceipt{}, mismatched("open receipt")
	}
	return receipt, nil
}

// AppendStop appends one floor entry and verifies the signed receipt (and
// its chain digest) binds exactly the requested entry. An identical
// duplicate returns the original receipt, whose Operation is the original
// operation ID.
func (c *Client) AppendStop(ctx context.Context, request AppendRequest) (AppendReceipt, error) {
	started := time.Now()
	receipt, err := c.appendStop(ctx, request)
	c.trace(publication.Event{Kind: KindAppend, Route: PathAppend, Stream: request.OperationID, Term: request.Entry.Term, Sequence: request.Entry.Sequence}, started, err)
	return receipt, err
}

func (c *Client) appendStop(ctx context.Context, request AppendRequest) (AppendReceipt, error) {
	var receipt AppendReceipt
	if err := c.call(ctx, PathAppend, request.Installation, request, &receipt); err != nil {
		return AppendReceipt{}, err
	}
	if err := c.verifier.Append(receipt); err != nil {
		return AppendReceipt{}, unverified(err)
	}
	if receipt.Installation != request.Installation || receipt.Owner != request.Owner || receipt.Entry != request.Entry ||
		!validField(receipt.Operation) || !validField(receipt.Root) {
		return AppendReceipt{}, mismatched("append receipt")
	}
	return receipt, nil
}

// CloseTerm seals the open term and verifies the signed seal binds the
// exact requested final sequence, chain, root and entry count. The request
// lists no entries, so it stays far below MaxRequestBytes at any floor size.
func (c *Client) CloseTerm(ctx context.Context, request CloseRequest) (TermReceipt, error) {
	started := time.Now()
	receipt, err := c.closeTerm(ctx, request)
	c.trace(publication.Event{Kind: KindClose, Route: PathClose, Stream: request.OperationID, Term: request.Term, Sequence: request.Sequence}, started, err)
	return receipt, err
}

func (c *Client) closeTerm(ctx context.Context, request CloseRequest) (TermReceipt, error) {
	var receipt TermReceipt
	if err := c.call(ctx, PathClose, request.Installation, request, &receipt); err != nil {
		return TermReceipt{}, err
	}
	if err := c.verifier.Term(receipt); err != nil {
		return TermReceipt{}, unverified(err)
	}
	if receipt.Status != StatusClosed || receipt.Installation != request.Installation || receipt.Owner != request.Owner ||
		receipt.Operation != request.OperationID || receipt.Term != request.Term || receipt.Sequence != request.Sequence ||
		receipt.Chain != request.Chain || receipt.Root != request.Root || receipt.Entries != request.Entries {
		return TermReceipt{}, mismatched("close receipt")
	}
	return receipt, nil
}

// ReadCurrent reads the installation's current signed state. The client
// sends a fresh random nonce and requires the signed state to echo it, so a
// replayed earlier read is refused. It verifies both signatures, every
// entry's chain link from the genesis of the signed term's lineage and the
// floor root. Callers that pin a lineage verify again with
// Verifier.State(state, lineage).
func (c *Client) ReadCurrent(ctx context.Context, installation string) (State, error) {
	started := time.Now()
	state, err := c.readCurrent(ctx, installation)
	c.trace(publication.Event{Kind: KindRead, Route: PathRead, Term: state.Current.Term, Sequence: state.Current.Sequence}, started, err)
	return state, err
}

func (c *Client) readCurrent(ctx context.Context, installation string) (State, error) {
	nonce, err := newNonce()
	if err != nil {
		return State{}, fmt.Errorf("%w: nonce: %v", ErrUnavailable, err)
	}
	var state State
	if err := c.call(ctx, PathRead, installation, ReadRequest{Installation: installation, Nonce: nonce}, &state); err != nil {
		return State{}, err
	}
	if err := c.verifier.State(state, state.Current.Lineage); err != nil {
		return State{}, unverified(err)
	}
	if state.Installation != installation || state.Nonce != nonce {
		return State{}, mismatched("current read")
	}
	return state, nil
}

// call posts one authenticated request and decodes a 200 result into
// result. Every failure is a typed refusal or wraps ErrUnavailable.
func (c *Client) call(ctx context.Context, path, installation string, request, result any) error {
	key, ok := c.keys[installation]
	if !ok {
		return fmt.Errorf("%w: no capability key for the installation", ErrUnauthenticated)
	}
	body, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if len(body) > MaxRequestBytes {
		return fmt.Errorf("%w: the request exceeds %d bytes", ErrInvalid, MaxRequestBytes)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	c.mu.RLock()
	base := c.base
	c.mu.RUnlock()
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set(HeaderInstallation, installation)
	httpRequest.Header.Set(HeaderMAC, RequestMAC(key, path, body))
	response, err := c.http.Do(httpRequest)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("%w: reading the response: %v", ErrUnavailable, err)
	}
	if len(raw) > maxResponseBytes {
		return fmt.Errorf("%w: the response exceeds %d bytes", ErrUnavailable, maxResponseBytes)
	}
	if response.StatusCode != http.StatusOK {
		return refusalFromResponse(response.StatusCode, raw)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil {
		return fmt.Errorf("%w: malformed result: %v", ErrUnavailable, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: malformed result: trailing data", ErrUnavailable)
	}
	return nil
}

// refusalFromResponse recovers the typed sentinel of a refusal whose code
// and status both match; anything else is an unavailable registry.
func refusalFromResponse(status int, raw []byte) error {
	var body struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &body) == nil {
		for _, refusal := range refusals {
			if refusal.code == body.Error && refusal.status == status {
				return refusal.err
			}
		}
	}
	return fmt.Errorf("%w: the registry answered HTTP %d", ErrUnavailable, status)
}

// unverified reports a result whose signature, chain or root does not
// verify: the outcome of the call is unknown.
func unverified(err error) error {
	return fmt.Errorf("%w (%w)", err, ErrUnavailable)
}

func mismatched(what string) error {
	return fmt.Errorf("%w: the %s does not match the request", ErrUnavailable, what)
}

func (c *Client) trace(event publication.Event, started time.Time, err error) {
	if c.tracer == nil {
		return
	}
	event.Source = publication.SourceFloor
	event.WaitNanos = time.Since(started).Nanoseconds()
	if err != nil {
		event.Error = err.Error()
	}
	c.tracer.Trace(event)
}
