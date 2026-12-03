package v1fence_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

// TEST-ONLY PostgreSQL wire fault proxy.
//
// pgProxy listens on 127.0.0.1:0 and forwards PostgreSQL protocol 3 traffic
// both ways between a host's store connections and the disposable
// PostgreSQL container. A host opens its store through it with
// hostOptions{pgProxy: proxy}; the engine probe, the engines() admin
// connection and direct readback handles never pass through it.
//
// What it sees: the framing of every message (the untyped startup message,
// then typed frontend and backend messages), the text of frontend simple
// Query messages (only to recognize COMMIT) and the tag of backend
// CommandComplete messages (only to recognize the COMMIT acknowledgement).
// It never logs or records message contents, parameters or the DSN.
//
// What it cannot see: which request or transaction a pooled connection
// serves, extended-protocol statement semantics, or anything on
// connections that do not pass through it. It cannot inspect encrypted
// transport: if the server ever accepted an SSLRequest or GSSENCRequest the
// proxy drops that connection and reports a problem (the fixture DSN uses
// sslmode=disable, so this never happens on the fixture).
//
// Faults (each armed for exactly one occurrence across all connections):
//
//   - armCommitCut: the next frontend simple Query whose trimmed,
//     case-insensitive text is "commit" is not forwarded; the proxy closes
//     both sides of that connection and records a commit_cut. The server
//     never receives COMMIT and rolls the transaction back when the
//     connection drops; the client sees a broken connection after sending
//     COMMIT (pgx returns an error without SQLSTATE, which the PostgreSQL
//     driver reports as driver.ErrIndeterminate).
//   - armCommitAckDrop: that COMMIT is forwarded; the proxy waits for the
//     server's CommandComplete for it (tag COMMIT or ROLLBACK), does not
//     relay it, closes both sides and records a commit_ack_drop. The server
//     finished the COMMIT; the client never learns the outcome.
//   - armCommitHold: that COMMIT is held, not forwarded, and recorded as a
//     commit_hold; both sides stay open, so the server-side transaction
//     stays open (in progress, holding its locks, including Head) while the
//     client waits for an answer. The hold ends when the client side sends
//     anything or ends (a client that gave up, for example pgx after its
//     context ended: a Terminate or EOF) or when the test releases it. The
//     proxy then closes both sides without ever forwarding the COMMIT and
//     records a commit_hold_cut whose Tag says which ended it
//     ("client_gone" or "released"). The server never receives COMMIT and
//     rolls the transaction back when the connection drops; the client
//     sees no answer to its COMMIT (pgx reports an error without SQLSTATE,
//     which the PostgreSQL driver reports as driver.ErrIndeterminate).
type pgProxy struct {
	t        *testing.T
	target   string
	listener net.Listener
	arm      atomic.Int32
	wg       sync.WaitGroup

	mu       sync.Mutex
	closed   bool
	next     int
	accepted int
	conns    map[int]*proxyConn
	faults   []proxyFault
	problems []string
	// hold is the armed COMMIT hold (armCommitHold), taken by the
	// connection that holds its COMMIT.
	hold *proxyHold
}

// proxyHold is one armed COMMIT hold.
type proxyHold struct {
	// held receives the proxy connection ID that holds the COMMIT.
	held chan int
	// released is closed by release.
	released chan struct{}
	once     sync.Once
}

// release ends the hold (once): the proxy closes both sides of the held
// connection. It is idempotent and safe before the hold took effect.
func (h *proxyHold) release() { h.once.Do(func() { close(h.released) }) }

// proxyFault is one fault the proxy applied. It carries no message
// content: the connection is the proxy's own accept counter.
type proxyFault struct {
	Mode       string    `json:"mode"`
	Connection int       `json:"connection"`
	At         time.Time `json:"at"`
	// Tag is the withheld CommandComplete tag (commit_ack_drop only).
	Tag string `json:"tag,omitempty"`
}

// Proxy fault modes recorded in proxyFault.Mode.
const (
	proxyCommitCut     = "commit_cut"
	proxyCommitAckDrop = "commit_ack_drop"
	// proxyAckDropRelayed records that the armed COMMIT failed with an
	// ErrorResponse, which was relayed: no acknowledgement was dropped.
	proxyAckDropRelayed = "commit_ack_drop_error_relayed"
	// proxyCommitHold records a held COMMIT; proxyCommitHoldCut records
	// that the proxy ended the hold by closing both sides (Tag
	// proxyHoldClientGone or proxyHoldReleased).
	proxyCommitHold     = "commit_hold"
	proxyCommitHoldCut  = "commit_hold_cut"
	proxyHoldClientGone = "client_gone"
	proxyHoldReleased   = "released"
)

const (
	proxyArmNone int32 = iota
	proxyArmCut
	proxyArmAckDrop
	proxyArmHold
)

// PostgreSQL startup request codes (protocol 3).
const (
	pgCancelRequest = 80877102
	pgSSLRequest    = 80877103
	pgGSSENCRequest = 80877104
	// pgMaxStartup bounds the untyped startup message (the server's own
	// limit is 10000 bytes); pgMaxMessage bounds typed messages.
	pgMaxStartup = 10000
	pgMaxMessage = 1 << 30
)

type proxyConn struct {
	id       int
	client   net.Conn
	server   net.Conn
	once     sync.Once
	awaitAck atomic.Bool
}

func (c *proxyConn) closeBoth() {
	c.once.Do(func() {
		_ = c.client.Close()
		_ = c.server.Close()
	})
}

// newPGProxy starts the TEST-ONLY proxy in front of target (host:port of the
// disposable PostgreSQL). It refuses anything but a loopback target and the
// live ledger port. Its cleanup closes every connection and reports any
// protocol problem as a test error.
func newPGProxy(t *testing.T, target string) *pgProxy {
	t.Helper()
	host, port, err := net.SplitHostPort(target)
	if err != nil || host != "127.0.0.1" {
		t.Fatal("TEST-ONLY pgProxy forwards only to a loopback PostgreSQL")
	}
	if port == "55433" {
		t.Fatal("TEST-ONLY pgProxy refuses the live ledger port")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &pgProxy{t: t, target: target, listener: listener, conns: map[int]*proxyConn{}}
	p.wg.Add(1)
	go p.accept()
	t.Cleanup(p.close)
	return p
}

// pgProxyTarget returns host:port of the engine's direct PostgreSQL DSN.
func pgProxyTarget(t *testing.T, e engine) string {
	t.Helper()
	if e.name != "postgres" {
		t.Fatalf("TEST-ONLY pgProxy is PostgreSQL-only (engine %s)", e.name)
	}
	u, err := url.Parse(e.dsn)
	if err != nil || u.Host == "" {
		t.Fatal("unparseable PostgreSQL DSN")
	}
	return u.Host
}

// dsn returns the engine's DSN with the host replaced by the proxy's
// address. Never print it.
func (p *pgProxy) dsn(t *testing.T, e engine) string {
	t.Helper()
	if e.name != "postgres" {
		t.Fatalf("TEST-ONLY pgProxy is PostgreSQL-only (engine %s)", e.name)
	}
	u, err := url.Parse(e.dsn)
	if err != nil || u.Host != p.target {
		t.Fatal("the engine DSN does not point at this proxy's target")
	}
	u.Host = p.listener.Addr().String()
	return u.String()
}

// opener returns a store opener that connects through the proxy.
func (p *pgProxy) opener(t *testing.T, e engine) func(context.Context) (driver.Store, error) {
	t.Helper()
	dsn := p.dsn(t, e)
	return func(ctx context.Context) (driver.Store, error) {
		return (postgres.Driver{}).Open(ctx, driver.Config{DSN: dsn})
	}
}

// armCommitCut arms one COMMIT cut (see the type comment). It replaces any
// unconsumed arm.
func (p *pgProxy) armCommitCut() { p.arm.Store(proxyArmCut) }

// armCommitAckDrop arms one COMMIT acknowledgement drop (see the type
// comment). It replaces any unconsumed arm.
func (p *pgProxy) armCommitAckDrop() { p.arm.Store(proxyArmAckDrop) }

// armCommitHold arms one COMMIT hold (see the type comment) and returns its
// handle. It replaces any unconsumed arm. The hold is released at test
// cleanup, so a failed assertion never leaves a held connection behind.
func (p *pgProxy) armCommitHold() *proxyHold {
	hold := &proxyHold{held: make(chan int, 1), released: make(chan struct{})}
	p.t.Cleanup(hold.release)
	p.mu.Lock()
	p.hold = hold
	p.mu.Unlock()
	p.arm.Store(proxyArmHold)
	return hold
}

// disarm withdraws an unconsumed arm and reports whether one was pending.
func (p *pgProxy) disarm() bool {
	p.mu.Lock()
	p.hold = nil
	p.mu.Unlock()
	return p.arm.Swap(proxyArmNone) != proxyArmNone
}

// armed reports whether a fault is armed and not yet consumed.
func (p *pgProxy) armed() bool { return p.arm.Load() != proxyArmNone }

// faultLog returns a copy of the faults applied so far, in order.
func (p *pgProxy) faultLog() []proxyFault {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]proxyFault(nil), p.faults...)
}

// proxyStats is the proxy's evidence summary (no message content).
type proxyStats struct {
	Accepted int          `json:"acceptedConnections"`
	Open     int          `json:"openConnections"`
	Armed    bool         `json:"armed"`
	Faults   []proxyFault `json:"faults"`
	Problems []string     `json:"problems"`
}

func (p *pgProxy) stats() proxyStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return proxyStats{Accepted: p.accepted, Open: len(p.conns), Armed: p.arm.Load() != proxyArmNone,
		Faults: append([]proxyFault(nil), p.faults...), Problems: append([]string(nil), p.problems...)}
}

func (p *pgProxy) record(fault proxyFault) {
	p.mu.Lock()
	p.faults = append(p.faults, fault)
	p.mu.Unlock()
}

func (p *pgProxy) problem(format string, args ...any) {
	p.mu.Lock()
	p.problems = append(p.problems, fmt.Sprintf(format, args...))
	p.mu.Unlock()
}

func (p *pgProxy) accept() {
	defer p.wg.Done()
	for {
		client, err := p.listener.Accept()
		if err != nil {
			return
		}
		server, err := net.DialTimeout("tcp", p.target, 5*time.Second)
		if err != nil {
			p.problem("dial the PostgreSQL target: %v", err)
			_ = client.Close()
			continue
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = client.Close()
			_ = server.Close()
			return
		}
		p.next++
		c := &proxyConn{id: p.next, client: client, server: server}
		p.conns[c.id] = c
		p.accepted++
		p.wg.Add(1)
		p.mu.Unlock()
		go p.serve(c)
	}
}

func (p *pgProxy) serve(c *proxyConn) {
	defer p.wg.Done()
	defer func() {
		c.closeBoth()
		p.mu.Lock()
		delete(p.conns, c.id)
		p.mu.Unlock()
	}()
	if !p.startup(c) {
		return
	}
	backend := make(chan struct{})
	go func() {
		defer close(backend)
		p.backend(c)
	}()
	p.frontend(c)
	c.closeBoth()
	<-backend
}

// startup relays the untyped startup phase: optional SSLRequest or
// GSSENCRequest (answered by one untyped byte), then the StartupMessage, or
// a CancelRequest (relayed; the server closes afterwards).
func (p *pgProxy) startup(c *proxyConn) bool {
	for {
		var size [4]byte
		if _, err := io.ReadFull(c.client, size[:]); err != nil {
			p.end(c, "startup", err)
			return false
		}
		length := binary.BigEndian.Uint32(size[:])
		if length < 8 || length > pgMaxStartup {
			p.problem("connection %d: startup message length %d out of range", c.id, length)
			return false
		}
		msg := make([]byte, length)
		copy(msg, size[:])
		if _, err := io.ReadFull(c.client, msg[4:]); err != nil {
			p.end(c, "startup", err)
			return false
		}
		if _, err := c.server.Write(msg); err != nil {
			p.end(c, "startup", err)
			return false
		}
		switch binary.BigEndian.Uint32(msg[4:8]) {
		case pgSSLRequest, pgGSSENCRequest:
			var answer [1]byte
			if _, err := io.ReadFull(c.server, answer[:]); err != nil {
				p.end(c, "startup", err)
				return false
			}
			if answer[0] != 'N' {
				p.problem("connection %d: the server accepted an encrypted transport the proxy cannot inspect", c.id)
				return false
			}
			if _, err := c.client.Write(answer[:]); err != nil {
				p.end(c, "startup", err)
				return false
			}
		case pgCancelRequest:
			// The server reads the request, signals the backend and closes.
			_, _ = io.Copy(io.Discard, c.server)
			return false
		default:
			return true
		}
	}
}

// frontend relays typed client messages and applies an armed COMMIT fault.
func (p *pgProxy) frontend(c *proxyConn) {
	for {
		msg, err := readTyped(c.client)
		if err != nil {
			p.end(c, "frontend", err)
			return
		}
		if msg[0] == 'Q' && isCommitQuery(msg[5:]) {
			switch {
			case p.arm.CompareAndSwap(proxyArmCut, proxyArmNone):
				p.record(proxyFault{Mode: proxyCommitCut, Connection: c.id, At: time.Now().UTC()})
				c.closeBoth()
				return
			case p.arm.CompareAndSwap(proxyArmAckDrop, proxyArmNone):
				// Set before forwarding, so the backend pump cannot read the
				// acknowledgement first.
				c.awaitAck.Store(true)
			case p.arm.CompareAndSwap(proxyArmHold, proxyArmNone):
				p.holdCommit(c)
				return
			}
		}
		if _, err := c.server.Write(msg); err != nil {
			p.end(c, "frontend", err)
			return
		}
	}
}

// holdCommit holds connection c's COMMIT (armCommitHold): it is never
// forwarded, and both sides stay open, until the client side sends anything
// or ends, or the test releases the hold. The proxy then closes both sides.
// The client's further message is read only to notice it: it is neither
// forwarded nor recorded.
func (p *pgProxy) holdCommit(c *proxyConn) {
	p.mu.Lock()
	hold := p.hold
	p.hold = nil
	p.mu.Unlock()
	p.record(proxyFault{Mode: proxyCommitHold, Connection: c.id, At: time.Now().UTC()})
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		_, _ = readTyped(c.client)
	}()
	var released <-chan struct{}
	if hold != nil {
		hold.held <- c.id
		released = hold.released
	}
	reason := proxyHoldClientGone
	select {
	case <-gone:
	case <-released:
		reason = proxyHoldReleased
	}
	p.record(proxyFault{Mode: proxyCommitHoldCut, Connection: c.id, At: time.Now().UTC(), Tag: reason})
	c.closeBoth()
	<-gone
}

// backend relays typed server messages and withholds an armed COMMIT
// acknowledgement.
func (p *pgProxy) backend(c *proxyConn) {
	for {
		msg, err := readTyped(c.server)
		if err != nil {
			p.end(c, "backend", err)
			return
		}
		if c.awaitAck.Load() {
			switch msg[0] {
			case 'C':
				if tag := commandTag(msg[5:]); tag == "COMMIT" || tag == "ROLLBACK" {
					c.awaitAck.Store(false)
					p.record(proxyFault{Mode: proxyCommitAckDrop, Connection: c.id, At: time.Now().UTC(), Tag: tag})
					c.closeBoth()
					return
				}
			case 'E':
				c.awaitAck.Store(false)
				p.record(proxyFault{Mode: proxyAckDropRelayed, Connection: c.id, At: time.Now().UTC()})
			}
		}
		if _, err := c.client.Write(msg); err != nil {
			p.end(c, "backend", err)
			return
		}
	}
}

// readTyped reads one typed message (type byte, int32 length, body) and
// returns it whole, ready to forward.
func readTyped(r io.Reader) ([]byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[1:])
	if length < 4 || length > pgMaxMessage {
		return nil, errProxyFraming
	}
	msg := make([]byte, 1+length)
	copy(msg, header[:])
	if _, err := io.ReadFull(r, msg[5:]); err != nil {
		return nil, err
	}
	return msg, nil
}

var errProxyFraming = errors.New("message length out of range")

// isCommitQuery reports whether a simple Query body (NUL-terminated text)
// is exactly COMMIT after trimming, case-insensitively.
func isCommitQuery(body []byte) bool {
	text := strings.TrimSuffix(string(body), "\x00")
	return strings.EqualFold(strings.TrimSpace(text), "commit")
}

// commandTag returns a CommandComplete tag (NUL-terminated).
func commandTag(body []byte) string {
	return strings.TrimSuffix(string(body), "\x00")
}

// end classifies how a pump ended. Closed sockets, EOF and resets are
// ordinary connection ends; a framing violation is a problem.
func (p *pgProxy) end(c *proxyConn, side string, err error) {
	switch {
	case errors.Is(err, errProxyFraming):
		p.problem("connection %d: %s framing violation", c.id, side)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
	default:
		p.problem("connection %d: %s ended: %T", c.id, side, err)
	}
}

// close stops accepting, closes every connection and waits for the pumps.
// It reports protocol problems and any unconsumed arm as test errors.
func (p *pgProxy) close() {
	p.mu.Lock()
	p.closed = true
	conns := make([]*proxyConn, 0, len(p.conns))
	for _, c := range p.conns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	_ = p.listener.Close()
	for _, c := range conns {
		c.closeBoth()
	}
	done := make(chan struct{})
	go func() { p.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		p.t.Error("TEST-ONLY pgProxy pumps did not stop")
	}
	stats := p.stats()
	if len(stats.Problems) != 0 {
		p.t.Errorf("TEST-ONLY pgProxy problems: %s", strings.Join(stats.Problems, "; "))
	}
	if stats.Armed {
		p.t.Error("TEST-ONLY pgProxy fault was armed but never applied")
	}
}
