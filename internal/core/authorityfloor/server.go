package authorityfloor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Routes and headers of the loopback registry interface. Every route takes
// POST with a JSON body and answers the exact signed result (200) or a
// stable refusal body {"error": code}.
const (
	PathOpen   = "/authority-floor/v1/open"
	PathAppend = "/authority-floor/v1/append"
	PathClose  = "/authority-floor/v1/close"
	PathRead   = "/authority-floor/v1/read"

	// HeaderInstallation names the installation whose capability key signs
	// the request. It must equal the body's installation.
	HeaderInstallation = "X-Authority-Floor-Installation"
	// HeaderMAC carries RequestMAC(key, path, body) under that key.
	HeaderMAC = "X-Authority-Floor-Mac"

	// MaxRequestBytes bounds a request body.
	MaxRequestBytes = 1 << 20
	// MinCapabilityKeyBytes is the shortest accepted capability key.
	MinCapabilityKeyBytes = 16
)

// Stable refusal codes of the HTTP interface.
const (
	CodeTermOpen        = "term_open"
	CodeForeign         = "foreign"
	CodeRollback        = "rollback"
	CodeSkipped         = "skipped"
	CodeConflict        = "conflict"
	CodeInvalid         = "invalid"
	CodeUnauthenticated = "unauthenticated"
	// CodeUnavailable answers an internal registry failure (HTTP 500).
	CodeUnavailable = "unavailable"
	// CodeNotFound and CodeMethod answer unknown routes and methods.
	CodeNotFound = "not_found"
	CodeMethod   = "method_not_allowed"
)

// ReadRequest is the body of the read route. Nonce is optional: a client
// hex challenge (16 to 128 hex digits) that the signed state echoes.
type ReadRequest struct {
	Installation string `json:"installation"`
	Nonce        string `json:"nonce,omitempty"`
}

type refusalCode struct {
	code   string
	status int
	err    error
}

// refusals maps each typed refusal to one distinct HTTP status and code so a
// client recovers the exact sentinel.
var refusals = []refusalCode{
	{CodeInvalid, http.StatusBadRequest, ErrInvalid},
	{CodeUnauthenticated, http.StatusUnauthorized, ErrUnauthenticated},
	{CodeForeign, http.StatusForbidden, ErrForeign},
	{CodeConflict, http.StatusConflict, ErrConflict},
	{CodeSkipped, http.StatusPreconditionFailed, ErrSkipped},
	{CodeRollback, http.StatusUnprocessableEntity, ErrRollback},
	{CodeTermOpen, http.StatusLocked, ErrTermOpen},
}

// RefusalStatus returns the HTTP status and stable code the server answers
// for err. Errors that are not typed refusals answer 500 "unavailable".
func RefusalStatus(err error) (int, string) {
	for _, refusal := range refusals {
		if errors.Is(err, refusal.err) {
			return refusal.status, refusal.code
		}
	}
	return http.StatusInternalServerError, CodeUnavailable
}

type handler struct {
	registry *Registry
	keys     map[string][]byte
}

// NewHandler returns the registry's HTTP handler. capabilities maps each
// installation to its capability key; a request is served only when its
// MAC verifies under the key of the installation it names. The handler
// copies the keys and never logs request bodies.
func NewHandler(registry *Registry, capabilities map[string][]byte) (http.Handler, error) {
	if registry == nil {
		return nil, errors.New("authority floor: a registry is required")
	}
	keys, err := copyCapabilities(capabilities)
	if err != nil {
		return nil, err
	}
	return &handler{registry: registry, keys: keys}, nil
}

func copyCapabilities(capabilities map[string][]byte) (map[string][]byte, error) {
	if len(capabilities) == 0 {
		return nil, errors.New("authority floor: at least one installation capability key is required")
	}
	keys := make(map[string][]byte, len(capabilities))
	for installation, key := range capabilities {
		if !validField(installation) {
			return nil, errors.New("authority floor: a capability names an invalid installation")
		}
		if len(key) < MinCapabilityKeyBytes {
			return nil, fmt.Errorf("authority floor: the capability key of installation %q is shorter than %d bytes", installation, MinCapabilityKeyBytes)
		}
		keys[installation] = append([]byte(nil), key...)
	}
	return keys, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case PathOpen, PathAppend, PathClose, PathRead:
	default:
		writeCode(w, http.StatusNotFound, CodeNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeCode(w, http.StatusMethodNotAllowed, CodeMethod)
		return
	}
	if !loopbackPeer(r.RemoteAddr) {
		writeRefusal(w, ErrUnauthenticated)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBytes+1))
	if err != nil || len(body) > MaxRequestBytes {
		writeRefusal(w, ErrInvalid)
		return
	}
	installation := r.Header.Get(HeaderInstallation)
	key, ok := h.keys[installation]
	if !ok || !ValidRequestMAC(key, r.URL.Path, body, r.Header.Get(HeaderMAC)) {
		writeRefusal(w, ErrUnauthenticated)
		return
	}
	result, err := h.dispatch(r.Context(), r.URL.Path, installation, body)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(result)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(result)
}

// dispatch decodes an authenticated body and runs its operation. The body's
// installation must be the authenticated one.
func (h *handler) dispatch(ctx context.Context, path, installation string, body []byte) ([]byte, error) {
	switch path {
	case PathOpen:
		var request OpenRequest
		if err := decodeStrict(body, &request); err != nil {
			return nil, err
		}
		if request.Installation != installation {
			return nil, ErrUnauthenticated
		}
		return h.registry.openTerm(ctx, request)
	case PathAppend:
		var request AppendRequest
		if err := decodeStrict(body, &request); err != nil {
			return nil, err
		}
		if request.Installation != installation {
			return nil, ErrUnauthenticated
		}
		return h.registry.appendStop(ctx, request)
	case PathClose:
		var request CloseRequest
		if err := decodeStrict(body, &request); err != nil {
			return nil, err
		}
		if request.Installation != installation {
			return nil, ErrUnauthenticated
		}
		return h.registry.closeTerm(ctx, request)
	default:
		var request ReadRequest
		if err := decodeStrict(body, &request); err != nil {
			return nil, err
		}
		if request.Installation != installation {
			return nil, ErrUnauthenticated
		}
		return h.registry.readCurrent(ctx, request.Installation, request.Nonce)
	}
}

// decodeStrict decodes exactly one JSON object with no unknown fields and no
// trailing data.
func decodeStrict(body []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return fmt.Errorf("%w: body: %v", ErrInvalid, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after the body", ErrInvalid)
	}
	return nil
}

func writeRefusal(w http.ResponseWriter, err error) {
	status, code := RefusalStatus(err)
	writeCode(w, status, code)
}

func writeCode(w http.ResponseWriter, status int, code string) {
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{code})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func loopbackPeer(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// loopbackAddress parses host:port and requires a loopback IP literal.
func loopbackAddress(address string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return "", fmt.Errorf("authority floor: address %q: %w", address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("authority floor: address %q is not a loopback IP literal", address)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// ListenLoopback listens on a loopback IP literal address such as
// "127.0.0.1:0" or "[::1]:0". Host names and non-loopback or wildcard
// addresses are refused.
func ListenLoopback(address string) (net.Listener, error) {
	normalized, err := loopbackAddress(address)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", normalized)
	if err != nil {
		return nil, err
	}
	if bound, ok := listener.Addr().(*net.TCPAddr); !ok || !bound.IP.IsLoopback() {
		_ = listener.Close()
		return nil, fmt.Errorf("authority floor: listener bound a non-loopback address")
	}
	return listener, nil
}

// newHTTPServer bounds every phase of a request with short timeouts.
func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// Service is a running loopback registry HTTP server.
type Service struct {
	server   *http.Server
	listener net.Listener
	done     chan struct{}
	once     sync.Once
	closeErr error

	mu  sync.Mutex
	err error
}

// Serve serves registry on a loopback listener (for example "127.0.0.1:0")
// until Close. It is the in-process form of the registry process; the
// caller keeps ownership of registry.
func Serve(registry *Registry, listen string, capabilities map[string][]byte) (*Service, error) {
	handler, err := NewHandler(registry, capabilities)
	if err != nil {
		return nil, err
	}
	listener, err := ListenLoopback(listen)
	if err != nil {
		return nil, err
	}
	service := &Service{server: newHTTPServer(handler), listener: listener, done: make(chan struct{})}
	go func() {
		defer close(service.done)
		if err := service.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			service.mu.Lock()
			service.err = err
			service.mu.Unlock()
		}
	}()
	return service, nil
}

// Addr returns the bound loopback host:port.
func (s *Service) Addr() string { return s.listener.Addr().String() }

// Done is closed when the server stops serving.
func (s *Service) Done() <-chan struct{} { return s.done }

// Err returns the error that stopped the server, if it stopped on its own.
func (s *Service) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Close stops accepting connections, lets in-flight requests finish for up
// to five seconds, then closes the rest. It does not close the registry.
func (s *Service) Close() error {
	s.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.server.Shutdown(ctx); err != nil {
			s.closeErr = err
			_ = s.server.Close()
		}
		<-s.done
	})
	return s.closeErr
}

// ---- process entry ----

// Environment defaults for the process flags (used when a flag is absent).
const (
	EnvDB             = "PLUG_AUTHORITY_FLOOR_DB"
	EnvListen         = "PLUG_AUTHORITY_FLOOR_LISTEN"
	EnvAddrFile       = "PLUG_AUTHORITY_FLOOR_ADDR_FILE"
	EnvRegistry       = "PLUG_AUTHORITY_FLOOR_REGISTRY"
	EnvSigningKeyFile = "PLUG_AUTHORITY_FLOOR_SIGNING_KEY_FILE"
	EnvCapabilityFile = "PLUG_AUTHORITY_FLOOR_CAPABILITY_FILE"
)

// Main runs the registry as its own OS process until SIGINT or SIGTERM and
// returns the process exit code (0 clean stop, 1 failure, 2 usage). A test
// binary can re-exec itself and call it from TestMain:
//
//	if os.Getenv("SWITCH") == "1" { os.Exit(authorityfloor.Main(os.Args[1:], os.Getenv)) }
//
// Flags (env may supply defaults, see EnvDB and the other Env names):
//
//	-db path                 registry SQLite file (required)
//	-listen addr             loopback IP literal address (default 127.0.0.1:0)
//	-addr-file path          receives the bound address atomically (no newline)
//	-registry id             registry identity (required)
//	-signing-key-file path   hex Ed25519 private key seed, mode 0600 (required)
//	-capability-file path    lines "installation hexkey", mode 0600 (required)
//	-store-dir path          Plug store directory to stay outside (repeatable)
func Main(args []string, env func(string) string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := Run(ctx, args, env, os.Stderr)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 2
	case errors.Is(err, errUsage):
		fmt.Fprintf(os.Stderr, "authority floor registry: %v\n", err)
		return 2
	default:
		fmt.Fprintf(os.Stderr, "authority floor registry: %v\n", err)
		return 1
	}
}

var errUsage = errors.New("authority floor: usage")

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// Run opens the registry, serves it on a loopback listener, writes the bound
// address to -addr-file and serves until ctx is done. It then stops the
// server, removes the address file and closes the registry. stderr receives
// usage text and one start line; request bodies are never logged.
func Run(ctx context.Context, args []string, env func(string) string, stderr io.Writer) error {
	if env == nil {
		env = func(string) string { return "" }
	}
	if stderr == nil {
		stderr = io.Discard
	}
	flags := flag.NewFlagSet("authority-floor-registry", flag.ContinueOnError)
	flags.SetOutput(stderr)
	db := flags.String("db", env(EnvDB), "registry SQLite file")
	listen := flags.String("listen", firstNonEmpty(env(EnvListen), "127.0.0.1:0"), "loopback IP literal listen address")
	addrFile := flags.String("addr-file", env(EnvAddrFile), "file that receives the bound address")
	registryID := flags.String("registry", env(EnvRegistry), "registry identity")
	signingKeyFile := flags.String("signing-key-file", env(EnvSigningKeyFile), "hex Ed25519 private key seed file (0600)")
	capabilityFile := flags.String("capability-file", env(EnvCapabilityFile), "capability key file: lines \"installation hexkey\" (0600)")
	var storeDirs stringList
	flags.Var(&storeDirs, "store-dir", "Plug store directory the registry file must stay outside (repeatable)")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", errUsage)
	}
	if *db == "" || *registryID == "" || *signingKeyFile == "" || *capabilityFile == "" {
		return fmt.Errorf("%w: -db, -registry, -signing-key-file and -capability-file are required", errUsage)
	}
	key, err := LoadSigningKey(*signingKeyFile)
	if err != nil {
		return err
	}
	capabilities, err := LoadCapabilities(*capabilityFile)
	if err != nil {
		return err
	}
	registry, err := OpenRegistry(ctx, RegistryConfig{Path: *db, Signer: Signer{Registry: *registryID, Key: key}, StoreDirs: storeDirs})
	if err != nil {
		return err
	}
	defer func() { _ = registry.Close() }()
	service, err := Serve(registry, *listen, capabilities)
	if err != nil {
		return err
	}
	defer func() { _ = service.Close() }()
	if *addrFile != "" {
		if err := writeFileAtomic(*addrFile, []byte(service.Addr())); err != nil {
			return err
		}
		defer func() { _ = os.Remove(*addrFile) }()
	}
	fmt.Fprintf(stderr, "authority floor registry %s listening on %s\n", *registryID, service.Addr())
	select {
	case <-ctx.Done():
		return service.Close()
	case <-service.Done():
		if err := service.Err(); err != nil {
			return err
		}
		return errors.New("authority floor: the server stopped")
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// WaitAddress polls path until it holds the address written by Run, or ctx
// is done.
func WaitAddress(ctx context.Context, path string) (string, error) {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if raw, err := os.ReadFile(path); err == nil {
			if address := strings.TrimSpace(string(raw)); address != "" {
				return address, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("authority floor: waiting for the registry address: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// writeFileAtomic writes data to a 0600 temporary file in path's directory,
// syncs it and renames it into place.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// ---- key files ----

const maxKeyFileBytes = 1 << 20

// readPrivateFile reads a regular key file that is not accessible to group
// or others.
func readPrivateFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("authority floor: key file %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("authority floor: key file %s must not be accessible to group or others", path)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxKeyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxKeyFileBytes {
		return nil, fmt.Errorf("authority floor: key file %s is too large", path)
	}
	return raw, nil
}

// LoadSigningKey reads a hex Ed25519 private key seed (32 bytes) from a
// regular file of mode 0600 or stricter.
func LoadSigningKey(path string) (ed25519.PrivateKey, error) {
	raw, err := readPrivateFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("authority floor: signing key file %s must hold one hex Ed25519 seed of %d bytes", path, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// WriteSigningKeyFile writes key's seed as hex to path with mode 0600.
func WriteSigningKeyFile(path string, key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("authority floor: an Ed25519 private key is required")
	}
	return writeFileAtomic(path, []byte(hex.EncodeToString(key.Seed())+"\n"))
}

// LoadCapabilities reads capability keys from a regular file of mode 0600 or
// stricter: one "installation hexkey" pair per line; blank lines and lines
// starting with '#' are ignored. Keys are at least MinCapabilityKeyBytes.
func LoadCapabilities(path string) (map[string][]byte, error) {
	raw, err := readPrivateFile(path)
	if err != nil {
		return nil, err
	}
	capabilities := map[string][]byte{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) != 2 || !validField(fields[0]) {
			return nil, fmt.Errorf("authority floor: capability file %s line %d must be \"installation hexkey\"", path, line)
		}
		key, err := hex.DecodeString(fields[1])
		if err != nil || len(key) < MinCapabilityKeyBytes {
			return nil, fmt.Errorf("authority floor: capability file %s line %d needs a hex key of at least %d bytes", path, line, MinCapabilityKeyBytes)
		}
		if _, duplicate := capabilities[fields[0]]; duplicate {
			return nil, fmt.Errorf("authority floor: capability file %s line %d repeats an installation", path, line)
		}
		capabilities[fields[0]] = key
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(capabilities) == 0 {
		return nil, fmt.Errorf("authority floor: capability file %s holds no keys", path)
	}
	return capabilities, nil
}

// WriteCapabilityFile writes capabilities in LoadCapabilities' format to path
// with mode 0600.
func WriteCapabilityFile(path string, capabilities map[string][]byte) error {
	if _, err := copyCapabilities(capabilities); err != nil {
		return err
	}
	installations := make([]string, 0, len(capabilities))
	for installation := range capabilities {
		if strings.ContainsAny(installation, " \t#") {
			return errors.New("authority floor: a capability file installation cannot contain spaces, tabs or '#'")
		}
		installations = append(installations, installation)
	}
	sort.Strings(installations)
	var body strings.Builder
	for _, installation := range installations {
		body.WriteString(installation + " " + hex.EncodeToString(capabilities[installation]) + "\n")
	}
	return writeFileAtomic(path, []byte(body.String()))
}
