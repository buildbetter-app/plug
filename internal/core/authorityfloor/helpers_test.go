package authorityfloor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// Fixture identities. Keys are derived from fixed labels: they are
// fixture-only and never leave the test process.
const (
	testRegistry = "registry-test"
	instA        = "inst-a"
	instB        = "inst-b"
	ownerA       = "owner-a"
	ownerB       = "owner-b"
	incarnation1 = "incarnation-1"
	incarnation2 = "incarnation-2"
)

func testSigner(label string) Signer {
	seed := sha256.Sum256([]byte("authority floor test signing seed\x00" + label))
	return Signer{Registry: testRegistry, Key: ed25519.NewKeyFromSeed(seed[:])}
}

func capability(installation string) []byte {
	sum := sha256.Sum256([]byte("authority floor test capability\x00" + installation))
	return sum[:]
}

func testCapabilities() map[string][]byte {
	return map[string][]byte{instA: capability(instA), instB: capability(instB)}
}

func lineageOf(installation string) string { return "lineage-" + installation }

// fixture is one registry file served over real loopback HTTP, with a
// verifying client that reports into recorder.
type fixture struct {
	t        *testing.T
	dir      string
	path     string
	signer   Signer
	registry *Registry
	service  *Service
	client   *Client
	recorder *publication.Recorder
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureIn(t, t.TempDir())
}

// newFixtureIn is newFixture with its registry file under dir.
func newFixtureIn(t *testing.T, dir string) *fixture {
	t.Helper()
	f := &fixture{
		t: t, dir: dir, path: filepath.Join(dir, "registry", "floor.db"),
		signer: testSigner("default"), recorder: &publication.Recorder{},
	}
	f.start()
	t.Cleanup(f.stop)
	return f
}

func (f *fixture) start() {
	f.t.Helper()
	registry, err := OpenRegistry(context.Background(), RegistryConfig{Path: f.path, Signer: f.signer})
	if err != nil {
		f.t.Fatalf("open registry: %v", err)
	}
	service, err := Serve(registry, "127.0.0.1:0", testCapabilities())
	if err != nil {
		_ = registry.Close()
		f.t.Fatalf("serve registry: %v", err)
	}
	f.registry, f.service = registry, service
	f.client = f.newClient(ClientConfig{Tracer: f.recorder})
}

// newClient builds a client for the running service; zero config fields
// take the fixture defaults.
func (f *fixture) newClient(config ClientConfig) *Client {
	f.t.Helper()
	if config.Addr == "" {
		config.Addr = f.service.Addr()
	}
	if config.Keys == nil {
		config.Keys = testCapabilities()
	}
	if config.Verifier.Registry == "" {
		config.Verifier = f.signer.Verifier()
	}
	client, err := NewClient(config)
	if err != nil {
		f.t.Fatalf("new client: %v", err)
	}
	return client
}

func (f *fixture) stop() {
	if f.service != nil {
		_ = f.service.Close()
		f.service = nil
	}
	if f.registry != nil {
		_ = f.registry.Close()
		f.registry = nil
	}
}

func (f *fixture) restart() {
	f.t.Helper()
	f.stop()
	f.start()
}

func (f *fixture) open(request OpenRequest) TermReceipt {
	f.t.Helper()
	receipt, err := f.client.OpenTerm(context.Background(), request)
	if err != nil {
		f.t.Fatalf("open term %s: %v", request.OperationID, err)
	}
	return receipt
}

func (f *fixture) appendEntry(request AppendRequest) AppendReceipt {
	f.t.Helper()
	receipt, err := f.client.AppendStop(context.Background(), request)
	if err != nil {
		f.t.Fatalf("append %s: %v", request.OperationID, err)
	}
	return receipt
}

func (f *fixture) closeTerm(request CloseRequest) TermReceipt {
	f.t.Helper()
	receipt, err := f.client.CloseTerm(context.Background(), request)
	if err != nil {
		f.t.Fatalf("close term %s: %v", request.OperationID, err)
	}
	return receipt
}

func (f *fixture) read(installation string) State {
	f.t.Helper()
	state, err := f.client.ReadCurrent(context.Background(), installation)
	if err != nil {
		f.t.Fatalf("read %s: %v", installation, err)
	}
	return state
}

func openRequest(installation, operation string, predecessor uint64) OpenRequest {
	return OpenRequest{
		OperationID: operation, Installation: installation, Lineage: lineageOf(installation),
		Incarnation: incarnation1, Owner: ownerA, Predecessor: predecessor,
	}
}

func appendRequest(installation, operation, owner string, entry FloorEntry) AppendRequest {
	return AppendRequest{OperationID: operation, Installation: installation, Owner: owner, Entry: entry}
}

// floorModel is the test's independent expectation of one installation's
// floor journal.
type floorModel struct {
	installation string
	entries      []FloorEntry
}

func newModel(installation string) *floorModel { return &floorModel{installation: installation} }

func (m *floorModel) chain() string {
	if len(m.entries) == 0 {
		return Genesis(m.installation, lineageOf(m.installation))
	}
	return m.entries[len(m.entries)-1].Chain
}

func (m *floorModel) root() string { return FloorRoot(m.installation, m.entries) }

// next builds the next valid entry for key without recording it.
func (m *floorModel) next(term, sequence uint64, key string) FloorEntry {
	return chained(m.installation, FloorEntry{Term: term, Sequence: sequence, StopID: "stop:" + key, Key: key,
		Lifetime: "credential", Receipt: digestOf("receipt\x00" + key), Previous: m.chain()})
}

// nextStop builds the next valid entry shaped like an owner's credential
// stop: a "credential:" key of 64 hex digits and a 32-digit stop ID.
func (m *floorModel) nextStop(term, sequence uint64, label string) FloorEntry {
	entry := m.next(term, sequence, "credential:"+digestOf("key\x00"+label))
	entry.StopID = "stop:" + digestOf("stop\x00" + label)[:32]
	return chained(m.installation, entry)
}

// nextWide builds the next valid entry whose stop ID, key, lifetime and
// receipt digest fields are each MaxFieldBytes long.
func (m *floorModel) nextWide(term, sequence uint64, label string) FloorEntry {
	wide := func(prefix string) string { return prefix + strings.Repeat("w", MaxFieldBytes-len(prefix)) }
	return chained(m.installation, FloorEntry{Term: term, Sequence: sequence, StopID: wide("stop:" + label + ":"), Key: wide("key:" + label + ":"),
		Lifetime: wide("lifetime:"), Receipt: wide(digestOf("receipt\x00" + label)), Previous: m.chain()})
}

func (m *floorModel) add(entry FloorEntry) { m.entries = append(m.entries, entry) }

func (m *floorModel) closeRequest(operation, owner string, term, sequence uint64) CloseRequest {
	return CloseRequest{
		OperationID: operation, Installation: m.installation, Owner: owner, Term: term, Sequence: sequence,
		Chain: m.chain(), Root: m.root(), Entries: len(m.entries),
	}
}

// closeOf is the close that a caller holding entries as its complete floor
// sends: the journal chain recomputed over entries from the installation's
// genesis, the root of the rechained entries and their count.
func closeOf(installation, operation, owner string, term, sequence uint64, entries []FloorEntry) CloseRequest {
	previous := Genesis(installation, lineageOf(installation))
	rechained := make([]FloorEntry, 0, len(entries))
	for _, entry := range entries {
		entry.Previous = previous
		entry = chained(installation, entry)
		previous = entry.Chain
		rechained = append(rechained, entry)
	}
	return CloseRequest{
		OperationID: operation, Installation: installation, Owner: owner, Term: term, Sequence: sequence,
		Chain: previous, Root: FloorRoot(installation, rechained), Entries: len(rechained),
	}
}

func sameEntries(a, b []FloorEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// raceDetector reports whether the test binary was built with -race.
var raceDetector = func() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			return setting.Value == "true"
		}
	}
	return false
}()

// fastDir returns a private directory for a registry file on a memory file
// system when the host has one (/dev/shm), so a test that commits thousands
// of floor updates does not wait for a disk sync on each; otherwise
// t.TempDir(). The registry runs unchanged (WAL, synchronous FULL).
func fastDir(t *testing.T) string {
	t.Helper()
	if info, err := os.Stat("/dev/shm"); err == nil && info.IsDir() {
		if dir, err := os.MkdirTemp("/dev/shm", "authority-floor-test-"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			return dir
		}
	}
	return t.TempDir()
}

func chained(installation string, entry FloorEntry) FloorEntry {
	entry.Chain = ChainDigest(installation, entry)
	return entry
}

func digestOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

var rawHTTP = &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}

// rawPost posts body to the registry with an optional capability MAC and
// returns the status and exact response bytes.
func rawPost(t *testing.T, addr, path, installation string, key []byte, body []byte) (int, []byte) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, "http://"+addr+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(HeaderInstallation, installation)
	if key != nil {
		request.Header.Set(HeaderMAC, RequestMAC(key, path, body))
	}
	response, err := rawHTTP.Do(request)
	if err != nil {
		t.Fatalf("post %s: %v", path, err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return response.StatusCode, raw
}

// rawCall posts an authenticated JSON request and returns the exact bytes.
func rawCall(t *testing.T, addr, path, installation string, request any) (int, []byte) {
	t.Helper()
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	return rawPost(t, addr, path, installation, capability(installation), body)
}

// rawOK is rawCall that requires a 200 result.
func rawOK(t *testing.T, addr, path, installation string, request any) []byte {
	t.Helper()
	status, body := rawCall(t, addr, path, installation, request)
	if status != http.StatusOK {
		t.Fatalf("%s: status %d, body %s", path, status, body)
	}
	return body
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

func decodeInto(t *testing.T, raw []byte, into any) {
	t.Helper()
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
}
