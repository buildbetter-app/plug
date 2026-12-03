package v1host

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	// The storage drivers also register the database/sql drivers the
	// readback connections use: "pgx" (jackc/pgx stdlib) and "sqlite"
	// (modernc.org/sqlite).
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// Engine names. Both engines are mandatory for every public cell.
const (
	EngineSQLite   = "sqlite"
	EnginePostgres = "postgres"
)

// PostgresImage is the digest-pinned fixture image shared with the other
// integration packages. The live ledger runs the same image, so containers
// are identified positively by run label, exact name, container ID, mapped
// port and server address; nothing here selects containers by image or by
// filter.
const PostgresImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

// Environment read by RunWithPostgres.
const (
	RunLabelEnv = "PLUG_TEST_CONTAINER_LABEL"
	OutputsEnv  = "TEST_UNDECLARED_OUTPUTS_DIR"
)

const (
	startTimeout    = 3 * time.Minute
	readyTimeout    = 2 * time.Minute
	removeTimeout   = time.Minute
	databaseTimeout = 30 * time.Second
	maxRemoveMargin = 15 * time.Second
)

// PostgresIdentity is the non-secret identity of one disposable fixture. It
// never contains a DSN.
type PostgresIdentity struct {
	Image            string   `json:"image"`
	ContainerName    string   `json:"container_name"`
	ContainerID      string   `json:"container_id"`
	Address          string   `json:"mapped_address"`
	ContainerIPs     []string `json:"container_ips"`
	ServerAddress    string   `json:"server_address"`
	Version          string   `json:"version"`
	SystemIdentifier string   `json:"system_identifier"`
	RunLabel         string   `json:"run_label"`
	StartedUTC       string   `json:"started_utc"`
}

// PostgresEvidence is the content of postgres-<container name>.json: the
// identity plus the removal outcome.
type PostgresEvidence struct {
	PostgresIdentity
	Removed     bool   `json:"removed"`
	RemovedUTC  string `json:"removed_utc,omitempty"`
	RemoveError string `json:"remove_error,omitempty"`
	Interrupted string `json:"interrupted,omitempty"`
}

// Postgres is one disposable PostgreSQL container owned by this process.
// Its exact name, run label and start time are fixed before `docker run`,
// so every removal path (a failed start, TestMain, the signal guard, the
// test deadline and the reaper) acts on the exact name from the first
// Docker call on. It keeps its admin DSN private; String and GoString never
// print it.
type Postgres struct {
	name, runLabel string // fixed by newPostgres

	state    sync.Mutex    // guards stopping, running, identity, adminDSN and admin
	stopping bool          // a removal began: no docker run may start
	running  chan struct{} // set while a docker run is in flight; closed when it returns
	identity PostgresIdentity
	adminDSN string
	admin    *sql.DB

	// mu guards the removal outcome and is held across removal. Lock order:
	// mu, then state.
	mu         sync.Mutex
	removed    bool
	removedUTC string
	removeErr  error
	interrupt  string
}

func nonce() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// StartPostgres starts exactly one labelled, auto-removed container named
// namePrefix+<nonce>, publishes it on an allocated loopback port and
// identifies it positively: Docker must report this run's ID, name, label,
// pinned image and auto-removal for the exact name; the mapped port must be
// loopback and never the live ledger port; and the server reached through
// it must report one of the container's own network addresses. On any
// failure the container is removed by exact name before returning.
func StartPostgres(ctx context.Context, namePrefix, runLabel string) (*Postgres, error) {
	p, err := newPostgres(namePrefix, runLabel)
	if err != nil {
		return nil, err
	}
	if err := p.start(ctx); err != nil {
		return nil, p.abandon(err)
	}
	return p, nil
}

// newPostgres names one fixture namePrefix+<nonce> and fixes its run label
// and start time. Nothing runs yet; the evidence of the fixture can already
// be written.
func newPostgres(namePrefix, runLabel string) (*Postgres, error) {
	if err := validNamePrefix(namePrefix); err != nil {
		return nil, err
	}
	if err := validRunLabel(runLabel); err != nil {
		return nil, err
	}
	name := namePrefix + nonce()
	if err := ownedName(name); err != nil {
		return nil, err
	}
	return &Postgres{name: name, runLabel: runLabel, identity: PostgresIdentity{
		Image: PostgresImage, ContainerName: name, RunLabel: runLabel, StartedUTC: time.Now().UTC().Format(time.RFC3339Nano),
	}}, nil
}

// start runs the container under the fixed exact name and identifies it.
// It removes nothing on failure: the caller removes by exact name.
func (p *Postgres) start(ctx context.Context) error {
	running, err := p.beginRun()
	if err != nil {
		return err
	}
	id, err := dockerRun(ctx, p.name, p.runLabel)
	p.endRun(running)
	if err != nil {
		// Docker may have created the container before failing or timing out.
		return err
	}
	p.state.Lock()
	p.identity.ContainerID = id
	p.state.Unlock()
	return p.identify(ctx, id)
}

// beginRun marks a docker run in flight, unless a removal already began.
func (p *Postgres) beginRun() (chan struct{}, error) {
	p.state.Lock()
	defer p.state.Unlock()
	if p.stopping {
		return nil, fmt.Errorf("v1host: the removal of %s began before docker run; no container was started", p.name)
	}
	p.running = make(chan struct{})
	return p.running, nil
}

// endRun marks the docker run of beginRun returned.
func (p *Postgres) endRun(running chan struct{}) {
	p.state.Lock()
	p.running = nil
	p.state.Unlock()
	close(running)
}

// stopStarting forbids any later docker run and returns the completion of
// the one in flight, or nil.
func (p *Postgres) stopStarting() <-chan struct{} {
	p.state.Lock()
	defer p.state.Unlock()
	p.stopping = true
	if p.running == nil {
		return nil
	}
	return p.running
}

// abandon removes a fixture whose start failed by its exact name, and
// returns cause with the removal outcome.
func (p *Postgres) abandon(cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), removeTimeout+dockerTimeout)
	defer cancel()
	if err := p.Remove(ctx); err != nil {
		return fmt.Errorf("%w (removing container %s by exact name also failed: %v)", cause, p.name, err)
	}
	return fmt.Errorf("%w (no container named %s remains)", cause, p.name)
}

// identify checks the container behind the exact name positively and
// records its identity as it is learned, so evidence written meanwhile (by
// the signal guard) shows how far identification got.
func (p *Postgres) identify(ctx context.Context, id string) error {
	facts, err := dockerInspect(ctx, p.name)
	if err != nil {
		return err
	}
	if err := verifyContainer(facts, id, p.name, p.runLabel); err != nil {
		return err
	}
	address, err := dockerPort(ctx, p.name)
	if err != nil {
		return err
	}
	dsn := "postgres://postgres@" + address + "/plug_test?sslmode=disable&application_name=v1host-admin"
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return scrubError(err, dsn)
	}
	db.SetMaxOpenConns(4)
	p.state.Lock()
	p.identity.Address = address
	p.identity.ContainerIPs = slices.Clone(facts.IPs)
	p.adminDSN, p.admin = dsn, db
	p.state.Unlock()
	if err := waitReady(ctx, db); err != nil {
		return scrubError(err, dsn)
	}
	var version, system string
	var server sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT version(), (SELECT system_identifier::text FROM pg_control_system()), host(inet_server_addr())`).
		Scan(&version, &system, &server); err != nil {
		return scrubError(fmt.Errorf("read fixture identity: %w", err), dsn)
	}
	p.state.Lock()
	p.identity.Version, p.identity.SystemIdentifier, p.identity.ServerAddress = version, system, server.String
	p.state.Unlock()
	if version == "" || system == "" {
		return errors.New("fixture reported an empty version or system identifier")
	}
	if !slices.Contains(facts.IPs, server.String) {
		return fmt.Errorf("the server behind %s reports address %q, which is not an address of container %s %v", address, server.String, p.name, facts.IPs)
	}
	return nil
}

func waitReady(ctx context.Context, db *sql.DB) error {
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	for {
		attempt, stop := context.WithTimeout(ctx, 5*time.Second)
		err := db.PingContext(attempt)
		stop()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("disposable PostgreSQL did not become ready: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// String and GoString keep the admin DSN out of every formatted message.
func (p *Postgres) String() string   { return "v1host.Postgres(" + p.name + ")" }
func (p *Postgres) GoString() string { return p.String() }

// Identity returns a copy of the non-secret fixture identity.
func (p *Postgres) Identity() PostgresIdentity {
	p.state.Lock()
	defer p.state.Unlock()
	id := p.identity
	id.ContainerIPs = slices.Clone(p.identity.ContainerIPs)
	return id
}

// dsn is the admin DSN ("" before identification).
func (p *Postgres) dsn() string {
	p.state.Lock()
	defer p.state.Unlock()
	return p.adminDSN
}

// Secrets returns the DSN material this fixture holds, for redaction only.
func (p *Postgres) Secrets() [][]byte {
	dsn := p.dsn()
	if dsn == "" {
		return nil
	}
	return [][]byte{[]byte(dsn)}
}

// Evidence returns the identity and the removal outcome so far.
func (p *Postgres) Evidence() PostgresEvidence {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := PostgresEvidence{PostgresIdentity: p.Identity(), Removed: p.removed, RemovedUTC: p.removedUTC, Interrupted: p.interrupt}
	if p.removeErr != nil {
		e.RemoveError = scrubError(p.removeErr, p.dsn()).Error()
	}
	return e
}

// EvidencePath is <dir>/postgres-<container name>.json.
func (p *Postgres) EvidencePath(dir string) string {
	return filepath.Join(dir, "postgres-"+p.name+".json")
}

// ReaperLogPath is <dir>/postgres-<container name>.reaper.log, where the
// reaper notes a removal.
func (p *Postgres) ReaperLogPath(dir string) string {
	return strings.TrimSuffix(p.EvidencePath(dir), ".json") + ".reaper.log"
}

// WriteEvidence atomically (re)writes postgres-<container name>.json.
func (p *Postgres) WriteEvidence(dir string) (string, error) {
	path := p.EvidencePath(dir)
	data, err := json.MarshalIndent(p.Evidence(), "", "  ")
	if err != nil {
		return path, err
	}
	return path, writeFileAtomic(path, append(data, '\n'))
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if err = errors.Join(werr, cerr, os.Chmod(tmp.Name(), 0o600)); err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// Remove force-removes the container (with its volumes) by its exact
// recorded name and confirms the name no longer resolves. No docker run for
// the name starts afterwards, and one still in flight (a signal arrived
// while the container started) is waited for first, because Docker may
// create the container until it returns. It is safe to call more than once
// and from several goroutines; a failed attempt may be retried, a
// successful one is final.
func (p *Postgres) Remove(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.removed {
		return nil
	}
	if running := p.stopStarting(); running != nil {
		select {
		case <-running:
		case <-ctx.Done():
		}
	}
	err := dockerRemove(ctx, p.name)
	p.state.Lock()
	admin := p.admin
	p.state.Unlock()
	if admin != nil {
		_ = admin.Close()
	}
	p.removed = err == nil
	p.removedUTC = time.Now().UTC().Format(time.RFC3339Nano)
	p.removeErr = err
	return err
}

func (p *Postgres) noteInterrupt(reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.interrupt == "" {
		p.interrupt = reason
	}
}

func (p *Postgres) scrub(err error) error { return scrubError(err, p.dsn()) }

// adminAccess returns the admin handle and the mapped address, or an error
// before identification.
func (p *Postgres) adminAccess() (*sql.DB, string, error) {
	p.state.Lock()
	defer p.state.Unlock()
	if p.admin == nil || p.identity.Address == "" {
		return nil, "", fmt.Errorf("v1host: the PostgreSQL fixture %s is not started", p.name)
	}
	return p.admin, p.identity.Address, nil
}

func (p *Postgres) createDatabase(ctx context.Context) (name, dsn string, err error) {
	p.mu.Lock()
	removed := p.removed
	p.mu.Unlock()
	if removed {
		return "", "", errors.New("v1host: the PostgreSQL fixture was already removed")
	}
	admin, address, err := p.adminAccess()
	if err != nil {
		return "", "", err
	}
	name = "v1host_" + nonce()
	if _, err := admin.ExecContext(ctx, `CREATE DATABASE `+quoteIdent(name)); err != nil {
		return "", "", p.scrub(fmt.Errorf("create owned database %s: %w", name, err))
	}
	return name, "postgres://postgres@" + address + "/" + name + "?sslmode=disable", nil
}

func (p *Postgres) dropDatabase(ctx context.Context, name string) error {
	admin, _, err := p.adminAccess()
	if err != nil {
		return err
	}
	if _, err := admin.ExecContext(ctx, `DROP DATABASE IF EXISTS `+quoteIdent(name)+` WITH (FORCE)`); err != nil {
		return p.scrub(fmt.Errorf("drop owned database %s: %w", name, err))
	}
	return nil
}

// processFixture is the package's one piece of mutable state: the
// write-once PostgreSQL fixture RunWithPostgres installs for Engines. The
// brief fixes both signatures, so the fixture cannot travel as an argument
// there; StartPostgres and EnginesWith avoid this state entirely.
var processFixture struct {
	mu sync.Mutex
	pg *Postgres
}

func installProcessPostgres(pg *Postgres) error {
	processFixture.mu.Lock()
	defer processFixture.mu.Unlock()
	if processFixture.pg != nil {
		return errors.New("a process PostgreSQL fixture is already installed")
	}
	processFixture.pg = pg
	return nil
}

// ProcessPostgres returns the fixture RunWithPostgres installed, or nil.
func ProcessPostgres() *Postgres {
	processFixture.mu.Lock()
	defer processFixture.mu.Unlock()
	return processFixture.pg
}

// runPreconditions refuses to start a container without a valid prefix,
// the wrapper run label and an absolute evidence directory.
func runPreconditions(namePrefix string) (label, outputs string, err error) {
	if err := validNamePrefix(namePrefix); err != nil {
		return "", "", err
	}
	label = os.Getenv(RunLabelEnv)
	if label == "" {
		return "", "", fmt.Errorf("disposable PostgreSQL requires the wrapper run label %s; no container was started", RunLabelEnv)
	}
	if err := validRunLabel(label); err != nil {
		return "", "", fmt.Errorf("%s: %v; no container was started", RunLabelEnv, err)
	}
	outputs = os.Getenv(OutputsEnv)
	if !filepath.IsAbs(outputs) {
		return "", "", fmt.Errorf("%s must name an absolute evidence directory; no container was started", OutputsEnv)
	}
	if err := os.MkdirAll(outputs, 0o700); err != nil {
		return "", "", fmt.Errorf("create %s: %v; no container was started", OutputsEnv, err)
	}
	return label, outputs, nil
}

// RunWithPostgres is the TestMain body of a V1 integration package:
//
//	func TestMain(m *testing.M) { os.Exit(v1host.RunWithPostgres(m, "plug-swarm-v1-vertical-")) }
//
// It refuses to start without PLUG_TEST_CONTAINER_LABEL and an absolute
// TEST_UNDECLARED_OUTPUTS_DIR (exit 1). Before any Docker call it names the
// one fixture, writes postgres-<name>.json (removed:false, no container ID
// yet), prints the exact name and run label, starts the reaper and installs
// the SIGINT and SIGTERM guard. Only then does it run and identify the
// container as StartPostgres does. It rewrites the evidence with the
// identity, prints it, runs the tests, removes the container by exact name
// and rewrites the evidence with the removal outcome. A failed start or
// removal fails the run.
//
// The backstops are keyed on the exact name from before `docker run`:
//   - SIGINT and SIGTERM, from then until the final evidence is written,
//     remove the container first (once an in-flight `docker run` returned),
//     record interrupted and exit 1;
//   - an imminent -test.timeout panic removes it first and records
//     interrupted;
//   - for exits that skip all of this (a panicking test, SIGKILL or a
//     crash, during the start too), the reaper, in its own session, removes
//     the exact name once this process has ended, checking for about a
//     minute in case a `docker run` outlived the process, and notes the
//     removal in postgres-<name>.reaper.log; the JSON evidence then still
//     says removed:false.
//
// If even that fails, remove only the exact name recorded in the evidence
// file and stdout.
func RunWithPostgres(m *testing.M, namePrefix string) int {
	return runWithPostgres(m.Run, namePrefix, defaultReaperWindow())
}

// runWithPostgres is RunWithPostgres with the tests as run and an explicit
// reaper window.
func runWithPostgres(run func() int, namePrefix string, window reaperWindow) int {
	label, outputs, err := runPreconditions(namePrefix)
	if err != nil {
		fmt.Fprintln(os.Stderr, "v1host:", err)
		return 1
	}
	if !flag.Parsed() {
		flag.Parse()
	}
	pg, err := newPostgres(namePrefix, label)
	if err != nil {
		fmt.Fprintf(os.Stderr, "v1host: %v; no container was started\n", err)
		return 1
	}
	// The exact name is recorded, and every backstop keyed on it is in
	// place, before Docker is asked for anything.
	path, err := pg.WriteEvidence(outputs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "v1host: write PostgreSQL fixture evidence; no container was started:", err)
		return 1
	}
	fmt.Printf("v1host: starting disposable PostgreSQL container %s, run label %s; fixture evidence %s\n", pg.name, label, path)
	reaper, err := startReaper(os.Getpid(), pg.name, pg.ReaperLogPath(outputs), window)
	if err != nil {
		fmt.Fprintln(os.Stderr, "v1host: the process-exit reaper did not start; the TestMain and signal removals still apply:", err)
	}
	stopGuard := guardSignals(pg, outputs)
	finish := func(code int) int {
		code = finishPostgres(pg, outputs, code)
		stopGuard()
		if pg.Evidence().Removed {
			stopReaper(reaper)
		}
		return code
	}
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	err = pg.start(ctx)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "v1host: start disposable PostgreSQL:", pg.abandon(err))
		return finish(1)
	}
	if _, err := pg.WriteEvidence(outputs); err != nil {
		fmt.Fprintln(os.Stderr, "v1host: write PostgreSQL fixture evidence:", err)
		return finish(1)
	}
	if err := installProcessPostgres(pg); err != nil {
		fmt.Fprintln(os.Stderr, "v1host:", err)
		return finish(1)
	}
	id := pg.Identity()
	fmt.Printf("v1host: disposable PostgreSQL container %s (id %s) at %s, server %s, run label %s\n",
		id.ContainerName, id.ContainerID[:12], id.Address, id.ServerAddress, id.RunLabel)
	fmt.Printf("v1host: fixture evidence %s\n", path)
	fmt.Printf("Real engine: %s\nImage: %s\n", id.Version, id.Image)
	stopDeadline := armDeadline(pg, outputs)
	code := run()
	stopDeadline()
	return finish(code)
}

func finishPostgres(pg *Postgres, outputs string, code int) int {
	ctx, cancel := context.WithTimeout(context.Background(), removeTimeout+dockerTimeout)
	defer cancel()
	if err := pg.Remove(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "v1host: remove owned PostgreSQL %s: %v\n", pg.name, err)
		code = 1
	}
	path, err := pg.WriteEvidence(outputs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "v1host: write PostgreSQL fixture evidence:", err)
		code = 1
	}
	fmt.Printf("v1host: disposable PostgreSQL container %s removed=%t; evidence %s\n", pg.name, pg.Evidence().Removed, path)
	return code
}

// guardSignals removes the container by exact name when SIGINT or SIGTERM
// arrives, from its installation (before `docker run`) until stop: it
// records the signal, removes the container (Remove waits for an in-flight
// docker run first), writes the evidence and exits 1. stop returns once the
// guard is gone; while the guard handles a signal, the process exits first.
func guardSignals(pg *Postgres, outputs string) (stop func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done, exited := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(exited)
		select {
		case sig := <-signals:
			pg.noteInterrupt("signal " + sig.String())
			fmt.Fprintf(os.Stderr, "v1host: %s received; removing the PostgreSQL fixture %s by exact name\n", sig, pg.name)
			finishPostgres(pg, outputs, 1)
			os.Exit(1)
		case <-done:
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(signals)
			close(done)
			<-exited
		})
	}
}

// armDeadline removes the container by exact name shortly before a
// -test.timeout panic would kill the process without TestMain's cleanup.
// The testing package starts that alarm when the tests start, so the
// deadline is armed right before them.
func armDeadline(pg *Postgres, outputs string) (stop func()) {
	timeout := testTimeout()
	if timeout <= 0 {
		return func() {}
	}
	margin := min(maxRemoveMargin, timeout/10)
	deadline := time.AfterFunc(timeout-margin, func() {
		pg.noteInterrupt(fmt.Sprintf("test deadline: removed %s before the -test.timeout of %s", margin, timeout))
		fmt.Fprintf(os.Stderr, "v1host: the -test.timeout of %s is %s away; removing the PostgreSQL fixture first\n", timeout, margin)
		finishPostgres(pg, outputs, 1)
	})
	return func() { deadline.Stop() }
}

func testTimeout() time.Duration {
	f := flag.Lookup("test.timeout")
	if f == nil {
		return 0
	}
	if getter, ok := f.Value.(flag.Getter); ok {
		if d, ok := getter.Get().(time.Duration); ok {
			return d
		}
	}
	return 0
}

// Engine is one disposable store location for one engine. The DSN stays
// unexported; Secrets returns it for redaction only, and String/GoString
// keep it out of formatted output.
type Engine struct {
	Name      string        // EngineSQLite or EnginePostgres
	SQLDriver string        // database/sql driver of the readback connection
	Location  string        // non-secret: SQLite file name or PostgreSQL database name
	Driver    driver.Driver // storage driver used by Open
	dsn       string
	pg        *Postgres
}

// EngineIdentity is the non-secret identity of one engine location.
type EngineIdentity struct {
	Engine           string            `json:"engine"`
	StorageDriver    string            `json:"storage_driver"`
	Location         string            `json:"location"`
	Version          string            `json:"version"`
	JournalMode      string            `json:"journal_mode,omitempty"`
	SystemIdentifier string            `json:"system_identifier,omitempty"`
	Database         string            `json:"current_database,omitempty"`
	Fixture          *PostgresIdentity `json:"fixture,omitempty"`
}

// Engines runs run once per engine, SQLite then PostgreSQL, each in its own
// subtest with a fresh SQLite file or a fresh PostgreSQL database. The
// PostgreSQL arm is mandatory: without a fixture installed by
// RunWithPostgres the test fails; it is never skipped or substituted.
func Engines(t *testing.T, run func(*testing.T, Engine)) {
	t.Helper()
	EnginesWith(t, requireFixture(t, ProcessPostgres()), run)
}

// EnginesWith is Engines with an explicit fixture.
func EnginesWith(t *testing.T, pg *Postgres, run func(*testing.T, Engine)) {
	t.Helper()
	requireFixture(t, pg)
	for _, name := range []string{EngineSQLite, EnginePostgres} {
		t.Run(name, func(t *testing.T) {
			var e Engine
			if name == EngineSQLite {
				e = newSQLiteEngine(t)
			} else {
				e = newPostgresEngine(t, pg)
			}
			run(t, e)
		})
	}
}

func newSQLiteEngine(t *testing.T) Engine {
	t.Helper()
	file := "v1host-" + nonce()[:12] + ".db"
	return Engine{Name: EngineSQLite, SQLDriver: "sqlite", Location: file, Driver: sqlite.Driver{}, dsn: filepath.Join(t.TempDir(), file)}
}

// requireFixture fails t unless a PostgreSQL fixture is present: the
// PostgreSQL engine is never skipped or replaced by another store.
func requireFixture(t testing.TB, pg *Postgres) *Postgres {
	t.Helper()
	if pg == nil {
		t.Fatalf("v1host: PostgreSQL is mandatory and no fixture is available; TestMain must call v1host.RunWithPostgres, or pass a StartPostgres fixture to EnginesWith")
	}
	return pg
}

func newPostgresEngine(t *testing.T, pg *Postgres) Engine {
	t.Helper()
	requireFixture(t, pg)
	ctx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
	defer cancel()
	name, dsn, err := pg.createDatabase(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), databaseTimeout)
		defer cancel()
		if err := pg.dropDatabase(ctx, name); err != nil {
			t.Error(err)
		}
	})
	return Engine{Name: EnginePostgres, SQLDriver: "pgx", Location: name, Driver: postgres.Driver{}, dsn: dsn, pg: pg}
}

func (e Engine) String() string   { return "v1host.Engine(" + e.Name + ":" + e.Location + ")" }
func (e Engine) GoString() string { return e.String() }

// Fresh returns another engine of the same kind on a new SQLite file or a
// new PostgreSQL database, removed at the end of t.
func (e Engine) Fresh(t *testing.T) Engine {
	t.Helper()
	switch e.Name {
	case EngineSQLite:
		return newSQLiteEngine(t)
	case EnginePostgres:
		return newPostgresEngine(t, e.pg)
	}
	t.Fatalf("v1host: cannot make a fresh engine from %s", e)
	return Engine{}
}

// Open opens the store at this location through the storage driver. The
// first open initializes the schema.
func (e Engine) Open(ctx context.Context) (driver.Store, error) {
	if e.Driver == nil || e.dsn == "" {
		return nil, fmt.Errorf("v1host: %s is not an initialized engine", e)
	}
	store, err := e.Driver.Open(ctx, driver.Config{DSN: e.dsn})
	return store, e.scrub(err)
}

// OpenReadback opens a separate read-only connection to the store, never
// the store's own handle. Reads through it are labelled readback, never a
// substitute for the public wire. SQLite uses query_only on the existing
// file (it never creates one, and also reads a closed WAL store);
// PostgreSQL sessions default to read-only transactions.
func (e Engine) OpenReadback(ctx context.Context) (*sql.DB, error) {
	if e.Name == EngineSQLite {
		if _, err := os.Stat(e.dsn); err != nil {
			return nil, fmt.Errorf("v1host: %s readback needs the store file; open the store first: %w", e, e.scrub(err))
		}
	}
	dsn, err := e.readbackDSN()
	if err != nil {
		return nil, err
	}
	db, err := sql.Open(e.SQLDriver, dsn)
	if err != nil {
		return nil, e.scrub(err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := verifyReadOnly(ctx, db, e.Name); err != nil {
		_ = db.Close()
		return nil, e.scrub(err)
	}
	return db, nil
}

func (e Engine) readbackDSN() (string, error) {
	switch e.Name {
	case EngineSQLite:
		u := url.URL{Scheme: "file", Path: e.dsn, RawQuery: "mode=rw&_pragma=busy_timeout(5000)&_pragma=query_only(1)"}
		return u.String(), nil
	case EnginePostgres:
		u, err := url.Parse(e.dsn)
		if err != nil {
			return "", errors.New("v1host: invalid PostgreSQL engine location")
		}
		q := u.Query()
		q.Set("default_transaction_read_only", "on")
		q.Set("application_name", "v1host-readback")
		u.RawQuery = q.Encode()
		return u.String(), nil
	}
	return "", fmt.Errorf("v1host: unknown engine %s", e)
}

func verifyReadOnly(ctx context.Context, db *sql.DB, engine string) error {
	switch engine {
	case EngineSQLite:
		var on int
		if err := db.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&on); err != nil {
			return err
		}
		if on != 1 {
			return errors.New("v1host: SQLite readback connection is not query_only")
		}
	case EnginePostgres:
		var on string
		if err := db.QueryRowContext(ctx, `SHOW default_transaction_read_only`).Scan(&on); err != nil {
			return err
		}
		if on != "on" {
			return errors.New("v1host: PostgreSQL readback session is not read-only")
		}
	default:
		return fmt.Errorf("v1host: unknown engine %q", engine)
	}
	return nil
}

// ReadDigest opens a readback connection, reads the store digest and closes
// the connection.
func (e Engine) ReadDigest(ctx context.Context) (StoreDigest, error) {
	db, err := e.OpenReadback(ctx)
	if err != nil {
		return StoreDigest{}, err
	}
	defer db.Close()
	d, err := ReadDigest(ctx, db, e.Name)
	return d, e.scrub(err)
}

// Identity reads the non-secret identity of this location through a
// readback connection; the store must have been opened once.
func (e Engine) Identity(ctx context.Context) (EngineIdentity, error) {
	db, err := e.OpenReadback(ctx)
	if err != nil {
		return EngineIdentity{}, err
	}
	defer db.Close()
	info := e.Driver.Info()
	id := EngineIdentity{Engine: e.Name, StorageDriver: info.Name + "/" + info.Version, Location: e.Location}
	switch e.Name {
	case EngineSQLite:
		if err := db.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&id.Version); err != nil {
			return EngineIdentity{}, e.scrub(err)
		}
		if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&id.JournalMode); err != nil {
			return EngineIdentity{}, e.scrub(err)
		}
	case EnginePostgres:
		if err := db.QueryRowContext(ctx, `SELECT version(), system_identifier::text, current_database() FROM pg_control_system()`).
			Scan(&id.Version, &id.SystemIdentifier, &id.Database); err != nil {
			return EngineIdentity{}, e.scrub(err)
		}
		if id.Database != e.Location {
			return EngineIdentity{}, fmt.Errorf("v1host: readback reached database %q, not %q", id.Database, e.Location)
		}
		fixture := e.pg.Identity()
		if id.SystemIdentifier != fixture.SystemIdentifier {
			return EngineIdentity{}, errors.New("v1host: readback reached a different PostgreSQL cluster than the fixture")
		}
		id.Fixture = &fixture
	}
	return id, nil
}

// Secrets returns every DSN this package built for the location, for
// redaction only. Evidence never contains these values.
func (e Engine) Secrets() [][]byte {
	var out [][]byte
	add := func(s string) {
		if s != "" && !slices.ContainsFunc(out, func(b []byte) bool { return string(b) == s }) {
			out = append(out, []byte(s))
		}
	}
	add(e.dsn)
	if dsn, err := e.readbackDSN(); err == nil {
		add(dsn)
	}
	if e.pg != nil {
		for _, s := range e.pg.Secrets() {
			add(string(s))
		}
	}
	return out
}

func (e Engine) scrub(err error) error {
	if err == nil {
		return nil
	}
	secrets := []string{e.dsn}
	if dsn, derr := e.readbackDSN(); derr == nil {
		secrets = append(secrets, dsn)
	}
	if e.pg != nil {
		secrets = append(secrets, e.pg.dsn())
	}
	return scrubError(err, secrets...)
}

var connectionURLPattern = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|sqlite|file)://[^\s"'` + "`" + `]+`)

// scrubbedError carries a message with DSN material removed. Unwrap keeps
// errors.Is and errors.As working on the cause.
type scrubbedError struct {
	text  string
	cause error
}

func (e *scrubbedError) Error() string { return e.text }
func (e *scrubbedError) Unwrap() error { return e.cause }

func scrubError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	for _, s := range secrets {
		if s != "" {
			text = strings.ReplaceAll(text, s, "<redacted-dsn>")
		}
	}
	text = connectionURLPattern.ReplaceAllString(text, "<redacted-url>")
	return &scrubbedError{text: text, cause: err}
}
