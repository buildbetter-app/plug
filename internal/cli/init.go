package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// GenesisOntologySourceID is the canonical branch-zero protected ontology
// source record written by offline Format-G genesis initialization.
const GenesisOntologySourceID = "ontology/format-g"

// FormatGDriverOptionsEnabled toggles passing gedition.OptionFormatEdition="G"
// in driver.Config.Options by default during offline genesis initialization.
// Callers and integration layers can also opt in per call via
// InitConfig.FormatGDriverOptions.
var FormatGDriverOptionsEnabled = true

// FormatGOptions returns the canonical driver.Config.Options map selecting
// Format-G storage initialization.
func FormatGOptions() map[string]any {
	return map[string]any{gedition.OptionFormatEdition: gedition.EditionG}
}

// InitDriverOpener opens a driver.Store with full driver.Config (including
// Options for Format-G storage admission).
type InitDriverOpener func(ctx context.Context, driverName string, cfg driver.Config) (driver.Store, func() error, error)

// InitConfig configures offline Format-G genesis initialization.
type InitConfig struct {
	Preset               string
	OntologyFile         string
	RequestKey           string
	Storage              StorageConfig
	StorageFactory       StorageFactory
	DriverOpener         InitDriverOpener
	FormatGDriverOptions bool
}

// DefaultInitDriverOpener opens memory, SQLite, or PostgreSQL stores for
// offline genesis initialization.
func DefaultInitDriverOpener(ctx context.Context, driverName string, cfg driver.Config) (driver.Store, func() error, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	switch strings.ToLower(strings.TrimSpace(driverName)) {
	case "memory":
		store, err := (memory.Driver{}).Open(ctx, cfg)
		if err != nil {
			return nil, nil, err
		}
		return store, store.Close, nil
	case "sqlite":
		if strings.TrimSpace(cfg.DSN) == "" {
			return nil, nil, errors.New("init: sqlite storage path must not be empty")
		}
		path, err := filepath.Abs(cfg.DSN)
		if err != nil {
			return nil, nil, fmt.Errorf("init: resolve SQLite path: %w", err)
		}
		if strings.ContainsRune(path, '\x00') {
			return nil, nil, errors.New("init: SQLite path contains NUL")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, nil, fmt.Errorf("init: create SQLite parent directory: %w", err)
		}
		cfg.DSN = path
		store, err := (sqlite.Driver{}).Open(ctx, cfg)
		if err != nil {
			return nil, nil, err
		}
		return store, store.Close, nil
	case "postgres", "postgresql":
		if strings.TrimSpace(cfg.DSN) == "" {
			return nil, nil, errors.New("init: postgres storage requires a DSN")
		}
		if cfg.Options != nil && cfg.Options[gedition.OptionFormatEdition] == gedition.EditionG {
			hasLegacy, err := postgres.HasLegacySchema(ctx, cfg.DSN)
			if err != nil {
				return nil, nil, fmt.Errorf("init: inspect postgres legacy schema: %w", err)
			}
			if hasLegacy {
				return nil, nil, errors.New("init: target PostgreSQL database already contains a legacy plug_postgres store; genesis requires an empty target")
			}
		}
		store, err := (postgres.Driver{}).Open(ctx, cfg)
		if err != nil {
			return nil, nil, err
		}
		return store, store.Close, nil
	default:
		return nil, nil, fmt.Errorf("init: unsupported storage driver %q", driverName)
	}
}

// Init executes offline Format-G genesis initialization on an empty target
// store, or returns the original stored GenesisReceipt with zero writes when
// repeated with the exact original RequestKey and matching ontology digest.
func Init(ctx context.Context, cfg InitConfig) (*gedition.GenesisReceipt, error) {
	if ctx == nil {
		return nil, errors.New("init: context is required")
	}
	if err := validateInitInputs(cfg); err != nil {
		return nil, err
	}

	// Compile and strictly validate the Format-G ontology BEFORE opening or
	// creating any database file on disk.
	envelopeBytes, env, err := loadAndCompileInitEnvelope(cfg.Preset, cfg.OntologyFile)
	if err != nil {
		return nil, err
	}

	store, closeStore, err := openInitStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if store == nil || closeStore == nil {
		if closeStore != nil {
			_ = closeStore()
		} else if store != nil {
			_ = store.Close()
		}
		return nil, errors.New("init: storage opener must return a store and cleanup")
	}
	defer func() { _ = closeStore() }()

	// Inspect the target store read-only BEFORE acquiring a writer lease so
	// idempotent repeats and populated-target refusals perform zero writes.
	meta, err := store.Meta(ctx)
	if err != nil {
		return nil, fmt.Errorf("init: read store metadata: %w", err)
	}
	existing, err := inspectInitTarget(ctx, store, meta, cfg, env)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return existing, nil
	}

	var randBytes [16]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return nil, fmt.Errorf("init: generate lease holder: %w", err)
	}
	leaseCtx, leaseCancel := context.WithTimeout(ctx, 5*time.Second)
	lease, err := store.Lease(leaseCtx, "plug-init-"+hex.EncodeToString(randBytes[:]), driver.LeaseTTL)
	leaseCancel()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "storage lease acquisition timed out"}}
		}
		return nil, fmt.Errorf("init: acquire writer lease: %w", err)
	}
	defer func() {
		relCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = lease.Release(relCtx)
		cancel()
	}()

	meta, err = store.Meta(ctx)
	if err != nil {
		return nil, fmt.Errorf("init: read store metadata: %w", err)
	}
	existing, err = inspectInitTarget(ctx, store, meta, cfg, env)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return existing, nil
	}

	marker := gedition.Marker{
		StoreID:              string(meta.StoreID),
		Incarnation:          meta.Incarnation,
		Edition:              gedition.EditionG,
		SourceEdition:        gedition.SourceEditionG,
		Genesis:              true,
		EnvelopeDigest:       env.DeclarationDigest,
		CompilationDigest:    env.CompilationDigest,
		SourceSnapshotDigest: env.SourceSnapshotDigest,
		EnvelopeJSON:         json.RawMessage(envelopeBytes),
		SourcePhysicalGen:    0,
		TargetPhysicalGen:    1,
		IdentitySealed:       false,
	}
	if err := marker.ValidateGOnly(); err != nil {
		return nil, fmt.Errorf("init: invalid Format-G marker: %w", err)
	}
	markerBytes, err := gedition.EncodeMarker(marker)
	if err != nil {
		return nil, fmt.Errorf("init: encode Format-G marker: %w", err)
	}
	markerDigest, err := marker.Digest()
	if err != nil {
		return nil, fmt.Errorf("init: compute Format-G marker digest: %w", err)
	}

	receipt := gedition.GenesisReceipt{
		StoreID:                string(meta.StoreID),
		Incarnation:            meta.Incarnation,
		PublishedProfile:       gedition.EditionG,
		Preset:                 cfg.Preset,
		OntologyDigest:         env.DeclarationDigest,
		PredecessorR:           gedition.GenesisPredecessorEmpty,
		FormatGMarkerDigest:    markerDigest,
		RequestKey:             cfg.RequestKey,
		ConnectionInstructions: formatInitConnectionInstructions(cfg.Storage),
	}
	receipt.GenesisDigest, err = receipt.ComputeGenesisDigest()
	if err != nil {
		return nil, fmt.Errorf("init: compute genesis digest: %w", err)
	}
	receiptBytes, err := gedition.EncodeGenesisReceipt(receipt)
	if err != nil {
		return nil, fmt.Errorf("init: encode genesis receipt: %w", err)
	}

	if err := commitGenesisRecords(ctx, store, lease, meta, markerBytes, receiptBytes, envelopeBytes); err != nil {
		return nil, err
	}
	return &receipt, nil
}

func validateInitInputs(cfg InitConfig) error {
	hasPreset := strings.TrimSpace(cfg.Preset) != ""
	hasFile := strings.TrimSpace(cfg.OntologyFile) != ""
	if hasPreset && hasFile {
		return errors.New("init: --preset and --ontology-file are mutually exclusive")
	}
	if !hasPreset && !hasFile {
		return errors.New("init: one of --preset beads or --ontology-file PATH is required")
	}
	if hasPreset && cfg.Preset != "beads" {
		return fmt.Errorf("init: unsupported preset %q (supported presets: beads)", cfg.Preset)
	}
	if cfg.RequestKey != "" {
		if len(cfg.RequestKey) > 256 || strings.TrimSpace(cfg.RequestKey) != cfg.RequestKey || strings.IndexFunc(cfg.RequestKey, unicode.IsControl) >= 0 {
			return errors.New("init: invalid request/idempotency key")
		}
	}
	return nil
}

func loadAndCompileInitEnvelope(preset, ontologyFile string) ([]byte, *edition2.Envelope, error) {
	var envelopeBytes []byte
	if preset == "beads" {
		docBytes := ontology.BeadsPresetDocument()
		var compact bytes.Buffer
		if err := json.Compact(&compact, docBytes); err != nil {
			return nil, nil, fmt.Errorf("init: compact beads preset: %w", err)
		}
		envelopeBytes = append([]byte(`{"format":"plug.ontology/2","base":`), compact.Bytes()...)
		envelopeBytes = append(envelopeBytes, '}')
	} else {
		info, err := os.Stat(ontologyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("init: stat ontology file: %w", err)
		}
		if info.IsDir() {
			return nil, nil, fmt.Errorf("init: ontology path %q is a directory", ontologyFile)
		}
		if info.Size() > edition2.MaxEnvelopeBytes {
			return nil, nil, fmt.Errorf("init: ontology file exceeds maximum size of %d bytes", edition2.MaxEnvelopeBytes)
		}
		raw, err := os.ReadFile(ontologyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("init: read ontology file: %w", err)
		}
		if len(raw) > edition2.MaxEnvelopeBytes {
			return nil, nil, fmt.Errorf("init: ontology file exceeds maximum size of %d bytes", edition2.MaxEnvelopeBytes)
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(raw, &top); err != nil || top == nil {
			return nil, nil, fmt.Errorf("init: ontology file must be a valid JSON object")
		}
		if _, isEnvelope := top["base"]; isEnvelope {
			var compact bytes.Buffer
			if err := json.Compact(&compact, raw); err != nil {
				return nil, nil, fmt.Errorf("init: compact ontology envelope: %w", err)
			}
			envelopeBytes = compact.Bytes()
		} else {
			if _, err := edition2.CompileG(raw); err != nil {
				return nil, nil, fmt.Errorf("init: compile Format-G ontology document: %w", err)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, raw); err != nil {
				return nil, nil, fmt.Errorf("init: compact ontology document: %w", err)
			}
			envelopeBytes = append([]byte(`{"format":"plug.ontology/2","base":`), compact.Bytes()...)
			envelopeBytes = append(envelopeBytes, '}')
		}
	}

	env, err := edition2.CompileEnvelopeG(envelopeBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("init: compile Format-G ontology envelope: %w", err)
	}
	if _, problems := ontology.CompileEdition2G(env); len(problems) != 0 {
		return nil, nil, fmt.Errorf("init: validate Format-G snapshot: %s: %s", problems[0].Path, problems[0].Message)
	}
	return envelopeBytes, env, nil
}

func openInitStore(ctx context.Context, cfg InitConfig) (driver.Store, func() error, error) {
	storage := cfg.Storage
	if storage.Driver == "" {
		storage.Driver = "sqlite"
	}
	if cfg.StorageFactory != nil {
		return cfg.StorageFactory(ctx, storage)
	}
	opener := cfg.DriverOpener
	if opener == nil {
		opener = DefaultInitDriverOpener
	}
	dcfg := driver.Config{DSN: storage.DSN}
	if cfg.FormatGDriverOptions || FormatGDriverOptionsEnabled {
		dcfg.Options = FormatGOptions()
	}
	return opener(ctx, storage.Driver, dcfg)
}

func inspectInitTarget(ctx context.Context, store driver.Store, meta driver.Meta, cfg InitConfig, env *edition2.Envelope) (*gedition.GenesisReceipt, error) {
	at := meta.Head
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &at})
	if err != nil {
		return nil, fmt.Errorf("init: read target store snapshot: %w", err)
	}
	defer reader.Close()

	receipt, receiptFound, receiptErr := gedition.ReadGenesisReceipt(ctx, reader)
	marker, markerFound, markerErr := gedition.ReadMarker(ctx, reader)

	if receiptFound {
		if receiptErr != nil {
			return nil, fmt.Errorf("init: target store has corrupt genesis receipt: %w", receiptErr)
		}
		if markerErr != nil || !markerFound {
			return nil, errors.New("init: target store has genesis receipt without a valid Format-G marker")
		}
		if err := marker.ValidateGOnly(); err != nil {
			return nil, fmt.Errorf("init: target store is already sealed beyond Format-G: %w", err)
		}
		if cfg.RequestKey != "" && receipt.RequestKey != "" && receipt.RequestKey == cfg.RequestKey {
			markerDigest, dErr := marker.Digest()
			computed, gErr := receipt.ComputeGenesisDigest()
			if dErr != nil || gErr != nil ||
				receipt.StoreID != string(meta.StoreID) ||
				receipt.Incarnation != meta.Incarnation ||
				receipt.FormatGMarkerDigest != markerDigest ||
				receipt.GenesisDigest != computed ||
				receipt.OntologyDigest != env.DeclarationDigest ||
				receipt.Preset != cfg.Preset ||
				marker.CompilationDigest != env.CompilationDigest {
				return nil, errors.New("init: target store was already initialized with a different ontology or identity for this request key")
			}
			return receipt, nil
		}
		return nil, errors.New("init: target store is already initialized; supply the original --idempotency-key to read back the genesis receipt")
	}
	if receiptErr != nil {
		return nil, fmt.Errorf("init: inspect genesis receipt: %w", receiptErr)
	}
	if markerFound || markerErr != nil {
		return nil, errors.New("init: target store already carries a Format-G edition marker")
	}
	rEpoch, rErr := scopemigration.IdentityEpoch(ctx, store, reader)
	if rErr != nil {
		return nil, fmt.Errorf("init: target store carries an invalid R migration marker: %w", rErr)
	}
	if rEpoch != nil {
		return nil, errors.New("init: target store already carries an R migration marker; genesis requires an empty target")
	}
	if !meta.Head.IsZero() {
		return nil, fmt.Errorf("init: target store is already populated (head revision %s); genesis requires an empty target", meta.Head)
	}
	page, err := reader.Query(ctx, driver.Query{Limit: 1})
	if err != nil {
		return nil, fmt.Errorf("init: inspect target store records: %w", err)
	}
	if len(page.Items) > 0 {
		return nil, errors.New("init: target store is already populated; genesis requires an empty target")
	}
	return nil, nil
}

func commitGenesisRecords(ctx context.Context, store driver.Store, lease driver.ActiveLease, meta driver.Meta, markerBytes, receiptBytes, envelopeBytes []byte) error {
	markerRef := gedition.MarkerRef()
	receiptRef := gedition.GenesisReceiptRef()
	ontologyRef := model.RefByID(GenesisOntologySourceID, model.Natural64(0))

	records := []driver.Record{
		{Ref: markerRef, Kind: gedition.MarkerRecordKind, Body: markerBytes},
		{Ref: receiptRef, Kind: gedition.MarkerRecordKind, Body: receiptBytes},
		{Ref: ontologyRef, Kind: "ontology", Body: envelopeBytes},
	}

	reqByID := make(map[string]driver.LockRequest, len(records)+1)
	for _, rec := range records {
		refCopy := rec.Ref
		key := driver.LockKey{Kind: driver.LockRecord, Ref: &refCopy}
		encoded, err := driver.EncodeLockKey(key)
		if err != nil {
			return fmt.Errorf("init: encode lock key: %w", err)
		}
		reqByID[encoded] = driver.LockRequest{Key: key, Mode: driver.LockUpdate}
	}
	ontSentinelEncoded, err := driver.EncodeLockKey(driver.OntologySentinelLock)
	if err != nil {
		return fmt.Errorf("init: encode ontology sentinel lock: %w", err)
	}
	reqByID[ontSentinelEncoded] = driver.LockRequest{Key: driver.OntologySentinelLock, Mode: driver.LockUpdate}

	sortedIDs := make([]string, 0, len(reqByID))
	for id := range reqByID {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)
	locks := make([]driver.LockRequest, 0, len(sortedIDs))
	lockKeys := make([]driver.LockKey, 0, len(sortedIDs))
	for _, id := range sortedIDs {
		locks = append(locks, reqByID[id])
		lockKeys = append(lockKeys, reqByID[id].Key)
	}

	tx, err := store.Write(ctx, lease)
	if err != nil {
		return fmt.Errorf("init: begin genesis transaction: %w", err)
	}
	defer tx.Close()

	states, err := tx.Lock(ctx, locks)
	if err != nil {
		return fmt.Errorf("init: acquire genesis locks: %w", err)
	}
	for _, st := range states {
		if st.Key.Kind == driver.LockRecord && st.Present {
			return errors.New("init: target store was populated concurrently before genesis commit")
		}
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return fmt.Errorf("init: read genesis head: %w", err)
	}
	if !head.IsZero() {
		return fmt.Errorf("init: target store advanced to head %s before genesis commit", head)
	}

	changes := make([]model.ChangeRecord, 0, len(records))
	for _, rec := range records {
		if err := tx.Put(ctx, rec); err != nil {
			return fmt.Errorf("init: stage %s: %w", rec.Ref.ID, err)
		}
		changes = append(changes, model.ChangeRecord{
			Ref:          rec.Ref,
			Op:           model.OpCreate,
			FromRevision: model.Natural64(0),
		})
	}
	if err := tx.BumpSentinels(ctx, []driver.Sentinel{driver.SentinelOntology}); err != nil {
		return fmt.Errorf("init: bump ontology sentinel: %w", err)
	}
	header := driver.ChangesetHeader{
		Incarnation: meta.Incarnation,
		Kind:        model.ChangesetMigration,
		Principal:   model.PrincipalRef{Kind: "system", ID: "plug-init"},
		Time:        time.Now().UTC(),
		LockKeys:    lockKeys,
		Changes:     changes,
	}
	if _, err := tx.Commit(ctx, header); err != nil {
		return fmt.Errorf("init: commit genesis records: %w", err)
	}
	return nil
}

func formatInitConnectionInstructions(storage StorageConfig) string {
	switch strings.ToLower(strings.TrimSpace(storage.Driver)) {
	case "postgres", "postgresql":
		return "Start `plug server` with a .plug/config.yaml pointing to this PostgreSQL store (credentials omitted), then connect clients with `plug --server <URL> ...`."
	case "memory":
		return "Memory storage is disposable; use --db PATH or --dsn DSN for a durable Format-G store served by `plug server` and accessed with `plug --server <URL> ...`."
	default:
		path := storage.DSN
		if path == "" {
			path = defaultSQLiteDB
		}
		return fmt.Sprintf("Configure .plug/config.yaml with driver: sqlite and dsn: %s, start `plug server`, and connect clients with `plug --server <URL> ...` (direct local CLI access is refused on Format-G stores).", path)
	}
}

func isInitCommand(args []string) bool {
	return len(args) > 0 && args[0] == "init"
}

type initCLIOptions struct {
	preset       string
	ontologyFile string
	requestKey   string
	dbPath       string
	dsn          string
	driver       string
	memory       bool
	jsonOutput   bool
}

func parseInitCLIOptions(globals Options, args []string) (initCLIOptions, error) {
	if globals.serverSet {
		return initCLIOptions{}, errors.New("init: offline genesis does not accept --server")
	}
	if globals.projectSet || globals.scopeSet {
		return initCLIOptions{}, errors.New("init: --project and --scope are not accepted by offline genesis")
	}
	out := initCLIOptions{
		memory:     globals.Memory,
		jsonOutput: globals.JSON,
	}
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var idempotencyKey, requestKey string
	fs.StringVar(&out.preset, "preset", "", "built-in Format-G preset (beads)")
	fs.StringVar(&out.ontologyFile, "ontology-file", "", "path to Format-G plug.ontology/2 JSON document or envelope")
	fs.StringVar(&idempotencyKey, "idempotency-key", "", "optional request key for idempotent genesis receipt readback")
	fs.StringVar(&requestKey, "request-key", "", "alias for --idempotency-key")
	fs.StringVar(&out.dbPath, "db", "", "SQLite database file path")
	fs.StringVar(&out.dsn, "dsn", "", "database DSN (PostgreSQL by default unless --driver sqlite)")
	fs.StringVar(&out.driver, "driver", "", "storage driver (sqlite, postgres, memory)")
	fs.BoolVar(&out.memory, "memory", out.memory, "disposable in-memory target (for tests)")
	fs.BoolVar(&out.jsonOutput, "json", out.jsonOutput, "output genesis receipt as JSON")
	ordered, err := interspersed(fs, args)
	if err != nil {
		if strings.Contains(err.Error(), "unknown option -h") || strings.Contains(err.Error(), "unknown option --help") {
			return initCLIOptions{}, ErrHelp
		}
		return initCLIOptions{}, fmt.Errorf("init: %w", err)
	}
	if err := fs.Parse(ordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return initCLIOptions{}, ErrHelp
		}
		return initCLIOptions{}, fmt.Errorf("init: %w", err)
	}
	if fs.NArg() != 0 {
		return initCLIOptions{}, errors.New("init takes no positional arguments")
	}
	seen := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { seen[f.Name] = true })
	if seen["idempotency-key"] && seen["request-key"] {
		return initCLIOptions{}, errors.New("init: --idempotency-key and --request-key cannot both be specified")
	}
	if seen["idempotency-key"] {
		if strings.TrimSpace(idempotencyKey) == "" {
			return initCLIOptions{}, errors.New("init: --idempotency-key must not be empty")
		}
		out.requestKey = idempotencyKey
	} else if seen["request-key"] {
		if strings.TrimSpace(requestKey) == "" {
			return initCLIOptions{}, errors.New("init: --request-key must not be empty")
		}
		out.requestKey = requestKey
	}
	if out.dbPath != "" && out.dsn != "" {
		return initCLIOptions{}, errors.New("init: --db and --dsn are mutually exclusive")
	}
	if out.memory && (out.dbPath != "" || out.dsn != "") {
		return initCLIOptions{}, errors.New("init: --memory conflicts with --db and --dsn")
	}
	if out.driver != "" {
		normalized := strings.ToLower(strings.TrimSpace(out.driver))
		switch normalized {
		case "sqlite", "postgres", "postgresql", "memory":
			if normalized == "postgresql" {
				normalized = "postgres"
			}
			out.driver = normalized
		default:
			return initCLIOptions{}, fmt.Errorf("init: unsupported --driver %q", out.driver)
		}
		if out.memory && out.driver != "memory" {
			return initCLIOptions{}, errors.New("init: --memory conflicts with --driver " + out.driver)
		}
		if out.dbPath != "" && out.driver != "sqlite" {
			return initCLIOptions{}, errors.New("init: --db requires --driver sqlite")
		}
	}
	return out, nil
}

func resolveInitStorage(opts initCLIOptions) (StorageConfig, error) {
	if opts.memory || opts.driver == "memory" {
		return StorageConfig{Driver: "memory"}, nil
	}
	if opts.dbPath != "" {
		return StorageConfig{Driver: "sqlite", DSN: opts.dbPath}, nil
	}
	if opts.dsn != "" {
		drv := opts.driver
		if drv == "" {
			drv = "postgres"
		}
		return StorageConfig{Driver: drv, DSN: opts.dsn}, nil
	}
	root, err := os.Getwd()
	if err != nil {
		return StorageConfig{}, fmt.Errorf("init: determine workspace directory: %w", err)
	}
	configPath := filepath.Join(root, localConfigPath)
	if _, statErr := os.Stat(configPath); statErr == nil {
		if serverCfg, err := composition.LoadConfigFile(configPath); err == nil {
			storage := StorageConfig{Driver: serverCfg.Driver, DSN: serverCfg.DSN}
			if storage.Driver == "sqlite" && storage.DSN != "" && !filepath.IsAbs(storage.DSN) {
				storage.DSN = filepath.Join(root, filepath.Clean(storage.DSN))
			}
			return storage, nil
		}
		clientCfg, err := resolveFileConfig()
		if err != nil {
			return StorageConfig{}, err
		}
		if clientCfg.serverSet {
			return StorageConfig{}, errors.New("init: .plug/config.yaml selects a remote server; pass --db PATH or --dsn DSN for offline genesis")
		}
		return clientCfg.storage, nil
	}
	return StorageConfig{Driver: "sqlite", DSN: filepath.Join(root, defaultSQLiteDB)}, nil
}

func executeInit(ctx context.Context, globals Options, initArgs []string, out, errOut io.Writer, factory StorageFactory) int {
	opts, err := parseInitCLIOptions(globals, initArgs)
	if errors.Is(err, ErrHelp) {
		fmt.Fprint(out, InitUsage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	storage, err := resolveInitStorage(opts)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	initCfg := InitConfig{
		Preset:         opts.preset,
		OntologyFile:   opts.ontologyFile,
		RequestKey:     opts.requestKey,
		Storage:        storage,
		StorageFactory: factory,
	}
	if opts.memory && initCfg.StorageFactory == nil {
		initCfg.StorageFactory = MemoryFactory
	}
	receipt, err := Init(ctx, initCfg)
	if err != nil {
		fmt.Fprintln(errOut, redactServerError(err, storage.DSN))
		return 1
	}
	if opts.jsonOutput {
		raw, err := gedition.EncodeGenesisReceipt(*receipt)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		fmt.Fprintln(out, string(raw))
		return 0
	}
	fmt.Fprintf(out, "storeId: %s\n", receipt.StoreID)
	fmt.Fprintf(out, "genesisDigest: %s\n", receipt.GenesisDigest)
	fmt.Fprintf(out, "publishedProfile: %s\n", receipt.PublishedProfile)
	if receipt.Preset != "" {
		fmt.Fprintf(out, "preset: %s\n", receipt.Preset)
	}
	fmt.Fprintf(out, "ontologyDigest: %s\n", receipt.OntologyDigest)
	fmt.Fprintf(out, "predecessorR: %s\n", receipt.PredecessorR)
	fmt.Fprintf(out, "connectionInstructions: %s\n", receipt.ConnectionInstructions)
	return 0
}

const InitUsage = `Usage: plug init (--preset beads | --ontology-file PATH) [--db PATH | --dsn DSN | --memory] [--idempotency-key KEY] [--json]

Offline Format-G genesis initialization on an empty target store.
--preset and --ontology-file are mutually exclusive. Repeat with the original
--idempotency-key and matching ontology to read back the stored genesis receipt.
`
