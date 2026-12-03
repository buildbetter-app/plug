package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

func TestInitPresetBeadsAndIdempotentReadback(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "beads-g.db")

	var out, errOut bytes.Buffer
	code := Execute(ctx, []string{"init", "--preset", "beads", "--db", dbPath, "--idempotency-key", "init-beads-01", "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("plug init failed: code=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	first, err := gedition.DecodeGenesisReceipt(bytes.TrimSpace(out.Bytes()))
	if err != nil {
		t.Fatalf("decode genesis receipt: %v (%s)", err, out.String())
	}
	if first.PublishedProfile != gedition.EditionG || first.Preset != "beads" || first.PredecessorR != gedition.GenesisPredecessorEmpty || first.RequestKey != "init-beads-01" || first.StoreID == "" || first.ConnectionInstructions == "" {
		t.Fatalf("unexpected genesis receipt: %+v", first)
	}

	// Verify durable records committed to SQLite.
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	headAfterFirst := meta.Head
	if headAfterFirst.String() != "1" {
		t.Fatalf("expected single atomic genesis commit (head=1), got head=%s", headAfterFirst)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	marker, found, err := gedition.ReadMarkerGOnly(ctx, reader)
	if err != nil || !found || !marker.Genesis || marker.SourceEdition != gedition.SourceEditionG || marker.IdentitySealed {
		t.Fatalf("stored Format-G marker invalid: marker=%+v found=%v err=%v", marker, found, err)
	}
	storedReceipt, rFound, err := gedition.ReadGenesisReceipt(ctx, reader)
	if err != nil || !rFound || storedReceipt.GenesisDigest != first.GenesisDigest {
		t.Fatalf("stored genesis receipt mismatch: got=%+v found=%v err=%v", storedReceipt, rFound, err)
	}
	ontRows, err := reader.Get(ctx, []model.Ref{model.RefByID(GenesisOntologySourceID, model.Natural64(0))})
	if err != nil || len(ontRows) != 1 || ontRows[0].Kind != "ontology" {
		t.Fatalf("stored ontology source missing: rows=%+v err=%v", ontRows, err)
	}
	if _, err := edition2.CompileEnvelopeG(ontRows[0].Body); err != nil {
		t.Fatalf("stored ontology source failed Format-G compile: %v", err)
	}
	_ = reader.Close()
	_ = store.Close()

	// Repeat with the EXACT same request key and preset: returns identical receipt with ZERO writes.
	out.Reset()
	errOut.Reset()
	code = Execute(ctx, []string{"--json", "init", "--preset", "beads", "--db", dbPath, "--request-key", "init-beads-01"}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("idempotent repeat failed: code=%d stderr=%s", code, errOut.String())
	}
	repeat, err := gedition.DecodeGenesisReceipt(bytes.TrimSpace(out.Bytes()))
	if err != nil || repeat.GenesisDigest != first.GenesisDigest || repeat.StoreID != first.StoreID || repeat.OntologyDigest != first.OntologyDigest {
		t.Fatalf("idempotent repeat mismatch: got=%+v want=%+v err=%v", repeat, first, err)
	}
	store2, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	meta2, err := store2.Meta(ctx)
	_ = store2.Close()
	if err != nil || meta2.Head != headAfterFirst {
		t.Fatalf("idempotent repeat mutated store: before=%s after=%s err=%v", headAfterFirst, meta2.Head, err)
	}

	// Repeat without request key or with a different request key MUST refuse.
	for _, args := range [][]string{
		{"init", "--preset", "beads", "--db", dbPath},
		{"init", "--preset", "beads", "--db", dbPath, "--idempotency-key", "different-key"},
	} {
		out.Reset()
		errOut.Reset()
		if code := Execute(ctx, args, strings.NewReader(""), &out, &errOut); code == 0 {
			t.Fatalf("expected refusal for %v, got stdout=%s", args, out.String())
		}
	}

	// Repeat with same request key but DIFFERENT ontology MUST refuse.
	otherFile := filepath.Join(t.TempDir(), "other.json")
	if err := os.WriteFile(otherFile, []byte(`{
	  "format": "plug.ontology/2",
	  "statuses": {"draft": {"name": "Draft"}, "published": {"name": "Published"}},
	  "workflows": {"brief": {"statuses": ["draft", "published"], "initial": "draft"}},
	  "types": {"brief": {"name": "Brief", "workflow": "brief"}}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := Execute(ctx, []string{"init", "--ontology-file", otherFile, "--db", dbPath, "--idempotency-key", "init-beads-01"}, strings.NewReader(""), &out, &errOut); code == 0 {
		t.Fatalf("expected conflict refusal when ontology differs for same request key, got stdout=%s", out.String())
	}

	// Verify composition.Open starts cleanly on this initialized Format-G SQLite store!
	rt, err := composition.Open(ctx, composition.Config{
		Driver:         "sqlite",
		DSN:            dbPath,
		OntologyPreset: "beads",
	})
	if err != nil {
		t.Fatalf("composition.Open failed on plug init store: %v", err)
	}
	defer rt.Close(context.Background())
	if rt.Edition().Edition != gedition.EditionG || !rt.Edition2Mode("") {
		t.Fatalf("composition did not enter Format-G Edition-2 mode: edition=%+v", rt.Edition())
	}
}

func TestInitOntologyFileValidationAndFlagMutualExclusion(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Valid single Edition-2 G document.
	singleDoc := filepath.Join(tmp, "brief.json")
	if err := os.WriteFile(singleDoc, []byte(`{
	  "format": "plug.ontology/2",
	  "statuses": {"draft": {"name": "Draft"}, "published": {"name": "Published"}},
	  "workflows": {
	    "brief": {
	      "statuses": ["draft", "published"],
	      "initial": "draft",
	      "actions": {"publish": {"from": ["draft"], "targets": ["published"], "default": "published"}}
	    }
	  },
	  "types": {"brief": {"name": "Brief", "workflow": "brief"}}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	singleDB := filepath.Join(tmp, "single.db")
	var out, errOut bytes.Buffer
	if code := Execute(ctx, []string{"init", "--ontology-file", singleDoc, "--db", singleDB}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("single doc init failed: code=%d stderr=%s", code, errOut.String())
	}
	for _, want := range []string{"storeId:", "genesisDigest:", "publishedProfile: G", "ontologyDigest:", "connectionInstructions:"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("plain-text init output missing %q: %s", want, out.String())
		}
	}

	// Valid Edition-2 G envelope with overlay.
	envDoc := filepath.Join(tmp, "envelope.json")
	if err := os.WriteFile(envDoc, []byte(`{
	  "format": "plug.ontology/2",
	  "base": {
	    "format": "plug.ontology/2",
	    "statuses": {"open": {"name": "Open"}, "closed": {"name": "Closed"}},
	    "workflows": {"doc": {"statuses": ["open", "closed"], "initial": "open"}},
	    "types": {"doc": {"name": "Doc", "workflow": "doc"}}
	  },
	  "overlays": {
	    "project/0000000001": {
	      "statuses": {"review": {"name": "Review"}}
	    }
	  }
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	envDB := filepath.Join(tmp, "envelope.db")
	out.Reset()
	errOut.Reset()
	if code := Execute(ctx, []string{"init", "--ontology-file", envDoc, "--db", envDB, "--json"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("envelope init failed: code=%d stderr=%s", code, errOut.String())
	}

	// Profile I authority members MUST be strictly rejected BEFORE creating any DB file!
	profileIDoc := filepath.Join(tmp, "profile-i.json")
	if err := os.WriteFile(profileIDoc, []byte(`{
	  "format": "plug.ontology/2",
	  "statuses": {"open": {"name": "Open"}},
	  "workflows": {"w": {"statuses": ["open"], "initial": "open"}},
	  "types": {"t": {"name": "T", "workflow": "w"}},
	  "attestation_policies": {}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	neverCreatedDB := filepath.Join(tmp, "never-created.db")
	out.Reset()
	errOut.Reset()
	if code := Execute(ctx, []string{"init", "--ontology-file", profileIDoc, "--db", neverCreatedDB}, strings.NewReader(""), &out, &errOut); code == 0 {
		t.Fatal("init accepted Profile I attestation_policies document")
	}
	if _, err := os.Stat(neverCreatedDB); !os.IsNotExist(err) {
		t.Fatalf("rejected Profile I init created database file: %v", err)
	}

	// Mutually exclusive / invalid flags.
	badInvocations := [][]string{
		{"init"},
		{"init", "--preset", "beads", "--ontology-file", singleDoc, "--memory"},
		{"init", "--preset", "unknown", "--memory"},
		{"--server", "http://127.0.0.1:8080", "init", "--preset", "beads"},
		{"--project", "foo", "init", "--preset", "beads", "--memory"},
		{"--scope", "project/p1", "init", "--preset", "beads", "--memory"},
		{"init", "--preset", "beads", "--db", "a.db", "--dsn", "postgres://x"},
		{"init", "--preset", "beads", "--memory", "--db", "a.db"},
		{"init", "--preset", "beads", "--memory", "--idempotency-key", "k1", "--request-key", "k1"},
		{"init", "--preset", "beads", "--memory", "extra-positional"},
	}
	for _, args := range badInvocations {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			var o, e bytes.Buffer
			if code := Execute(ctx, args, strings.NewReader(""), &o, &e); code == 0 {
				t.Fatalf("expected failure for %v, got stdout=%s", args, o.String())
			}
		})
	}
}

func TestInitRefusesPopulatedStore(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "populate", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{
		{Ref: model.RefByID("existing-1", model.Natural64(0)), Kind: "bead", Op: model.OpCreate, Body: []byte(`{"id":"existing-1","project":"local","type":"issue","fields":{"status":"todo","title":"populated"}}`)},
	}); err != nil {
		t.Fatal(err)
	}
	_ = lease.Release(ctx)

	_, err = Init(ctx, InitConfig{
		Preset:  "beads",
		Storage: StorageConfig{Driver: "memory"},
		StorageFactory: func(context.Context, StorageConfig) (driver.Store, func() error, error) {
			return store, func() error { return nil }, nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "populated") {
		t.Fatalf("expected populated refusal, got %v", err)
	}
	meta, err := store.Meta(ctx)
	if err != nil || meta.Head.String() != "1" {
		t.Fatalf("populated refusal mutated store: meta=%+v err=%v", meta, err)
	}
}

func TestInitFormatGDriverOptionsSeam(t *testing.T) {
	ctx := context.Background()
	var gotDriver string
	var gotCfg driver.Config
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })

	receipt, err := Init(ctx, InitConfig{
		Preset:               "beads",
		RequestKey:           "seam-key",
		Storage:              StorageConfig{Driver: "sqlite", DSN: "/tmp/seam.db"},
		FormatGDriverOptions: true,
		DriverOpener: func(_ context.Context, driverName string, cfg driver.Config) (driver.Store, func() error, error) {
			gotDriver = driverName
			gotCfg = cfg
			return store, func() error { return nil }, nil
		},
	})
	if err != nil {
		t.Fatalf("Init with FormatGDriverOptions failed: %v", err)
	}
	if gotDriver != "sqlite" || gotCfg.DSN != "/tmp/seam.db" || gotCfg.Options[gedition.OptionFormatEdition] != gedition.EditionG {
		t.Fatalf("driver opener did not receive Format-G options: driver=%q cfg=%+v", gotDriver, gotCfg)
	}
	if receipt.PublishedProfile != gedition.EditionG || receipt.Preset != "beads" {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
}

type leaseCountingStore struct {
	driver.Store
	leases atomic.Int32
}

func (s *leaseCountingStore) Lease(ctx context.Context, holder string, ttl time.Duration) (driver.ActiveLease, error) {
	s.leases.Add(1)
	return s.Store.Lease(ctx, holder, ttl)
}

type raceMarkOnLeaseStore struct {
	driver.Store
	leases atomic.Int32
	marked atomic.Bool
}

func (s *raceMarkOnLeaseStore) Lease(ctx context.Context, holder string, ttl time.Duration) (driver.ActiveLease, error) {
	s.leases.Add(1)
	lease, err := s.Store.Lease(ctx, holder, ttl)
	if err != nil {
		return nil, err
	}
	// Simulate another writer installing a Format-G marker between preflight
	// and lease acquisition (right before under-lease recheck runs).
	if s.marked.CompareAndSwap(false, true) {
		meta, err := s.Store.Meta(ctx)
		if err != nil {
			_ = lease.Release(ctx)
			return nil, err
		}
		var compact bytes.Buffer
		_ = json.Compact(&compact, ontology.BeadsPresetDocument())
		envJSON := append([]byte(`{"format":"plug.ontology/2","base":`), compact.Bytes()...)
		envJSON = append(envJSON, '}')
		env, err := edition2.CompileEnvelopeG(envJSON)
		if err != nil {
			_ = lease.Release(ctx)
			return nil, err
		}
		marker := gedition.Marker{
			StoreID:           string(meta.StoreID),
			Incarnation:       meta.Incarnation,
			Edition:           gedition.EditionG,
			SourceEdition:     gedition.SourceEditionG,
			Genesis:           true,
			EnvelopeDigest:    env.DeclarationDigest,
			CompilationDigest: env.CompilationDigest,
			EnvelopeJSON:      json.RawMessage(envJSON),
			SourcePhysicalGen: 0,
			TargetPhysicalGen: 1,
			IdentitySealed:    false,
		}
		body, err := gedition.EncodeMarker(marker)
		if err != nil {
			_ = lease.Release(ctx)
			return nil, err
		}
		if _, err := conformance.Seed(ctx, s.Store, lease, driver.ChangesetHeader{
			Kind:      model.ChangesetMigration,
			Principal: model.PrincipalRef{Kind: "system", ID: "race-marker"},
		}, []conformance.FixtureChange{
			{Ref: gedition.MarkerRef(), Kind: gedition.MarkerRecordKind, Op: model.OpCreate, Body: body},
		}); err != nil {
			_ = lease.Release(ctx)
			return nil, err
		}
	}
	return lease, nil
}

func TestOpenLocalPreflightRefusesFormatGBeforeAcquiringLease(t *testing.T) {
	ctx := context.Background()
	mem := memory.New()
	t.Cleanup(func() { _ = mem.Close() })
	if _, err := Init(ctx, InitConfig{
		Preset:  "beads",
		Storage: StorageConfig{Driver: "memory"},
		StorageFactory: func(context.Context, StorageConfig) (driver.Store, func() error, error) {
			return mem, func() error { return nil }, nil
		},
	}); err != nil {
		t.Fatal(err)
	}

	counted := &leaseCountingStore{Store: mem}
	local, err := OpenLocal(ctx, LocalConfig{
		Project: "local",
		Storage: StorageConfig{Driver: "memory"},
		Factory: func(context.Context, StorageConfig) (driver.Store, func() error, error) {
			return counted, func() error { return nil }, nil
		},
	})
	if local != nil {
		_ = local.Close()
	}
	var domainErr *model.Error
	if !errors.As(err, &domainErr) || domainErr.Data.Code != model.CodeUnsupported || !strings.Contains(domainErr.Message, "--server") {
		t.Fatalf("OpenLocal on Format-G store got err=%v, want unsupported --server refusal", err)
	}
	if got := counted.leases.Load(); got != 0 {
		t.Fatalf("OpenLocal acquired %d writer lease(s) before refusing Format-G store; preflight must happen before lease", got)
	}
}

func TestOpenLocalPreflightRefusesRMarkerBeforeAcquiringLease(t *testing.T) {
	ctx := context.Background()
	mem := memory.New()
	t.Cleanup(func() { _ = mem.Close() })
	seedLease, err := mem.Lease(ctx, "seed-r-marker", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, mem, seedLease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
		Ref:  model.RefByID(model.ScopeMigrationMarkerID, model.Natural64(0)),
		Kind: "migration",
		Op:   model.OpCreate,
		Body: []byte(`{}`),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := seedLease.Release(ctx); err != nil {
		t.Fatal(err)
	}

	counted := &leaseCountingStore{Store: mem}
	local, err := OpenLocal(ctx, LocalConfig{
		Project: "local",
		Storage: StorageConfig{Driver: "memory"},
		Factory: func(context.Context, StorageConfig) (driver.Store, func() error, error) {
			return counted, func() error { return nil }, nil
		},
	})
	if local != nil {
		_ = local.Close()
	}
	if err == nil {
		t.Fatal("OpenLocal unexpectedly opened R-marked store")
	}
	if got := counted.leases.Load(); got != 0 {
		t.Fatalf("OpenLocal acquired %d writer lease(s) before refusing R-marked store; preflight must happen before lease", got)
	}
}

func TestOpenLocalUnderLeaseRecheckRefusesConcurrentMarkWithZeroDispatch(t *testing.T) {
	ctx := context.Background()
	mem := memory.New()
	t.Cleanup(func() { _ = mem.Close() })

	raced := &raceMarkOnLeaseStore{Store: mem}
	local, err := OpenLocal(ctx, LocalConfig{
		Project: "local",
		Storage: StorageConfig{Driver: "memory"},
		Factory: func(context.Context, StorageConfig) (driver.Store, func() error, error) {
			return raced, func() error { return nil }, nil
		},
	})
	if local != nil {
		_ = local.Close()
	}
	var domainErr *model.Error
	if !errors.As(err, &domainErr) || domainErr.Data.Code != model.CodeUnsupported {
		t.Fatalf("under-lease recheck got err=%v, want unsupported refusal", err)
	}
	if raced.leases.Load() != 1 {
		t.Fatalf("expected 1 lease attempt in race test, got %d", raced.leases.Load())
	}
	// Verify the lease was released cleanly on refusal.
	verifyLease, err := mem.Lease(ctx, "post-race-check", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("refused OpenLocal leaked writer lease: %v", err)
	}
	_ = verifyLease.Release(ctx)
}

func TestOrdinaryLocalCommandAgainstMissingStoreStaysUnmarked(t *testing.T) {
	t.Setenv("PLUG_SERVER", "")
	dir := t.TempDir()
	t.Chdir(dir)
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"create", "--title", "plain local"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("local create against missing db failed: code=%d stderr=%s", code, errOut.String())
	}
	// A subsequent local read MUST still succeed (never silently marked).
	out.Reset()
	errOut.Reset()
	if code := Execute(context.Background(), []string{"ready"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("local ready after create failed: code=%d stderr=%s", code, errOut.String())
	}
	// Confirm zero Format-G marker was written.
	store, err := (sqlite.Driver{}).Open(context.Background(), driver.Config{DSN: filepath.Join(dir, defaultSQLiteDB)})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	meta, err := store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(context.Background(), driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, found, err := gedition.ReadMarker(context.Background(), reader); err != nil || found {
		t.Fatalf("ordinary local command unexpectedly created Format-G marker: found=%v err=%v", found, err)
	}
}
