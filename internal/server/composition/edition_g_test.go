package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

func seedFormatGStore(t *testing.T, docBytes []byte, preset string, mutateMarker func(*gedition.Marker)) *memory.Store {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	lease, err := store.Lease(ctx, "seed-format-g", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, docBytes); err != nil {
		t.Fatal(err)
	}
	envelopeJSON := append([]byte(`{"format":"plug.ontology/2","base":`), compact.Bytes()...)
	envelopeJSON = append(envelopeJSON, '}')
	env, err := edition2.CompileEnvelopeG(envelopeJSON)
	if err != nil {
		t.Fatalf("CompileEnvelopeG: %v", err)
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
		EnvelopeJSON:         json.RawMessage(envelopeJSON),
		SourcePhysicalGen:    0,
		TargetPhysicalGen:    1,
		IdentitySealed:       false,
	}
	if mutateMarker != nil {
		mutateMarker(&marker)
	}
	markerBytes, err := json.Marshal(marker)
	if err != nil {
		t.Fatal(err)
	}
	changes := []conformance.FixtureChange{
		{Ref: gedition.MarkerRef(), Kind: gedition.MarkerRecordKind, Op: model.OpCreate, Body: markerBytes},
		{Ref: model.RefByID("ontology/format-g", model.Natural64(0)), Kind: "ontology", Op: model.OpCreate, Body: envelopeJSON},
	}
	if marker.Validate() == nil {
		md, err := marker.Digest()
		if err != nil {
			t.Fatal(err)
		}
		receipt := gedition.GenesisReceipt{
			StoreID:             marker.StoreID,
			Incarnation:         marker.Incarnation,
			PublishedProfile:    gedition.EditionG,
			Preset:              preset,
			OntologyDigest:      marker.EnvelopeDigest,
			PredecessorR:        gedition.GenesisPredecessorEmpty,
			FormatGMarkerDigest: md,
		}
		receipt.GenesisDigest, err = receipt.ComputeGenesisDigest()
		if err != nil {
			t.Fatal(err)
		}
		receiptBytes, err := gedition.EncodeGenesisReceipt(receipt)
		if err != nil {
			t.Fatal(err)
		}
		changes = append(changes, conformance.FixtureChange{
			Ref:  gedition.GenesisReceiptRef(),
			Kind: gedition.MarkerRecordKind,
			Op:   model.OpCreate,
			Body: receiptBytes,
		})
	}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{
		Kind:      model.ChangesetMigration,
		Principal: model.PrincipalRef{Kind: "system", ID: "seed-format-g"},
		Time:      time.Date(2026, 12, 3, 21, 0, 0, 0, time.UTC),
	}, changes); err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestParseConfigOntologyPresetStrictValidation(t *testing.T) {
	for _, valid := range []string{
		"ontology.preset: beads\n",
		"ontology:\n  preset: beads\n",
	} {
		cfg, err := ParseConfig([]byte(valid))
		if err != nil || cfg.OntologyPreset != "beads" || cfg.Ontology != nil {
			t.Fatalf("ParseConfig(%q) = (%+v, %v)", valid, cfg, err)
		}
	}

	for _, tc := range []struct {
		name string
		data string
		want string
	}{
		{"unknown preset", "ontology.preset: custom-unknown\n", "unsupported ontology.preset"},
		{"empty preset", "ontology.preset: ''\n", "unsupported ontology.preset"},
		{"bool preset", "ontology.preset: true\n", "must be a string"},
		{"duplicate flat and nested preset", "ontology.preset: beads\nontology:\n  preset: beads\n", "duplicate config key"},
		{"conflicting preset and source", "ontology:\n  preset: beads\n  source: ontology/custom\n", "mutually exclusive"},
		{"conflicting flat preset and source", "ontology.preset: beads\nontology.source: ontology/custom\n", "mutually exclusive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.data))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ParseConfig(%s) err=%v, want substring %q", tc.name, err, tc.want)
			}
			if strings.Contains(err.Error(), "custom-unknown") {
				t.Fatalf("config value leaked into error: %v", err)
			}
		})
	}
}

func TestOpenRefusesUninitializedOrExistingStoreWithOntologyPreset(t *testing.T) {
	ctx := context.Background()

	// Uninitialized empty SQLite store directs operator to `plug init --preset beads` without mutating store.
	emptyPath := filepath.Join(t.TempDir(), "empty.db")
	_, err := Open(ctx, Config{
		Driver:         "sqlite",
		DSN:            emptyPath,
		OntologyPreset: "beads",
	})
	if err == nil || !strings.Contains(err.Error(), "plug init --preset beads") {
		t.Fatalf("empty store with preset err=%v, want instruction for plug init --preset beads", err)
	}
	reopenedEmpty, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: emptyPath})
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedEmpty.Close()
	meta, err := reopenedEmpty.Meta(ctx)
	if err != nil || !meta.Head.IsZero() {
		t.Fatalf("refused startup mutated empty store: meta=%+v err=%v", meta, err)
	}

	// Existing populated pre-G SQLite store is never silently auto-mutated.
	popPath := filepath.Join(t.TempDir(), "populated.db")
	populated, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: popPath})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := populated.Lease(ctx, "seed-pre-g", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, populated, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{
		{Ref: model.RefByID("item-1", model.Natural64(0)), Kind: "bead", Op: model.OpCreate, Body: []byte(`{"id":"item-1","project":"default","type":"issue","fields":{"status":"todo","title":"existing"}}`)},
	}); err != nil {
		t.Fatal(err)
	}
	beforeMeta, err := populated.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = lease.Release(ctx)
	_ = populated.Close()

	_, err = Open(ctx, Config{
		Driver:         "sqlite",
		DSN:            popPath,
		OntologyPreset: "beads",
	})
	if err == nil || !strings.Contains(err.Error(), "plug init --preset beads") {
		t.Fatalf("populated store with preset err=%v, want refusal", err)
	}
	reopenedPop, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: popPath})
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedPop.Close()
	afterMeta, err := reopenedPop.Meta(ctx)
	if err != nil || afterMeta.Head != beforeMeta.Head {
		t.Fatalf("refused startup mutated populated store: before=%s after=%s err=%v", beforeMeta.Head, afterMeta.Head, err)
	}
}

func TestOpenFormatGWithoutICapabilityGatingAndMetadata(t *testing.T) {
	ctx := context.Background()
	store := seedFormatGStore(t, ontology.BeadsPresetDocument(), "beads", nil)
	var observedOpts map[string]any
	rt, err := Open(ctx, Config{
		Driver:         "memory",
		OntologyPreset: "beads",
		DriverOptions:  FormatGOptions(),
		StoreFactory: func(_ context.Context, _ string, cfg driver.Config) (driver.Store, error) {
			observedOpts = cfg.Options
			return store, nil
		},
	})
	if err != nil {
		t.Fatalf("Open Format-G beads store failed: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	if observedOpts[gedition.OptionFormatEdition] != gedition.EditionG {
		t.Fatalf("DriverOptions did not propagate format_edition=G: %+v", observedOpts)
	}
	ed := rt.Edition()
	if ed.Edition != gedition.EditionG || ed.Profile != gedition.EditionG || !ed.Genesis || ed.SourceEdition != gedition.SourceEditionG || ed.IdentitySealed {
		t.Fatalf("unexpected edition info: %+v", ed)
	}
	if !rt.Edition2Mode("") {
		t.Fatal("Format-G runtime ontology is not in Edition2Mode")
	}

	// Verify server.hello reports Format-G edition/profile metadata.
	helloResp := rt.RPC.Dispatch(ctx, []byte(`{"jsonrpc":"2.0","id":"h","method":"server.hello","params":{}}`))
	var helloOut struct {
		Result struct {
			ServerVersion string `json:"serverVersion"`
			AuthMode      string `json:"authMode"`
		} `json:"result"`
		Error *wire.Error `json:"error"`
	}
	if err := json.Unmarshal(helloResp, &helloOut); err != nil || helloOut.Error != nil {
		t.Fatalf("server.hello failed: %s (err=%v)", helloResp, err)
	}
	if helloOut.Result.ServerVersion != FormatGServerVersion {
		t.Fatalf("serverVersion = %q, want %q", helloOut.Result.ServerVersion, FormatGServerVersion)
	}

	// Verify rpc.methods advertises node.transition + collab + archive, and NEVER Profile I routes.
	methodsResp := rt.RPC.Dispatch(ctx, []byte(`{"jsonrpc":"2.0","id":"m","method":"rpc.methods","params":{}}`))
	var methodsOut struct {
		Result struct {
			Methods []string `json:"methods"`
		} `json:"result"`
		Error *wire.Error `json:"error"`
	}
	if err := json.Unmarshal(methodsResp, &methodsOut); err != nil || methodsOut.Error != nil {
		t.Fatalf("rpc.methods failed: %s (err=%v)", methodsResp, err)
	}
	for _, want := range []string{"node.transition", "presence.list", "presence.set", "session.open", "session.close", "admin.health", "admin.dump", "bead.create"} {
		if !slices.Contains(methodsOut.Result.Methods, want) {
			t.Fatalf("Format-G discovery missing expected method %q: %v", want, methodsOut.Result.Methods)
		}
	}
	for _, forbidden := range []string{"gate.attest", "presence.challenge", "presence.verify", "identity.stop", "identity.bind", "grant.create", "auth.stepUp.begin", "auth.stepUp.complete"} {
		if slices.Contains(methodsOut.Result.Methods, forbidden) {
			t.Fatalf("Profile I route %q leaked onto G-without-I server", forbidden)
		}
		callRaw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": forbidden, "method": forbidden, "params": map[string]any{}})
		resp := rt.RPC.Dispatch(ctx, callRaw)
		if !strings.Contains(string(resp), `"code":"method_not_found"`) {
			t.Fatalf("Profile I route %q did not return method_not_found: %s", forbidden, resp)
		}
	}
}

func TestOpenFormatGGenesisRequiresReceipt(t *testing.T) {
	ctx := context.Background()
	store := seedFormatGStore(t, ontology.BeadsPresetDocument(), "beads", nil)
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "delete-genesis-receipt", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{
		Kind:      model.ChangesetMigration,
		Principal: model.PrincipalRef{Kind: "system", ID: "delete-genesis-receipt"},
	}, []conformance.FixtureChange{{
		Ref: gedition.GenesisReceiptRef(), Kind: gedition.MarkerRecordKind, Op: model.OpDelete,
	}}); err != nil {
		_ = lease.Release(ctx)
		t.Fatal(err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}

	rt, err := Open(ctx, Config{
		Driver:         "memory",
		OntologyPreset: "beads",
		StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) {
			return store, nil
		},
	})
	if rt != nil {
		_ = rt.Close(context.Background())
	}
	if err == nil || !strings.Contains(err.Error(), "genesis marker is missing its genesis receipt") {
		t.Fatalf("Format-G startup accepted a genesis marker without its receipt: %v", err)
	}
}

func TestOpenFormatGPreservesAuthenticatedPredecessorPolicy(t *testing.T) {
	ctx := context.Background()
	store := seedFormatGStore(t, ontology.BeadsPresetDocument(), "beads", nil)
	provider := authnapikey.New(authnapikey.Config{})
	if _, err := provider.Issue(model.PrincipalRef{
		Kind: "user",
		ID:   "user:g-operator",
	}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	rt, err := Open(ctx, Config{
		Driver:   "memory",
		AuthMode: "authenticated",
		Auth:     authn.Config{Provider: provider},
		StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) {
			return store, nil
		},
	})
	if err != nil {
		t.Fatalf("Open authenticated Format-G store failed: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	// Unauthenticated dispatch is still refused on authenticated Format-G server.
	unauthResp := rt.RPC.Dispatch(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"rpc.methods","params":{}}`))
	if !strings.Contains(string(unauthResp), `"code":"unauthenticated"`) {
		t.Fatalf("authenticated Format-G server admitted unauthenticated call: %s", unauthResp)
	}
	// Pre-G server.hello on unmarked store keeps exact default "0.1.0" version.
	unmarked, err := Open(ctx, Config{Driver: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unmarked.Close(context.Background()) })
	if unmarked.Edition().Edition != gedition.EditionPreG {
		t.Fatalf("unmarked edition = %+v, want pre_g", unmarked.Edition())
	}
	preGHello := unmarked.RPC.Dispatch(ctx, []byte(`{"jsonrpc":"2.0","id":"h","method":"server.hello","params":{}}`))
	if !strings.Contains(string(preGHello), `"serverVersion":"0.1.0"`) {
		t.Fatalf("pre-G server.hello version changed: %s", preGHello)
	}
	preGMethods := unmarked.RPC.Dispatch(ctx, []byte(`{"jsonrpc":"2.0","id":"m","method":"rpc.methods","params":{}}`))
	if strings.Contains(string(preGMethods), `"node.transition"`) {
		t.Fatalf("pre-G store unexpectedly advertised node.transition: %s", preGMethods)
	}
}

func TestOpenFormatGRefusesCorruptOrIdentitySealedMarkers(t *testing.T) {
	ctx := context.Background()
	customDoc := []byte(`{
	  "format": "plug.ontology/2",
	  "statuses": {"open": {"name": "Open"}, "closed": {"name": "Closed"}},
	  "workflows": {"note": {"statuses": ["open", "closed"], "initial": "open"}},
	  "types": {"note": {"name": "Note", "workflow": "note"}}
	}`)

	cases := []struct {
		name   string
		doc    []byte
		preset string
		cfg    Config
		mutate func(*gedition.Marker)
		want   string
	}{
		{
			name:   "identity_sealed_true",
			doc:    ontology.BeadsPresetDocument(),
			preset: "beads",
			mutate: func(m *gedition.Marker) { m.IdentitySealed = true },
			want:   "identitySealed must be false",
		},
		{
			name:   "store_id_mismatch",
			doc:    ontology.BeadsPresetDocument(),
			preset: "beads",
			mutate: func(m *gedition.Marker) { m.StoreID = "other-store" },
			want:   "does not match store",
		},
		{
			name:   "incarnation_mismatch",
			doc:    ontology.BeadsPresetDocument(),
			preset: "beads",
			mutate: func(m *gedition.Marker) { m.Incarnation = "other-inc" },
			want:   "does not match store",
		},
		{
			name:   "tampered_envelope_digest",
			doc:    ontology.BeadsPresetDocument(),
			preset: "beads",
			mutate: func(m *gedition.Marker) { m.EnvelopeDigest = strings.Repeat("0", 64) },
			want:   "envelope digest mismatch",
		},
		{
			name:   "tampered_compilation_digest",
			doc:    ontology.BeadsPresetDocument(),
			preset: "beads",
			mutate: func(m *gedition.Marker) { m.CompilationDigest = strings.Repeat("0", 64) },
			want:   "compilation digest mismatch",
		},
		{
			name:   "profile_i_attestation_in_envelope",
			doc:    ontology.BeadsPresetDocument(),
			preset: "beads",
			mutate: func(m *gedition.Marker) {
				m.EnvelopeJSON = json.RawMessage(`{"format":"plug.ontology/2","base":{"format":"plug.ontology/2","statuses":{"open":{"name":"Open"}},"workflows":{"w":{"statuses":["open"],"initial":"open"}},"types":{"t":{"name":"T","workflow":"w"}},"attestation_policies":{}}}`)
			},
			want: "compile Format-G envelope",
		},
		{
			name:   "preset_mismatch_against_custom_ontology",
			doc:    customDoc,
			preset: "",
			cfg:    Config{OntologyPreset: "beads"},
			want:   "does not match configured ontology.preset",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := seedFormatGStore(t, tc.doc, tc.preset, tc.mutate)
			t.Cleanup(func() { _ = store.Close() })
			cfg := tc.cfg
			cfg.Driver = "memory"
			cfg.StoreFactory = func(context.Context, string, driver.Config) (driver.Store, error) {
				return store, nil
			}
			rt, err := Open(ctx, cfg)
			if rt != nil {
				_ = rt.Close(context.Background())
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: got err=%v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

func TestOpenFormatGWithConfiguredSourceRecord(t *testing.T) {
	ctx := context.Background()
	store := seedFormatGStore(t, ontology.BeadsPresetDocument(), "beads", nil)
	rt, err := Open(ctx, Config{
		Driver: "memory",
		Ontology: &OntologyConfig{
			Source: service.StaticOntologySource(model.RefByID("ontology/format-g", model.Natural64(0))),
		},
		StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) {
			return store, nil
		},
	})
	if err != nil {
		t.Fatalf("Open Format-G with configured ontology/format-g source failed: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })
	if rt.Edition().Edition != gedition.EditionG || !rt.Edition2Mode("") {
		t.Fatalf("unexpected Format-G runtime state: edition=%+v edition2=%v", rt.Edition(), rt.Edition2Mode(""))
	}
}
