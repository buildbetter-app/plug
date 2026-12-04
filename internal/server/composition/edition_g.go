package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// FormatGServerVersion carries explicit edition/profile build metadata in
// server.hello on Format-G (without Profile I) stores while keeping pre-G
// server.hello responses unchanged.
const FormatGServerVersion = "0.1.0+edition-G.profile-G"

// StoreEditionInfo reports the verified edition and publication profile of the
// opened store. It is established before any public route is bound.
type StoreEditionInfo struct {
	Edition           string `json:"edition"`
	Profile           string `json:"profile,omitempty"`
	Genesis           bool   `json:"genesis,omitempty"`
	SourceEdition     string `json:"sourceEdition,omitempty"`
	EnvelopeDigest    string `json:"envelopeDigest,omitempty"`
	CompilationDigest string `json:"compilationDigest,omitempty"`
	IdentitySealed    bool   `json:"identitySealed"`
}

// FormatGOptions returns the canonical driver.Config.Options map selecting
// Format-G storage admission.
func FormatGOptions() map[string]any {
	return map[string]any{gedition.OptionFormatEdition: gedition.EditionG}
}

// Edition returns the store's verified edition and publication profile.
func (r *Runtime) Edition() StoreEditionInfo {
	if r == nil {
		return StoreEditionInfo{}
	}
	return r.editionInfo
}

// Edition2Mode reports whether the composed runtime's ontology executes under
// the unified Format-G Edition-2 engine for the given scope/project key.
func (r *Runtime) Edition2Mode(scopeKey string) bool {
	if r == nil || r.ontologyRuntime == nil {
		return false
	}
	return r.ontologyRuntime.EdgeOntology(scopeKey).Edition2Mode()
}

type verifiedEdition struct {
	info     StoreEditionInfo
	marker   *gedition.Marker
	receipt  *gedition.GenesisReceipt
	envelope *edition2.Envelope
	snapshot ontology.Snapshot
}

var (
	beadsPresetDigestOnce sync.Once
	beadsPresetDigestVal  string
	beadsPresetDigestErr  error
)

func canonicalBeadsPresetEnvelopeDigest() (string, error) {
	beadsPresetDigestOnce.Do(func() {
		doc := ontology.BeadsPresetDocument()
		var compact bytes.Buffer
		if err := json.Compact(&compact, doc); err != nil {
			beadsPresetDigestErr = err
			return
		}
		envelopeJSON := append([]byte(`{"format":"plug.ontology/2","base":`), compact.Bytes()...)
		envelopeJSON = append(envelopeJSON, '}')
		env, err := edition2.CompileEnvelopeG(envelopeJSON)
		if err != nil {
			beadsPresetDigestErr = err
			return
		}
		beadsPresetDigestVal = env.DeclarationDigest
	})
	return beadsPresetDigestVal, beadsPresetDigestErr
}

func validateOntologyPreset(preset string) error {
	switch preset {
	case "", "beads":
		return nil
	default:
		return errors.New("composition: unsupported ontology.preset; supported presets: beads")
	}
}

// verifyStoreEdition authenticates the store's durable edition (pre-G, R, or
// G-without-I) before any public RPC route is bound. Any corrupt Format-G
// marker, sealed Profile I marker, store/incarnation mismatch, or uninitialized
// ontology.preset target fails startup cleanly without mutating the store.
func verifyStoreEdition(ctx context.Context, store driver.Store, meta driver.Meta, config Config) (verifiedEdition, error) {
	at := meta.Head
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &at})
	if err != nil {
		return verifiedEdition{}, fmt.Errorf("composition: read store edition at head: %w", err)
	}
	defer reader.Close()

	gMarker, gFound, gErr := gedition.ReadMarker(ctx, reader)
	if gFound {
		if gErr != nil {
			return verifiedEdition{}, fmt.Errorf("composition: invalid Format-G edition marker: %w", gErr)
		}
		if err := gMarker.ValidateGOnly(); err != nil {
			return verifiedEdition{}, fmt.Errorf("composition: refuse Format-G startup: %w", err)
		}
		if gMarker.StoreID != string(meta.StoreID) {
			return verifiedEdition{}, fmt.Errorf("composition: Format-G marker storeId %q does not match store %q", gMarker.StoreID, meta.StoreID)
		}
		if gMarker.Incarnation != meta.Incarnation {
			return verifiedEdition{}, fmt.Errorf("composition: Format-G marker incarnation %q does not match store %q", gMarker.Incarnation, meta.Incarnation)
		}
		env, err := edition2.CompileSealedEnvelopeG(gMarker.EnvelopeJSON)
		if err != nil {
			return verifiedEdition{}, fmt.Errorf("composition: compile Format-G envelope: %w", err)
		}
		if env.DeclarationDigest != gMarker.EnvelopeDigest {
			return verifiedEdition{}, fmt.Errorf("composition: Format-G envelope digest mismatch")
		}
		if env.CompilationDigest != gMarker.CompilationDigest {
			return verifiedEdition{}, fmt.Errorf("composition: Format-G compilation digest mismatch")
		}
		snap, problems := ontology.CompileEdition2G(env)
		if len(problems) != 0 {
			return verifiedEdition{}, fmt.Errorf("composition: compile Format-G snapshot: %s: %s", problems[0].Path, problems[0].Message)
		}
		var receipt *gedition.GenesisReceipt
		if gMarker.Genesis {
			r, rFound, rErr := gedition.ReadGenesisReceipt(ctx, reader)
			if rErr != nil {
				return verifiedEdition{}, fmt.Errorf("composition: invalid Format-G genesis receipt: %w", rErr)
			}
			if !rFound {
				return verifiedEdition{}, errors.New("composition: Format-G genesis marker is missing its genesis receipt")
			}
			if r.StoreID != gMarker.StoreID || r.Incarnation != gMarker.Incarnation {
				return verifiedEdition{}, errors.New("composition: Format-G genesis receipt identity does not match marker")
			}
			markerDigest, err := gMarker.Digest()
			if err != nil || r.FormatGMarkerDigest != markerDigest {
				return verifiedEdition{}, errors.New("composition: Format-G genesis receipt marker digest mismatch")
			}
			computed, err := r.ComputeGenesisDigest()
			if err != nil || computed != r.GenesisDigest {
				return verifiedEdition{}, errors.New("composition: Format-G genesis receipt digest mismatch")
			}
			receipt = r
		}
		if config.OntologyPreset != "" {
			if err := verifyPresetMatchesStore(config.OntologyPreset, gMarker, receipt); err != nil {
				return verifiedEdition{}, err
			}
		}
		if err := reader.Close(); err != nil {
			return verifiedEdition{}, fmt.Errorf("composition: close edition verification snapshot: %w", err)
		}
		return verifiedEdition{
			info: StoreEditionInfo{
				Edition:           gedition.EditionG,
				Profile:           gedition.EditionG,
				Genesis:           gMarker.Genesis,
				SourceEdition:     gMarker.SourceEdition,
				EnvelopeDigest:    gMarker.EnvelopeDigest,
				CompilationDigest: gMarker.CompilationDigest,
				IdentitySealed:    false,
			},
			marker:   gMarker,
			receipt:  receipt,
			envelope: env,
			snapshot: snap,
		}, nil
	}
	if gErr != nil {
		return verifiedEdition{}, fmt.Errorf("composition: inspect Format-G marker: %w", gErr)
	}

	rEpoch, rErr := scopemigration.IdentityEpoch(ctx, store, reader)
	if rErr != nil {
		return verifiedEdition{}, fmt.Errorf("composition: bind node identity: %w", rErr)
	}
	if err := reader.Close(); err != nil {
		return verifiedEdition{}, fmt.Errorf("composition: close edition verification snapshot: %w", err)
	}
	if config.OntologyPreset != "" {
		if meta.Head.IsZero() {
			return verifiedEdition{}, fmt.Errorf("composition: store is not initialized for ontology.preset %q; run `plug init --preset %s` first", config.OntologyPreset, config.OntologyPreset)
		}
		return verifiedEdition{}, fmt.Errorf("composition: ontology.preset %q is genesis-only and cannot auto-mutate an existing store; run `plug init --preset %s` on an empty target", config.OntologyPreset, config.OntologyPreset)
	}
	if rEpoch != nil {
		return verifiedEdition{
			info: StoreEditionInfo{
				Edition: gedition.EditionR,
			},
		}, nil
	}
	return verifiedEdition{
		info: StoreEditionInfo{
			Edition: gedition.EditionPreG,
		},
	}, nil
}

func verifyPresetMatchesStore(preset string, marker *gedition.Marker, receipt *gedition.GenesisReceipt) error {
	if receipt != nil && receipt.Preset != "" {
		if receipt.Preset != preset {
			return fmt.Errorf("composition: store was initialized with preset %q, not configured ontology.preset %q", receipt.Preset, preset)
		}
		return nil
	}
	if preset == "beads" {
		wantDigest, err := canonicalBeadsPresetEnvelopeDigest()
		if err != nil {
			return fmt.Errorf("composition: compute canonical beads preset digest: %w", err)
		}
		if marker.EnvelopeDigest != wantDigest {
			return fmt.Errorf("composition: Format-G store ontology does not match configured ontology.preset %q", preset)
		}
	}
	return nil
}

// loadFormatGConfiguredOntology resolves a configured ontology.source on a
// Format-G store. If the protected record stores a plug.ontology/2 Format-G
// envelope matching the verified marker, it binds the marker's compiled
// Format-G snapshot; otherwise it decodes the edition-1 predecessor record and
// attaches the Format-G envelope via WithEdition2G.
func loadFormatGConfiguredOntology(ctx context.Context, store driver.Store, meta driver.Meta, project string, config *OntologyConfig, verified verifiedEdition) (service.OntologySourceLocator, model.Ref, ontology.Snapshot, error) {
	if config == nil || config.Source == nil {
		return nil, model.Ref{}, ontology.Snapshot{}, errors.New("composition: configured ontology requires a protected source locator")
	}
	ref, err := config.Source(project)
	if err != nil {
		return nil, model.Ref{}, ontology.Snapshot{}, fmt.Errorf("composition: select installed ontology source: %w", err)
	}
	if err := validateOntologySourceRef(ref); err != nil {
		return nil, model.Ref{}, ontology.Snapshot{}, err
	}
	at := meta.Head
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &at})
	if err != nil {
		return nil, model.Ref{}, ontology.Snapshot{}, fmt.Errorf("composition: read installed ontology source at store head: %w", err)
	}
	rows, readErr := reader.Get(ctx, []model.Ref{ref})
	closeErr := reader.Close()
	if readErr != nil {
		return nil, model.Ref{}, ontology.Snapshot{}, fmt.Errorf("composition: read installed ontology source: %w", readErr)
	}
	if closeErr != nil {
		return nil, model.Ref{}, ontology.Snapshot{}, fmt.Errorf("composition: close installed ontology snapshot: %w", closeErr)
	}
	if len(rows) != 1 || rows[0].Ref.ID != ref.ID || !rows[0].Ref.Branch.IsZero() || rows[0].Kind != "ontology" || rows[0].Revision.Validate() != nil {
		return nil, model.Ref{}, ontology.Snapshot{}, errors.New("composition: installed ontology source is absent, malformed or has the wrong kind")
	}
	var probe struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(rows[0].Body, &probe) == nil && probe.Format == edition2.Format {
		env, err := edition2.CompileEnvelopeG(rows[0].Body)
		if err != nil {
			return nil, model.Ref{}, ontology.Snapshot{}, fmt.Errorf("composition: compile installed Format-G ontology source: %w", err)
		}
		if env.DeclarationDigest != verified.marker.EnvelopeDigest || env.CompilationDigest != verified.marker.CompilationDigest {
			return nil, model.Ref{}, ontology.Snapshot{}, errors.New("composition: installed Format-G ontology source differs from Format-G edition marker")
		}
		return config.Source, ref, verified.snapshot, nil
	}
	locator, sourceRef, baseSnap, err := loadConfiguredOntology(ctx, store, meta, project, config)
	if err != nil {
		return nil, model.Ref{}, ontology.Snapshot{}, err
	}
	merged, problems := baseSnap.WithEdition2G(verified.envelope)
	if len(problems) != 0 {
		return nil, model.Ref{}, ontology.Snapshot{}, fmt.Errorf("composition: attach Format-G envelope to installed ontology: %s: %s", problems[0].Path, problems[0].Message)
	}
	return locator, sourceRef, merged, nil
}

// isProfileIRoute reports whether method belongs to the separate Profile I
// identity, grant, presence-ceremony, or attestation authority surface that
// MUST remain strictly disabled on G-without-I stores.
func isProfileIRoute(method string) bool {
	lower := strings.ToLower(method)
	switch lower {
	case "gate.attest", "presence.challenge", "presence.verify", "identity.stop":
		return true
	}
	for _, prefix := range []string{"identity.", "grant.", "auth.stepup.", "auth.enroll", "auth.callback", "attestation.", "enrollment."} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// verifyGOnlyRegistry enforces fail-closed G-without-I route gating before the
// RPC server snapshots the registry.
func verifyGOnlyRegistry(registry *rpc.Registry) error {
	for _, desc := range registry.Descriptors() {
		if isProfileIRoute(desc.Name) {
			return fmt.Errorf("composition: Profile I route %q cannot be bound on a G-without-I server", desc.Name)
		}
	}
	return nil
}
