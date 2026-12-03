// Package gswitch implements Format-G (Edition 2 without Profile I) store
// genesis, quiesced physical R->G switches for SQLite and PostgreSQL,
// bounded materialized section writers/readers/verifiers, and dual-key replay
// alias building and resolution.
package gswitch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Sentinel errors returned by Format-G genesis, switch, verification, and
// dual-key replay resolution paths.
var (
	ErrPopulatedStore      = errors.New("gswitch: store is not empty")
	ErrGenesisMismatch     = errors.New("gswitch: genesis request conflicts with existing genesis receipt")
	ErrPredecessorRequired = errors.New("gswitch: verified R predecessor marker or explicit pre-R predecessor proof is required")
	ErrManifestInvalid     = errors.New("gswitch: switch manifest or materialized sections failed verification")
	ErrReplayConflict      = errors.New("gswitch: dual-key replay alias conflict or tampering detected")
	ErrReplayUnauthorized  = errors.New("gswitch: replay caller failed current authorization")
	ErrReplayExpired       = errors.New("gswitch: dual-key replay alias is expired")
	ErrSelectionNotReady   = errors.New("gswitch: target selection record is not in selected state")
)

const (
	// SectionKindRowRun is the canonical section kind for materialized switch
	// row-run chunks.
	SectionKindRowRun = "row_run"

	// SectionCodecVersionV1 is the frozen codec version for row-run chunks.
	SectionCodecVersionV1 uint32 = 1

	// PresetBeads names the built-in pure Edition-2 Beads workflow preset.
	PresetBeads = "beads"
)

// GenesisRequest describes a Format-G branch-zero genesis initialization.
type GenesisRequest struct {
	Preset                      string
	OntologyJSON                []byte
	RequestKey                  string
	PublishedProfile            string
	Principal                   model.PrincipalRef
	Time                        time.Time
	ConnectionInstructions      string
	LegacyGateIndicatorsEnabled bool
}

// RowRewrite describes an explicit row change (create, update, or tombstone)
// materialized at revision G during a quiesced physical switch.
type RowRewrite struct {
	Ref          model.Ref
	Kind         string
	AfterBody    []byte
	Deleted      bool
	TouchedPaths []string
	EffectType   string
	Events       []gedition.PrivateEventDescriptor
}

// SwitchRequest carries engine-neutral parameters for a quiesced physical
// switch from a predecessor store into Format G.
type SwitchRequest struct {
	SwitchID                    string
	SourceEdition               string
	AllowPreRSource             bool
	ExplicitPredecessorProof    string
	SourcePhysicalGen           uint64
	LegacyGateIndicatorsEnabled bool
	Principal                   model.PrincipalRef
	Time                        time.Time
	RowRewrites                 []RowRewrite
	MethodAliases               map[string]string
	FenceOld                    func(context.Context) error
}

// SQLiteSwitchRequest configures a quiesced physical SQLite switch into a
// brand-new private Format-G (schema_version=5) target database with its own
// isolated canonical lock root and atomic fsynced selection record.
type SQLiteSwitchRequest struct {
	SourcePath    string
	TargetPath    string
	SelectionPath string // optional; defaults to sqlite.SelectionFilePath(TargetPath)
	SwitchRequest
}

// PostgresSwitchRequest configures a quiesced physical PostgreSQL switch into
// a prepared Format-G (plug_postgres_g2) database with a restricted DML-only
// runtime role and CAS-protected installation_selection routing record.
type PostgresSwitchRequest struct {
	SourceDSN        string
	TargetAdminDSN   string
	TargetRuntimeDSN string // optional; when set, cold verification opens via restricted runtime role
	RuntimeRole      string
	OldRole          string
	SwitchRequest
}

// PreparedSwitch holds the verified intermediate state of a physical switch
// immediately after target materialization and SelectionStatePrepared writing.
type PreparedSwitch struct {
	SwitchID        string
	SelectionPath   string
	TargetAdminDSN  string
	TargetRuntime   string
	OldRole         string
	Marker          gedition.Marker
	Manifest        gedition.SwitchManifest
	Selection       gedition.SelectionRecord
	ReplayAliases   int
	ChangedRows     int
	UnchangedRows   int
	TotalEvents     uint64
	SectionCount    int
	TargetRevision  model.Revision
	PredecessorHead model.Revision
}

// SwitchResult summarizes a completed, cold-verified, selected Format-G switch.
type SwitchResult struct {
	SwitchID        string
	SelectionPath   string
	Marker          gedition.Marker
	Manifest        gedition.SwitchManifest
	Selection       gedition.SelectionRecord
	ReplayAliases   int
	ChangedRows     int
	UnchangedRows   int
	TotalEvents     uint64
	SectionCount    int
	TargetRevision  model.Revision
	PredecessorHead model.Revision
	Verify          *VerifyReport
}

// VerifyReport summarizes a cold Format-G target verification pass.
type VerifyReport struct {
	Marker          gedition.Marker
	Manifest        *gedition.SwitchManifest
	Genesis         *gedition.GenesisReceipt
	SectionCount    int
	TotalRows       uint64
	TotalEvents     uint64
	PredecessorHead model.Revision
	TargetHead      model.Revision
	VerifiedPreG    bool
	VerifiedAtG     bool
	VerifiedCurrent bool
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func defaultPrincipal(p model.PrincipalRef) model.PrincipalRef {
	if p.Kind == "" && p.ID == "" {
		return model.PrincipalRef{Kind: "system", ID: "system:gswitch"}
	}
	return p
}

func defaultTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}
