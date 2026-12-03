// Package gedition defines frozen Format-G contracts shared across runtime,
// storage, switch, recovery, CLI, and acceptance components. It has no cycle
// with ontology, service, pipeline, or storage engine packages.
package gedition

import (
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Store edition markers and predecessor source editions.
const (
	EditionPreG = "pre_g"
	EditionR    = "R"
	EditionG    = "G"

	SourceEditionU0 = "U0"
	SourceEditionU1 = "U1"
	SourceEditionD  = "D"
	SourceEditionN  = "N"
	SourceEditionP  = "P"
	SourceEditionG  = "G"
)

// Canonical Format-G record identities, classes, and storage configuration
// markers. They follow model.ScopeMigrationMarkerID conventions.
const (
	MarkerClass         = "generalized-ontology-g/v1"
	MarkerRecordKind    = "migration"
	MarkerID            = "migration/" + MarkerClass
	ManifestID          = MarkerID + "/manifest"
	SectionClass        = "format_g_section"
	SectionIDPrefix     = MarkerID + "/section/"
	ReplayAliasClass    = "format_g_replay_alias"
	ReplayAliasIDPrefix = MarkerID + "/replay/"
	GenesisReceiptID    = MarkerID + "/genesis"

	OptionFormatEdition  = "format_edition"
	OptionPostgresSchema = "postgres_schema"

	SQLiteSchemaVersionG = 5
	PostgresSchemaG      = "plug_postgres_g2"

	SectionMaxRows  = 1024
	SectionMaxBytes = 8 * 1024 * 1024
)

// Selection record lifecycle states.
const (
	SelectionStatePrepared  = "prepared"
	SelectionStateOldFenced = "old_fenced"
	SelectionStateSelected  = "selected"
)

// Management target arms.
const (
	TargetKindBase  = "base"
	TargetKindScope = "scope"
)

// GenesisPredecessorEmpty marks explicit empty R-predecessor evidence on a
// fresh Format-G genesis store.
const GenesisPredecessorEmpty = "none"

// MarkerRef returns the canonical branch-zero ref of the Format-G edition
// marker record.
func MarkerRef() model.Ref { return model.RefByID(MarkerID, model.Natural64(0)) }

// ManifestRef returns the canonical branch-zero ref of the Format-G switch
// manifest record.
func ManifestRef() model.Ref { return model.RefByID(ManifestID, model.Natural64(0)) }

// GenesisReceiptRef returns the canonical branch-zero ref of the Format-G
// genesis receipt record.
func GenesisReceiptRef() model.Ref { return model.RefByID(GenesisReceiptID, model.Natural64(0)) }

// SectionRef returns the canonical branch-zero ref of a materialized section
// chunk record.
func SectionRef(id string) model.Ref { return model.RefByID(SectionIDPrefix+id, model.Natural64(0)) }

// ReplayAliasRef returns the canonical branch-zero ref of a dual-key replay
// alias record.
func ReplayAliasRef(id string) model.Ref {
	return model.RefByID(ReplayAliasIDPrefix+id, model.Natural64(0))
}

// CanonicalScopeKey encodes a validated typed scope selector as its canonical
// overlay lookup key.
func CanonicalScopeKey(sel model.ScopeSelector) string {
	return sel.Type + "/" + sel.ID
}

func validSourceEdition(edition string) bool {
	switch edition {
	case SourceEditionU0, SourceEditionU1, SourceEditionD, SourceEditionN, SourceEditionP, SourceEditionG:
		return true
	default:
		return false
	}
}
