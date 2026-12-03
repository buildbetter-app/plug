// Package ontologyops connects protected stored ontology sources to the pure
// compiler, migration planner and host-controlled protected apply seam.
package ontologyops

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologymigration"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ReadStore deliberately excludes Store.Write. The composition root owns the
// active lease, protected source locator, authorizer and actual pre inventory.
type ReadStore interface {
	Meta(context.Context) (driver.Meta, error)
	Read(context.Context, driver.View) (driver.Reader, error)
}

// AuthorizeRead is optional only when no authorization plugin is installed.
// Planning requires access to every row, rather than an incomplete filtered
// inventory. Historical reads use this same current authorization callback.
type AuthorizeRead func(context.Context, model.PrincipalRef, model.ResourceRef, string) error

// OntologyRefresher receives the detached compiled snapshot after protected
// ontology.apply. Receipt replays use the current durable source. The
// composition root atomically publishes it to the shared ordinary runtime.
type OntologyRefresher interface {
	Refresh(ontology.Snapshot)
}

type Config struct {
	// AuthorizeCaller checks principal eligibility on a marked host with no
	// resource policy. Such a host can admit an unrestricted caller directly.
	AuthorizeCaller func(model.PrincipalRef) error
	// ScopeAdmission authenticates the installed import when resolving migrated member contexts.
	ScopeAdmission SourceAdmission
	ResolveScope   func(context.Context, model.PrincipalRef, driver.Reader, model.ScopeSelector) (string, error)
	Coverage       pipeline.ProtectedCoverageBuilder
	Source         service.OntologySourceLocator
	AuthorizeRead  AuthorizeRead
	// AuthorizeReadBatch verifies all returned member findings together under
	// the same current policy as AuthorizeRead. The adapter must fence its
	// authority snapshot before returning one decision per reference.
	AuthorizeReadBatch service.ReadBatchAuthorizer
	// AuthorizeDisclosure checks addressed records under the current point
	// policy on a marked host. An empty kind denotes a CAS reference whose
	// current record kind must be verified by the adapter.
	AuthorizeDisclosure func(context.Context, model.PrincipalRef, []model.ResourceRef) error
	ValidatingPre       ontologymigration.ValidatingPre
	// ProtectedApplier is optional so read-only composition roots do not
	// advertise ontology.apply. It must be the canonical pipeline Writer.
	ProtectedApplier pipeline.ProtectedApplier
	// OntologyRefresher is optional for read-only roots. When present, a
	// successful non-dry-run protected apply atomically publishes its candidate
	// (or the current durable snapshot on replay) before the RPC returns.
	OntologyRefresher OntologyRefresher
	// MaxPlans bounds retained immutable reports. Evicted plans are stale.
	MaxPlans int
}

type Service struct {
	store ReadStore
	lease driver.ActiveLease
	cfg   Config
	mu    sync.Mutex
	plans map[string]retainedPlan
	order []string
}

type Problem struct {
	Path    string         `json:"path"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

type Result struct {
	Revision     model.Revision             `json:"revision"`
	Target       *gedition.ManagementTarget `json:"target,omitempty"`
	Document     *ontology.Document         `json:"document,omitempty"`
	EnvelopeJSON json.RawMessage            `json:"envelopeJson,omitempty"`
	Problems     []Problem                  `json:"problems"`
	Drifted      bool                       `json:"drifted"`
}

type CheckResult struct {
	OK       bool      `json:"ok"`
	Problems []Problem `json:"problems"`
	Drifted  bool      `json:"drifted"`
}

type PlanRequest struct {
	Project      string
	Target       *gedition.ManagementTarget
	Document     json.RawMessage
	Expect       []model.Precondition
	TypeMappings []TypeMapping
}

// TypeMapping is the narrow public map_type input. Other migration directives
// remain internal; the planner owns all selector and destination validation.
type TypeMapping struct {
	ID     string                   `json:"id"`
	Kind   string                   `json:"kind"`
	Target ontologymigration.Target `json:"target"`
	From   string                   `json:"from"`
	To     string                   `json:"to"`
}

type ApplyRequest struct {
	PlanDigest string
	Expect     []model.Precondition
}

// ApplyResult keeps the response-only replay bit out of the durable commit.
type ApplyResult = port.WriteOutcome

// SourceGuard binds exact stored bytes as well as the compiled interpretation.
type SourceGuard struct {
	Ref      model.Ref      `json:"ref"`
	Revision model.Revision `json:"revision"`
	BodyHash string         `json:"bodyHash"`
	Digest   string         `json:"digest"`
}

// PlannedRevision is detached when returned. Its digest also binds the caller,
// store identity, project, explicit CAS and real complete planner report.
type PlannedRevision struct {
	CoverageDigest string                   `json:"coverageDigest,omitempty"`
	Digest         string                   `json:"planDigest"`
	StoreID        driver.StoreID           `json:"storeId"`
	Incarnation    string                   `json:"incarnation"`
	BaseRevision   model.Revision           `json:"baseRevision"`
	Principal      model.PrincipalRef         `json:"principal"`
	Project        string                     `json:"project,omitempty"`
	Target         *gedition.ManagementTarget `json:"target,omitempty"`
	Source         SourceGuard                `json:"source"`
	Document       service.OntologySource     `json:"document"`
	Edition2Body   json.RawMessage            `json:"edition2Body,omitempty"`
	Expect         []model.Precondition       `json:"expect"`
	Migration      ontologymigration.Report `json:"migration"`
	Ready          bool                     `json:"ready"`
}

type PlanResult struct {
	PlanDigest    string            `json:"planDigest"`
	BaseRevision  model.Revision    `json:"baseRevision"`
	Changes       PlannedRevision   `json:"changes"`
	Violations    []model.Violation `json:"violations"`
	Warnings      []model.Warning   `json:"warnings"`
	RequiresHuman bool              `json:"requiresHuman"`
}

type HistoryResult struct {
	Revisions []model.Changeset `json:"revisions"`
}

type DiffResult struct {
	FromRevision model.Revision `json:"fromRevision"`
	ToRevision   model.Revision `json:"toRevision"`
	Patch        []Patch        `json:"patch"`
}

// Patch is an RFC 6902 operation over the effective ontology document.
type Patch struct {
	Op           string             `json:"op"`
	Path         string             `json:"path"`
	Value        *ontology.Document `json:"value,omitempty"`
	EnvelopeJSON json.RawMessage    `json:"envelopeJson,omitempty"`
}

type retainedPlan struct {
	bytes     []byte
	protected []byte
}
