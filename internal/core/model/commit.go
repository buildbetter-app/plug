package model

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

type Commit struct {
	Revision Revision   `json:"revision"`
	Results  []OpResult `json:"results"`
	Warnings []Warning  `json:"warnings"`
	// Dry-run responses also carry these fields. They are omitted on a real
	// commit unless the caller requested a dry run.
	WouldCommit    bool        `json:"wouldCommit,omitempty"`
	Violations     []Violation `json:"violations,omitempty"`
	LeaseExpiresAt *time.Time  `json:"leaseExpiresAt,omitempty"`
	LeaseTtlMs     *Natural    `json:"leaseTtlMs,omitempty"`
}
type OpResult struct {
	PrefixDecision *PrefixDecision   `json:"prefixDecision,omitempty"`
	Ref            Ref               `json:"ref"`
	Revision       Revision          `json:"revision"`
	Record         json.RawMessage   `json:"record,omitempty"`
	SetBy          map[string]string `json:"setBy,omitempty"`
	// Replaced is present only for memory.save, including false on creation.
	// It is stored with the commit so replay retains the original observation.
	Replaced *bool `json:"replaced,omitempty"`
}
type Warning struct {
	Code    WarningCode    `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (w Warning) MarshalJSON() ([]byte, error) {
	if !validWarningCode(w.Code) {
		return nil, fmt.Errorf("unknown warning code %q", w.Code)
	}
	type wireWarning Warning
	return json.Marshal(wireWarning(w))
}

func (w *Warning) UnmarshalJSON(data []byte) error {
	type wireWarning Warning
	var value wireWarning
	if err := decodeStrict(data, &value, "code", "message"); err != nil {
		return err
	}
	if !validWarningCode(value.Code) {
		return fmt.Errorf("unknown warning code %q", value.Code)
	}
	*w = Warning(value)
	return nil
}

type Violation struct {
	Guard   string         `json:"guard"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// Writer is the only core entry point for graph writes. Named verbs lower to
// this same pipeline; tx.apply supplies ChangeSet directly.
type Writer interface {
	Apply(ctx context.Context, by PrincipalRef, cs ChangeSet, meta WriteMeta) (Commit, error)
}
type WriteMeta struct {
	// Method is the named operation that produced this write.
	Method string
	// TargetStatus is trusted named close/reopen lowering context, never a
	// generic patch capability. Typed tx operations carry their own selector.
	TargetStatus *string
	// GateAction and GateState/Details are trusted lowering context for the
	// canonical gate service. They are carried through the existing Writer
	// pipeline so idempotency lookup happens before the gate is evaluated.
	GateAction  string
	GateState   string
	GateDetails map[string]any
	// Action is trusted typed-action lowering context for the provisional
	// generalized-ontology node.transition route: the declared action of an
	// edition-2 owned type. Only that route sets it; it participates in the
	// request hash and is never accepted from a generic patch.
	Action         string
	AgentLabel     string
	Project        string
	Scope          *ScopeSelector `json:",omitempty"`
	IdempotencyKey string
	// ClaimNextIdentity is the canonical queue selector identity. It is set
	// only by the claimNext domain seam and participates in the request hash so
	// a reused key cannot silently change view or filter parameters.
	ClaimNextIdentity string
	// ScopeCommitment binds a direct claim or compaction to its selector, or
	// a claimNext candidate to its membership image. ClaimNext receipts bind the selector separately
	// so a replay can recheck membership on the current snapshot.
	ScopeCommitment string
	// CompactionAfterID is admin.compact's exclusive selection cursor. It
	// participates in the request hash only, so a reused key cannot silently
	// change the cursor, and it is never stored in the compacted record.
	CompactionAfterID string
	DryRun            bool
	Return            string // full or minimal
	Traceparent       string
	Agent             string
}

type scopeContextKey struct{}

// WithScope carries the immutable request selector to authorization and other
// dependencies. The selector does not grant access to the node or its members.
func WithScope(ctx context.Context, scope ScopeSelector) context.Context {
	return context.WithValue(ctx, scopeContextKey{}, scope)
}

func ScopeFromContext(ctx context.Context) *ScopeSelector {
	scope, ok := ctx.Value(scopeContextKey{}).(ScopeSelector)
	if !ok {
		return nil
	}
	return &scope
}

// WithoutScope drops the request selector for a subsequent unscoped check.
func WithoutScope(ctx context.Context) context.Context {
	return context.WithValue(ctx, scopeContextKey{}, struct{}{})
}

// EffectiveScope merges an explicit/default selector with the trusted
// request context and returns a detached, validated selector.
func EffectiveScope(ctx context.Context, selected *ScopeSelector) (*ScopeSelector, error) {
	if admitted := ScopeFromContext(ctx); admitted != nil {
		if selected != nil && *selected != *admitted {
			return nil, &Error{Data: ErrorData{Code: "invalid_params", Hint: "scope selector differs from the admitted scope"}}
		}
		selected = admitted
	}
	if selected == nil {
		return nil, nil
	}
	scope := *selected
	if err := scope.Validate(); err != nil {
		return nil, &Error{Data: ErrorData{Code: "invalid_params", Hint: err.Error()}}
	}
	return &scope, nil
}
