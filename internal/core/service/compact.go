package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// CompactionInput is detached input to a host-supplied summary. The core has
// no outbound client, credential, or implicit summarizer. Text contains only
// the fields that compaction will replace; title and unrelated data stay out.
type CompactionInput struct {
	Ref      model.Ref
	Revision model.Revision
	Tier     int
	ClosedAt time.Time
	Text     map[string]string
}

type CompactionSummaryProvider interface {
	Summary(context.Context, CompactionInput) (string, error)
}

type CompactionSummaryFunc func(context.Context, CompactionInput) (string, error)

func (f CompactionSummaryFunc) Summary(ctx context.Context, input CompactionInput) (string, error) {
	if f == nil {
		return "", compactionUnavailable("a supplied summary provider is required")
	}
	return f(ctx, input)
}

// CompactionConfig is internal host configuration, never RPC input. An absent
// threshold uses the adopted 30/90-day default; an explicit nonpositive value
// is invalid. VerifyPresence must validate an issued D32 proof bound to the
// method and digest; merely receiving a client-shaped object is insufficient.
type CompactionConfig struct {
	Summary        CompactionSummaryProvider
	ThresholdDays  map[int]int
	VerifyPresence func(context.Context, string, string, map[string]any) error
}

func WithCompaction(config CompactionConfig) Option {
	thresholds := make(map[int]int, len(config.ThresholdDays))
	for tier, days := range config.ThresholdDays {
		thresholds[tier] = days
	}
	config.ThresholdDays = thresholds
	return func(s *Service) { s.compaction = config }
}

// CompactionRequest selects the next eligible record in (closed time, ID)
// order. AfterID is an optional exclusive cursor: selection resumes strictly
// after the named record's position in that order. The named record must be in
// the selected scope (or legacy project), currently closed, and have a recorded close time: an
// imported closed_at field when present, used as recorded (an unparseable one
// means no recorded close time), otherwise the latest close transition in
// permanent history, so a reopened and re-closed record without an imported
// closed_at moves later. Its own current
// eligibility does not matter, so the ID that a refusal names can always be
// passed back. AfterID joins only the idempotency request hash.
type CompactionRequest struct {
	BeforeRevision *model.Revision
	AfterID        *string
	Scope          *ScopeSelector
	ScopeBudget    ScopeBudget
	DryRun         bool
}

// CompactionRevertRequest implements only reversal of an actual compaction
// version. It does not expose a generic body/ontology/plugin restore path.
type CompactionRevertRequest struct {
	Ref           model.Ref
	BaseRevision  model.Revision
	Expect        []model.Precondition
	HumanPresence map[string]any
}

const compactionMetadata = "plug.compaction"

var compactionTextFields = [...]string{"description", "design", "notes", "acceptance_criteria"}

// Only pointers into ordinary permanent history are retained here. Original
// text is never duplicated into an auxiliary snapshot or discarded on revert.
type compactionState struct {
	Format         string          `json:"format"`
	Tier           int             `json:"tier"`
	SourceRevision model.Revision  `json:"sourceRevision"`
	BeforeRevision *model.Revision `json:"beforeRevision,omitempty"`
	Time           time.Time       `json:"time"`
	OriginalSize   int             `json:"originalSize"`
}

type compactionCandidate struct {
	row      storedBead
	tier     int
	closedAt time.Time
	text     map[string]string
	size     int
}

func compactionUnavailable(hint string) error { return failure("compaction_unavailable", hint) }

// compactionRefused names the selected record so a caller can pass its ID as
// afterId on the next call. A refusal never writes, so the record is unchanged.
// A final refusal (the summary is not smaller) is not retryable: repeating the
// same call selects the same record again.
func compactionRefused(candidate compactionCandidate, hint string, final bool) error {
	return &model.Error{NotRetryable: final, Data: model.ErrorData{
		Code: "compaction_unavailable", Hint: hint, Details: map[string]any{"id": candidate.row.doc.ID, "tier": candidate.tier},
	}}
}

// namedCompactionError names the selected record on a failure after selection
// (for example at the write step). errors.Is still reaches the cause; errors.As
// for *model.Error yields the cause's typed data, or internal_error for an
// untyped cause, with the selected record added to its details. Authorization
// outcomes and idempotency_key_reused are never named: they describe the
// caller or the key, not the record. Existing detail keys are never replaced.
type namedCompactionError struct {
	cause error
	named *model.Error
	id    string
	tier  int
}

func (e *namedCompactionError) Error() string { return e.cause.Error() }
func (e *namedCompactionError) Unwrap() error { return e.cause }
func (e *namedCompactionError) CompactionSelection() (string, int) {
	return e.id, e.tier
}
func (e *namedCompactionError) As(target any) bool {
	out, ok := target.(**model.Error)
	if ok && e.named != nil {
		*out = e.named
		return true
	}
	return false
}

func nameCompactionFailure(ctx context.Context, err error, id string, tier int) error {
	if err == nil {
		return nil
	}
	selected := &namedCompactionError{cause: err, id: id, tier: tier}
	named := &model.Error{Message: err.Error(), Data: model.ErrorData{Code: "internal_error"}}
	var typed *model.Error
	if errors.As(err, &typed) {
		if code := string(typed.Data.Code); code == "forbidden" || strings.HasPrefix(code, "authz_") || code == "idempotency_key_reused" {
			if MarkedNodeRequest(ctx) {
				return selected
			}
			return err
		}
		copied := *typed
		named = &copied
	}
	details := make(map[string]any, len(named.Data.Details)+2)
	details["id"] = id
	if tier != 0 {
		details["tier"] = tier
	}
	for key, value := range named.Data.Details {
		details[key] = value
	}
	named.Data.Details = details
	selected.named = named
	return selected
}

// CompactWithOutcome selects one record, in closed-time/ID order. Repeating
// calls is the non-atomic batch; a failed item never publishes another item.
// beforeRevision excludes a selected row at or above the boundary.
func (s *Service) CompactWithOutcome(ctx context.Context, by model.PrincipalRef, req CompactionRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	if err := s.admit(ctx, by); err != nil {
		return port.WriteOutcome{}, err
	}
	scope, err := model.EffectiveScope(ctx, meta.Scope)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if scope != nil {
		meta.Scope = scope
		ctx = model.WithScope(ctx, *scope)
	}
	if req.BeforeRevision != nil && req.BeforeRevision.Validate() != nil {
		return port.WriteOutcome{}, failure("invalid_params", "invalid compaction revision boundary")
	}
	if req.AfterID != nil && strings.TrimSpace(*req.AfterID) != *req.AfterID || req.AfterID != nil && *req.AfterID == "" {
		return port.WriteOutcome{}, failure("invalid_params", "afterId must be a nonempty record ID")
	}
	meta.Method, meta.DryRun = "admin.compact", meta.DryRun || req.DryRun
	if req.AfterID != nil {
		meta.CompactionAfterID = *req.AfterID
	}
	if req.Scope != nil {
		if err := req.Scope.Validate(); err != nil {
			return port.WriteOutcome{}, err
		}
		if _, err := req.ScopeBudget.normalized(); err != nil {
			return port.WriteOutcome{}, err
		}
		meta.ScopeCommitment = memberScopeIdentity(*req.Scope, req.ScopeBudget)
	}
	if !meta.DryRun {
		if outcome, found, err := s.replayCompaction(ctx, by, req, meta); found || err != nil {
			return outcome, err
		}
		if s.compaction.Summary == nil {
			return port.WriteOutcome{}, compactionUnavailable("a supplied summary provider is required")
		}
	}
	candidate, err := s.nextCompaction(ctx, by, req, meta.Project)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if req.Scope != nil {
		ctx = s.withMemberScope(ctx, by, meta, candidate.row.record.Ref, *req.Scope, req.ScopeBudget, false)
	}
	if meta.Scope != nil {
		meta.Project = ""
	}
	probe, err := s.authorizeCompaction(ctx, by, candidate.row.record.Ref, meta)
	if err != nil {
		return port.WriteOutcome{}, nameCompactionFailure(ctx, err, candidate.row.doc.ID, candidate.tier)
	}
	if meta.DryRun {
		// This is a selection preview, not a generated or committed summary.
		// The actual Writer has authorized the original row; no provider ran.
		probe.Commit.WouldCommit = true
		return probe, nil
	}
	text := make(map[string]string, len(candidate.text))
	for name, value := range candidate.text {
		text[name] = value
	}
	summary, err := s.compaction.Summary.Summary(ctx, CompactionInput{Ref: candidate.row.record.Ref, Revision: candidate.row.record.Revision, Tier: candidate.tier, ClosedAt: candidate.closedAt, Text: text})
	if err != nil {
		return port.WriteOutcome{}, compactionRefused(candidate, "supplied summary failed", false)
	}
	if !utf8.ValidString(summary) || len(summary) >= candidate.size {
		return port.WriteOutcome{}, compactionRefused(candidate, "summary must be valid text smaller than the original; pass afterId="+candidate.row.doc.ID+" to continue after this record", true)
	}
	state := compactionState{Format: "plug-compaction/1", Tier: candidate.tier, SourceRevision: candidate.row.record.Revision, BeforeRevision: req.BeforeRevision, Time: s.now().UTC(), OriginalSize: candidate.size}
	raw, err := json.Marshal(state)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	cs := compactionChangeSet(candidate.row, summary, raw, candidate.tier)
	outcome, err := s.apply(ctx, by, meta.Method, cs, meta, true)
	return outcome, nameCompactionFailure(ctx, err, candidate.row.doc.ID, candidate.tier)
}

func (s *Service) authorizeCompaction(ctx context.Context, by model.PrincipalRef, ref model.Ref, meta model.WriteMeta) (port.WriteOutcome, error) {
	// Authorization runs in the canonical pipeline before text is supplied to
	// the provider, and again with the actual changes and CAS before commit.
	meta.DryRun = true
	digest := sha256.Sum256([]byte(meta.Method + "\x00compaction-preflight\x00" + meta.IdempotencyKey))
	meta.IdempotencyKey = hex.EncodeToString(digest[:])
	return s.apply(ctx, by, meta.Method, model.ChangeSet{Ops: []model.Op{{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: map[string]any{}}}}}, meta, true)
}

func compactionChangeSet(row storedBead, summary string, state json.RawMessage, tier int) model.ChangeSet {
	fields := map[string]any{"description": summary}
	// Preserve an existing configured/imported level field as the same atomic
	// transition. Default records gain no new public field.
	if _, present := row.doc.Fields["compaction_level"]; present {
		fields["compaction_level"] = tier
	}
	for _, name := range compactionTextFields[1:] {
		if _, exists := row.doc.Fields[name]; exists {
			fields[name] = ""
		}
	}
	// Omitted branch and explicit branch zero name the same record, but
	// must produce one request digest across current and historical readers.
	ref := model.RefByID(row.record.Ref.ID, model.Natural64(0))
	return model.ChangeSet{Ops: []model.Op{
		{Kind: model.OpPatch, Patch: &model.PatchOp{Target: ref, Fields: fields}},
		{Kind: model.OpSetMeta, SetMeta: &model.SetMetaOp{Target: ref, Key: compactionMetadata, Value: state}},
	}, Expect: []model.Precondition{model.PreconditionByRevision(ref, row.record.Revision)}}
}

// compactionBefore is the selection order: closed time, then record ID.
func compactionBefore(aAt time.Time, aID string, bAt time.Time, bID string) bool {
	if aAt.Equal(bAt) {
		return aID < bID
	}
	return aAt.Before(bAt)
}

func (s *Service) nextCompaction(ctx context.Context, by model.PrincipalRef, req CompactionRequest, project string) (compactionCandidate, error) {
	if project == "" && model.ScopeFromContext(ctx) == nil {
		return compactionCandidate{}, failure("project_required", "supply a project")
	}
	thresholds := map[int]time.Duration{1: 30 * 24 * time.Hour, 2: 90 * 24 * time.Hour}
	for tier, days := range s.compaction.ThresholdDays {
		if (tier != 1 && tier != 2) || days <= 0 || uint64(days) > uint64(math.MaxInt64/int64(24*time.Hour)) {
			return compactionCandidate{}, compactionUnavailable("invalid compaction threshold")
		}
		thresholds[tier] = time.Duration(days) * 24 * time.Hour
	}
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return compactionCandidate{}, err
	}
	defer r.Close()
	var graph map[string]storedBead
	var scopeProject string
	if req.Scope != nil {
		scopeProject = project
		if err := s.AuthorizeScopeAt(ctx, by, r, *req.Scope.Model()); err != nil {
			return compactionCandidate{}, err
		}
		selected, selectErr := s.selectScope(ctx, r, project, req.Scope, req.ScopeBudget, false)
		if selectErr != nil {
			return compactionCandidate{}, selectErr
		}
		graph = selected.Rows
	} else {
		graph, err = s.ontology.scanBeads(ctx, r, s.identityVerifier)
	}
	if err != nil {
		return compactionCandidate{}, err
	}
	canRead := func(row storedBead) bool {
		return !MarkedNodeRequest(ctx) || s.authorizeNodeReference(ctx, by, r, row.record.Ref) == nil
	}
	candidates := []compactionCandidate{}
	now := s.now().UTC()
	for _, id := range sortedIDs(graph) {
		row := graph[id]
		if (req.Scope == nil && row.doc.Project != project) || req.BeforeRevision != nil && compareNatural(row.record.Revision, *req.BeforeRevision) >= 0 {
			continue
		}
		eff := s.ontology.effective(project)
		if eff.Edition2Mode() {
			if !eff.GIsCompletedStatus(row.doc.Type, state(row.doc).Status) {
				continue
			}
		} else {
			category, ok := eff.Category(state(row.doc).Status)
			if !ok || !category.Completed() {
				continue
			}
		}
		if !canRead(row) {
			continue
		}
		level, err := compactionLevel(row.doc)
		if err != nil {
			continue
		}
		if level >= 2 {
			continue
		}
		// A member with no text cannot be compacted. Avoid opening its
		// retained versions just to determine its position among other rows.
		if req.Scope != nil && !slices.ContainsFunc(compactionTextFields[:], func(field string) bool {
			value, exists := row.doc.Fields[field]
			return exists && value != ""
		}) {
			continue
		}
		closedAt, err := s.compactionClosedAt(ctx, by, r, row, scopeProject)
		if err != nil {
			return compactionCandidate{}, err
		}
		if closedAt.IsZero() || now.Before(closedAt) || now.Sub(closedAt) < thresholds[level+1] {
			continue
		}
		text, size, err := compactionText(row.doc)
		if err != nil {
			return compactionCandidate{}, err
		}
		if size == 0 {
			continue
		}
		candidates = append(candidates, compactionCandidate{row: row, tier: level + 1, closedAt: closedAt, text: text, size: size})
	}
	if req.AfterID != nil {
		// The cursor's position is the named record's own (closed time, ID),
		// resolved from the same snapshot whether or not it is still eligible.
		cursor, ok := graph[*req.AfterID]
		cursorAt := time.Time{}
		if ok && (req.Scope != nil || cursor.doc.Project == project) && canRead(cursor) {
			eff := s.ontology.effective(project)
			completed := false
			if eff.Edition2Mode() {
				completed = eff.GIsCompletedStatus(cursor.doc.Type, state(cursor.doc).Status)
			} else {
				category, known := eff.Category(state(cursor.doc).Status)
				completed = known && category.Completed()
			}
			if completed {
				if cursorAt, err = s.compactionClosedAt(ctx, by, r, cursor, scopeProject); err != nil {
					return compactionCandidate{}, err
				}
			}
		}
		if cursorAt.IsZero() {
			if req.Scope != nil {
				return compactionCandidate{}, failure("invalid_params", "afterId must name a closed member of the selected scope")
			}
			return compactionCandidate{}, failure("invalid_params", "afterId must name a closed record in this project")
		}
		after := candidates[:0]
		for _, candidate := range candidates {
			if compactionBefore(cursorAt, *req.AfterID, candidate.closedAt, candidate.row.doc.ID) {
				after = append(after, candidate)
			}
		}
		candidates = after
	}
	if len(candidates) == 0 {
		return compactionCandidate{}, compactionUnavailable("no eligible record before the revision boundary and after the cursor")
	}
	sort.Slice(candidates, func(i, j int) bool {
		return compactionBefore(candidates[i].closedAt, candidates[i].row.doc.ID, candidates[j].closedAt, candidates[j].row.doc.ID)
	})
	return candidates[0], nil
}

func compactionText(doc pipeline.Document) (map[string]string, int, error) {
	text, size := map[string]string{}, 0
	for _, name := range compactionTextFields {
		value, exists := doc.Fields[name]
		if !exists {
			continue
		}
		valueText, ok := value.(string)
		if !ok || !utf8.ValidString(valueText) || len(valueText) > math.MaxInt-size {
			return nil, 0, compactionUnavailable("compaction text is not valid")
		}
		text[name], size = valueText, size+len(valueText)
	}
	return text, size, nil
}

func readCompactionState(doc pipeline.Document) (compactionState, bool, error) {
	raw, present := doc.Metadata[compactionMetadata]
	if !present {
		return compactionState{}, false, nil
	}
	var value compactionState
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF || value.Format != "plug-compaction/1" || value.Tier < 1 || value.Tier > 2 || value.SourceRevision.Validate() != nil || value.Time.IsZero() || value.OriginalSize <= 0 {
		return compactionState{}, false, compactionUnavailable("invalid retained compaction state")
	}
	return value, true, nil
}

func compactionLevel(doc pipeline.Document) (int, error) {
	value, present, err := readCompactionState(doc)
	if err != nil {
		return 0, err
	}
	if present {
		return value.Tier, nil
	}
	if level, exists := doc.Fields["compaction_level"]; exists {
		raw, err := json.Marshal(level)
		var n int
		if err != nil || json.Unmarshal(raw, &n) != nil || n < 0 || n > 2 {
			return 0, compactionUnavailable("invalid source compaction level")
		}
		return n, nil
	}
	return 0, nil
}

func (s *Service) compactionRecordAt(ctx context.Context, by model.PrincipalRef, ref model.Ref, revision model.Revision, incarnation, scopeProject string) (storedBead, error) {
	r, err := s.reader(ctx, by, &AsOf{Revision: revision, Incarnation: incarnation})
	if err != nil {
		return storedBead{}, historyGone(err)
	}
	defer r.Close()
	record, err := historyRecord(ctx, r, ref)
	if err != nil {
		return storedBead{}, err
	}
	if record == nil || record.Kind != "bead" {
		return storedBead{}, failure("not_found", "compaction version was not found")
	}
	decode := s.beadReadDecoder(ctx, r, true)
	if scopeProject != "" {
		_, catalog, err := s.scopeSource(ctx, r, scopeProject)
		if err != nil {
			return storedBead{}, err
		}
		decode = s.scopedBeadDecoder(ctx, r, true, catalog.Effective(scopeProject))
	}
	doc, err := decode(*record)
	if err != nil || doc.ID != ref.ID {
		return storedBead{}, failure("internal_error", "invalid compaction history record")
	}
	return storedBead{record: *record, doc: doc}, nil
}

func (s *Service) compactionClosedAt(ctx context.Context, by model.PrincipalRef, r driver.Reader, row storedBead, scopeProject string) (time.Time, error) {
	// Imports may carry an explicit close timestamp. A missing/invalid imported
	// timestamp is never fabricated from restore time or the row's last edit.
	if raw, present := row.doc.Fields["closed_at"]; present {
		text, ok := raw.(string)
		if !ok {
			return time.Time{}, nil
		}
		at, err := time.Parse(time.RFC3339Nano, text)
		if err != nil {
			return time.Time{}, nil
		}
		return at.UTC(), nil
	}
	// Ordinary Plug closes have a proven transition timestamp in permanent
	// history. It is the header clock, bound into SQL, not database wall time.
	// A terminal first/base image alone does not prove when a close happened.
	versions, err := historyVersions(ctx, r, row.record.Ref)
	if err != nil {
		return time.Time{}, err
	}
	var closedAt time.Time
	known, wasClosed := false, false
	for _, version := range versions {
		if version.Deleted {
			known, wasClosed, closedAt = false, false, time.Time{}
			continue
		}
		prior, err := s.compactionRecordAt(ctx, by, row.record.Ref, version.Revision, r.Snapshot().Incarnation, scopeProject)
		if err != nil {
			return time.Time{}, err
		}
		project := prior.doc.Project
		if scopeProject != "" && prior.doc.Name != "" {
			project = scopeProject
		}
		eff := s.ontology.effective(project)
		closed := false
		if eff.Edition2Mode() {
			closed = eff.GIsCompletedStatus(prior.doc.Type, state(prior.doc).Status)
		} else {
			category, ok := eff.Category(state(prior.doc).Status)
			closed = ok && category.Completed()
		}
		if !closed {
			closedAt = time.Time{}
		} else if known && !wasClosed {
			closedAt = version.CreatedAt.UTC()
		}
		known, wasClosed = true, closed
	}
	return closedAt, nil
}

func (s *Service) ordinaryWriteReceipt(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta) (*driver.IdempotencyRecord, string, error) {
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		return nil, "", failure("invalid_params", "invalid principal")
	}
	agent := meta.AgentLabel
	if agent == "" {
		agent = meta.Agent
	}
	if by.Kind != "anonymous" {
		agent = ""
	}
	entry, err := r.IdempotencyByKey(ctx, principal, agent, meta.Method, meta.IdempotencyKey)
	return entry, r.Snapshot().Incarnation, mapped(err)
}

func (s *Service) replayCompaction(ctx context.Context, by model.PrincipalRef, req CompactionRequest, meta model.WriteMeta) (port.WriteOutcome, bool, error) {
	entry, incarnation, err := s.ordinaryWriteReceipt(ctx, by, meta)
	if err != nil || entry == nil {
		return port.WriteOutcome{}, false, err
	}
	if len(entry.Commit.Results) != 2 || !historyRefEqual(entry.Commit.Results[0].Ref, entry.Commit.Results[1].Ref) {
		return port.WriteOutcome{}, true, failure("internal_error", "invalid compaction receipt")
	}
	ref := entry.Commit.Results[0].Ref
	tier := 0
	nameReplayFailure := func(err error) error {
		if MarkedNodeRequest(ctx) {
			return nameCompactionFailure(ctx, err, ref.ID, tier)
		}
		return err
	}
	scopeProject := ""
	if req.Scope != nil {
		scopeProject = meta.Project
	}
	after, err := s.compactionRecordAt(ctx, by, ref, entry.Commit.Revision, incarnation, scopeProject)
	if err != nil {
		return port.WriteOutcome{}, true, nameReplayFailure(err)
	}
	value, present, err := readCompactionState(after.doc)
	if err != nil || !present {
		return port.WriteOutcome{}, true, nameReplayFailure(compactionUnavailable("compaction receipt has no retained source"))
	}
	tier = value.Tier
	if (value.BeforeRevision == nil) != (req.BeforeRevision == nil) || value.BeforeRevision != nil && value.BeforeRevision.String() != req.BeforeRevision.String() {
		return port.WriteOutcome{}, true, nameReplayFailure(failure("idempotency_key_reused", "compaction revision boundary changed"))
	}
	before, err := s.compactionRecordAt(ctx, by, after.record.Ref, value.SourceRevision, incarnation, scopeProject)
	if err != nil {
		return port.WriteOutcome{}, true, nameReplayFailure(err)
	}
	summary, ok := after.doc.Fields["description"].(string)
	if !ok {
		return port.WriteOutcome{}, true, nameReplayFailure(compactionUnavailable("compaction receipt summary is unavailable"))
	}
	// History reconstruction may reorder JSON object members. Re-encode the
	// typed state exactly as on first admission before hashing the Writer request.
	raw, err := json.Marshal(value)
	if err != nil {
		return port.WriteOutcome{}, true, nameReplayFailure(err)
	}
	cs := compactionChangeSet(before, summary, raw, value.Tier)
	if req.Scope != nil {
		// Only the recorded target can replay; do not select or write a new member.
		ctx = s.withMemberScope(ctx, by, meta, ref, *req.Scope, req.ScopeBudget, true)
	}
	if meta.Scope != nil {
		meta.Project = ""
	}
	outcome, err := s.apply(ctx, by, meta.Method, cs, meta, true)
	return outcome, true, nameReplayFailure(err)
}

// CompactionRevertDigest binds D32 proof to this store incarnation and exact
// request. Proof bytes are excluded so a retry can use a fresh issued proof.
func CompactionRevertDigest(req CompactionRevertRequest, meta model.WriteMeta, incarnation string) (string, error) {
	raw, err := json.Marshal(struct {
		Ref                          model.Ref
		Base                         model.Revision
		Expect                       []model.Precondition
		Incarnation, Project, Return string
		DryRun                       bool
	}{req.Ref, req.BaseRevision, req.Expect, incarnation, meta.Project, meta.Return, meta.DryRun})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func (s *Service) RevertCompactionWithOutcome(ctx context.Context, by model.PrincipalRef, req CompactionRevertRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	if err := namedRef(req.Ref); err != nil {
		return port.WriteOutcome{}, err
	}
	if req.BaseRevision.Validate() != nil || req.Expect == nil {
		return port.WriteOutcome{}, failure("invalid_params", "base revision and expectations are required")
	}
	if err := s.admit(ctx, by); err != nil {
		return port.WriteOutcome{}, err
	}
	storeMeta, err := s.store.Meta(ctx)
	if err != nil {
		return port.WriteOutcome{}, mapped(err)
	}
	digest, err := CompactionRevertDigest(req, meta, storeMeta.Incarnation)
	if err != nil {
		return port.WriteOutcome{}, failure("invalid_params", "invalid revert expectations")
	}
	if s.compaction.VerifyPresence == nil || s.compaction.VerifyPresence(ctx, "history.revert", digest, req.HumanPresence) != nil {
		return port.WriteOutcome{}, failure("human_presence_required", "a trusted digest-bound human presence proof is required")
	}
	meta.Method = "history.revert"
	if _, err := s.authorizeCompaction(ctx, by, req.Ref, meta); err != nil {
		return port.WriteOutcome{}, err
	}
	base, err := s.compactionRecordAt(ctx, by, req.Ref, req.BaseRevision, storeMeta.Incarnation, "")
	if err != nil {
		return port.WriteOutcome{}, err
	}
	value, present, err := readCompactionState(base.doc)
	if err != nil || !present {
		return port.WriteOutcome{}, compactionUnavailable("selected base is not a reversible compaction version")
	}
	original, err := s.compactionRecordAt(ctx, by, req.Ref, value.SourceRevision, storeMeta.Incarnation, "")
	if err != nil {
		return port.WriteOutcome{}, err
	}
	if original.doc.Project != meta.Project || base.doc.Project != meta.Project || original.doc.Type != base.doc.Type {
		return port.WriteOutcome{}, compactionUnavailable("compaction source identity changed")
	}
	// The selected row must be the immediate successor of the retained source,
	// rather than an arbitrary later user edit which happens to keep metadata.
	r, err := s.reader(ctx, by, &AsOf{Revision: req.BaseRevision, Incarnation: storeMeta.Incarnation})
	if err != nil {
		return port.WriteOutcome{}, historyGone(err)
	}
	versions, versionsErr := historyVersions(ctx, r, req.Ref)
	_ = r.Close()
	if versionsErr != nil {
		return port.WriteOutcome{}, versionsErr
	}
	found := false
	for i := 1; i < len(versions); i++ {
		if versions[i-1].Revision.String() == value.SourceRevision.String() && versions[i].Revision.String() == base.record.Revision.String() {
			found = !versions[i-1].Deleted && !versions[i].Deleted
			break
		}
	}
	if !found {
		return port.WriteOutcome{}, compactionUnavailable("selected version is not the compaction successor")
	}
	fields := map[string]any{}
	expects := append([]model.Precondition{}, req.Expect...)
	revertFields := append(append([]string{}, compactionTextFields[:]...), "compaction_level")
	for _, name := range revertFields {
		old, oldPresent := original.doc.Fields[name]
		after, afterPresent := base.doc.Fields[name]
		oldHash, err := pipeline.FieldHash(old)
		if err != nil {
			return port.WriteOutcome{}, err
		}
		afterHash, err := pipeline.FieldHash(after)
		if err != nil {
			return port.WriteOutcome{}, err
		}
		if oldPresent == afterPresent && oldHash == afterHash {
			continue
		}
		fields[name] = old
		expects = append(expects, model.PreconditionByHash(req.Ref, "fields."+name, afterHash))
	}
	var metadata any
	decoder := json.NewDecoder(bytes.NewReader(base.doc.Metadata[compactionMetadata]))
	decoder.UseNumber()
	if decoder.Decode(&metadata) != nil {
		return port.WriteOutcome{}, compactionUnavailable("compaction metadata is unavailable")
	}
	hash, err := pipeline.FieldHash(metadata)
	if err != nil {
		return port.WriteOutcome{}, err
	}
	expects = append(expects, model.PreconditionByHash(req.Ref, "metadata."+compactionMetadata, hash))
	priorState := original.doc.Metadata[compactionMetadata]
	if len(priorState) == 0 {
		priorState = json.RawMessage("null")
	}
	cs := model.ChangeSet{Ops: []model.Op{
		{Kind: model.OpPatch, Patch: &model.PatchOp{Target: req.Ref, Fields: fields}},
		{Kind: model.OpSetMeta, SetMeta: &model.SetMetaOp{Target: req.Ref, Key: compactionMetadata, Value: priorState}},
	}, Expect: expects}
	outcome, err := s.apply(ctx, by, meta.Method, cs, meta, true)
	var typed *model.Error
	if errors.As(err, &typed) && typed.Data.Code == "precondition_failed" {
		details := map[string]any{"reason": "revert"}
		for name, value := range typed.Data.Details {
			if name != "reason" {
				details[name] = value
			}
		}
		return port.WriteOutcome{}, &model.Error{Data: model.ErrorData{Code: "precondition_failed", Details: details}}
	}
	return outcome, err
}
