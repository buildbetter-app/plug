package ontologyops

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"sort"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologymigration"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Plan replaces the requested base or project overlay document. Type mappings
// use the existing planner; directives embedded in documents remain invalid.
func (s *Service) Plan(ctx context.Context, by model.PrincipalRef, req PlanRequest) (PlanResult, error) {
	overlayKey, _, err := resolveManagementTarget(req.Target, req.Project)
	if err != nil {
		return PlanResult{}, err
	}
	meta, r, err := s.reader(ctx, by, nil)
	if err != nil {
		return PlanResult{}, err
	}
	defer r.Close()
	current, err := s.readSource(ctx, by, r, overlayKey, meta.StoreID)
	if err != nil {
		return PlanResult{}, err
	}
	if err = current.valid(); err != nil {
		return PlanResult{}, err
	}
	if err := s.authorizeSource(ctx, by, current); err != nil {
		return PlanResult{}, err
	}
	if s.cfg.ValidatingPre == nil {
		return PlanResult{}, failure("invalid_params", "planning requires the actual validating-pre inventory or an explicit no-bindings host declaration")
	}
	catalog, err := s.rowCatalog(ctx, r, current.compiled)
	if err != nil {
		return PlanResult{}, err
	}
	if err := s.checkExpect(ctx, by, r, catalog, req.Expect, true); err != nil {
		return PlanResult{}, err
	}
	var candidate service.OntologySource
	var compiled ontology.Snapshot
	var edition2Body json.RawMessage
	if current.edition2Env != nil {
		rawCand, _, candSnap, err := buildCandidateEdition2Envelope(current.edition2Raw, current.edition2Env, req.Target, overlayKey, req.Document)
		if err != nil {
			return PlanResult{}, err
		}
		edition2Body = json.RawMessage(rawCand)
		compiled = candSnap
	} else {
		document, err := ontology.Decode(req.Document)
		if err != nil {
			return PlanResult{}, failure("invalid_params", "candidate ontology cannot be decoded: "+err.Error())
		}
		// Clone through the adopted source codec; neither caller edits nor plugin
		// callbacks may retarget the candidate after compilation.
		raw, err := service.MarshalOntologySource(current.document)
		if err != nil {
			return PlanResult{}, err
		}
		candidate, err = service.DecodeOntologySource(raw)
		if err != nil {
			return PlanResult{}, err
		}
		if overlayKey == "" {
			candidate.Base = document
		} else {
			if candidate.Overlays == nil {
				candidate.Overlays = map[string]ontology.Document{}
			}
			candidate.Overlays[overlayKey] = document
		}
		compile := candidate.Compile
		if s.cfg.Coverage != nil {
			compile = candidate.Candidate
		}
		var problems []ontology.Problem
		compiled, problems = compile(current.guard.Revision)
		if len(problems) != 0 {
			if problem := problems[0]; problem.Code == model.CodeUnsupported {
				return PlanResult{}, failure(problem.Code, problem.Path+": "+problem.Message)
			}
			return PlanResult{}, failure("invalid_params", "candidate ontology does not compile")
		}
		if catalog.identity {
			if err := compiled.ValidateTitleAliases(); err != nil {
				return PlanResult{}, failure("invalid_params", err.Error())
			}
		}
		if err := validateKeyContinuity(current.document, current.compiled, candidate, compiled, s.cfg.Coverage != nil); err != nil {
			return PlanResult{}, err
		}
	}
	revision, err := current.guard.Revision.Uint64()
	if err != nil || revision == math.MaxUint64 {
		return PlanResult{}, failure("invalid_params", "ontology source revision has no supported successor")
	}
	directives := make([]ontologymigration.Directive, 0, len(req.TypeMappings))
	for _, mapping := range req.TypeMappings {
		if mapping.Kind != string(ontologymigration.MapType) {
			return PlanResult{}, failure("invalid_params", "typeMappings accepts only map_type")
		}
		directives = append(directives, ontologymigration.Directive{ID: mapping.ID, Kind: ontologymigration.MapType, Target: mapping.Target, From: mapping.From, To: mapping.To})
	}
	plan, err := ontologymigration.Build(ctx, ontologymigration.Request{
		Current:    ontologymigration.Version{Revision: current.guard.Revision, Snapshot: current.compiled},
		Candidate:  ontologymigration.Version{Revision: model.Natural64(revision + 1), Snapshot: compiled},
		Directives: directives,
		Target:     req.Target,
	}, rowSource{s: s, by: by, r: r, catalog: catalog, current: current, candidate: compiled, graph: &storedGraph{}, checkDisclosure: true}, s.cfg.ValidatingPre)
	if err != nil {
		return PlanResult{}, mapped(err)
	}
	// The narrow public mapping input uses the planner's own refusal. Invalid
	// directives can refuse before row inventory exists; do not present those
	// input errors as a stale retained plan. No refused plan can be retained.
	if len(req.TypeMappings) != 0 {
		for _, refusal := range plan.Report().Refusals {
			if refusal.Code == "invalid_params" {
				return PlanResult{}, failure("invalid_params", refusal.Message)
			}
		}
	}
	artifact := PlannedRevision{StoreID: meta.StoreID, Incarnation: r.Snapshot().Incarnation, BaseRevision: *r.Snapshot().At, Principal: by, Project: overlayKey, Target: req.Target, Source: current.guard, Document: candidate, Edition2Body: edition2Body, Expect: req.Expect, Migration: plan.Report(), Ready: plan.Ready()}
	if artifact.Expect == nil {
		artifact.Expect = []model.Precondition{}
	}
	if len(edition2Body) == 0 && s.cfg.Coverage != nil && ontology.RequiresInventory(current.document, candidate, current.compiled, compiled) {
		if current.rebuild || !equalJSON(current.document, candidate) || artifact.Migration.Affected != 0 {
			head, err := artifact.BaseRevision.Uint64()
			if err != nil || head == math.MaxUint64 {
				return PlanResult{}, failure("invalid_params", "ontology publication has no supported successor")
			}
			publication := model.Natural64(head + 1)
			artifact.Document.CoverageRevision = &publication
		}
		if !artifact.Ready {
			return PlanResult{}, failure("ontology_guard_failed", "inventory certification requires a valid complete migration")
		}
		protected, _, err := s.protectedRequest(ctx, by, artifact)
		if err != nil {
			return PlanResult{}, err
		}
		publication, err := s.cfg.Coverage(ctx, protected)
		if err != nil {
			return PlanResult{}, mapped(err)
		}
		if publication == nil {
			return PlanResult{}, failure(model.CodeUnsupported, "protected coverage is unavailable")
		}
		artifact.CoverageDigest, err = publication.Digest()
		if err != nil {
			return PlanResult{}, err
		}
	}
	artifact.Digest, err = digest(artifact)
	if err != nil {
		return PlanResult{}, err
	}
	encoded, err := json.Marshal(artifact)
	if err != nil {
		return PlanResult{}, err
	}
	artifact, err = decodePlan(encoded)
	if err != nil {
		return PlanResult{}, err
	}
	// Re-read authoritative state after callbacks. A source or row change
	// during planning produces a stale refusal, not an apparently current plan.
	if err := s.revalidate(ctx, by, artifact); err != nil {
		return PlanResult{}, err
	}
	var protectedBytes []byte
	if artifact.Ready && s.cfg.ProtectedApplier != nil {
		protected, _, err := s.protectedRequest(ctx, by, artifact)
		if err != nil {
			return PlanResult{}, err
		}
		protectedBytes, err = json.Marshal(protected)
		if err != nil {
			return PlanResult{}, err
		}
	}
	if err := s.authorizePlan(ctx, by, artifact); err != nil {
		return PlanResult{}, err
	}
	if artifact.Ready {
		s.mu.Lock()
		if _, exists := s.plans[artifact.Digest]; !exists {
			if len(s.order) == s.cfg.MaxPlans {
				delete(s.plans, s.order[0])
				s.order = s.order[1:]
			}
			s.order = append(s.order, artifact.Digest)
			s.plans[artifact.Digest] = retainedPlan{bytes: encoded, protected: protectedBytes}
		}
		s.mu.Unlock()
	}
	violations := []model.Violation{}
	for _, refusal := range artifact.Migration.Refusals {
		violations = append(violations, model.Violation{Guard: string(refusal.Code), Message: refusal.Message, Details: map[string]any{"row": refusal.Row, "reason": refusal.Reason}})
	}
	for _, row := range artifact.Migration.Rows {
		for _, finding := range row.Findings {
			if finding.Disposition == "" {
				violations = append(violations, model.Violation{Guard: string(finding.Violation.Code), Message: finding.Violation.Message, Details: map[string]any{"id": finding.ID, "row": row.Before.State.ID, "field": finding.Violation.Field, "subscriber": finding.Subscriber}})
			}
		}
	}
	return PlanResult{PlanDigest: artifact.Digest, BaseRevision: artifact.BaseRevision, Changes: artifact, Violations: violations, Warnings: []model.Warning{}, RequiresHuman: true}, nil
}

func decodePlan(raw []byte) (PlannedRevision, error) {
	var plan PlannedRevision
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	err := decoder.Decode(&plan)
	return plan, err
}

func planDigest(plan PlannedRevision) (string, error) {
	copy := plan
	copy.Digest = ""
	return digest(copy)
}

// Planned retrieves a detached admitted report for this exact caller and
// rechecks its source bytes/revision/digest, complete rows, CAS, incarnation and
// validating-pre manifest. It is a read seam, never an apply permit. Retention
// is process-local and bounded; restart or eviction requires replanning.
func (s *Service) Planned(ctx context.Context, by model.PrincipalRef, digest string) (PlannedRevision, error) {
	s.mu.Lock()
	retained, exists := s.plans[digest]
	s.mu.Unlock()
	if !exists {
		return PlannedRevision{}, failure("ontology_plan_stale", "plan is absent, evicted, refused or from a previous process")
	}
	plan, err := decodePlan(retained.bytes)
	if err != nil {
		return PlannedRevision{}, err
	}
	if plan.Digest != digest {
		return PlannedRevision{}, failure("ontology_plan_stale", "retained ontology plan digest does not match its key")
	}
	if err := s.revalidate(ctx, by, plan); err != nil {
		return PlannedRevision{}, err
	}
	if err := s.authorizePlan(ctx, by, plan); err != nil {
		return PlannedRevision{}, err
	}
	return plan, nil
}

func (s *Service) authorizePlan(ctx context.Context, by model.PrincipalRef, plan PlannedRevision) error {
	if s.cfg.AuthorizeDisclosure == nil {
		return nil
	}
	refs := make([]model.ResourceRef, 0, 1+len(plan.Expect)+len(plan.Migration.Rows))
	refs = append(refs, model.ResourceRef{Kind: "ontology", Ref: plan.Source.Ref})
	for _, condition := range plan.Expect {
		refs = append(refs, model.ResourceRef{Ref: condition.Ref})
	}
	for _, row := range plan.Migration.Rows {
		refs = append(refs, model.ResourceRef{Kind: "bead", Ref: model.RefByID(row.Before.State.ID, "0")})
	}
	return s.authorizeDisclosure(ctx, by, refs)
}

func (s *Service) revalidate(ctx context.Context, by model.PrincipalRef, plan PlannedRevision) error {
	computed, err := planDigest(plan)
	if err != nil || computed != plan.Digest {
		return failure("ontology_plan_stale", "retained ontology plan failed its digest check")
	}
	want, err := digest(plan.Principal)
	if err != nil {
		return err
	}
	got, err := digest(by)
	if err != nil || got != want {
		return failure("ontology_plan_stale", "plan belongs to a different principal context")
	}
	meta, r, err := s.reader(ctx, by, nil)
	if err != nil {
		return err
	}
	defer r.Close()
	if meta.StoreID != plan.StoreID || r.Snapshot().Incarnation != plan.Incarnation {
		return failure("ontology_plan_stale", "plan belongs to a different store incarnation")
	}
	src, err := s.readSource(ctx, by, r, plan.Project, meta.StoreID)
	if err != nil {
		return err
	}
	if !sameRef(src.guard.Ref, plan.Source.Ref) || src.guard.Revision.String() != plan.Source.Revision.String() || src.guard.BodyHash != plan.Source.BodyHash || src.guard.Digest != plan.Source.Digest {
		return failure("ontology_plan_stale", "protected ontology source changed")
	}
	if err := s.authorizeSource(ctx, by, src); err != nil {
		return err
	}
	catalog, err := s.rowCatalog(ctx, r, src.compiled)
	if err != nil {
		return err
	}
	if err := s.checkExpect(ctx, by, r, catalog, plan.Expect, false); err != nil {
		return err
	}
	rows, err := (rowSource{s: s, by: by, r: r, catalog: catalog, current: src}).Inventory(ctx)
	if err != nil {
		return err
	}
	if rows.RowsDigest != plan.Migration.Inventory.RowsDigest || rows.Count.String() != plan.Migration.Inventory.Count.String() {
		return failure("ontology_plan_stale", "complete bead row inventory changed")
	}
	if s.cfg.ValidatingPre == nil {
		return failure("ontology_plan_stale", "validating-pre binding inventory is unavailable")
	}
	manifest, err := s.cfg.ValidatingPre.Inventory(ctx, plan.Migration.Candidate)
	if err != nil {
		return mapped(err)
	}
	manifestDigest, err := ontologymigration.BindingsDigest(manifest.Candidate, manifest.Bindings)
	if err != nil || manifestDigest != manifest.Digest || manifest.Digest != plan.Migration.PreInventory.Digest || manifest.Candidate != plan.Migration.Candidate {
		return failure("ontology_plan_stale", "validating-pre binding inventory changed")
	}
	if plan.CoverageDigest != "" {
		if s.cfg.Coverage == nil {
			return failure("ontology_plan_stale", "protected inventory is unavailable")
		}
		protected, _, err := s.protectedRequest(ctx, by, plan)
		if err != nil {
			return err
		}
		p, err := s.cfg.Coverage(ctx, protected)
		if err != nil {
			return mapped(err)
		}
		if p == nil {
			return failure("ontology_plan_stale", "protected inventory is unavailable")
		}
		hash, err := p.Digest()
		if err != nil || hash != plan.CoverageDigest {
			return failure("ontology_plan_stale", "protected provider or graph inventory changed")
		}
	}
	return s.admit(ctx, by)
}

// A3 permits display-name edits and migration-like definition changes, but
// elements are archived, never removed or reused. Candidate-local compilation
// cannot detect a key that disappeared or was resurrected between revisions.
// Compare the base separately, then each effective project: removing an
// overlay must not silently unarchive a base element in that project.
func validateKeyContinuity(beforeSource service.OntologySource, before ontology.Snapshot, afterSource service.OntologySource, after ontology.Snapshot, certifying bool) error {
	projects := map[string]bool{"": true}
	for project := range beforeSource.Overlays {
		projects[project] = true
	}
	for project := range afterSource.Overlays {
		projects[project] = true
	}
	ordered := make([]string, 0, len(projects))
	for project := range projects {
		ordered = append(ordered, project)
	}
	sort.Strings(ordered)
	for _, project := range ordered {
		old, next := before.Effective(project).Document(), after.Effective(project).Document()
		path := "base"
		if project != "" {
			path = "projects." + project
		}
		for _, err := range []error{
			definitionContinuity(old.Statuses, next.Statuses, func(v ontology.Status) bool { return v.Archived }, path+".statuses"),
			definitionContinuity(old.Workflows, next.Workflows, func(v ontology.Workflow) bool { return v.Archived }, path+".workflows"),
			definitionContinuity(old.Types, next.Types, func(v ontology.Type) bool { return v.Archived }, path+".types"),
			definitionContinuity(old.EdgeKinds, next.EdgeKinds, func(v ontology.EdgeKind) bool { return v.Archived }, path+".edge_kinds"),
			definitionContinuity(old.ScopeTypes, next.ScopeTypes, func(v ontology.ScopeType) bool { return v.Archived }, path+".scope_types"),
			definitionContinuity(old.ScopeRelations, next.ScopeRelations, func(v ontology.ScopeRelation) bool { return v.Archived }, path+".scope_relations"),
			definitionContinuity(old.GateKinds, next.GateKinds, func(v ontology.GateKind) bool { return v.Archived }, path+".gate_kinds"),
		} {
			if err != nil {
				return err
			}
		}
		// An already stored workflow-only edge can use an undeclared kind.
		// Its source never appears in the durable bead inventory. Admitting
		// even a new declaration requires checkpoint validation and a fence
		// covering the same generation at protected publication.
		if !certifying && (!equalJSON(old.EdgeKinds, next.EdgeKinds) || !equalJSON(old.ScopeTypes, next.ScopeTypes) || !equalJSON(old.ScopeRelations, next.ScopeRelations)) {
			return failure(model.CodeUnsupported, path+".edge_kinds: changing relation schemas requires certified workflow checkpoint inventory")
		}
	}
	return nil
}

func definitionContinuity[T any](before, after map[string]T, archived func(T) bool, path string) error {
	keys := make([]string, 0, len(before))
	for key := range before {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		next, exists := after[key]
		if !exists {
			return failure("invalid_params", path+"."+key+": elements must be archived, never removed")
		}
		if archived(before[key]) && !archived(next) {
			return failure("invalid_params", path+"."+key+": archived keys cannot be reused")
		}
	}
	return nil
}

func (s *Service) checkExpect(ctx context.Context, by model.PrincipalRef, r driver.Reader, catalog rowCatalog, expect []model.Precondition, disclose bool) error {
	for _, condition := range expect {
		if condition.Validate() != nil || !condition.Ref.IsID() || !condition.Ref.Branch.IsZero() {
			return failure("invalid_params", "ontology plan CAS requires resolved branch-zero references")
		}
		if disclose {
			if err := s.authorizeDisclosure(ctx, by, []model.ResourceRef{{Ref: condition.Ref}}); err != nil {
				return err
			}
		}
		rows, err := r.Get(ctx, []model.Ref{condition.Ref})
		if err != nil {
			return mapped(err)
		}
		if len(rows) != 1 {
			return failure("ontology_plan_stale", "expected record is absent")
		}
		project := ""
		var doc pipeline.Document
		if rows[0].Kind == "bead" {
			doc, err = catalog.decode(rows[0])
			if err != nil {
				return failure("invalid_params", "expected bead image is invalid")
			}
			project = doc.Project
		}
		if err := s.authorize(ctx, by, condition.Ref, rows[0].Kind, project); err != nil {
			return err
		}
		if condition.Revision != nil {
			if condition.Revision.String() != rows[0].Revision.String() {
				return failure("ontology_plan_stale", "expected record revision changed")
			}
			continue
		}
		if rows[0].Kind != "bead" || condition.Field == "" || condition.Hash == "" {
			return failure("invalid_params", "field CAS is supported only for bead fields; use revision CAS for protected sources")
		}
		hash, err := pipeline.FieldHash(doc.FieldValue(strings.TrimPrefix(condition.Field, "fields.")))
		if err != nil {
			return err
		}
		if hash != condition.Hash {
			return failure("ontology_plan_stale", "expected field hash changed")
		}
	}
	return nil
}
