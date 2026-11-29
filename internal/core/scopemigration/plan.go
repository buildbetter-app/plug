package scopemigration

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

func checkSource(input Input, cfg Config, snap ontology.Snapshot) (ontology.Source, error) {
	old, err := ontology.DecodeSource(input.SourceOntologyBody)
	if err != nil {
		return ontology.Source{}, fmt.Errorf("source ontology is invalid")
	}
	if _, problems := old.Candidate(model.Natural64(input.Pins.OntologyRevision)); len(problems) > 0 {
		return ontology.Source{}, fmt.Errorf("installed source ontology is invalid: %s", problems[0].Message)
	}
	candidate, err := ontology.DecodeSource(cfg.TargetOntologyBody)
	r := model.Natural64(input.Pins.Head + 1)
	if err != nil || candidate.MigrationRevision == nil || candidate.MigrationRevision.String() != r.String() {
		return ontology.Source{}, fmt.Errorf("target ontology must carry the exact cutover revision")
	}
	compiled, problems := candidate.Candidate(r)
	if len(problems) > 0 || compiled.Digest() != input.Pins.OntologyDigest || snap.Digest() != compiled.Digest() {
		return ontology.Source{}, fmt.Errorf("target ontology digest does not match the pinned compiled declarations")
	}
	if err := compiled.ValidateTitleAliases(); err != nil {
		return ontology.Source{}, err
	}
	return candidate, nil
}

type builder struct {
	plan            Plan
	input           inventory
	cfg             Config
	ontology        ontology.Snapshot
	targets         map[string]NodeRef
	usedAssignments map[string]bool
	bySource        map[string]Edge
	relations       map[string]ontology.ScopeRelation
	declarations    map[string]ontology.Document
}

func Build(input Input, cfg Config, snapshot ontology.Snapshot) (Plan, error) {
	scan, err := scanInput(input)
	if err != nil {
		return Plan{}, err
	}
	candidate, err := checkSource(input, cfg, snapshot)
	if err != nil {
		return Plan{}, err
	}
	if cfg.Time.IsZero() {
		return Plan{}, fmt.Errorf("migration changeset timestamp required")
	}
	cfg.Time = cfg.Time.UTC()
	cfg.SourceTypes = slices.Clone(cfg.SourceTypes)
	slices.Sort(cfg.SourceTypes)
	if !named(cfg.Relation) || !named(cfg.EdgeKind) || !named(cfg.TargetType) || len(cfg.SourceTypes) == 0 || len(slices.Compact(slices.Clone(cfg.SourceTypes))) != len(cfg.SourceTypes) {
		return Plan{}, fmt.Errorf("invalid migration relation selection")
	}
	configDigest, err := valueHash(cfg)
	if err != nil {
		return Plan{}, err
	}
	b := builder{input: scan, cfg: cfg, ontology: snapshot, targets: map[string]NodeRef{}, usedAssignments: map[string]bool{}, bySource: map[string]Edge{}, relations: map[string]ontology.ScopeRelation{}, declarations: map[string]ontology.Document{}}
	b.plan.Commitment = Commitment{Class: Class, Pins: scan.pins, SourceDigest: scan.digest, Revision: scan.pins.Head + 1, ConfigDigest: configDigest, TargetOntologyDigest: bytesHash(cfg.TargetOntologyBody)}
	for _, key := range []string{MappingID, MarkerID} {
		if err := b.reserve(key); err != nil {
			return Plan{}, err
		}
	}
	for id, name := range cfg.Assignments {
		if !named(id) || !named(name) {
			return Plan{}, fmt.Errorf("invalid explicit assignment")
		}
		scan.names[name] = true
	}
	if len(cfg.Targets) != len(scan.names) {
		return Plan{}, fmt.Errorf("source name mapping is incomplete or contains extra keys")
	}
	// An empty graph still needs a declared migration relation. A relation
	// authored only in an overlay is as valid as one inherited from base.
	declared := false
	for _, name := range append([]string{""}, slices.Sorted(maps.Keys(candidate.Overlays))...) {
		if _, err := b.relation(name); err == nil {
			declared = true
			break
		}
	}
	if !declared {
		return Plan{}, fmt.Errorf("no effective declaration matches migration relation %q", cfg.Relation)
	}
	for _, name := range slices.Sorted(maps.Keys(scan.names)) {
		target, ok := cfg.Targets[name]
		if !ok {
			return Plan{}, fmt.Errorf("missing target for exact source name %q", name)
		}
		if err := b.addTarget(name, target); err != nil {
			return Plan{}, err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(scan.current)) {
		v := scan.current[id]
		row, err := readLegacy(id, v.Body)
		if err != nil {
			return Plan{}, err
		}
		if err := b.addOrdinary(v, row); err != nil {
			return Plan{}, err
		}
	}
	if err := b.addProviders(); err != nil {
		return Plan{}, err
	}
	if len(b.usedAssignments) != len(cfg.Assignments) {
		return Plan{}, fmt.Errorf("assignment for absent, already assigned or ineligible item")
	}
	for _, id := range slices.Sorted(maps.Keys(b.bySource)) {
		edge := b.bySource[id]
		key := edgeID(edge)
		if err := b.reserve(key); err != nil {
			return Plan{}, err
		}
		raw, err := json.Marshal(edge)
		if err != nil {
			return Plan{}, err
		}
		b.plan.Edges = append(b.plan.Edges, edge)
		b.plan.Changes = append(b.plan.Changes, Change{Kind: "edge", ID: key, After: raw})
	}
	mapping, err := json.Marshal(MappingImage{ProviderNodes: scan.providerNodes, Partitions: scan.partitions, Relation: cfg.Relation, EdgeKind: cfg.EdgeKind, Bindings: b.plan.Mapping, History: scan.history, Routes: scan.routes})
	if err != nil {
		return Plan{}, err
	}
	b.plan.MappingDigest = bytesHash(mapping)
	b.plan.EdgesDigest, err = valueHash(b.plan.Edges)
	if err != nil {
		return Plan{}, err
	}
	b.plan.Changes = append(b.plan.Changes, Change{Kind: "migration", ID: MappingID, After: mapping}, Change{Kind: "ontology", ID: scan.pins.SourceOntologyID, FromRevision: scan.pins.OntologyRevision, Before: bytes.Clone(input.SourceOntologyBody), After: bytes.Clone(cfg.TargetOntologyBody)})
	slices.SortFunc(b.plan.Changes, func(a, c Change) int { return cmp.Or(cmp.Compare(a.Kind, c.Kind), cmp.Compare(a.ID, c.ID)) })
	b.plan.PlanDigest, err = planHash(b.plan)
	return b.plan, err
}

func (b *builder) reserve(key string) error {
	if !named(key) || key == b.input.pins.SourceOntologyID || b.input.occupied[key] {
		return fmt.Errorf("invalid, occupied or retired migration key %q", key)
	}
	b.input.occupied[key] = true
	return nil
}

func (b *builder) relation(project string) (ontology.ScopeRelation, error) {
	if cached, ok := b.relations[project]; ok {
		return cached, nil
	}
	e := b.ontology.Effective(project)
	r, ok := e.ScopeRelation(b.cfg.Relation)
	sources := slices.Clone(r.SourceTypes)
	slices.Sort(sources)
	if !ok || !r.Directed || r.EdgeKind != b.cfg.EdgeKind || !slices.Equal(sources, b.cfg.SourceTypes) {
		return r, fmt.Errorf("relation %q differs from the effective declaration for %q", b.cfg.Relation, project)
	}
	ok = false
	for _, key := range r.TargetScopeTypes {
		if t, yes := e.ScopeType(key); yes && t.NodeType == b.cfg.TargetType {
			ok = true
		}
	}
	if !ok {
		return r, fmt.Errorf("undeclared target type %q", b.cfg.TargetType)
	}
	if _, ok := e.EdgeKind(r.EdgeKind); !ok {
		return r, fmt.Errorf("undeclared edge kind %q", r.EdgeKind)
	}
	if _, err := e.CheckEdge(r.EdgeKind, b.cfg.Properties); err != nil {
		return r, err
	}
	b.relations[project] = r
	b.declarations[project] = e.Document()
	return r, nil
}

func (b *builder) addTarget(name string, target Target) error {
	if err := b.reserve(target.ID); err != nil {
		return err
	}
	if target.Slug != "" {
		if model.ValidateSlug(target.Slug) != nil {
			return fmt.Errorf("invalid target slug %q", target.Slug)
		}
		if err := b.reserve(target.Slug); err != nil {
			return err
		}
	}
	e := b.ontology.Effective(name)
	fields := map[string]any{}
	if target.Fields != nil {
		raw, err := json.Marshal(target.Fields)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&fields); err != nil {
			return err
		}
	}
	if alias, supplied := fields["title"]; supplied {
		if value, ok := alias.(string); !ok || value != name {
			return fmt.Errorf("target %q: title must match the core name", name)
		}
		delete(fields, "title")
	}
	if e.DeclaresField(b.cfg.TargetType, "title") {
		fields["title"] = name
	}
	state, invalid := ontology.Defaults(e, ontology.BeadState{ID: target.ID, Type: b.cfg.TargetType, Status: target.Status, Fields: fields})
	if len(invalid) != 0 {
		return fmt.Errorf("invalid target %q: %s", name, invalid[0].Message)
	}
	if v := ontology.Validate(e, &state, &state, "ontology.plan", ontology.GuardFacts{}); len(v) > 0 {
		return fmt.Errorf("invalid target %q: %s", name, v[0].Message)
	}
	if !slices.ContainsFunc(slices.Collect(maps.Values(e.Document().ScopeTypes)), func(t ontology.ScopeType) bool { return e.AdmitsScopeNode(t, state.Type, state.Status) }) {
		return fmt.Errorf("inactive target %q", name)
	}
	ref := NodeRef{state.Type, target.ID}
	b.targets[name] = ref
	b.plan.Mapping = append(b.plan.Mapping, Binding{name, ref})
	delete(state.Fields, "title")
	body := map[string]any{"id": target.ID, "type": state.Type, "status": state.Status, "name": name, "fields": state.Fields, "slug": nil, "revision": b.plan.Revision, "createdAt": b.cfg.Time, "updatedAt": b.cfg.Time, "createdBy": b.cfg.Principal}
	if target.Slug != "" {
		body["slug"] = target.Slug
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	b.plan.Changes = append(b.plan.Changes, Change{Kind: "bead", ID: target.ID, After: raw})
	return nil
}

func (b *builder) addOrdinary(v Version, row legacy) error {
	source := row.name
	if source == "" {
		if assignment, ok := b.cfg.Assignments[v.ID]; ok {
			source = assignment
			b.usedAssignments[v.ID] = true
		}
	}
	e := b.ontology.Effective(source)
	if _, declared := e.ScopeRelation(b.cfg.Relation); declared {
		r, err := b.relation(source)
		if err != nil {
			return err
		}
		if slices.Contains(r.SourceTypes, row.ref.Type) {
			if err := b.addEdge(row.ref, source, v.Revision, "", r); err != nil {
				return err
			}
		} else if source != "" {
			return fmt.Errorf("legacy scope would be lost on ineligible current type %q", row.ref.Type)
		}
	} else if source != "" {
		return fmt.Errorf("legacy scope %q lacks the selected membership relation", source)
	}
	if err := row.migrateCore(b.plan.Revision, b.cfg.Time); err != nil {
		return err
	}
	doc, ok := b.declarations[source]
	if !ok {
		doc = e.Document()
		b.declarations[source] = doc
	}
	_, hasLabels := doc.Types[row.ref.Type].Fields["labels"]
	if err := row.absorbFieldMirror("labels", hasLabels, legacyLabelSet); err != nil {
		return err
	}
	var fields map[string]any
	rawFields, err := json.Marshal(row.fields)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(rawFields))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil {
		return err
	}
	name, _ := textField(row.body, "name")
	status, _ := textField(row.body, "status")
	// An imported type can still require its compatibility title through its
	// schema. Supply the core name to that validation view without duplicating
	// the stored authority.
	if typ := doc.Types[row.ref.Type]; typ.Fields["title"].Type != "" {
		fields["title"] = name
	}
	state := ontology.BeadState{ID: row.ref.ID, Type: row.ref.Type, Status: status, Fields: fields}
	state, defaults := ontology.Defaults(e, state)
	if len(defaults) != 0 {
		return fmt.Errorf("candidate node %q: %s", row.ref.ID, defaults[0].Message)
	}
	if prob := ontology.Validate(e, &state, &state, "ontology.plan", ontology.GuardFacts{}); len(prob) != 0 {
		return fmt.Errorf("candidate node %q: %s: %s", row.ref.ID, prob[0].Field, prob[0].Message)
	}
	delete(state.Fields, "title")
	row.body["fields"], err = json.Marshal(state.Fields)
	if err != nil {
		return err
	}
	after, err := json.Marshal(row.body)
	if err != nil {
		return err
	}
	b.plan.Changes = append(b.plan.Changes, Change{Kind: "bead", ID: v.ID, FromRevision: v.Revision, Before: bytes.Clone(v.Body), After: after})
	return nil
}

func (b *builder) addEdge(ref NodeRef, name string, rev uint64, provider string, r ontology.ScopeRelation) error {
	n := 0
	if name != "" {
		n = 1
	}
	if !r.Membership.Active.Allows(n) {
		return fmt.Errorf("active membership cardinality refused %q", ref.ID)
	}
	for _, predicate := range r.Membership.Predicates {
		count := 0
		if n == 1 && predicate.Matches(b.cfg.Properties) {
			count = 1
		}
		if count < predicate.Min || (predicate.Max != nil && count > *predicate.Max) {
			return fmt.Errorf("membership predicate refused %q", ref.ID)
		}
	}
	if n == 0 {
		return nil
	}
	target, ok := b.targets[name]
	if !ok {
		return fmt.Errorf("missing sealed mapping for %q", name)
	}
	edge := Edge{Kind: b.cfg.EdgeKind, Relation: b.cfg.Relation, Source: ref, Target: target, Properties: b.cfg.Properties.Clone(), Revision: b.plan.Revision, SourceRevision: rev, SourceName: name, Provider: provider}
	if existing, ok := b.bySource[ref.ID]; ok {
		if existing.Source != ref || existing.Target != target || existing.Provider != provider {
			return fmt.Errorf("ambiguous source membership %q", ref.ID)
		}
		return nil
	}
	b.bySource[ref.ID] = edge
	return nil
}

func (b *builder) addProviders() error {
	for _, p := range b.input.providerNodes {
		r, err := b.relation(p.ScopeName)
		if err != nil {
			return err
		}
		if !slices.Contains(r.SourceTypes, p.Type) {
			return fmt.Errorf("provider node type %q is ineligible", p.Type)
		}
		if err := b.addEdge(NodeRef{p.Type, p.ID}, p.ScopeName, b.input.pins.Head, p.Provider, r); err != nil {
			return err
		}
	}
	keyOwner := map[string]string{}
	for _, p := range b.input.routes {
		if !p.Live {
			continue
		}
		if existing, ok := b.input.current[p.ID]; ok {
			row, err := readLegacy(p.ID, existing.Body)
			if err != nil {
				return err
			}
			if !p.Durable || row.ref.Type != p.Type || (p.ScopeName != "" && b.bySource[p.ID].SourceName != p.ScopeName) {
				return fmt.Errorf("ambiguous ordinary/provider target %q", p.ID)
			}
			continue
		}
		if p.Durable {
			return fmt.Errorf("missing durable ordinary target %q", p.ID)
		}
		if owner, ok := keyOwner[p.ID]; ok && owner != p.Provider {
			return fmt.Errorf("ambiguous provider owner of %q", p.ID)
		}
		keyOwner[p.ID] = p.Provider
		r, err := b.relation(p.ScopeName)
		if err != nil {
			return err
		}
		if !slices.Contains(r.SourceTypes, p.Type) {
			return fmt.Errorf("provider target type %q is ineligible", p.Type)
		}
		if err := b.addEdge(NodeRef{p.Type, p.ID}, p.ScopeName, b.input.pins.Head, p.Provider, r); err != nil {
			return err
		}
	}
	return nil
}

func edgeID(edge Edge) string {
	raw, _ := json.Marshal([]string{edge.Relation, edge.Source.Type, edge.Source.ID, edge.Target.Type, edge.Target.ID})
	return MarkerID + "/edge/" + bytesHash(raw)
}

func planHash(p Plan) (string, error) {
	p.PlanDigest = ""
	h := sha256.New()
	for _, part := range []any{p.Commitment, p.Mapping, p.Edges} {
		if err := hashRecord(h, part); err != nil {
			return "", err
		}
	}
	for _, change := range p.Changes {
		if err := hashRecord(h, change); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
