package ontology

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// Format-G (Edition 2 without Profile I) runtime hooks on Effective.
// When e.Edition2Mode() is true, every runtime query, field check, method
// selection, guard evaluation, effect plan, scope lookup and edge check
// executes exclusively against e.edition2G without calling legacy edition-1
// transition or guard evaluators.

// LegacyGateIndicatorsEnabled reports whether legacy gate.approve / gate.report
// ordinary workflow indicator routes are explicitly enabled on this catalog.
// Pure Format-G stores and lowered stores with LegacyGateIndicators == false
// refuse legacy gate mutations cleanly.
func (e Effective) LegacyGateIndicatorsEnabled() bool {
	if !e.Edition2Mode() {
		return len(e.document.GateKinds) > 0
	}
	return e.edition2G.Compatibility != nil && e.edition2G.Compatibility.LegacyGateIndicators
}

// GCompatibility returns the trusted compatibility profile of a lowered
// Format-G catalog, or nil on pure Format-G and pre-G catalogs.
func (e Effective) GCompatibility() *edition2.Compatibility {
	if !e.Edition2Mode() {
		return nil
	}
	return e.edition2G.Compatibility
}

func (e Effective) gLegacyContract() bool {
	return e.edition2G.Compatibility != nil && e.edition2G.Compatibility.FieldEpoch == "unmarked"
}

func (e Effective) gInitialStatus(typ string) (string, bool) {
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok || t.Archived {
		return "", false
	}
	w, ok := cat.Workflows[t.Workflow]
	if !ok || w.Archived {
		return "", false
	}
	s, ok := cat.Statuses[w.Initial]
	if !ok || s.Archived {
		return "", false
	}
	return w.Initial, true
}

func (e Effective) gStatus(key string) (Status, bool) {
	cat := e.edition2G
	s, ok := cat.Statuses[key]
	if !ok {
		return Status{}, false
	}
	out := Status{Name: s.Name, Archived: s.Archived}
	if cat.Compatibility != nil {
		if prov, ok := cat.Compatibility.Statuses[key]; ok {
			out.Category = Category(prov.Category)
			out.Outcome = Outcome(prov.Outcome)
		}
	}
	return out, true
}

// GStatusInSet reports whether status belongs to the named state set of typ's
// workflow on a Format-G catalog.
func (e Effective) GStatusInSet(typ, setName, status string) bool {
	if !e.Edition2Mode() {
		return false
	}
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok {
		return false
	}
	w, ok := cat.Workflows[t.Workflow]
	if !ok {
		return false
	}
	return contains(w.StateSets[setName], status)
}

// GIsTerminalStatus reports whether status is terminal on a Format-G catalog.
func (e Effective) GIsTerminalStatus(typ, status string) bool {
	if !e.Edition2Mode() {
		s, ok := e.Status(status)
		return ok && s.Category.Terminal()
	}
	cat := e.edition2G
	if cat.Compatibility != nil {
		if prov, ok := cat.Compatibility.Statuses[status]; ok {
			return Category(prov.Category).Terminal()
		}
		return false
	}
	if typ != "" {
		return e.GStatusInSet(typ, "terminal", status)
	}
	for _, w := range cat.Workflows {
		if contains(w.StateSets["terminal"], status) {
			return true
		}
	}
	return false
}

// GIsCompletedStatus reports whether status is a completed status (for
// compaction eligibility) on a Format-G catalog.
func (e Effective) GIsCompletedStatus(typ, status string) bool {
	if !e.Edition2Mode() {
		s, ok := e.Status(status)
		return ok && s.Category.Completed()
	}
	cat := e.edition2G
	if cat.Compatibility != nil {
		if prov, ok := cat.Compatibility.Statuses[status]; ok {
			return Category(prov.Category).Completed()
		}
		return false
	}
	if typ != "" {
		return e.GStatusInSet(typ, "success", status) || e.GStatusInSet(typ, "failure", status)
	}
	for _, w := range cat.Workflows {
		if contains(w.StateSets["success"], status) || contains(w.StateSets["failure"], status) {
			return true
		}
	}
	return false
}

// GIsActiveStaleStatus reports whether status belongs to the stale view's
// omitted-status active set (ready or started) on a Format-G catalog.
func (e Effective) GIsActiveStaleStatus(typ, status string) bool {
	if !e.Edition2Mode() {
		s, ok := e.Status(status)
		return ok && (s.Category.ReadyEligible() || s.Category.Started())
	}
	cat := e.edition2G
	if cat.Compatibility != nil {
		if prov, ok := cat.Compatibility.Statuses[status]; ok {
			c := Category(prov.Category)
			return c.ReadyEligible() || c.Started()
		}
		return false
	}
	if typ != "" {
		return e.GStatusInSet(typ, "ready", status) || e.GStatusInSet(typ, "started", status)
	}
	for _, w := range cat.Workflows {
		if contains(w.StateSets["ready"], status) || contains(w.StateSets["started"], status) {
			return true
		}
	}
	return false
}

func (e Effective) gSatisfiesBlocks(status string) bool {
	cat := e.edition2G
	if cat.Compatibility != nil {
		if prov, ok := cat.Compatibility.Statuses[status]; ok {
			return Category(prov.Category).Terminal()
		}
		return false
	}
	for _, w := range cat.Workflows {
		if contains(w.StateSets["terminal"], status) {
			return true
		}
	}
	return false
}

func (e Effective) gSatisfiesConditionalBlocks(status string) bool {
	cat := e.edition2G
	if cat.Compatibility != nil {
		if prov, ok := cat.Compatibility.Statuses[status]; ok {
			return Category(prov.Category) == Completed && Outcome(prov.Outcome) == Failure
		}
		return false
	}
	for _, w := range cat.Workflows {
		if contains(w.StateSets["failure"], status) {
			return true
		}
	}
	return false
}

func (e Effective) gReadyEligible(typ, status string) bool {
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok || t.Archived {
		return false
	}
	w, ok := cat.Workflows[t.Workflow]
	if !ok || w.Archived {
		return false
	}
	s, ok := cat.Statuses[status]
	if !ok || s.Archived || !contains(w.Statuses, status) {
		return false
	}
	if cat.Compatibility != nil {
		if lt, ok := cat.Compatibility.Types[typ]; ok && lt.ReadyEligible != nil && !*lt.ReadyEligible {
			return false
		}
		if prov, ok := cat.Compatibility.Statuses[status]; ok {
			return Category(prov.Category).ReadyEligible()
		}
		return false
	}
	if q, ok := cat.Queues["ready"]; ok {
		return contains(q.CandidateTypes, typ)
	}
	return contains(w.StateSets["ready"], status)
}

func (e Effective) gReadyFieldsPass(row BeadState) bool {
	cat := e.edition2G
	if e.gLegacyContract() {
		return historicalFlagPasses(row)
	}
	t, ok := cat.Types[row.Type]
	if !ok || t.Archived {
		return false
	}
	w, ok := cat.Workflows[t.Workflow]
	if !ok || w.Archived {
		return false
	}
	if cat.Compatibility != nil {
		lw, ok := cat.Compatibility.Workflows[t.Workflow]
		if !ok {
			return true
		}
		mb, ok := lw.Methods["bead.claim"]
		if !ok {
			return true
		}
		act, ok := w.Actions[mb.Action]
		if !ok {
			return true
		}
		edRow := edition2.Row{
			ID:                row.ID,
			Type:              row.Type,
			Status:            row.Status,
			Fields:            row.Fields,
			ProjectedTemplate: row.Template,
		}
		for _, rule := range w.TargetGuards {
			if rule.To != act.Default || (len(rule.From) > 0 && !contains(rule.From, row.Status)) {
				continue
			}
			for _, id := range rule.Guards {
				g, exists := cat.Guards[id]
				if !exists {
					continue
				}
				if g.Op != edition2.OpFieldEquals && g.Op != edition2.OpNotTemplate {
					continue
				}
				val, err := cat.EvalPredicateWithFacts(row.Type, g, edRow, nil)
				if err != nil || val != edition2.True {
					return false
				}
			}
		}
		return true
	}
	return true
}

func (e Effective) gDeclaresField(typ, name string) bool {
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok {
		return false
	}
	if _, ok := t.Fields[name]; ok {
		return true
	}
	return e.gLegacyContract() && (name == legacyRankField || name == legacyFlagField)
}

func (e Effective) gFieldOwner(typ, field string) string {
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok {
		return ""
	}
	return t.Fields[field].Owner
}

// GFieldNullable reports whether field on typ is declared nullable on a Format-G catalog.
func (e Effective) GFieldNullable(typ, field string) bool {
	if !e.Edition2Mode() {
		return false
	}
	t, ok := e.edition2G.Types[typ]
	if !ok {
		return false
	}
	f, ok := t.Fields[field]
	return ok && f.Nullable
}

func decodeEdition2Raw(raw json.RawMessage) (any, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

func gConvertField(f edition2.Field) Field {
	out := Field{
		Type:     string(f.Kind),
		Values:   slices.Clone(f.Values),
		Required: f.Required,
		Owner:    f.Owner,
	}
	if f.Minimum != nil {
		v := *f.Minimum
		out.Minimum = &v
	}
	if f.Maximum != nil {
		v := *f.Maximum
		out.Maximum = &v
	}
	if len(f.Default) != 0 {
		if dv, ok := decodeEdition2Raw(f.Default); ok {
			out.Default = dv
		}
	}
	return out
}

func gConvertEdgeIndexes(indexes []edition2.EdgePropertyIndex) []EdgePropertyIndex {
	if len(indexes) == 0 {
		return nil
	}
	out := make([]EdgePropertyIndex, len(indexes))
	for i, idx := range indexes {
		converted := EdgePropertyIndex{
			Name:     idx.Name,
			Key:      slices.Clone(idx.Key),
			Include:  slices.Clone(idx.Include),
			Property: idx.Property,
		}
		if len(idx.Predicate) > 0 {
			converted.Predicate = make(map[string]any, len(idx.Predicate))
			for k, raw := range idx.Predicate {
				if v, ok := decodeEdition2Raw(raw); ok {
					converted.Predicate[k] = v
				}
			}
		}
		out[i] = converted
	}
	return out
}

func (e Effective) gEdgeKind(key string) (EdgeKind, bool) {
	edge, ok := e.edition2G.EdgeKinds[key]
	if !ok || edge.Archived {
		return EdgeKind{}, false
	}
	out := EdgeKind{
		Name:     edge.Name,
		Indexes:  gConvertEdgeIndexes(edge.Indexes),
		Archived: edge.Archived,
	}
	if len(edge.Properties) > 0 {
		out.Properties = make(map[string]Field, len(edge.Properties))
		for k, f := range edge.Properties {
			out.Properties[k] = gConvertField(f)
		}
	}
	return out, true
}

func (e Effective) gCheckEdge(kind string, properties model.LinkProperties) ([]EdgePropertyIndex, error) {
	cat := e.edition2G
	edge, declared := cat.EdgeKinds[kind]
	if !declared {
		return nil, nil
	}
	if edge.Archived {
		return nil, fmt.Errorf("edge kind %q is archived", kind)
	}
	if len(properties) > 0 || len(edge.Properties) > 0 {
		// Validate edge properties through Format-G field semantics by running
		// a synthetic type validation over the edge property schema.
		propValues := make(map[string]any, len(properties))
		for _, name := range keys(properties) {
			if _, ok := edge.Properties[name]; !ok {
				return nil, fmt.Errorf("edge kind %q has no property %q", kind, name)
			}
			var value any
			dec := json.NewDecoder(bytes.NewReader(properties[name]))
			dec.UseNumber()
			if err := dec.Decode(&value); err != nil {
				return nil, fmt.Errorf("edge kind %q property %q is invalid JSON", kind, name)
			}
			propValues[name] = value
		}
		synth := &edition2.Catalog{
			FormatGMode: true,
			Types: map[string]edition2.Type{
				"__edge": {Key: "__edge", Fields: edge.Properties},
			},
		}
		if _, err := synth.ValidateCreateG("__edge", propValues, edition2.WithTrustedServer(), edition2.WithTrustedProtectedWriter()); err != nil {
			var fe *edition2.FieldError
			if errors.As(err, &fe) {
				if fe.Code == edition2.FieldMissingRequired {
					return nil, fmt.Errorf("edge kind %q requires property %q", kind, fe.Field)
				}
				return nil, fmt.Errorf("edge kind %q property %q: %s", kind, fe.Field, fe.Message)
			}
			return nil, fmt.Errorf("edge kind %q properties invalid: %w", kind, err)
		}
	}
	return gConvertEdgeIndexes(edge.Indexes), nil
}

// Format-G Scope helpers.

func (e Effective) gCheckUnscopedCreation(typ string) error {
	cat := e.edition2G
	for _, name := range slices.Sorted(maps.Keys(cat.ScopeRelations)) {
		rel := cat.ScopeRelations[name]
		if rel.Archived || !slices.Contains(rel.SourceTypes, typ) {
			continue
		}
		card := ScopeCardinality{Min: rel.Membership.Active.Min, Max: rel.Membership.Active.Max}
		if !card.Allows(0) || slices.ContainsFunc(rel.Membership.Predicates, func(p edition2.ScopePredicate) bool { return p.Min > 0 }) {
			return &model.Error{Data: model.ErrorData{Code: model.CodeUnsupported, Hint: "creating this type requires an atomic membership for relation " + name}}
		}
	}
	return nil
}

func (e Effective) gRequiresScopeCoverage() bool {
	cat := e.edition2G
	for _, r := range cat.ScopeRelations {
		if !r.Archived {
			return true
		}
	}
	for _, t := range cat.ScopeTypes {
		if !t.Archived {
			return true
		}
	}
	return false
}

func (e Effective) gScopeTypesForNode(nodeType string) []string {
	var names []string
	for key, scope := range e.edition2G.ScopeTypes {
		if !scope.Archived && scope.NodeType == nodeType {
			names = append(names, key)
		}
	}
	slices.Sort(names)
	return names
}

func (e Effective) gScopeType(name string) (ScopeType, bool) {
	cat := e.edition2G
	st, ok := cat.ScopeTypes[name]
	if !ok || st.Archived {
		return ScopeType{}, false
	}
	out := ScopeType{
		NodeType: st.NodeType,
		Active: ScopeActivity{
			StatusIn: slices.Clone(st.Active.StatusIn),
		},
		Archived: st.Archived,
	}
	if cat.Compatibility != nil {
		if cats := cat.Compatibility.ScopeCategoryProvenance[name]; len(cats) > 0 {
			out.Active.StatusCategories = make([]Category, len(cats))
			for i, c := range cats {
				out.Active.StatusCategories[i] = Category(c)
			}
		}
	}
	return out, true
}

func (e Effective) gUniqueScopeRelation(targetType string) (string, bool) {
	var name string
	for key, relation := range e.edition2G.ScopeRelations {
		if relation.Archived || !slices.Contains(relation.TargetScopeTypes, targetType) {
			continue
		}
		if name != "" {
			return "", false
		}
		name = key
	}
	return name, name != ""
}

func (e Effective) gScopeRelation(name string) (ScopeRelation, bool) {
	rel, ok := e.edition2G.ScopeRelations[name]
	if !ok || rel.Archived {
		return ScopeRelation{}, false
	}
	out := ScopeRelation{
		SourceTypes:      slices.Clone(rel.SourceTypes),
		TargetScopeTypes: slices.Clone(rel.TargetScopeTypes),
		Directed:         rel.Directed,
		EdgeKind:         rel.EdgeKind,
		Indexes:          gConvertEdgeIndexes(rel.Indexes),
		Archived:         rel.Archived,
		Membership: ScopeMembership{
			Active:            ScopeCardinality{Min: rel.Membership.Active.Min},
			AllowNestedScopes: rel.Membership.AllowNestedScopes,
			Overlay:           ScopeOverlay{Mode: rel.Membership.Overlay.Mode, Property: rel.Membership.Overlay.Property},
		},
	}
	if rel.Membership.Active.Max != nil {
		v := *rel.Membership.Active.Max
		out.Membership.Active.Max = &v
	}
	if len(rel.Membership.Overlay.Equals) != 0 {
		if eq, ok := decodeEdition2Raw(rel.Membership.Overlay.Equals); ok {
			out.Membership.Overlay.Equals = eq
		}
	}
	if len(rel.Membership.Predicates) > 0 {
		out.Membership.Predicates = make([]ScopePredicate, len(rel.Membership.Predicates))
		for i, p := range rel.Membership.Predicates {
			sp := ScopePredicate{Property: p.Property, Min: p.Min}
			if p.Max != nil {
				v := *p.Max
				sp.Max = &v
			}
			if eq, ok := decodeEdition2Raw(p.Equals); ok {
				sp.Equals = eq
			}
			out.Membership.Predicates[i] = sp
		}
	}
	return out, true
}

func (e Effective) gAdmitsScopeNode(scope ScopeType, nodeType, status string) bool {
	if scope.Archived || scope.NodeType != nodeType {
		return false
	}
	cat := e.edition2G
	t, ok := cat.Types[nodeType]
	if !ok || t.Archived {
		return false
	}
	w, ok := cat.Workflows[t.Workflow]
	if !ok || w.Archived {
		return false
	}
	s, ok := cat.Statuses[status]
	if !ok || s.Archived || !contains(w.Statuses, status) {
		return false
	}
	// Format-G scope admission ALWAYS uses literal status_in, never category inference.
	return contains(scope.Active.StatusIn, status)
}

// Format-G Ready/Queue ordering tuples (supports all 8 ordered scalar kinds + age_case).

func (e Effective) gReadyTuple(typ, id string, fields map[string]any, created time.Time) (ReadyTuple, []Violation) {
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok {
		return nil, invalid("type", "unknown type")
	}
	var order edition2.ReadyOrder
	switch {
	case t.ReadyOrder != nil:
		order = *t.ReadyOrder
	case cat.Workflows[t.Workflow].ReadyOrder != nil:
		order = *cat.Workflows[t.Workflow].ReadyOrder
	case cat.Compatibility != nil && len(cat.Compatibility.Types[typ].ReadyOrder) > 0:
		order = edition2.ReadyOrder{Fields: cat.Compatibility.Types[typ].ReadyOrder}
	case cat.Compatibility != nil && len(cat.Compatibility.Workflows[t.Workflow].ReadyOrder) > 0:
		order = edition2.ReadyOrder{Fields: cat.Compatibility.Workflows[t.Workflow].ReadyOrder}
	}
	return e.GOrderTuple(order, typ, id, fields, created, time.Time{})
}

// GOrderTuple builds an immutable ReadyTuple for a Format-G ReadyOrder (either
// a plain field tuple or an age_case split) across all 8 ordered Format-G field
// kinds: string, enum, boolean, integer, number, date, timestamp, duration.
func (e Effective) GOrderTuple(order edition2.ReadyOrder, typ, id string, fields map[string]any, created, now time.Time) (ReadyTuple, []Violation) {
	if !e.Edition2Mode() {
		return e.ReadyTuple(typ, id, fields, created)
	}
	t, ok := e.edition2G.Types[typ]
	if !ok {
		return nil, invalid("type", "unknown type")
	}
	if order.AgeCase != nil {
		ac := order.AgeCase
		var instant time.Time
		instantValid := false
		if ac.Instant == "createdAt" {
			if created.IsZero() {
				return nil, invalid("createdAt", "age_case requires creation time")
			}
			instant, instantValid = created.UTC(), true
		} else {
			name := strings.TrimPrefix(ac.Instant, "fields.")
			f := t.Fields[name]
			rawVal, present := fields[name]
			if !present && len(f.Default) != 0 {
				rawVal, present = decodeEdition2Raw(f.Default)
			}
			if present && rawVal != nil {
				if ts, ok := parseGInstant(rawVal); ok {
					instant, instantValid = ts, true
				} else {
					return nil, invalid(ac.Instant, "age_case instant is not a valid timestamp")
				}
			}
		}
		if now.IsZero() {
			return nil, invalid("now", "age_case requires an ordering clock")
		}
		window := time.Duration(ac.WindowNS)
		// Exact equality at window belongs to the recent bucket (48h boundary parity).
		isOlder := !instantValid || instant.Before(now.UTC().Add(-window))
		bucket := "0"
		selected := ac.Recent
		if isOlder {
			bucket = "1"
			selected = ac.Older
		}
		sub, violations := gBuildSortTuple(selected, t, id, fields, created)
		if len(violations) != 0 {
			return nil, violations
		}
		key := make(ReadyTuple, 0, 1+len(sub))
		key = append(key, sortValue{kind: "number", number: decimalOf(bucket)})
		key = append(key, sub...)
		return key, nil
	}
	return gBuildSortTuple(order.Fields, t, id, fields, created)
}

func parseGInstant(value any) (time.Time, bool) {
	switch v := value.(type) {
	case time.Time:
		if v.IsZero() {
			return time.Time{}, false
		}
		return v.UTC(), true
	case string:
		if len(v) < 20 || !strings.HasSuffix(v, "Z") || !strings.Contains(v, "T") {
			return time.Time{}, false
		}
		ts, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return time.Time{}, false
		}
		return ts.UTC(), true
	default:
		return time.Time{}, false
	}
}

func gBuildSortTuple(specs []edition2.SortField, t edition2.Type, id string, fields map[string]any, created time.Time) (ReadyTuple, []Violation) {
	key := make(ReadyTuple, 0, len(specs)+2)
	haveCreated, haveID := false, false
	for _, spec := range specs {
		v := sortValue{desc: spec.Direction == "desc"}
		switch spec.Field {
		case "createdAt":
			v.kind = "time"
			v.instant = created.UTC()
			haveCreated = true
		case "id":
			v.kind = "text"
			v.text = id
			haveID = true
		default:
			name := strings.TrimPrefix(spec.Field, "fields.")
			f, declared := t.Fields[name]
			if !declared {
				return nil, invalid(spec.Field, "sort field is not declared")
			}
			x, present := fields[name]
			if !present && len(f.Default) != 0 {
				x, present = decodeEdition2Raw(f.Default)
			}
			switch f.Kind {
			case edition2.KindInteger, edition2.KindNumber, edition2.KindDuration:
				v.kind = "number"
			case edition2.KindString, edition2.KindEnum, edition2.KindDate:
				v.kind = "text"
			case edition2.KindTimestamp:
				v.kind = "time"
			case edition2.KindBoolean:
				v.kind = "boolean"
			default:
				return nil, invalid(spec.Field, "sort field is not an ordered scalar")
			}
			if !present || x == nil {
				if present && x == nil && !f.Nullable {
					return nil, invalid(spec.Field, "sort value is null for non-nullable field")
				}
				v.missing = true
				break
			}
			switch f.Kind {
			case edition2.KindString, edition2.KindEnum, edition2.KindDate:
				s, ok := x.(string)
				if !ok {
					return nil, invalid(spec.Field, "sort value does not match its declaration")
				}
				if f.Kind == edition2.KindEnum && !contains(f.Values, s) {
					return nil, invalid(spec.Field, "sort value is outside enum domain")
				}
				if f.Kind == edition2.KindDate {
					if parsed, err := time.Parse("2006-01-02", s); err != nil || parsed.Format("2006-01-02") != s {
						return nil, invalid(spec.Field, "sort date value is invalid")
					}
				}
				v.text = s
			case edition2.KindBoolean:
				b, ok := x.(bool)
				if !ok {
					return nil, invalid(spec.Field, "sort value does not match boolean")
				}
				if b {
					v.text = "true"
				}
			case edition2.KindInteger, edition2.KindNumber, edition2.KindDuration:
				text, ok := gNumberText(x)
				if !ok {
					return nil, invalid(spec.Field, "sort value does not match numeric declaration")
				}
				if f.Kind == edition2.KindDuration {
					if _, err := strconv.ParseInt(text, 10, 64); err != nil {
						return nil, invalid(spec.Field, "sort duration value is invalid")
					}
				}
				v.number = decimalOf(text)
			case edition2.KindTimestamp:
				ts, ok := parseGInstant(x)
				if !ok {
					return nil, invalid(spec.Field, "sort timestamp value is invalid")
				}
				v.instant = ts
			}
		}
		key = append(key, v)
	}
	if !haveCreated {
		key = append(key, sortValue{kind: "time", instant: created.UTC()})
	}
	if !haveID {
		key = append(key, sortValue{kind: "text", text: id})
	}
	return key, nil
}

func gNumberText(v any) (string, bool) {
	switch x := v.(type) {
	case json.Number:
		s := string(x)
		if s == "" {
			return "", false
		}
		return s, true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case int32:
		return strconv.FormatInt(int64(x), 10), true
	case uint64:
		return strconv.FormatUint(x, 10), true
	case uint:
		return strconv.FormatUint(uint64(x), 10), true
	default:
		return "", false
	}
}

// Format-G Schema, Stored Field & Creation Preflight checks.

func (e Effective) gCheckStoredFields(typ string, fields map[string]any, revision model.Revision) []Violation {
	if e.BeforeFieldMigration(revision) {
		return checkHistoricalFields(fields)
	}
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok {
		return nil
	}
	if len(fields) == 0 {
		return nil
	}
	// Validate present declared fields through Format-G field schema without
	// rejecting unknown compatibility/legacy fields stored before cutover.
	declaredPresent := make(map[string]any, len(fields))
	for name, val := range fields {
		if _, exists := t.Fields[name]; exists {
			declaredPresent[name] = val
		}
	}
	if len(declaredPresent) == 0 {
		return nil
	}
	// Build a temporary optional-required view so sparse stored rows that omit
	// other required fields still validate every present field's type/bounds.
	optFields := make(map[string]edition2.Field, len(declaredPresent))
	for name := range declaredPresent {
		f := t.Fields[name]
		f.Required = false
		optFields[name] = f
	}
	synth := &edition2.Catalog{
		FormatGMode: true,
		Types:       map[string]edition2.Type{typ: {Key: typ, Fields: optFields}},
	}
	if _, err := synth.ValidateCreateG(typ, declaredPresent, edition2.WithTrustedServer(), edition2.WithTrustedProtectedWriter()); err != nil {
		var fe *edition2.FieldError
		if errors.As(err, &fe) && fe.Field != "" {
			return invalid("fields."+fe.Field, "stored value does not match the declared type")
		}
		return invalid("fields", "stored value does not match the declared type")
	}
	return nil
}

func (e Effective) gCreationFields(typ string, fields map[string]any, target *string) (map[string]any, []Violation) {
	if _, ok := e.GResolveCreate(typ, target); !ok {
		return nil, invalid("targetStatus", "create target must name an admitted create status")
	}
	state, problems := e.GDefaults(BeadState{Type: typ, Fields: fields}, nil)
	if len(problems) != 0 {
		return nil, problems
	}
	// Strip plugin-owned required check deferral: ValidateCreateG enforces all
	// declared non-owner fields, owners, write classes, and defaults.
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok || t.Archived {
		return nil, invalid("type", "unknown or archived type")
	}
	checkFields, legacyExtras, violations := e.splitGFieldsForValidation(t, state.Fields, false, false)
	if len(violations) != 0 {
		return nil, violations
	}
	// Defer required plugin-owned fields (populated later by mutators) as in pre-G CreationFields.
	deferred := map[string]edition2.Field{}
	for name, f := range t.Fields {
		if f.Required && f.Owner != "" {
			if _, present := checkFields[name]; !present {
				deferred[name] = f
			}
		}
	}
	evalCat := cat
	if len(deferred) > 0 {
		cloned := maps.Clone(t.Fields)
		for name, f := range deferred {
			f.Required = false
			cloned[name] = f
		}
		tCopy := t
		tCopy.Fields = cloned
		evalCat = &edition2.Catalog{FormatGMode: true, Types: map[string]edition2.Type{typ: tCopy}}
	}
	norm, err := evalCat.ValidateCreateG(typ, checkFields)
	if err != nil {
		return nil, gFieldViolations(err)
	}
	for k, v := range legacyExtras {
		norm[k] = v
	}
	return norm, nil
}

func (e Effective) gSchema(typ, status string) (map[string]any, []Violation) {
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok || t.Archived {
		return nil, invalid("type", "unknown or archived type")
	}
	w, ok := cat.Workflows[t.Workflow]
	if !ok || w.Archived {
		return nil, invalid("type", "workflow is unavailable")
	}
	statuses := []string{}
	for _, key := range w.Statuses {
		if s, ok := cat.Statuses[key]; ok && !s.Archived {
			statuses = append(statuses, key)
		}
	}
	if status != "" {
		if !contains(statuses, status) {
			return nil, invalid("status", "status is outside the active workflow")
		}
		statuses = []string{status}
	}
	slices.Sort(statuses)
	properties := map[string]any{}
	if cat.Compatibility != nil {
		for name, prop := range awaitMemberSchemas() {
			properties[name] = prop
		}
	}
	requiredSet := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(t.Fields)) {
		f := t.Fields[name]
		properties[name] = gFieldJSONSchema(f)
		if f.Required {
			requiredSet[name] = true
		}
	}
	if status != "" {
		for _, rule := range w.TargetGuards {
			if rule.To != status {
				continue
			}
			for _, id := range rule.Guards {
				collectRequiredFieldsFromPredicate(cat.Guards[id], requiredSet)
			}
		}
	}
	required := keys(requiredSet)
	fieldsSchema := map[string]any{"type": "object", "additionalProperties": false, "properties": properties}
	if len(required) != 0 {
		fieldsSchema["required"] = required
	}
	statusSchema := map[string]any{"type": "string", "enum": statuses}
	if status == "" {
		statusSchema["default"] = w.Initial
	}
	members := map[string]any{
		"id":      map[string]any{"type": "string"},
		"project": map[string]any{"type": "string"},
		"type":    map[string]any{"type": "string", "const": typ},
		"status":  statusSchema,
		"fields":  fieldsSchema,
	}
	if e.LegacyContract() {
		members[legacyFlagField] = map[string]any{"type": "boolean"}
	}
	result := map[string]any{
		"$schema":              "https://json-schema.org/draft/2020-12/schema",
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"type", "status"},
		"properties":           members,
	}
	if len(required) != 0 {
		result["required"] = []string{"type", "status", "fields"}
	}
	copyRes, err := copyState(BeadState{Fields: result})
	if err != nil {
		return nil, invalid("schema", "schema cannot be encoded")
	}
	return copyRes.Fields, nil
}

func gFieldJSONSchema(f edition2.Field) map[string]any {
	prop := map[string]any{}
	switch f.Kind {
	case edition2.KindEnum:
		prop["type"] = "string"
		prop["enum"] = slices.Clone(f.Values)
	case edition2.KindStrings:
		prop["type"] = "array"
		prop["items"] = map[string]any{"type": "string"}
	case edition2.KindList:
		prop["type"] = "array"
		if f.Items != nil {
			prop["items"] = gFieldJSONSchema(*f.Items)
		}
	case edition2.KindDate:
		prop["type"] = "string"
		prop["format"] = "date"
	case edition2.KindTimestamp:
		prop["type"] = "string"
		prop["format"] = "date-time"
	case edition2.KindDuration:
		prop["type"] = "integer"
	case edition2.KindNodeRef:
		refObj := map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id": map[string]any{"type": "string"},
			},
			"required": []string{"id"},
		}
		if f.Many {
			prop["type"] = "array"
			prop["items"] = refObj
		} else {
			prop = refObj
		}
	case edition2.KindObject:
		prop["type"] = "object"
		prop["additionalProperties"] = false
		sub := map[string]any{}
		var req []string
		for _, k := range slices.Sorted(maps.Keys(f.Properties)) {
			sub[k] = gFieldJSONSchema(f.Properties[k])
			if f.Properties[k].Required {
				req = append(req, k)
			}
		}
		prop["properties"] = sub
		if len(req) > 0 {
			prop["required"] = req
		}
	case edition2.KindJSON:
		// Any valid JSON value.
	default:
		prop["type"] = string(f.Kind)
	}
	if f.Nullable {
		if t, ok := prop["type"].(string); ok {
			prop["type"] = []string{t, "null"}
		}
	}
	if len(f.Default) != 0 && f.Owner == "" {
		if dv, ok := decodeEdition2Raw(f.Default); ok {
			prop["default"] = dv
		}
	}
	if f.Minimum != nil {
		prop["minimum"] = *f.Minimum
	}
	if f.Maximum != nil {
		prop["maximum"] = *f.Maximum
	}
	if f.MaxScalars != nil {
		prop["maxLength"] = *f.MaxScalars
	}
	if f.Pattern != "" {
		prop["pattern"] = f.Pattern
	}
	if f.MaxItems != nil {
		prop["maxItems"] = *f.MaxItems
	}
	if f.Unique {
		prop["uniqueItems"] = true
	}
	if f.Owner != "" {
		prop["readOnly"] = true
		prop["x-plug-owner"] = f.Owner
	}
	return prop
}

func collectRequiredFieldsFromPredicate(p edition2.Predicate, out map[string]bool) {
	switch p.Op {
	case edition2.OpFieldPresent:
		if name, ok := strings.CutPrefix(p.Path, "fields."); ok && !strings.Contains(name, ".") {
			out[name] = true
		}
	case edition2.OpAllOf:
		for _, arg := range p.Args {
			collectRequiredFieldsFromPredicate(arg, out)
		}
	}
}

// Format-G Method Resolution, Action Dispatch, Defaults, Validation, Effects & Legacy Gate Indicators.

// GResolveCreate resolves the target create status on a Format-G catalog via
// edition2.Catalog.ResolveMethod.
func (e Effective) GResolveCreate(typ string, requested *string) (string, bool) {
	if !e.Edition2Mode() {
		return "", false
	}
	method := "node.create"
	if e.edition2G.Compatibility != nil {
		method = "bead.create"
	}
	res, err := e.edition2G.ResolveMethod(typ, method, requested)
	if err != nil {
		return "", false
	}
	return res.Target, true
}

// GResolveMethod resolves a compatibility method target status on a Format-G
// catalog via edition2.Catalog.ResolveMethod.
func (e Effective) GResolveMethod(typ, method string, requested *string) (edition2.MethodResolution, error) {
	if !e.Edition2Mode() {
		return edition2.MethodResolution{}, fmt.Errorf("ontology: not in Format-G mode")
	}
	if e.edition2G.Compatibility == nil && method == "bead.create" {
		method = "node.create"
	}
	return e.edition2G.ResolveMethod(typ, method, requested)
}

// GIsObligationOrSettlementAction reports whether action on typ involves a
// Profile I obligation or attestation policy settlement (always refused on
// G-without-I stores).
func (e Effective) GIsObligationOrSettlementAction(typ, action string) bool {
	if !e.Edition2Mode() {
		return false
	}
	cat := e.edition2G
	if len(cat.Policies) > 0 {
		for _, pol := range cat.Policies {
			if action == pol.OnSuccess || action == pol.OnFailure {
				return true
			}
		}
	}
	if t, ok := cat.Types[typ]; ok {
		if t.AttestationPolicy != "" {
			return true
		}
		if w, ok := cat.Workflows[t.Workflow]; ok {
			if act, ok := w.Actions[action]; ok && act.Obligation != nil {
				return true
			}
		}
	}
	return false
}

// GDispatchAction dispatches one typed action (node.transition) against the
// stored record on a Format-G catalog, supporting optional explicit
// targetStatus and strictly refusing Profile I obligation/settlement actions.
func (e Effective) GDispatchAction(stored BeadState, action string, targetStatus *string, facts edition2.FactSource) (edition2.DispatchResult, []Violation) {
	if !e.Edition2Mode() {
		return edition2.DispatchResult{}, unknownActionViolation(action)
	}
	if e.GIsObligationOrSettlementAction(stored.Type, action) {
		return edition2.DispatchResult{}, []Violation{{
			Code:    model.CodeUnsupported,
			Field:   "action",
			Message: "Profile I obligation and settlement actions are unsupported on G-without-I stores",
			Reason:  ReasonSettlementAction,
		}}
	}
	row := edition2.Row{
		ID:                stored.ID,
		Type:              stored.Type,
		Status:            stored.Status,
		Fields:            stored.Fields,
		ProjectedTemplate: stored.Template,
	}
	res, err := e.edition2G.DispatchG(stored.Type, action, targetStatus, row, facts)
	if err != nil {
		return edition2.DispatchResult{}, gDispatchViolations(err, action)
	}
	return res, nil
}

// GPlanEffects returns the planned Format-G effects for a method or typed
// action transition.
func (e Effective) GPlanEffects(typ, method, action, from, to string, newReason bool) ([]edition2.Effect, error) {
	if !e.Edition2Mode() {
		return nil, nil
	}
	cat := e.edition2G
	if method == TransitionMethod && action != "" {
		t, ok := cat.Types[typ]
		if !ok {
			return nil, nil
		}
		w, ok := cat.Workflows[t.Workflow]
		if !ok {
			return nil, nil
		}
		a, ok := w.Actions[action]
		if !ok {
			return nil, nil
		}
		return gPlanActionEffects(w, a, from, to, newReason), nil
	}
	if cat.Compatibility == nil {
		return nil, nil
	}
	return cat.PlanEffects(typ, method, from, to, newReason)
}

func gPlanActionEffects(w edition2.Workflow, a edition2.Action, from, to string, newReason bool) []edition2.Effect {
	var result []edition2.Effect
	for _, ef := range a.Effects {
		include := false
		switch ef.When {
		case edition2.WhenChanged:
			include = from != to
		case edition2.WhenFirstSuccess:
			include = from != to && !contains(w.StateSets["success"], from)
		case edition2.WhenNewReason:
			include = newReason
		case edition2.WhenAdmitted:
			include = true
		}
		if include {
			result = append(result, ef)
		}
	}
	return result
}

// GDefaults populates absent defaults and normalizes nullable fields (such as
// null_normalization: "empty_list") on create for a Format-G catalog.
func (e Effective) GDefaults(state BeadState, setBy map[string]string) (BeadState, []Violation) {
	if !e.Edition2Mode() {
		return BeadState{}, invalid("type", "not in Format-G mode")
	}
	copyVal, err := copyState(state)
	if err != nil {
		return BeadState{}, invalid("fields", "fields must contain JSON values")
	}
	cat := e.edition2G
	t, ok := cat.Types[copyVal.Type]
	if !ok || t.Archived {
		return BeadState{}, invalid("type", "unknown or archived type")
	}
	if copyVal.Status == "" {
		initial, ok := e.gInitialStatus(copyVal.Type)
		if !ok {
			return BeadState{}, invalid("type", "initial status unavailable")
		}
		copyVal.Status = initial
	}
	if copyVal.Fields == nil {
		copyVal.Fields = map[string]any{}
	}
	if e.gLegacyContract() {
		if copyVal.Template {
			if _, exists := copyVal.Fields[legacyFlagField]; !exists {
				copyVal.Fields[legacyFlagField] = true
			}
		}
		// Unmarked U0 stores implicitly supply default priority (2) and template (false)
		// when absent, matching Effective.ForRuntime() on pre-G U0.
		if _, declared := t.Fields[legacyRankField]; !declared {
			if _, exists := copyVal.Fields[legacyRankField]; !exists {
				copyVal.Fields[legacyRankField] = json.Number("2")
			}
		}
		if _, declared := t.Fields[legacyFlagField]; !declared {
			if _, exists := copyVal.Fields[legacyFlagField]; !exists {
				copyVal.Fields[legacyFlagField] = false
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(t.Fields)) {
		f := t.Fields[name]
		val, exists := copyVal.Fields[name]
		if exists {
			if val == nil && f.Nullable && f.NullNormalization == edition2.NullNormalizationEmptyList {
				if f.Kind == edition2.KindStrings {
					copyVal.Fields[name] = []string{}
				} else {
					copyVal.Fields[name] = []any{}
				}
			}
			continue
		}
		if len(f.Default) != 0 && f.Owner == "" && f.Write != edition2.WriteProtected && f.Write != edition2.WriteServer {
			dv, ok := decodeEdition2Raw(f.Default)
			if !ok {
				return BeadState{}, invalid("fields."+name, "invalid default")
			}
			copyVal.Fields[name] = dv
		}
	}
	copyVal, err = copyState(copyVal)
	if err != nil {
		return BeadState{}, invalid("fields", "invalid defaults")
	}
	return copyVal, nil
}

// GNormalizeUpdateFields normalizes explicit null values on update when a
// Format-G field declares null_normalization: "empty_list".
func (e Effective) GNormalizeUpdateFields(typ string, fields map[string]any) map[string]any {
	if !e.Edition2Mode() || len(fields) == 0 {
		return nil
	}
	t, ok := e.edition2G.Types[typ]
	if !ok {
		return nil
	}
	var updates map[string]any
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		f, declared := t.Fields[name]
		if !declared || !f.Nullable || f.NullNormalization != edition2.NullNormalizationEmptyList {
			continue
		}
		if fields[name] == nil {
			if updates == nil {
				updates = map[string]any{}
			}
			if f.Kind == edition2.KindStrings {
				updates[name] = []string{}
			} else {
				updates[name] = []any{}
			}
		}
	}
	return updates
}

// splitGFieldsForValidation separates compatibility-only special members
// (await_*, gate_*, and unmarked implicit priority/template) from declared
// Edition-2 fields so ValidateCreateG / ValidateUpdateG validates declared
// fields cleanly with full Edition-2 semantics.
func (e Effective) splitGFieldsForValidation(t edition2.Type, fields map[string]any, allowAwait bool, allowGate bool) (declared map[string]any, extras map[string]any, violations []Violation) {
	declared = make(map[string]any, len(fields))
	extras = map[string]any{}
	unmarked := e.gLegacyContract()
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		val := fields[name]
		if _, ok := t.Fields[name]; ok {
			declared[name] = val
			continue
		}
		if allowAwait && isAwaitMember(name) {
			extras[name] = val
			continue
		}
		if allowGate && isGateField(name) {
			extras[name] = val
			continue
		}
		if unmarked && (name == legacyRankField || name == legacyFlagField) {
			if !validValue(historicalReadFields[name], val) {
				violations = append(violations, invalid("fields."+name, "value does not match field schema")...)
			}
			extras[name] = val
			continue
		}
		// Keep undeclared field so ValidateCreateG / ValidateUpdateG produces
		// the exact typed unknown_field refusal in sorted order.
		declared[name] = val
	}
	return declared, extras, violations
}

// GValidate is the unified Format-G proposal validator. It routes exclusively
// through edition2.Catalog (ValidateCreateG, ValidateUpdateG, DispatchG,
// ResolveMethod, ValidateTransitionG) and never calls any legacy edition-1
// transition or guard evaluator.
func (e Effective) GValidate(before, after *BeadState, method string, facts GuardFacts, factSource edition2.FactSource, settlement bool) []Violation {
	if after == nil {
		return nil
	}
	if before != nil && before.ID != after.ID {
		return invalid("id", "bead identity is immutable")
	}
	cat := e.edition2G

	// 1. Typed action route (node.transition) or action context.
	if method == TransitionMethod || facts.Action != "" {
		return e.gValidateTypedAction(before, after, method, facts, factSource)
	}

	// 2. Legacy gate indicator methods on G-without-I.
	gateMethod := isGateMethod(method)
	if gateMethod {
		if !e.LegacyGateIndicatorsEnabled() {
			return []Violation{{Code: model.CodeUnsupported, Field: "method", Message: "legacy gate indicators are disabled on this edition-2 store"}}
		}
		switch after.Fields[gateStateField] {
		case GateStateResolved:
			method = "bead.close"
		case GateStateFailed:
			method = "bead.fail"
		default:
			method = "bead.update"
		}
	}

	// 3. Determine whether this method is an admitted lifecycle verb.
	compat := cat.Compatibility
	lifecycle := false
	if compat != nil {
		if _, isSlot := SlotForMethod(method); isSlot || method == "bead.release" {
			lifecycle = true
		}
	} else {
		// On pure Format-G stores (no compatibility bindings), legacy slot
		// verbs cannot change status; node.transition is required.
		if _, isSlot := SlotForMethod(method); isSlot || method == "bead.release" {
			return typedActionRequired()
		}
	}

	if before != nil && !lifecycle && (before.Status != after.Status || hasPath(facts.Touched, "status") || hasPath(facts.Touched, "fields.status")) {
		if compat == nil {
			return typedActionRequired()
		}
		return []Violation{{Code: "ontology_use_slot_verb", Field: "status", Message: "status must be changed through a lifecycle verb"}}
	}

	var violations []Violation

	// 4. Compatibility gate-field & await-member guards.
	if compat != nil {
		for _, name := range []string{gateKindField, gateStateField, gateApprovalsField, gateApprovalCountField, gateDetailsField} {
			value, exists := after.Fields[name]
			if gateMethod {
				continue
			}
			if before == nil {
				if !exists {
					continue
				}
				if name == gateKindField {
					if !e.LegacyGateIndicatorsEnabled() {
						violations = append(violations, Violation{Code: model.CodeUnsupported, Field: "fields." + name, Message: "legacy gate indicators are disabled on this edition-2 store"})
						continue
					}
					kind, ok := value.(string)
					if _, active := e.Gate(kind); !ok || !active {
						violations = append(violations, invalid("fields."+name, "unknown or archived gate kind")...)
					}
					continue
				}
			} else {
				old, present := before.Fields[name]
				if present == exists && sameValue(old, value) && !hasPath(facts.Touched, "fields."+name) {
					continue
				}
			}
			violations = append(violations, Violation{Code: "ontology_use_slot_verb", Field: "fields." + name, Message: "gate state must be changed through a gate verb"})
		}
		violations = append(violations, validateAwaitMembers(before, after, facts)...)
	}

	// 5. Type, workflow, and status lookup exclusively on edition2.Catalog.
	t, ok := cat.Types[after.Type]
	if !ok || t.Archived {
		return append(violations, invalid("type", "unknown or archived type")...)
	}
	if e.gLegacyContract() && after.Template && after.Fields[legacyFlagField] == false {
		violations = append(violations, invalid("fields."+legacyFlagField, "record view contradicts field value")...)
	}
	w, ok := cat.Workflows[t.Workflow]
	s, sFound := cat.Statuses[after.Status]
	if !ok || w.Archived || !sFound || s.Archived || !contains(w.Statuses, after.Status) {
		violations = append(violations, invalid("status", "status is outside the active type workflow")...)
	}

	// 6. Field validation exclusively through ValidateCreateG / ValidateUpdateG.
	allowCompatExtras := compat != nil
	fieldOpts := []edition2.FieldOption{edition2.WithSetBy(facts.SetBy)}
	afterDeclared, _, splitViolations := e.splitGFieldsForValidation(t, after.Fields, allowCompatExtras, allowCompatExtras)
	violations = append(violations, splitViolations...)
	if before == nil {
		if _, err := cat.ValidateCreateG(after.Type, afterDeclared, fieldOpts...); err != nil {
			violations = append(violations, gFieldViolations(err)...)
		}
	} else {
		if touchedViolations := gTouchedWriteClassViolations(t, before.Fields, facts); len(touchedViolations) != 0 {
			violations = append(violations, touchedViolations...)
		}
		beforeDeclared, _, _ := e.splitGFieldsForValidation(t, before.Fields, allowCompatExtras, allowCompatExtras)
		if _, err := cat.ValidateUpdateG(after.Type, beforeDeclared, afterDeclared, fieldOpts...); err != nil {
			violations = append(violations, gFieldViolations(err)...)
		}
	}

	row := edition2.Row{
		ID:                after.ID,
		Type:              after.Type,
		Status:            after.Status,
		Fields:            after.Fields,
		ProjectedTemplate: after.Template,
	}

	// 7. Create admission & noninitial creation guards.
	if before == nil {
		if lifecycle {
			violations = append(violations, invalid("status", "lifecycle operation requires an existing bead")...)
		}
		createMethod := "node.create"
		if compat != nil {
			createMethod = "bead.create"
		}
		res, err := cat.ResolveMethod(after.Type, createMethod, facts.TargetStatus)
		if err != nil {
			return append(violations, invalid("targetStatus", "create target must name an admitted nonterminal workflow status")...)
		}
		if after.Status != res.Target {
			violations = append(violations, Violation{Code: "ontology_use_slot_verb", Field: "status", Message: "new beads must enter the selected create status"})
		}
		if facts.TargetStatus != nil && res.Target != w.Initial {
			dec, err := cat.ValidateTransitionG(after.Type, createMethod, w.Initial, res.Target, row, factSource, false)
			if err != nil {
				violations = append(violations, gDispatchViolations(err, createMethod)...)
			} else {
				// Pure-G creation binding allows targets declared in w.Creation.Targets
				// even when no explicit target_guards rule names that target (creation
				// guards and any matching target_guards were already evaluated).
				allowed := dec.Allowed
				if compat == nil && w.Creation != nil && contains(w.Creation.Targets, res.Target) {
					allowed = len(dec.FailedGuards) == 0 && !dec.MissingObservation
				}
				if !allowed {
					violations = append(violations, gTransitionDecisionViolations(cat, dec, "transition from initial is not allowed")...)
				}
			}
		}
		return violations
	}

	// 8. Ordinary update (no lifecycle transition).
	if !lifecycle {
		return violations
	}

	// 9. Compatibility lifecycle transition (including guarded close settlement).
	res, err := cat.ResolveMethod(after.Type, method, facts.TargetStatus)
	if err != nil {
		return append(violations, invalid("status", "lifecycle slot is unavailable")...)
	}
	if before.Type != after.Type || before.Project != after.Project {
		return append(violations, invalid("status", "lifecycle operation cannot move project or change type")...)
	}
	if after.Status != res.Target || (!settlement && before.Status == after.Status) {
		return append(violations, invalid("status", "proposal does not enter the selected lifecycle slot")...)
	}
	if !contains(w.Statuses, before.Status) {
		return append(violations, invalid("status", "source is outside workflow")...)
	}
	dec, err := cat.ValidateTransitionG(after.Type, method, before.Status, res.Target, row, factSource, settlement)
	if err != nil {
		return append(violations, gDispatchViolations(err, method)...)
	}
	if !dec.Allowed {
		if method == "bead.claim" || method == "bead.claimNext" {
			if !contains(w.StateSets["ready"], before.Status) {
				return append(violations, invalid("status", "claim requires an unstarted source")...)
			}
		}
		violations = append(violations, gTransitionDecisionViolations(cat, dec, "transition is not allowed")...)
	}
	return violations
}

func (e Effective) gValidateTypedAction(before, after *BeadState, method string, facts GuardFacts, factSource edition2.FactSource) []Violation {
	if method != TransitionMethod {
		return edition2Violation("invalid_params", ReasonActionContext, "action", "a typed action requires node.transition")
	}
	if before == nil {
		return transitionScope("node.transition requires an existing node")
	}
	if before.Type != after.Type || before.Project != after.Project {
		return transitionScope("node.transition cannot move project or change type")
	}
	if len(facts.RequestTouched) != 0 {
		return transitionScope("node.transition cannot modify fields directly")
	}
	if !sameFieldMaps(before.Fields, after.Fields) {
		return transitionScope("node.transition cannot modify fields")
	}
	res, violations := e.GDispatchAction(*before, facts.Action, facts.TargetStatus, factSource)
	if len(violations) != 0 {
		return violations
	}
	if after.Status != res.Target {
		return transitionScope("node.transition must enter the action's selected target status")
	}
	return nil
}

// GValidateUnchangedParent rechecks every matching Format-G target_guards rule
// entering parent's current status after a graph-affecting edit, without
// emitting a synthetic transition.
func (e Effective) GValidateUnchangedParent(parent BeadState, factSource edition2.FactSource) []Violation {
	if !e.Edition2Mode() {
		return nil
	}
	cat := e.edition2G
	t, ok := cat.Types[parent.Type]
	if !ok || t.Archived {
		return nil
	}
	w, ok := cat.Workflows[t.Workflow]
	if !ok || w.Archived || !contains(w.Statuses, parent.Status) {
		return nil
	}
	row := edition2.Row{
		ID:                parent.ID,
		Type:              parent.Type,
		Status:            parent.Status,
		Fields:            parent.Fields,
		ProjectedTemplate: parent.Template,
	}
	var violations []Violation
	for _, rule := range w.TargetGuards {
		if rule.To != parent.Status {
			continue
		}
		for _, id := range rule.Guards {
			guard, exists := cat.Guards[id]
			if !exists {
				continue
			}
			// Match edition-1 unchanged-parent recheck scope: only structural
			// graph/child/blocker/satisfaction guards on the unchanged parent.
			if !gIsUnchangedParentGuard(guard) {
				continue
			}
			val, err := cat.EvalPredicateWithFacts(parent.Type, guard, row, factSource)
			if err != nil {
				var missing *edition2.MissingObservationError
				if errors.As(err, &missing) {
					violations = append(violations, Violation{Code: "ontology_guard_failed", Guard: gGuardKindFromOp(guard.Op), Message: missing.Error()})
					continue
				}
				violations = append(violations, Violation{Code: "internal_error", Message: err.Error()})
				continue
			}
			if val != edition2.True {
				violations = append(violations, Violation{Code: "ontology_guard_failed", Guard: gGuardKindFromOp(guard.Op), Message: fmt.Sprintf("parent invariant guard %q failed", id)})
			}
		}
	}
	return violations
}

func gIsUnchangedParentGuard(p edition2.Predicate) bool {
	switch p.Op {
	case edition2.OpNoOpenChildren, edition2.OpNoOpenBlockers, edition2.OpSatisfied, edition2.OpEdgeQuantified:
		return true
	case edition2.OpAllOf, edition2.OpAnyOf:
		for _, a := range p.Args {
			if gIsUnchangedParentGuard(a) {
				return true
			}
		}
	case edition2.OpNot:
		return p.Arg != nil && gIsUnchangedParentGuard(*p.Arg)
	}
	return false
}

// GNeedsPermissionGuard reports whether evaluating a transition from fromStatus
// to toStatus under method/action on a Format-G catalog invokes an OpPermission
// predicate.
func (e Effective) GNeedsPermissionGuard(typ, method, action, fromStatus, toStatus string, settlement bool) bool {
	if !e.Edition2Mode() {
		return false
	}
	cat := e.edition2G
	t, ok := cat.Types[typ]
	if !ok || t.Archived {
		return false
	}
	w, ok := cat.Workflows[t.Workflow]
	if !ok || w.Archived {
		return false
	}
	hasPerm := func(ids []string) bool {
		for _, id := range ids {
			if gPredicateHasOp(cat.Guards[id], edition2.OpPermission) {
				return true
			}
		}
		return false
	}
	if method == TransitionMethod && action != "" {
		if a, ok := w.Actions[action]; ok && hasPerm(a.Guards) {
			return true
		}
	}
	if (method == "bead.create" || method == "node.create") && w.Creation != nil && hasPerm(w.Creation.Guards) {
		return true
	}
	if cat.Compatibility != nil {
		if lw, ok := cat.Compatibility.Workflows[t.Workflow]; ok {
			if mb, ok := lw.Methods[method]; ok && mb.Action != "" {
				if a, ok := w.Actions[mb.Action]; ok && hasPerm(a.Guards) {
					return true
				}
			}
		}
	}
	for _, rule := range w.TargetGuards {
		if rule.To != toStatus {
			continue
		}
		matches := len(rule.From) == 0 || contains(rule.From, fromStatus) || settlement
		if matches && hasPerm(rule.Guards) {
			return true
		}
	}
	return false
}

func gPredicateHasOp(p edition2.Predicate, op edition2.PredicateOp) bool {
	if p.Op == op {
		return true
	}
	switch p.Op {
	case edition2.OpAllOf, edition2.OpAnyOf:
		for _, a := range p.Args {
			if gPredicateHasOp(a, op) {
				return true
			}
		}
	case edition2.OpNot:
		return p.Arg != nil && gPredicateHasOp(*p.Arg, op)
	case edition2.OpEdgeQuantified:
		return p.Predicate != nil && gPredicateHasOp(*p.Predicate, op)
	}
	return false
}

// GApproveGate evaluates a legacy manual gate approval indicator on a Format-G
// store when LegacyGateIndicators is enabled (threshold-1 only; zero protected
// effects; resolves close target via edition2.Catalog.ResolveMethod).
func (e Effective) GApproveGate(state GateState, principal model.PrincipalRef, authenticated bool) (GateDecision, error) {
	if !e.LegacyGateIndicatorsEnabled() {
		return GateDecision{}, gateFailure("unsupported", "legacy gate indicators are disabled on this edition-2 store")
	}
	if state.Kind == "" {
		return GateDecision{}, gateFailure("invalid_params", "gate kind is required")
	}
	kind, ok := e.Gate(state.Kind)
	if !ok {
		return GateDecision{}, gateFailure("invalid_params", "unknown or archived gate kind")
	}
	minApprovals, err := gateMinApprovals(kind)
	if err != nil {
		return GateDecision{}, gateFailure("invalid_params", err.Error())
	}
	if minApprovals > 1 {
		return GateDecision{}, gateFailure("unsupported", "multi-approval gates require Profile I")
	}
	decision, err := EvaluateApproval(kind, state, principal, authenticated)
	if err != nil {
		return GateDecision{}, err
	}
	return e.gWithGateTransitionStatus(state, decision)
}

// GReportGate evaluates a legacy nonmanual gate report indicator on a Format-G
// store when LegacyGateIndicators is enabled (pending/stale only; zero
// protected effects; resolves close/fail target via ResolveMethod).
func (e Effective) GReportGate(state GateState, outcome Outcome) (GateDecision, error) {
	if !e.LegacyGateIndicatorsEnabled() {
		return GateDecision{}, gateFailure("unsupported", "legacy gate indicators are disabled on this edition-2 store")
	}
	if state.Kind == "" {
		return GateDecision{}, gateFailure("invalid_params", "gate kind is required")
	}
	kind, ok := e.Gate(state.Kind)
	if !ok {
		return GateDecision{}, gateFailure("invalid_params", "unknown or archived gate kind")
	}
	decision, err := ResolveGate(kind, state, outcome)
	if err != nil {
		return GateDecision{}, err
	}
	return e.gWithGateTransitionStatus(state, decision)
}

func (e Effective) gWithGateTransitionStatus(state GateState, decision GateDecision) (GateDecision, error) {
	if decision.Transition == nil {
		return decision, nil
	}
	if state.Type == "" {
		return GateDecision{}, gateFailure("invalid_params", "gate type is required for a resolved transition")
	}
	method := methodForSlot(decision.Transition.Slot)
	res, err := e.edition2G.ResolveMethod(state.Type, method, nil)
	if err != nil {
		return GateDecision{}, gateFailure("ontology_guard_failed", "gate resolution slot is unavailable")
	}
	decision.Transition.Status = res.Target
	return decision, nil
}

func gFieldViolations(err error) []Violation {
	var refusal *edition2.FieldError
	if !errors.As(err, &refusal) {
		return []Violation{{Code: "internal_error", Field: "fields", Message: "typed field validation failed"}}
	}
	code := model.ErrorCode("invalid_params")
	switch refusal.Code {
	case edition2.FieldUnknown:
		code = "ontology_unknown_field"
	case edition2.FieldOwned:
		code = "field_owned"
	case edition2.FieldProtected, edition2.FieldServer:
		code = "protected_record"
	}
	field := "type"
	if refusal.Field != "" {
		field = "fields." + refusal.Field
	}
	return []Violation{{Code: code, Field: field, Message: refusal.Message, Reason: refusal.Code}}
}

func gDispatchViolations(err error, action string) []Violation {
	var missing *edition2.MissingObservationError
	if errors.As(err, &missing) {
		return []Violation{{Code: "ontology_guard_failed", Message: missing.Error()}}
	}
	var refusal *edition2.DispatchError
	if !errors.As(err, &refusal) {
		return []Violation{{Code: "internal_error", Field: "action", Message: "typed action dispatch failed"}}
	}
	switch refusal.Code {
	case edition2.DispatchUnknownType, edition2.DispatchUnknownAction:
		return unknownActionViolation(action)
	case edition2.DispatchInvalidTarget:
		return edition2Violation("invalid_params", edition2.DispatchInvalidTarget, "targetStatus", refusal.Message)
	case edition2.DispatchArchived:
		return edition2Violation("invalid_params", edition2.DispatchArchived, "status", refusal.Message)
	case edition2.DispatchEqualTransition:
		return edition2Violation("precondition_failed", ReasonEqualTransition, "status", refusal.Message)
	case edition2.DispatchWrongSourceState:
		return edition2Violation("precondition_failed", ReasonWrongSourceState, "status", refusal.Message)
	case edition2.DispatchGuardFailed:
		return []Violation{{Code: "ontology_guard_failed", Guard: GuardKind(refusal.Guard), Message: refusal.Message, Reason: ReasonGuardFailed}}
	default:
		return []Violation{{Code: "internal_error", Field: "action", Message: "typed action dispatch failed"}}
	}
}

func gTransitionDecisionViolations(cat *edition2.Catalog, dec edition2.TransitionDecision, unmatchedMsg string) []Violation {
	var violations []Violation
	for _, fg := range dec.FailedGuards {
		kind := gGuardKindFromOp(fg.Op)
		msg := fmt.Sprintf("transition guard %q failed", fg.GuardID)
		if fg.Missing {
			msg = fmt.Sprintf("transition guard %q missing required observation", fg.GuardID)
		}
		violations = append(violations, Violation{Code: "ontology_guard_failed", Guard: kind, Message: msg})
	}
	if len(violations) == 0 && !dec.Matched {
		violations = append(violations, invalid("status", unmatchedMsg)...)
	}
	if len(violations) == 0 {
		violations = append(violations, Violation{Code: "ontology_guard_failed", Message: unmatchedMsg})
	}
	return violations
}

func sameFieldMaps(a, b map[string]any) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func gTouchedWriteClassViolations(t edition2.Type, before map[string]any, facts GuardFacts) []Violation {
	if len(facts.RequestTouched) == 0 {
		return nil
	}
	var out []Violation
	for _, path := range facts.RequestTouched {
		key, ok := strings.CutPrefix(path, "fields.")
		if !ok {
			continue
		}
		f, declared := t.Fields[key]
		if !declared {
			continue
		}
		switch f.Write {
		case edition2.WriteProtected:
			out = append(out, Violation{Code: "protected_record", Field: path, Message: fmt.Sprintf("field %q of type %q is protected", key, t.Key), Reason: edition2.FieldProtected, Path: path})
		case edition2.WriteServer:
			out = append(out, Violation{Code: "protected_record", Field: path, Message: fmt.Sprintf("field %q of type %q is server-owned", key, t.Key), Reason: edition2.FieldServer, Path: path})
		case edition2.WriteCreateOnly:
			out = append(out, Violation{Code: "invalid_params", Field: path, Message: fmt.Sprintf("field %q of type %q is create_only", key, t.Key), Reason: edition2.FieldCreateOnly, Path: path})
		case edition2.WriteImmutable:
			if _, had := before[key]; had {
				out = append(out, Violation{Code: "invalid_params", Field: path, Message: fmt.Sprintf("field %q of type %q is immutable", key, t.Key), Reason: edition2.FieldImmutable, Path: path})
			}
		}
	}
	return out
}

func gGuardKindFromOp(op edition2.PredicateOp) GuardKind {
	switch op {
	case edition2.OpNotTemplate:
		return NotTemplate
	case edition2.OpNoOpenChildren:
		return NoOpenChildren
	case edition2.OpNoOpenBlockers:
		return NoOpenBlockers
	case edition2.OpPermission:
		return Permission
	case edition2.OpFieldEquals:
		return FieldEquals
	case edition2.OpFieldPresent, edition2.OpAllOf:
		return FieldsRequired
	case edition2.OpEvidence:
		return EvidenceRequired
	default:
		return GuardKind(op)
	}
}
