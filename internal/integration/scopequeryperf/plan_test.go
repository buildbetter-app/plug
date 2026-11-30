package scopequeryperf_test

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Capture exactly the first page, its signed continuation, and the count on
// the first warmup of each cell. A fallback that never issues the production
// SQL statement cannot supply a plan.
func checkScopeReadyPlans(t *testing.T, engine, visibility string, plans []driver.ScopeReadyPlan) {
	t.Helper()
	if len(plans) != 3 || plans[0].Grouped || plans[0].Continuation ||
		plans[1].Grouped || !plans[1].Continuation || !plans[2].Grouped || plans[2].Continuation {
		t.Fatalf("expected first page, keyset continuation and group plans, captured %d", len(plans))
	}
	if visibility != "sparse" && visibility != "dense" {
		t.Fatalf("unknown visibility %q", visibility)
	}
	for i, p := range plans {
		if p.Engine != engine {
			t.Fatalf("captured %s plan on %s fixture", p.Engine, engine)
		}
		var ok bool
		switch p.Engine {
		case "sqlite":
			if visibility == "sparse" {
				ok = sqliteSparseScopePlan(p)
			} else {
				ok = sqliteScopePlan(p)
			}
		case "postgres":
			ok = postgresScopePlan(p, visibility == "sparse")
		}
		if !ok {
			t.Fatalf("unexpected %s %s SQL plan for grouped=%t continuation=%t: %v", p.Engine, visibility, p.Grouped, p.Continuation, p.Steps)
		}
		t.Logf("SCOPE_QUERY_PLAN engine=%s visibility=%s operation=%s steps=%s", p.Engine, visibility, []string{"first_page", "continuation", "grouped_count"}[i], strings.Join(p.Steps, "\n"))
	}
}

func sqliteScopePlan(p driver.ScopeReadyPlan) bool {
	matched := false
	for _, step := range p.Steps {
		detail := strings.ToLower(step)
		if strings.Contains(detail, "temp b-tree") || strings.Contains(detail, "scan scope_ready_live_order") {
			return false
		}
		if strings.Contains(detail, "search scope_ready_live_order ") && strings.Contains(detail, "scope_key=?") {
			if p.Grouped {
				matched = matched || strings.Contains(detail, "using covering index scope_ready_live_group ")
			} else if strings.Contains(detail, "index scope_ready_live_page ") {
				if p.Continuation {
					matched = matched || strings.Contains(detail, "(order_key,member_id)>(?,?)")
				} else {
					matched = matched || strings.Contains(detail, "order_key>?")
				}
			}
		}
	}
	return matched
}

// In SQLite, EQP lists nested loops from outer to inner. Sorting or grouping
// is bounded only when every rank row comes from an exact grant-driven seek.
func sqliteSparseScopePlan(p driver.ScopeReadyPlan) bool {
	sortStep := "use temp b-tree for order by"
	if p.Grouped {
		sortStep = "use temp b-tree for group by"
	}
	var grants, memberProbe, sorted bool
	for _, step := range p.Steps {
		detail := strings.ToLower(step)
		switch {
		case strings.HasPrefix(detail, "scan "):
			if !strings.HasPrefix(detail, "scan grants virtual table index ") || grants {
				return false
			}
			grants = true
		case strings.HasPrefix(detail, "search "):
			if !grants || memberProbe || !strings.HasPrefix(detail, "search scope_ready_live_order ") ||
				!strings.Contains(detail, "covering index scope_ready_live_member ") ||
				!sqliteMemberProbe.MatchString(detail) {
				return false
			}
			memberProbe = true
		case detail == sortStep:
			sorted = true
		}
	}
	return grants && memberProbe && sorted
}

type postgresPlanNode struct {
	Type      string             `json:"Node Type"`
	Relation  string             `json:"Relation Name"`
	Index     string             `json:"Index Name"`
	Condition string             `json:"Index Cond"`
	Function  string             `json:"Function Name"`
	Filter    string             `json:"Filter"`
	Alias     string             `json:"Alias"`
	SortKeys  []string           `json:"Sort Key"`
	GroupKeys []string           `json:"Group Key"`
	Children  []postgresPlanNode `json:"Plans"`
}

func postgresScopePlan(p driver.ScopeReadyPlan, sparse bool) bool {
	var document []struct{ Plan postgresPlanNode }
	if len(p.Steps) != 1 || json.Unmarshal([]byte(p.Steps[0]), &document) != nil || len(document) != 1 {
		return false
	}
	if sparse {
		return postgresSparseScopePlan(document[0].Plan, p)
	}
	nodes := []postgresPlanNode{document[0].Plan}
	var ordered, covered, limit bool
	for len(nodes) != 0 {
		n := nodes[len(nodes)-1]
		nodes = append(nodes[:len(nodes)-1], n.Children...)
		if !p.Grouped && strings.Contains(n.Type, "Sort") {
			return false
		}
		limit = limit || n.Type == "Limit"
		if n.Relation != "scope_ready_live_order" {
			continue
		}
		if !slices.Contains([]string{"Index Scan", "Index Only Scan"}, n.Type) || !strings.Contains(n.Condition, "scope_key") {
			return false
		}
		// Both covering rank indexes provide the grouped projection without heap
		// fetches. PostgreSQL may choose the page index when its narrower
		// visibility predicate has a lower estimated cost than the grouped index.
		covered = covered || n.Type == "Index Only Scan" &&
			(n.Index == "scope_ready_live_group" || n.Index == "scope_ready_live_page")
		if n.Index == "scope_ready_live_page" && (!p.Continuation || strings.Contains(n.Condition, "ROW(order_key, member_id) > ROW(")) {
			ordered = true
		}
	}
	return p.Grouped && covered || !p.Grouped && ordered && limit
}

var (
	sqliteMemberProbe     = regexp.MustCompile(`\(incarnation=\? and generation=\? and scope_key=\? and member_id=\?(?: and order_key>\?)?\)`)
	postgresGrantEquality = regexp.MustCompile(`(?i)\bmember_id\s*=\s*(?:grants\.)?id\b`)
	postgresKeyset        = regexp.MustCompile(`(?i)\(\s*(?:\w+\.)?order_key\s*,\s*(?:\w+\.)?member_id\s*\)\s*>\s*(?:row\s*)?\(`)
)

// The outer grant function bounds the nested loop. Its inner index must bind
// the member as well as the incarnation, generation and scope. A scope-only
// index condition with a later member filter still visits the entire cohort.
func postgresSparseScopePlan(root postgresPlanNode, p driver.ScopeReadyPlan) bool {
	if !p.Grouped && root.Type != "Limit" {
		return false
	}
	var grantLoop, memberProbe, sorted, aggregate, keyset bool
	nodes := []postgresPlanNode{root}
	for len(nodes) > 0 {
		n := nodes[len(nodes)-1]
		nodes = append(nodes[:len(nodes)-1], n.Children...)
		if n.Type == "Nested Loop" && len(n.Children) == 2 {
			outer := n.Children[0]
			for len(outer.Children) == 1 && outer.Relation == "" {
				outer = outer.Children[0]
			}
			grantLoop = grantLoop || outer.Type == "Function Scan" && outer.Function == "unnest" && outer.Alias == "grants"
		}
		if p.Continuation && postgresKeyset.MatchString(n.Filter) {
			keyset = true
		}
		if len(n.SortKeys) == 2 && strings.HasSuffix(n.SortKeys[0], "order_key") && strings.HasSuffix(n.SortKeys[1], "member_id") {
			sorted = true
		}
		if n.Type == "Aggregate" && len(n.GroupKeys) == 1 && strings.HasSuffix(n.GroupKeys[0], "member_type") {
			aggregate = true
		}
		if n.Relation != "scope_ready_live_order" {
			continue
		}
		if memberProbe || !slices.Contains([]string{"Index Scan", "Index Only Scan"}, n.Type) ||
			!slices.Contains([]string{"scope_ready_live_member", "scope_ready_live_order_pkey"}, n.Index) ||
			!postgresGrantEquality.MatchString(n.Condition) {
			return false
		}
		for _, key := range []string{"incarnation = ", "generation = ", "scope_key = "} {
			if !strings.Contains(n.Condition, key) {
				return false
			}
		}
		memberProbe = true
	}
	return grantLoop && memberProbe && (!p.Continuation || keyset) && (p.Grouped && aggregate || !p.Grouped && sorted)
}

func TestSQLiteSparsePlanRequiresGrantDrivenLookup(t *testing.T) {
	const grants = "SCAN grants VIRTUAL TABLE INDEX 1:"
	const point = "SEARCH scope_ready_live_order USING COVERING INDEX scope_ready_live_member (incarnation=? AND generation=? AND scope_key=? AND member_id=?)"
	const pointRange = "SEARCH scope_ready_live_order USING COVERING INDEX scope_ready_live_member (incarnation=? AND generation=? AND scope_key=? AND member_id=? AND order_key>?)"
	const rank = "SEARCH scope_ready_live_order USING INDEX scope_ready_live_page (incarnation=? AND generation=? AND scope_key=? AND order_key>?)"
	const order = "USE TEMP B-TREE FOR ORDER BY"
	const group = "USE TEMP B-TREE FOR GROUP BY"
	for _, tc := range []struct {
		name           string
		grouped, valid bool
		steps          []string
	}{
		{"ordered points", false, true, []string{grants, point, order}},
		{"ordered points with partial-index range", false, true, []string{grants, pointRange, order}},
		{"grouped points", true, true, []string{grants, point, group}},
		{"rank scan", false, false, []string{grants, rank, order}},
		{"rank scan beside point", false, false, []string{grants, point, "SCAN scope_ready_live_order", order}},
		{"reversed loop", true, false, []string{point, grants, group}},
		{"missing scope equality", true, false, []string{grants, strings.Replace(point, " AND scope_key=?", "", 1), group}},
	} {
		if got := sqliteSparseScopePlan(driver.ScopeReadyPlan{Steps: tc.steps, Grouped: tc.grouped}); got != tc.valid {
			t.Errorf("%s accepted=%t, want %t", tc.name, got, tc.valid)
		}
	}
}

func TestPostgresSparsePlanRequiresCorrelatedMemberCondition(t *testing.T) {
	grants := postgresPlanNode{Type: "Function Scan", Function: "unnest", Alias: "grants"}
	const scope = "(incarnation = $1) AND (generation = $2) AND (scope_key = $3)"
	const point = scope + " AND (member_id = grants.id)"
	const keyset = "(ROW(candidate.order_key, candidate.member_id) > ROW($4, $5))"
	for _, tc := range []struct {
		name, index, condition, filter string
		grouped, continuation, valid   bool
	}{
		{"first page", "scope_ready_live_order_pkey", point, "", false, false, true},
		{"continuation", "scope_ready_live_member", point, keyset, false, true, true},
		{"grouped", "scope_ready_live_member", strings.Replace(point, "grants.id", "id", 1), "", true, false, true},
		{"cohort index", "scope_ready_live_page", point, keyset, false, true, false},
		{"member equality only in filter", "scope_ready_live_member", scope, "member_id = grants.id", true, false, false},
		{"unrelated member parameter", "scope_ready_live_member", scope + " AND (member_id = $6)", "", false, false, false},
		{"missing keyset", "scope_ready_live_member", point, "", false, true, false},
	} {
		probe := postgresPlanNode{Type: "Index Scan", Relation: "scope_ready_live_order", Index: tc.index, Condition: tc.condition}
		filter := postgresPlanNode{Type: "Subquery Scan", Filter: tc.filter, Children: []postgresPlanNode{probe}}
		join := postgresPlanNode{Type: "Nested Loop", Children: []postgresPlanNode{grants, filter}}
		var root postgresPlanNode
		if tc.grouped {
			root = postgresPlanNode{Type: "Aggregate", GroupKeys: []string{"candidate.member_type"}, Children: []postgresPlanNode{join}}
		} else {
			order := postgresPlanNode{Type: "Sort", SortKeys: []string{"candidate.order_key", "candidate.member_id"}, Children: []postgresPlanNode{join}}
			root = postgresPlanNode{Type: "Limit", Children: []postgresPlanNode{order}}
		}
		if got := postgresSparseScopePlan(root, driver.ScopeReadyPlan{Grouped: tc.grouped, Continuation: tc.continuation}); got != tc.valid {
			t.Errorf("%s accepted=%t, want %t", tc.name, got, tc.valid)
		}
	}
}
