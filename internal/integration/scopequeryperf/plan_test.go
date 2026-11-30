package scopequeryperf_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Capture exactly the first page, its signed continuation, and the count on
// the first warmup of each cell. A fallback that never issues the production
// SQL statement cannot supply a plan.
func checkScopeReadyPlans(t *testing.T, plans []driver.ScopeReadyPlan) {
	t.Helper()
	if len(plans) != 3 || plans[0].Grouped || plans[0].Continuation ||
		plans[1].Grouped || !plans[1].Continuation || !plans[2].Grouped || plans[2].Continuation {
		t.Fatalf("expected first page, keyset continuation and group plans, captured %d", len(plans))
	}
	for i, p := range plans {
		var ok bool
		switch p.Engine {
		case "sqlite":
			ok = sqliteScopePlan(p)
		case "postgres":
			ok = postgresScopePlan(p)
		}
		if !ok {
			t.Fatalf("unexpected %s SQL plan for grouped=%t continuation=%t: %v", p.Engine, p.Grouped, p.Continuation, p.Steps)
		}
		t.Logf("SCOPE_QUERY_PLAN engine=%s operation=%s steps=%s", p.Engine, []string{"first_page", "continuation", "grouped_count"}[i], strings.Join(p.Steps, "\n"))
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

type postgresPlanNode struct {
	Type      string             `json:"Node Type"`
	Relation  string             `json:"Relation Name"`
	Index     string             `json:"Index Name"`
	Condition string             `json:"Index Cond"`
	Children  []postgresPlanNode `json:"Plans"`
}

func postgresScopePlan(p driver.ScopeReadyPlan) bool {
	var document []struct{ Plan postgresPlanNode }
	if len(p.Steps) != 1 || json.Unmarshal([]byte(p.Steps[0]), &document) != nil || len(document) != 1 {
		return false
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
		covered = covered || n.Type == "Index Only Scan" && n.Index == "scope_ready_live_group"
		if n.Index == "scope_ready_live_page" && (!p.Continuation || strings.Contains(n.Condition, "ROW(order_key, member_id) > ROW(")) {
			ordered = true
		}
	}
	return p.Grouped && covered || !p.Grouped && ordered && limit
}
