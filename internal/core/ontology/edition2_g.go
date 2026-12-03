package ontology

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

func hashHex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Edition2Mode reports whether this effective catalog executes exclusively
// under the unified Format-G Edition-2 engine (as opposed to pre-G edition-1
// or V1 provisional extension layering).
func (e Effective) Edition2Mode() bool { return e.edition2G != nil }

// Edition2G returns the compiled Format-G Edition-2 catalog attached to this
// effective view, or nil on pre-G stores.
func (e Effective) Edition2G() *edition2.Catalog { return e.edition2G }

// Edition2Envelope returns the compiled Format-G envelope attached to this
// snapshot, or nil on pre-G stores.
func (s Snapshot) Edition2Envelope() *edition2.Envelope { return s.edition2Env }

// WithEdition2G attaches a compiled Format-G Edition-2 envelope to the
// snapshot so G-marked stores route exclusively through Edition 2 while
// leaving pre-G snapshots and V1 provisional extensions untouched.
func (s Snapshot) WithEdition2G(env *edition2.Envelope) (Snapshot, []Problem) {
	if env == nil || env.Base == nil {
		return s, []Problem{{Code: "invalid_params", Path: "edition2g", Message: "Format-G envelope with base catalog is required"}}
	}
	if !env.Base.FormatGMode {
		return s, []Problem{{Code: "invalid_params", Path: "edition2g.base", Message: "catalog was not compiled with Format-G compiler"}}
	}
	if len(env.Base.Policies) > 0 {
		return s, []Problem{{Code: "unsupported", Path: "edition2g.base.attestation_policies", Message: "Profile I attestation policies are not admitted on G-without-I stores"}}
	}
	if s.base.edition2 != nil {
		return s, []Problem{{Code: "invalid_params", Path: "edition2g", Message: "Format-G envelope cannot be combined with a V1 provisional extension layer"}}
	}
	for _, key := range slices.Sorted(maps.Keys(env.Overlays)) {
		ov := env.Overlays[key]
		if ov == nil || !ov.FormatGMode {
			return s, []Problem{{Code: "invalid_params", Path: "edition2g.overlays." + key, Message: "overlay catalog was not compiled with Format-G compiler"}}
		}
		if len(ov.Policies) > 0 {
			return s, []Problem{{Code: "unsupported", Path: "edition2g.overlays." + key + ".attestation_policies", Message: "Profile I attestation policies are not admitted on G-without-I stores"}}
		}
	}
	out := s
	out.edition2Env = env
	out.base.edition2G = env.Base
	out.projects = make(map[string]Effective, len(s.projects))
	for project, effective := range s.projects {
		effective.edition2G = env.EffectiveForScope(project)
		out.projects[project] = effective
	}
	return out, nil
}

// CompileEdition2G constructs a Format-G-only Snapshot directly from a
// compiled plug.ontology/2 envelope (for fresh Format-G genesis stores that
// have no edition-1 predecessor document).
func CompileEdition2G(env *edition2.Envelope) (Snapshot, []Problem) {
	if env == nil || env.Base == nil {
		return Snapshot{}, []Problem{{Code: "invalid_params", Path: "edition2g", Message: "Format-G envelope with base catalog is required"}}
	}
	snap := Snapshot{
		base:     Effective{},
		projects: map[string]Effective{},
		digest:   env.CompilationDigest,
	}
	return snap.WithEdition2G(env)
}

var beadsPresetDocumentBytes = []byte(`{
  "format": "plug.ontology/2",
  "statuses": {
    "todo": {"name": "Todo"},
    "in_progress": {"name": "In progress"},
    "done": {"name": "Done"},
    "failed": {"name": "Failed"},
    "canceled": {"name": "Canceled"},
    "backlog": {"name": "Backlog"}
  },
  "guards": {
    "not_template": {"op": "field_equals", "path": "fields.template", "value": false},
    "not_blocked": {"op": "field_equals", "path": "fields.blocked", "value": false},
    "blocker_done": {"op": "status_in", "set": "terminal"},
    "blockers_satisfied": {"op": "satisfied", "relation": "blocks"},
    "children_done": {
      "op": "edge_quantified",
      "relation": "parent-child",
      "direction": "in",
      "target_types": ["issue"],
      "quantifier": "all",
      "max_depth": 1,
      "predicate": {"op": "status_in", "set": "terminal"}
    },
    "perm_transition": {"op": "permission"}
  },
  "workflows": {
    "issue": {
      "statuses": ["todo", "in_progress", "done", "failed", "canceled", "backlog"],
      "initial": "todo",
      "state_sets": {
        "ready": ["todo"],
        "started": ["in_progress"],
        "terminal": ["done", "failed", "canceled"],
        "success": ["done"],
        "failure": ["failed"],
        "backlog": ["backlog"],
        "create": ["todo", "in_progress", "backlog"]
      },
      "target_guards": [
        {"from": ["todo"], "to": "in_progress", "guards": ["not_template", "not_blocked", "blockers_satisfied", "perm_transition"]},
        {"to": "done", "guards": ["not_template", "children_done", "not_blocked", "blockers_satisfied", "perm_transition"]},
        {"to": "failed", "guards": ["children_done", "perm_transition"]},
        {"to": "canceled", "guards": ["perm_transition"]},
        {"to": "todo", "guards": ["perm_transition"]},
        {"to": "backlog", "guards": ["perm_transition"]}
      ],
      "actions": {
        "claim": {
          "from": ["todo"],
          "targets": ["in_progress"],
          "default": "in_progress",
          "effects": [
            {"op": "stamp_start", "when": "changed"},
            {"op": "clear_close", "when": "changed"},
            {"op": "acquire_lease", "when": "changed"}
          ]
        },
        "close": {
          "from": ["todo", "in_progress", "done", "failed", "canceled", "backlog"],
          "targets": ["done"],
          "default": "done",
          "effects": [
            {"op": "record_first_reason", "when": "first_success"},
            {"op": "append_close_comment", "when": "new_reason"},
            {"op": "stamp_close", "when": "first_success"},
            {"op": "release_lease", "when": "admitted"}
          ]
        },
        "reopen": {
          "from": ["todo", "in_progress", "done", "failed", "canceled", "backlog"],
          "targets": ["todo"],
          "default": "todo",
          "effects": [
            {"op": "clear_reason", "when": "changed"},
            {"op": "clear_close", "when": "changed"},
            {"op": "release_lease", "when": "admitted"}
          ]
        },
        "fail": {
          "from": ["todo", "in_progress", "done", "failed", "canceled", "backlog"],
          "targets": ["failed"],
          "default": "failed",
          "effects": [
            {"op": "stamp_close", "when": "changed"},
            {"op": "release_lease", "when": "admitted"}
          ]
        },
        "cancel": {
          "from": ["todo", "in_progress", "done", "failed", "canceled", "backlog"],
          "targets": ["canceled"],
          "default": "canceled",
          "effects": [
            {"op": "stamp_close", "when": "changed"},
            {"op": "release_lease", "when": "admitted"}
          ]
        },
        "defer": {
          "from": ["todo", "in_progress", "done", "failed", "canceled", "backlog"],
          "targets": ["backlog"],
          "default": "backlog",
          "effects": [
            {"op": "clear_reason", "when": "changed"},
            {"op": "clear_close", "when": "changed"},
            {"op": "release_lease", "when": "admitted"}
          ]
        }
      },
      "creation": {
        "targets": ["todo", "in_progress", "backlog"]
      },
      "ready_order": [
        {"field": "fields.priority", "direction": "asc"},
        {"field": "createdAt", "direction": "asc"},
        {"field": "id", "direction": "asc"}
      ]
    }
  },
  "types": {
    "issue": {
      "name": "Issue",
      "workflow": "issue",
      "fields": {
        "title": {"type": "string"},
        "description": {"type": "string"},
        "labels": {"type": "strings"},
        "blocked": {"type": "boolean", "default": false},
        "priority": {"type": "integer", "minimum": 0, "maximum": 4, "default": 2},
        "template": {"type": "boolean", "default": false}
      }
    }
  },
  "edge_kinds": {
    "parent-child": {
      "name": "Parent Child",
      "source_types": ["issue"],
      "target_types": ["issue"],
      "target_arms": ["local"],
      "hierarchy": "single_parent",
      "acyclic": true,
      "pair_unique": "kind",
      "on_delete": "restrict"
    },
    "blocks": {
      "name": "Blocks",
      "source_types": ["issue"],
      "target_types": ["issue"],
      "target_arms": ["local", "external"],
      "acyclic": true,
      "pair_unique": "kind",
      "on_delete": "detach",
      "satisfaction": "blocker_done"
    }
  },
  "queues": {
    "ready": {
      "candidate_types": ["issue"],
      "predicate": {
        "op": "all_of",
        "args": [
          {"op": "status_in", "set": "ready"},
          {"op": "field_equals", "path": "fields.template", "value": false}
        ]
      },
      "consumers": {
        "list": {},
        "count": {},
        "claim": {"action": "claim"}
      }
    }
  }
}`)

// BeadsPresetDocument returns an owned copy of the canonical pure Edition-2
// Beads workflow preset document for `plug init --preset beads`.
func BeadsPresetDocument() []byte {
	return append([]byte(nil), beadsPresetDocumentBytes...)
}

// BeadsPresetCatalog compiles BeadsPresetDocument with the Format-G compiler.
func BeadsPresetCatalog() (*edition2.Catalog, error) {
	return edition2.CompileG(BeadsPresetDocument())
}
