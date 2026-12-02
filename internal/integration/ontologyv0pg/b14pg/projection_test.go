package b14pg_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const b14PortCell = "V0-X.pg-b14-original-label-port"

var b14StepLetters = map[string]string{
	"gate_kind": "a", "gate_state": "a", "gate_approvals": "a", "gate_approval_count": "a", "gate_details": "a",
	"credentials": "b", "corrected-template": "c", "restore-membership": "d", "stale-replay": "d",
	"revoked-grant": "e", "cold-reopen": "f", "restored-grant-replay": "g",
}

func (h *host) head() uint64 {
	h.t.Helper()
	head, err := h.meta().Head.Uint64()
	if err != nil {
		h.t.Fatal(err)
	}
	return head
}

func (h *host) logical(value any) any {
	switch value := value.(type) {
	case string:
		if name, ok := h.logicalIDs[value]; ok {
			return name
		}
	case map[string]any:
		normalized := make(map[string]any, len(value))
		for key, field := range value {
			switch key {
			case "storeId", "incarnation", "revision", "timestamp", "dsn", "port":
				continue
			case "token":
				normalized[key] = "<synthetic-token>"
			default:
				normalized[key] = h.logical(field)
			}
		}
		return normalized
	case []any:
		normalized := make([]any, len(value))
		for i, item := range value {
			normalized[i] = h.logical(item)
		}
		return normalized
	}
	return value
}

func (h *host) stepChanges(s *stepEvidence, wire wireEvidence) ([]map[string]any, []map[string]any) {
	h.t.Helper()
	changes, events := []map[string]any{}, []map[string]any{}
	if wire.HeadAfter <= wire.HeadBefore || s.After == nil {
		return changes, events
	}
	var after state
	if err := json.Unmarshal(s.After.Snapshot, &after); err != nil {
		h.t.Fatal(err)
	}
	kinds := make(map[string]string, len(after.Rows))
	for _, row := range after.Rows {
		kinds[row.Ref.ID] = row.Kind
	}
	for _, entry := range after.History {
		revision, err := entry.Revision.Uint64()
		if err != nil {
			h.t.Fatal(err)
		}
		if revision <= wire.HeadBefore || revision > wire.HeadAfter {
			continue
		}
		for _, change := range entry.Changes {
			changes = append(changes, map[string]any{"logical_ref": h.logical(change.Ref.ID), "op": change.Op, "kind": kinds[change.Ref.ID]})
		}
		for _, event := range entry.Events {
			index, err := event.Index.Uint64()
			if err != nil {
				h.t.Fatal(err)
			}
			events = append(events, map[string]any{"type": event.Type, "index": index,
				"logical_ref": h.logical(event.Resource.Ref.ID), "method": event.Provenance.Method})
		}
	}
	return changes, events
}

func (h *host) project(s *stepEvidence, wire wireEvidence, name string) map[string]any {
	h.t.Helper()
	var req struct {
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	var reply struct {
		Result struct {
			Bead struct {
				Fields map[string]any `json:"fields"`
			} `json:"bead"`
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		} `json:"result"`
		Error *struct {
			Data struct {
				Code    string         `json:"code"`
				Details map[string]any `json:"details"`
			} `json:"data"`
		} `json:"error"`
		Meta struct {
			Replayed bool `json:"replayed"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(wire.Request, &req); err != nil {
		h.t.Fatal(err)
	}
	if wire.Response == "" || !json.Valid([]byte(wire.Response)) {
		// The raw evidence retains transport and malformed-response failures.
		return nil
	}
	if err := json.Unmarshal([]byte(wire.Response), &reply); err != nil {
		h.t.Fatal(err)
	}
	key := ""
	if meta, ok := req.Params["_meta"].(map[string]any); ok {
		key, _ = meta["idempotencyKey"].(string)
	}
	principal := map[string]any{"kind": "", "id": ""}
	if wire.Principal != nil {
		principal = map[string]any{"kind": wire.Principal.Kind, "id": wire.Principal.ID}
	}
	receipt := map[string]any{"present": false, "principal": principal, "method": req.Method, "key": key}
	for _, observation := range s.Receipts {
		if observation.Key == key && observation.Method == req.Method {
			receipt["present"] = observation.Record != nil
			if observation.Record != nil {
				receipt["principal"] = map[string]any{"kind": observation.Principal.Kind, "id": observation.Principal.ID}
			}
		}
	}
	code, outcome := "", "accepted"
	detailKeys, violations := []string{}, []string{}
	if reply.Error != nil {
		code, outcome = reply.Error.Data.Code, "refused"
		for key := range reply.Error.Data.Details {
			detailKeys = append(detailKeys, key)
		}
		if found, ok := reply.Error.Data.Details["violations"].([]any); ok {
			for _, raw := range found {
				if detail, ok := raw.(map[string]any); ok {
					for _, field := range []string{"code", "guard"} {
						if value, ok := detail[field].(string); ok && value != "" {
							violations = append(violations, value)
							break
						}
					}
				}
			}
		}
		sort.Strings(detailKeys)
		sort.Strings(violations)
	}
	readback := map[string]any{}
	for _, key := range []string{"title", "status", "priority", "template"} {
		if value, ok := reply.Result.Bead.Fields[key]; ok {
			readback[key] = h.logical(value)
		}
	}
	ready := []string{}
	for _, item := range reply.Result.Items {
		ready = append(ready, h.logical(item.ID).(string))
	}
	sort.Strings(ready)
	changes, events := h.stepChanges(s, wire)
	return map[string]any{
		"cell": b14PortCell, "step": name, "method": req.Method, "actor": principal,
		"idempotency_key": key, "request": h.logical(req.Params), "outcome": outcome,
		"error":      map[string]any{"code": code, "violation_codes_sorted": violations, "detail_keys_sorted": detailKeys},
		"head_delta": int64(wire.HeadAfter) - int64(wire.HeadBefore), "changes": changes, "events": events,
		"receipt": receipt, "replayed": reply.Meta.Replayed, "ready_or_list_logical_ids_sorted": ready, "readback_fields": readback,
	}
}

func (h *host) writeProjection() {
	h.t.Helper()
	var out bytes.Buffer
	count := map[string]int{}
	for _, step := range h.steps {
		letter, ok := b14StepLetters[step.Name]
		if !ok {
			continue
		}
		for _, wire := range step.Requests {
			count[letter]++
			if wire.Response == "" {
				continue
			}
			var request struct {
				Method string `json:"method"`
			}
			if err := json.Unmarshal(wire.Request, &request); err != nil {
				h.t.Fatal(err)
			}
			action := step.Name + "-" + strings.ReplaceAll(request.Method, ".", "-")
			name := fmt.Sprintf("S1.%s.%d-%s", letter, count[letter], action)
			row := h.project(step, wire, name)
			if row == nil {
				continue
			}
			encoded, err := json.Marshal(row)
			if err != nil {
				h.t.Fatal(err)
			}
			out.Write(encoded)
			out.WriteByte('\n')
		}
	}
	if err := os.WriteFile(filepath.Join(outputDir(h.t), "normalized-steps.jsonl"), out.Bytes(), 0600); err != nil {
		h.t.Fatal(err)
	}
}
