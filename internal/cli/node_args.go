package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

type nodeArgument struct {
	value          string
	typed          *model.NodeRef
	uri            *model.PlugURI
	target         map[string]any
	resource       []string
	resourcePrefix string
}

func parseNodeArgument(value, authority string) (nodeArgument, error) {
	arg := nodeArgument{value: value}
	if strings.HasPrefix(strings.TrimSpace(value), "{") {
		var ref model.NodeRef
		if err := json.Unmarshal([]byte(value), &ref); err != nil {
			return arg, err
		}
		arg.typed, arg.value = &ref, ref.Value()
	} else if strings.Contains(value, "://") {
		uri, err := model.ParseNodeURI(value)
		if err != nil {
			return arg, err
		}
		if uri.Authority != "" && uri.Authority != authority {
			return arg, fmt.Errorf("node URI authority does not match the selected ledger")
		}
		arg.uri, arg.value = &uri, uri.Ref
	}
	return arg, nil
}

// resolveNodeArguments only walks positions produced by the CLI's node
// commands. Keys inside user fields, memory references and raw changesets
// retain their own RPC semantics. The expectation shares the target map.
func (s *Session) resolveNodeArguments(ctx context.Context, cmd Command) error {
	var args []nodeArgument
	writeRefs := strings.HasPrefix(cmd.Method, "gate.") || strings.HasPrefix(cmd.Method, "bead.") && cmd.Method != "bead.get"
	switch cmd.Method {
	case "bead.get", "bead.update", "bead.claim", "bead.comment", "bead.close", "bead.reopen", "bead.cancel", "bead.defer", "bead.fail", "bead.link", "bead.unlink", "gate.approve", "gate.report", "history.get", "history.diff":
		for _, key := range []string{"id", "ref", "from", "to"} {
			target, ok := cmd.Params[key].(map[string]any)
			if !ok {
				continue
			}
			raw, ok := target["id"].(string)
			if !ok {
				continue
			}
			arg, err := parseNodeArgument(raw, s.Authority)
			if err != nil {
				return err
			}
			arg.target = target
			args = append(args, arg)
		}
	case "history.query", "event.list":
		filter, _ := cmd.Params["filter"].(map[string]any)
		resource, _ := filter["resources"].([]string)
		if len(resource) == 1 {
			value := resource[0]
			prefix := ""
			if cmd.Method == "event.list" {
				if strings.HasPrefix(value, "bead/") {
					value = strings.TrimPrefix(value, "bead/")
				} else if strings.Contains(value, "/") && !strings.Contains(value, "://") && !strings.HasPrefix(value, "{") {
					return nil
				}
				prefix = "bead/"
			}
			arg, err := parseNodeArgument(value, s.Authority)
			if err != nil {
				return err
			}
			arg.resource, arg.resourcePrefix = resource, prefix
			args = append(args, arg)
		}
	}
	asOf, _ := cmd.Params["asOf"].(map[string]any)
	if cmd.Method == "history.diff" {
		asOf = map[string]any{"revision": cmd.Params["toRevision"]}
	}
	for _, arg := range args {
		if arg.uri == nil || arg.uri.Revision == nil {
			continue
		}
		switch cmd.Method {
		case "bead.get", "history.get", "history.query", "history.diff":
		default:
			return fmt.Errorf("a revision in a node URI requires a historical read")
		}
		rev := json.Number(string(*arg.uri.Revision))
		if asOf != nil && asOf["revision"] != rev {
			return fmt.Errorf("node URI revision conflicts with the command revision")
		}
		if asOf == nil {
			asOf = map[string]any{"revision": rev}
			cmd.Params["asOf"] = asOf
		}
	}
	for _, arg := range args {
		if arg.typed != nil && arg.target != nil {
			if arg.typed.IsID() {
				arg.target["id"] = arg.value
			} else {
				delete(arg.target, "id")
				arg.target["slug"] = arg.value
			}
			continue
		}
		params := map[string]any{"value": arg.value}
		if asOf != nil {
			params["asOf"] = asOf
		}
		result, err := s.Client.Call(ctx, "node.resolve", params, "")
		if err != nil {
			var refusal *wire.Error
			if errors.As(err, &refusal) {
				switch refusal.Data.Code {
				case "method_not_found":
					// An older ledger accepts only its existing scalar ID spelling.
					if arg.uri == nil && arg.typed == nil {
						continue
					}
				case "slug_retired":
					if writeRefs && arg.target != nil && model.ValidateSlug(arg.value) == nil {
						// Only the actual write can distinguish an existing receipt
						// from a fresh request. Keep the retired spelling for it.
						delete(arg.target, "id")
						arg.target["slug"] = arg.value
						continue
					}
				}
			}
			return s.nodeRefError(err)
		}
		var resolved struct{ ID string }
		if err := json.Unmarshal(result.JSON, &resolved); err != nil || resolved.ID == "" {
			return fmt.Errorf("node.resolve returned an invalid immutable id")
		}
		if arg.typed != nil && arg.typed.IsID() != (arg.value == resolved.ID) {
			return fmt.Errorf("not_found: node reference does not match the requested kind")
		}
		if writeRefs && arg.target != nil && resolved.ID != arg.value {
			// Preserve the caller's spelling across a lost reply and later rename.
			delete(arg.target, "id")
			arg.target["slug"] = arg.value
		} else if arg.target != nil {
			arg.target["id"] = resolved.ID
		} else {
			arg.resource[0] = arg.resourcePrefix + resolved.ID
		}
	}
	return nil
}

// Present only a validated, authorized tombstone URI from this ledger.
func (s *Session) nodeRefError(err error) error {
	var refusal *wire.Error
	if errors.As(err, &refusal) && refusal.Data.Code == "slug_retired" {
		id, _ := refusal.Data.Details["id"].(string)
		raw, _ := refusal.Data.Details["canonicalURI"].(string)
		uri, parseErr := model.ParsePlugURI(raw)
		if parseErr == nil && uri.Ref == id && uri.Revision == nil && (s.Authority == "" || uri.Authority == "" || uri.Authority == s.Authority) {
			return fmt.Errorf("%w (canonical node %s)", err, uri.String())
		}
	}
	return err
}
