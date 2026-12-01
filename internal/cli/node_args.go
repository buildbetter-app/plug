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
	targetKey      string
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
	writeRefs := wire.HasNodeWriteAddress(cmd.Method)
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
			arg.target, arg.targetKey = target, key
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
	var checkedCapabilities, scalarWriteRefs bool
	for _, arg := range args {
		if writeRefs && arg.target != nil && arg.typed == nil {
			// Negotiate wire syntax without a read or classification of the
			// target. One actual write resolves all endpoints under its policy.
			if !checkedCapabilities {
				var err error
				scalarWriteRefs, err = s.scalarWriteReferences(ctx)
				if err != nil {
					return err
				}
				checkedCapabilities = true
			}
			if !scalarWriteRefs {
				if arg.uri != nil {
					return fmt.Errorf("node URIs require a ledger with scalar write references")
				}
				continue
			}
			cmd.Params[arg.targetKey] = arg.value
			if arg.targetKey == "id" || arg.targetKey == "from" {
				expect, _ := cmd.Params["expect"].([]any)
				for _, entry := range expect {
					entry.(map[string]any)["ref"] = arg.value
				}
			}
			continue
		}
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
			// An older ledger accepts only its existing scalar ID spelling.
			if errors.As(err, &refusal) && refusal.Data.Code == "method_not_found" && arg.uri == nil && arg.typed == nil {
				continue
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
		if arg.target != nil {
			arg.target["id"] = resolved.ID
		} else {
			arg.resource[0] = arg.resourcePrefix + resolved.ID
		}
	}
	return nil
}

// The probe carries no target. Legacy ledgers do not bind this method.
func (s *Session) scalarWriteReferences(ctx context.Context) (bool, error) {
	if s.scalarReferences != nil {
		return *s.scalarReferences, nil
	}
	_, err := s.Client.Call(ctx, "node.capabilities", nil, "")
	if err != nil {
		var refusal *wire.Error
		if errors.As(err, &refusal) && refusal.Data.Code == "method_not_found" {
			return false, nil
		}
		return false, err
	}
	// Client.Call requires scalarWriteReferences:true in a successful reply.
	return true, nil
}

// Present only a validated, authorized tombstone URI from this ledger.
func (s *Session) nodeRefError(err error) error {
	var refusal *wire.Error
	if errors.As(err, &refusal) && refusal.Data.Code == "slug_retired" {
		id, _ := refusal.Data.Details["id"].(string)
		raw, _ := refusal.Data.Details["canonicalURI"].(string)
		if uri, ok := model.RetiredNodeDestination(id, raw, s.Authority); ok {
			return fmt.Errorf("%w (canonical node %s)", err, uri.String())
		}
		if raw == "" && id != "" {
			return fmt.Errorf("%w (no current flat node URI)", err)
		}
	}
	return err
}
