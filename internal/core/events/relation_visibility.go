package events

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// IsScopeEdgeEvent identifies source-anchored events with standalone edge images.
func IsScopeEdgeEvent(event model.DurableEvent) bool {
	switch event.Type {
	case model.EventEdgeCreated, model.EventEdgeUpdated, model.EventEdgeArchived, model.EventEdgeDeleted:
		return true
	default:
		return false
	}
}

// ScopeEdgeReadable verifies both current endpoints before releasing a
// standalone edge. Its source and target are one disclosure.
func ScopeEdgeReadable(ctx context.Context, authorization Authorization, principal model.PrincipalRef, event model.DurableEvent) (bool, error) {
	policy, ok := authorization.(ResourceAuthorization)
	if !ok {
		return false, ErrResourceAuthorization
	}
	seen := make(map[string]bool, 2)
	if event.Before == nil && event.After == nil {
		return false, fmt.Errorf("scope edge event is missing both images")
	}
	for _, image := range []map[string]any{event.Before, event.After} {
		if image == nil {
			continue
		}
		for _, endpoint := range []string{"source", "target"} {
			ref, _ := image[endpoint].(map[string]any)
			id, _ := ref["id"].(string)
			if id == "" || endpoint == "source" && event.Resource != "bead/"+id {
				return false, fmt.Errorf("invalid scope event endpoint")
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			by, err := clonePrincipal(principal)
			if err != nil {
				return false, err
			}
			access, err := policy.ReadResource(ctx, by, model.AuditResource{Kind: "bead", Ref: model.RefByID(id, model.Natural64(0))})
			if err != nil || !access.Readable || access.Redacted {
				return false, err
			}
		}
	}
	return true, nil
}

// Ordinary event provenance carries endpoint IDs and property names independently
// of its images. Apply the same visibility decision to each spelling that leaves
// the reader, retaining the committed order of the visible changed paths.
func maskRelationPaths(original model.DurableEvent, visible *model.DurableEvent, redacted bool) error {
	if !hasStructuredRelationPath(visible) {
		return nil
	}
	imagesMatch := func(e model.DurableEvent) bool {
		return reflect.DeepEqual(e.Before, visible.Before) && reflect.DeepEqual(e.After, visible.After)
	}
	if !redacted && imagesMatch(original) {
		return nil
	}
	// Materializers may return native Go values. Compare the same JSON shapes
	// the policy saw, using an original copy the policy could not mutate.
	source, err := cloneDurable(original)
	if err != nil {
		return err
	}
	if !redacted && imagesMatch(source) {
		return nil
	}
	allowed := map[string]bool{}
	recordRelationVisibility(allowed, source.Before, visible.Before)
	recordRelationVisibility(allowed, source.After, visible.After)
	hidden := func(path string) bool {
		// Legacy provenance strips the leading slash from the changed pointer.
		if strings.HasPrefix(path, "links/") {
			path = "/" + path
		}
		return structuredRelationPath(path) && !allowed[path]
	}
	visible.Changed = slices.DeleteFunc(visible.Changed, hidden)
	maps.DeleteFunc(visible.SetBy, func(key, _ string) bool { return hidden(key) })
	return nil
}

func hasStructuredRelationPath(event *model.DurableEvent) bool {
	if slices.ContainsFunc(event.Changed, structuredRelationPath) {
		return true
	}
	for key := range event.SetBy {
		if structuredRelationPath(key) {
			return true
		}
	}
	return false
}

func structuredRelationPath(path string) bool {
	return strings.HasPrefix(path, "/links/") || strings.HasPrefix(path, "links/") || strings.HasPrefix(path, "link:")
}

// Iterate normalized event images. A partially masked endpoint cannot attest
// to any path. Include the target domain because external and local references
// can carry the same ID.
type relationEndpoint struct{ kind, target, domain string }

func imageRelations(image map[string]any) map[relationEndpoint]map[string]any {
	result := map[relationEndpoint]map[string]any{}
	links, _ := image["links"].([]any)
	for _, entry := range links {
		link, _ := entry.(map[string]any)
		to, _ := link["to"].(map[string]any)
		target, _ := to["id"].(string)
		kind, _ := link["kind"].(string)
		if kind == "" || target == "" {
			continue
		}
		domain, _ := link["targetKind"].(string)
		if domain == "" {
			domain = string(model.LinkTargetLocal)
		}
		properties, _ := link["properties"].(map[string]any)
		result[relationEndpoint{kind, target, domain}] = properties
	}
	return result
}

func recordRelationVisibility(allowed map[string]bool, original, visible map[string]any) {
	projected := imageRelations(visible)
	// A path can span both images, or multiple target domains. Every extant
	// occurrence must be readable. A visible removal needs only its before image.
	record := func(path string, readable bool) {
		if previous, exists := allowed[path]; !exists || previous {
			allowed[path] = readable
		}
	}
	for endpoint, properties := range imageRelations(original) {
		shown, exists := projected[endpoint]
		pointer := "/links/" + relationPointerToken.Replace(endpoint.kind) + "/" + relationPointerToken.Replace(endpoint.target)
		framed := "link:" + relationFrame(endpoint.kind) + relationFrame(endpoint.target)
		record(pointer, exists)
		record(framed, exists)
		for name, value := range properties {
			projectedValue, present := shown[name]
			readable := present && reflect.DeepEqual(value, projectedValue)
			record(pointer+"/properties/"+relationPointerToken.Replace(name), readable)
			record(framed+relationFrame("properties")+relationFrame(name), readable)
		}
	}
}

var relationPointerToken = strings.NewReplacer("~", "~0", "/", "~1")

func relationFrame(value string) string { return strconv.Itoa(len(value)) + ":" + value }
