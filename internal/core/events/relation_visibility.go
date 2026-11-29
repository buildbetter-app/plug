package events

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// IsStandaloneEdge identifies events whose images describe the relation itself.
// Its source node is the public event resource. A denial of its target must
// suppress the whole event even when a watch has already seen that source.
func IsStandaloneEdge(event model.DurableEvent) bool {
	return event.Type == model.EventEdgeCreated || strings.HasPrefix(event.Resource, "edge/")
}

// ProjectEvent applies the image and provenance decision at list, enqueue and
// delivery. The caller retains its original for later authorization decisions.
func ProjectEvent(original model.DurableEvent, visibility Visibility) (model.DurableEvent, error) {
	event := original
	event.Before, event.After = visibility.Before, visibility.After
	if visibility.ActorRefs != nil {
		actor, _, err := event.Principal.ProjectNodeRefs(func(ref model.Ref) (bool, error) { return visibility.ActorRefs[ref.ID], nil })
		if err != nil {
			return model.DurableEvent{}, err
		}
		event.Principal = actor
	}
	event, err := cloneDurable(event)
	if err != nil {
		return model.DurableEvent{}, fmt.Errorf("invalid authorized event: %w", err)
	}
	if err := maskRelationPaths(original, &event, visibility.Redacted); err != nil {
		return model.DurableEvent{}, err
	}
	return event, nil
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
		if !strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "link:") {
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
	key := strings.TrimPrefix(path, "/")
	return strings.HasPrefix(key, "links/") || strings.HasPrefix(key, "link:") ||
		key == "parent" || strings.HasPrefix(key, "parent/") || key == "parentMetadata" || strings.HasPrefix(key, "parentMetadata/")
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
	if parent := original["parent"]; parent != nil {
		record("/parent", reflect.DeepEqual(parent, visible["parent"]))
		if metadata := original["parentMetadata"]; metadata != nil {
			record("/parentMetadata", reflect.DeepEqual(parent, visible["parent"]) && reflect.DeepEqual(metadata, visible["parentMetadata"]))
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
