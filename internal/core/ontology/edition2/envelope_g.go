package edition2

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"sort"
	"strconv"
	"unicode"
	"unicode/utf8"
)

var envelopeShapeG = objectShape{
	allowed:     []string{"format", "base", "overlays"},
	required:    []string{"format", "base"},
	unsupported: []string{"compatibility", "principal_types", "principal_relations", "attestation_policies"},
}

var overlayPatchShapeG = objectShape{
	allowed: []string{
		"format", "statuses", "workflows", "types", "guards",
		"edge_kinds", "scope_types", "scope_relations",
		"queues", "validating_pre",
	},
	unsupported: []string{"compatibility", "principal_types", "principal_relations", "attestation_policies"},
}

// CompileEnvelopeG strictly decodes and compiles a plug.ontology/2 Format-G
// source envelope containing a base document and zero or more overlays keyed
// by canonical typed scope identity.
func CompileEnvelopeG(envelope []byte) (*Envelope, error) {
	return compileEnvelopeG(envelope, nil)
}

// CompileEnvelopeGWithCompatibility compiles a Format-G source envelope with
// trusted compiler-injected compatibility metadata for the base and overlays.
func CompileEnvelopeGWithCompatibility(envelope []byte, compat *EnvelopeCompatibility) (*Envelope, error) {
	if compat == nil {
		return nil, planError(CodeInvalidValue, "/compatibility", "envelope compatibility metadata is required")
	}
	if compat.Base != nil {
		if err := compat.Base.Validate(); err != nil {
			return nil, planError(CodeInvalidValue, "/compatibility/base", "%v", err)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(compat.Overlays)) {
		if err := compat.Overlays[key].Validate(); err != nil {
			return nil, planError(CodeInvalidValue, pointer("", "compatibility", "overlays", key), "%v", err)
		}
	}
	return compileEnvelopeG(envelope, compat)
}

func parseEnvelopeDocument(data []byte) (*jsonNode, error) {
	if len(data) > MaxEnvelopeBytes {
		return nil, planError(CodeBudget, "", "envelope is %d bytes; the byte budget is %d", len(data), MaxEnvelopeBytes)
	}
	p := &jsonParser{data: data}
	p.space()
	if p.pos == len(p.data) {
		return nil, planError(CodeSyntax, "", "the envelope is empty")
	}
	root := &jsonNode{}
	if err := p.value(root, 0); err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(p.data) {
		return nil, planError(CodeSyntax, "", "trailing data at byte %d after the envelope", p.pos)
	}
	return root, nil
}

func compileEnvelopeG(raw []byte, compat *EnvelopeCompatibility) (*Envelope, error) {
	root, err := parseEnvelopeDocument(raw)
	if err != nil {
		return nil, err
	}
	if root.kind != jsonObject {
		return nil, planError(CodeInvalidValue, "", "the envelope must be a JSON object")
	}
	formatNode := root.member("format")
	if formatNode == nil {
		return nil, planError(CodeMissingMember, "/format", "envelope requires member \"format\"")
	}
	if err := expectKind(formatNode, jsonString, "the string "+strconv.Quote(Format)); err != nil {
		return nil, err
	}
	if formatNode.text != Format {
		return nil, planError(CodeInvalidFormat, formatNode.path(), "format %q is not %q", formatNode.text, Format)
	}
	m, err := readGShape(envelopeShapeG, root, "envelope")
	if err != nil {
		return nil, err
	}
	baseNode := m["base"]
	if err := expectKind(baseNode, jsonObject, "a base ontology document object"); err != nil {
		return nil, err
	}
	var baseBuf bytes.Buffer
	encodeNode(baseNode, &baseBuf)
	if baseBuf.Len() > MaxDocumentBytes {
		return nil, planError(CodeBudget, "/base", "base document is %d bytes; the byte budget is %d", baseBuf.Len(), MaxDocumentBytes)
	}

	var baseCompat *Compatibility
	if compat != nil && compat.Base != nil {
		baseCompat = cloneCompatibility(compat.Base)
	}
	baseCatalog, err := compileGNode(baseNode, baseCompat, false)
	if err != nil {
		return nil, prefixPlanError("/base", err)
	}

	env := &Envelope{
		Format:           Format,
		Base:             baseCatalog,
		EffectiveDigests: map[string]string{"": baseCatalog.CompilationDigest},
	}

	if overlaysNode := m["overlays"]; overlaysNode != nil {
		if err := explicitEmpty(overlaysNode, jsonObject, "overlays map"); err != nil {
			return nil, err
		}
		if err := expectKind(overlaysNode, jsonObject, "an overlays object"); err != nil {
			return nil, err
		}
		sortedOverlays := append([]jsonMember(nil), overlaysNode.members...)
		sort.Slice(sortedOverlays, func(i, j int) bool { return sortedOverlays[i].name < sortedOverlays[j].name })
		env.Overlays = make(map[string]*Catalog, len(sortedOverlays))
		env.OverlayPatches = make(map[string]json.RawMessage, len(sortedOverlays))
		for _, om := range sortedOverlays {
			scopeKey := om.name
			if scopeKey == "" || !utf8.ValidString(scopeKey) || stringsContainsControl(scopeKey) {
				return nil, planError(CodeInvalidValue, om.value.path(), "overlay scope key %q is invalid", scopeKey)
			}
			patchNode := om.value
			if err := expectKind(patchNode, jsonObject, "an overlay patch object"); err != nil {
				return nil, err
			}
			if allocNode := patchNode.member("allocator"); allocNode != nil {
				return nil, planError(CodeInvalidValue, allocNode.path(), "allocator belongs to the global base only")
			}
			pm, err := readGShape(overlayPatchShapeG, patchNode, "overlay")
			if err != nil {
				return nil, err
			}
			if pf := pm["format"]; pf != nil {
				if err := expectKind(pf, jsonString, "the string "+strconv.Quote(Format)); err != nil {
					return nil, err
				}
				if pf.text != Format {
					return nil, planError(CodeInvalidFormat, pf.path(), "overlay format %q must equal %q", pf.text, Format)
				}
			}
			var patchBuf bytes.Buffer
			encodeNode(patchNode, &patchBuf)
			if patchBuf.Len() > MaxDocumentBytes {
				return nil, planError(CodeBudget, patchNode.path(), "overlay %q is %d bytes; budget is %d", scopeKey, patchBuf.Len(), MaxDocumentBytes)
			}
			env.OverlayPatches[scopeKey] = patchBuf.Bytes()

			mergedNode, err := mergeOverlayNodes(baseNode, patchNode, scopeKey)
			if err != nil {
				return nil, err
			}
			var mergedBuf bytes.Buffer
			encodeNode(mergedNode, &mergedBuf)
			if mergedBuf.Len() > MaxDocumentBytes {
				return nil, planError(CodeBudget, patchNode.path(), "effective overlay %q is %d bytes; budget is %d", scopeKey, mergedBuf.Len(), MaxDocumentBytes)
			}
			var ovCompat *Compatibility
			if compat != nil {
				if oc, ok := compat.Overlays[scopeKey]; ok && oc != nil {
					ovCompat = cloneCompatibility(oc)
				} else if compat.Base != nil {
					ovCompat = cloneCompatibility(compat.Base)
				}
			}
			effectiveCat, err := compileGNode(mergedNode, ovCompat, false)
			if err != nil {
				return nil, prefixPlanError(pointer("", "overlays", scopeKey), err)
			}
			env.Overlays[scopeKey] = effectiveCat
			env.EffectiveDigests[scopeKey] = effectiveCat.CompilationDigest
		}
	}

	// Seal distinct digests for the envelope.
	var declBuf bytes.Buffer
	encodeNode(root, &declBuf)
	env.SourceEnvelopeJSON = append(json.RawMessage(nil), declBuf.Bytes()...)
	if compat != nil {
		cpCompat := &EnvelopeCompatibility{
			Base:                 cloneCompatibility(compat.Base),
			SourceSnapshotDigest: compat.SourceSnapshotDigest,
		}
		if len(compat.Overlays) > 0 {
			cpCompat.Overlays = make(map[string]*Compatibility, len(compat.Overlays))
			for k, v := range compat.Overlays {
				cpCompat.Overlays[k] = cloneCompatibility(v)
			}
		}
		env.Compat = cpCompat
	}
	env.DeclarationDigest = sha256Hex(declBuf.Bytes())
	if compat != nil && compat.SourceSnapshotDigest != "" {
		env.SourceSnapshotDigest = compat.SourceSnapshotDigest
	} else {
		env.SourceSnapshotDigest = env.DeclarationDigest
	}
	compiledBytes, err := json.Marshal(env)
	if err != nil {
		return nil, planError(CodeInvalidValue, "", "canonical envelope encoding failed: %v", err)
	}
	env.CompilationDigest = sha256Hex(compiledBytes)
	return env, nil
}

const sealedEnvelopeFormat = "plug.ontology/2+compat"

type sealedEnvelopePayload struct {
	SealedFormat  string                 `json:"sealedFormat"`
	Source        json.RawMessage        `json:"source"`
	Compatibility *EnvelopeCompatibility `json:"compatibility"`
}

// MarshalSealedEnvelope encodes a compiled Format-G Envelope for durable
// storage inside a trusted Format-G edition marker or switched ontology record.
// Pure genesis envelopes serialize as their canonical source envelope; lowered
// predecessor envelopes carry their compiler-sealed compatibility provenance.
func MarshalSealedEnvelope(env *Envelope) ([]byte, error) {
	if env == nil || len(env.SourceEnvelopeJSON) == 0 {
		return nil, planError(CodeInvalidValue, "", "compiled envelope with canonical source is required")
	}
	if env.Compat == nil {
		return append([]byte(nil), env.SourceEnvelopeJSON...), nil
	}
	return json.Marshal(sealedEnvelopePayload{
		SealedFormat:  sealedEnvelopeFormat,
		Source:        env.SourceEnvelopeJSON,
		Compatibility: env.Compat,
	})
}

// CompileSealedEnvelopeG compiles a trusted stored Format-G envelope payload,
// accepting either a pure plug.ontology/2 source envelope or a sealed
// compatibility-lowered envelope written by the Format-G switch publisher.
// Public authoring paths must continue calling CompileEnvelopeG instead.
func CompileSealedEnvelopeG(raw []byte) (*Envelope, error) {
	var probe struct {
		SealedFormat string `json:"sealedFormat"`
	}
	if json.Unmarshal(raw, &probe) == nil && probe.SealedFormat == sealedEnvelopeFormat {
		var payload sealedEnvelopePayload
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		dec.DisallowUnknownFields()
		if err := dec.Decode(&payload); err != nil {
			return nil, planError(CodeSyntax, "", "invalid sealed Format-G envelope: %v", err)
		}
		if payload.SealedFormat != sealedEnvelopeFormat || len(payload.Source) == 0 || payload.Compatibility == nil {
			return nil, planError(CodeInvalidValue, "", "incomplete sealed Format-G envelope")
		}
		return CompileEnvelopeGWithCompatibility(payload.Source, payload.Compatibility)
	}
	return CompileEnvelopeG(raw)
}

// mergeOverlayNodes replaces whole-key definitions from patchNode onto a deep
// copy of baseNode, enforcing archival rules (overlays may archive only base
// elements; archived keys cannot be unarchived/reused).
func mergeOverlayNodes(base, patch *jsonNode, scopeKey string) (*jsonNode, error) {
	out := cloneJSONNode(base, nil)
	archivableSections := map[string]bool{
		"statuses": true, "workflows": true, "types": true,
		"edge_kinds": true, "scope_types": true, "scope_relations": true,
	}
	mapSections := []string{
		"statuses", "workflows", "types", "guards",
		"edge_kinds", "scope_types", "scope_relations",
		"queues", "validating_pre",
	}
	for _, section := range mapSections {
		pSec := patch.member(section)
		if pSec == nil {
			continue
		}
		if err := expectKind(pSec, jsonObject, "an object"); err != nil {
			return nil, err
		}
		bSec := out.member(section)
		if bSec == nil {
			bSec = &jsonNode{kind: jsonObject, parent: out, name: section}
			out.members = append(out.members, jsonMember{name: section, value: bSec})
		}
		baseIndex := map[string]int{}
		for i, bm := range bSec.members {
			baseIndex[bm.name] = i
		}
		for _, pm := range pSec.members {
			pArchived := isNodeArchivedTrue(pm.value)
			idx, existsInBase := baseIndex[pm.name]
			if archivableSections[section] && pArchived {
				if !existsInBase {
					return nil, planError(CodeInvalidValue, pointer("", "overlays", scopeKey, section, pm.name), "overlay may archive only base elements")
				}
				archivedCopy := cloneJSONNode(bSec.members[idx].value, bSec)
				archivedCopy.name = pm.name
				setNodeArchivedTrue(archivedCopy)
				bSec.members[idx].value = archivedCopy
				continue
			}
			if existsInBase && archivableSections[section] && isNodeArchivedTrue(bSec.members[idx].value) {
				return nil, planError(CodeInvalidValue, pointer("", "overlays", scopeKey, section, pm.name), "archived key %q cannot be reused", pm.name)
			}
			valCopy := cloneJSONNode(pm.value, bSec)
			valCopy.name = pm.name
			if existsInBase {
				bSec.members[idx].value = valCopy
			} else {
				baseIndex[pm.name] = len(bSec.members)
				bSec.members = append(bSec.members, jsonMember{name: pm.name, value: valCopy})
			}
		}
	}
	return out, nil
}

func isNodeArchivedTrue(n *jsonNode) bool {
	if n == nil || n.kind != jsonObject {
		return false
	}
	a := n.member("archived")
	return a != nil && a.kind == jsonBool && a.boolean
}

func setNodeArchivedTrue(n *jsonNode) {
	if n == nil || n.kind != jsonObject {
		return
	}
	for i := range n.members {
		if n.members[i].name == "archived" {
			n.members[i].value.kind = jsonBool
			n.members[i].value.boolean = true
			return
		}
	}
	n.members = append(n.members, jsonMember{
		name:  "archived",
		value: &jsonNode{kind: jsonBool, parent: n, name: "archived", boolean: true},
	})
}

func cloneJSONNode(n *jsonNode, parent *jsonNode) *jsonNode {
	if n == nil {
		return nil
	}
	cp := &jsonNode{
		kind:    n.kind,
		parent:  parent,
		name:    n.name,
		index:   n.index,
		boolean: n.boolean,
		text:    n.text,
	}
	if len(n.members) > 0 {
		cp.members = make([]jsonMember, len(n.members))
		for i, m := range n.members {
			cp.members[i] = jsonMember{name: m.name, value: cloneJSONNode(m.value, cp)}
		}
	}
	if len(n.items) > 0 {
		cp.items = make([]*jsonNode, len(n.items))
		for i, item := range n.items {
			cp.items[i] = cloneJSONNode(item, cp)
		}
	}
	return cp
}

func prefixPlanError(prefix string, err error) error {
	if pe, ok := err.(*PlanError); ok {
		return &PlanError{Code: pe.Code, Path: prefix + pe.Path, Message: pe.Message}
	}
	return err
}

func stringsContainsControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
