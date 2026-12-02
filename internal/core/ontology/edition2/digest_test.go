package edition2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// encodeReversed writes a decoded document with every object's members in
// reverse key order and irregular whitespace: unlike both the source text
// and encoding/json's sorted form.
func encodeReversed(t *testing.T, value any) []byte {
	t.Helper()
	var out bytes.Buffer
	var write func(value any, indent string)
	write = func(value any, indent string) {
		switch value := value.(type) {
		case map[string]any:
			keys := slices.Sorted(maps.Keys(value))
			slices.Reverse(keys)
			out.WriteString("{\n")
			for i, key := range keys {
				if i > 0 {
					out.WriteString(" ,\n")
				}
				out.WriteString(indent + "\t")
				out.Write(encode(t, key))
				out.WriteString(" :  ")
				write(value[key], indent+"\t")
			}
			out.WriteString("\n" + indent + "}")
		case []any:
			out.WriteString("[ ")
			for i, item := range value {
				if i > 0 {
					out.WriteString(" , ")
				}
				write(item, indent)
			}
			out.WriteString(" ]")
		default:
			out.Write(encode(t, value))
		}
	}
	write(value, "")
	return out.Bytes()
}

// replaceAll respells every occurrence of each old string; each must occur.
func replaceAll(t *testing.T, document []byte, pairs ...string) []byte {
	t.Helper()
	for i := 0; i < len(pairs); i += 2 {
		if !bytes.Contains(document, []byte(pairs[i])) {
			t.Fatalf("document has no %q", pairs[i])
		}
	}
	return []byte(strings.NewReplacer(pairs...).Replace(string(document)))
}

func TestDigestIgnoresMemberOrderWhitespaceAndEscapes(t *testing.T) {
	base := compileOK(t, V1ExtensionDocument())
	var compact, indented bytes.Buffer
	if err := json.Compact(&compact, V1ExtensionDocument()); err != nil {
		t.Fatal(err)
	}
	if err := json.Indent(&indented, V1ExtensionDocument(), "", "\t"); err != nil {
		t.Fatal(err)
	}
	variants := map[string][]byte{
		"sorted members":   encode(t, v1Map(t)),
		"reversed members": encodeReversed(t, v1Map(t)),
		"compact":          compact.Bytes(),
		"indented":         indented.Bytes(),
		"string escapes": replaceAll(t, V1ExtensionDocument(),
			`"Draft"`, `"Draft"`, `"production"`, `"production"`, `"deploy_review"`, `"deploy_review"`,
			`"plug.ontology/2"`, `"plug.ontology\/2"`, `"Review gate"`, `"Review gate"`, `"published"`, `"published"`),
		"integer spellings": replaceAll(t, V1ExtensionDocument(), `"min": 1, "statement": "approve"`, `"min": 1.0, "statement": "approve"`,
			`"min": 1, "statement": "ci_pass"`, `"min": 1e0, "statement": "ci_pass"`, `"min": 1, "statement": "ci_fail"`, `"min": 10E-1, "statement": "ci_fail"`),
	}
	for name, document := range variants {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(document, V1ExtensionDocument()) {
				t.Fatal("variant does not differ from the source")
			}
			catalog := compileOK(t, document)
			policy, want := catalog.Policies[V1DeployPolicy], base.Policies[V1DeployPolicy]
			if catalog.Digest != base.Digest || policy.Digest != want.Digest || !bytes.Equal(policy.Canonical, want.Canonical) {
				t.Errorf("digests %s/%s differ from %s/%s", catalog.Digest, policy.Digest, base.Digest, want.Digest)
			}
		})
	}
}

// Raw operands and defaults are canonical JSON, so their source spelling
// never reaches the digest, while their values do.
func TestDigestCanonicalizesOperandsAndDefaults(t *testing.T) {
	base := compileOK(t, []byte(taskDocument))
	respelled := compileOK(t, replaceAll(t, []byte(taskDocument),
		`"value": "high"`, `"value": "high"`, `"default": 0}`, `"default": 0.0e3}`, `"default": "low"}`, `"default": "low"}`))
	if respelled.Digest != base.Digest {
		t.Errorf("respelled operands changed the digest")
	}
	if got := string(respelled.Types["task"].Fields["count"].Default); got != "0" {
		t.Errorf("integer default = %s, want 0", got)
	}
	changed := compileOK(t, replaceAll(t, []byte(taskDocument), `"default": 0}`, `"default": 1}`))
	if changed.Digest == base.Digest {
		t.Error("a different default kept the digest")
	}
}

func TestDigestBindsMemberOfBranchCanonically(t *testing.T) {
	digests := map[string]bool{}
	for _, ref := range []map[string]any{
		{"id": "0000000001"},
		{"id": "0000000001", "branch": json.Number("0")},
		{"branch": json.Number("0.0"), "id": "0000000001"},
	} {
		doc := v1Map(t)
		at(v1Leaf(doc, 1), "eligible")["member_of"] = ref
		catalog := compileOK(t, encode(t, doc))
		digests[catalog.Digest+"/"+catalog.Policies[V1DeployPolicy].Digest] = true
	}
	if len(digests) != 1 {
		t.Errorf("equivalent member_of spellings produced %d digests", len(digests))
	}
}

func TestDigestChangesWithSemantics(t *testing.T) {
	base := compileOK(t, V1ExtensionDocument())
	basePolicy := base.Policies[V1DeployPolicy].Digest
	cases := []struct {
		name          string
		edit          func(map[string]any)
		policyChanges bool
	}{
		{"status name", func(d map[string]any) { at(d, "statuses", "draft")["name"] = "Drafting" }, false},
		{"workflow status order", func(d map[string]any) {
			at(d, "workflows", "assessment")["statuses"] = []any{"accepted", "pending", "declined"}
		}, false},
		{"guard operand", func(d map[string]any) { at(d, "guards", "brief_text_approved")["value"] = false }, false},
		{"field requirement", func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["required"] = true }, false},
		{"field default", func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["default"] = false }, false},
		{"edge kind name", func(d map[string]any) { at(d, "edge_kinds", "review_gate")["name"] = "Gate" }, false},
		{"type name", func(d map[string]any) { at(d, "types", "release")["name"] = "Shipment" }, false},
		{"leaf minimum", func(d map[string]any) { v1Leaf(d, 0)["min"] = 2 }, true},
		{"presence requirement", func(d map[string]any) { v1Leaf(d, 1)["require_presence"] = true }, true},
		{"exclusive group", func(d map[string]any) {
			delete(at(d, "attestation_policies", "deploy_review", "statements", "ci_pass"), "exclusive_group")
		}, true},
		{"disclosure", func(d map[string]any) { at(d, "attestation_policies", "deploy_review")["disclosure"] = "participants" }, true},
		{"live session", func(d map[string]any) { v1Leaf(d, 1)["require_live_session"] = true }, true},
	}
	seen := map[string]string{base.Digest: "base"}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := v1Map(t)
			c.edit(doc)
			catalog := compileOK(t, encode(t, doc))
			if prior, ok := seen[catalog.Digest]; ok {
				t.Errorf("catalog digest equals the %s digest", prior)
			}
			seen[catalog.Digest] = c.name
			if changed := catalog.Policies[V1DeployPolicy].Digest != basePolicy; changed != c.policyChanges {
				t.Errorf("policy digest changed = %v, want %v", changed, c.policyChanges)
			}
		})
	}
}

func TestDigestDefinitions(t *testing.T) {
	catalog := compileOK(t, V1ExtensionDocument())
	canonical, err := catalog.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	if catalog.Digest != hex.EncodeToString(sum[:]) {
		t.Errorf("catalog digest %s does not hash CanonicalJSON", catalog.Digest)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &top); err != nil {
		t.Fatal(err)
	}
	if want := []string{"attestation_policies", "edge_kinds", "format", "guards", "statuses", "types", "workflows"}; !reflect.DeepEqual(slices.Sorted(maps.Keys(top)), want) {
		t.Errorf("canonical catalog members = %v", slices.Sorted(maps.Keys(top)))
	}
	if bytes.Contains(canonical, []byte(`"digest"`)) || bytes.Contains(canonical, []byte(`"canonical"`)) {
		t.Error("canonical catalog encodes a digest member")
	}

	policy := catalog.Policies[V1DeployPolicy]
	var decoded Policy
	if err := json.Unmarshal(policy.Canonical, &decoded); err != nil {
		t.Fatal(err)
	}
	policy.Canonical, policy.Digest = nil, ""
	if !reflect.DeepEqual(decoded, policy) {
		t.Errorf("canonical policy does not round-trip:\n%+v\n%+v", decoded, policy)
	}
}
