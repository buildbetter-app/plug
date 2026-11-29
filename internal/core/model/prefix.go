package model

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// PrefixDecision is the durable identity policy result. The allocator fills
// Counter and Parent after the trusted hook returns. Counter is decimal text
// so public JSON readers can preserve the entire uint64 space.
type PrefixDecision struct {
	Prefix       string `json:"prefix"`
	ResolverID   string `json:"resolverID"`
	PolicyDigest string `json:"policyDigest"`
	Source       string `json:"source"`
	Counter      string `json:"counter"`
	Parent       string `json:"parent,omitempty"`
}

var nodePrefix = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,31}-$`)

func ValidNodePrefix(prefix string) bool { return nodePrefix.MatchString(prefix) }

func (d *PrefixDecision) UnmarshalJSON(data []byte) error {
	type wire PrefixDecision
	var raw wire
	if err := decodeStrict(data, &raw, "prefix", "resolverID", "policyDigest", "source", "counter"); err != nil {
		return err
	}
	value := PrefixDecision(raw)
	if err := value.ValidatePolicy(); err != nil {
		return err
	}
	*d = value
	return nil
}

func (d PrefixDecision) ValidatePolicy() error {
	hash, err := hex.DecodeString(d.PolicyDigest)
	if err != nil || len(hash) != 32 || strings.ToLower(d.PolicyDigest) != d.PolicyDigest {
		return fmt.Errorf("invalid creation policy digest")
	}
	for _, label := range []string{d.Source, d.ResolverID} {
		if label == "" || len(label) > 255 || strings.TrimSpace(label) != label || strings.ContainsRune(label, '\x00') {
			return fmt.Errorf("invalid creation policy identity")
		}
	}
	if d.Prefix != "" && !ValidNodePrefix(d.Prefix) {
		return fmt.Errorf("invalid node prefix")
	}
	if builtInResolver(d.Source) || builtInResolver(d.ResolverID) {
		if d.ResolverID != d.Source {
			return fmt.Errorf("invalid built-in creation policy identity")
		}
	} else if d.Prefix == "" {
		return fmt.Errorf("empty prefix requires the global default")
	}
	return nil
}

func builtInResolver(id string) bool {
	return id == "global-default" || id == "parent-counter"
}

// ValidateID checks recorded evidence without consulting current policy.
func (d PrefixDecision) ValidateID(id string) error {
	if err := d.ValidatePolicy(); err != nil {
		return err
	}
	n, err := strconv.ParseUint(d.Counter, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != d.Counter {
		return fmt.Errorf("invalid creation counter")
	}
	want := fmt.Sprintf("%s%010x", d.Prefix, n)
	if d.Source == "parent-counter" {
		if d.Parent == "" || d.Prefix != "" {
			return fmt.Errorf("invalid child allocation")
		}
		want = d.Parent + "." + d.Counter
	} else if d.Parent != "" {
		return fmt.Errorf("root allocation has a parent")
	}
	if want != id {
		return fmt.Errorf("recorded allocation differs from node ID")
	}
	return nil
}

// ValidateAllocationReceipt binds every decided create position, including
// transient batch creates, to exactly one durable changeset allocation.
func ValidateAllocationReceipt(allocations map[string]PrefixDecision, results []OpResult) error {
	seen := make(map[string]bool)
	for _, result := range results {
		if result.PrefixDecision == nil {
			continue
		}
		id := result.Ref.ID
		d, ok := allocations[id]
		if !ok || seen[id] || d != *result.PrefixDecision || d.ValidateID(id) != nil {
			return fmt.Errorf("receipt differs from recorded node allocation")
		}
		seen[id] = true
	}
	if len(seen) != len(allocations) {
		return fmt.Errorf("receipt omits recorded node allocation")
	}
	return nil
}
