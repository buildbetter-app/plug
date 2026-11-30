// Package sourceprovenance verifies the immutable source member of a
// workflow checkpoint image. It intentionally has no dependency on a
// workflow provider or on reverse conversion. Forward import and cold
// recovery can therefore authenticate the same origin commitment without
// loading reverse execution state.
package sourceprovenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ErrDigestMismatch reports a source image whose immutable origin does not
// match the digest admitted with the archive or provider binding.
type ErrDigestMismatch struct {
	Expected string
	Actual   string
}

func (e ErrDigestMismatch) Error() string {
	return fmt.Sprintf("source provenance digest mismatch: expected %s, got %s", e.Expected, e.Actual)
}

// Digest returns the SHA-256 commitment of the canonical immutable source
// member in a logical workflow image. The scanner rejects duplicate,
// unsupported and oversized sections before returning a digest.
func Digest(ctx context.Context, logical []byte) (string, error) {
	_, _, mutableLimit, aggregateLimit := driver.SourcePlaneReverseImageLimits()
	if uint64(len(logical)) > aggregateLimit {
		return "", refusal("aggregate byte limit")
	}
	var source []byte
	seen := make(map[string]bool, 5)
	err := objectSections(ctx, logical, func(key string, value []byte) error {
		if seen[key] || len(value) == 0 {
			return refusal("duplicate or empty logical section")
		}
		seen[key] = true
		switch key {
		case `"source"`:
			source = value
		case `"runs"`, `"items"`, `"receipts"`, `"audit"`:
			if uint64(len(value)) > mutableLimit {
				return refusal("mutable section byte limit: " + key)
			}
		default:
			return refusal("unknown logical section")
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if len(source) == 0 || !seen[`"runs"`] || !seen[`"items"`] || !seen[`"receipts"`] {
		return "", refusal("incomplete source-restored logical image")
	}
	sum := sha256.Sum256(source)
	return hex.EncodeToString(sum[:]), ctx.Err()
}

// SourceOriginDigest is the descriptive spelling used by restore callers.
// Digest remains the short form for verifier implementations.
func SourceOriginDigest(ctx context.Context, logical []byte) (string, error) {
	return Digest(ctx, logical)
}

// Verify computes Digest and compares it with an admitted immutable origin.
func Verify(ctx context.Context, logical []byte, expected string) (string, error) {
	actual, err := Digest(ctx, logical)
	if err != nil {
		return "", err
	}
	if expected != "" && actual != expected {
		return actual, ErrDigestMismatch{Expected: expected, Actual: actual}
	}
	return actual, nil
}

// VerifySourceOrigin is the explicit provenance spelling for callers that
// want the admission comparison to be visible at the call site.
func VerifySourceOrigin(ctx context.Context, logical []byte, expected string) (string, error) {
	return Verify(ctx, logical, expected)
}

func refusal(reason string) error {
	return fmt.Errorf("%w: source provenance: %s", driver.ErrUnsupported, reason)
}

func objectSections(ctx context.Context, raw []byte, visit func(string, []byte) error) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return refusal("invalid object")
	}
	end := len(raw) - 1
	for i, count := 1, 0; i < end; count++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		for i < end && jsonSpace(raw[i]) {
			i++
		}
		if i == end {
			break
		}
		if count >= driver.SourcePlaneMaxListEntries || raw[i] != '"' {
			return refusal("invalid object census")
		}
		keyStart := i
		i++
		for i < end && raw[i] != '"' {
			if raw[i] == '\\' {
				return refusal("noncanonical section key")
			}
			i++
		}
		if i == end {
			return refusal("unterminated section key")
		}
		i++
		if i-keyStart > len(`"relations"`) {
			return refusal("unknown section key")
		}
		key := string(raw[keyStart:i])
		for i < end && jsonSpace(raw[i]) {
			i++
		}
		if i == end || raw[i] != ':' {
			return refusal("missing section value")
		}
		i++
		for i < end && jsonSpace(raw[i]) {
			i++
		}
		start := i
		next, err := valueEnd(ctx, raw, i, end)
		if err != nil {
			return err
		}
		i = next
		if err := visit(key, bytes.TrimSpace(raw[start:i])); err != nil {
			return err
		}
		for i < end && jsonSpace(raw[i]) {
			i++
		}
		if i == end {
			break
		}
		if raw[i] != ',' {
			return refusal("invalid section separator")
		}
		i++
	}
	return nil
}

func jsonSpace(c byte) bool { return c == ' ' || c == '\n' || c == '\r' || c == '\t' }

func valueEnd(ctx context.Context, raw []byte, start, end int) (int, error) {
	depth := 0
	quoted := false
	escaped := false
	for i := start; i < end; i++ {
		if i%(1<<16) == 0 {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
		}
		c := raw[i]
		if quoted {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return i, nil
			}
			depth--
		case ',':
			if depth == 0 {
				return i, nil
			}
		}
	}
	if quoted || depth != 0 || start == end {
		return 0, refusal("incomplete section")
	}
	return end, nil
}
