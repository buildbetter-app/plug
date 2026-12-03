package gswitch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// RetainedReplayInput is the engine-neutral retained predecessor receipt shape
// collected during physical copy to build Format-G DualKeyReplayAlias records.
type RetainedReplayInput struct {
	Scope       []byte
	Revision    model.Revision
	ExpiresAt   time.Time
	RequestHash string
	Response    []byte
	Pending     bool
}

// ReplayAliasID returns the deterministic 64-hex alias record suffix for a
// canonical G4 ReceiptScopeKey byte encoding.
func ReplayAliasID(scopeKey []byte) string {
	return sha256Hex(scopeKey)
}

// ComputeLineageDigest computes the canonical SHA-256 lineage commitment for a
// DualKeyReplayAlias over store identity, incarnation, old scope key, request
// hash, origin revision, and canonical response bytes.
func ComputeLineageDigest(storeID, incarnation, oldScopeKey, requestHash string, originRev model.Revision, responseBytes []byte) (string, error) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, responseBytes); err != nil {
		return "", fmt.Errorf("gswitch replay: compact responseBytes: %w", err)
	}
	raw, err := json.Marshal(struct {
		StoreID        string          `json:"storeId"`
		Incarnation    string          `json:"incarnation"`
		OldScopeKey    string          `json:"oldScopeKey"`
		RequestHash    string          `json:"requestHash"`
		OriginRevision model.Revision  `json:"originRevision"`
		ResponseBytes  json.RawMessage `json:"responseBytes"`
	}{
		StoreID:        storeID,
		Incarnation:    incarnation,
		OldScopeKey:    oldScopeKey,
		RequestHash:    requestHash,
		OriginRevision: originRev,
		ResponseBytes:  json.RawMessage(compact.Bytes()),
	})
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

func decodeScopeTuple(raw []byte) (principal, agent, method, key string, err error) {
	var tuple [4]string
	if err := json.Unmarshal(raw, &tuple); err != nil {
		return "", "", "", "", fmt.Errorf("decode G4 scope tuple: %w", err)
	}
	if tuple[0] == "" || tuple[2] == "" || tuple[3] == "" {
		return "", "", "", "", fmt.Errorf("incomplete G4 scope tuple")
	}
	return tuple[0], tuple[1], tuple[2], tuple[3], nil
}

func splitPrincipalKey(principalKey string) (kind, id string, err error) {
	idx := strings.IndexByte(principalKey, ':')
	if idx <= 0 || idx >= len(principalKey)-1 {
		return "", "", fmt.Errorf("malformed principal key %q", principalKey)
	}
	return principalKey[:idx], principalKey, nil
}

// BuildDualKeyReplayAliases converts all finalized retained predecessor
// receipts into deterministic DualKeyReplayAlias records keyed by
// ReplayAliasID. Pending receipts are refused during quiesced switch.
func BuildDualKeyReplayAliases(
	storeID, incarnation string,
	replays []RetainedReplayInput,
	methodAliases map[string]string,
) (map[string]gedition.DualKeyReplayAlias, error) {
	out := make(map[string]gedition.DualKeyReplayAlias, len(replays))
	for _, rec := range replays {
		if rec.Pending {
			return nil, fmt.Errorf("gswitch replay: cannot switch while a pending replay receipt exists")
		}
		principalKey, agent, method, callerKey, err := decodeScopeTuple(rec.Scope)
		if err != nil {
			return nil, fmt.Errorf("gswitch replay: %w", err)
		}
		pKind, pID, err := splitPrincipalKey(principalKey)
		if err != nil {
			return nil, fmt.Errorf("gswitch replay: %w", err)
		}
		if pKind != "anonymous" {
			agent = ""
		}
		newMethod := method
		if mapped, ok := methodAliases[method]; ok && mapped != "" {
			newMethod = mapped
		}
		oldScopeBytes := driver.ReceiptScopeKey(principalKey, agent, method, callerKey)
		newScopeBytes := driver.ReceiptScopeKey(principalKey, agent, newMethod, callerKey)

		var compactResp bytes.Buffer
		if err := json.Compact(&compactResp, rec.Response); err != nil {
			return nil, fmt.Errorf("gswitch replay: invalid receipt response JSON: %w", err)
		}
		lineage, err := ComputeLineageDigest(storeID, incarnation, string(oldScopeBytes), rec.RequestHash, rec.Revision, compactResp.Bytes())
		if err != nil {
			return nil, err
		}
		alias := gedition.DualKeyReplayAlias{
			OldScopeKey:    string(oldScopeBytes),
			NewScopeKey:    string(newScopeBytes),
			PrincipalKind:  pKind,
			PrincipalID:    pID,
			AnonymousAgent: agent,
			Method:         method,
			CallerKey:      callerKey,
			RequestHash:    rec.RequestHash,
			Incarnation:    incarnation,
			ExpiresAt:      rec.ExpiresAt.UTC(),
			ResponseBytes:  json.RawMessage(compactResp.Bytes()),
			OriginRevision: rec.Revision,
			LineageDigest:  lineage,
		}
		if err := alias.Validate(); err != nil {
			return nil, fmt.Errorf("gswitch replay: %w", err)
		}
		aliasRaw, err := gedition.EncodeDualKeyReplayAlias(alias)
		if err != nil {
			return nil, err
		}

		// Index under both old and new scope IDs when method aliasing applies.
		ids := []string{ReplayAliasID(oldScopeBytes)}
		if !bytes.Equal(newScopeBytes, oldScopeBytes) {
			ids = append(ids, ReplayAliasID(newScopeBytes))
		}
		for _, id := range ids {
			if existing, exists := out[id]; exists {
				existingRaw, _ := gedition.EncodeDualKeyReplayAlias(existing)
				if !bytes.Equal(existingRaw, aliasRaw) {
					return nil, fmt.Errorf("%w: conflicting replay alias for scope %s", ErrReplayConflict, id)
				}
			}
			out[id] = alias
		}
	}
	return out, nil
}

// ReplayLookupRequest specifies one post-G dual-key replay lookup.
type ReplayLookupRequest struct {
	StoreID        string
	Principal      model.PrincipalRef
	AnonymousAgent string
	Method         string
	LegacyMethod   string // optional predecessor method mapped to Method
	Key            string
	RequestHash    string
	Now            time.Time
	AuditOnly      bool // when true, expired aliases still resolve for operator audit
	Authorize      func(context.Context) error
}

// ReplayLookupResult describes a verified, reauthorized replay hit.
type ReplayLookupResult struct {
	Source         string // "native" or "dual_key_alias"
	Commit         model.Commit
	OriginRevision model.Revision
	Alias          *gedition.DualKeyReplayAlias
}

// ResolveReplayAlias implements M1 dual-key replay resolution on a post-G store:
//   - Checks native IdempotencyByKey for a verified new hit.
//   - Checks sealed DualKeyReplayAlias record(s) for retained old hit.
//   - Fails closed on corrupt alias records, lineage mismatch, caller mismatch,
//     request hash mismatch, expiry equality/past, or disagreement between native
//     and alias hits.
//   - Reauthorizes via req.Authorize before releasing the projected response.
//   - Prefers a verified new hit, falling back to an unambiguous verified old hit.
func ResolveReplayAlias(ctx context.Context, r driver.Reader, req ReplayLookupRequest) (*ReplayLookupResult, error) {
	if r == nil {
		return nil, fmt.Errorf("gswitch replay: reader is nil")
	}
	principalKey, err := driver.PrincipalKey(req.Principal)
	if err != nil {
		return nil, fmt.Errorf("gswitch replay: invalid principal: %w", err)
	}
	if req.Method == "" || req.Key == "" || !isLowerHex64(req.RequestHash) {
		return nil, fmt.Errorf("gswitch replay: method, key, and 64-hex requestHash are required")
	}
	agent := ""
	if req.Principal.Kind == "anonymous" {
		agent = req.AnonymousAgent
	}
	now := defaultTime(req.Now)

	// 1. Check native receipt store for new hit.
	nativeHit, err := r.IdempotencyByKey(ctx, principalKey, agent, req.Method, req.Key)
	if err != nil {
		return nil, err
	}
	if nativeHit != nil {
		if nativeHit.ResponsePending {
			return nil, fmt.Errorf("%w: native replay receipt is still pending", ErrReplayConflict)
		}
		if nativeHit.RequestHash != req.RequestHash {
			return nil, fmt.Errorf("%w: native replay requestHash mismatch", ErrReplayConflict)
		}
	}

	// 2. Check sealed DualKeyReplayAlias records (new scope and optional legacy scope).
	scopeCandidates := [][]byte{driver.ReceiptScopeKey(principalKey, agent, req.Method, req.Key)}
	if req.LegacyMethod != "" && req.LegacyMethod != req.Method {
		scopeCandidates = append(scopeCandidates, driver.ReceiptScopeKey(principalKey, agent, req.LegacyMethod, req.Key))
	}
	refs := make([]model.Ref, len(scopeCandidates))
	for i, sc := range scopeCandidates {
		refs[i] = gedition.ReplayAliasRef(ReplayAliasID(sc))
	}
	rows, err := r.Get(ctx, refs)
	if err != nil {
		return nil, err
	}

	var aliasHit *gedition.DualKeyReplayAlias
	var aliasBytes []byte
	for _, row := range rows {
		if row.Kind != gedition.MarkerRecordKind || !row.Ref.Branch.IsZero() {
			return nil, fmt.Errorf("%w: corrupt replay alias record kind/branch", ErrReplayConflict)
		}
		decoded, err := gedition.DecodeDualKeyReplayAlias(row.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: corrupt replay alias payload: %v", ErrReplayConflict, err)
		}
		if aliasHit != nil {
			raw, _ := gedition.EncodeDualKeyReplayAlias(*decoded)
			if !bytes.Equal(raw, aliasBytes) {
				return nil, fmt.Errorf("%w: ambiguous conflicting dual-key replay aliases", ErrReplayConflict)
			}
			continue
		}
		raw, err := gedition.EncodeDualKeyReplayAlias(*decoded)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrReplayConflict, err)
		}
		aliasHit = decoded
		aliasBytes = raw
	}

	if aliasHit != nil {
		// Verify caller identity, method/key, request hash, lineage digest, and expiry.
		if aliasHit.PrincipalKind != req.Principal.Kind || aliasHit.PrincipalID != principalKey || aliasHit.AnonymousAgent != agent {
			return nil, fmt.Errorf("%w: replay alias caller binding mismatch", ErrReplayConflict)
		}
		if aliasHit.CallerKey != req.Key {
			return nil, fmt.Errorf("%w: replay alias caller key mismatch", ErrReplayConflict)
		}
		methodOK := aliasHit.Method == req.Method || (req.LegacyMethod != "" && aliasHit.Method == req.LegacyMethod)
		if !methodOK {
			return nil, fmt.Errorf("%w: replay alias method %q does not match request", ErrReplayConflict, aliasHit.Method)
		}
		if aliasHit.RequestHash != req.RequestHash {
			return nil, fmt.Errorf("%w: replay alias requestHash mismatch", ErrReplayConflict)
		}
		if req.StoreID != "" {
			wantLineage, err := ComputeLineageDigest(req.StoreID, aliasHit.Incarnation, aliasHit.OldScopeKey, aliasHit.RequestHash, aliasHit.OriginRevision, aliasHit.ResponseBytes)
			if err != nil || wantLineage != aliasHit.LineageDigest {
				return nil, fmt.Errorf("%w: replay alias lineageDigest verification failed", ErrReplayConflict)
			}
		}
		// Expiry equality fails per K1/M1 unless explicitly audited.
		if !req.AuditOnly && !now.Before(aliasHit.ExpiresAt) {
			if nativeHit == nil {
				return nil, fmt.Errorf("%w: alias expired at %s", ErrReplayExpired, aliasHit.ExpiresAt.Format(time.RFC3339Nano))
			}
		}
	}

	if nativeHit == nil && aliasHit == nil {
		return nil, nil
	}

	// If both exist, assert exact agreement before returning.
	if nativeHit != nil && aliasHit != nil {
		var aliasCommit model.Commit
		if err := json.Unmarshal(aliasHit.ResponseBytes, &aliasCommit); err != nil {
			return nil, fmt.Errorf("%w: decode alias commit: %v", ErrReplayConflict, err)
		}
		nativeRaw, err := json.Marshal(nativeHit.Commit)
		if err != nil {
			return nil, err
		}
		aliasNorm, err := json.Marshal(aliasCommit)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(nativeRaw, aliasNorm) || nativeHit.RequestHash != aliasHit.RequestHash {
			return nil, fmt.Errorf("%w: native hit and dual-key replay alias disagree", ErrReplayConflict)
		}
	}

	// Reauthorize under current caller/context before disclosing replayed result.
	if req.Authorize != nil {
		if err := req.Authorize(ctx); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrReplayUnauthorized, err)
		}
	}

	if nativeHit != nil {
		return &ReplayLookupResult{
			Source:         "native",
			Commit:         nativeHit.Commit,
			OriginRevision: nativeHit.Commit.Revision,
			Alias:          aliasHit,
		}, nil
	}

	var commit model.Commit
	if err := json.Unmarshal(aliasHit.ResponseBytes, &commit); err != nil {
		return nil, fmt.Errorf("%w: decode alias commit: %v", ErrReplayConflict, err)
	}
	return &ReplayLookupResult{
		Source:         "dual_key_alias",
		Commit:         commit,
		OriginRevision: aliasHit.OriginRevision,
		Alias:          aliasHit,
	}, nil
}
