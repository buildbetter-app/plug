package gateattest

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/gowebpki/jcs"
)

// Method is the protected writer's method name and receipt scope.
const Method = "gate.attest"

// PresenceModeVerifiedOperation is the only humanPresence carrier mode: the
// proof is a host-issued challenge confirmed for exactly this operation.
const PresenceModeVerifiedOperation = "verified_operation"

// Request limits.
const (
	// MaxExpect bounds the revision expectations of one request.
	MaxExpect = 8
	// MaxChallengeIDBytes bounds a humanPresence challenge handle.
	MaxChallengeIDBytes = 128
	// MaxParamsBytes bounds the raw params of one request.
	MaxParamsBytes = 64 << 10
	// MaxExactInteger bounds the epoch and expected revisions of a request:
	// RFC 8785 canonical numbers are IEEE 754 doubles, so larger integers
	// could digest alike and replay another request's result.
	MaxExactInteger = 1<<53 - 1
)

// Params member names. HumanPresence and Meta are left out of the request
// hash: the human proof is consumed, never replayed, and _meta carries the
// call's transport metadata.
const (
	paramRef           = "ref"
	paramEpoch         = "epoch"
	paramStatement     = "statement"
	paramEvidence      = "evidence"
	paramExpect        = "expect"
	paramHumanPresence = "humanPresence"
	paramMeta          = "_meta"
)

// Carrier is the humanPresence member of a request: the mode and the handle
// of a host-issued, confirmed challenge. The handle is a bearer of nothing;
// the presence port binds it to the exact request and consumes it once.
type Carrier struct {
	Mode        string `json:"mode"`
	ChallengeID string `json:"challengeId"`
}

// Request is one gate.attest call. Params is the exact params object the
// transport received; the typed members must be the strict decoding of it
// (ParseRequest), the request hash digests it, and the presence port binds
// its proof to it. IdempotencyKey is the call's receipt key.
type Request struct {
	Gate           model.Ref
	Epoch          uint64
	Statement      string
	Evidence       []Evidence
	Expect         []model.Precondition
	Presence       *Carrier
	DryRun         bool
	IdempotencyKey string
	Params         json.RawMessage
}

// ParseRequest strictly decodes gate.attest params: one JSON object of at
// most MaxParamsBytes with the members ref, epoch and statement and the
// optional members evidence, expect, humanPresence and _meta, each of its
// declared type, no duplicate member anywhere and nothing after the object.
// Of _meta it reads only dryRun and, when present, idempotencyKey, which
// must equal idempotencyKey. Values are syntax-checked here; Attest checks
// their meaning.
func ParseRequest(params json.RawMessage, idempotencyKey string) (Request, error) {
	members, err := paramMembers(params)
	if err != nil {
		return Request{}, err
	}
	for name := range members {
		switch name {
		case paramRef, paramEpoch, paramStatement, paramEvidence, paramExpect, paramHumanPresence, paramMeta:
		default:
			return Request{}, fmt.Errorf("params member %q is not declared", name)
		}
	}
	for _, name := range []string{paramRef, paramEpoch, paramStatement} {
		if _, ok := members[name]; !ok {
			return Request{}, fmt.Errorf("params member %q is required", name)
		}
	}
	req := Request{IdempotencyKey: idempotencyKey, Params: append(json.RawMessage(nil), params...)}
	if err := strictValue(members[paramRef], &req.Gate); err != nil {
		return Request{}, fmt.Errorf("params ref: %v", err)
	}
	if req.Epoch, err = epochValue(members[paramEpoch]); err != nil {
		return Request{}, err
	}
	if err := strictValue(members[paramStatement], &req.Statement); err != nil {
		return Request{}, fmt.Errorf("params statement: %v", err)
	}
	if raw, ok := members[paramEvidence]; ok {
		if err := strictValue(raw, &req.Evidence); err != nil || req.Evidence == nil {
			return Request{}, fmt.Errorf("params evidence must be an array of {kind, digest}")
		}
	}
	if raw, ok := members[paramExpect]; ok {
		if err := strictValue(raw, &req.Expect); err != nil || req.Expect == nil {
			return Request{}, fmt.Errorf("params expect must be an array of preconditions")
		}
		for _, expect := range req.Expect {
			if expect.Revision == nil {
				continue
			}
			if revision, err := expect.Revision.Uint64(); err != nil || revision > MaxExactInteger {
				return Request{}, fmt.Errorf("params expect revisions are at most %d", uint64(MaxExactInteger))
			}
		}
	}
	if raw, ok := members[paramHumanPresence]; ok {
		var carrier Carrier
		if err := strictValue(raw, &carrier); err != nil {
			return Request{}, fmt.Errorf("params humanPresence must be {mode, challengeId}")
		}
		req.Presence = &carrier
	}
	if raw, ok := members[paramMeta]; ok {
		if req.DryRun, err = metaValue(raw, idempotencyKey); err != nil {
			return Request{}, err
		}
	}
	return req, nil
}

// RequestHash is the request digest the receipt scope compares on replay:
// the lowercase hex SHA-256 of the RFC 8785 canonical JSON of
// {"method": "gate.attest", "params": params without humanPresence and
// _meta}. A fresh presence proof replays the same request, and a changed
// statement, ref, epoch, evidence or expectation is a different request.
func RequestHash(params json.RawMessage) (string, error) {
	members, err := paramMembers(params)
	if err != nil {
		return "", err
	}
	delete(members, paramHumanPresence)
	delete(members, paramMeta)
	envelope, err := json.Marshal(map[string]any{"method": Method, "params": members})
	if err != nil {
		return "", err
	}
	canonical, err := jcs.Transform(envelope)
	if err != nil {
		return "", fmt.Errorf("request hash: %v", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// paramMembers returns the members of a params object after refusing
// invalid JSON, duplicate members at any depth, trailing data and
// oversize input.
func paramMembers(params json.RawMessage) (map[string]json.RawMessage, error) {
	if len(params) == 0 || len(params) > MaxParamsBytes || !utf8.Valid(params) {
		return nil, fmt.Errorf("params must be a UTF-8 JSON object of at most %d bytes", MaxParamsBytes)
	}
	// jcs refuses duplicate member names, invalid syntax and trailing data.
	if _, err := jcs.Transform(params); err != nil {
		return nil, fmt.Errorf("params are not one JSON document without duplicate members: %v", err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(params, &members); err != nil || members == nil {
		return nil, errors.New("params must be a JSON object")
	}
	return members, nil
}

func epochValue(raw json.RawMessage) (uint64, error) {
	// json.Number also accepts a quoted numeric string; the epoch must be a
	// JSON number.
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] < '0' || trimmed[0] > '9' {
		return 0, errors.New("params epoch must be a positive integer")
	}
	var number json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&number); err != nil {
		return 0, errors.New("params epoch must be a positive integer")
	}
	epoch, err := strconv.ParseUint(number.String(), 10, 64)
	if err != nil || strconv.FormatUint(epoch, 10) != number.String() || epoch == 0 || epoch > MaxExactInteger {
		return 0, fmt.Errorf("params epoch must be a canonical integer in 1..%d", uint64(MaxExactInteger))
	}
	return epoch, nil
}

func metaValue(raw json.RawMessage, idempotencyKey string) (bool, error) {
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(raw, &meta); err != nil || meta == nil {
		return false, errors.New("params _meta must be an object")
	}
	dryRun := false
	if value, ok := meta["dryRun"]; ok {
		if err := strictValue(value, &dryRun); err != nil {
			return false, errors.New("params _meta.dryRun must be a boolean")
		}
	}
	if value, ok := meta["idempotencyKey"]; ok {
		var key string
		if err := strictValue(value, &key); err != nil || key != idempotencyKey {
			return false, errors.New("params _meta.idempotencyKey is not the call's idempotency key")
		}
	}
	return dryRun, nil
}

// strictValue decodes one JSON value into out with closed objects, refusing
// an explicit null for a non-pointer target.
func strictValue(raw json.RawMessage, out any) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return errors.New("null is not a value of this member")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing data after the value")
	}
	return nil
}

// sameRequest reports whether two requests carry the same typed call.
func sameRequest(a, b Request) bool {
	if !sameRef(normalizeRef(a.Gate), normalizeRef(b.Gate)) || a.Epoch != b.Epoch || a.Statement != b.Statement ||
		!slices.Equal(a.Evidence, b.Evidence) || a.DryRun != b.DryRun || a.IdempotencyKey != b.IdempotencyKey {
		return false
	}
	if (a.Presence == nil) != (b.Presence == nil) || a.Presence != nil && *a.Presence != *b.Presence {
		return false
	}
	if len(a.Expect) != len(b.Expect) {
		return false
	}
	for i := range a.Expect {
		x, y := a.Expect[i], b.Expect[i]
		if !sameRef(x.Ref, y.Ref) || x.Field != y.Field || x.Hash != y.Hash || (x.Revision == nil) != (y.Revision == nil) ||
			x.Revision != nil && x.Revision.String() != y.Revision.String() {
			return false
		}
	}
	return true
}

var (
	// idempotencyKeyPattern admits a UUIDv4 or a ULID, the pipeline's rule.
	idempotencyKeyPattern = regexp.MustCompile(`(?i)^(?:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}|[0-7][0-9A-HJKMNP-TV-Z]{25})$`)
	uuidShaped            = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ValidIdempotencyKey applies the pipeline's key rule: a UUIDv4, a ULID, or
// hex or unpadded base64url encoding at least 128 bits, and a receipt key of
// at most 512 bytes of plain text.
func ValidIdempotencyKey(key string) bool {
	if !validOpaque(key, maxOpaqueBytes) {
		return false
	}
	if idempotencyKeyPattern.MatchString(key) {
		return true
	}
	if uuidShaped.MatchString(key) {
		return false
	}
	if raw, err := hex.DecodeString(key); err == nil && len(raw) >= 16 {
		return true
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
	return err == nil && len(raw) >= 16
}

// AttestResult is the gate.attest result: the gate, the epoch, the revision the
// answer is consistent with (the unchanged head for a pending observation,
// the decision's commit revision for a terminal one), the gate node status
// after the call, the caller's own observation summary and, when the call
// settled the epoch, the decision summary. Disclosure is the caller's own
// observation and the gate outcome only: no other actor's observation,
// count or key is ever returned.
type AttestResult struct {
	Gate        model.Ref         `json:"gate"`
	Epoch       uint64            `json:"epoch"`
	Revision    model.Revision    `json:"revision"`
	Status      string            `json:"status"`
	Observation ResultObservation `json:"observation"`
	Decision    *ResultDecision   `json:"decision,omitempty"`
}

// ResultObservation summarizes the caller's recorded observation: its
// statement, checkpoint key, the leaves it counts toward, whether a presence
// proof was consumed for it, and when it was submitted.
type ResultObservation struct {
	Statement   string    `json:"statement"`
	Key         string    `json:"key"`
	Leaves      []string  `json:"leaves"`
	Presence    bool      `json:"presence"`
	SubmittedAt time.Time `json:"submittedAt"`
}

// ResultDecision summarizes the sealed decision the call produced: the
// outcome, the gate workflow action it dispatched, its checkpoint key, its
// commit revision and its instant.
type ResultDecision struct {
	Outcome   Outcome        `json:"outcome"`
	Action    string         `json:"action"`
	Key       string         `json:"key"`
	Revision  model.Revision `json:"revision"`
	DecidedAt time.Time      `json:"decidedAt"`
}

// EncodeResult returns the canonical result bytes: compact, HTML-escaped
// JSON, so a transport re-encoding them as a raw message keeps them byte
// for byte.
func EncodeResult(r AttestResult) ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	r.Gate = model.RefByID(r.Gate.ID, "")
	r.Observation.SubmittedAt = r.Observation.SubmittedAt.UTC()
	r.Observation.Leaves = nonNil(r.Observation.Leaves)
	if r.Decision != nil {
		d := *r.Decision
		d.DecidedAt = d.DecidedAt.UTC()
		r.Decision = &d
	}
	return json.Marshal(r)
}

// DecodeResult strictly decodes result bytes: closed objects, one document.
func DecodeResult(raw []byte) (AttestResult, error) {
	var r AttestResult
	if err := strictValue(raw, &r); err != nil {
		return AttestResult{}, fmt.Errorf("gate.attest result: %v", err)
	}
	if err := r.validate(); err != nil {
		return AttestResult{}, err
	}
	return r, nil
}

func (r AttestResult) validate() error {
	if err := branchZeroNode(r.Gate); err != nil {
		return fmt.Errorf("gate.attest result gate %v", err)
	}
	if r.Epoch == 0 || r.Revision.Validate() != nil || !validKey(r.Status) {
		return errors.New("gate.attest result needs an epoch, a revision and a status")
	}
	o := r.Observation
	if !validKey(o.Statement) || !ProtectedKey(o.Key) || o.SubmittedAt.IsZero() {
		return errors.New("gate.attest result observation is incomplete")
	}
	for _, leaf := range o.Leaves {
		if !validKey(leaf) {
			return errors.New("gate.attest result observation leaves are keys")
		}
	}
	if d := r.Decision; d != nil {
		if d.Outcome != OutcomeSuccess && d.Outcome != OutcomeFailure || !validKey(d.Action) || !ProtectedKey(d.Key) ||
			d.Revision.Validate() != nil || d.Revision.IsZero() || d.DecidedAt.IsZero() {
			return errors.New("gate.attest result decision is incomplete")
		}
	}
	return nil
}
