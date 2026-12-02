package b14pg_test

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type stateEvidence struct {
	SHA256      string          `json:"sha256"`
	SortedIDs   []string        `json:"sorted_ids"`
	Snapshot    json.RawMessage `json:"snapshot"`
	Receipts    json.RawMessage `json:"stored_receipts"`
	Checkpoints json.RawMessage `json:"stored_checkpoints"`
}

type wireEvidence struct {
	Principal      *model.PrincipalRef `json:"principal,omitempty"`
	Credentials    string              `json:"credentials"`
	Request        json.RawMessage     `json:"request"`
	HTTPStatus     int                 `json:"http_status"`
	Response       string              `json:"response"`
	TransportError string              `json:"transport_error,omitempty"`
	HeadBefore     uint64              `json:"head_before"`
	HeadAfter      uint64              `json:"head_after"`
	BeforeStateSHA string              `json:"before_state_sha256,omitempty"`
	AfterStateSHA  string              `json:"after_state_sha256,omitempty"`
}

type receiptEvidence struct {
	Principal  model.PrincipalRef        `json:"principal"`
	Method     string                    `json:"method"`
	Key        string                    `json:"key"`
	Record     *driver.IdempotencyRecord `json:"record"`
	AttemptID  string                    `json:"attempt_id,omitempty"`
	Commitment string                    `json:"scope_commitment,omitempty"`
}

type stepEvidence struct {
	Name             string            `json:"step"`
	AssertionsPassed bool              `json:"assertions_passed"`
	Fixture          fixtureIdentity   `json:"fixture"`
	Before           stateEvidence     `json:"before"`
	After            *stateEvidence    `json:"after,omitempty"`
	Requests         []wireEvidence    `json:"requests"`
	Receipts         []receiptEvidence `json:"receipts"`
	ReadyIDs         [][]string        `json:"sorted_ready_ids"`
	GrantAllowed     *bool             `json:"grant_allowed,omitempty"`
	Reopened         *fixtureIdentity  `json:"reopened_fixture,omitempty"`
}

func (h *host) snapshot(s state) stateEvidence {
	h.t.Helper()
	t := h.t
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(s.Rows))
	for _, row := range s.Rows {
		ids = append(ids, row.Ref.ID)
	}
	receipts, checkpoints := h.storedRows()
	digest := sha256.New()
	for _, part := range [][]byte{raw, receipts, checkpoints} {
		digest.Write(part)
		digest.Write([]byte{'\n'})
	}
	return stateEvidence{SHA256: fmt.Sprintf("%x", digest.Sum(nil)), SortedIDs: ids, Snapshot: raw,
		Receipts: receipts, Checkpoints: checkpoints}
}

// These rows bind the exact stored receipt bytes and checkpoint as part of
// the evidence digest. The original assertions still use the driver readers.
func (h *host) storedRows() (json.RawMessage, json.RawMessage) {
	h.t.Helper()
	conn, err := sql.Open("pgx", h.dsn)
	if err != nil {
		h.t.Fatal(err)
	}
	defer conn.Close()
	var receipts, checkpoints string
	err = conn.QueryRowContext(h.ctx, `SELECT
		COALESCE((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.scope) FROM plug_postgres.receipts r), '[]'::jsonb)::text,
		COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.key) FROM plug_postgres.checkpoints c), '[]'::jsonb)::text`).
		Scan(&receipts, &checkpoints)
	if err != nil {
		h.t.Fatal("read fixture receipt and checkpoint census:", err)
	}
	return json.RawMessage(receipts), json.RawMessage(checkpoints)
}

func outputDir(t *testing.T) string {
	t.Helper()
	root := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if root == "" {
		t.Fatal("B14 evidence requires TEST_UNDECLARED_OUTPUTS_DIR")
	}
	dir := filepath.Join(root, "b14-fixed-policy", "postgres")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeEvidence(t *testing.T, name string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outputDir(t), name+".json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

func (h *host) beginStep(name string, before state) {
	h.t.Helper()
	t := h.t
	step := &stepEvidence{Name: name, Fixture: h.fixture, Before: h.snapshot(before),
		Requests: []wireEvidence{}, Receipts: []receiptEvidence{}, ReadyIDs: [][]string{}}
	h.step = step
	h.steps = append(h.steps, step)
	t.Cleanup(func() {
		if !step.AssertionsPassed {
			writeEvidence(t, name, step)
		}
	})
}

func (h *host) endStep() {
	h.t.Helper()
	h.checkStep(h.step)
	h.step.AssertionsPassed = true
	writeEvidence(h.t, h.step.Name, h.step)
	h.step = nil
}

func (h *host) captureReceipt(method, key string, receipt *driver.IdempotencyRecord) {
	if h.step == nil {
		return
	}
	seen := receiptEvidence{Principal: worker(), Method: method, Key: key, Record: receipt}
	if receipt != nil {
		seen.AttemptID = receipt.AttemptID
		seen.Commitment = receipt.ScopeCommitment
	}
	h.step.Receipts = append(h.step.Receipts, seen)
}

func (s *stepEvidence) conservesState() bool {
	switch s.Name {
	case "setup", "corrected-template", "restore-membership", "revoke-grant", "restore-grant":
		return false
	default:
		return true
	}
}

func (s *stepEvidence) hasMultipleRefusals() bool {
	return s.Name == "credentials" || s.Name == "revoked-grant"
}

func (h *host) checkStep(s *stepEvidence) {
	h.t.Helper()
	if s.After == nil {
		h.t.Fatal("missing PostgreSQL post-step state")
	}
	if s.conservesState() && s.Before.SHA256 != s.After.SHA256 {
		h.t.Fatalf("%s changed the complete state, receipt or checkpoint digest", s.Name)
	}
	if s.GrantAllowed != nil &&
		(!bytes.Equal(s.Before.Receipts, s.After.Receipts) || !bytes.Equal(s.Before.Checkpoints, s.After.Checkpoints)) {
		h.t.Fatalf("%s changed stored receipt or checkpoint bytes", s.Name)
	}
	for _, wire := range s.Requests {
		if wire.BeforeStateSHA != "" && wire.BeforeStateSHA != wire.AfterStateSHA {
			h.t.Fatalf("%s changed the complete digest during an individual refusal", s.Name)
		}
	}
	switch s.Name {
	case "corrected-template", "stale-replay", "restored-grant-replay":
		for _, wire := range s.Requests {
			if !strings.Contains(string(wire.Request), `"method":"bead.update"`) {
				continue
			}
			var reply response
			if err := json.Unmarshal([]byte(wire.Response), &reply); err != nil {
				h.t.Fatal(err)
			}
			if s.Name == "corrected-template" {
				h.originalResult = reply.Result
			} else if !bytes.Equal(h.originalResult, reply.Result) {
				h.t.Fatal("replay changed original JSON result bytes")
			}
		}
	}
}
