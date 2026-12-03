package v1vertical_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// harnessSuite is the evidence suite of the harness self-test cells:
// $TEST_UNDECLARED_OUTPUTS_DIR/v1-vertical/<engine>/.
const harnessSuite = "v1-vertical"

// harnessRoute is the public route every harness cell executes through.
// It must not read as a credential to the redactor (for example the word
// "bearer" followed by a space and a word), or evidence would redact it.
const harnessRoute = "POST /rpc/v1 over loopback httptest into the stock fixed CP7 host " +
	"(authzrpc.New with Hierarchy, authnapikey API keys)"

// cellTimeout bounds the requests of one harness cell.
const cellTimeout = 4 * time.Minute

// cellBody is the body of one harness cell. e is a fresh location of the
// engine, created for the cell and dropped when the cell ends.
type cellBody func(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine)

// harnessCell is one brief cell, the v1-integ step that lands its body and
// the body (nil until it lands).
type harnessCell struct {
	id, lands string
	run       cellBody
}

// harnessCells are the brief's harness self-test cells, run through the
// public wire on both engines against the stock fixed CP7 host.
func harnessCells() []harnessCell {
	return []harnessCell{
		{"H1-engines", "S4", runH1Engines},
		{"H2-fixed-reads", "S6", runH2FixedReads},
		{"H3-cold-reopen-replay", "S4", runH3ColdReopenReplay},
		{"H4-redaction", "S4", runH4Redaction},
	}
}

// TestHarness runs the harness cells on both engines, each on a fresh
// store with its own host. Cells whose bodies have not landed stay
// NOT_RUN with that reason; no cell can pass without executing through the
// public HTTP route.
func TestHarness(t *testing.T) {
	v1host.Engines(t, func(t *testing.T, e v1host.Engine) {
		cells := harnessCells()
		var ids []string
		for _, hc := range cells {
			ids = append(ids, hc.id)
		}
		rec := v1host.NewRecorder(t, harnessSuite, e, ids...)
		for _, hc := range cells {
			if hc.run == nil {
				rec.NotRun(hc.id, "not executed: the cell body lands in v1-integ step "+hc.lands)
				continue
			}
			rec.Cell(hc.id, harnessRoute, func(t *testing.T, c *v1host.Cell) {
				hc.run(t, c, rec, e.Fresh(t))
			})
		}
		checkCellsDocument(t, rec, cells)
	})
}

// checkCellsDocument reads the recorder's cells.json back: every cell has
// the recorder's status, a cell without a body is NOT_RUN with the step
// that lands it, and an executed cell names the public-wire proof and its
// route. A PASS cell made at least one public exchange. Every executed
// cell's transient refusals are checked from the evidence files
// (checkTransientEvidence).
func checkCellsDocument(t *testing.T, rec *v1host.Recorder, cells []harnessCell) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(rec.Dir(), v1host.CellsFile))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Suite  string   `json:"suite"`
		Engine string   `json:"engine"`
		Order  []string `json:"order"`
		Cells  map[string]struct {
			Status     string `json:"status"`
			Reason     string `json:"reason"`
			Proof      string `json:"proof"`
			Route      string `json:"route"`
			Exchanges  *int   `json:"exchanges"`
			Transients *int   `json:"transient_refusals"`
		} `json:"cells"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, hc := range cells {
		ids = append(ids, hc.id)
	}
	if doc.Suite != harnessSuite || doc.Engine != rec.Engine() || !slices.Equal(doc.Order, ids) || len(doc.Cells) != len(ids) {
		t.Fatalf("cells.json: suite %q engine %q order %v (%d cells)", doc.Suite, doc.Engine, doc.Order, len(doc.Cells))
	}
	for _, hc := range cells {
		got := doc.Cells[hc.id]
		status, reason, _ := rec.Status(hc.id)
		if got.Status != status || got.Reason != reason {
			t.Fatalf("cell %s: cells.json says %s %q, the recorder %s %q", hc.id, got.Status, got.Reason, status, reason)
		}
		switch {
		case hc.run == nil:
			if got.Status != v1host.StatusNotRun || !strings.Contains(got.Reason, "step "+hc.lands) || got.Proof != "" {
				t.Fatalf("cell %s: %+v, want NOT_RUN landing in %s", hc.id, got, hc.lands)
			}
		case got.Status == v1host.StatusNotRun:
			// Not reached in this run (for example excluded by -run).
		default:
			if got.Proof != v1host.ProofPublicWire || got.Route != harnessRoute || got.Exchanges == nil {
				t.Fatalf("cell %s: executed without the public-wire proof: %+v", hc.id, got)
			}
			if got.Status == v1host.StatusPass && *got.Exchanges == 0 {
				t.Fatalf("cell %s: PASS without a public exchange", hc.id)
			}
			if got.Transients == nil {
				t.Fatalf("cell %s: executed without a transient_refusals count", hc.id)
			}
			checkTransientEvidence(t, rec, hc.id, got.Status, *got.Transients)
		}
		exchanges, transients := -1, -1
		if got.Exchanges != nil {
			exchanges = *got.Exchanges
		}
		if got.Transients != nil {
			transients = *got.Transients
		}
		t.Logf("%s %s: %s (exchanges %d, transient refusals %d) %s", rec.Engine(), hc.id, got.Status, exchanges, transients, got.Reason)
	}
}

// session is one cell's host and its public calls. Every call goes through
// the host's current loopback route with the cell's recorder; digests are
// labelled readback through a separate read-only connection.
type session struct {
	ctx context.Context
	c   *v1host.Cell
	h   *v1host.Host
}

// openHost opens the cell's host inside a step and registers its close on
// the cell's test, so the host spans the remaining steps and closes (before
// the fresh location is dropped) when the cell ends.
func openHost(ctx context.Context, t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine, cfg v1host.HostConfig) session {
	t.Helper()
	h, err := v1host.NewHost(ctx, e, rec, c, cfg)
	if err != nil {
		t.Fatalf("open the host on %s: %v", e, err)
	}
	cellT := c.T()
	cellT.Cleanup(func() {
		if err := h.Close(); err != nil {
			cellT.Errorf("close the host on %s: %v", e, err)
		}
	})
	return session{ctx: ctx, c: c, h: h}
}

// call sends one JSON-RPC call; label is the wire.jsonl step and the
// request id suffix (<cell>/<label>).
func (s session) call(label string, cred *v1host.Credential, method string, params map[string]any, meta v1host.Meta) v1host.Exchange {
	return s.h.Client().Call(s.ctx, s.c, label, cred, method, params, meta)
}

// resend sends the exact request bytes of original again with cred.
func (s session) resend(label string, cred *v1host.Credential, original v1host.Exchange) v1host.Exchange {
	return s.h.Client().Resend(s.ctx, s.c, label, cred, original)
}

// digest reads one labelled readback digest of the host's store.
func (s session) digest(t *testing.T, label, phase string) v1host.StoreDigest {
	t.Helper()
	return s.h.Digest(t, label, phase)
}

// project is the request metadata of a read in the host project.
func (s session) project() v1host.Meta { return v1host.Meta{Project: s.h.Project()} }

// keyed is the request metadata of a write in the host project: the
// idempotency key of <cell>/<key label> and the full return shape.
func (s session) keyed(keyLabel string) v1host.Meta {
	return v1host.Meta{Project: s.h.Project(), IdempotencyKey: v1host.Key(s.c.ID() + "/" + keyLabel), Return: "full"}
}

// zero sends one call between two digests and requires a zero write.
func (s session) zero(t *testing.T, label string, cred *v1host.Credential, method string, params map[string]any, meta v1host.Meta) v1host.Exchange {
	t.Helper()
	before := s.digest(t, label, "before")
	x := s.call(label, cred, method, params, meta)
	v1host.RequireZeroWrite(t, label, before, s.digest(t, label, "after"))
	return x
}

// zeroAround runs one or more public calls between two digests labelled
// label and requires a zero write.
func (s session) zeroAround(t *testing.T, label string, run func()) {
	t.Helper()
	before := s.digest(t, label, "before")
	run()
	v1host.RequireZeroWrite(t, label, before, s.digest(t, label, "after"))
}

// writeAround runs one public write between two digests labelled label,
// requires HTTP 200 with a result and exactly want, and returns the digest
// after the write.
func (s session) writeAround(t *testing.T, label string, want v1host.WriteDelta, run func() v1host.Exchange) v1host.StoreDigest {
	t.Helper()
	before := s.digest(t, label, "before")
	x := run()
	v1host.RequireOK(t, x)
	after := s.digest(t, label, "after")
	v1host.RequireWrite(t, label, before, after, want)
	return after
}

// write sends one keyed write between two digests, requires a result and
// exactly want, and returns the exchange and its decoded commit.
func (s session) write(t *testing.T, label string, cred *v1host.Credential, method string, params map[string]any, want v1host.WriteDelta) (v1host.Exchange, commitResult) {
	t.Helper()
	before := s.digest(t, label, "before")
	x := s.call(label, cred, method, params, s.keyed(label))
	v1host.RequireOK(t, x)
	after := s.digest(t, label, "after")
	v1host.RequireWrite(t, label, before, after, want)
	var commit commitResult
	decodeResult(t, x, &commit)
	if commit.Revision != after.Head {
		t.Fatalf("%s: commit revision %d, store head %d", label, commit.Revision, after.Head)
	}
	return x, commit
}

// Result shapes the cells read (the catalog result schemas, partially).
type (
	helloResult struct {
		AuthMode       string `json:"authMode"`
		Incarnation    string `json:"incarnation"`
		DefaultProject string `json:"defaultProject"`
		MethodsHash    string `json:"methodsHash"`
	}
	readyPage struct {
		Items      []json.RawMessage `json:"items"`
		NextCursor string            `json:"nextCursor"`
		Count      *int              `json:"count"`
		AsOf       struct {
			Revision    uint64 `json:"revision"`
			Incarnation string `json:"incarnation"`
		} `json:"asOf"`
	}
	commitResult struct {
		Revision uint64 `json:"revision"`
		Results  []struct {
			Ref struct {
				ID string `json:"id"`
			} `json:"ref"`
			Revision uint64          `json:"revision"`
			Record   json.RawMessage `json:"record"`
		} `json:"results"`
	}
	beadRecord struct {
		ID       string         `json:"id"`
		Type     string         `json:"type"`
		Project  string         `json:"project"`
		Status   string         `json:"status"`
		Revision uint64         `json:"revision"`
		Fields   map[string]any `json:"fields"`
	}
	beadGetResult struct {
		Bead        beadRecord        `json:"bead"`
		Attachments []json.RawMessage `json:"attachments"`
	}
)

func decodeResult(t *testing.T, x v1host.Exchange, v any) {
	t.Helper()
	if err := x.DecodeResult(v); err != nil {
		t.Fatalf("%s %s (seq %d): decode the result: %v", x.Method, x.Step, x.Seq, err)
	}
}

// requireEmptyReady requires an empty ready page at revision.
func requireEmptyReady(t *testing.T, x v1host.Exchange, revision uint64) readyPage {
	t.Helper()
	v1host.RequireOK(t, x)
	var page readyPage
	decodeResult(t, x, &page)
	if len(page.Items) != 0 || page.NextCursor != "" || page.Count != nil || page.AsOf.Revision != revision {
		t.Fatalf("%s %s: %d items, cursor %t, revision %d; want an empty page at revision %d",
			x.Method, x.Step, len(page.Items), page.NextCursor != "", page.AsOf.Revision, revision)
	}
	return page
}

// role returns the default principal of role.
func role(t *testing.T, name string) model.PrincipalRef {
	t.Helper()
	for _, s := range v1host.DefaultPrincipals() {
		if s.Role == name {
			return s.Principal
		}
	}
	t.Fatalf("no default principal has role %s", name)
	return model.PrincipalRef{}
}

func samePrincipal(a, b model.PrincipalRef) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

// jsonEqual reports whether a and b have the same JSON encoding.
func jsonEqual(t *testing.T, a, b any) bool {
	t.Helper()
	x, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(x, y)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Evidence lines the cells read back. Byte fields decode the base64 of
// wire.jsonl; the bytes are the redacted evidence, never the originals.
type (
	wireRecord struct {
		Cell             string              `json:"cell"`
		Step             string              `json:"step"`
		Seq              int                 `json:"seq"`
		Method           string              `json:"method"`
		RPCID            string              `json:"rpc_id"`
		Role             string              `json:"role"`
		Principal        *model.PrincipalRef `json:"principal"`
		CredentialSHA256 string              `json:"credential_sha256"`
		HTTPStatus       int                 `json:"http_status"`
		RequestBytes     []byte              `json:"request_bytes"`
		ResponseBytes    []byte              `json:"response_bytes"`
		RequestSHA256    string              `json:"request_sha256"`
		ResponseSHA256   string              `json:"response_sha256"`
		RequestRedacted  bool                `json:"request_redacted"`
		ResponseRedacted bool                `json:"response_redacted"`
		ErrorCode        string              `json:"error_code"`
		TraceID          string              `json:"trace_id"`
		Replayed         bool                `json:"replayed"`
		Attempt          int                 `json:"attempt"`
	}
	redactionRecord struct {
		Cell           string           `json:"cell"`
		Step           string           `json:"step"`
		Field          string           `json:"field"`
		Seq            int              `json:"seq"`
		Rules          []string         `json:"rules"`
		Matches        []redactionMatch `json:"matches"`
		OriginalSHA256 string           `json:"original_sha256"`
		RedactedSHA256 string           `json:"redacted_sha256"`
	}
	redactionMatch struct {
		Rule           string `json:"rule"`
		OriginalSHA256 string `json:"original_sha256"`
	}
	engineRecord struct {
		Cell string `json:"cell"`
		v1host.EngineIdentity
	}
	noteRecord struct {
		Cell  string          `json:"cell"`
		Kind  string          `json:"kind"`
		Value json.RawMessage `json:"value"`
	}
)

// readJSONL decodes every line of an evidence file of the recorder.
func readJSONL[T any](t *testing.T, rec *v1host.Recorder, file string) []T {
	t.Helper()
	f, err := os.Open(filepath.Join(rec.Dir(), file))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []T
	s := bufio.NewScanner(f)
	s.Buffer(nil, 64<<20)
	for s.Scan() {
		var v T
		if err := json.Unmarshal(s.Bytes(), &v); err != nil {
			t.Fatalf("%s: undecodable evidence line: %v", file, err)
		}
		out = append(out, v)
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// wireLine returns the wire.jsonl line of exchange seq.
func wireLine(t *testing.T, rec *v1host.Recorder, seq int) wireRecord {
	t.Helper()
	for _, l := range readJSONL[wireRecord](t, rec, v1host.WireFile) {
		if l.Seq == seq {
			return l
		}
	}
	t.Fatalf("wire.jsonl has no exchange %d", seq)
	return wireRecord{}
}

// replayMarker is the member the dispatcher appends to a replayed
// response, before its final brace. The cells check it independently of
// the v1host assertions.
const replayMarker = `,"_meta":{"replayed":true}`

// checkReplayEvidence checks wire.jsonl for one cell: every replayed line
// resends the exact request bytes of an earlier original line (HTTP 200
// with a result, not replayed), and its response bytes are exactly the
// original's with the replay marker inserted before the final brace. Where
// neither response was redacted, the recorded SHA-256 values are those of
// the bytes shown. It returns the number of replayed lines.
func checkReplayEvidence(t *testing.T, rec *v1host.Recorder, cell string) int {
	t.Helper()
	lines := readJSONL[wireRecord](t, rec, v1host.WireFile)
	replays := 0
	for i, l := range lines {
		if l.Cell != cell || !l.Replayed {
			continue
		}
		replays++
		original := slices.IndexFunc(lines[:i], func(o wireRecord) bool {
			return o.Cell == cell && !o.Replayed && o.HTTPStatus == 200 && o.ErrorCode == "" && o.RequestSHA256 == l.RequestSHA256
		})
		if original < 0 {
			t.Fatalf("wire.jsonl exchange %d (%s) is a replay without an earlier original", l.Seq, l.Step)
		}
		o := lines[original]
		if !bytes.Equal(o.RequestBytes, l.RequestBytes) || l.HTTPStatus != o.HTTPStatus || l.RPCID != o.RPCID {
			t.Fatalf("wire.jsonl exchange %d (%s): not the exact request of exchange %d", l.Seq, l.Step, o.Seq)
		}
		body := bytes.TrimRight(o.ResponseBytes, " \t\r\n")
		if len(body) == 0 || body[len(body)-1] != '}' {
			t.Fatalf("wire.jsonl exchange %d: the original response is not a JSON object", o.Seq)
		}
		want := append(append(bytes.Clone(body[:len(body)-1]), replayMarker...), '}')
		want = append(want, o.ResponseBytes[len(body):]...)
		if !bytes.Equal(l.ResponseBytes, want) {
			t.Fatalf("wire.jsonl exchange %d (%s): the replay differs from exchange %d by more than the replay marker", l.Seq, l.Step, o.Seq)
		}
		if !o.ResponseRedacted && !l.ResponseRedacted {
			if sha256Hex(o.ResponseBytes) != o.ResponseSHA256 || sha256Hex(l.ResponseBytes) != l.ResponseSHA256 {
				t.Fatalf("wire.jsonl exchanges %d and %d: recorded response hashes do not match the bytes", o.Seq, l.Seq)
			}
		}
		t.Logf("wire.jsonl exchange %d (%s) replays exchange %d (%s): +%d bytes, exactly the marker", l.Seq, l.Step, o.Seq, o.Step, len(l.ResponseBytes)-len(o.ResponseBytes))
	}
	return replays
}

// Evidence of transient refusals: the notes.jsonl value of kind
// v1host.TransientNoteKind (the members the check reads) and a
// digests.jsonl line.
type (
	transientRecord struct {
		Step      string `json:"step"`
		Seq       int    `json:"seq"`
		Attempt   int    `json:"attempt"`
		Code      string `json:"error_code"`
		Transient bool   `json:"transient"`
		ZeroWrite *bool  `json:"zero_write"`
		Decision  string `json:"decision"`
		Cause     string `json:"cause"`
	}
	digestRecord struct {
		Cell        string `json:"cell"`
		Step        string `json:"step"`
		Phase       string `json:"phase"`
		Source      string `json:"source"`
		StoreID     string `json:"store_id"`
		Incarnation string `json:"incarnation"`
		Head        uint64 `json:"head"`
		Records     int    `json:"records"`
		Receipts    int    `json:"receipts"`
		Changesets  int    `json:"changesets"`
		Digest      string `json:"digest"`
	}
)

// checkTransientEvidence re-reads the evidence of one executed cell and
// checks every time-limit refusal the host client noted, independently of
// the client's own checks:
//
//   - the counted notes (transient) number the cell's transient_refusals;
//   - each note names a wire line of the cell with its step, sequence,
//     attempt and error code, and claims no cause;
//   - each counted note has a readback digest before and after its attempt
//     with the same store, head, counters and durable digest (a zero write);
//   - each retried note is followed by a wire line of the same step with the
//     next attempt number and exactly the same request bytes;
//   - a PASS cell has no time-limit refusal the client returned (every one
//     it noted was retried).
//
// It returns the number of counted notes.
func checkTransientEvidence(t *testing.T, rec *v1host.Recorder, cell, status string, counted int) int {
	t.Helper()
	wire := map[int]wireRecord{}
	for _, l := range readJSONL[wireRecord](t, rec, v1host.WireFile) {
		if l.Cell == cell {
			wire[l.Seq] = l
		}
	}
	digests := map[string]digestRecord{}
	for _, d := range readJSONL[digestRecord](t, rec, v1host.DigestsFile) {
		if d.Cell == cell {
			digests[d.Step+"/"+d.Phase] = d
		}
	}
	transients := 0
	for _, n := range readJSONL[noteRecord](t, rec, v1host.NotesFile) {
		if n.Cell != cell || n.Kind != v1host.TransientNoteKind {
			continue
		}
		var r transientRecord
		if err := json.Unmarshal(n.Value, &r); err != nil {
			t.Fatalf("cell %s: undecodable transient note: %v", cell, err)
		}
		w, ok := wire[r.Seq]
		if !ok || w.Step != r.Step || w.Attempt != r.Attempt || w.ErrorCode != r.Code || !v1host.IsTransientCode(r.Code) {
			t.Fatalf("cell %s: transient note %s seq %d attempt %d (%s) does not name its wire line", cell, r.Step, r.Seq, r.Attempt, r.Code)
		}
		if !strings.HasPrefix(r.Cause, "unconfirmed") {
			t.Fatalf("cell %s: transient note %s seq %d claims a cause", cell, r.Step, r.Seq)
		}
		if status == v1host.StatusPass && r.Decision != v1host.TransientRetried {
			t.Fatalf("cell %s is PASS but the client returned the time-limit refusal %s seq %d: %s", cell, r.Step, r.Seq, r.Decision)
		}
		if !r.Transient {
			continue
		}
		transients++
		phase := fmt.Sprintf("attempt-%d", r.Attempt)
		before, hasBefore := digests[r.Step+"/"+phase+"-before"]
		after, hasAfter := digests[r.Step+"/"+phase+"-after"]
		if r.ZeroWrite != nil {
			if !hasBefore || !hasAfter || before.Source != v1host.SourceReadback || after.Source != v1host.SourceReadback {
				t.Fatalf("cell %s: transient refusal %s seq %d has no readback digest pair", cell, r.Step, r.Seq)
			}
			zero := before.StoreID == after.StoreID && before.Incarnation == after.Incarnation && before.Head == after.Head &&
				before.Records == after.Records && before.Receipts == after.Receipts && before.Changesets == after.Changesets && before.Digest == after.Digest
			if zero != *r.ZeroWrite {
				t.Fatalf("cell %s: transient refusal %s seq %d notes zero_write %t, its digests say %t", cell, r.Step, r.Seq, *r.ZeroWrite, zero)
			}
		}
		if r.Decision != v1host.TransientRetried {
			continue
		}
		if r.ZeroWrite == nil || !*r.ZeroWrite {
			t.Fatalf("cell %s: transient refusal %s seq %d was retried without a proven zero write", cell, r.Step, r.Seq)
		}
		resent := false
		for seq, l := range wire {
			if seq > r.Seq && l.Step == r.Step && l.Attempt == r.Attempt+1 && l.RequestSHA256 == w.RequestSHA256 && bytes.Equal(l.RequestBytes, w.RequestBytes) && l.RPCID == w.RPCID {
				resent = true
			}
		}
		if !resent {
			t.Fatalf("cell %s: transient refusal %s seq %d was not resent with the exact request bytes", cell, r.Step, r.Seq)
		}
		t.Logf("cell %s: %s seq %d attempt %d %s (trace %s) was a zero write and was resent", cell, r.Step, r.Seq, r.Attempt, r.Code, w.TraceID)
	}
	if transients != counted {
		t.Fatalf("cell %s: %d transient refusal notes, cells.json counts %d", cell, transients, counted)
	}
	return transients
}

// evidenceNeedles are raw strings no evidence view may hold: a bearer
// scheme with a value, a PostgreSQL connection URL (raw or JSON-escaped)
// and the H4 fixture password.
func evidenceNeedles() []string {
	return []string{"Bearer ", "postgres://", `postgres:\/\/`, "fixture-pass"}
}

var apiKeyPattern = regexp.MustCompile(`plg_k_[0-9a-f]{32}_`)

// strictScan reads each file raw and, line by line and whole, as JSON:
// every key and string value, and every string that decodes as base64
// (the exact wire bytes), decoded. It fails t for each view that holds an
// evidence needle or a Plug API key and names only the file, line, view
// and rule. It returns the number of views read.
func strictScan(t *testing.T, files []string) int {
	t.Helper()
	views := 0
	check := func(file string, line int, view string, text []byte) {
		views++
		for _, needle := range evidenceNeedles() {
			if bytes.Contains(text, []byte(needle)) {
				t.Errorf("strict evidence scan: %s line %d (%s view): needle %d", file, line, view, slices.Index(evidenceNeedles(), needle))
			}
		}
		if apiKeyPattern.Match(text) {
			t.Errorf("strict evidence scan: %s line %d (%s view): Plug API key", file, line, view)
		}
	}
	var walk func(file string, line int, view string, v any)
	walk = func(file string, line int, view string, v any) {
		switch x := v.(type) {
		case string:
			check(file, line, view, []byte(x))
			if len(x) >= 4 && len(x)%4 == 0 {
				if b, err := base64.StdEncoding.DecodeString(x); err == nil && len(b) != 0 {
					check(file, line, view+">base64", b)
					var inner any
					if json.Unmarshal(b, &inner) == nil {
						walk(file, line, view+">base64>json", inner)
					}
				}
			}
		case []any:
			for _, e := range x {
				walk(file, line, view, e)
			}
		case map[string]any:
			for k, e := range x {
				check(file, line, view, []byte(k))
				walk(file, line, view, e)
			}
		}
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(path)
		var whole any
		if json.Unmarshal(data, &whole) == nil {
			walk(name, 0, "json", whole)
		}
		for i, line := range bytes.Split(data, []byte("\n")) {
			check(name, i+1, "raw", line)
			var v any
			if json.Unmarshal(line, &v) == nil {
				walk(name, i+1, "json", v)
			}
		}
	}
	return views
}

// requiredTables are durable tables every inventory must contain.
var requiredTables = map[string][]string{
	v1host.EngineSQLite:   {"meta", "records", "versions", "changesets", "replays"},
	v1host.EnginePostgres: {"plug_postgres.meta", "plug_postgres.records", "plug_postgres.versions", "plug_postgres.changesets", "plug_postgres.receipts"},
}

// leaseTables are the volatile lease tables, which a renewal rewrites.
var leaseTables = map[string]string{
	v1host.EngineSQLite:   "active_lease",
	v1host.EnginePostgres: "plug_postgres.lease",
}

// TestEngines is a harness smoke test, not an acceptance cell: it makes no
// public-wire claim. On each engine it opens a fresh store, reads digests
// through a separate read-only connection, checks the dynamic inventory and
// the volatile-table policy, and checks that a seeded protected record, a
// rolled-back write, a lease renewal, close and cold reopen move exactly
// what they should. The PostgreSQL arm is mandatory.
func TestEngines(t *testing.T) {
	v1host.Engines(t, func(t *testing.T, e v1host.Engine) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		store, err := e.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		closed := false
		t.Cleanup(func() {
			if !closed {
				_ = store.Close()
			}
		})
		lease, err := store.Lease(ctx, "v1vertical-engines", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		id, err := e.Identity(ctx)
		if err != nil {
			t.Fatal(err)
		}
		checkEngineIdentity(t, e, id)

		rb, err := e.OpenReadback(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rb.Close() })
		if _, err := rb.ExecContext(ctx, `CREATE TABLE v1host_readonly_probe (x integer)`); err == nil {
			t.Fatal("the readback connection accepted a write")
		}
		read := func(step string) v1host.StoreDigest {
			t.Helper()
			d, err := v1host.ReadDigest(ctx, rb, e.Name)
			if err != nil {
				t.Fatalf("%s: %v", step, err)
			}
			t.Logf("readback %s: head=%d floor=%d records=%d receipts=%d changesets=%d digest=%s", step, d.Head, d.HistoryFloor, d.Records, d.Receipts, d.Changesets, d.Digest)
			return d
		}

		d0 := read("open")
		meta, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if d0.StoreID != string(meta.StoreID) || d0.Incarnation != meta.Incarnation {
			t.Fatal("the readback reached a different store than the driver handle")
		}
		if d0.Head != 0 || d0.HistoryFloor != 0 || d0.Records != 0 || d0.Receipts != 0 || d0.Changesets != 0 {
			t.Fatalf("fresh store counters: %+v", d0)
		}
		checkInventory(t, e.Name, d0)

		// One keyed protected record: head +1, one changeset, one receipt,
		// one live record.
		if _, err := conformance.Seed(ctx, store, lease, seedHeader("engines-seed"), seedChange("fixture/v1vertical-engines-one")); err != nil {
			t.Fatal(err)
		}
		d1 := read("seed")
		v1host.RequireWrite(t, "seed", d0, d1, v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})

		// A rolled-back write publishes nothing durable. On PostgreSQL its
		// lock rows are committed outside the write transaction, which is
		// why plug_postgres.locks is volatile.
		if err := conformance.SeedRollback(ctx, store, lease, seedHeader("engines-rollback"), seedChange("fixture/v1vertical-engines-two")); err != nil {
			t.Fatal(err)
		}
		d2 := read("rollback")
		v1host.RequireZeroWrite(t, "rollback", d1, d2)
		if e.Name == v1host.EnginePostgres && !slices.Contains(d1.Changed(d2), "plug_postgres.locks") {
			t.Fatalf("the rolled-back write did not touch plug_postgres.locks: %v", d1.Changed(d2))
		}

		// A renewal rewrites only the volatile lease row.
		time.Sleep(5 * time.Millisecond)
		if err := lease.Renew(ctx); err != nil {
			t.Fatal(err)
		}
		d3 := read("renew")
		v1host.RequireZeroWrite(t, "renew", d2, d3)
		if !slices.Contains(d2.Changed(d3), leaseTables[e.Name]) {
			t.Fatalf("the renewal did not touch %s: %v", leaseTables[e.Name], d2.Changed(d3))
		}

		// Close, then read the closed store through the same readback.
		if err := lease.Release(ctx); err != nil {
			t.Fatal(err)
		}
		closed = true
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		d4 := read("closed")
		v1host.RequireZeroWrite(t, "close", d3, d4)

		// Cold reopen with a new lease changes nothing durable.
		reopened, err := e.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		second, err := reopened.Lease(ctx, "v1vertical-engines-reopen", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		d5 := read("reopen")
		v1host.RequireZeroWrite(t, "reopen", d4, d5)
		if d5.Head != 1 || d5.Records != 1 || d5.Receipts != 1 {
			t.Fatalf("reopened store lost the seed: %+v", d5)
		}
		if err := second.Release(ctx); err != nil {
			t.Fatal(err)
		}

		// Fresh gives an unrelated location of the same engine.
		fresh := e.Fresh(t)
		if fresh.Name != e.Name || fresh.Location == e.Location {
			t.Fatalf("Fresh reused the location: %s %s", e, fresh)
		}
		other, err := fresh.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		f0, err := fresh.ReadDigest(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if f0.StoreID == d0.StoreID || f0.Head != 0 || f0.Records != 0 {
			t.Fatalf("the fresh location is not a new store: %+v", f0)
		}
	})
}

func seedHeader(key string) driver.ChangesetHeader {
	return driver.ChangesetHeader{
		Principal: model.PrincipalRef{Kind: "system", ID: "v1-configuration"},
		Method:    "v1vertical.enginesSmoke", IdempotencyKey: key, RequestHash: "request-" + key,
	}
}

func seedChange(id string) []conformance.FixtureChange {
	return []conformance.FixtureChange{{
		Ref: model.RefByID(id, model.Natural64(0)), Kind: "v1vertical-fixture", Op: model.OpCreate,
		Body: []byte(`{"v1vertical":"` + id + `"}`),
	}}
}

// checkEngineIdentity checks the non-secret identity of e: SQLite version
// and WAL journal mode; or the PostgreSQL version, system identifier and
// current database of this run's fixture container (exact name prefix,
// run label, pinned image, loopback address other than the live ledger
// port, and a server address of the container's own). It never contains a
// DSN.
func checkEngineIdentity(t *testing.T, e v1host.Engine, id v1host.EngineIdentity) {
	t.Helper()
	if id.Engine != e.Name || id.Location != e.Location || id.Version == "" || id.StorageDriver == "" {
		t.Fatalf("engine identity: %+v", id)
	}
	switch e.Name {
	case v1host.EngineSQLite:
		if id.JournalMode != "wal" || id.Fixture != nil || id.SystemIdentifier != "" || id.Database != "" {
			t.Fatalf("SQLite identity: %+v", id)
		}
	case v1host.EnginePostgres:
		f := id.Fixture
		if f == nil || id.SystemIdentifier == "" || id.Database != e.Location || f.SystemIdentifier != id.SystemIdentifier || f.Version == "" {
			t.Fatalf("PostgreSQL identity: %+v", id)
		}
		if !strings.HasPrefix(f.ContainerName, "plug-swarm-v1-vertical-") || f.RunLabel != os.Getenv(v1host.RunLabelEnv) || f.Image != v1host.PostgresImage || f.ContainerID == "" {
			t.Fatalf("fixture is not this run's container: %+v", f)
		}
		host, port, err := net.SplitHostPort(f.Address)
		if err != nil || host != "127.0.0.1" || port == "55433" || !slices.Contains(f.ContainerIPs, f.ServerAddress) {
			t.Fatalf("fixture address: %+v", f)
		}
	default:
		t.Fatalf("unknown engine %s", e.Name)
	}
	data, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range e.Secrets() {
		if bytes.Contains(data, secret) {
			t.Fatal("the engine identity contains a DSN")
		}
	}
	t.Logf("engine identity: %s", data)
}

func checkInventory(t *testing.T, engine string, d v1host.StoreDigest) {
	t.Helper()
	names := make([]string, 0, len(d.Tables))
	for _, table := range d.Tables {
		names = append(names, table.Name)
	}
	for _, name := range requiredTables[engine] {
		if _, ok := d.Table(name); !ok {
			t.Fatalf("%s inventory lacks %s: %v", engine, name, names)
		}
	}
	if _, ok := d.Table("v1host_readonly_probe"); ok {
		t.Fatal("the refused readback write created a table")
	}
	volatile := v1host.VolatileTables(engine)
	for name, reason := range volatile {
		if table, ok := d.Table(name); !ok || table.Volatile != reason {
			t.Fatalf("%s: volatile table %s is missing or not flagged", engine, name)
		}
	}
	flagged := 0
	for _, table := range d.Tables {
		if table.Volatile != "" {
			flagged++
		}
	}
	if flagged != len(volatile) {
		t.Fatalf("%s: %d tables flagged volatile, want %d", engine, flagged, len(volatile))
	}
	t.Logf("%s inventory (%d tables, volatile %d): %v", engine, len(names), flagged, names)
}
