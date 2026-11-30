package pgtransfer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// maxKeyBytes mirrors the PostgreSQL driver's bound on indexed identities.
const maxKeyBytes = 2048

// plane is one logical plane. Its cols are both the canonical row shape and the
// PostgreSQL column list, in order. srcSQL reads SQLite; convert maps the raw
// SQLite values to canonical cells, and is shared by the transfer and by the
// source side of the parity verifier.
type plane struct {
	name      string
	dst       string
	cols      []colSpec
	srcSQL    string
	srcTables []string
	// optional marks additive SQLite tables that older stores may lack. An
	// absent optional table is an empty plane.
	optional bool
	// scalar planes are a single row applied by UPDATE rather than INSERT.
	scalar bool
	// streamedOnly marks a plane that exists only in SQLite schema 4, which a
	// native restore creates when it writes a blob in chunks. In schema 3 it is
	// empty and reads nothing.
	streamedOnly bool
	// srcSQLStreamed, when set, replaces srcSQL on a schema 4 source, whose
	// blobs table has a stream_size column that schema 3 lacks.
	srcSQLStreamed string
	// audit, when set, is called before the plane is read and returns the check
	// applied to every row, given its scanned values and its converted form, and the
	// check applied after the last row.
	audit   func(ctx context.Context, s *source) (observe func(raw []any, r row) error, finish func() error, err error)
	convert func([]any) (row, error)
}

// sqliteTables lists every column this tool maps. A table with any other
// column set is refused, so an additive column can never be dropped silently.
var sqliteTables = map[string][]string{
	"meta":                      {"singleton", "store_id", "incarnation", "schema_version", "head", "history_floor"},
	"active_lease":              {"singleton", "epoch", "token", "holder", "expires"},
	"objects":                   {"key", "kind", "query_order", "query_kind_order"},
	"records":                   {"key", "data"},
	"versions":                  {"key", "rev", "base", "data", "query_fields"},
	"key_history":               {"key", "rev", "data"},
	"blobs":                     {"hash", "rev", "data"},
	"changesets":                {"rev", "data"},
	"replays":                   {"scope", "created", "rev", "request_hash", "response", "changeset", "finalized", "post", "pending"},
	"checkpoints":               {"key", "generation", "payload"},
	"core_sessions":             {"id", "token_digest", "principal_kind", "principal_id", "expires_at", "revoked"},
	"allocator_states":          {"prefix", "data"},
	"hierarchy_index_coverage":  {"incarnation", "branch", "format", "built_from", "certified_through", "state"},
	"hierarchy_source_current":  {"incarnation", "branch", "child_key", "parent_key", "ref", "kind", "revision", "body"},
	"hierarchy_source_history":  {"incarnation", "branch", "child_key", "parent_key", "start_revision", "end_revision", "ref", "kind", "revision", "body"},
	"graph_link_index_coverage": {"incarnation", "branch", "format", "built_from", "certified_through", "state"},
	"graph_link_source_current": {"incarnation", "branch", "source_key", "ref", "kind", "revision", "body"},
	"graph_link_current":        {"incarnation", "branch", "source_key", "link_kind", "target_key"},
	"graph_link_source_history": {"incarnation", "branch", "source_key", "start_revision", "end_revision", "ref", "kind", "revision", "body"},
	"graph_link_history":        {"incarnation", "branch", "source_key", "start_revision", "link_kind", "target_key"},
	"edge_property_epochs":      {"incarnation", "generation", "through_revision", "relation_through", "ontology_digest", "definitions_digest", "publication_digest", "catalog", "providers"},
	"edge_property_endpoints":   {"incarnation", "generation", "anchor_key", "admission"},
	"edge_property_facts":       {"incarnation", "generation", "namespace", "anchor_key", "start_revision", "end_revision", "bucket_hash", "bucket", "source_id", "target_id"},
	// The ordered Ready projection of certified scopes. Each table belongs to one
	// edge-property epoch and is written and advanced by the stock writer, so it
	// cannot be rebuilt here and is copied exactly. An older store lacks them.
	"scope_ready_epochs":     {"incarnation", "generation", "source_id", "closure_through", "rank_through"},
	"scope_ready_scopes":     {"incarnation", "generation", "scope_key", "member_count", "max_depth"},
	"scope_ready_live_order": {"incarnation", "generation", "scope_key", "order_key", "member_id", "member_type", "default_excluded", "dynamic", "lease_until"},
}

// streamedColumns replaces and extends sqliteTables on a schema 4 store. A
// native restore that writes a blob in chunks adds blobs.stream_size and the
// blob_chunks table and sets the schema version; the stock driver opens both
// schemas. A blob with a non-NULL stream_size keeps an empty data column and its
// bytes in blob_chunks, in order, one 1 MiB chunk each but the last.
var streamedColumns = map[string][]string{
	"blobs":       {"hash", "rev", "data", "stream_size"},
	"blob_chunks": {"hash", "ordinal", "data"},
}

// requiredTables exist in every store the current driver has opened. Every
// other mapped table is an additive representation that may be absent.
var requiredTables = []string{"meta", "objects", "records", "versions", "key_history", "blobs", "changesets", "replays", "checkpoints"}

// exclusions documents every SQLite or PostgreSQL object that is intentionally
// not carried as rows, and why. They appear in every receipt.
var exclusions = []Exclusion{
	{Table: "objects.query_order", Reason: "SQLite dense query rank; PostgreSQL derives ordering from record keys by design"},
	{Table: "objects.query_kind_order", Reason: "SQLite dense per-kind query rank; PostgreSQL derives ordering by design"},
	{Table: "versions.query_fields", Reason: "recomputed in the PostgreSQL jsonb projection the stock driver expects"},
	{Table: "active_lease", Reason: "runtime lease ownership; only its epoch is carried so the target lease epoch never regresses"},
	{Table: "meta.schema_version", Reason: "engine schema versions differ; the target is always PostgreSQL schema version 1"},
	{Table: "locks", Reason: "PostgreSQL-only lock placeholder rows; created on demand by the stock driver"},
}

func qi(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func sameNames(table string, cols []colSpec) string {
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = qi(c.name)
	}
	return "SELECT " + strings.Join(names, ", ") + " FROM " + qi(table)
}

func typedPlane(name string, cols []colSpec) plane {
	return plane{name: name, dst: name, cols: cols, srcSQL: sameNames(name, cols), srcTables: []string{name}, optional: true, convert: genericConvert(cols)}
}

var (
	coverageCols = []colSpec{
		{"incarnation", kText, false}, {"branch", kNum, false}, {"format", kNum, false},
		{"built_from", kNum, false}, {"certified_through", kNum, false}, {"state", kText, false},
	}
	recordCols = []colSpec{
		{"key", kBytes, false}, {"ref", kBytes, false}, {"kind", kText, false}, {"revision", kNum, false},
		{"body", kBytes, true}, {"deleted", kBool, false}, {"version_count", kNum, false},
	}
	versionCols = []colSpec{
		{"key", kBytes, false}, {"revision", kNum, false}, {"is_base", kBool, false},
		{"value", kBytes, false}, {"query_fields", kJSON, true},
	}
	receiptCols = []colSpec{
		{"scope", kBytes, false}, {"revision", kNum, false}, {"expires", kTime, false},
		{"value", kBytes, false}, {"finalized", kBool, false}, {"post", kBytes, true},
	}
	sessionCols = []colSpec{
		{"id", kText, false}, {"token_digest", kBytes, false}, {"principal_kind", kText, false},
		{"principal_id", kText, false}, {"expires_at", kTime, false}, {"revoked", kBool, false},
	}
	checkpointCols = []colSpec{{"key", kBytes, false}, {"generation", kNum, false}, {"payload", kBytes, false}}
)

// planes returns every plane in publication order. Parents precede the rows
// that reference them, so foreign keys hold inside the single transaction.
func planes() []plane {
	metaCols := []colSpec{{"store_id", kText, false}, {"incarnation", kText, false}, {"head", kNum, false}, {"history_floor", kNum, false}}
	stateCols := []colSpec{{"key", kBytes, false}, {"revision", kNum, false}, {"value", kBytes, false}}
	blobCols := []colSpec{{"hash", kText, false}, {"revision", kNum, false}, {"value", kBytes, false}}
	changesetCols := []colSpec{{"revision", kNum, false}, {"value", kBytes, false}}
	allocatorCols := []colSpec{{"prefix", kText, false}, {"data", kBytes, false}}
	hierCurrent := []colSpec{
		{"incarnation", kText, false}, {"branch", kNum, false}, {"child_key", kBytes, false}, {"parent_key", kBytes, true},
		{"ref", kBytes, false}, {"kind", kText, false}, {"revision", kNum, false}, {"body", kBytes, true},
	}
	hierHistory := []colSpec{
		{"incarnation", kText, false}, {"branch", kNum, false}, {"child_key", kBytes, false}, {"parent_key", kBytes, true},
		{"start_revision", kNum, false}, {"end_revision", kNum, true},
		{"ref", kBytes, false}, {"kind", kText, false}, {"revision", kNum, false}, {"body", kBytes, true},
	}
	linkSourceCurrent := []colSpec{
		{"incarnation", kText, false}, {"branch", kNum, false}, {"source_key", kBytes, false},
		{"ref", kBytes, false}, {"kind", kText, false}, {"revision", kNum, false}, {"body", kBytes, true},
	}
	linkCurrent := []colSpec{
		{"incarnation", kText, false}, {"branch", kNum, false}, {"source_key", kBytes, false},
		{"link_kind", kBytes, false}, {"target_key", kBytes, false},
	}
	linkSourceHistory := []colSpec{
		{"incarnation", kText, false}, {"branch", kNum, false}, {"source_key", kBytes, false},
		{"start_revision", kNum, false}, {"end_revision", kNum, true},
		{"ref", kBytes, false}, {"kind", kText, false}, {"revision", kNum, false}, {"body", kBytes, true},
	}
	linkHistory := []colSpec{
		{"incarnation", kText, false}, {"branch", kNum, false}, {"source_key", kBytes, false},
		{"start_revision", kNum, false}, {"link_kind", kBytes, false}, {"target_key", kBytes, false},
	}
	epochCols := []colSpec{
		{"incarnation", kText, false}, {"generation", kNum, false}, {"through_revision", kNum, false},
		{"relation_through", kNum, false}, {"ontology_digest", kText, false}, {"definitions_digest", kText, false},
		{"publication_digest", kText, false}, {"catalog", kBytes, false}, {"providers", kBytes, false},
	}
	endpointCols := []colSpec{
		{"incarnation", kText, false}, {"generation", kNum, false}, {"anchor_key", kBytes, false}, {"admission", kBytes, false},
	}
	factCols := []colSpec{
		{"incarnation", kText, false}, {"generation", kNum, false}, {"namespace", kBytes, false}, {"anchor_key", kBytes, false},
		{"start_revision", kNum, false}, {"end_revision", kNum, true}, {"bucket_hash", kBytes, false}, {"bucket", kBytes, false},
		{"source_id", kBytes, false}, {"target_id", kBytes, false},
	}
	readyEpochCols := []colSpec{
		{"incarnation", kText, false}, {"generation", kNum, false}, {"source_id", kText, false},
		{"closure_through", kNum, false}, {"rank_through", kNum, false},
	}
	readyScopeCols := []colSpec{
		{"incarnation", kText, false}, {"generation", kNum, false}, {"scope_key", kBytes, false},
		{"member_count", kNum, false}, {"max_depth", kNum, false},
	}
	readyOrderCols := []colSpec{
		{"incarnation", kText, false}, {"generation", kNum, false}, {"scope_key", kBytes, false},
		{"order_key", kBytes, true}, {"member_id", kBytes, false}, {"member_type", kBytes, false},
		{"default_excluded", kNum, false}, {"dynamic", kNum, false}, {"lease_until", kText, true},
	}
	return []plane{
		{name: "meta", dst: "meta", scalar: true, cols: metaCols, srcTables: []string{"meta"},
			srcSQL:  `SELECT store_id, incarnation, head, history_floor FROM meta WHERE singleton=1`,
			convert: genericConvert(metaCols)},
		{name: "records", dst: "records", cols: recordCols, srcTables: []string{"objects", "records", "versions"},
			srcSQL: `SELECT o.key, o.kind, r.data,
 CASE WHEN r.key IS NULL THEN (SELECT v.data FROM versions AS v WHERE v.key=o.key ORDER BY v.rev DESC LIMIT 1) END,
 (SELECT COUNT(*) FROM versions AS v WHERE v.key=o.key)
 FROM objects AS o LEFT JOIN records AS r ON r.key=o.key`,
			convert: convertRecord},
		{name: "versions", dst: "versions", cols: versionCols, srcTables: []string{"versions"},
			srcSQL: `SELECT key, rev, base, data FROM versions`, convert: convertVersion},
		{name: "states", dst: "states", cols: stateCols, srcTables: []string{"key_history"},
			srcSQL: `SELECT key, rev, data FROM key_history`, convert: genericConvert(stateCols)},
		// A blob is either inline (blobs) or chunked (stream_blobs and its chunks),
		// never both, exactly as the stock PostgreSQL driver publishes them.
		{name: "blobs", dst: "blobs", cols: blobCols, srcTables: []string{"blobs"},
			srcSQL: `SELECT hash, rev, data FROM blobs`, srcSQLStreamed: `SELECT hash, rev, data FROM blobs WHERE stream_size IS NULL`,
			convert: genericConvert(blobCols)},
		{name: "stream_blobs", dst: "stream_blobs", cols: streamBlobCols, srcTables: []string{"blobs"}, streamedOnly: true,
			// typeof and length ride along so the converter can refuse a chunked blob whose
			// data column is not exactly an empty BLOB: its inline bytes would be dropped.
			srcSQL:  `SELECT hash, rev, stream_size, typeof(data), length(data) FROM blobs WHERE stream_size IS NOT NULL`,
			convert: convertStreamBlob},
		{name: "blob_chunks", dst: "blob_chunks", cols: blobChunkCols, srcTables: []string{"blob_chunks"}, streamedOnly: true,
			srcSQL: blobChunksSQL, audit: auditBlobChunks, convert: convertBlobChunk},
		{name: "changesets", dst: "changesets", cols: changesetCols, srcTables: []string{"changesets"},
			srcSQL: `SELECT rev, data FROM changesets`, convert: genericConvert(changesetCols)},
		{name: "receipts", dst: "receipts", cols: receiptCols, srcTables: []string{"replays"},
			srcSQL:  `SELECT scope, created, rev, request_hash, response, changeset, finalized, post, pending FROM replays`,
			convert: convertReceipt},
		{name: "checkpoints", dst: "checkpoints", cols: checkpointCols, srcTables: []string{"checkpoints"},
			srcSQL: `SELECT key, generation, payload FROM checkpoints`, convert: convertCheckpoint},
		{name: "core_sessions", dst: "core_sessions", cols: sessionCols, srcTables: []string{"core_sessions"}, optional: true,
			srcSQL: `SELECT id, token_digest, principal_kind, principal_id, expires_at, revoked FROM core_sessions`, convert: convertSession},
		{name: "allocator_states", dst: "allocator_states", cols: allocatorCols, srcTables: []string{"allocator_states"}, optional: true,
			srcSQL: `SELECT prefix, data FROM allocator_states`, convert: genericConvert(allocatorCols)},
		typedPlane("hierarchy_index_coverage", coverageCols),
		typedPlane("hierarchy_source_current", hierCurrent),
		typedPlane("hierarchy_source_history", hierHistory),
		typedPlane("graph_link_index_coverage", coverageCols),
		typedPlane("graph_link_source_current", linkSourceCurrent),
		typedPlane("graph_link_current", linkCurrent),
		typedPlane("graph_link_source_history", linkSourceHistory),
		typedPlane("graph_link_history", linkHistory),
		typedPlane("edge_property_epochs", epochCols),
		typedPlane("edge_property_endpoints", endpointCols),
		typedPlane("edge_property_facts", factCols),
		// Parents first: an epoch, then its ready header, then the live order rows
		// that reference the scope.
		typedPlane("scope_ready_epochs", readyEpochCols),
		typedPlane("scope_ready_scopes", readyScopeCols),
		typedPlane("scope_ready_live_order", readyOrderCols),
	}
}

func inconsistent(format string, args ...any) error {
	return wrapKind(ErrSourceInconsistent, format, args...)
}

func checkKey(key []byte, what string) error {
	if len(key) == 0 || len(key) > maxKeyBytes {
		return inconsistent("%s identity has %d bytes, outside 1..%d", what, len(key), maxKeyBytes)
	}
	return nil
}

func recordIdentity(ref model.Ref) (string, error) {
	return driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
}

// convertRecord derives the PostgreSQL record row from SQLite's live record
// image, or from the newest version of a deleted record, plus its kind and its
// version count. Deleted records keep a tombstone row, as in PostgreSQL.
func convertRecord(raw []any) (row, error) {
	if len(raw) != 5 {
		return nil, fmt.Errorf("scanned %d columns, want 5", len(raw))
	}
	key, err := rawBytes(raw[0])
	if err != nil {
		return nil, fmt.Errorf("records key: %w", err)
	}
	if err = checkKey(key, "record"); err != nil {
		return nil, err
	}
	kindBytes, err := rawBytes(raw[1])
	if err != nil || !validText(kindBytes) {
		return nil, inconsistent("record %q has an invalid kind", key)
	}
	count, err := rawUint(raw[4])
	if err != nil {
		return nil, fmt.Errorf("version count: %w", err)
	}
	if count == 0 {
		return nil, inconsistent("record %q has no versions", key)
	}
	var (
		ref      model.Ref
		revision model.Revision
		body     []byte
		deleted  bool
	)
	if raw[2] != nil {
		data, err := rawBytes(raw[2])
		if err != nil {
			return nil, fmt.Errorf("record data: %w", err)
		}
		var record driver.Record
		if err = json.Unmarshal(data, &record); err != nil {
			return nil, inconsistent("record %q does not decode: %v", key, err)
		}
		if record.Kind != string(kindBytes) {
			return nil, inconsistent("record %q kind %q differs from its object kind %q", key, record.Kind, kindBytes)
		}
		ref, revision, body = record.Ref, record.Revision, record.Body
	} else {
		data, err := rawBytes(raw[3])
		if err != nil {
			return nil, inconsistent("deleted record %q has no version image", key)
		}
		var version driver.Version
		if err = json.Unmarshal(data, &version); err != nil {
			return nil, inconsistent("version of %q does not decode: %v", key, err)
		}
		if !version.Deleted {
			return nil, inconsistent("record %q has no live row but its newest version is not a tombstone", key)
		}
		ref, revision, deleted = version.Ref, version.Revision, true
	}
	identity, err := recordIdentity(ref)
	if err != nil || identity != string(key) {
		return nil, inconsistent("record %q does not match its reference identity", key)
	}
	n, err := revision.Uint64()
	if err != nil {
		return nil, inconsistent("record %q revision: %v", key, err)
	}
	refJSON, err := json.Marshal(ref)
	if err != nil {
		return nil, err
	}
	bodyCell := nullCell()
	if body != nil && !deleted {
		bodyCell = bytesCell(bytes.Clone(body))
	}
	return row{bytesCell(bytes.Clone(key)), bytesCell(refJSON), textCell(string(kindBytes)), numCell(n), bodyCell, boolCell(deleted), numCell(count)}, nil
}

func decodeLoose(raw []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode(value)
}

// applyForwardPatch returns the full body of a non-base version. A stored
// forward patch is always one root replacement.
func applyForwardPatch(raw []byte) ([]byte, error) {
	var ops []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	}
	if err := decodeLoose(raw, &ops); err != nil {
		return nil, err
	}
	if len(ops) != 1 || ops[0].Op != "replace" || ops[0].Path != "" || !json.Valid(ops[0].Value) {
		return nil, fmt.Errorf("invalid stored forward patch")
	}
	return ops[0].Value, nil
}

// versionBody is the complete body a version establishes; nil for a tombstone.
func versionBody(v driver.Version) ([]byte, error) {
	if v.Deleted {
		return nil, nil
	}
	if v.Base {
		return v.Body, nil
	}
	return applyForwardPatch(v.Patch)
}

// queryFields is the compact historical-query projection the stock PostgreSQL
// driver stores in versions.query_fields. Base64 keeps arbitrary accepted
// strings out of jsonb. It mirrors the driver's own derivation exactly; the
// integration test compares it with rows the stock driver wrote itself.
func queryFields(raw []byte) ([]byte, error) {
	var version driver.Version
	if err := decodeLoose(raw, &version); err != nil {
		return nil, err
	}
	encoded := func(value string) string { return base64.StdEncoding.EncodeToString([]byte(value)) }
	fields := map[string]any{"deleted": version.Deleted, "id": encoded(version.Ref.ID), "key": encoded(version.Ref.Key)}
	if !version.Deleted {
		body, err := versionBody(version)
		if err != nil {
			return nil, err
		}
		var object map[string]json.RawMessage
		if err := decodeLoose(body, &object); err != nil {
			fields["body_error"] = true
		} else {
			for _, name := range []string{"type", "project", "status"} {
				if field, exists := object[name]; exists {
					var value string
					// A present JSON null selects the empty string, as in the driver.
					if err := decodeLoose(field, &value); err == nil {
						fields[name] = encoded(value)
					}
				}
			}
		}
	}
	return json.Marshal(fields)
}

func convertVersion(raw []any) (row, error) {
	if len(raw) != 4 {
		return nil, fmt.Errorf("scanned %d columns, want 4", len(raw))
	}
	key, err := rawBytes(raw[0])
	if err != nil {
		return nil, fmt.Errorf("versions key: %w", err)
	}
	if err = checkKey(key, "version"); err != nil {
		return nil, err
	}
	rev, err := rawUint(raw[1])
	if err != nil {
		return nil, fmt.Errorf("versions rev: %w", err)
	}
	base, err := rawBool(raw[2])
	if err != nil {
		return nil, fmt.Errorf("versions base: %w", err)
	}
	data, err := rawBytes(raw[3])
	if err != nil {
		return nil, fmt.Errorf("versions data: %w", err)
	}
	var version driver.Version
	if err = json.Unmarshal(data, &version); err != nil {
		return nil, inconsistent("version %q@%d does not decode: %v", key, rev, err)
	}
	if n, err := version.Revision.Uint64(); err != nil || n != rev || version.Base != base {
		return nil, inconsistent("version %q@%d disagrees with its row", key, rev)
	}
	fields, err := queryFields(data)
	if err != nil {
		return nil, inconsistent("version %q@%d has no query projection: %v", key, rev, err)
	}
	norm, err := normalizeJSON(fields)
	if err != nil {
		return nil, err
	}
	return row{bytesCell(bytes.Clone(key)), numCell(rev), boolCell(base), bytesCell(bytes.Clone(data)), cell{b: norm}}, nil
}

// receiptValue and receiptResponse are the two on-disk receipt shapes. They are
// the same shapes the two drivers use; the PostgreSQL value is one JSON object
// holding the commit, the optional changeset and the pending flag.
type receiptValue struct {
	AttemptID       string `json:",omitempty"`
	RequestHash     string
	Commit          model.Commit
	Changeset       *model.Changeset `json:",omitempty"`
	ResponsePending bool
}

type receiptResponse struct {
	Commit    model.Commit
	AttemptID string
}

// UnmarshalJSON reads SQLite's flat commit JSON, which carries a private
// attempt identity beside the public commit fields.
func (r *receiptResponse) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	var attemptID string
	if raw, ok := fields["attemptID"]; ok {
		if err := json.Unmarshal(raw, &attemptID); err != nil {
			return err
		}
		delete(fields, "attemptID")
	}
	public, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	var commit model.Commit
	if err := json.Unmarshal(public, &commit); err != nil {
		return err
	}
	*r = receiptResponse{Commit: commit, AttemptID: attemptID}
	return nil
}

// convertReceipt maps a SQLite replay row to a PostgreSQL receipt. A pending
// response stays unfinalized with no post outcome. A non-pending response is
// final from its first write; one finalized later keeps its stored post bytes.
// Expiry is the creation time plus the idempotency window, at the microsecond
// resolution PostgreSQL stores.
func convertReceipt(raw []any) (row, error) {
	if len(raw) != 9 {
		return nil, fmt.Errorf("scanned %d columns, want 9", len(raw))
	}
	scope, err := rawBytes(raw[0])
	if err != nil {
		return nil, fmt.Errorf("replays scope: %w", err)
	}
	if err = checkKey(scope, "receipt scope"); err != nil {
		return nil, err
	}
	created, ok := raw[1].(int64)
	if !ok {
		return nil, fmt.Errorf("replays created is %T, want an integer", raw[1])
	}
	rev, err := rawUint(raw[2])
	if err != nil {
		return nil, fmt.Errorf("replays rev: %w", err)
	}
	requestHash, err := rawBytes(raw[3])
	if err != nil {
		return nil, fmt.Errorf("replays request_hash: %w", err)
	}
	response, err := rawBytes(raw[4])
	if err != nil {
		return nil, fmt.Errorf("replays response: %w", err)
	}
	finalized, err := rawBool(raw[6])
	if err != nil {
		return nil, fmt.Errorf("replays finalized: %w", err)
	}
	pending, err := rawBool(raw[8])
	if err != nil {
		return nil, fmt.Errorf("replays pending: %w", err)
	}
	if pending && (finalized || raw[7] != nil) {
		return nil, inconsistent("receipt %q is pending but also finalized", scope)
	}
	var decoded receiptResponse
	if err = json.Unmarshal(response, &decoded); err != nil {
		return nil, inconsistent("receipt %q response does not decode: %v", scope, err)
	}
	if n, err := decoded.Commit.Revision.Uint64(); err != nil || n != rev {
		return nil, inconsistent("receipt %q revision disagrees with its response", scope)
	}
	value := receiptValue{AttemptID: decoded.AttemptID, RequestHash: string(requestHash), Commit: decoded.Commit, ResponsePending: pending}
	if raw[5] != nil {
		entry, err := rawBytes(raw[5])
		if err != nil {
			return nil, fmt.Errorf("replays changeset: %w", err)
		}
		if len(entry) > 0 {
			var changeset model.Changeset
			if err = json.Unmarshal(entry, &changeset); err != nil {
				return nil, inconsistent("receipt %q changeset does not decode: %v", scope, err)
			}
			if changeset.Kind != "" {
				value.Changeset = &changeset
			}
		}
	}
	valueJSON, err := json.Marshal(value)
	if err != nil {
		return nil, inconsistent("receipt %q does not encode: %v", scope, err)
	}
	post := nullCell()
	if raw[7] != nil {
		b, err := rawBytes(raw[7])
		if err != nil {
			return nil, fmt.Errorf("replays post: %w", err)
		}
		post = bytesCell(bytes.Clone(b))
	}
	window := int64(driver.IdempotencyWindow)
	if created < 0 || created > math.MaxInt64-window {
		return nil, inconsistent("receipt %q creation time %d overflows its expiry window", scope, created)
	}
	expiresMicros := (created + window) / 1000
	return row{bytesCell(bytes.Clone(scope)), numCell(rev), timeMicroCell(expiresMicros), bytesCell(valueJSON), boolCell(!pending), post}, nil
}

func convertCheckpoint(raw []any) (row, error) {
	if len(raw) != 3 {
		return nil, fmt.Errorf("scanned %d columns, want 3", len(raw))
	}
	key, err := rawBytes(raw[0])
	if err != nil {
		return nil, fmt.Errorf("checkpoints key: %w", err)
	}
	if err = checkKey(key, "checkpoint"); err != nil {
		return nil, err
	}
	if err = driver.ValidateCheckpointKey(string(key)); err != nil {
		return nil, inconsistent("checkpoint key %q is not canonical", key)
	}
	generation, err := rawUint(raw[1])
	if err != nil || generation == 0 {
		return nil, inconsistent("checkpoint %q has generation %v", key, raw[1])
	}
	// PostgreSQL stores a checkpoint payload as a mandatory bytea; its own
	// driver turns an absent payload into an empty one.
	if raw[2] == nil {
		raw[2] = []byte{}
	}
	return genericConvert(checkpointCols)(raw)
}

func convertSession(raw []any) (row, error) {
	if len(raw) != 6 {
		return nil, fmt.Errorf("scanned %d columns, want 6", len(raw))
	}
	nanos, ok := raw[4].(int64)
	if !ok {
		return nil, fmt.Errorf("core_sessions expires_at is %T, want an integer", raw[4])
	}
	if digest, err := rawBytes(raw[1]); err != nil || len(digest) != 32 {
		return nil, inconsistent("core session %v has a token digest that is not 32 bytes", raw[0])
	}
	raw[4] = nanos / 1000
	return genericConvert(sessionCols)(raw)
}
