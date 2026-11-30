// Package restore owns Plug's engine-neutral dump and empty-store restore
// seam. It intentionally uses only the storage driver contract: no SQL or
// driver-specific handle crosses this package.
package restore

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const (
	defaultPageSize      = 1 << 20
	maxPageSize          = 64 << 20
	maxDumpBytes         = dumpformat.MaxArchiveBytes
	maxRestorePages      = 4096
	archiveSessionLimit  = 8
	archiveSessionTTL    = 15 * time.Minute
	archiveSweepInterval = time.Minute
)

// Presence is deliberately transport-neutral. Authentication and the full
// D32 proof are owned by the host's trusted admin policy. The restore manager
// never treats a client-shaped proof as sufficient on its own: a host must
// inject a verifier that binds the proof to the operation and sensitive
// archive digest.
type Presence map[string]any

// PresenceVerifier is the host-owned D32 admission seam. Implementations must
// verify an issued challenge/session and bind it to method and digest. A nil
// verifier is a fail-closed configuration: dump and restore are refused.
type PresenceVerifier interface {
	Verify(context.Context, string, string, Presence) error
}

// PresenceVerifierFunc adapts a function to PresenceVerifier. It is useful for
// a host's injected verifier and for focused conformance fixtures; production
// callers must provide a verifier backed by their trusted presence/session
// authority.
type PresenceVerifierFunc func(context.Context, string, string, Presence) error

func (f PresenceVerifierFunc) Verify(ctx context.Context, method, digest string, presence Presence) error {
	if f == nil {
		return fmt.Errorf("trusted human presence verifier is unavailable")
	}
	return f(ctx, method, digest, presence)
}

func validatePresence(p Presence) error {
	mode, _ := p["mode"].(string)
	challenge, _ := p["challenge"].(string)
	proof, _ := p["proof"].(string)
	if mode != "presence_check" && mode != "interactive_session" {
		return fmt.Errorf("human presence mode is required")
	}
	if strings.TrimSpace(challenge) == "" || strings.TrimSpace(proof) == "" || len(challenge) > 4096 || len(proof) > 4096 {
		return fmt.Errorf("human presence challenge and proof are required")
	}
	if mode == "interactive_session" {
		session, _ := p["sessionId"].(string)
		if strings.TrimSpace(session) == "" || len(session) > 4096 {
			return fmt.Errorf("interactive presence session is required")
		}
	}
	return nil
}

func presenceError(err error) error {
	hint := "trusted human presence verifier is unavailable"
	if err != nil {
		hint = err.Error()
	}
	return &model.Error{Data: model.ErrorData{Code: "human_presence_required", Hint: hint}}
}

// ImportHook is the optional trusted host bridge for validated offline
// converter archives. The manager owns the authenticated paged session and
// supplies the complete archive only after its checksum, manifest and caller
// checks have succeeded. Native archives never use this hook. The explicit
// history policy is passed separately from write metadata so it cannot be
// confused with an ordinary graph write field.
type ImportHook func(context.Context, string, model.PrincipalRef, []byte, *dumpformat.Archive, driver.RestoreHistoryMode, string, string, model.WriteMeta, Presence) (RestoreStatus, error)

type nativeRecord struct {
	Ref      model.Ref       `json:"ref"`
	Kind     string          `json:"kind"`
	Revision model.Revision  `json:"revision"`
	Body     json.RawMessage `json:"body"`
}

// nativeReverseEvidence is the durable converter evidence retained in the
// restore/archive record. Native dumps copy only blobs named by this ledger,
// which keeps ordinary native backups compact while preserving the exact
// content-addressed source envelope needed by reverse conversion.
type nativeReverseEvidence struct {
	ArchiveSHA256           string                              `json:"archive_sha256"`
	DerivedSHA256           string                              `json:"derived_sha256"`
	Profile                 string                              `json:"profile"`
	Members                 map[string]dumpformat.File          `json:"members"`
	NativeCaptureFiles      map[string]dumpformat.File          `json:"native_capture_files,omitempty"`
	NativeDecodedLimitBytes uint64                              `json:"native_decoded_limit_bytes,omitempty"`
	SourceStore             string                              `json:"source_store"`
	NativeIncarnation       string                              `json:"native_incarnation,omitempty"`
	HistoryBinding          *dumpformat.HistoryBindingEvidence  `json:"history_binding,omitempty"`
	ReverseOriginLoss       *dumpformat.NativeReverseOriginLoss `json:"reverse_origin_loss,omitempty"`
}

func archiveDigest(paths []string, members map[string][]byte) string {
	h := sha256.New()
	for _, path := range paths {
		if path == "manifest.json" {
			continue
		}
		_, _ = io.WriteString(h, path)
		_, _ = h.Write(members[path])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func memberDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ArchiveTooLargeError reports an encoded size or the measured staged bytes
// that already exceeded the archive limit.
type ArchiveTooLargeError struct {
	ArchiveBytes int64
	LimitBytes   int64
}

func (e *ArchiveTooLargeError) Code() string { return "archive_too_large" }

func (e *ArchiveTooLargeError) Error() string {
	return fmt.Sprintf("%s: native archive is %d bytes, limit %d", e.Code(), e.ArchiveBytes, e.LimitBytes)
}

// Dump captures one immutable reader snapshot and returns a deterministic
// plug-dump/1 tar. A caller may page the returned bytes at the RPC boundary.
func Dump(ctx context.Context, store driver.Store, history string) ([]byte, dumpformat.Manifest, error) {
	return dump(ctx, store, history, true)
}

// DumpReverseHead captures the current records, allocator state, and retained
// source evidence for an offline reverse trial. Native head restore publishes
// those records and discards source version history, so this export uses an
// empty versions member.
func DumpReverseHead(ctx context.Context, store driver.Store) ([]byte, dumpformat.Manifest, error) {
	return dump(ctx, store, "head", false)
}

func dump(ctx context.Context, store driver.Store, history string, includeVersions bool) ([]byte, dumpformat.Manifest, error) {
	if err := ctx.Err(); err != nil {
		return nil, dumpformat.Manifest{}, err
	}
	if history == "" {
		history = "full"
	}
	if history != "full" && history != "head" {
		return nil, dumpformat.Manifest{}, fmt.Errorf("history must be full or head")
	}
	source, err := openNativeDumpSource(ctx, store)
	if err != nil {
		return nil, dumpformat.Manifest{}, err
	}
	defer source.reader.Close()
	return dumpFromSource(ctx, store, source, history, includeVersions)
}

func dumpFromSource(ctx context.Context, store driver.Store, source nativeDumpSource, history string, includeVersions bool) ([]byte, dumpformat.Manifest, error) {
	meta, reader, allocatorData := source.meta, source.reader, source.allocatorData
	materialBytes := int64(len(allocatorData))
	admit := func(n int64) error {
		materialBytes += n
		if materialBytes > maxDumpBytes {
			return &ArchiveTooLargeError{ArchiveBytes: materialBytes, LimitBytes: maxDumpBytes}
		}
		return nil
	}

	var records []nativeRecord
	err := visitNativeHead(ctx, reader, maxDumpBytes*4/3+(1<<20), func(record driver.Record) error {
		if !json.Valid(record.Body) {
			return fmt.Errorf("record %v has invalid JSON body", record.Ref)
		}
		ref := record.Ref
		if ref.IsID() && ref.Branch.IsZero() {
			ref.Branch = model.Natural64(0)
		}
		if err := admit(int64(len(record.Body))); err != nil {
			return err
		}
		records = append(records, nativeRecord{Ref: ref, Kind: record.Kind, Revision: record.Revision, Body: record.Body})
		return nil
	})
	if err != nil {
		var limit *driver.ReverseJSONLimitError
		if errors.As(err, &limit) && limit.Resource == "storage_row_bytes" {
			err = &ArchiveTooLargeError{ArchiveBytes: int64(limit.Measured), LimitBytes: maxDumpBytes}
		}
		return nil, dumpformat.Manifest{}, err
	}
	sort.Slice(records, func(i, j int) bool { return nativeRecordKey(records[i]) < nativeRecordKey(records[j]) })
	// A marked store's records are replayed byte for byte with their retained
	// history, so only an unmarked store's records are bound to this dump: its
	// import evidence and, for a source snapshot, its import time.
	epoch, err := scopemigration.IdentityEpoch(ctx, store, reader)
	if err != nil {
		return nil, dumpformat.Manifest{}, err
	}
	var importTime string
	if epoch == nil {
		var historyBinding *dumpformat.HistoryBindingEvidence
		historyBinding, importTime, err = nativeDumpImportEvidence(ctx, reader, records, source.workflowCheckpoint != nil)
		if err != nil {
			return nil, dumpformat.Manifest{}, err
		}
		for i := range records {
			bindNativeDumpRecord(&records[i], meta, historyBinding, importTime)
		}
	}

	// A converter restore retains its source envelope and referenced members as
	// content-addressed blobs. Carry those exact blobs into a native backup so
	// a later native restore can satisfy the same authenticated reverse path.
	// Missing blobs are deliberately omitted for compatibility with older
	// native-only backups. Their restore remains valid, and reverse retains its
	// typed invalid_source_evidence refusal instead of inventing provenance.
	reverseBlobs, err := nativeReverseEvidenceBlobs(ctx, reader, records, importTime != "", admit)
	if err != nil {
		return nil, dumpformat.Manifest{}, err
	}

	var versions []driver.Version
	var changesets []model.Changeset
	if includeVersions || epoch != nil {
		versions, changesets, err = nativeDumpHistory(ctx, reader, meta, history, records, history == "head" && epoch == nil, admit)
		if err != nil {
			return nil, dumpformat.Manifest{}, err
		}
	}

	members := map[string][]byte{}
	if err := appendNodeIdentity(ctx, store, reader, epoch, records, members, history == "full", versions, changesets); err != nil {
		return nil, dumpformat.Manifest{}, err
	}
	if epoch != nil && includeVersions {
		var retained []byte
		versions, changesets, retained, err = dumpMarkedHistory(ctx, store, meta, history, epoch.Revision, records, versions, changesets)
		if err != nil {
			return nil, dumpformat.Manifest{}, err
		}
		members[dumpformat.NativeMarkedHistoryMember] = retained
	} else if !includeVersions {
		versions, changesets = nil, nil
	} else if history == "head" {
		versions, err = latestNativeVersions(versions)
		if err != nil {
			return nil, dumpformat.Manifest{}, err
		}
		changesets = nil
	}
	sort.Slice(versions, func(i, j int) bool { return nativeVersionKey(versions[i]) < nativeVersionKey(versions[j]) })

	// Recheck the encoded member sizes. In particular, retained versions encode
	// byte slices as base64, and rebinding can expand a current record.
	encodedBytes := int64(len(allocatorData))
	for _, blob := range reverseBlobs {
		encodedBytes += int64(len(blob))
	}
	for _, member := range members {
		encodedBytes += int64(len(member))
	}
	encodeBounded := func(w io.Writer, value any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		encodedBytes += int64(len(raw) + 1)
		if encodedBytes > maxDumpBytes {
			return &ArchiveTooLargeError{ArchiveBytes: encodedBytes, LimitBytes: maxDumpBytes}
		}
		_, err = w.Write(append(raw, '\n'))
		return err
	}
	var recordData, versionData, changesetData bytes.Buffer
	for _, record := range records {
		if err := encodeBounded(&recordData, record); err != nil {
			return nil, dumpformat.Manifest{}, err
		}
	}
	for _, version := range versions {
		if err := encodeBounded(&versionData, version); err != nil {
			return nil, dumpformat.Manifest{}, err
		}
	}
	for _, changeset := range changesets {
		if err := encodeBounded(&changesetData, changeset); err != nil {
			return nil, dumpformat.Manifest{}, err
		}
	}
	configData := []byte("{\"source\":\"plug\",\"history\":\"" + history + "\"}\n")
	members["config/sources.json"] = configData
	members["records/native.ndjson"] = recordData.Bytes()
	members["versions.ndjson"] = versionData.Bytes()
	members["changesets.ndjson"] = changesetData.Bytes()
	members[dumpformat.NativeAllocatorMember] = allocatorData
	// A marked archive carries its checkpoint inside its cutover history member.
	if source.workflowCheckpoint != nil && (epoch == nil || !includeVersions) {
		checkpointData, checkpointErr := dumpformat.EncodeNativeWorkflowCheckpoint(*source.workflowCheckpoint)
		if checkpointErr != nil {
			return nil, dumpformat.Manifest{}, checkpointErr
		}
		members[dumpformat.NativeWorkflowCheckpointMember] = checkpointData
	}
	for digest, data := range reverseBlobs {
		members["blobs/"+digest] = data
	}
	paths := make([]string, 0, len(members)+1)
	for path := range members {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	paths = append([]string{"manifest.json"}, paths...)
	files := make(map[string]dumpformat.File, len(members))
	for path, data := range members {
		files[path] = dumpformat.File{SHA256: memberDigest(data), Size: int64(len(data))}
	}
	manifest := nativeDumpManifest(source, history, archiveDigest(paths, members), files, len(records), len(versions), len(changesets))
	manifestData, err := json.Marshal(manifest)
	if err != nil {
		return nil, dumpformat.Manifest{}, err
	}
	manifestData = append(manifestData, '\n')
	members["manifest.json"] = manifestData
	data, err := writeTar(paths, members)
	if err != nil {
		return nil, dumpformat.Manifest{}, err
	}
	return data, manifest, nil
}

func bindNativeDumpRecord(record *nativeRecord, meta driver.Meta, historyBinding *dumpformat.HistoryBindingEvidence, importTime string) {
	if historyBinding != nil && record.Ref.ID == "restore/archive" {
		var evidence nativeReverseEvidence
		if json.Unmarshal(record.Body, &evidence) == nil && hasConverterReverseEvidence(evidence) {
			evidence.HistoryBinding = historyBinding
			evidence.NativeIncarnation = meta.Incarnation
			if body, err := json.Marshal(evidence); err == nil {
				record.Body = body
			}
		}
	}
	// Bind the carried source-plane commit marker to the pinned incarnation.
	// Native publication rebinds it again to the newly restored incarnation.
	if record.Ref.ID != driver.SourcePlaneCommitRecordID || record.Kind != "instance_config" {
		return
	}
	var binding driver.SourcePlaneCommitBindingV1
	if json.Unmarshal(record.Body, &binding) != nil || binding.StoreID != meta.StoreID {
		return
	}
	binding.Incarnation = string(meta.Incarnation)
	if importTime != "" {
		binding.NativeImportTime = importTime
	}
	for i := range binding.Providers {
		binding.Providers[i].Origin.Incarnation = string(meta.Incarnation)
	}
	if body, err := json.Marshal(binding); err == nil {
		record.Body = body
	}
}

func nativeDumpManifest(source nativeDumpSource, history, digest string, files map[string]dumpformat.File, records, versions, changesets int) dumpformat.Manifest {
	meta := source.meta
	return dumpformat.Manifest{
		Format: dumpformat.Format, Schema: 1, Reference: "plug-native", StoreID: string(meta.StoreID),
		Machine: "plug", Scope: "plug-native-store", History: history,
		Projects: []dumpformat.Project{}, Kinds: []dumpformat.Kind{}, Sources: []dumpformat.Disposition{},
		Files: files, Warnings: []string{}, Verification: map[string]string{},
		NativeStoreID: string(meta.StoreID), NativeIncarnation: meta.Incarnation,
		NativeHead: meta.Head.String(), NativeDigest: digest,
		NativeAllocatorProfile: source.allocatorProfile, NativeAllocatorDigest: memberDigest(source.allocatorData),
		RecordCount: records, VersionCount: versions, ChangesetCount: changesets,
	}
}

type nativeDumpSource struct {
	meta               driver.Meta
	reader             driver.Reader
	allocatorProfile   string
	allocatorData      []byte
	workflowCheckpoint *driver.Checkpoint
}

func openNativeDumpSource(ctx context.Context, store driver.Store) (result nativeDumpSource, err error) {
	meta, err := store.Meta(ctx)
	if err != nil {
		return nativeDumpSource{}, err
	}
	// Bind the record image, allocator inventory, and workflow checkpoint to the
	// same head advertised by the manifest. A writer may advance the store after
	// Meta returns.
	view := driver.View{Incarnation: meta.Incarnation, At: &meta.Head}
	var reader driver.Reader
	var workflowCheckpoint *driver.Checkpoint
	if snapshots, ok := store.(driver.SourcePlaneSnapshotStore); ok {
		pinned, snapshotErr := snapshots.ReadSourcePlaneSnapshot(ctx, view, []string{driver.SourcePlaneWorkflowNamespaceV1})
		if snapshotErr != nil {
			return nativeDumpSource{}, snapshotErr
		}
		reader = pinned
		checkpoint, checkpointErr := pinned.SourcePlaneCheckpoint(driver.SourcePlaneWorkflowNamespaceV1)
		if checkpointErr != nil && !errors.Is(checkpointErr, driver.ErrUnsupported) {
			_ = reader.Close()
			return nativeDumpSource{}, checkpointErr
		}
		if checkpointErr == nil && (checkpoint.Generation != 0 || len(checkpoint.Payload) != 0) {
			workflowCheckpoint = &checkpoint
		}
	} else {
		var readErr error
		reader, readErr = store.Read(ctx, view)
		if readErr != nil {
			return nativeDumpSource{}, readErr
		}
	}
	defer func() {
		if err != nil {
			_ = reader.Close()
		}
	}()

	snapshotReader, ok := reader.(driver.AllocatorSnapshotReader)
	if !ok {
		return nativeDumpSource{}, fmt.Errorf("%w: native snapshot requires revision-bound allocator inventory", driver.ErrUnsupported)
	}
	bound := reader.Snapshot()
	if bound.At == nil || bound.At.String() != meta.Head.String() || bound.Incarnation != meta.Incarnation {
		return nativeDumpSource{}, driver.NewNativeAllocatorSnapshotError(driver.NativeAllocatorSourceMismatch, fmt.Errorf("reader is not bound to the captured native view"))
	}
	allocatorSnapshot, err := snapshotReader.AllocatorSnapshot(ctx)
	if err != nil {
		return nativeDumpSource{}, err
	}
	if err := allocatorSnapshot.Validate(); err != nil {
		return nativeDumpSource{}, err
	}
	if allocatorSnapshot.StoreID != meta.StoreID || allocatorSnapshot.Incarnation != meta.Incarnation || allocatorSnapshot.At.String() != meta.Head.String() {
		return nativeDumpSource{}, driver.NewNativeAllocatorSnapshotError(driver.NativeAllocatorSourceMismatch, fmt.Errorf("allocator snapshot is not bound to the pinned store view"))
	}
	allocatorData, err := driver.EncodeAllocatorSnapshot(allocatorSnapshot)
	if err != nil {
		return nativeDumpSource{}, err
	}

	return nativeDumpSource{meta: meta, reader: reader, allocatorProfile: allocatorSnapshot.Version, allocatorData: allocatorData, workflowCheckpoint: workflowCheckpoint}, nil
}

func nativeDumpHistory(ctx context.Context, reader driver.Reader, meta driver.Meta, history string, records []nativeRecord, latestOnly bool, admit func(int64) error) ([]driver.Version, []model.Changeset, error) {
	refs := make(map[string]model.Ref, len(records))
	for _, record := range records {
		key, e := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &record.Ref})
		if e != nil {
			return nil, nil, e
		}
		refs[key] = record.Ref
	}
	var changesets []model.Changeset
	var changesCursor *driver.Cursor
	if !meta.HistoryFloor.IsZero() {
		// A restored lifetime starts at its floor. Do not ask the driver for
		// history that the restore explicitly discarded. Full-history dumps
		// cannot truthfully represent that discarded prefix.
		if history == "full" {
			return nil, nil, driver.ErrTruncated{Floor: meta.HistoryFloor}
		}
		changesCursor = &driver.Cursor{Incarnation: meta.Incarnation, Revision: meta.HistoryFloor, Method: "changesets"}
	}
	for {
		// The cursor seeks directly by revision. Admit one changeset before
		// fetching the next, since each entry may describe a large batch.
		entries, e := reader.Changesets(ctx, changesCursor, 1)
		if e != nil {
			return nil, nil, e
		}
		if len(entries) == 0 {
			break
		}
		if !latestOnly {
			for _, entry := range entries {
				raw, err := json.Marshal(entry)
				if err != nil {
					return nil, nil, err
				}
				if err := admit(int64(len(raw) + 1)); err != nil {
					return nil, nil, err
				}
			}
			changesets = append(changesets, entries...)
		}
		for _, entry := range entries {
			for _, change := range entry.Changes {
				key, ce := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &change.Ref})
				if ce == nil {
					refs[key] = change.Ref
				}
			}
		}
		last := entries[len(entries)-1].Revision
		changesCursor = &driver.Cursor{Incarnation: meta.Incarnation, Revision: last, Method: "changesets"}
	}

	var versions []driver.Version
	refKeys := make([]string, 0, len(refs))
	for key := range refs {
		refKeys = append(refKeys, key)
	}
	sort.Strings(refKeys)
	for _, key := range refKeys {
		appendVersion := func(version driver.Version) error {
			if err := admit(int64(len(version.Body) + len(version.Patch))); err != nil {
				return err
			}
			versions = append(versions, version)
			return nil
		}
		if scanner, ok := reader.(driver.NativeVersionScanner); ok {
			if err := scanner.VisitNativeVersions(ctx, refs[key], latestOnly, maxDumpBytes, appendVersion); err != nil {
				var limit *driver.ReverseJSONLimitError
				if errors.As(err, &limit) && limit.Resource == "storage_row_bytes" {
					return nil, nil, &ArchiveTooLargeError{ArchiveBytes: int64(limit.Measured), LimitBytes: maxDumpBytes}
				}
				return nil, nil, err
			}
			continue
		}
		var versionCursor *driver.Cursor
		var latest *driver.Version
		for {
			page, e := reader.Versions(ctx, refs[key], driver.PageReq{Limit: 1, Cursor: versionCursor})
			if e != nil {
				return nil, nil, e
			}
			for _, version := range page.Items {
				if latestOnly {
					latest = &version
					continue
				}
				if err := appendVersion(version); err != nil {
					return nil, nil, err
				}
			}
			if page.NextCursor == nil {
				break
			}
			versionCursor = page.NextCursor
		}
		if latest != nil {
			if err := appendVersion(*latest); err != nil {
				return nil, nil, err
			}
		}
	}
	return versions, changesets, nil
}

// Apply the head-only projection after validating all retained identity edits.
func latestNativeVersions(versions []driver.Version) ([]driver.Version, error) {
	latest := map[string]driver.Version{}
	for _, v := range versions {
		key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &v.Ref})
		if err != nil {
			return nil, err
		}
		latest[key] = v
	}
	versions = versions[:0]
	for _, v := range latest {
		versions = append(versions, v)
	}
	return versions, nil
}

func nativeReverseEvidenceBlobs(ctx context.Context, reader driver.Reader, records []nativeRecord, sourceSnapshot bool, admit func(int64) error) (map[string][]byte, error) {
	digests, joined := nativeReverseEvidenceDigests(records, sourceSnapshot)
	if sourceSnapshot && len(digests) == 0 {
		return nil, fmt.Errorf("native source snapshot lacks its original archive evidence")
	}
	paths := make([]string, 0, len(digests))
	for digest := range digests {
		paths = append(paths, digest)
	}
	sort.Strings(paths)
	result := make(map[string][]byte, len(paths))
	streams, streaming := reader.(driver.BlobStreamReader)
	if streaming {
		available := paths[:0]
		// Admit the aggregate on the pinned snapshot before reading any evidence body.
		for _, digest := range paths {
			r, size, err := streams.OpenBlob(ctx, driver.Hash(digest))
			if err != nil {
				if sourceSnapshot || joined {
					return nil, err
				}
				continue
			}
			if err := r.Close(); err != nil {
				return nil, err
			}
			if size < 0 {
				return nil, fmt.Errorf("native evidence blob has negative size")
			}
			if err := admit(size); err != nil {
				return nil, err
			}
			available = append(available, digest)
		}
		paths = available
	}
	for _, digest := range paths {
		data, err := reader.Blob(ctx, driver.Hash(digest))
		if err != nil || memberDigest(data) != digest {
			if sourceSnapshot || joined {
				return nil, fmt.Errorf("source evidence blob %s is unavailable or changed", digest)
			}
			continue
		}
		if !streaming {
			if err := admit(int64(len(data))); err != nil {
				return nil, err
			}
		}
		result[digest] = data
	}
	return result, nil
}

func nativeReverseEvidenceDigests(records []nativeRecord, sourceSnapshot bool) (map[string]bool, bool) {
	digests := map[string]bool{}
	joined := false
	for _, record := range records {
		if record.Ref.ID != "restore/archive" {
			continue
		}
		var evidence nativeReverseEvidence
		if json.Unmarshal(record.Body, &evidence) != nil {
			continue
		}
		if !sourceSnapshot && !hasConverterReverseEvidence(evidence) {
			continue
		}
		if len(evidence.NativeCaptureFiles) != 0 && strings.HasPrefix(evidence.SourceStore, "merge-") {
			joined = true
		}
		if isDigest(evidence.ArchiveSHA256) {
			digests[evidence.ArchiveSHA256] = true
		}
		for _, file := range evidence.Members {
			if isDigest(file.SHA256) {
				digests[file.SHA256] = true
			}
		}
		for _, file := range evidence.NativeCaptureFiles {
			if isDigest(file.SHA256) {
				digests[file.SHA256] = true
			}
		}
	}
	return digests, joined
}

func hasConverterReverseEvidence(evidence nativeReverseEvidence) bool {
	// Native capture-set evidence belongs to the native history recovery
	// contract. A joined source-plane import is the one native form that also
	// has a converter reverse path. Its aggregate store is the authenticated
	// merge namespace. Keep single-source native backups on the P23 refusal
	// boundary, and retain only the joined capture ledger for that reverse path.
	if len(evidence.NativeCaptureFiles) != 0 {
		return strings.HasPrefix(evidence.SourceStore, "merge-")
	}
	if strings.HasPrefix(evidence.SourceStore, "native/") {
		return false
	}
	for path := range evidence.Members {
		if strings.HasPrefix(path, "records/") && path != "records/native.ndjson" {
			return true
		}
	}
	return false
}

func nativeDumpImportEvidence(ctx context.Context, reader driver.Reader, records []nativeRecord, checkpointPresent bool) (*dumpformat.HistoryBindingEvidence, string, error) {
	var importBody, commitBody []byte
	for _, row := range records {
		switch row.Ref.ID {
		case reverseImportBindingID:
			importBody = row.Body
		case driver.SourcePlaneCommitRecordID:
			commitBody = row.Body
		}
	}
	var binding struct {
		Profile     driver.RestoreImportProfile `json:"profile"`
		RequestHash string                      `json:"request_hash"`
	}
	if importBody == nil || json.Unmarshal(importBody, &binding) != nil {
		return nil, "", nil
	}
	p := binding.Profile
	snapshot := checkpointPresent && p.SourcePlanes != nil && p.HistoryMode == driver.RestoreHistoryModeSnapshot
	if p.HistoryDigest == "" && !snapshot {
		return nil, "", nil
	}
	request, err := p.RequestHash()
	if err != nil || request != binding.RequestHash {
		if snapshot {
			return nil, "", fmt.Errorf("invalid snapshot import request binding")
		}
		return nil, "", nil
	}
	principal, err := driver.PrincipalKey(p.Admission.Actor)
	if err != nil {
		return nil, "", err
	}
	if snapshot {
		importTime, err := snapshotImportTime(ctx, reader, p, principal, request, commitBody)
		return nil, importTime, err
	}
	receipt, err := driver.ReadNativeReverseReceipt(ctx, reader, principal, p.AgentLabel(), p.Method, p.IdempotencyKey, nil)
	if err != nil || receipt == nil || receipt.RequestHash != request || receipt.ResponsePending || receipt.Changeset.Kind != model.ChangesetRestore || receipt.Changeset.Revision != receipt.Commit.Revision {
		return nil, "", nil
	}
	return &dumpformat.HistoryBindingEvidence{RequestHash: request, Revision: string(receipt.Commit.Revision), Incarnation: receipt.Changeset.Incarnation}, "", nil
}

func snapshotImportTime(ctx context.Context, reader driver.Reader, profile driver.RestoreImportProfile, principal, request string, commitBody []byte) (string, error) {
	var commit driver.SourcePlaneCommitBindingV1
	if json.Unmarshal(commitBody, &commit) != nil || commit.RequestHash != request || commit.StoreID != profile.SourceStoreID || commit.Incarnation != reader.Snapshot().Incarnation {
		return "", fmt.Errorf("source snapshot import binding differs from the pinned store")
	}
	source, ok := reader.(driver.NativeImportReceiptReader)
	if !ok {
		return "", fmt.Errorf("%w: source import receipt metadata", driver.ErrUnsupported)
	}
	when, err := source.NativeImportReceiptTime(ctx, principal, profile.AgentLabel(), profile.IdempotencyKey, request)
	if err != nil {
		return "", err
	}
	if !when.IsZero() {
		return when.UTC().Format(time.RFC3339Nano), nil
	}
	// A native-restored store keeps this provenance in its protected marker
	// after the original actor-scoped import replay is gone.
	if _, err := commit.NativeSnapshotImportTime(); err != nil {
		return "", err
	}
	return commit.NativeImportTime, nil
}

func isDigest(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

func nativeRecordKey(record nativeRecord) string {
	key, _ := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &record.Ref})
	return key
}

func nativeVersionKey(version driver.Version) string {
	key := nativeRecordKey(nativeRecord{Ref: version.Ref})
	return key + "\x00" + version.Revision.String()
}

func writeTar(paths []string, members map[string][]byte) ([]byte, error) {
	// USTAR writes one 512-byte header per member, pads each body to a
	// block boundary, and writes two zero blocks at the end.
	const blockSize = 512
	size := int64(2 * blockSize)
	for _, path := range paths {
		data, ok := members[path]
		if !ok {
			return nil, fmt.Errorf("missing member %q", path)
		}
		size += blockSize + (int64(len(data))+blockSize-1)/blockSize*blockSize
	}
	if size > maxDumpBytes {
		return nil, &ArchiveTooLargeError{ArchiveBytes: size, LimitBytes: maxDumpBytes}
	}
	var out bytes.Buffer
	out.Grow(int(size))
	tw := tar.NewWriter(&out)
	for _, path := range paths {
		data := members[path]
		h := &tar.Header{Name: path, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

type restoreSession struct {
	id                string
	historyMode       driver.RestoreHistoryMode
	historyDigest     string
	historyTime       string
	hash              string
	principal         model.PrincipalRef
	agentLabel        string
	idempotency       string
	pages             map[uint64][]byte
	nativeHead        bool
	spool             *os.File
	bytesReceived     int64
	receivedPages     uint64
	state             string
	warnings          []model.Warning
	incarnation       string
	interruptedCommit error
	expires           time.Time
}

// Manager is safe for concurrent RPC calls. A restore session is in-memory
// until finish; the store itself is changed only by one atomic driver commit.
type Manager struct {
	store      driver.Store
	lease      driver.ActiveLease
	verifier   PresenceVerifier
	dumpMu     sync.Mutex
	mu         sync.Mutex
	dumps      map[string]dumpSnapshot
	restores   map[string]*restoreSession
	importHook ImportHook
	ctx        context.Context
	cancel     context.CancelFunc
	closed     atomic.Bool
	closeOnce  sync.Once
	requests   sync.WaitGroup
	sweepMu    sync.Mutex
	sweepTimer *time.Timer
}

type dumpSnapshot struct {
	data     []byte
	file     *os.File
	size     int64
	history  string
	pageSize int
	digest   string
	expires  time.Time
}

func NewManager(store driver.Store, lease driver.ActiveLease, verifier ...PresenceVerifier) *Manager {
	var presenceVerifier PresenceVerifier
	if len(verifier) != 0 {
		presenceVerifier = verifier[0]
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{store: store, lease: lease, verifier: presenceVerifier, dumps: map[string]dumpSnapshot{}, restores: map[string]*restoreSession{}, ctx: ctx, cancel: cancel}
}

// Close cancels active archive work and releases all pinned spool files.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed.Store(true)
		m.mu.Unlock()
		m.cancel()
		// Stop admission before waiting. Requests that already hold a reader,
		// verifier or publication transaction release it before the store closes.
		m.requests.Wait()
		m.dumpMu.Lock()
		defer m.dumpMu.Unlock()
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, snapshot := range m.dumps {
			closeArchiveFile(snapshot.file)
		}
		for _, session := range m.restores {
			closeNativeRestoreSpool(session)
		}
		clear(m.dumps)
		clear(m.restores)
		m.sweepMu.Lock()
		if m.sweepTimer != nil {
			m.sweepTimer.Stop()
			m.sweepTimer = nil
		}
		m.sweepMu.Unlock()
	})
}

func openArchiveSpool(pattern string) (*os.File, error) {
	return createArchiveSpool(os.TempDir(), pattern)
}

func closeArchiveFile(file *os.File) {
	if file != nil {
		_ = file.Close()
	}
}

func (m *Manager) requestContext(ctx context.Context) (context.Context, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed.Load() {
		return nil, nil, driver.ErrTxClosed
	}
	m.requests.Add(1)
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
		m.requests.Done()
	}, nil
}

func (m *Manager) scheduleArchiveSweep() {
	m.sweepMu.Lock()
	defer m.sweepMu.Unlock()
	if m.sweepTimer == nil && !m.closed.Load() {
		m.sweepTimer = time.AfterFunc(archiveSweepInterval, m.sweepArchives)
	}
}

func (m *Manager) sweepArchives() {
	m.dumpMu.Lock()
	defer m.dumpMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.expireDumps(now)
	m.expireRestores(now)
	m.sweepMu.Lock()
	m.sweepTimer = nil
	m.sweepMu.Unlock()
	if len(m.dumps)+len(m.restores) != 0 {
		m.scheduleArchiveSweep()
	}
}

func (m *Manager) expireDumps(now time.Time) {
	for id, snapshot := range m.dumps {
		if !now.Before(snapshot.expires) {
			closeArchiveFile(snapshot.file)
			delete(m.dumps, id)
		}
	}
}

func (m *Manager) expireRestores(now time.Time) {
	for id, session := range m.restores {
		if session.state != "validating" && session.state != "applying" && !now.Before(session.expires) {
			closeNativeRestoreSpool(session)
			delete(m.restores, id)
		}
	}
}

// Under pressure, discard the oldest settled receipt. Active uploads and
// indeterminate results keep their slots until they finish or expire.
func (m *Manager) admitRestore() error {
	if len(m.restores) < archiveSessionLimit {
		return nil
	}
	var oldest *restoreSession
	for _, session := range m.restores {
		if (session.state != "complete" && session.state != "failed") || session.interruptedCommit != nil {
			continue
		}
		if oldest == nil || session.expires.Before(oldest.expires) {
			oldest = session
		}
	}
	if oldest == nil {
		return archiveSessionsBusy()
	}
	delete(m.restores, oldest.id)
	return nil
}

func archiveSessionsBusy() error {
	return &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "archive session limit reached"}}
}

// SharesNodeReferenceLedger lets the catalog reuse an authenticated decision
// made for this same archive store and active lease.
func (m *Manager) SharesNodeReferenceLedger(owner service.NodeReferenceLedger) bool {
	return owner != nil && owner.OwnsNodeReferenceLedger(m.store, m.lease)
}

// NodeReferencesEnabled checks the dump/restore ledger independently of any
// domain service bound to the same RPC registry.
func (m *Manager) NodeReferencesEnabled(ctx context.Context) (bool, error) {
	if m.store == nil {
		return false, fmt.Errorf("archive RPC catalog requires a store")
	}
	if err := m.requireLease(); err != nil {
		return false, err
	}
	meta, err := m.store.Meta(ctx)
	if err != nil {
		return false, err
	}
	if meta.Head.IsZero() && meta.HistoryFloor.IsZero() {
		return false, nil
	}
	reader, err := m.store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		return false, err
	}
	defer reader.Close()
	epoch, err := scopemigration.IdentityEpoch(ctx, m.store, reader)
	return epoch != nil, err
}

// SetImportHook installs the trusted composition bridge for converter
// archives. It is configured before the registry is exposed and is optional
// so the CLI and native-only callers retain their existing behavior.
func (m *Manager) SetImportHook(hook ImportHook) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.importHook = hook
	m.mu.Unlock()
}

func (m *Manager) requirePresence(p Presence) error {
	if err := validatePresence(p); err != nil {
		return presenceError(err)
	}
	if m.verifier == nil {
		return presenceError(nil)
	}
	return nil
}

func (m *Manager) verifyPresence(ctx context.Context, method, digest string, p Presence) error {
	if err := m.requirePresence(p); err != nil {
		return err
	}
	if strings.TrimSpace(digest) == "" {
		return presenceError(fmt.Errorf("sensitive digest is required for human presence admission"))
	}
	err := m.verifier.Verify(ctx, method, digest, p)
	if strings.HasPrefix(method, "admin.restore.") {
		if interrupted := ctx.Err(); interrupted != nil {
			return interrupted
		}
		if restoreInterrupted(err) {
			return err
		}
	}
	if err != nil {
		return presenceError(err)
	}
	return nil
}

type DumpPage struct {
	DumpID   string
	Page     uint64
	Data     []byte
	NextPage *uint64
	Done     bool
	SHA256   string
}

func (m *Manager) DumpPage(ctx context.Context, history, cursor string, pageSize int, presence Presence) (DumpPage, error) {
	if err := m.requirePresence(presence); err != nil {
		return DumpPage{}, err
	}
	if pageSize == 0 {
		pageSize = defaultPageSize
	}
	if pageSize < 1 || pageSize > maxPageSize {
		return DumpPage{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "pageSize must be between 1 and 67108864"}}
	}
	if history == "" {
		history = "full"
	}
	if history != "full" && history != "head" {
		return DumpPage{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "history must be full or head"}}
	}
	if err := ctx.Err(); err != nil {
		return DumpPage{}, err
	}
	ctx, release, err := m.requestContext(ctx)
	if err != nil {
		return DumpPage{}, err
	}
	defer release()
	if err := m.requireLease(); err != nil {
		return DumpPage{}, err
	}
	m.dumpMu.Lock()
	defer m.dumpMu.Unlock()
	if m.closed.Load() {
		return DumpPage{}, driver.ErrTxClosed
	}
	m.expireDumps(time.Now())
	dumpID, page, err := parseDumpCursor(cursor)
	if err != nil {
		return DumpPage{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: err.Error()}}
	}
	snapshot, found := m.dumps[dumpID]
	if dumpID == "" {
		if len(m.dumps) >= archiveSessionLimit {
			return DumpPage{}, archiveSessionsBusy()
		}
		snapshot, err = m.captureDumpSnapshot(ctx, history, pageSize)
		if err != nil {
			var oversized *ArchiveTooLargeError
			if errors.As(err, &oversized) {
				return DumpPage{}, archiveTooLargeError(oversized)
			}
			return DumpPage{}, err
		}
		if err := m.verifyPresence(ctx, "admin.dump", snapshot.digest, presence); err != nil {
			closeArchiveFile(snapshot.file)
			return DumpPage{}, err
		}
		dumpID = newID("dump")
		page = 0
	} else if !found {
		return DumpPage{}, &model.Error{Data: model.ErrorData{Code: "not_found", Hint: "dump snapshot not found"}}
	} else if err := m.verifyPresence(ctx, "admin.dump", snapshot.digest, presence); err != nil {
		return DumpPage{}, err
	}
	if (snapshot.data != nil || snapshot.file != nil) && (snapshot.history != history || snapshot.pageSize != pageSize) {
		return DumpPage{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "dump cursor is bound to history and pageSize"}}
	}
	size := snapshot.size
	if snapshot.file == nil {
		size = int64(len(snapshot.data))
	}
	pageCount := (uint64(size) + uint64(pageSize) - 1) / uint64(pageSize)
	if page >= pageCount || page > math.MaxUint64/uint64(pageSize) {
		return DumpPage{}, &model.Error{Data: model.ErrorData{Code: "not_found", Hint: "dump page is outside the snapshot"}}
	}
	start := page * uint64(pageSize)
	end := start + uint64(pageSize)
	if end > uint64(size) {
		end = uint64(size)
	}
	chunk := make([]byte, int(end-start))
	if snapshot.file == nil {
		copy(chunk, snapshot.data[start:end])
	} else if n, err := snapshot.file.ReadAt(chunk, int64(start)); n != len(chunk) || err != nil {
		closeArchiveFile(snapshot.file)
		delete(m.dumps, dumpID)
		if n != len(chunk) && (err == nil || errors.Is(err, io.EOF)) {
			err = io.ErrUnexpectedEOF
		}
		return DumpPage{}, err
	}
	done := end == uint64(size)
	result := DumpPage{DumpID: dumpID, Page: page, Data: chunk, Done: done, SHA256: memberDigest(chunk)}
	if !done {
		next := page + 1
		result.NextPage = &next
		snapshot.expires = time.Now().Add(archiveSessionTTL)
		m.dumps[dumpID] = snapshot
		m.scheduleArchiveSweep()
	} else {
		closeArchiveFile(snapshot.file)
		delete(m.dumps, dumpID)
	}
	return result, nil
}

func archiveTooLargeError(err *ArchiveTooLargeError) error {
	return &model.Error{Data: model.ErrorData{Code: model.ErrorCode(err.Code()), Hint: err.Error(), Details: map[string]any{"archiveBytes": err.ArchiveBytes, "limitBytes": err.LimitBytes}}}
}

func (m *Manager) captureDumpSnapshot(ctx context.Context, history string, pageSize int) (dumpSnapshot, error) {
	source, err := openNativeDumpSource(ctx, m.store)
	if err != nil {
		return dumpSnapshot{}, err
	}
	defer source.reader.Close()
	data, _, err := dumpFromSource(ctx, m.store, source, history, true)
	if err == nil {
		return dumpSnapshot{data: data, size: int64(len(data)), history: history, pageSize: pageSize, digest: memberDigest(data)}, nil
	}
	var oversized *ArchiveTooLargeError
	if history != "head" || !errors.As(err, &oversized) {
		return dumpSnapshot{}, err
	}
	return m.streamHeadDump(driver.WithNativeReverseRead(ctx), source, pageSize)
}

func (m *Manager) streamHeadDump(ctx context.Context, source nativeDumpSource, pageSize int) (dumpSnapshot, error) {
	file, err := openArchiveSpool("plug-native-head-dump-*")
	if err != nil {
		return dumpSnapshot{}, err
	}
	keep := false
	defer func() {
		if !keep {
			closeArchiveFile(file)
		}
	}()
	hash := sha256.New()
	out := io.MultiWriter(file, hash)
	if _, err := writeNativeHeadFromSource(ctx, m.store, source, out, MaxReverseArchiveBytes, MaxReverseArchiveBytes, MaxReverseArchiveBytes, true); err != nil {
		return dumpSnapshot{}, err
	}
	info, err := file.Stat()
	if err != nil {
		return dumpSnapshot{}, err
	}
	if info.Size() > MaxReverseArchiveBytes {
		return dumpSnapshot{}, &ArchiveTooLargeError{ArchiveBytes: info.Size(), LimitBytes: MaxReverseArchiveBytes}
	}
	keep = true
	return dumpSnapshot{file: file, size: info.Size(), history: "head", pageSize: pageSize, digest: hex.EncodeToString(hash.Sum(nil))}, nil
}

func parseDumpCursor(cursor string) (string, uint64, error) {
	if cursor == "" {
		return "", 0, nil
	}
	parts := strings.Split(cursor, ":")
	if len(parts) != 2 || parts[0] == "" {
		return "", 0, fmt.Errorf("cursor must be dumpId:page")
	}
	page, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return "", 0, fmt.Errorf("invalid dump cursor")
	}
	return parts[0], page, nil
}

func (m *Manager) requireLease() error {
	if m.closed.Load() || m.lease == nil {
		return &model.Error{Data: model.ErrorData{Code: "lease_not_held", Hint: "admin dump/restore requires an active storage lease"}}
	}
	select {
	case <-m.lease.Lost():
		return &model.Error{Data: model.ErrorData{Code: "lease_not_held", Hint: "active storage lease was lost"}}
	default:
		return nil
	}
}

// emptyTarget performs the read-side half of the empty-store admission check.
// Finish repeats this check while holding the publication transaction, because
// a caller may have written after Begin but before the last restore page.
func (m *Manager) emptyTarget(ctx context.Context) (driver.Meta, error) {
	meta, err := m.store.Meta(ctx)
	if err != nil {
		return driver.Meta{}, err
	}
	if !meta.Head.IsZero() || !meta.HistoryFloor.IsZero() {
		return meta, &model.Error{Data: model.ErrorData{Code: "restore_requires_empty", Hint: "restore target is initialized; restore requires zero committed revisions"}}
	}
	reader, err := m.store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return meta, err
	}
	defer reader.Close()
	page, err := reader.Query(ctx, driver.Query{Limit: 1})
	if err != nil {
		return meta, err
	}
	if len(page.Items) != 0 {
		return meta, &model.Error{Data: model.ErrorData{Code: "restore_requires_empty", Hint: "restore target contains records"}}
	}
	changesets, err := reader.Changesets(ctx, nil, 1)
	if err != nil {
		return meta, err
	}
	if len(changesets) != 0 {
		return meta, &model.Error{Data: model.ErrorData{Code: "restore_requires_empty", Hint: "restore target contains history"}}
	}
	return meta, nil
}

type RestoreStatus struct {
	RestoreID     string
	State         string
	ReceivedPages uint64
	Warnings      []model.Warning
	Incarnation   string
}

func (m *Manager) Begin(ctx context.Context, manifest map[string]any, history string, presence Presence) (RestoreStatus, error) {
	return m.BeginAs(ctx, model.PrincipalRef{}, manifest, history, presence)
}

// BeginAs binds the admitted caller to the paged restore session. Presence is
// still checked by the injected verifier; the principal binding prevents a
// different user from inheriting a session between begin and finish.
func (m *Manager) BeginAs(ctx context.Context, principal model.PrincipalRef, manifest map[string]any, history string, presence Presence) (RestoreStatus, error) {
	return m.BeginAsWithMetaAndHistory(ctx, principal, manifest, history, "", "", model.WriteMeta{}, presence)
}

// BeginAsWithMeta is the transport-facing form of BeginAs. The metadata is
// retained privately for the converter finish hook so a retry uses the same
// G4 scope and operation key that was admitted at begin.
func (m *Manager) BeginAsWithMeta(ctx context.Context, principal model.PrincipalRef, manifest map[string]any, history string, meta model.WriteMeta, presence Presence) (RestoreStatus, error) {
	return m.BeginAsWithMetaAndHistory(ctx, principal, manifest, history, "", "", meta, presence)
}

// BeginAsWithMetaAndHistory extends the transport-facing begin seam with
// optional history bindings. Empty bindings preserve the historical behavior.
func (m *Manager) BeginAsWithMetaAndHistory(ctx context.Context, principal model.PrincipalRef, manifest map[string]any, history, historyDigest, historyTime string, meta model.WriteMeta, presence Presence) (RestoreStatus, error) {
	if err := m.requirePresence(presence); err != nil {
		return RestoreStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		return RestoreStatus{}, err
	}
	ctx, release, err := m.requestContext(ctx)
	if err != nil {
		return RestoreStatus{}, err
	}
	defer release()
	if err := m.requireLease(); err != nil {
		return RestoreStatus{}, err
	}
	historyMode, modeErr := driver.ParseRestoreHistoryMode(history)
	if modeErr != nil {
		return RestoreStatus{}, restoreHistoryModelError(modeErr)
	}
	manifestData, err := json.Marshal(manifest)
	if err != nil {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: err.Error()}}
	}
	var parsed dumpformat.Manifest
	if err := json.Unmarshal(manifestData, &parsed); err != nil || parsed.Format != dumpformat.Format || parsed.Schema != 1 || (parsed.Scope != dumpformat.Scope && parsed.Scope != "plug-native-store") {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: "unsupported dump manifest"}}
	}
	if _, marked := parsed.Files[dumpformat.NativeMarkedHistoryMember]; marked && parsed.History == "full" && historyMode != driver.RestoreHistoryModeFull {
		return RestoreStatus{}, restoreHistoryModelError(fmt.Errorf("marked full archives require full restore mode"))
	}
	if err := driver.ValidateRestoreHistoryPolicy(historyMode, parsed.History); err != nil {
		// Converter archives carrying source-native histories declare their
		// portable history as available-unverified. Full-mode composition binds
		// the exact history digest and restore time here, then performs the
		// native-history verification during finish. Keep the driver policy
		// unchanged for native archives, partial restores, and every other
		// history declaration.
		admitBoundConverterHistory := parsed.Scope == dumpformat.Scope && historyMode == driver.RestoreHistoryModeFull && parsed.History == driver.RestoreHistoryAvailableUnverified && historyDigest != "" && historyTime != ""
		if !admitBoundConverterHistory && !admitMarkedNativeFull(parsed, historyMode) {
			return RestoreStatus{}, restoreHistoryModelError(err)
		}
	}
	// Converter imports perform the empty-target check in the trusted adapter,
	// which first attempts read-only receipt recovery for a same-bound retry.
	// Native restore keeps the existing early empty-target refusal.
	if parsed.Scope != dumpformat.Scope {
		if _, err := m.emptyTarget(ctx); err != nil {
			return RestoreStatus{}, restoreRequestError(ctx, err)
		}
	}
	canonical, err := json.Marshal(parsed)
	if err != nil {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: err.Error()}}
	}
	hash := memberDigest(canonical)
	if err := m.verifyPresence(ctx, "admin.restore.begin", hash, presence); err != nil {
		return RestoreStatus{}, err
	}
	id := newID("restore")
	m.mu.Lock()
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return RestoreStatus{}, err
	}
	if m.closed.Load() {
		m.mu.Unlock()
		return RestoreStatus{}, driver.ErrTxClosed
	}
	now := time.Now()
	m.expireRestores(now)
	if err := m.admitRestore(); err != nil {
		m.mu.Unlock()
		return RestoreStatus{}, err
	}
	nativeHead := parsed.Scope == "plug-native-store" && parsed.History == "head"
	m.restores[id] = &restoreSession{id: id, historyMode: historyMode, historyDigest: historyDigest, historyTime: historyTime, hash: hash, principal: principal, agentLabel: meta.AgentLabel, idempotency: meta.IdempotencyKey, nativeHead: nativeHead, pages: map[uint64][]byte{}, state: "receiving", expires: now.Add(archiveSessionTTL)}
	m.scheduleArchiveSweep()
	m.mu.Unlock()
	return RestoreStatus{RestoreID: id, State: "receiving", ReceivedPages: 0, Warnings: []model.Warning{}}, nil
}

func (m *Manager) Chunk(ctx context.Context, id string, page uint64, data []byte, checksum string, presence Presence) (RestoreStatus, error) {
	return m.ChunkAs(ctx, model.PrincipalRef{}, id, page, data, checksum, presence)
}

// ChunkAs rechecks the caller binding and operation-bound presence for every
// uploaded page. It intentionally retains the old Chunk wrapper for local
// fixtures that use the anonymous in-process API.
func (m *Manager) ChunkAs(ctx context.Context, principal model.PrincipalRef, id string, page uint64, data []byte, checksum string, presence Presence) (RestoreStatus, error) {
	if err := m.requirePresence(presence); err != nil {
		return RestoreStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		return RestoreStatus{}, err
	}
	ctx, release, err := m.requestContext(ctx)
	if err != nil {
		return RestoreStatus{}, err
	}
	defer release()
	if err := m.requireLease(); err != nil {
		return RestoreStatus{}, err
	}
	if id == "" || len(data) > maxPageSize {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "invalid restore page"}}
	}
	if memberDigest(data) != strings.ToLower(checksum) {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: "restore page checksum mismatch"}}
	}
	m.mu.Lock()
	m.expireRestores(time.Now())
	session := m.restores[id]
	receiving := session != nil && session.state == "receiving"
	m.mu.Unlock()
	if session == nil {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "not_found", Hint: "restore session not found"}}
	}
	if !samePrincipal(session.principal, principal) {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "forbidden", Hint: "restore session caller changed"}}
	}
	if !receiving {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "restore session is no longer receiving"}}
	}
	if err := m.verifyPresence(ctx, "admin.restore.chunk", session.hash, presence); err != nil {
		return RestoreStatus{}, err
	}
	chunk := append([]byte(nil), data...)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return RestoreStatus{}, err
	}
	if m.closed.Load() || m.restores[id] != session {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "not_found", Hint: "restore session not found"}}
	}
	if session.state != "receiving" {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "restore session is no longer receiving"}}
	}
	if page != session.receivedPages {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "restore pages must be contiguous and unique"}}
	}
	if session.receivedPages >= maxRestorePages {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "restore has too many pages"}}
	}
	limit := int64(maxDumpBytes)
	if session.nativeHead {
		limit = MaxReverseArchiveBytes
	}
	if session.bytesReceived+int64(len(chunk)) > limit {
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "restore archive is too large"}}
	}
	if session.nativeHead {
		if session.spool == nil {
			file, err := openArchiveSpool("plug-native-head-restore-*")
			if err != nil {
				return RestoreStatus{}, err
			}
			session.spool = file
		}
		n, err := session.spool.WriteAt(chunk, session.bytesReceived)
		if err != nil || n != len(chunk) {
			if err == nil {
				err = io.ErrShortWrite
			}
			// A retry starts from bytesReceived even if this write advanced
			// the physical end of the file. Finish reads only accepted bytes.
			return RestoreStatus{}, err
		}
	} else {
		session.pages[page] = chunk
	}
	session.receivedPages++
	session.bytesReceived += int64(len(chunk))
	session.expires = time.Now().Add(archiveSessionTTL)
	return restoreStatus(session), nil
}

func (m *Manager) Finish(ctx context.Context, id, manifestHash string, principal model.PrincipalRef, meta model.WriteMeta, presence Presence) (RestoreStatus, error) {
	if err := m.requirePresence(presence); err != nil {
		return RestoreStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		return RestoreStatus{}, err
	}
	ctx, release, err := m.requestContext(ctx)
	if err != nil {
		return RestoreStatus{}, err
	}
	defer release()
	leaseErr := m.requireLease()
	m.mu.Lock()
	m.expireRestores(time.Now())
	session := m.restores[id]
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return RestoreStatus{}, err
	}
	ownsSession := session != nil && samePrincipal(session.principal, principal)
	// The initiating caller can inspect a prior unknown outcome after lease
	// loss. A new finish still needs a live writer lease.
	if leaseErr != nil && (!ownsSession || session.interruptedCommit == nil) {
		m.mu.Unlock()
		return RestoreStatus{}, leaseErr
	}
	if session == nil {
		m.mu.Unlock()
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "not_found", Hint: "restore session not found"}}
	}
	if !ownsSession {
		m.mu.Unlock()
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "forbidden", Hint: "restore session caller changed"}}
	}
	if session.state != "receiving" && session.interruptedCommit == nil {
		status := restoreStatus(session)
		m.mu.Unlock()
		return status, nil
	}
	if manifestHash == "" {
		m.mu.Unlock()
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: "manifest checksum mismatch"}}
	}
	admittedManifestHash := session.hash
	m.mu.Unlock()
	if err := m.verifyPresence(ctx, "admin.restore.finish", admittedManifestHash, presence); err != nil {
		return RestoreStatus{}, err
	}
	m.mu.Lock()
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return RestoreStatus{}, err
	}
	if m.closed.Load() || m.restores[id] != session {
		m.mu.Unlock()
		return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "not_found", Hint: "restore session not found"}}
	}
	if session.state != "receiving" {
		status, err := restoreStatus(session), session.interruptedCommit
		m.mu.Unlock()
		if err != nil && !strings.EqualFold(manifestHash, admittedManifestHash) {
			return RestoreStatus{}, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: "manifest checksum mismatch"}}
		}
		return status, err
	}
	if err := m.requireLease(); err != nil {
		m.mu.Unlock()
		return RestoreStatus{}, err
	}
	// No chunk can mutate the page map while this finish owns validation.
	session.state = "validating"
	importHook := m.importHook
	// The converter uses the admission key and scope from begin. Native
	// publication still uses the original finish metadata.
	importMeta := meta
	if session.idempotency != "" {
		importMeta.IdempotencyKey = session.idempotency
	}
	importMeta.AgentLabel, importMeta.Agent = session.agentLabel, session.agentLabel
	historyMode, historyDigest, historyTime := session.historyMode, session.historyDigest, session.historyTime
	m.mu.Unlock()

	var archiveBytes []byte
	var streamed *dumpformat.NativeHeadStream
	var archive *dumpformat.Archive
	if session.nativeHead && session.spool != nil && session.bytesReceived > int64(maxDumpBytes) {
		streamed, err = dumpformat.ReadNativeHeadStream(ctx, io.NewSectionReader(session.spool, 0, session.bytesReceived), session.bytesReceived)
		if streamed != nil {
			archive = streamed.Archive
		}
	} else {
		archiveBytes = make([]byte, 0, int(session.bytesReceived))
		if session.nativeHead && session.spool != nil {
			archiveBytes = archiveBytes[:int(session.bytesReceived)]
			_, err = io.ReadFull(io.NewSectionReader(session.spool, 0, session.bytesReceived), archiveBytes)
		} else {
			for i := uint64(0); i < session.receivedPages; i++ {
				if err := ctx.Err(); err != nil {
					return m.fail(id, err)
				}
				archiveBytes = append(archiveBytes, session.pages[i]...)
			}
		}
		if err == nil {
			archive, err = dumpformat.ReadWithNativeDeltaAccounting(ctx, bytes.NewReader(archiveBytes))
		}
	}
	if archive != nil {
		defer archive.ReleaseNativeDecoded()
	}
	if err := ctx.Err(); err != nil {
		return m.fail(id, err)
	}
	if err != nil {
		return m.fail(id, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: err.Error()}})
	}
	manifest := archive.Manifest()
	if historyMode == driver.RestoreHistoryModeFull && manifest.Scope == "plug-native-store" && manifest.History != "full" {
		return m.fail(id, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: "archive history does not match restore request"}})
	}
	canonicalManifest, err := json.Marshal(manifest)
	if err != nil {
		return m.fail(id, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: err.Error()}})
	}
	canonicalHash := memberDigest(canonicalManifest)
	if !strings.EqualFold(manifestHash, admittedManifestHash) || canonicalHash != admittedManifestHash {
		return m.fail(id, &model.Error{Data: model.ErrorData{Code: "restore_checksum_failed", Hint: "manifest checksum mismatch"}})
	}
	if manifest.Scope == dumpformat.Scope {
		if importHook == nil {
			// Preserve the standalone manager's historical refusal when no
			// trusted converter boundary is installed. Composition installs the
			// hook for admitted converter imports; direct/native-only managers
			// must retain the B17 unsupported-profile contract.
			return m.fail(id, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "converter archive restore is unavailable; source disclosures and allocator state must be preserved by the converter boundary"}})
		}
		m.mu.Lock()
		if current := m.restores[id]; current != nil {
			current.state = "applying"
		}
		m.mu.Unlock()
		status, importErr := importHook(ctx, id, principal, archiveBytes, archive, historyMode, historyDigest, historyTime, importMeta, presence)
		if importErr != nil {
			importErr = restoreRequestError(ctx, importErr)
			if restoreInterrupted(importErr) {
				return m.fail(id, importErr)
			}
			if errors.Is(importErr, driver.ErrRestoreTargetNotEmpty) {
				importErr = &model.Error{Data: model.ErrorData{Code: "restore_requires_empty", Hint: "restore target is initialized; restore requires a fully empty store"}}
			} else {
				var commitConflict driver.ErrRestoreCommitConflict
				var bindingMismatch driver.ErrRestoreBindingMismatch
				var fenced driver.ErrFenced
				switch {
				case errors.As(importErr, &fenced):
					importErr = &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "active storage lease was lost"}}
				case errors.As(importErr, &commitConflict):
					importErr = &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: commitConflict.Error()}}
				case errors.As(importErr, &bindingMismatch):
					importErr = &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: bindingMismatch.Error()}}
				}
			}
			return m.fail(id, importErr)
		}
		m.mu.Lock()
		if current := m.restores[id]; current != nil {
			current.state = "complete"
			current.expires = time.Now().Add(archiveSessionTTL)
			current.pages = nil
			current.incarnation = status.Incarnation
		}
		status = restoreStatus(m.restores[id])
		m.mu.Unlock()
		return status, nil
	}
	if err := validateSupportedArchive(archive); err != nil {
		var allocatorErr *driver.NativeAllocatorSnapshotError
		if errors.As(err, &allocatorErr) {
			return m.fail(id, restoreAdmissionError(err))
		}
		return m.fail(id, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}})
	}
	_, err = m.emptyTarget(ctx)
	if err != nil {
		return m.fail(id, restoreRequestError(ctx, err))
	}
	m.mu.Lock()
	if current := m.restores[id]; current != nil {
		current.state = "applying"
	}
	m.mu.Unlock()

	committed, err := m.apply(ctx, archive, principal, meta, streamed)
	if err != nil {
		return m.fail(id, restoreRequestError(ctx, err))
	}
	// The commit is already durable at this point. Use a detached read for the
	// observation so caller cancellation cannot turn a successful restore
	// into a misleading failed status. The acknowledged changeset identifies
	// this operation even if a later operation changes current metadata.
	_, observationErr := m.store.Meta(m.ctx)
	if observationErr != nil {
		// Observation failure does not undo an acknowledged durable commit.
		slog.WarnContext(context.Background(), "restore committed; current store metadata observation unavailable", "restoreId", id)
	}
	m.mu.Lock()
	if current := m.restores[id]; current != nil {
		current.state = "complete"
		current.expires = time.Now().Add(archiveSessionTTL)
		current.pages = nil
		current.incarnation = committed.Incarnation
	}
	status := restoreStatus(m.restores[id])
	closeNativeRestoreSpool(m.restores[id])
	m.mu.Unlock()
	return status, nil
}

func samePrincipal(left, right model.PrincipalRef) bool {
	if left.Kind == "" && left.ID == "" {
		return true
	}
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}

func restoreHistoryModelError(err error) error {
	if err == nil {
		return nil
	}
	if code, details, ok := driver.ErrorMapping(err); ok {
		return &model.Error{Data: model.ErrorData{Code: code, Hint: err.Error(), Details: details}}
	}
	return &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}}
}

func (m *Manager) fail(id string, err error) (RestoreStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if session := m.restores[id]; session != nil {
		session.state = "failed"
		session.expires = time.Now().Add(archiveSessionTTL)
		var uncertain driver.ErrIndeterminate
		if errors.As(err, &uncertain) && uncertain.RestoreInterrupted {
			// Keep the pages closed to further writes. Repeat Finish can only
			// report the unsettled prior attempt.
			session.interruptedCommit = err
		} else if restoreInterrupted(err) {
			session.state = "receiving"
		}
		if session.state == "failed" {
			closeNativeRestoreSpool(session)
			session.pages = nil
		}
		return restoreStatus(session), err
	}
	return RestoreStatus{}, err
}

func closeNativeRestoreSpool(session *restoreSession) {
	if session == nil || session.spool == nil {
		return
	}
	closeArchiveFile(session.spool)
	session.spool = nil
}

// A driver can replace a request interruption with an untyped connection or
// transaction error. Check the request before reporting an internal failure,
// while preserving explicit refusals and any indeterminate commit outcome.
func restoreRequestError(ctx context.Context, err error) error {
	if restoreInterrupted(err) {
		return err
	}
	stopped := ctx.Err()
	if stopped == nil {
		deadline, hasDeadline := ctx.Deadline()
		var timeout interface{ Timeout() bool }
		if !hasDeadline || time.Now().Before(deadline) || !errors.As(err, &timeout) || !timeout.Timeout() {
			return err
		}
		stopped = context.DeadlineExceeded
	}
	var domain *model.Error
	if errors.As(err, &domain) {
		return err
	}
	if _, _, mapped := driver.ErrorMapping(err); mapped {
		return err
	}
	return stopped
}

func restoreInterrupted(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func restoreStatus(s *restoreSession) RestoreStatus {
	if s == nil {
		return RestoreStatus{}
	}
	return RestoreStatus{RestoreID: s.id, State: s.state, ReceivedPages: s.receivedPages, Warnings: append([]model.Warning(nil), s.warnings...), Incarnation: s.incarnation}
}

var archiveIDSequence atomic.Uint64
var archiveIDBase = uint64(time.Now().UnixNano())

func newID(prefix string) string {
	// Concurrent opens within one clock tick must own distinct spools.
	return prefix + "-" + strconv.FormatUint(archiveIDBase+archiveIDSequence.Add(1), 10)
}

func (m *Manager) apply(ctx context.Context, archive *dumpformat.Archive, principal model.PrincipalRef, meta model.WriteMeta, streamed *dumpformat.NativeHeadStream) (model.Changeset, error) {
	var records []driver.Record
	var err error
	if streamed == nil {
		records, err = restoreRecords(archive)
	} else {
		records, err = streamNativeRecordInventory(ctx, streamed)
	}
	if err != nil {
		var limit *driver.ReverseJSONLimitError
		if restoreInterrupted(err) || streamed != nil && errors.As(err, &limit) {
			return model.Changeset{}, err
		}
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}}
	}
	var replay *markedReplay
	if _, marked := archive.Manifest().Files[dumpformat.NativeMarkedHistoryMember]; marked {
		// A marked archive replays its retained history and carries its own workflow
		// checkpoint in that member, so it takes the bounded path, never the streamed
		// head path.
		if streamed != nil {
			return model.Changeset{}, restoreHistoryModelError(fmt.Errorf("marked restore requires the bounded native archive path"))
		}
		replay, err = readMarkedReplay(ctx, archive, records)
		if err != nil {
			return model.Changeset{}, markedRestoreError(err)
		}
		records = replay.plan.Records
	} else if archive.Native() && archive.Manifest().History == "head" {
		identityErr := checkIdentityRestore(records)
		if streamed != nil {
			identityErr = checkStreamIdentityRestore(ctx, streamed, records)
		}
		if err := identityErr; err != nil {
			return model.Changeset{}, restoreHistoryModelError(err)
		}
		var migrationErr error
		if streamed != nil {
			migrationErr = checkStreamHeadRestoreMigration(ctx, streamed)
		} else {
			migrationErr = checkHeadRestoreMigration(records)
		}
		if err := migrationErr; err != nil {
			return model.Changeset{}, restoreHistoryModelError(err)
		}
	}
	manifest := archive.Manifest()
	checkpoint, checkpointBound, expansion, err := m.prepareNativeRestoreAttachments(ctx, archive, records, streamed)
	if err != nil {
		if restoreInterrupted(err) {
			return model.Changeset{}, err
		}
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}}
	}
	allocatorSnapshot, err := decodeAllocatorSnapshot(archive)
	if err != nil {
		return model.Changeset{}, restoreAdmissionError(err)
	}
	var ancestorPlan *nativeAncestorPlan
	if streamed != nil {
		ancestorPlan, err = nativeAncestorPlanForStream(ctx, streamed)
	} else {
		ancestorPlan, err = nativeAncestorPlanForArchive(ctx, records, archive.Native(), false)
	}
	if err != nil {
		if restoreInterrupted(err) {
			return model.Changeset{}, err
		}
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}}
	}
	if m.lease == nil {
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "lease_not_held", Hint: "restore requires an active storage lease"}}
	}
	var recordSpool *os.File
	if streamed != nil {
		recordSpool, err = openArchiveSpool("plug-native-restore-records-*")
		if err != nil {
			return model.Changeset{}, err
		}
		defer closeArchiveFile(recordSpool)
	}
	tx, err := m.store.Write(ctx, m.lease)
	if err != nil {
		return model.Changeset{}, err
	}
	defer tx.Close()
	capability, ok := tx.(driver.NativeRestoreTx)
	if !ok {
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "native restore capability is unsupported"}}
	}
	allocatorRestore, ok := tx.(driver.NativeAllocatorRestoreTx)
	if !ok {
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "native allocator restore capability is unsupported"}}
	}
	locks, sentinels, err := restoreLocks(records, ancestorPlan, allocatorSnapshot, replay)
	if err != nil {
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}}
	}
	states, err := tx.Lock(ctx, locks)
	if err != nil {
		return model.Changeset{}, err
	}
	if len(states) != len(locks) {
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "driver acquired an incomplete restore lock set"}}
	}
	for _, state := range states {
		if state.Key.Kind == driver.LockRecord && state.Present {
			return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_requires_empty", Hint: "restore target contains records"}}
		}
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return model.Changeset{}, err
	}
	if !head.IsZero() {
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_requires_empty", Hint: "restore target changed during restore"}}
	}
	page, err := tx.Query(ctx, driver.Query{Limit: 1})
	if err != nil {
		return model.Changeset{}, err
	}
	if len(page.Items) != 0 {
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_requires_empty", Hint: "restore target contains records"}}
	}
	changesets, err := tx.Changesets(ctx, nil, 1)
	if err != nil {
		return model.Changeset{}, err
	}
	if len(changesets) != 0 {
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_requires_empty", Hint: "restore target contains history"}}
	}
	if meta.Method == "" {
		meta.Method = "admin.restore.finish"
	}
	if meta.IdempotencyKey == "" {
		meta.IdempotencyKey = archive.SHA256()
	}
	requestHash := archive.SHA256()
	allocatorBinding, err := allocatorSnapshot.Binding()
	if err != nil {
		return model.Changeset{}, restoreAdmissionError(err)
	}
	prepared, err := capability.PrepareNativeRestore(ctx, driver.NativeRestoreProfile{
		StoreID: driver.StoreID(archive.Manifest().NativeStoreID), AllocatorBinding: allocatorBinding, Principal: principal,
		Method: meta.Method, AgentLabel: meta.AgentLabel, IdempotencyKey: meta.IdempotencyKey, RequestHash: requestHash,
	})
	if err != nil {
		return model.Changeset{}, restoreAdmissionError(err)
	}
	if err := allocatorRestore.RestoreNativeAllocators(ctx, allocatorSnapshot); err != nil {
		return model.Changeset{}, restoreAdmissionError(err)
	}
	var reboundEnvelopeDigest string
	var historyTx driver.NativeHistoryTx
	if replay != nil {
		// The marked archive's checkpoint rides in its history member and is staged
		// with the plan; a second, separate member would be a second authority.
		if checkpoint.Generation != 0 {
			return model.Changeset{}, restoreHistoryModelError(fmt.Errorf("marked archive carries a second workflow checkpoint"))
		}
		var supported bool
		historyTx, supported = tx.(driver.NativeHistoryTx)
		if !supported {
			return model.Changeset{}, restoreHistoryModelError(fmt.Errorf("native history publication is unsupported"))
		}
		if err := replay.rebind(prepared); err != nil {
			return model.Changeset{}, restoreHistoryModelError(err)
		}
		if err := historyTx.StageNativeHistory(ctx, replay.plan); err != nil {
			return model.Changeset{}, restoreAdmissionError(err)
		}
	} else if checkpoint.Generation != 0 {
		checkpointRestore, supported := tx.(driver.NativeRestoreCheckpointTx)
		if !supported {
			return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: "native workflow checkpoint restore capability is unsupported"}}
		}
		if checkpointBound {
			checkpoint.Payload, err = rebindWorkflowCheckpointPayload(checkpoint.Generation, checkpoint.Payload, prepared.Incarnation, manifest.NativeStoreID, manifest.NativeIncarnation)
			if err != nil {
				return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}}
			}
			if checkpoint.Generation == 1 {
				reboundEnvelopeDigest = memberDigest(checkpoint.Payload)
			}
		}
		if err := checkpointRestore.StageNativeRestoreCheckpoint(ctx, checkpoint.Key, checkpoint.Generation, checkpoint.Payload); err != nil {
			return model.Changeset{}, restoreAdmissionError(err)
		}
	}
	publish := func(record driver.Record) error {
		if err := expansion.expand(&record); err != nil {
			return &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}}
		}
		if archive.Native() && replay == nil {
			if err := rebindNativeReverseEvidence(&record, prepared.Incarnation, reboundEnvelopeDigest); err != nil {
				return &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}}
			}
		}
		return pipeline.PutSourceRecord(ctx, tx, record)
	}
	if streamed != nil {
		recordTx, ok := tx.(driver.NativeRestoreRecordTx)
		if !ok {
			return model.Changeset{}, fmt.Errorf("%w: streamed native restore records", driver.ErrUnsupported)
		}
		if err := recordTx.UseNativeRestoreRecordSpool(ctx, recordSpool); err != nil {
			return model.Changeset{}, err
		}
		if err := visitNativeStreamRecords(ctx, streamed, MaxReverseArchiveBytes, func(record driver.Record, _ uint64) error {
			return publish(record)
		}); err != nil {
			return model.Changeset{}, err
		}
	} else {
		for _, record := range records {
			if err := publish(record); err != nil {
				return model.Changeset{}, err
			}
		}
	}
	if err := expansion.complete(); err != nil {
		return model.Changeset{}, &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error()}}
	}
	if streamed != nil {
		stream, ok := tx.(driver.NativeRestoreBlobTx)
		if blobs := reverseHeadBlobSource(streamed); blobs != nil {
			if !ok {
				return model.Changeset{}, fmt.Errorf("%w: streamed native restore blobs", driver.ErrUnsupported)
			}
			if err := stream.StageNativeRestoreBlobs(ctx, blobs); err != nil {
				return model.Changeset{}, err
			}
		}
	} else {
		// Native dumps may carry converter reverse evidence as content-addressed
		// blobs. Publish each authenticated blob in the same atomic restore as its
		// records. Legacy native archives simply have no matching members here.
		blobPaths := make([]string, 0)
		for path := range archive.Manifest().Files {
			if strings.HasPrefix(path, "blobs/") {
				blobPaths = append(blobPaths, path)
			}
		}
		sort.Strings(blobPaths)
		for _, path := range blobPaths {
			name := strings.TrimPrefix(path, "blobs/")
			if !isDigest(name) {
				return model.Changeset{}, fmt.Errorf("native evidence blob path is not content-addressed")
			}
			data, ok := archive.NativeMember(path)
			if !ok || memberDigest(data) != name {
				return model.Changeset{}, fmt.Errorf("native evidence blob digest mismatch")
			}
			actual, err := tx.PutBlob(ctx, data)
			if err != nil {
				return model.Changeset{}, err
			}
			if string(actual) != name {
				return model.Changeset{}, fmt.Errorf("native evidence blob digest mismatch")
			}
		}
	}

	if ancestorPlan != nil && len(ancestorPlan.rows) != 0 {
		if err := tx.PutDerived(ctx, driver.DerivedAncestorClosure, nil, ancestorPlan.rows); err != nil {
			return model.Changeset{}, err
		}
	}
	if err := tx.BumpSentinels(ctx, sentinels); err != nil {
		return model.Changeset{}, err
	}
	// Without complete typed publication, legacy untyped writes need not bump
	// graph/blocking. Do not create a reusable certificate on that path.
	_, typedGraph := tx.(driver.GraphSourceWriter)
	if ancestorPlan != nil && len(ancestorPlan.rows) != 0 && typedGraph {
		if err := tx.BumpReadFacts(ctx, []driver.ReadFact{pipeline.GraphValidityReadFact}); err != nil {
			return model.Changeset{}, err
		}
	}
	changes := make([]model.ChangeRecord, 0, len(records))
	results := make([]model.OpResult, 0, len(records))
	nextRevision, err := head.Uint64()
	if err != nil || nextRevision == ^uint64(0) {
		return model.Changeset{}, fmt.Errorf("restore revision space is exhausted")
	}
	nextRevision++
	for _, record := range records {
		changes = append(changes, model.ChangeRecord{Ref: record.Ref, Op: model.OpCreate, FromRevision: model.Natural64(0)})
		revision := model.Natural64(nextRevision)
		if replay != nil {
			revision = record.Revision
		}
		results = append(results, model.OpResult{Ref: record.Ref, Revision: revision})
	}
	header := driver.ChangesetHeader{
		Branch: model.Natural64(0), Incarnation: prepared.Incarnation, Kind: model.ChangesetRestore,
		Time: time.Now().UTC(), Principal: principal, IdempotencyKey: meta.IdempotencyKey,
		Method: meta.Method, AgentLabel: meta.AgentLabel, RequestHash: requestHash,
		Response: model.Commit{Results: results, Warnings: []model.Warning{}}, Changes: changes, LockKeys: lockKeysOnly(locks),
	}
	if historyTx != nil {
		committed, err := historyTx.CommitOfflineHistory(ctx, header)
		return committed, restoreAdmissionError(err)
	}
	committed, err := tx.Commit(ctx, header)
	return committed, restoreAdmissionError(err)
}

func streamNativeRecordInventory(ctx context.Context, stream *dumpformat.NativeHeadStream) ([]driver.Record, error) {
	var ontology []driver.Record
	if err := visitNativeStreamRecords(ctx, stream, MaxReverseArchiveBytes, func(record driver.Record, _ uint64) error {
		if record.Kind == "ontology" {
			if len(ontology) != 0 {
				return fmt.Errorf("multiple protected ontology sources without a selected source identity")
			}
			ontology = append(ontology, record)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := service.ValidateNativeRestoreRecords(ontology); err != nil {
		return nil, err
	}
	var records []driver.Record
	if err := visitNativeStreamRecords(ctx, stream, MaxReverseArchiveBytes, func(record driver.Record, _ uint64) error {
		if record.Kind != "ontology" {
			validation := make([]driver.Record, 0, len(ontology)+1)
			validation = append(validation, ontology...)
			validation = append(validation, record)
			if err := service.ValidateNativeRestoreRecords(validation); err != nil {
				return err
			}
		}
		record.Body = nil
		records = append(records, record)
		return nil
	}); err != nil {
		return nil, err
	}
	sort.Slice(records, func(i, j int) bool { return recordSortKey(records[i]) < recordSortKey(records[j]) })
	return records, nil
}

func checkStreamIdentityRestore(ctx context.Context, stream *dumpformat.NativeHeadStream, records []driver.Record) error {
	for _, record := range records {
		if record.Ref.ID == scopemigration.MarkerID {
			return fmt.Errorf("head restore cannot preserve the projects-as-nodes migration seal")
		}
	}
	return visitNativeStreamRecords(ctx, stream, MaxReverseArchiveBytes, func(record driver.Record, _ uint64) error {
		if record.Kind != "bead" {
			return nil
		}
		var identity struct {
			Name json.RawMessage `json:"name"`
			Slug json.RawMessage `json:"slug"`
		}
		if err := json.Unmarshal(record.Body, &identity); err != nil {
			return err
		}
		if identity.Name != nil || identity.Slug != nil {
			return fmt.Errorf("head restore cannot admit a node identity without migration history")
		}
		return nil
	})
}

func checkStreamHeadRestoreMigration(ctx context.Context, stream *dumpformat.NativeHeadStream) error {
	return visitNativeStreamRecords(ctx, stream, MaxReverseArchiveBytes, func(record driver.Record, _ uint64) error {
		if record.Kind != "ontology" {
			return nil
		}
		var boundary struct {
			MigrationRevision *model.Revision `json:"migrationRevision"`
		}
		if err := json.Unmarshal(record.Body, &boundary); err != nil {
			return err
		}
		if marker := boundary.MigrationRevision; marker != nil && marker.String() != "1" {
			return fmt.Errorf("head-only restore publishes at revision 1 and cannot preserve ontology migration revision %s", marker)
		}
		return nil
	})
}

// Head-only restore publishes every row at revision one of a fresh incarnation.
// A later source epoch cannot appear in that history. Reject it before opening
// a write transaction so the target never contains an unreadable source.
func checkHeadRestoreMigration(records []driver.Record) error {
	for _, record := range records {
		if record.Kind != "ontology" {
			continue
		}
		var boundary struct {
			MigrationRevision *model.Revision `json:"migrationRevision"`
		}
		if err := json.Unmarshal(record.Body, &boundary); err != nil {
			return err
		}
		if marker := boundary.MigrationRevision; marker != nil && marker.String() != "1" {
			return fmt.Errorf("head-only restore publishes at revision 1 and cannot preserve ontology migration revision %s", marker)
		}
	}
	return nil
}

func (m *Manager) prepareNativeRestoreAttachments(ctx context.Context, archive *dumpformat.Archive, records []driver.Record, stream *dumpformat.NativeHeadStream) (dumpformat.NativeWorkflowCheckpoint, bool, *reverseProjectionExpansion, error) {
	manifest := archive.Manifest()
	var checkpoint dumpformat.NativeWorkflowCheckpoint
	var origin *driver.SourcePlaneOriginBindingV1
	if data, present := archive.NativeMember(dumpformat.NativeWorkflowCheckpointMember); present {
		var err error
		checkpoint, err = dumpformat.DecodeNativeWorkflowCheckpoint(data)
		if err != nil {
			return checkpoint, false, nil, err
		}
		origin, err = dumpformat.NativeWorkflowCheckpointOrigin(checkpoint.Generation, checkpoint.Payload)
		if err != nil {
			return checkpoint, false, nil, err
		}
	}
	projection := manifest.NativeReverseProjection
	if projection == nil && checkpoint.Generation == 0 {
		return checkpoint, false, nil, nil
	}
	var attachments []driver.Record
	var binding *driver.SourcePlaneCommitBindingV1
	var importRecord, evidenceRecord *driver.Record
	collect := func(record driver.Record) error {
		switch record.Ref.ID {
		case driver.SourcePlaneCommitRecordID:
			if checkpoint.Generation == 0 {
				break
			}
			var value driver.SourcePlaneCommitBindingV1
			if binding != nil || record.Kind != "instance_config" || !record.Ref.Branch.IsZero() || json.Unmarshal(record.Body, &value) != nil {
				return fmt.Errorf("invalid archived source-plane commitment")
			}
			binding = &value
		case reverseImportBindingID:
			if origin != nil {
				if importRecord != nil || record.Kind != "instance_config" || !record.Ref.Branch.IsZero() {
					return fmt.Errorf("invalid archived source-plane import profile")
				}
				importRecord = &record
			}
			if projection != nil {
				attachments = append(attachments, record)
			}
		case "restore/archive":
			if origin != nil {
				evidenceRecord = &record
			}
			if projection != nil {
				attachments = append(attachments, record)
			}
		}
		return nil
	}
	if stream != nil {
		if err := visitNativeStreamRecords(ctx, stream, MaxReverseArchiveBytes, func(record driver.Record, _ uint64) error {
			return collect(record)
		}); err != nil {
			return checkpoint, false, nil, err
		}
	} else {
		for _, record := range records {
			if err := collect(record); err != nil {
				return checkpoint, false, nil, err
			}
		}
	}
	if binding != nil && origin == nil {
		return checkpoint, false, nil, fmt.Errorf("workflow checkpoint lacks its archived source-plane origin")
	}
	if origin != nil {
		if err := m.validateArchivedWorkflowOrigin(manifest, checkpoint, *origin, binding, importRecord, evidenceRecord); err != nil {
			return checkpoint, false, nil, err
		}
	}
	var expansion *reverseProjectionExpansion
	if projection != nil {
		var err error
		expansion, err = prepareReverseProjection(attachments, projection)
		if err != nil {
			return checkpoint, false, nil, err
		}
	}
	return checkpoint, origin != nil, expansion, nil
}

func (m *Manager) validateArchivedWorkflowOrigin(manifest dumpformat.Manifest, checkpoint dumpformat.NativeWorkflowCheckpoint, origin driver.SourcePlaneOriginBindingV1, binding *driver.SourcePlaneCommitBindingV1, importRecord, evidenceRecord *driver.Record) error {
	if origin.StoreID != driver.StoreID(manifest.NativeStoreID) || origin.Incarnation != manifest.NativeIncarnation ||
		binding == nil || binding.Version != driver.SourcePlaneCommitVersionV1 || binding.StoreID != origin.StoreID ||
		binding.Incarnation != origin.Incarnation || binding.RequestHash != origin.RequestHash ||
		binding.JointPlanDigest != origin.JointPlanDigest || len(binding.Providers) != 1 {
		return fmt.Errorf("workflow checkpoint origin differs from archived source-plane commitment")
	}
	provider := binding.Providers[0]
	if provider.Origin != origin || provider.Provider.Namespace != checkpoint.Key ||
		provider.Provider.LogicalImageSHA256 != origin.LogicalImageSHA256 || provider.Provider.Lifetime != origin.Lifetime ||
		provider.Provider.LogicalImageSize == 0 || !isDigest(provider.EnvelopeSHA256) || driver.ValidateSourceWorkflowProvider(provider.Provider) != nil {
		return fmt.Errorf("workflow checkpoint origin differs from archived provider commitment")
	}
	var original struct {
		Profile     driver.RestoreImportProfile `json:"profile"`
		RequestHash string                      `json:"request_hash"`
	}
	if importRecord == nil || json.Unmarshal(importRecord.Body, &original) != nil || original.Profile.SourcePlanes == nil ||
		original.Profile.SourceStoreID != origin.StoreID || original.RequestHash != origin.RequestHash {
		return fmt.Errorf("workflow checkpoint lacks its original provider declaration")
	}
	request, err := original.Profile.RequestHash()
	if err != nil || request != origin.RequestHash {
		return fmt.Errorf("workflow checkpoint original import request differs from its commitment")
	}
	plan, err := original.Profile.SourcePlanes.Plan()
	if err != nil || original.Profile.SourcePlanes.JointPlanDigest != origin.JointPlanDigest ||
		len(plan.Providers) != 1 || plan.Providers[0] != provider.Provider {
		return fmt.Errorf("workflow checkpoint provider differs from original declaration")
	}
	if original.Profile.HistoryMode == driver.RestoreHistoryModeSnapshot {
		initial := driver.Meta{StoreID: origin.StoreID, Incarnation: origin.Incarnation, Head: model.Natural64(1), HistoryFloor: model.Natural64(1)}
		if err := binding.Validate(original.Profile, initial); err != nil {
			return err
		}
		target, err := driver.RequireWorkflowCheckpointStore(m.store, m.lease)
		if err != nil {
			return err
		}
		if target.WorkflowCheckpointLifetime() != origin.Lifetime {
			return fmt.Errorf("target workflow checkpoint lifetime differs from archived provider")
		}
		if _, err := binding.NativeSnapshotImportTime(); err != nil {
			return err
		}
		if err := validateSnapshotEvidence(manifest, original.Profile, evidenceRecord); err != nil {
			return err
		}
	} else if binding.NativeImportTime != "" {
		return fmt.Errorf("historical source commitment has a snapshot import time")
	}
	if checkpoint.Generation == origin.InitialGeneration {
		if err := driver.ValidateSourcePlaneInitialCheckpoint(driver.Checkpoint{
			Generation: checkpoint.Generation, Payload: checkpoint.Payload,
		}, provider); err != nil {
			return fmt.Errorf("workflow checkpoint origin differs from archived provider commitment: %w", err)
		}
	}
	return nil
}

func validateSnapshotEvidence(manifest dumpformat.Manifest, profile driver.RestoreImportProfile, record *driver.Record) error {
	var evidence nativeReverseEvidence
	if record == nil || !record.Ref.Branch.IsZero() || record.Kind != "restore-archive" ||
		json.Unmarshal(record.Body, &evidence) != nil || evidence.SourceStore != string(profile.SourceStoreID) ||
		evidence.ArchiveSHA256 != profile.ArchiveDigest || evidence.DerivedSHA256 != profile.DerivedDigest {
		return fmt.Errorf("source workflow snapshot lacks its original archive evidence")
	}
	file, ok := manifest.Files["blobs/"+profile.ArchiveDigest]
	if !ok || file.Size <= 0 || file.SHA256 != profile.ArchiveDigest {
		return fmt.Errorf("source workflow snapshot lacks its original archive blob")
	}
	if member, ok := evidence.Members["manifest.json"]; !ok || member.Size <= 0 {
		return fmt.Errorf("source workflow snapshot lacks its original archive manifest")
	}
	for _, files := range []map[string]dumpformat.File{evidence.Members, evidence.NativeCaptureFiles} {
		for _, member := range files {
			blob, found := manifest.Files["blobs/"+member.SHA256]
			if !found || !isDigest(member.SHA256) || blob != member {
				return fmt.Errorf("source workflow snapshot evidence blob %s differs or is missing", member.SHA256)
			}
		}
	}
	return nil
}

func rebindNativeReverseEvidence(record *driver.Record, incarnation, checkpointDigest string) error {
	if record.Ref.ID == driver.SourcePlaneCommitRecordID && record.Kind == "instance_config" {
		var binding driver.SourcePlaneCommitBindingV1
		if err := json.Unmarshal(record.Body, &binding); err != nil {
			return err
		}
		binding.Incarnation = incarnation
		binding.Revision = model.Natural64(1)
		for j := range binding.Providers {
			binding.Providers[j].Origin.Incarnation = incarnation
			if checkpointDigest != "" && binding.Providers[j].Provider.Namespace == driver.SourcePlaneWorkflowNamespaceV1 {
				binding.Providers[j].EnvelopeSHA256 = checkpointDigest
			}
		}
		body, err := json.Marshal(binding)
		if err != nil {
			return err
		}
		record.Body = body
	}
	if record.Ref.ID == "restore/archive" && record.Kind == "restore-archive" {
		var evidence nativeReverseEvidence
		if err := json.Unmarshal(record.Body, &evidence); err != nil {
			return err
		}
		if evidence.NativeIncarnation != "" {
			evidence.NativeIncarnation = incarnation
			if evidence.HistoryBinding != nil {
				evidence.HistoryBinding.Incarnation = incarnation
			}
			body, err := json.Marshal(evidence)
			if err != nil {
				return err
			}
			record.Body = body
		}
	}
	return nil
}

func rebindWorkflowCheckpointPayload(generation uint64, payload []byte, incarnation, expectedStore, expectedOriginalIncarnation string) ([]byte, error) {
	if err := dumpformat.ValidateNativeWorkflowCheckpointPayload(generation, payload); err != nil {
		return nil, err
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(payload, &envelope); err != nil || envelope == nil {
		return nil, fmt.Errorf("workflow checkpoint payload is not an object")
	}
	originRaw, present := envelope["sourceOrigin"]
	if !present {
		return append([]byte(nil), payload...), nil
	}
	var origin map[string]json.RawMessage
	if err := json.Unmarshal(originRaw, &origin); err != nil || origin == nil {
		return nil, fmt.Errorf("workflow checkpoint source origin is not an object")
	}
	var sourceStore string
	if rawStore, ok := origin["storeId"]; !ok || json.Unmarshal(rawStore, &sourceStore) != nil || sourceStore != expectedStore {
		return nil, fmt.Errorf("workflow checkpoint source store differs from native archive")
	}
	var sourceIncarnation string
	if rawIncarnation, ok := origin["incarnation"]; !ok || json.Unmarshal(rawIncarnation, &sourceIncarnation) != nil || sourceIncarnation != expectedOriginalIncarnation {
		return nil, fmt.Errorf("workflow checkpoint original incarnation differs from native archive")
	}
	updatedIncarnation, err := json.Marshal(incarnation)
	if err != nil {
		return nil, err
	}
	origin["incarnation"] = updatedIncarnation
	updated, err := json.Marshal(origin)
	if err != nil {
		return nil, err
	}
	envelope["sourceOrigin"] = updated
	return json.Marshal(envelope)
}

func restoreAdmissionError(err error) error {
	if err == nil || restoreInterrupted(err) {
		return err
	}
	var allocatorErr *driver.NativeAllocatorSnapshotError
	if errors.As(err, &allocatorErr) {
		reason := allocatorErr.Reason
		if reason.Validate() != nil {
			reason = driver.NativeAllocatorInventoryInvalid
		}
		details := map[string]any{"reason": string(reason)}
		return &model.Error{Data: model.ErrorData{Code: "restore_violation", Hint: err.Error(), Details: details}}
	}
	if errors.Is(err, driver.ErrRestoreTargetNotEmpty) {
		return &model.Error{Data: model.ErrorData{Code: "restore_requires_empty", Hint: "native restore target is initialized; restore requires a fully empty store"}}
	}
	return err
}

func markedRestoreError(err error) error {
	if restoreInterrupted(err) {
		return err
	}
	return restoreHistoryModelError(err)
}

func admitMarkedNativeFull(manifest dumpformat.Manifest, mode driver.RestoreHistoryMode) bool {
	_, history := manifest.Files[dumpformat.NativeMarkedHistoryMember]
	_, identity := manifest.Files[dumpformat.NativeIdentityMember]
	return manifest.Scope == "plug-native-store" && manifest.History == "full" && mode == driver.RestoreHistoryModeFull && history && identity
}

// Validate the supported profile independently of archive transport checksums.
func validateSupportedArchive(archive *dumpformat.Archive) error {
	if archive == nil {
		return fmt.Errorf("restore archive is nil")
	}
	manifest := archive.Manifest()
	if !archive.Native() {
		return fmt.Errorf("converter archive restore is unavailable; source disclosures and allocator state must be preserved by the converter boundary")
	}
	if manifest.NativeStoreID == "" || strings.TrimSpace(manifest.NativeStoreID) != manifest.NativeStoreID || strings.ContainsRune(manifest.NativeStoreID, '\x00') || manifest.StoreID != manifest.NativeStoreID {
		return fmt.Errorf("native archive requires canonical matching StoreID and NativeStoreID")
	}
	if manifest.History != "head" && !admitMarkedNativeFull(manifest, driver.RestoreHistoryModeFull) {
		return fmt.Errorf("native full-history restore is unavailable; source versions and changesets cannot be replayed by this driver")
	}
	if len(manifest.Projects) != 0 {
		return fmt.Errorf("native archive allocator state is unsupported; restore requires a head archive without project metadata")
	}
	if len(manifest.Warnings) != 0 {
		return fmt.Errorf("native archive disclosures are unsupported by this restore seam: %s", strings.Join(manifest.Warnings, "; "))
	}
	snapshot, err := decodeAllocatorSnapshot(archive)
	if err != nil {
		return err
	}
	if snapshot.StoreID != driver.StoreID(manifest.NativeStoreID) || snapshot.Incarnation != manifest.NativeIncarnation || snapshot.At.String() != manifest.NativeHead {
		return driver.NewNativeAllocatorSnapshotError(driver.NativeAllocatorSourceMismatch, fmt.Errorf("allocator snapshot does not match native manifest"))
	}
	if _, marked := manifest.Files[dumpformat.NativeIdentityMember]; marked {
		if _, replay := manifest.Files[dumpformat.NativeMarkedHistoryMember]; !replay {
			return fmt.Errorf("head restore cannot preserve the node identity registry and migration history without its retained publication")
		}
	}
	return nil
}

func decodeAllocatorSnapshot(archive *dumpformat.Archive) (driver.AllocatorSnapshot, error) {
	if archive == nil || !archive.Native() {
		return driver.AllocatorSnapshot{}, driver.NewNativeAllocatorSnapshotError(driver.NativeAllocatorSnapshotMissing, nil)
	}
	raw, ok := archive.NativeMember(dumpformat.NativeAllocatorMember)
	if !ok {
		return driver.AllocatorSnapshot{}, driver.NewNativeAllocatorSnapshotError(driver.NativeAllocatorSnapshotMissing, nil)
	}
	manifest := archive.Manifest()
	if manifest.NativeAllocatorProfile != driver.NativeAllocatorVersion {
		return driver.AllocatorSnapshot{}, driver.NewNativeAllocatorSnapshotError(driver.NativeAllocatorProfileUnsupported, nil)
	}
	if manifest.NativeAllocatorDigest != memberDigest(raw) {
		return driver.AllocatorSnapshot{}, driver.NewNativeAllocatorSnapshotError(driver.NativeAllocatorDigestMismatch, nil)
	}
	snapshot, err := driver.DecodeAllocatorSnapshot(raw)
	if err != nil {
		return driver.AllocatorSnapshot{}, err
	}
	return snapshot, nil
}

func restoreRecords(archive *dumpformat.Archive) ([]driver.Record, error) {
	if archive.Native() {
		if err := validateNativeHistory(archive); err != nil {
			return nil, err
		}
		data, ok := archive.NativeMember("records/native.ndjson")
		if !ok {
			return nil, fmt.Errorf("native archive has no records")
		}
		manifest := archive.Manifest()
		_, marked := manifest.Files[dumpformat.NativeMarkedHistoryMember]
		records, err := decodeNativeRecords(data, marked)
		if err != nil {
			return nil, err
		}
		head, _ := strconv.ParseUint(manifest.NativeHead, 10, 64)
		for _, record := range records {
			revision, err := record.Revision.Uint64()
			if err != nil || record.Revision.IsZero() || revision > head {
				return nil, fmt.Errorf("native record has invalid revision")
			}
		}
		// Native publication bypasses the ordinary Writer, so apply the same
		// document/ontology field rules before apply can open a transaction or
		// mutate allocator state. The validator names the offending record and
		// the caller maps it to the typed restore_violation envelope.
		if !marked {
			if err := service.ValidateNativeRestoreRecords(records); err != nil {
				return nil, err
			}
		}
		return records, nil
	}
	var result []driver.Record
	seen := map[string]bool{}
	for _, kind := range []string{"bead", "edge", "comment", "memory", "config", "beads-archive"} {
		for _, source := range archive.Records(kind) {
			ref := model.RefByID(source.ID, model.Natural64(0))
			key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
			if err != nil {
				return nil, err
			}
			if seen[key] {
				return nil, fmt.Errorf("duplicate restore record %s", source.ID)
			}
			seen[key] = true
			body := source.Body
			if kind == "bead" {
				body, err = convertBead(source)
				if err != nil {
					return nil, err
				}
			}
			encoded, err := json.Marshal(body)
			if err != nil {
				return nil, err
			}
			result = append(result, driver.Record{Ref: ref, Kind: kind, Body: encoded})
		}
	}
	sort.Slice(result, func(i, j int) bool { return recordSortKey(result[i]) < recordSortKey(result[j]) })
	return result, nil
}

func validateNativeHistory(archive *dumpformat.Archive) error {
	manifest := archive.Manifest()
	head, err := strconv.ParseUint(manifest.NativeHead, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid native archive head")
	}
	versionsData, ok := archive.NativeMember("versions.ndjson")
	if !ok {
		return fmt.Errorf("native archive has no versions")
	}
	seenVersions := map[string]bool{}
	for _, line := range nativeLines(versionsData) {
		var version driver.Version
		if err := decodeNativeLine(line, &version); err != nil {
			return fmt.Errorf("invalid native version: %w", err)
		}
		if err := version.Ref.Validate(); err != nil {
			return fmt.Errorf("invalid native version identity")
		}
		revision, revisionErr := version.Revision.Uint64()
		if revisionErr != nil || version.Revision.IsZero() {
			return fmt.Errorf("invalid native version identity")
		}
		if revision > head {
			return fmt.Errorf("native version is beyond archive head")
		}
		key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &version.Ref})
		if err != nil {
			return err
		}
		key += "\x00" + version.Revision.String()
		if seenVersions[key] {
			return fmt.Errorf("duplicate native version")
		}
		seenVersions[key] = true
		if version.Deleted && (len(version.Body) != 0 || len(version.Patch) != 0) {
			return fmt.Errorf("native tombstone carries a body")
		}
		if !version.Deleted && version.Base && !json.Valid(version.Body) {
			return fmt.Errorf("native base version has invalid body")
		}
		if !version.Deleted && !version.Base && (len(version.Patch) == 0 || !json.Valid(version.Patch)) {
			return fmt.Errorf("native patch version is empty")
		}
	}
	changesetsData, ok := archive.NativeMember("changesets.ndjson")
	if !ok {
		return fmt.Errorf("native archive has no changesets")
	}
	var lastRevision uint64
	allocationAudit, err := readAllocationHistory(archive)
	if err != nil {
		return err
	}
	seenChangesets := map[string]bool{}
	for _, line := range nativeLines(changesetsData) {
		var changeset model.Changeset
		if err := decodeNativeLine(line, &changeset); err != nil {
			return fmt.Errorf("invalid native changeset: %w", err)
		}
		changesetRevision, revisionErr := changeset.Revision.Uint64()
		if revisionErr != nil || changeset.Revision.IsZero() || changesetRevision > head || changeset.Incarnation != manifest.NativeIncarnation || !changeset.Branch.IsZero() {
			return fmt.Errorf("invalid native changeset identity")
		}
		if lastRevision != 0 && changesetRevision <= lastRevision {
			return fmt.Errorf("native changesets are not strictly ordered")
		}
		lastRevision = changesetRevision
		if err := allocationAudit.check(changeset, changesetRevision); err != nil {
			return err
		}
		if seenChangesets[changeset.Revision.String()] {
			return fmt.Errorf("duplicate native changeset")
		}
		seenChangesets[changeset.Revision.String()] = true
		for _, change := range changeset.Changes {
			if err := change.Ref.Validate(); err != nil {
				return fmt.Errorf("invalid native changeset record reference")
			}
			fromRevision, fromErr := change.FromRevision.Uint64()
			if fromErr != nil || fromRevision >= changesetRevision {
				return fmt.Errorf("invalid native changeset record reference")
			}
		}
	}
	if manifest.History == "full" {
		if err := allocationAudit.complete(); err != nil {
			return err
		}
	}
	_, retainCutover := manifest.Files[dumpformat.NativeMarkedHistoryMember]
	if manifest.History == "head" && len(seenChangesets) != 0 && !retainCutover {
		return fmt.Errorf("head-only native archive contains changesets")
	}
	return nil
}

func nativeLines(data []byte) [][]byte {
	data = bytes.TrimSuffix(data, []byte{'\n'})
	if len(data) == 0 {
		return nil
	}
	return bytes.Split(data, []byte{'\n'})
}

func decodeNativeLine(line []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func decodeNativeRecords(data []byte, marked bool) ([]driver.Record, error) {
	var result []driver.Record
	seen := map[string]bool{}
	for _, line := range nativeLines(data) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		record, err := decodeNativeRecordImage(line, false, marked)
		if err != nil {
			return nil, err
		}

		key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &record.Ref})
		if err != nil || seen[key] {
			return nil, fmt.Errorf("duplicate or invalid native record")
		}
		seen[key] = true
		result = append(result, record)
	}
	sort.Slice(result, func(i, j int) bool { return recordSortKey(result[i]) < recordSortKey(result[j]) })
	return result, nil
}

func decodeNativeRecordForArchive(line []byte, streamed bool) (driver.Record, error) {
	return decodeNativeRecordImage(line, streamed, false)
}

func decodeNativeRecordImage(line []byte, streamed, marked bool) (driver.Record, error) {
	var value nativeRecord
	if err := decodeNativeLine(line, &value); err != nil || value.Kind == "" || !json.Valid(value.Body) {
		return driver.Record{}, fmt.Errorf("invalid native record")
	}
	if err := value.Ref.Validate(); err != nil {
		return driver.Record{}, err
	}
	if !(streamed && driver.IsNativeHeadHistoryMarker(value.Ref, value.Kind)) {
		var body map[string]json.RawMessage
		if err := json.Unmarshal(value.Body, &body); err != nil || body == nil {
			return driver.Record{}, fmt.Errorf("native record body must be an object")
		}
	}
	// A native head image carries the stored protected source, not an
	// asserted runtime snapshot. Validate both identity and source before
	// apply can open a publication transaction, preserving its raw body.
	ontologyID := value.Ref.IsID() && (value.Ref.ID == "ontology" || strings.HasPrefix(value.Ref.ID, "ontology/"))
	if value.Kind == "ontology" || ontologyID {
		if value.Kind != "ontology" || !ontologyID || !value.Ref.Branch.IsZero() {
			return driver.Record{}, fmt.Errorf("native ontology requires a protected branch-zero ontology ID and kind")
		}
		source, err := service.DecodeOntologySource(value.Body)
		if err != nil {
			return driver.Record{}, fmt.Errorf("invalid native ontology source: %w", err)
		}
		compile := source.Compile
		if marked {
			compile = source.Candidate
		}
		if _, problems := compile(value.Revision); len(problems) != 0 {
			if problem := problems[0]; problem.Code == model.CodeUnsupported {
				return driver.Record{}, fmt.Errorf("native ontology source does not compile: %s: %s", problem.Path, problem.Message)
			}
			return driver.Record{}, fmt.Errorf("native ontology source does not compile")
		}
	}
	return driver.Record{Ref: value.Ref, Kind: value.Kind, Revision: value.Revision, Body: value.Body}, nil
}

func recordSortKey(record driver.Record) string {
	key, _ := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &record.Ref})
	return key
}

func convertBead(source dumpformat.Record) (map[string]any, error) {
	if source.ID == "" {
		return nil, fmt.Errorf("bead ID is required")
	}
	typ, _ := source.Body["type"].(string)
	if typ == "" {
		typ = "issue"
	}
	project := source.Project
	if project == "" {
		project, _ = source.Body["project"].(string)
	}
	fields := map[string]any{}
	for key, value := range source.Body {
		if key == "id" || key == "type" || key == "project" {
			continue
		}
		fields[key] = value
	}
	if _, ok := fields["status"]; !ok {
		category, _ := fields["status_category"].(string)
		status := map[string]string{"unstarted": "todo", "started": "in_progress", "completed": "done", "canceled": "canceled", "backlog": "backlog"}[category]
		if status == "" {
			status = "todo"
		}
		if result, _ := fields["result"].(string); category == "completed" && result == "failure" {
			status = "failed"
		}
		fields["status"] = status
	}
	doc := pipeline.Document{ID: source.ID, Type: typ, Project: project, Fields: fields}
	return documentMap(doc)
}

func documentMap(doc pipeline.Document) (map[string]any, error) {
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var value map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func restoreLocks(records []driver.Record, ancestorPlan *nativeAncestorPlan, allocatorSnapshot driver.AllocatorSnapshot, replay *markedReplay) ([]driver.LockRequest, []driver.Sentinel, error) {
	byKey := map[string]driver.LockRequest{}
	sentinelSet := map[driver.Sentinel]bool{}
	add := func(key driver.LockKey, mode driver.LockMode) error {
		encoded, err := driver.EncodeLockKey(key)
		if err != nil {
			return err
		}
		byKey[encoded] = driver.LockRequest{Key: key, Mode: mode}
		return nil
	}
	for _, record := range records {
		ref := record.Ref
		if err := add(driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, driver.LockUpdate); err != nil {
			return nil, nil, err
		}
		if record.Kind == "bead" {
			sentinel, err := driver.NewBeadSentinel(ref.ID)
			if err != nil {
				return nil, nil, err
			}
			sentinelSet[sentinel] = true
		}
	}
	if replay != nil {
		for _, row := range replay.plan.Rows {
			ref := row.Record.Ref
			if err := add(driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, driver.LockUpdate); err != nil {
				return nil, nil, err
			}
		}
		for _, row := range replay.plan.Identity {
			if err := add(row.Key, driver.LockUpdate); err != nil {
				return nil, nil, err
			}
		}
	}
	nativeLock, err := driver.NativeAllocatorRestoreLock()
	if err != nil {
		return nil, nil, err
	}
	if err := add(nativeLock, driver.LockUpdate); err != nil {
		return nil, nil, err
	}
	for _, project := range allocatorSnapshot.Inventory.Projects {
		lock, err := driver.AllocatorLock(project.Prefix)
		if err != nil {
			return nil, nil, err
		}
		if err := add(lock, driver.LockUpdate); err != nil {
			return nil, nil, err
		}
	}
	if ancestorPlan != nil {
		if err := add(pipeline.GraphValidityLockKey(), driver.LockUpdate); err != nil {
			return nil, nil, err
		}
		for _, lock := range ancestorPlan.locks {
			if err := add(lock.Key, lock.Mode); err != nil {
				return nil, nil, err
			}
		}
		for _, sentinel := range ancestorPlan.sentinels {
			sentinelSet[sentinel] = true
		}
	}
	sentinelSet[driver.SentinelGraphBlocking] = true
	for sentinel := range sentinelSet {
		if err := add(driver.LockKey{Kind: driver.LockSentinel, Sentinel: sentinel}, driver.LockUpdate); err != nil {
			return nil, nil, err
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	locks := make([]driver.LockRequest, 0, len(keys))
	for _, key := range keys {
		locks = append(locks, byKey[key])
	}
	if err := driver.ValidateLockSet(locks); err != nil {
		return nil, nil, err
	}
	sentinels := make([]driver.Sentinel, 0, len(sentinelSet))
	for sentinel := range sentinelSet {
		sentinels = append(sentinels, sentinel)
	}
	sort.Slice(sentinels, func(i, j int) bool { return string(sentinels[i]) < string(sentinels[j]) })
	return locks, sentinels, nil
}

func lockKeysOnly(locks []driver.LockRequest) []driver.LockKey {
	keys := make([]driver.LockKey, len(locks))
	for i, lock := range locks {
		keys[i] = lock.Key
	}
	return keys
}
