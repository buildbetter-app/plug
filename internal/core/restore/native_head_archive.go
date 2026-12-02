package restore

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const (
	nativeHeadCopyBytes     = 1 << 20
	nativeHeadRecordBytes   = driver.NativeHeadRecordBytes
	nativeHeadIndexBytes    = 4 << 20
	nativeHeadRecordsMember = "records/native.ndjson"
)

type nativeHeadMember struct {
	size int64
	open func() (io.ReadCloser, error)
}

func nativeHeadBytesMember(raw []byte) nativeHeadMember {
	return nativeHeadMember{int64(len(raw)), func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	}}
}

// WriteNativeHead writes a live-size native head image. The record stream is
// staged on disk and the archive is emitted incrementally, so the 2 GiB typed
// ceiling does not become a single RPC or heap allocation.
func WriteNativeHead(ctx context.Context, store driver.Store, out io.Writer) (dumpformat.Manifest, error) {
	fail := func(err error) (dumpformat.Manifest, error) { return dumpformat.Manifest{}, err }
	ctx = driver.WithNativeReverseRead(ctx)
	source, err := openNativeDumpSource(ctx, store)
	if err != nil {
		return fail(err)
	}
	defer source.reader.Close()
	return writeNativeHeadFromSource(ctx, store, source, out)
}

func writeNativeHeadFromSource(ctx context.Context, store driver.Store, source nativeDumpSource, out io.Writer) (dumpformat.Manifest, error) {
	fail := func(err error) (dumpformat.Manifest, error) { return dumpformat.Manifest{}, err }
	records, err := openArchiveSpool("plug-native-head-records-*")
	if err != nil {
		return fail(err)
	}
	defer closeArchiveFile(records)
	members := map[string]nativeHeadMember{
		dumpformat.NativeAllocatorMember: nativeHeadBytesMember(source.allocatorData),
		"config/sources.json":            nativeHeadBytesMember([]byte("{\"source\":\"plug\",\"history\":\"head\"}\n")),
		"versions.ndjson":                nativeHeadBytesMember(nil),
		"changesets.ndjson":              nativeHeadBytesMember(nil),
	}
	recordMember, count, err := stageNativeHeadRecords(ctx, source, records, members)
	if err != nil {
		return fail(err)
	}
	members[nativeHeadRecordsMember] = recordMember
	if source.workflowCheckpoint != nil {
		checkpointData, checkpointErr := dumpformat.EncodeNativeWorkflowCheckpoint(*source.workflowCheckpoint)
		if checkpointErr != nil {
			return fail(checkpointErr)
		}
		if len(checkpointData) > dumpformat.MaxNativeWorkflowCheckpointMemberBytes {
			return fail(fmt.Errorf("native workflow checkpoint member exceeds buffer bound"))
		}
		members[dumpformat.NativeWorkflowCheckpointMember] = nativeHeadBytesMember(checkpointData)
	}
	epoch, epochErr := scopemigration.IdentityEpoch(ctx, store, source.reader)
	if epochErr != nil {
		return fail(epochErr)
	}
	if epoch != nil {
		rows, rowsErr := source.reader.DerivedRows(ctx, driver.DerivedReferenceIndex, "identity/v1/")
		if rowsErr != nil {
			return fail(rowsErr)
		}
		identityData, _, identityErr := dumpformat.EncodeNativeIdentityMember(rows, source.meta.Head)
		if identityErr != nil {
			return fail(identityErr)
		}
		if len(identityData) > dumpformat.MaxNativeHeadIdentityBytes {
			return fail(fmt.Errorf("native identity member exceeds buffer bound"))
		}
		members[dumpformat.NativeIdentityMember] = nativeHeadBytesMember(identityData)
	}
	paths := make([]string, 0, len(members))
	files := make(map[string]dumpformat.File, len(members))
	placeholder := memberDigest(nil)
	for path, member := range members {
		paths = append(paths, path)
		files[path] = dumpformat.File{SHA256: placeholder, Size: member.size}
	}
	sort.Strings(paths)
	manifest := nativeDumpManifest(source, "head", placeholder, files, count, 0, 0)
	bound, err := json.Marshal(manifest)
	if err != nil {
		return fail(err)
	}
	archiveSize := int64(1024) + nativeTarMemberSize(int64(len(bound)+1))
	var materialBytes int64
	for path, member := range members {
		archiveSize += nativeTarMemberSize(member.size)
		if path == dumpformat.NativeWorkflowCheckpointMember && member.size > int64(dumpformat.MaxNativeWorkflowCheckpointMemberBytes) {
			return fail(fmt.Errorf("native workflow checkpoint member exceeds buffer bound"))
		}
		if !strings.HasPrefix(path, "blobs/") {
			materialBytes += member.size
		}
	}
	if archiveSize > dumpformat.MaxNativeHeadArchiveBytes {
		return fail(&ArchiveTooLargeError{ArchiveBytes: archiveSize, LimitBytes: dumpformat.MaxNativeHeadArchiveBytes})
	}
	if len(bound)+1 > dumpformat.MaxNativeHeadManifestBytes ||
		len(source.allocatorData) > dumpformat.MaxNativeHeadManifestBytes || materialBytes > dumpformat.MaxNativeHeadArchiveBytes {
		return fail(fmt.Errorf("native head archive metadata or material image exceeds buffer bound"))
	}

	body, err := openArchiveSpool("plug-native-head-members-*")
	if err != nil {
		return fail(err)
	}
	defer closeArchiveFile(body)
	buf := make([]byte, nativeHeadCopyBytes)
	nativeHash := sha256.New()
	tw := tar.NewWriter(body)
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		member := members[path]
		if err := writeNativeHeadHeader(tw, path, member.size); err != nil {
			return fail(err)
		}
		_, _ = io.WriteString(nativeHash, path)
		memberHash := sha256.New()
		r, err := member.open()
		if err != nil {
			return fail(err)
		}
		n, copyErr := io.CopyBuffer(io.MultiWriter(tw, nativeHash, memberHash), r, buf)
		if err := errors.Join(copyErr, r.Close()); err != nil {
			return fail(err)
		}
		digest := hex.EncodeToString(memberHash.Sum(nil))
		if n != member.size || strings.HasPrefix(path, "blobs/") && strings.TrimPrefix(path, "blobs/") != digest {
			return fail(fmt.Errorf("native head archive member %q differs from its commitment", path))
		}
		files[path] = dumpformat.File{SHA256: digest, Size: n}
	}
	if err := tw.Close(); err != nil {
		return fail(err)
	}
	manifest.NativeDigest = hex.EncodeToString(nativeHash.Sum(nil))
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		return fail(err)
	}
	if len(manifestRaw) != len(bound) {
		return fail(fmt.Errorf("native head archive manifest size changed"))
	}
	if _, err := body.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	// The body stage already has the final two tar end blocks. Flush only the
	// manifest header, bytes and padding before copying the staged suffix.
	prefix := tar.NewWriter(out)
	if err := writeNativeHeadHeader(prefix, "manifest.json", int64(len(manifestRaw)+1)); err != nil {
		return fail(err)
	}
	if _, err := prefix.Write(append(manifestRaw, '\n')); err != nil {
		return fail(err)
	}
	if err := prefix.Flush(); err != nil {
		return fail(err)
	}
	if _, err := io.CopyBuffer(out, nativeArchiveInput{ctx, body}, buf); err != nil {
		return fail(err)
	}
	return manifest, nil
}

type nativeArchiveInput struct {
	ctx    context.Context
	reader io.Reader
}

func (r nativeArchiveInput) Read(dst []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(dst)
}

func nativeTarMemberSize(size int64) int64 {
	return 512 + (size+511)/512*512
}

func writeNativeHeadHeader(tw *tar.Writer, name string, size int64) error {
	return tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size,
		Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR})
}

type nativeRecordSpan struct {
	key         string
	start, size int64
}

// Snapshot scans one record at a time. Keep only the canonical sort index in
// memory, so retained bodies never accumulate while preparing the tar.
func stageNativeHeadRecords(ctx context.Context, s nativeDumpSource, records *os.File, members map[string]nativeHeadMember) (nativeHeadMember, int, error) {
	fail := func(err error) (nativeHeadMember, int, error) {
		return nativeHeadMember{}, 0, err
	}
	binding, err := driver.GetNativeHeadRecords(ctx, s.reader, []model.Ref{
		model.RefByID(nativeImportBindingID, model.Natural64(0)),
		model.RefByID(driver.SourcePlaneCommitRecordID, model.Natural64(0)),
		model.RefByID("restore/archive", model.Natural64(0)),
	})
	if err != nil {
		return fail(err)
	}
	var bound []nativeRecord
	for _, row := range binding {
		bound = append(bound, nativeRecord{Ref: row.Ref, Kind: row.Kind, Body: row.Body})
	}
	history, importTime, err := nativeDumpImportEvidence(ctx, s.reader, bound, s.workflowCheckpoint != nil)
	if err != nil {
		return fail(err)
	}
	seen := make(map[string]bool)
	var offset, indexBytes int64
	var index []nativeRecordSpan
	var digests map[string]bool
	var joined bool
	var materialBytes int64
	var scanIndex uint64
	visit := func(row driver.Record) error {
		elementIndex := scanIndex
		scanIndex++
		if err := driver.CheckReverseRecordJSON(row.Ref, row.Kind, row.Body, 1); err != nil {
			return driver.LocateReverseJSONLimit(err, nativeHeadRecordsMember, "$.body", elementIndex)
		}
		if !json.Valid(row.Body) {
			return fmt.Errorf("native head archive record has invalid JSON")
		}
		record := nativeRecord{Ref: row.Ref, Kind: row.Kind, Revision: row.Revision, Body: row.Body}
		if record.Ref.IsID() && record.Ref.Branch.IsZero() {
			record.Ref.Branch = model.Natural64(0)
		}
		key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &record.Ref})
		if err != nil {
			return err
		}
		indexBytes += int64(len(key) + 96)
		if indexBytes > nativeHeadIndexBytes || seen[key] {
			return fmt.Errorf("duplicate native head record or exhausted record index")
		}
		seen[key] = true
		bindNativeDumpRecord(&record, s.meta, history, importTime)
		materialBytes += int64(len(record.Body))
		if materialBytes > dumpformat.MaxNativeHeadArchiveBytes {
			return &ArchiveTooLargeError{ArchiveBytes: materialBytes, LimitBytes: dumpformat.MaxNativeHeadArchiveBytes}
		}
		if record.Ref.ID == "restore/archive" {
			digests, joined = nativeRestoreEvidenceDigests([]nativeRecord{record}, importTime != "")
		}
		size, err := writeNativeHeadRecord(records, record)
		if err != nil {
			return driver.LocateReverseJSONLimit(err, nativeHeadRecordsMember, "$", elementIndex)
		}
		indexBytes += int64(len(key) + 64)
		if indexBytes > nativeHeadIndexBytes {
			return fmt.Errorf("native head archive record inventory exceeds its bound")
		}
		if offset+size > dumpformat.MaxNativeHeadArchiveBytes {
			return &ArchiveTooLargeError{ArchiveBytes: offset + size, LimitBytes: dumpformat.MaxNativeHeadArchiveBytes}
		}
		index = append(index, nativeRecordSpan{key, offset, size})
		offset += size
		return nil
	}
	if err := visitNativeHead(ctx, s.reader, driver.NativeHeadStorageRowBytes, visit); err != nil {
		return fail(err)
	}
	if err := collectNativeEvidenceMembers(ctx, s.reader, digests, joined || importTime != "", members, dumpformat.MaxNativeHeadArchiveBytes); err != nil {
		return fail(err)
	}
	sort.Slice(index, func(i, j int) bool { return index[i].key < index[j].key })

	member := nativeHeadMember{offset, func() (io.ReadCloser, error) {
		return io.NopCloser(&nativeHeadRecordReader{file: records, spans: index}), nil
	}}
	return member, len(index), nil
}

func visitNativeHead(ctx context.Context, reader driver.Reader, maxBytes int, visit func(driver.Record) error) error {
	if scanner, ok := reader.(driver.NativeHeadRecordScanner); ok {
		visited := false
		err := scanner.VisitNativeHeadRecords(ctx, maxBytes, func(record driver.Record) error {
			visited = true
			return visit(record)
		})
		if visited || !errors.Is(err, driver.ErrUnsupported) {
			return err
		}
	}
	var cursor *driver.Cursor
	for {
		page, err := reader.Query(ctx, driver.Query{Limit: 1, Cursor: cursor})
		if err != nil {
			return err
		}
		for _, row := range page.Items {
			if err := visit(row); err != nil {
				return err
			}
		}
		if page.NextCursor == nil {
			return nil
		}
		if reflect.DeepEqual(cursor, page.NextCursor) {
			return fmt.Errorf("native head archive cursor did not advance")
		}
		cursor = page.NextCursor
	}
}

// Preserve an existing single-line record body verbatim. JSON whitespace
// inside a body belongs to its persisted image and need not be reformatted.
func writeNativeHeadRecord(out io.Writer, record nativeRecord) (int64, error) {
	body := record.Body
	if bytes.IndexByte(body, '\n') >= 0 {
		var compact bytes.Buffer
		if err := json.Compact(&compact, body); err != nil {
			return 0, err
		}
		body = compact.Bytes()
	}
	if err := driver.CheckReverseRecordJSON(record.Ref, record.Kind, body, 1); err != nil {
		return 0, err
	}
	record.Body = nil
	envelope, err := json.Marshal(record)
	if err != nil {
		return 0, err
	}
	prefix := envelope[:len(envelope)-len("null}")]
	size := len(prefix) + len(body) + 1
	if size > nativeHeadRecordBytes {
		return 0, &driver.ReverseJSONLimitError{Resource: "value_bytes", Measured: uint64(size), Limit: nativeHeadRecordBytes}
	}
	for _, chunk := range [][]byte{prefix, body, []byte("}\n")} {
		if _, err := out.Write(chunk); err != nil {
			return 0, err
		}
	}
	return int64(size + 1), nil
}

type nativeHeadRecordReader struct {
	file  *os.File
	spans []nativeRecordSpan
}

func (r *nativeHeadRecordReader) Read(p []byte) (int, error) {
	if len(r.spans) == 0 {
		return 0, io.EOF
	}
	span := &r.spans[0]
	n, err := r.file.ReadAt(p[:min(int64(len(p)), span.size)], span.start)
	// This reader is opened only once and owns the mutable span iterator.
	span.start += int64(n)
	span.size -= int64(n)
	if span.size == 0 {
		r.spans = r.spans[1:]
	}
	return n, err
}

func collectNativeEvidenceMembers(ctx context.Context, reader driver.Reader, digests map[string]bool, required bool, members map[string]nativeHeadMember, memberLimit int64) error {
	if len(digests) == 0 {
		if required {
			return fmt.Errorf("native source snapshot lacks its original archive evidence")
		}
		return nil
	}
	streams, ok := reader.(driver.BlobStreamReader)
	if !ok {
		return fmt.Errorf("%w: native head archive requires snapshot blob streams", driver.ErrUnsupported)
	}
	for digest := range digests {
		hash := driver.Hash(digest)
		r, size, err := streams.OpenBlob(ctx, hash)
		if errors.Is(err, driver.ErrNotFound) && !required {
			continue
		}
		if err != nil {
			return err
		}
		if err := r.Close(); err != nil {
			return err
		}
		if size < 0 {
			return fmt.Errorf("native evidence blob has negative size")
		}
		if size > memberLimit {
			return &ArchiveTooLargeError{ArchiveBytes: size, LimitBytes: memberLimit}
		}
		members["blobs/"+digest] = nativeHeadMember{size, func() (io.ReadCloser, error) {
			r, actual, err := streams.OpenBlob(ctx, hash)
			if err == nil && actual != size {
				return nil, errors.Join(fmt.Errorf("native head archive evidence member size changed"), r.Close())
			}
			return r, err
		}}
	}
	return nil
}

func nativeHeadBlobSource(stream *dumpformat.NativeHeadStream) driver.NativeRestoreBlobSource {
	manifest := stream.Archive.Manifest()
	var paths []string
	for path := range manifest.Files {
		if strings.HasPrefix(path, "blobs/") {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	var blobs driver.NativeRestoreBlobSource
	if len(paths) != 0 {
		blobs = func(write func(driver.Hash, int64, io.Reader) error) error {
			for _, path := range paths {
				r, ok := stream.Member(path)
				if !ok {
					return fmt.Errorf("validated native head blob missing")
				}
				if err := write(driver.Hash(strings.TrimPrefix(path, "blobs/")), r.Size(), r); err != nil {
					return err
				}
			}
			return nil
		}
	}
	return blobs
}

// visitNativeStreamRecords validates and visits one decoded record at a time.
// The callback must finish with the record before the next record body is
// decoded, keeping the large native head restore's body working set bounded.
func visitNativeStreamRecords(ctx context.Context, stream *dumpformat.NativeHeadStream, materialLimit int64, visit func(driver.Record, uint64) error) error {
	raw, ok := stream.Member(nativeHeadRecordsMember)
	if !ok {
		return fmt.Errorf("native head records member missing")
	}
	manifest := stream.Archive.Manifest()
	head, err := strconv.ParseUint(manifest.NativeHead, 10, 64)
	if err != nil {
		return err
	}
	if size := raw.Size(); size > 0 {
		var last [1]byte
		if _, err := raw.ReadAt(last[:], size-1); err != nil || last[0] != '\n' {
			return fmt.Errorf("unterminated native head records member")
		}
	}
	hash := sha256.New()
	scan := bufio.NewScanner(io.TeeReader(nativeArchiveInput{ctx, raw}, hash))
	// Leave one byte for the delimiter or the first byte over the limit.
	scan.Buffer(make([]byte, 32<<10), nativeHeadRecordBytes+1)
	scan.Split(scanNativeHeadRecord)
	seen := map[string]bool{}
	var indexBytes, materialBytes int64
	var count uint64
	for scan.Scan() {
		if count == uint64(manifest.RecordCount) {
			return fmt.Errorf("native head record count differs")
		}
		line := scan.Bytes()
		if int64(len(line))+int64(materialBytes) > materialLimit {
			return fmt.Errorf("native material image exceeds buffer bound")
		}
		if err := dumpformat.ValidateNativeHeadRecord(line); err != nil {
			return driver.LocateReverseJSONLimit(err, nativeHeadRecordsMember, "$", count)
		}
		record, err := decodeNativeRecordForArchive(line, true)
		if err != nil {
			return err
		}
		key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &record.Ref})
		revision, revisionErr := record.Revision.Uint64()
		indexBytes += int64(len(key) + 128)
		if err != nil || seen[key] || revisionErr != nil || revision == 0 || revision > head || indexBytes > nativeHeadIndexBytes {
			return fmt.Errorf("invalid, duplicate, or oversized native head record inventory")
		}
		seen[key] = true
		materialBytes += int64(len(record.Body))
		if err := visit(record, count); err != nil {
			return err
		}
		count++
	}
	if err := scan.Err(); err != nil {
		return driver.LocateReverseJSONLimit(err, nativeHeadRecordsMember, "$", count)
	}
	if count != uint64(manifest.RecordCount) || hex.EncodeToString(hash.Sum(nil)) != manifest.Files[nativeHeadRecordsMember].SHA256 {
		return fmt.Errorf("native head record count or checksum differs")
	}
	return nil
}

func scanNativeHeadRecord(data []byte, atEOF bool) (int, []byte, error) {
	if len(data) > nativeHeadRecordBytes && bytes.IndexByte(data[:nativeHeadRecordBytes+1], '\n') < 0 {
		return 0, nil, &driver.ReverseJSONLimitError{Resource: "value_bytes", Measured: nativeHeadRecordBytes + 1, Limit: nativeHeadRecordBytes}
	}
	return bufio.ScanLines(data, atEOF)
}
