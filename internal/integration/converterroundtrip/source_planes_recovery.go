package converterroundtrip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/sourceprovenance"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// RecoverBoundSourceImport discovers only the protected binding, then verifies
// the original receipt, retained archive and current joint namespace through
// RecoverImport. The returned profile is detached data, never caller authority.
func RecoverBoundSourceImport(ctx context.Context, target driver.Store) (driver.RestoreImportProfile, Report, bool, error) {
	meta, err := target.Meta(ctx)
	if err != nil {
		return driver.RestoreImportProfile{}, Report{}, false, err
	}
	r, err := target.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return driver.RestoreImportProfile{}, Report{}, false, err
	}
	rows, readErr := driver.GetNativeHeadRecords(ctx, r, []model.Ref{model.RefByID(importBindingRecordID, model.Natural64(0)), model.RefByID(driver.SourcePlaneCommitRecordID, model.Natural64(0))})
	closeErr := r.Close()
	if readErr != nil {
		return driver.RestoreImportProfile{}, Report{}, false, readErr
	}
	if closeErr != nil {
		return driver.RestoreImportProfile{}, Report{}, false, closeErr
	}
	if len(rows) == 0 {
		return driver.RestoreImportProfile{}, Report{}, false, nil
	}
	var binding importBindingEvidence
	var bindingRows []driver.Record
	for _, row := range rows {
		if row.Ref.ID == importBindingRecordID {
			bindingRows = append(bindingRows, row)
		}
	}
	if len(bindingRows) != 1 || bindingRows[0].Kind != "instance_config" || json.Unmarshal(bindingRows[0].Body, &binding) != nil {
		return driver.RestoreImportProfile{}, Report{}, false, driver.ErrRestoreBindingMismatch{Field: "source.importBinding"}
	}
	profile, err := binding.Profile.Detached()
	if err != nil {
		return driver.RestoreImportProfile{}, Report{}, false, err
	}
	if profile.SourcePlanes == nil {
		return driver.RestoreImportProfile{}, Report{}, false, nil
	}
	var commitRows []driver.Record
	for _, row := range rows {
		if row.Ref.ID == driver.SourcePlaneCommitRecordID {
			commitRows = append(commitRows, row)
		}
	}
	if len(commitRows) != 1 || commitRows[0].Kind != "instance_config" {
		return driver.RestoreImportProfile{}, Report{}, false, driver.ErrRestoreBindingMismatch{Field: "source.commitBinding"}
	}
	var commitBinding driver.SourcePlaneCommitBindingV1
	if json.Unmarshal(commitRows[0].Body, &commitBinding) != nil {
		return driver.RestoreImportProfile{}, Report{}, false, driver.ErrRestoreBindingMismatch{Field: "source.commitBinding"}
	}
	if commitBinding.StoreID != meta.StoreID || commitBinding.Incarnation != meta.Incarnation {
		// A native dump/restore preserves the original source binding for
		// reverse provenance. Its store incarnation cannot authorize live
		// provider adoption on this restored store.
		return driver.RestoreImportProfile{}, Report{}, false, nil
	}
	request, err := profile.RequestHash()
	if err != nil || request != binding.RequestHash {
		return driver.RestoreImportProfile{}, Report{}, false, driver.ErrRestoreBindingMismatch{Field: "requestHash"}
	}
	report, err := RecoverImport(ctx, target, profile, Verification{ArchiveSHA256: profile.ArchiveDigest, DerivedSHA256: profile.DerivedDigest})
	return profile, report, true, err
}

func recoverSourceImport(ctx context.Context, target driver.Store, profile driver.RestoreImportProfile, check Verification, prepared ...*receivingEvidence) (Report, error) {
	capability, ok := target.(driver.SourcePlaneSnapshotStore)
	if !ok {
		return Report{}, driver.ErrUnsupported
	}
	bound, err := profile.Detached()
	if err != nil || bound.SourcePlanes == nil || check.ArchiveSHA256 != bound.ArchiveDigest || check.DerivedSHA256 != bound.DerivedDigest {
		return Report{}, driver.ErrRestoreBindingMismatch{Field: "verification.digest"}
	}
	plan, err := bound.SourcePlanes.Plan()
	if err != nil || len(plan.Providers) != 1 {
		return Report{}, driver.ErrRestoreBindingMismatch{Field: "source.providers"}
	}
	request, err := bound.RequestHash()
	if err != nil {
		return Report{}, err
	}
	meta, err := target.Meta(ctx)
	if err != nil {
		return Report{}, err
	}
	r, err := capability.ReadSourcePlaneSnapshot(ctx, driver.View{Incarnation: meta.Incarnation}, []string{plan.Providers[0].Namespace})
	if err != nil {
		return Report{}, err
	}
	defer r.Close()
	report, _, err := recoverSourceImportReader(ctx, r, meta, bound, check, plan, request, prepared...)
	return report, err
}

// The caller owns one pinned core/namespace reader. All retained evidence and
// current origin checks use that same observation; this helper never reopens it.
func recoverSourceImportReader(ctx context.Context, r driver.SourcePlaneSnapshot, meta driver.Meta, bound driver.RestoreImportProfile, check Verification, plan driver.SourcePlanePlanV1, request string, prepared ...*receivingEvidence) (Report, []byte, error) {
	if r.Snapshot().At == nil || r.Snapshot().Incarnation != meta.Incarnation {
		return Report{}, nil, driver.ErrRestoreCommitConflict{Cause: driver.ErrConflict}
	}
	meta.Head = *r.Snapshot().At
	var source *receivingEvidence
	if len(prepared) != 0 {
		source = prepared[0]
	}
	owned := source == nil
	if owned {
		// recoverImportReader authenticates the receipt and exact current marker
		// before filling this private slot from its original admitted evidence.
		source = &receivingEvidence{requestHash: request}
	}
	keepArchive := false
	defer func() {
		if owned && !keepArchive && source.collection != nil {
			_ = source.collection.close()
			source.collection, source.archive, source.stream, source.plan, source.logical = nil, nil, nil, nil, nil
		} else if owned && !keepArchive && source.archive != nil && source.collection == nil {
			source.archive.ReleaseNativeDecoded()
		}
	}()
	if source == nil || source.requestHash != request {
		return Report{}, nil, driver.ErrRestoreBindingMismatch{Field: "requestHash"}
	}
	report, err := recoverImportReader(ctx, r, meta, bound, check, request, source)
	if err != nil {
		return Report{}, nil, err
	}
	var binding driver.SourcePlaneCommitBindingV1
	var receiptBytes []byte
	for _, result := range report.Receipt.Commit.Results {
		if result.Ref.ID == driver.SourcePlaneCommitRecordID {
			if receiptBytes != nil || !result.Ref.Branch.IsZero() || result.Revision != report.Receipt.Commit.Revision {
				return Report{}, nil, driver.ErrRestoreBindingMismatch{Field: "source.commitReceipt"}
			}
			receiptBytes = result.Record
		}
	}
	if len(receiptBytes) == 0 || json.Unmarshal(receiptBytes, &binding) != nil {
		rows, rowErr := driver.GetNativeHeadRecords(ctx, r, []model.Ref{model.RefByID(driver.SourcePlaneCommitRecordID, model.Natural64(0))})
		if rowErr != nil {
			return Report{}, nil, sourceInspectionFailure(rowErr, driver.ErrRestoreBindingMismatch{Field: "source.commitReceipt"})
		}
		if len(rows) != 1 || rows[0].Kind != "instance_config" || json.Unmarshal(rows[0].Body, &binding) != nil {
			return Report{}, nil, driver.ErrRestoreBindingMismatch{Field: "source.commitReceipt"}
		}
	}
	floor := model.Natural64(1)
	if report.Receipt.RequestHash != "" && (bound.HistoryMode == driver.RestoreHistoryModeFull ||
		bound.HistoryMode == driver.RestoreHistoryModePartial && bound.NativeDeltaHistory != nil && bound.NativeDeltaHistory.FirstSequence == 1) {
		floor = model.Natural64(0)
	}
	initial := driver.Meta{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: report.Receipt.Commit.Revision, HistoryFloor: floor}
	nativeReceipt := report.Receipt.RequestHash == ""
	if len(plan.Providers) != 1 {
		return Report{}, nil, driver.ErrRestoreBindingMismatch{Field: "source.providers"}
	}
	cp, err := r.SourcePlaneCheckpoint(plan.Providers[0].Namespace)
	if err != nil && !(nativeReceipt && errors.Is(err, driver.ErrUnsupported)) {
		return Report{}, nil, fmt.Errorf("source checkpoint: %w", err)
	}
	if nativeReceipt {
		// A native restore retains the protected declaration and commit row,
		// but has no original import receipt to compare them through.
		if len(binding.Providers) != 1 || binding.Providers[0].Provider != plan.Providers[0] {
			return Report{}, nil, driver.ErrRestoreBindingMismatch{Field: "source.commitBinding"}
		}
		if bound.HistoryMode == driver.RestoreHistoryModeSnapshot && (cp.Generation != 0 || binding.NativeImportTime != "") {
			// The protected row records the native publication at revision one.
			// Subsequent writes only advance the snapshot used to read it.
			initial.Head = model.Natural64(1)
			if _, err := binding.NativeSnapshotImportTime(); err != nil {
				return Report{}, nil, driver.ErrRestoreBindingMismatch{Field: "source.importTime"}
			}
		} else {
			// Preserve historical reverse for archives containing provenance
			// alone and for the full-history source replay contract.
			var current json.RawMessage
			if cp.Generation != 0 {
				current, err = recoverWorkflowCheckpoint(cp, binding.Providers[0])
				if err != nil {
					return Report{}, nil, err
				}
			}
			if source.archive == nil {
				return Report{}, nil, driver.ErrRestoreBindingMismatch{Field: "source.archive"}
			}
			work, release := source.archive.NativeDeltaAccountingScope()
			defer release()
			logical := source.logical
			if logical == nil {
				image, prepErr := prepareSourceArchive(ctx, work, bound, true)
				if prepErr != nil {
					return Report{}, nil, prepErr
				}
				logical = image.LogicalImage()
			}
			if cp.Generation != 0 {
				report.sourceOriginSHA256, err = verifyRecoveredSourceOrigin(ctx, work, logical, current)
				if err != nil {
					return Report{}, nil, err
				}
			}
			report.Archive, report.SourcePlanes, report.collection = source.archive, &binding, source.collection
			keepArchive = true
			return report, logical, nil
		}
	}
	if err := binding.Validate(bound, initial); err != nil {
		return Report{}, nil, fmt.Errorf("%w: %v", driver.ErrRestoreBindingMismatch{Field: "source.commitBinding"}, err)
	}
	rows, err := driver.GetNativeHeadRecords(ctx, r, []model.Ref{model.RefByID(driver.SourcePlaneCommitRecordID, model.Natural64(0))})
	if err != nil {
		return Report{}, nil, err
	}
	if len(rows) != 1 || rows[0].Kind != "instance_config" || !bytes.Equal(rows[0].Body, receiptBytes) {
		return Report{}, nil, driver.ErrRestoreBindingMismatch{Field: "source.commitRecord"}
	}
	current, err := recoverWorkflowCheckpoint(cp, binding.Providers[0])
	if err != nil {
		return Report{}, nil, err
	}
	if source.beforeInspection != nil {
		ctx, err = source.beforeInspection(ctx, &report)
		if err != nil {
			return Report{}, nil, err
		}
		source.beforeInspection = nil
	}
	// Re-verify the exact retained source and immutable provider origin map.
	// Comparing the schema's original source member permits ordinary mutations
	// while refusing a namespace that retained its origin tag but lost raw data.
	archive := source.archive
	if owned {
		// This newly reconstructed archive outlives the pinned reader that
		// supplies Blob. Its authenticated cache remains owned and charged
		// until the returned report is explicitly released.
		archive.UseNativeDeltaPreparedReadback()
	}
	// Recovery may run after the original native capture reader was closed.
	// Reuse the archive's authenticated prepared view for readback rather than
	// reopening that closed reader.
	// The report retains the source archive, while prepared logical bytes and
	// comparison scratch end here. The retained archive keeps its authenticated
	// preparation until the caller invokes ReleaseNativeDecoded: its source
	// reader closes when recovery returns.
	work, release := archive.NativeDeltaAccountingScope()
	defer release()
	// For supplied receiving evidence, readback mode belongs only to this
	// operation: its public root preparation is cleared after receiving.
	work.UseNativeDeltaPreparedReadback()
	ctx = work.WithNativeDeltaAccounting(ctx)
	logical := source.logical
	if logical == nil {
		image, err := prepareSourceArchive(ctx, work, bound, true)
		if err != nil {
			return Report{}, nil, nativeDeltaRecoveryError(err)
		}
		logical = image.LogicalImage()
	}
	report.sourceOriginSHA256, err = verifyRecoveredSourceOrigin(ctx, work, logical, current)
	if err != nil {
		return Report{}, nil, err
	}
	report.Archive, report.SourcePlanes, report.collection = archive, &binding, source.collection
	keepArchive = true
	return report, current, nil
}

func verifyRecoveredSourceOrigin(ctx context.Context, work *dumpformat.Archive, admitted, current []byte) (string, error) {
	// The verifier borrows each image. Admit the hex commitments that are
	// live together for the comparison, not reverse decoding/index scratch.
	digest := func(logical []byte) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if err := work.ChargeNativeDeltaBytes("source_provenance_digest", sha256.Size*2); err != nil {
			return "", err
		}
		return sourceprovenance.SourceOriginDigest(ctx, logical)
	}
	initialDigest, err := digest(admitted)
	if err != nil {
		return "", sourceInspectionFailure(err, driver.ErrRestoreBindingMismatch{Field: "source.reverseImage"})
	}
	currentDigest, err := digest(current)
	if err != nil {
		return "", sourceInspectionFailure(err, driver.ErrRestoreBindingMismatch{Field: "source.reverseImage"})
	}
	if initialDigest == "" || initialDigest != currentDigest {
		return "", driver.ErrRestoreBindingMismatch{Field: "source.originDigest"}
	}
	return currentDigest, nil
}

// The origin is immutable, while generation and live logical image can advance.
func recoverWorkflowCheckpoint(cp driver.Checkpoint, provider driver.SourcePlaneProviderCommitV1) (json.RawMessage, error) {
	origin, current, err := pluginhost.InspectBorrowedSourcePlaneOrigin(cp)
	if err != nil {
		return nil, err
	}
	if origin != provider.Origin || cp.Generation < origin.InitialGeneration {
		return nil, driver.ErrRestoreBindingMismatch{Field: "source.origin"}
	}
	if cp.Generation == origin.InitialGeneration && driver.ValidateSourcePlaneInitialCheckpoint(cp, provider) != nil {
		return nil, driver.ErrRestoreBindingMismatch{Field: "source.checkpoint"}
	}
	return current, nil
}

// Resource admission and cancellation are not evidence of corrupt source data.
// Recovery and live reverse also return this mapping directly to callers.
// Keep semantic inspection diagnostics out of the returned refusal.
func sourceInspectionFailure(cause, malformed error) error {
	var commitConflict driver.ErrRestoreCommitConflict
	var fenced driver.ErrFenced
	if isNativeDeltaResourceLimit(cause) || errors.As(cause, &commitConflict) || errors.As(cause, &fenced) || errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return cause
	}
	return malformed
}
