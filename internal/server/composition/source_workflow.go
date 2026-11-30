package composition

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"reflect"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/core/sourceprovenance"
	"github.com/buildbetter-app/plugs/internal/integration/converterroundtrip"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// RestoreSourcePlanner is trusted composition input. It receives the exact
// admitted archive and selected target's real lifetime. It must supply every
// run, principal, disposition and route; the host never infers those choices.
type RestoreSourcePlanner func(context.Context, io.Reader, driver.SourcePlaneTargetV1) (driver.SourcePlanePlanV1, error)

func (r *Runtime) installSourceWorkflow(ctx context.Context, profile driver.RestoreImportProfile, report converterroundtrip.Report) error {
	if profile.SourcePlanes == nil || report.SourcePlanes == nil || report.Receipt == nil || len(report.SourcePlanes.Providers) != 1 {
		return driver.ErrConflict
	}
	var nativeOrigin string
	if report.Receipt.RequestHash == "" {
		nativeOrigin = report.SourceOriginSHA256()
	}
	provider, err := r.newSourceProvider(ctx, report.SourcePlanes.Providers[0], nativeOrigin)
	if err != nil {
		return err
	}
	if r.nativeImportOntology {
		if report.Archive == nil || report.Archive.Manifest().StatusCategoryContract != dumpformat.StatusCategoryContract || r.ontologyRuntime == nil {
			return driver.ErrUnsupported
		}
		meta, err := r.Store.Meta(ctx)
		if err != nil {
			return err
		}
		_, _, snapshot, err := loadConfiguredOntology(ctx, r.Store, meta, "", &OntologyConfig{Source: service.StaticOntologySource(model.RefByID(converterroundtrip.ImportedOntologySourceID, model.Natural64(0)))})
		if err != nil {
			return err
		}
		r.ontologyRuntime.Refresh(snapshot)
	}
	if report.Receipt.RequestHash == "" {
		return r.Service.InstallNativeSnapshotWorkflow(ctx, provider, profile, *report.SourcePlanes, nativeOrigin)
	}
	return r.Service.InstallVerifiedSourceWorkflow(ctx, provider, profile, *report.SourcePlanes, *report.Receipt, report.SourceOriginSHA256())
}

func (r *Runtime) newSourceProvider(ctx context.Context, binding driver.SourcePlaneProviderCommitV1, originDigest string) (*workflowplugin.Provider, error) {
	capability, err := driver.RequireWorkflowCheckpointStore(r.Store, r.Lease)
	if err != nil {
		return nil, err
	}
	var verify func([]byte) error
	if originDigest != "" {
		verify = func(logical []byte) error {
			_, err := sourceprovenance.VerifySourceOrigin(ctx, logical, originDigest)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return driver.ErrRestoreBindingMismatch{Field: "source.originDigest"}
			}
			return nil
		}
	}
	state, err := pluginhost.NewSourceRuntimeStateWithVerification(ctx, capability, r.Lease, binding, verify, r.Service.ScopeSourceAdmission)
	if err != nil {
		return nil, err
	}
	return workflowplugin.NewSourceRuntime(state, binding)
}

type sourceWorkflowMarker struct {
	storeID     driver.StoreID
	incarnation string
	digest      [sha256.Size]byte
}

func (r *Runtime) bindSourceWorkflow(ctx context.Context, meta driver.Meta, previous *Runtime) error {
	if previous != nil {
		bound, err := r.Service.RebindSourceWorkflow(ctx, previous.Service, r.newSourceProvider)
		var mismatch driver.ErrRestoreBindingMismatch
		if errors.As(err, &mismatch) && mismatch.Field == "source.originDigest" {
			return r.recoverSourceWorkflow(ctx)
		}
		if bound || err != nil {
			return err
		}
	}

	// A cold bind can verify a historical import without installing a live
	// provider. Remember that outcome by the protected marker and incarnation.
	// A restore committed before its old runtime installed the provider has a
	// new marker and still needs full validation.
	r.sourceMarker = sourceWorkflowMarker{storeID: meta.StoreID, incarnation: meta.Incarnation}
	reader, err := r.Store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return err
	}
	rows, readErr := driver.GetNativeHeadRecords(driver.WithRetainedSourceRead(ctx), reader, []model.Ref{model.RefByID(driver.SourcePlaneCommitRecordID, model.Natural64(0))})
	if err := errors.Join(readErr, reader.Close()); err != nil {
		return err
	}
	if len(rows) == 1 {
		r.sourceMarker.digest = sha256.Sum256(rows[0].Body)
	}
	if previous != nil && !previous.Service.SourceRuntimeInstalled() && r.sourceMarker == previous.sourceMarker {
		r.historicalWorkflow = previous.historicalWorkflow
		return nil
	}
	return r.recoverSourceWorkflow(ctx)
}

func (r *Runtime) recoverSourceWorkflow(ctx context.Context) (err error) {
	ctx = driver.WithRetainedSourceRead(ctx)
	profile, report, found, err := converterroundtrip.RecoverBoundSourceImport(ctx, r.Store)
	if err != nil || !found {
		return err
	}
	defer func() {
		archive := report.Archive
		err = errors.Join(err, report.Close())
		if report.Archive != nil && archive.HasNativeDelta() {
			archive.ReleaseNativeDecoded()
		}
	}()
	if report.SourcePlanes != nil && len(report.SourcePlanes.Providers) == 1 {
		if report.Receipt != nil && report.Receipt.RequestHash == "" && profile.HistoryMode == driver.RestoreHistoryModeSnapshot && report.SourceOriginSHA256() == "" {
			// Legacy native snapshots contain only the protected import rows.
			// They carry no source namespace to install.
			return nil
		}
		capability, err := driver.RequireWorkflowCheckpointStore(r.Store, r.Lease)
		if err != nil {
			return err
		}
		historical, err := pluginhost.SourceRuntimeCheckpointIsHistorical(ctx, r.Store, capability, report.SourcePlanes.Providers[0])
		if err != nil {
			return err
		}
		if historical {
			r.historicalWorkflow = true
			if report.SourceOriginSHA256() != "" {
				// The marker alone cannot cache a verified checkpoint image.
				r.sourceMarker = sourceWorkflowMarker{}
			}
			return nil
		}
	}
	return r.installSourceWorkflow(ctx, profile, report)
}

func sourceAdmissionDigest(base, joint string) string {
	digest := sha256.Sum256([]byte("plug.restore.source-admission/1\x00" + base + "\x00" + joint))
	return hex.EncodeToString(digest[:])
}

func (a *restoreImportAdapter) importSourceArchive(ctx context.Context, principal model.PrincipalRef, data []byte, request RestoreImportRequest, archive *dumpformat.Archive) (converterroundtrip.Report, error) {
	if !a.beadsImportMarked {
		return converterroundtrip.Report{}, driver.ErrRestoreBindingMismatch{Field: "destination.beadsImport"}
	}
	if (archive.Manifest().StatusCategoryContract == dumpformat.StatusCategoryContract) != a.nativeOntology {
		return converterroundtrip.Report{}, driver.ErrUnsupported
	}
	if a.installSource == nil {
		return converterroundtrip.Report{}, converterroundtrip.ErrRestoreUnavailable
	}
	mode, actor, scope, authority, err := a.binding(ctx, principal, request.AgentLabel)
	if err != nil {
		return converterroundtrip.Report{}, err
	}
	// A lost response or a restarted host recovers the exact protected plan.
	// Replanning against the now-populated target would invent a new identity.
	profile, recovered, found, err := converterroundtrip.RecoverBoundSourceImport(ctx, a.store)
	if err != nil {
		return converterroundtrip.Report{}, err
	}
	if found {
		if profile.ArchiveDigest != archive.SHA256() || profile.IdempotencyKey != request.IdempotencyKey || profile.HistoryMode != request.HistoryMode || request.HistoryDigest != "" && profile.HistoryDigest != request.HistoryDigest || request.HistoryTime != "" && profile.HistoryTime != request.HistoryTime || profile.Admission.Mode != mode || !reflect.DeepEqual(profile.Admission.Actor, actor) || profile.Admission.Scope != scope || profile.Admission.Authority != authority {
			return converterroundtrip.Report{}, driver.ErrRestoreTargetNotEmpty
		}
		if request.SourcePlanes != nil {
			candidate := profile
			candidate.SourcePlanes = nil
			candidate, err = converterroundtrip.BindValidatedSourceImport(ctx, archive, candidate, *request.SourcePlanes)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return converterroundtrip.Report{}, err
			}
			if err != nil || candidate.SourcePlanes.JointPlanDigest != profile.SourcePlanes.JointPlanDigest {
				return converterroundtrip.Report{}, driver.ErrConflict
			}
		}
		if err := a.admit(ctx, principal, request.AgentLabel, profile.Admission.AdmissionDigest, request.Presence); err != nil {
			return converterroundtrip.Report{}, err
		}
		if err := a.installSource(ctx, profile, recovered); err != nil {
			return converterroundtrip.Report{}, err
		}
		return recovered, nil
	}
	capability, err := driver.RequireWorkflowCheckpointStore(a.store, a.lease)
	if err != nil {
		return converterroundtrip.Report{}, err
	}
	meta, err := a.store.Meta(ctx)
	if err != nil {
		return converterroundtrip.Report{}, err
	}
	target := driver.SourcePlaneTargetV1{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, Head: 0, RequireEmpty: true, Lifetime: capability.WorkflowCheckpointLifetime(), RuntimeContract: driver.SourcePlaneRuntimeContractV1}
	var plan driver.SourcePlanePlanV1
	if request.SourcePlanes != nil {
		plan = *request.SourcePlanes
	} else if a.sourcePlanner != nil {
		plan, err = a.sourcePlanner(ctx, bytes.NewReader(data), target)
		if err != nil {
			return converterroundtrip.Report{}, err
		}
	} else {
		return converterroundtrip.Report{}, errors.New("source restore requires the complete trusted source plan")
	}
	if plan.Target != target {
		return converterroundtrip.Report{}, driver.ErrConflict
	}
	profile = driver.RestoreImportProfile{Admission: driver.RestoreImportAdmission{Mode: mode, Actor: actor, Scope: scope, Authority: authority, AdmissionDigest: strings.Repeat("0", 64)}, SourceStoreID: driver.StoreID(archive.Manifest().StoreID), Method: "offline.restore.import", IdempotencyKey: request.IdempotencyKey, ArchiveDigest: archive.SHA256(), HistoryMode: request.HistoryMode, HistoryDigest: request.HistoryDigest, HistoryTime: request.HistoryTime}
	profile, err = converterroundtrip.BindValidatedSourceImport(ctx, archive, profile, plan)
	if err != nil {
		return converterroundtrip.Report{}, err
	}
	base, err := importAdmissionDigest(mode, actor, scope, authority, request.HistoryMode, archive.Manifest().StoreID, archive.SHA256(), profile.DerivedDigest, request.IdempotencyKey)
	if err != nil {
		return converterroundtrip.Report{}, err
	}
	profile.Admission.AdmissionDigest = sourceAdmissionDigest(base, profile.SourcePlanes.JointPlanDigest)
	if err := a.admit(ctx, principal, request.AgentLabel, profile.Admission.AdmissionDigest, request.Presence); err != nil {
		return converterroundtrip.Report{}, err
	}
	// Presence verification does not replace the immediately-current identity.
	mode2, actor2, scope2, authority2, err := a.binding(ctx, principal, request.AgentLabel)
	if err != nil {
		return converterroundtrip.Report{}, err
	}
	if mode2 != mode || !reflect.DeepEqual(actor2, actor) || scope2 != scope || authority2 != authority {
		return converterroundtrip.Report{}, driver.ErrConflict
	}
	wantedHash, err := profile.RequestHash()
	if err != nil {
		return converterroundtrip.Report{}, err
	}
	report, err := converterroundtrip.RestoreValidatedImportWithLease(ctx, archive, a.store, a.lease, profile)
	if err == nil {
		// The converter has already read the durable receipt and verified the
		// source plane. Install from that observation.
		return report, a.installSource(ctx, profile, report)
	}
	var uncertain driver.ErrIndeterminate
	indeterminate := errors.As(err, &uncertain)
	if !indeterminate && !errors.Is(err, driver.ErrRestoreTargetNotEmpty) {
		return report, err
	}
	// A failed lookup cannot replace the original unknown commit outcome.
	recoveredProfile, recovered, found, recoveryErr := converterroundtrip.RecoverBoundSourceImport(ctx, a.store)
	if recoveryErr != nil || !found {
		if indeterminate {
			return report, err
		}
		if recoveryErr == nil {
			recoveryErr = driver.ErrConflict
		}
		return recovered, recoveryErr
	}
	actualHash, hashErr := recoveredProfile.RequestHash()
	if hashErr != nil || actualHash != wantedHash {
		if indeterminate {
			return report, err
		}
		return recovered, driver.ErrConflict
	}
	return recovered, a.installSource(ctx, recoveredProfile, recovered)
}
