package converterroundtrip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestSourceInspectionResourceIdentityThroughRecovery(t *testing.T) {
	data := distinctSourceFixture(t, true)
	store, lease, _ := openIdentityTarget(t, "memory")
	profile := distinctSourceProfile(t, data, store, lease, true)
	report, err := RestoreImportWithLease(context.Background(), bytes.NewReader(data), store, lease, profile)
	if err != nil {
		t.Fatal("establish actual committed source import", err)
	}
	if report.Archive != nil {
		defer report.Archive.ReleaseNativeDecoded()
	}
	before := savedLabelImport(t, store, report.Archive, profile, "")
	capability, err := driver.RequireWorkflowCheckpointStore(store, lease)
	if err != nil {
		t.Fatal(err)
	}
	namespace := report.SourcePlanes.Providers[0].Provider.Namespace
	beforeCheckpoint, err := capability.LoadCheckpoint(context.Background(), namespace)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"cancel", "budget"} {
		t.Run(fault, func(t *testing.T) {
			const admission = "source_provenance_digest"
			budget := dumpformat.NewNativeDeltaBudget(0)
			baseline := budget.Usage()
			owner := budget.Scope()
			defer owner.Release()
			retained := owner.Scope()
			ctx, cancel := context.WithCancel(dumpformat.WithNativeDeltaBudget(context.Background(), owner))
			defer cancel()
			armed := false
			budget.Observe(func(event dumpformat.NativeDeltaAllocationEvent) {
				if event.Action != "reserve" || event.Phase != admission || armed {
					return
				}
				armed = true
				if fault == "cancel" {
					cancel()
					return
				}
				usage := budget.Usage()
				if err := retained.ChargeBytes("test_retained_caller_work", usage.LimitBytes-usage.CurrentAccountedDecodedBytes-(sha256.Size*2-1)); err != nil {
					t.Fatal(err)
				}
			})
			recovered, callErr := RecoverImport(ctx, store, profile, Verification{ArchiveSHA256: profile.ArchiveDigest, DerivedSHA256: profile.DerivedDigest})
			if recovered.Archive != nil {
				recovered.Archive.ReleaseNativeDecoded()
			}
			budget.Observe(nil)
			if !armed {
				t.Fatal("call never reached admitted inspection", admission, callErr)
			}
			var refusal *dumpformat.NativeDeltaDecodedLimitError
			if fault == "cancel" && !errors.Is(callErr, context.Canceled) {
				t.Fatal("cancellation identity lost through public boundary", callErr)
			}
			if fault == "budget" && (!errors.As(callErr, &refusal) || refusal.Phase != admission || refusal.RejectedChargeBytes != sha256.Size*2 || refusal.MeasuredBytes != refusal.LimitBytes+1) {
				t.Fatal("decoded limit identity lost through public boundary", admission, callErr)
			}
			if errors.Is(callErr, driver.ErrConflict) || errors.Is(callErr, driver.ErrUnsupported) {
				t.Fatal("resource refusal misreported as source corruption", callErr)
			}
			retained.Release()
			usage := budget.Usage()
			assertReceivingCurrentUsage(t, baseline, usage)
			for phase := range usage.CumulativeCharges {
				if strings.HasPrefix(phase, "workflow_reverse_") {
					t.Fatal("forward recovery ran reverse execution", phase)
				}
			}
			owner.Release()
			if budget.Usage().CurrentAccountedDecodedBytes != 0 {
				t.Fatal("failed caller retained decoded reservations", budget.Usage())
			}
			afterCheckpoint, err := capability.LoadCheckpoint(context.Background(), namespace)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(beforeCheckpoint, afterCheckpoint) {
				t.Fatal("failed inspection changed workflow checkpoint")
			}
			if !reflect.DeepEqual(before, savedLabelImport(t, store, report.Archive, profile, "")) {
				t.Fatal("failed inspection changed committed store")
			}
		})
	}
}

func TestSourceInspectionFailureKeepsResourceIdentityAndMalformedMapping(t *testing.T) {
	limit := &dumpformat.NativeDeltaDecodedLimitError{Phase: "workflow_commitment_digest", LimitBytes: 1, MeasuredBytes: 2}
	for _, fallback := range []error{driver.ErrConflict, driver.ErrRestoreBindingMismatch{Field: "source.reverseImage"}} {
		for _, cause := range []error{context.Canceled, context.DeadlineExceeded, limit} {
			wrapped := fmt.Errorf("late inspection: %w", cause)
			got := sourceInspectionFailure(wrapped, fallback)
			if got != wrapped || !errors.Is(got, cause) {
				t.Fatal("resource identity flattened", got)
			}
		}
		semantic := fmt.Errorf("%w: invalid source entity origin", driver.ErrUnsupported)
		if got := sourceInspectionFailure(semantic, fallback); got != fallback {
			t.Fatal("malformed-image mapping changed", got)
		}
	}
}

// Resource refusals from the retained read must not imply a receipt conflict.
func TestNativeDeltaRecoveryPreservesResourceRefusals(t *testing.T) {
	for _, limit := range []interface {
		error
		Code() string
	}{
		&driver.ReverseJSONLimitError{Resource: "value_bytes", Measured: 2, Limit: 1},
		&dumpformat.NativeDeltaDecodedLimitError{Phase: "head_decoded_shapes", MeasuredBytes: 2, LimitBytes: 1},
		&dumpformat.NativeDeltaRecordLimitError{MeasuredBytes: 2, LimitBytes: 1},
	} {
		t.Run(limit.Code(), func(t *testing.T) {
			cause := errors.Join(fmt.Errorf("read retained capture: %w", limit), nil)
			recovered := nativeDeltaRecoveryError(cause)
			converted := sourceInspectionFailure(recovered, driver.ErrRestoreBindingMismatch{Field: "source.originDigest"})
			for _, got := range []error{recovered, converted} {
				var mismatch driver.ErrRestoreBindingMismatch
				if got != cause || !errors.Is(got, limit) || errors.Is(got, driver.ErrConflict) || errors.As(got, &mismatch) {
					t.Fatalf("resource refusal became a binding conflict: %v", got)
				}
			}
		})
	}
	var mismatch driver.ErrRestoreBindingMismatch
	err := nativeDeltaRecoveryError(errors.New("malformed retained capture"))
	if !errors.As(err, &mismatch) || mismatch.Field != "nativeDelta" || !errors.Is(err, driver.ErrConflict) {
		t.Fatalf("malformed evidence lost its binding failure: %v", err)
	}
}
