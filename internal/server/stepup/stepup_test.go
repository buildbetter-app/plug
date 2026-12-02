package stepup_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

func code(t *testing.T, err error) model.ErrorCode {
	t.Helper()
	var failure *model.Error
	if !errors.As(err, &failure) {
		t.Fatalf("not a typed error: %v", err)
	}
	return failure.Data.Code
}

func TestMapErrorKeepsTypedErrorsAndMapsInfrastructure(t *testing.T) {
	refusal := presence.Refusal(presence.ClassStale, "challenge_expired")
	if got := stepup.MapError(context.Background(), refusal, nil); got != refusal {
		t.Fatalf("presence refusal changed: %v", got)
	}
	invalid := &model.Error{Data: model.ErrorData{Code: "invalid_params"}}
	if got := stepup.MapError(context.Background(), invalid, nil); got != invalid {
		t.Fatalf("typed error changed: %v", got)
	}
	if got := stepup.MapError(context.Background(), authn.ErrUnauthenticated, nil); !errors.Is(got, authn.ErrUnauthenticated) {
		t.Fatalf("authn failure changed: %v", got)
	}
	uncertain := fmt.Errorf("commit: %w", driver.ErrIndeterminate{IdempotencyKey: "k"})
	if got := stepup.MapError(context.Background(), uncertain, nil); got != uncertain {
		t.Fatalf("indeterminate outcome changed: %v", got)
	}
	for _, err := range []error{context.DeadlineExceeded, fmt.Errorf("lock: %w", context.Canceled)} {
		if c := code(t, stepup.MapError(context.Background(), err, nil)); c != "busy" {
			t.Fatalf("%v mapped to %s", err, c)
		}
	}
	if c := code(t, stepup.MapError(context.Background(), fmt.Errorf("write: %w", driver.ErrFenced{ExpectedEpoch: 2, ObservedEpoch: 3}), nil)); c != "lease_not_held" {
		t.Fatalf("fenced mapped to %s", c)
	}
	if c := code(t, stepup.MapError(context.Background(), fmt.Errorf("commit: %w", driver.ErrIncarnationChanged{From: "a", To: "b"}), nil)); c != "incarnation_changed" {
		t.Fatalf("incarnation change mapped to %s", c)
	}
	for _, err := range []error{driver.ErrCheckpointConflict, fmt.Errorf("commit: %w", driver.ErrConflict)} {
		if c := code(t, stepup.MapError(context.Background(), err, nil)); c != "write_conflict" {
			t.Fatalf("%v mapped to %s", err, c)
		}
	}
	if c := code(t, stepup.MapError(context.Background(), errors.New("socket closed"), func() bool { return true })); c != "lease_not_held" {
		t.Fatalf("lost lease mapped to %s", c)
	}
	unknown := errors.New("unclassified")
	if got := stepup.MapError(context.Background(), unknown, func() bool { return false }); got != unknown {
		t.Fatalf("unclassified error changed: %v", got)
	}
	// A driver may report a cancelled statement without wrapping the context
	// error; once the request context ended it is still busy.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if c := code(t, stepup.MapError(ended, errors.New("canceling statement due to user request"), func() bool { return false })); c != "busy" {
		t.Fatalf("untyped error after the request ended mapped to %s", c)
	}
	// A passed deadline counts as ended even before the context's timer has
	// fired: the driver may already have failed a statement on it. The
	// context reports a past deadline while Err is still nil, which is the
	// window the deadline branch exists for.
	passed := passedDeadline{context.Background()}
	if passed.Err() != nil {
		t.Fatal("the precondition needs a nil Err")
	}
	if c := code(t, stepup.MapError(passed, errors.New("statement timeout"), func() bool { return false })); c != "busy" {
		t.Fatalf("untyped error after the request deadline mapped to %s", c)
	}
	if c := code(t, stepup.MapError(passed, driver.ErrFenced{ExpectedEpoch: 2, ObservedEpoch: 3}, nil)); c != "lease_not_held" {
		t.Fatalf("fenced under a passed deadline mapped to %s", c)
	}
	// A typed driver sentinel keeps its own mapping even then.
	if c := code(t, stepup.MapError(ended, driver.ErrFenced{ExpectedEpoch: 2, ObservedEpoch: 3}, nil)); c != "lease_not_held" {
		t.Fatalf("fenced after the request ended mapped to %s", c)
	}
}

// passedDeadline reports a deadline in the past while Err stays nil: the
// moment between a deadline passing and the context's timer firing.
type passedDeadline struct{ context.Context }

func (passedDeadline) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }

func TestMapErrorTypesOwnerFenceRefusals(t *testing.T) {
	ctx := context.Background()
	stopped := &publication.StoppedError{Record: publication.StopRecord{Key: publication.CredentialKey("t"), StopID: "s1", Lifetime: "credential", Term: 1}}
	cases := []struct {
		name      string
		err       error
		code      model.ErrorCode
		retryable bool
	}{
		{"deadline", publication.ErrDeadline, "busy", true},
		{"wrapped deadline", fmt.Errorf("sqlite: commit: %w", publication.ErrDeadline), "busy", true},
		{"not serving", publication.ErrNotServing, "lease_not_held", true},
		{"latched", fmt.Errorf("postgres: publish: %w", publication.ErrLatched), "lease_not_held", true},
		{"stopped", publication.ErrStopped, "unauthenticated", false},
		{"stopped record", fmt.Errorf("commit: %w", stopped), "unauthenticated", false},
		{"capacity", publication.ErrCapacity, "busy", true},
		{"expired", publication.ErrExpired, "busy", true},
	}
	for _, c := range cases {
		// The fence class wins even after the request context ended or the
		// lease was lost: the refusal is the more specific fact.
		ended, cancel := context.WithCancel(ctx)
		cancel()
		for _, run := range []struct {
			ctx  context.Context
			lost func() bool
		}{{ctx, nil}, {ended, func() bool { return true }}} {
			got := stepup.MapError(run.ctx, c.err, run.lost)
			var failure *model.Error
			if !errors.As(got, &failure) || failure.Data.Code != c.code || failure.Data.Retryable != c.retryable {
				t.Fatalf("%s: mapped to %#v, want %s retryable=%v", c.name, got, c.code, c.retryable)
			}
		}
	}
	// A frame larger than the release lane and composition misuse are not
	// step-up refusals: they are left unmapped rather than given a retryable
	// class (ErrTooLarge is also a capacity error, so order matters).
	for _, err := range []error{publication.ErrTooLarge, publication.ErrInvalid} {
		if mapped, ok := stepup.FenceError(err); ok || mapped != nil {
			t.Fatalf("%v mapped to %v", err, mapped)
		}
	}
	// An uncertain publication stays an uncertain publication.
	uncertain := fmt.Errorf("commit: %w", driver.ErrIndeterminate{})
	if got := stepup.MapError(ctx, uncertain, nil); got != uncertain {
		t.Fatalf("indeterminate outcome changed: %v", got)
	}
}

func TestBindHostRefusesCoveredStores(t *testing.T) {
	ctx := context.Background()
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "covered.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	lease, err := store.Lease(ctx, "stepup-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	seed := func(id string, source service.OntologySource) {
		body, err := service.MarshalOntologySource(source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "stepup-ontology-fixture"}},
			[]conformance.FixtureChange{{Ref: model.RefByID(id, model.Natural64(0)), Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
			t.Fatal(err)
		}
	}
	seed("ontology/plain", service.OntologySource{Base: ontology.DefaultDocument()})
	if err := stepup.RefuseCoveredStore(ctx, store); err != nil {
		t.Fatalf("an uncovered store was refused: %v", err)
	}
	compose := func() error {
		registry, err := principal.NewRegistry(principal.RegistryConfig{Installation: "production", Store: store, Lease: lease})
		if err != nil {
			return err
		}
		svc, err := presence.NewService(presence.ServiceConfig{Installation: "production", Store: store, Lease: lease,
			RelyingParty: presence.RelyingParty{ID: "plug.test", Origins: []string{"https://confirm.plug.test"}},
			Registry:     registry, Methods: []string{"gate.attest"}, HumanTypes: []string{"human"}})
		if err != nil {
			return err
		}
		ext, err := stepup.New(stepup.Config{Service: svc, Registry: registry})
		if err != nil {
			return err
		}
		meta, err := store.Meta(ctx)
		if err != nil {
			return err
		}
		ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "production", Authority: model.RefByID("authority", model.Natural64(0))}
		facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{Namespace: ns})
		if err != nil {
			return err
		}
		_, err = authzrpc.New(ctx, authzrpc.Config{Store: store, Lease: lease, Facts: facts, Namespace: ns,
			Provider:   authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }, Now: time.Now}),
			Extensions: []authzrpc.HostExtension{ext}})
		return err
	}
	if err := compose(); err != nil {
		t.Fatalf("composition on an uncovered store: %v", err)
	}
	revision := model.Natural64(1)
	seed("ontology/covered", service.OntologySource{Base: ontology.DefaultDocument(), CoverageRevision: &revision})
	if err := stepup.RefuseCoveredStore(ctx, store); !errors.Is(err, stepup.ErrCoveredStore) {
		t.Fatalf("a covered store was not refused: %v", err)
	}
	if err := compose(); !errors.Is(err, stepup.ErrCoveredStore) {
		t.Fatalf("BindHost composed presence on a covered store: %v", err)
	}
}
