package v1compose

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Profile names one V1 host composition (decision Q5, host profiles).
type Profile string

// V1 host profiles.
const (
	// ProfileI is the V1 owner host: the fixed CP7 checker with the V1
	// explicit permits, the V1 ordinary extension, presence step-up, the
	// fence owner and the V1 edition-2 layer, with no lifecycle policy.
	ProfileI Profile = "I"
	// ProfileL is profile I plus the User-close lifecycle policy.
	ProfileL Profile = "L"
	// ProfileN is the stock no-authorizer ordinary binding with the V1
	// layer, for the Writer's own protection checks (NewProfileN).
	ProfileN Profile = "N"
)

// V1ExtensionLayerDigest is the reviewed digest of the embedded V1 edition-2
// extension document. A different document is refused at composition.
const V1ExtensionLayerDigest = "4bd53219b91b93869e076a66e9dd23dd0f466c7004130c282c2a62397d365b81"

// ErrOntologySource refuses a host whose protected ontology source is not
// exactly the V1 catalog the layer extends.
var ErrOntologySource = errors.New("v1compose: the protected ontology source is not the V1 catalog")

// ErrLifecyclePolicy refuses a profile L host whose lifecycle policy record
// is missing or bound to another namespace.
var ErrLifecyclePolicy = errors.New("v1compose: the User-close lifecycle policy record is missing or bound to another namespace")

// V1Layer is the compiled V1 edition-2 layer and the edition-1 catalog it
// extends.
type V1Layer struct {
	// Layer is the compiled edition-2 extension (digest-pinned).
	Layer *edition2.Catalog
	// Document is the stock edition-1 catalog merged with the layer's
	// structural projection: the protected ontology source body.
	Document ontology.Document
	// Snapshot is the compiled merged catalog with the layer attached; its
	// Effective view is the host-configured ontology.
	Snapshot ontology.Snapshot
}

// CompileV1Layer compiles the embedded V1 extension document, refuses any
// digest other than the reviewed one, merges its structural projection into
// the stock edition-1 catalog and attaches the layer. It reads nothing.
func CompileV1Layer() (V1Layer, error) {
	layer, err := edition2.Compile(edition2.V1ExtensionDocument())
	if err != nil {
		return V1Layer{}, fmt.Errorf("v1compose: compile the V1 extension document: %w", err)
	}
	if layer.Digest != V1ExtensionLayerDigest {
		return V1Layer{}, fmt.Errorf("v1compose: V1 extension layer digest %s, want the reviewed %s", layer.Digest, V1ExtensionLayerDigest)
	}
	document, err := ontology.MergeEdition2Projection(ontology.DefaultDocument(), layer)
	if err != nil {
		return V1Layer{}, fmt.Errorf("v1compose: merge the edition-2 projection: %w", err)
	}
	snapshot, problems := ontology.Compile(document, nil, nil)
	if len(problems) != 0 {
		return V1Layer{}, fmt.Errorf("v1compose: compile the merged edition-1 catalog: %v", problems)
	}
	snapshot, problems = snapshot.WithEdition2(layer)
	if len(problems) != 0 {
		return V1Layer{}, fmt.Errorf("v1compose: attach the edition-2 layer: %v", problems)
	}
	return V1Layer{Layer: layer, Document: document, Snapshot: snapshot}, nil
}

// V1OntologySource is the protected ontology source body a trusted installer
// seeds at the host's ontology ref: the merged edition-1 projection.
// ontology.Source has no edition-2 member, so the edition-2 document itself is
// host-configured from the embedded, digest-pinned document; the builder
// verifies the stored source matches this body exactly.
func V1OntologySource() (service.OntologySource, error) {
	layer, err := CompileV1Layer()
	if err != nil {
		return service.OntologySource{}, err
	}
	return service.OntologySource{Base: layer.Document}, nil
}

// V1 configures the V1 layer of an owner host (profiles I and L).
type V1 struct {
	// Profile is ProfileI or ProfileL.
	Profile Profile
	// OntologyRef names the protected ontology source record. It must hold
	// exactly V1OntologySource.
	OntologyRef model.Ref
	// Permits are the V1 explicit permit tuples installed on the typed
	// chain (for example authzrpc.V1OrdinaryPermits). Nil grants nothing.
	Permits []authzpermits.Tuple
	// LifecyclePolicy names the User-close lifecycle_policy record. It is
	// required for profile L and refused for profile I.
	LifecyclePolicy model.Ref
	// Attest optionally composes the gate.attest extension and the obligation
	// hook. Nil installs no attestation route, and node.transition keeps the
	// ordinary leaf's refusing obligation hook.
	Attest Attestation
}

// AttestParts are the composed handles an attestation composer may use. They
// are valid for one build; the composer is called again on every rebuild.
type AttestParts struct {
	// StepUp provides the presence consumption seam (Seam) and the protected
	// caller lookup (Lookup).
	StepUp *stepup.Extension
	// Registry is the protected principal registry.
	Registry *principal.Registry
	// Store and Lease are the host's store and lease.
	Store driver.Store
	Lease driver.ActiveLease
	// Installation and Namespace identify the host.
	Installation string
	Namespace    authz.Namespace
	// Gate returns a fence-bound principal.CommitGate for a commit intent
	// method. It refuses with ErrNoFence until the host is bound, and binds
	// exactly this host's owner fence.
	Gate func(method string) principal.CommitGate
	// Now is the configured host clock (nil means time.Now).
	Now func() time.Time
}

// Attestation composes the gate.attest extension and the obligation hook for
// one build. It runs inside New after the step-up extension exists and
// before the fence owner is composed. The returned extensions bind after the
// V1 ordinary extension (so its permits are already installed on the typed
// chain) and before the caller's extensions; a nil hook keeps the ordinary
// leaf's refusing default (gatestate.RefuseObligations).
//
// The hook is returned before any route is bound, so an attestation writer
// that only exists once its extension binds (it needs the HostBinding's
// Fence, Checker or Chain) must return a hook that late-binds to that writer
// and refuses until it is bound. Parts.Gate is a principal.CommitGate (the
// protected-write fence port); an attestation writer that commits through
// the owner fence takes HostBinding.Fence in BindHost instead.
type Attestation func(ctx context.Context, parts AttestParts) ([]authzrpc.HostExtension, gatestate.ObligationHook, error)

// readRecord reads one record at the store head through a read snapshot.
func readRecord(ctx context.Context, store driver.Store, ref model.Ref) (driver.Record, bool, error) {
	meta, err := store.Meta(ctx)
	if err != nil {
		return driver.Record{}, false, err
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return driver.Record{}, false, err
	}
	defer reader.Close()
	records, err := reader.Get(ctx, []model.Ref{ref})
	if err != nil {
		return driver.Record{}, false, err
	}
	if len(records) != 1 || records[0].Ref.ID != ref.ID {
		return driver.Record{}, false, nil
	}
	return records[0], true, nil
}

// verifyOntologySource requires that the protected ontology source record
// holds exactly the V1 catalog: kind ontology, the merged edition-1
// projection as its base, no overlays, plugins, coverage or migration marker.
func verifyOntologySource(ctx context.Context, store driver.Store, ref model.Ref, layer V1Layer) error {
	if !protectedOntologyRef(ref) {
		return fmt.Errorf("%w: the ontology ref is not a protected branch-zero ontology ID", ErrOntologySource)
	}
	record, ok, err := readRecord(ctx, store, ref)
	if err != nil {
		return err
	}
	if !ok || record.Kind != "ontology" {
		return fmt.Errorf("%w: no ontology record at %s", ErrOntologySource, ref.ID)
	}
	stored, err := service.DecodeOntologySource(record.Body)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrOntologySource, err)
	}
	got, err := service.MarshalOntologySource(stored)
	if err != nil {
		return err
	}
	want, err := service.MarshalOntologySource(service.OntologySource{Base: layer.Document})
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("%w: the stored source at %s differs from the merged V1 projection", ErrOntologySource, ref.ID)
	}
	return nil
}

// protectedOntologyRef mirrors the tracked ontology audit's runtime rule for a
// protected source ref (service.protectedOntologyRef): an ID ref on branch
// zero named "ontology" or "ontology/...". Composition refuses any other ref
// instead of serving a host whose first audited write would fail.
func protectedOntologyRef(ref model.Ref) bool {
	return ref.IsID() && ref.ID != "" && ref.Branch.IsZero() && (ref.ID == "ontology" || strings.HasPrefix(ref.ID, "ontology/"))
}

// boundNamespace returns the namespace the CP7 checker binds for configured
// (authzrpc's checker construction): each unset field defaults to the store's
// ID and incarnation, installation "fixed" and authority/0, and the result
// must validate and match the store. The lifecycle policy check and the
// attestation parts use this namespace, not the raw configured one.
func boundNamespace(ctx context.Context, store driver.Store, configured authz.Namespace) (authz.Namespace, error) {
	meta, err := store.Meta(ctx)
	if err != nil {
		return authz.Namespace{}, err
	}
	ns := configured
	if ns.StoreID == "" {
		ns.StoreID = string(meta.StoreID)
	}
	if ns.Incarnation == "" {
		ns.Incarnation = meta.Incarnation
	}
	if ns.InstallationID == "" {
		ns.InstallationID = "fixed"
	}
	if ns.Authority.ID == "" {
		ns.Authority = model.RefByID("authority", model.Natural64(0))
	}
	if err := ns.Validate(); err != nil {
		return authz.Namespace{}, fmt.Errorf("v1compose: invalid namespace: %w", err)
	}
	if ns.StoreID != string(meta.StoreID) || ns.Incarnation != meta.Incarnation {
		return authz.Namespace{}, errors.New("v1compose: the namespace does not match the store")
	}
	return ns, nil
}

// verifyLifecyclePolicy requires the profile L lifecycle policy record: kind
// lifecycle_policy, the bound namespace and at least one grant, each valid
// under the runtime grant rules (validLifecycleGrant).
func verifyLifecyclePolicy(ctx context.Context, store driver.Store, ref model.Ref, namespace authz.Namespace) error {
	if !ref.IsID() || ref.ID == "" {
		return fmt.Errorf("%w: the policy ref is not an ID", ErrLifecyclePolicy)
	}
	record, ok, err := readRecord(ctx, store, ref)
	if err != nil {
		return err
	}
	if !ok || record.Kind != "lifecycle_policy" {
		return fmt.Errorf("%w: no lifecycle_policy record at %s", ErrLifecyclePolicy, ref.ID)
	}
	var policy authzrpc.LifecyclePolicy
	if err := json.Unmarshal(record.Body, &policy); err != nil {
		return fmt.Errorf("%w: %v", ErrLifecyclePolicy, err)
	}
	if policy.Namespace != namespace || len(policy.Grants) == 0 {
		return fmt.Errorf("%w: record %s", ErrLifecyclePolicy, ref.ID)
	}
	for _, grant := range policy.Grants {
		if !validLifecycleGrant(grant) {
			return fmt.Errorf("%w: record %s has an invalid grant", ErrLifecyclePolicy, ref.ID)
		}
	}
	return nil
}

// validLifecycleGrant mirrors the runtime lifecycle grant rules that do not
// depend on the request snapshot (authzrpc lifecycle.go): an exact user
// principal with no sponsor or caveats, a canonical project or a valid scope
// (never both), a valid type and statuses, an allow or deny effect, and at
// least one action, each modify, transition or override_guard. Whether a
// scope grant applies (the store marks native scopes) stays a runtime check.
func validLifecycleGrant(grant authzrpc.LifecycleGrant) bool {
	principal := grant.Principal
	if principal.Kind != "user" || principal.Sponsor != nil || len(principal.Caveats) != 0 || !authz.ValidID(principal.ID) {
		return false
	}
	if grant.Scope != nil {
		if grant.Project != (model.Ref{}) || grant.Scope.Validate() != nil {
			return false
		}
	} else if authz.CanonicalRef(grant.Project) != nil {
		return false
	}
	if !authz.ValidID(grant.Type) || !authz.ValidID(grant.FromStatus) || !authz.ValidID(grant.ToStatus) {
		return false
	}
	if (grant.Effect != authz.Allow && grant.Effect != authz.Deny) || len(grant.Actions) == 0 {
		return false
	}
	for _, action := range grant.Actions {
		if action != authz.Modify && action != authz.Transition && action != authz.OverrideGuard {
			return false
		}
	}
	return true
}
