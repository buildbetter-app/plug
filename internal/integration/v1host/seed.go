package v1host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Host defaults. Every value is trusted host configuration: no public
// request can select or change it.
const (
	// DefaultProject is the one active project of a host.
	DefaultProject = "v1-project"
	// DefaultInstallationID is the installation of the host namespace, the
	// V0 B14/G1 fixed-policy value.
	DefaultInstallationID = "fixed"
	// DefaultSourceID is the protected ontology source record of a host.
	DefaultSourceID = "ontology/v1-host"
	// LifecyclePolicyID is the protected lifecycle policy record a host
	// seeds when HostConfig.InstallLifecycle is set.
	LifecyclePolicyID = "lifecycle-policy/v1-host"
	// AuthorityID is the authority scope of the host namespace.
	AuthorityID = "authority"
)

// Record kinds of the protected configuration a host seeds itself.
const (
	ontologyKind        = "ontology"
	lifecyclePolicyKind = "lifecycle_policy"
)

// workloadKinds are record kinds that only the public route writes. A host
// never seeds them: every workload record is written through HTTP JSON-RPC.
func workloadKinds() []string { return []string{"bead"} }

// ConfigurationPrincipal is the system principal of the one seeding
// changeset. It is a host maintenance identity, never a request principal:
// API keys cannot be issued for system principals.
func ConfigurationPrincipal() model.PrincipalRef {
	return model.PrincipalRef{Kind: "system", ID: "v1-configuration"}
}

// NodeRef is the branch-zero ID reference of id.
func NodeRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// ProtectedRecord is one caller-supplied protected configuration record,
// seeded with the ontology source in the same changeset (for example the
// V1 edition-2 extension document). Workload kinds such as beads are
// refused: they are written only through the public route.
type ProtectedRecord struct {
	Ref  model.Ref
	Kind string
	Body []byte
}

// OntologyInput is what an Ontology hook compiles from: a reader pinned to
// the store head at bind time, the protected source record as stored and
// decoded, and the caller-supplied protected records read back from the
// same snapshot, in HostConfig.Records order. The reader is valid only
// during the call.
type OntologyInput struct {
	Reader    driver.Reader
	SourceRef model.Ref
	SourceRow driver.Record
	Source    service.OntologySource
	Records   []driver.Record
}

// CompileOntology is the default Ontology hook. It compiles the stored
// source through the production path (service.CompileStoredOntology, which
// also authenticates any storage coverage at the pinned snapshot) and
// returns a fresh installed catalog. It is never a stub: a source that does
// not compile fails the bind.
func CompileOntology(ctx context.Context, in OntologyInput) (*service.Ontology, error) {
	if in.Reader == nil {
		return nil, errors.New("v1host: the ontology compile needs a pinned reader")
	}
	snapshot, problems := service.CompileStoredOntology(ctx, in.Reader, in.SourceRow, in.Source)
	if len(problems) != 0 {
		return nil, fmt.Errorf("v1host: the protected ontology source %s does not compile: %+v", in.SourceRef.ID, problems)
	}
	return service.NewOntology(snapshot.Effective), nil
}

// CloseGrant returns one exact lifecycle grant: user may Modify and
// Transition type from one status to another in project, Allow. Grants are
// exact by design: no wildcard principal, status, project or action.
func CloseGrant(project string, user model.PrincipalRef, typ, from, to string) authzrpc.LifecycleGrant {
	return authzrpc.LifecycleGrant{
		Principal: user, Project: NodeRef(project), Type: typ, FromStatus: from, ToStatus: to,
		Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow,
	}
}

// HostFacts returns the fixed facts of a host (the V0 B14/G1 pattern): one
// active project and an involved grant on it for every principal with
// ProjectGrant. Nothing else is granted.
func HostFacts(ns authz.Namespace, project string, principals []PrincipalSpec) authzfixed.Facts {
	scope := NodeRef(project)
	facts := authzfixed.Facts{
		Namespace: ns,
		Projects:  []authzfixed.Project{{Ref: scope, Name: project, InstallationID: ns.InstallationID, Active: true}},
	}
	for _, p := range principals {
		if p.ProjectGrant {
			facts.Grants = append(facts.Grants, authz.Grant{
				Subject: authz.SubjectRef{Kind: p.Principal.Kind, ID: p.Principal.ID},
				Scope:   authz.Scope{Kind: authz.ProjectScope, Ref: scope},
				Role:    "involved",
			})
		}
	}
	return facts
}

// hostNamespace is the namespace of a host on a store.
func hostNamespace(meta driver.Meta, installation string) authz.Namespace {
	return authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: installation, Authority: NodeRef(AuthorityID)}
}

// normalize fills the defaults of the seeding and identity fields of cfg
// and validates them. It neither calls nor fills any hook: hooks default at
// use, so the recorded hook list shows what a caller supplied.
func normalize(cfg HostConfig) (HostConfig, error) {
	if cfg.Project == "" {
		cfg.Project = DefaultProject
	}
	if !authz.ValidID(cfg.Project) || strings.ContainsAny(cfg.Project, " \t\r\n") {
		return HostConfig{}, fmt.Errorf("v1host: invalid project %q", cfg.Project)
	}
	if cfg.InstallationID == "" {
		cfg.InstallationID = DefaultInstallationID
	}
	if !authz.ValidID(cfg.InstallationID) {
		return HostConfig{}, fmt.Errorf("v1host: invalid installation %q", cfg.InstallationID)
	}
	if reflect.ValueOf(cfg.Source).IsZero() {
		cfg.Source = service.OntologySource{Base: ontology.DefaultDocument()}
	}
	if cfg.SourceRef.ID == "" {
		cfg.SourceRef = NodeRef(DefaultSourceID)
	}
	if err := protectedSourceRef(cfg.SourceRef); err != nil {
		return HostConfig{}, err
	}
	if !cfg.InstallLifecycle && len(cfg.Lifecycle) != 0 {
		return HostConfig{}, errors.New("v1host: lifecycle grants are given but InstallLifecycle is false; set it or drop the grants")
	}
	seen := map[string]bool{cfg.SourceRef.ID: true}
	if cfg.InstallLifecycle {
		seen[LifecyclePolicyID] = true
	}
	for i, r := range cfg.Records {
		if err := authz.CanonicalRef(r.Ref); err != nil {
			return HostConfig{}, fmt.Errorf("v1host: protected record %d: %w", i, err)
		}
		if seen[r.Ref.ID] {
			return HostConfig{}, fmt.Errorf("v1host: protected record %s is listed twice or collides with the host's own records", r.Ref.ID)
		}
		seen[r.Ref.ID] = true
		if !authz.ValidID(r.Kind) || slices.Contains(workloadKinds(), r.Kind) {
			return HostConfig{}, fmt.Errorf("v1host: protected record %s has kind %q; workload kinds are written only through the public route", r.Ref.ID, r.Kind)
		}
		if len(r.Body) == 0 {
			return HostConfig{}, fmt.Errorf("v1host: protected record %s has no body", r.Ref.ID)
		}
	}
	if cfg.Principals == nil {
		cfg.Principals = DefaultPrincipals()
	}
	if err := ValidatePrincipals(cfg.Principals); err != nil {
		return HostConfig{}, err
	}
	if cfg.TransientAttempts == 0 {
		cfg.TransientAttempts = DefaultTransientAttempts
	}
	if cfg.TransientAttempts < 1 || cfg.TransientAttempts > MaxTransientAttempts {
		return HostConfig{}, fmt.Errorf("v1host: TransientAttempts %d is outside 1..%d (0 is the default %d)", cfg.TransientAttempts, MaxTransientAttempts, DefaultTransientAttempts)
	}
	return cfg, nil
}

func protectedSourceRef(ref model.Ref) error {
	if err := authz.CanonicalRef(ref); err != nil {
		return fmt.Errorf("v1host: invalid ontology source reference: %w", err)
	}
	if ref.ID != "ontology" && !strings.HasPrefix(ref.ID, "ontology/") {
		return fmt.Errorf("v1host: the ontology source %q is not a protected ontology record (ontology or ontology/<name>)", ref.ID)
	}
	return nil
}

// seededRecord is the non-secret description of one seeded record.
type seededRecord struct {
	Ref      string `json:"ref"`
	Kind     string `json:"kind"`
	SHA256   string `json:"sha256"`
	Revision string `json:"revision,omitempty"`
}

// seedPlan is the protected configuration of a host: the records of the one
// seeding changeset, source first.
type seedPlan struct {
	changes []conformance.FixtureChange
	records []seededRecord
}

// planSeed builds the seeding changeset of cfg (normalized) for namespace
// ns: the ontology source, the lifecycle policy when installed, then the
// caller's protected records.
func planSeed(cfg HostConfig, ns authz.Namespace) (seedPlan, error) {
	source, err := service.MarshalOntologySource(cfg.Source)
	if err != nil {
		return seedPlan{}, fmt.Errorf("v1host: encode the ontology source: %w", err)
	}
	var plan seedPlan
	add := func(ref model.Ref, kind string, body []byte) {
		plan.changes = append(plan.changes, conformance.FixtureChange{Ref: ref, Kind: kind, Op: model.OpCreate, Body: bytes.Clone(body)})
		plan.records = append(plan.records, seededRecord{Ref: ref.ID, Kind: kind, SHA256: sha256Hex(body)})
	}
	add(cfg.SourceRef, ontologyKind, source)
	if cfg.InstallLifecycle {
		policy, err := json.Marshal(authzrpc.LifecyclePolicy{Namespace: ns, Grants: cfg.Lifecycle})
		if err != nil {
			return seedPlan{}, fmt.Errorf("v1host: encode the lifecycle policy: %w", err)
		}
		add(NodeRef(LifecyclePolicyID), lifecyclePolicyKind, policy)
	}
	for _, r := range cfg.Records {
		add(r.Ref, r.Kind, r.Body)
	}
	return plan, nil
}

// seed commits plan as one changeset by ConfigurationPrincipal on a fresh
// store: head 0 before, head 1 after, no receipt. It is the only store
// write a host makes outside the public route and the host's own lease and
// ACL maintenance.
func seed(ctx context.Context, store driver.Store, lease driver.ActiveLease, plan seedPlan) (model.Changeset, error) {
	meta, err := store.Meta(ctx)
	if err != nil {
		return model.Changeset{}, err
	}
	if !meta.Head.IsZero() {
		return model.Changeset{}, fmt.Errorf("v1host: OpenHost seeds a fresh store, and this one is at head %s; use Engine.Fresh, or Reopen for an existing host", meta.Head)
	}
	entry, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Incarnation: meta.Incarnation, Principal: ConfigurationPrincipal()}, plan.changes)
	if err != nil {
		return model.Changeset{}, fmt.Errorf("v1host: seed the protected configuration: %w", err)
	}
	if entry.Revision.String() != model.Natural64(1).String() {
		return model.Changeset{}, fmt.Errorf("v1host: the seeding changeset landed at revision %s, not 1", entry.Revision)
	}
	return entry, nil
}

// readProtected reads the protected configuration from a reader pinned to
// the current head: the source record, the lifecycle policy when installed
// and the caller's protected records. It checks their kinds and returns the
// ontology input and the stored records (source, policy, records) as
// non-secret descriptions.
func readProtected(ctx context.Context, reader driver.Reader, cfg HostConfig) (OntologyInput, []seededRecord, error) {
	refs := []model.Ref{cfg.SourceRef}
	if cfg.InstallLifecycle {
		refs = append(refs, NodeRef(LifecyclePolicyID))
	}
	for _, r := range cfg.Records {
		refs = append(refs, r.Ref)
	}
	rows, err := reader.Get(ctx, refs)
	if err != nil {
		return OntologyInput{}, nil, fmt.Errorf("v1host: read the protected configuration: %w", err)
	}
	byID := map[string]driver.Record{}
	for _, row := range rows {
		if row.Ref.IsID() && row.Ref.Branch.IsZero() {
			byID[row.Ref.ID] = row
		}
	}
	var stored []seededRecord
	take := func(ref model.Ref, kind string) (driver.Record, error) {
		row, ok := byID[ref.ID]
		if !ok || row.Kind != kind {
			return driver.Record{}, fmt.Errorf("v1host: the protected %s record %s is missing or changed kind", kind, ref.ID)
		}
		stored = append(stored, seededRecord{Ref: row.Ref.ID, Kind: row.Kind, SHA256: sha256Hex(row.Body), Revision: row.Revision.String()})
		return row, nil
	}
	source, err := take(cfg.SourceRef, ontologyKind)
	if err != nil {
		return OntologyInput{}, nil, err
	}
	decoded, err := service.DecodeOntologySource(source.Body)
	if err != nil {
		return OntologyInput{}, nil, fmt.Errorf("v1host: decode the protected ontology source %s: %w", cfg.SourceRef.ID, err)
	}
	in := OntologyInput{Reader: reader, SourceRef: cfg.SourceRef, SourceRow: source, Source: decoded}
	if cfg.InstallLifecycle {
		if _, err := take(NodeRef(LifecyclePolicyID), lifecyclePolicyKind); err != nil {
			return OntologyInput{}, nil, err
		}
	}
	for _, r := range cfg.Records {
		row, err := take(r.Ref, r.Kind)
		if err != nil {
			return OntologyInput{}, nil, err
		}
		in.Records = append(in.Records, row)
	}
	return in, stored, nil
}
