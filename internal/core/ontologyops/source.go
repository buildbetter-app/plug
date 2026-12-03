package ontologyops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func New(store ReadStore, lease driver.ActiveLease, cfg Config) (*Service, error) {
	if store == nil || lease == nil || cfg.Source == nil {
		return nil, fmt.Errorf("ontology operations require a store, active lease and protected source locator")
	}
	if cfg.AuthorizeReadBatch != nil && cfg.AuthorizeRead == nil {
		return nil, fmt.Errorf("ontology batch read authorization requires its current read authorizer")
	}
	if cfg.MaxPlans == 0 {
		cfg.MaxPlans = 64
	}
	if cfg.MaxPlans < 1 || cfg.MaxPlans > 1024 {
		return nil, fmt.Errorf("MaxPlans must be between 1 and 1024")
	}
	return &Service{store: store, lease: lease, cfg: cfg, plans: map[string]retainedPlan{}}, nil
}

// ProtectedApplyEnabled is consumed by the RPC composition root to decide
// whether ontology.apply belongs in runtime discovery. A read-only service
// never advertises a handler that would only fail at invocation time.
func (s *Service) ProtectedApplyEnabled() bool { return s != nil && s.cfg.ProtectedApplier != nil }

func failure(code model.ErrorCode, hint string) error {
	return &model.Error{Data: model.ErrorData{Code: code, Hint: hint, Retryable: code == "busy"}}
}

func mapped(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return failure("busy", "ontology read was canceled or exceeded its deadline")
	}
	if code, details, ok := driver.ErrorMapping(err); ok {
		return &model.Error{Data: model.ErrorData{Code: code, Details: details}}
	}
	return err
}

func (s *Service) admit(ctx context.Context, by model.PrincipalRef) error {
	if err := ctx.Err(); err != nil {
		return mapped(err)
	}
	if _, err := driver.PrincipalKey(by); err != nil {
		return failure("invalid_params", "invalid principal")
	}
	select {
	case <-s.lease.Lost():
		return failure("busy", "active storage lease was lost")
	default:
		if s.cfg.AuthorizeCaller != nil {
			return s.cfg.AuthorizeCaller(by)
		}
		return nil
	}
}

func (s *Service) authorize(ctx context.Context, by model.PrincipalRef, ref model.Ref, kind, project string) error {
	if s.cfg.AuthorizeRead != nil {
		err := s.cfg.AuthorizeRead(ctx, by, model.ResourceRef{Kind: kind, Ref: ref}, project)
		if s.cfg.AuthorizeDisclosure != nil {
			return memberReadError(err)
		}
		return err
	}
	return nil
}

func (s *Service) authorizeDisclosure(ctx context.Context, by model.PrincipalRef, refs []model.ResourceRef) error {
	if s.cfg.AuthorizeDisclosure == nil || len(refs) == 0 {
		return nil
	}
	return memberReadError(s.cfg.AuthorizeDisclosure(ctx, by, refs))
}

// Reports containing the entire source or its changed paths require current
// read access to every configured overlay, including projects without beads.
func (s *Service) authorizeSource(ctx context.Context, by model.PrincipalRef, src source) error {
	for project := range src.document.Overlays {
		if err := s.authorize(ctx, by, src.guard.Ref, "ontology", project); err != nil {
			return err
		}
	}
	if src.edition2Env != nil {
		for scopeKey := range src.edition2Env.Overlays {
			if err := s.authorize(ctx, by, src.guard.Ref, "ontology", scopeKey); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) reader(ctx context.Context, by model.PrincipalRef, at *model.Revision) (driver.Meta, driver.Reader, error) {
	if err := s.admit(ctx, by); err != nil {
		return driver.Meta{}, nil, err
	}
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return driver.Meta{}, nil, mapped(err)
	}
	if at != nil {
		a, aerr := at.Uint64()
		h, herr := meta.Head.Uint64()
		if aerr != nil || herr != nil || a > h {
			return driver.Meta{}, nil, failure("not_found", "ontology revision is beyond the stored history")
		}
	}
	r, err := s.store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: at})
	return meta, r, mapped(err)
}

type source struct {
	policy      *scopemigration.PolicyView
	rebuild     bool
	document    service.OntologySource
	edition2Env *edition2.Envelope
	edition2Raw []byte
	compiled    ontology.Snapshot
	problems    []Problem
	guard       SourceGuard
}

func sameRef(a, b model.Ref) bool {
	return a.IsID() && b.IsID() && a.ID == b.ID && a.Branch.String() == b.Branch.String()
}

func (s *Service) source(ctx context.Context, by model.PrincipalRef, r driver.Reader, project string) (source, error) {
	return s.readSource(ctx, by, r, project, "")
}
func (s *Service) readSource(ctx context.Context, by model.PrincipalRef, r driver.Reader, project string, rebuildStore driver.StoreID) (source, error) {
	ref, err := s.cfg.Source(project)
	if err != nil {
		return source{}, err
	}
	if err := ref.Validate(); err != nil || !ref.IsID() || !ref.Branch.IsZero() || (ref.ID != "ontology" && !strings.HasPrefix(ref.ID, "ontology/")) {
		return source{}, failure("invalid_params", "source locator must select a protected branch-zero ontology ID")
	}
	if err := s.authorize(ctx, by, ref, "ontology", project); err != nil {
		return source{}, err
	}
	rows, err := r.Get(ctx, []model.Ref{ref})
	if err != nil {
		return source{}, mapped(err)
	}
	if len(rows) == 0 {
		return source{}, failure("not_found", "protected ontology source is absent")
	}
	if len(rows) != 1 || !sameRef(rows[0].Ref, ref) || rows[0].Kind != "ontology" || rows[0].Revision == "" || rows[0].Revision.Validate() != nil {
		return source{}, failure("invalid_params", "unsupported protected ontology source identity, kind or revision")
	}
	if isEdition2EnvelopeBody(rows[0].Body) {
		env, compiled, problems, err := decodeAndCompileEdition2Source(ctx, r, rows[0])
		if err != nil {
			return source{}, err
		}
		out := source{
			edition2Env: env,
			edition2Raw: append([]byte(nil), rows[0].Body...),
			compiled:    compiled,
			problems:    problems,
			guard:       SourceGuard{Ref: ref, Revision: rows[0].Revision, BodyHash: bytesDigest(rows[0].Body), Digest: compiled.Digest()},
		}
		if len(out.problems) != 0 {
			if err := s.authorizeSource(ctx, by, out); err != nil {
				return source{}, err
			}
		}
		return out, nil
	}
	// The service owner supplies the one strict source-envelope decoder.
	doc, err := service.DecodeOntologySource(rows[0].Body)
	if err != nil {
		return source{}, failure("invalid_params", "protected ontology source cannot be decoded")
	}
	compiled, problems := service.CompileStoredOntology(ctx, r, rows[0], doc)
	rebuild := false
	if s.cfg.Coverage != nil && rebuildStore != "" && len(problems) == 0 && compiled.RequiresScopeCoverage() {
		// The property index may outlive the closure. Use the driver's
		// certified closure interval when deciding whether to rebuild.
		covered, err := scopecoverage.ClosureCovers(ctx, r, rows[0], compiled)
		if err != nil {
			return source{}, mapped(err)
		}
		rebuild = !covered
	}
	if len(problems) != 0 && s.cfg.Coverage != nil && rebuildStore != "" && (doc.CoverageRevision == nil || *doc.CoverageRevision == rows[0].Revision) {
		candidate, issues := doc.Candidate(rows[0].Revision)
		if len(issues) == 0 && candidate.RequiresStorageCoverage() && scopecoverage.VerifyForRebuild(ctx, r, rebuildStore, rows[0], candidate) == nil {
			compiled, problems, rebuild = candidate, nil, true
		}
	}
	out := source{rebuild: rebuild, document: doc, compiled: compiled, problems: []Problem{}, guard: SourceGuard{Ref: ref, Revision: rows[0].Revision, BodyHash: bytesDigest(rows[0].Body), Digest: compiled.Digest()}}
	for _, p := range problems {
		out.problems = append(out.problems, Problem{Path: p.Path, Code: string(p.Code), Message: p.Message})
	}
	// Compilation diagnostics describe the whole source, including names in
	// other project overlays. They require the same access as a full report.
	if len(out.problems) != 0 {
		if err := s.authorizeSource(ctx, by, out); err != nil {
			return source{}, err
		}
	}
	return out, nil
}

func bytesDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func digest(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return bytesDigest(raw), nil
}

func (s source) valid() error {
	if len(s.problems) != 0 || s.compiled.Digest() == "" {
		return failure("invalid_params", "protected ontology source does not compile")
	}
	return nil
}
