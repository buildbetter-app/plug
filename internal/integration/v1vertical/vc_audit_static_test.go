package v1vertical_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestVAuditStatic is cell V-AUDIT-static (brief 80 item 8, clause X1),
// labelled a STATIC DIAGNOSTIC. It is not a public-route cell: it parses the
// production Go source of the audited head with go/parser and go/ast
// (standard library only, no go/types) and runs no store, no HTTP and no
// container. It does not use the v1host recorder, which marks a cell without
// a public exchange RED; it writes its own evidence,
// $TEST_UNDECLARED_OUTPUTS_DIR/v1-vertical-cells/static-audit/audit.json and
// report.md.
//
// The four rules of the brief:
//
//   - (a) no permit-all authorizer, rule set or adapter (A1, A2);
//   - (b) no model.PrincipalRef (or its alias model.Principal) literal built
//     from request params in a write path (B1-B3);
//   - (c) no prevalidated proof injected into a writer: attest consumes
//     presence only through the seam inside its transaction (C1-C9);
//   - (d) no test hooks in the production verifier (D1-D7).
//
// Tier 1 is the V1 leaf production packages; tier 2 is every module package
// in the non-test import closure of the V1 host (internal/server/v1compose),
// computed with go/build the way go list -deps computes it, and pinned. The
// test fails on (a) any finding the allowlist does not cover, (b) any stale
// allowlist entry, (c) any planted canary violation the rules miss or any
// canary finding nobody planted, and on a missing positive pin, a missing or
// empty package, or closure drift.
func TestVAuditStatic(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("%s: working directory: %v", vcAuditCellID, err)
	}
	res := vcAuditRun(vcAuditEnv{Root: os.Getenv(vcAuditRootEnv), WorkDir: wd, Head: os.Getenv(vcAuditHeadEnv)})
	doc := &res.Doc
	dir := vcAuditEvidenceDir(t)
	if err := vcAuditWriteEvidence(dir, doc); err != nil {
		t.Fatalf("%s: write the static diagnostic evidence: %v", vcAuditCellID, err)
	}
	t.Logf("%s (%s): %s; head %s (%s); evidence %s", vcAuditCellID, vcAuditLabel, doc.Status, vcAuditOr(doc.Head, "unknown"), doc.HeadSource, dir)
	for _, tier := range doc.Tiers {
		t.Logf("%s: %d packages, %d files, %d findings", tier.Name, len(tier.Packages), len(tier.Files), len(tier.Findings))
	}
	t.Logf("canaries: %d planted, %d caught, %d unexpected; adapter checks (C8) %s",
		doc.Canary.Planted, doc.Canary.Caught, len(doc.Canary.Unexpected), vcAuditStatusText(doc.Adapter.Status, doc.Adapter.Reason))
	if doc.Status == vcAuditNotRun {
		t.Fatalf("%s NOT_RUN: %s", vcAuditCellID, strings.Join(doc.Reasons, "; "))
	}
	for _, reason := range doc.Reasons {
		t.Errorf("%s: %s", vcAuditCellID, reason)
	}
}

// vcAuditEvidenceDir is $TEST_UNDECLARED_OUTPUTS_DIR/v1-vertical-cells/
// static-audit, or the same layout under t.TempDir when the variable is
// unset.
func vcAuditEvidenceDir(t *testing.T) string {
	out := os.Getenv(vcAuditOutputEnv)
	if out == "" {
		out = t.TempDir()
		t.Logf("%s is unset; the static diagnostic evidence goes under %s", vcAuditOutputEnv, out)
	}
	return filepath.Join(out, filepath.FromSlash(vcAuditEvidence))
}

// ---------------------------------------------------------------- scan sets

const (
	vcAuditModule    = "github.com/buildbetter-app/plugs"
	vcAuditCellID    = "V-AUDIT-static"
	vcAuditLabel     = "static diagnostic"
	vcAuditRootEnv   = "PLUG_SOURCE_MODULE_ROOT"
	vcAuditHeadEnv   = "GITHUB_SHA"
	vcAuditOutputEnv = "TEST_UNDECLARED_OUTPUTS_DIR"
	vcAuditEvidence  = "v1-vertical-cells/static-audit"
	vcAuditHostRoot  = "internal/server/v1compose"
	vcAuditAdapter   = "internal/server/v1attestcompose"

	vcAuditPass   = "PASS"
	vcAuditRed    = "RED"
	vcAuditNotRun = "NOT_RUN"

	vcAuditPModel          = vcAuditModule + "/internal/core/model"
	vcAuditPAuthz          = vcAuditModule + "/internal/core/authz"
	vcAuditPPort           = vcAuditModule + "/internal/core/port"
	vcAuditPPipeline       = vcAuditModule + "/internal/core/pipeline"
	vcAuditPEvents         = vcAuditModule + "/internal/core/events"
	vcAuditPGatestate      = vcAuditModule + "/internal/core/gatestate"
	vcAuditPGateattest     = vcAuditModule + "/internal/core/gateattest"
	vcAuditPPresence       = vcAuditModule + "/internal/core/presence"
	vcAuditPPrincipal      = vcAuditModule + "/internal/core/principal"
	vcAuditPRPC            = vcAuditModule + "/internal/server/rpc"
	vcAuditPDriver         = vcAuditModule + "/internal/storage/driver"
	vcAuditPPermits        = vcAuditModule + "/internal/plugins/authzpermits"
	vcAuditPAuthn          = vcAuditModule + "/internal/server/authn"
	vcAuditPWire           = vcAuditModule + "/internal/api/wire"
	vcAuditPStepup         = vcAuditModule + "/internal/server/stepup"
	vcAuditPPrincipalAuthn = vcAuditModule + "/internal/server/principalauthn"
	vcAuditPV1compose      = vcAuditModule + "/" + vcAuditHostRoot
	vcAuditPAdapter        = vcAuditModule + "/" + vcAuditAdapter
)

// vcAuditLeafPackages is tier 1, the V1 leaf production packages. The
// adapter package (brief 70) is scanned when it holds Go files; while it
// holds none the adapter checks (C8) are NOT_RUN.
var vcAuditLeafPackages = []string{
	"internal/core/gateattest",
	"internal/core/gatestate",
	"internal/core/presence",
	"internal/core/principal",
	"internal/core/publication",
	"internal/plugins/authzpermits",
	"internal/server/authzrpc",
	"internal/server/owner",
	"internal/server/principalauthn",
	"internal/server/stepup",
	"internal/server/v1compose",
	vcAuditAdapter,
}

// vcAuditSupportPackages are parsed in tier 1 for type and result lookups
// only; tier 2 scans them.
var vcAuditSupportPackages = []string{
	"internal/core/model",
	"internal/core/service",
	"internal/api/wire",
	"internal/core/authz",
	"internal/core/port",
	"internal/core/events",
	"internal/storage/driver",
}

// vcAuditClosurePinned is tier 2 as computed at 764b89027 (unchanged at
// eb8605228): the module packages of go list -deps ./internal/server/v1compose
// (non-test imports).
// The test recomputes the closure with go/build and fails on drift, so a
// package entering or leaving the V1 host is reviewed and re-pinned.
var vcAuditClosurePinned = []string{
	"internal/api/wire",
	"internal/core/authorityfloor",
	"internal/core/authz",
	"internal/core/checkpointmeta",
	"internal/core/dumpformat",
	"internal/core/events",
	"internal/core/gateattest",
	"internal/core/gatestate",
	"internal/core/model",
	"internal/core/nativeprojection",
	"internal/core/ontology",
	"internal/core/ontology/edition2",
	"internal/core/pipeline",
	"internal/core/port",
	"internal/core/presence",
	"internal/core/principal",
	"internal/core/publication",
	"internal/core/recordimage",
	"internal/core/restore",
	"internal/core/scopeclosure",
	"internal/core/scopecoverage",
	"internal/core/scopemigration",
	"internal/core/scopeprojection",
	"internal/core/service",
	"internal/core/sourceprovenance",
	"internal/plugins/authnapikey",
	"internal/plugins/authzfixed",
	"internal/plugins/authzpermits",
	"internal/server/authn",
	"internal/server/authzrpc",
	"internal/server/claimrpc",
	"internal/server/events",
	"internal/server/owner",
	"internal/server/principalauthn",
	"internal/server/rpc",
	"internal/server/stepup",
	"internal/server/transport/httpjson",
	"internal/server/v1attestcompose",
	"internal/server/v1compose",
	"internal/server/watch",
	"internal/server/watchhttp",
	"internal/storage/driver",
	"pluginapi",
	"plugins/workflow",
	"sdk/go",
}

// ---------------------------------------------------------------- allowlist

// vcAuditAllow is one allowlisted finding, keyed on rule, file and the
// enclosing top-level declaration (never a line number). Max bounds how many
// findings the entry covers in one tier, so a second violation in the same
// declaration is not hidden.
type vcAuditAllow struct {
	Rule, File, Decl, Why string
	Max                   int
}

var vcAuditAllowlist = []vcAuditAllow{
	{Rule: "A2-writer-without-authorizer", File: "internal/server/v1compose/profile_n.go", Decl: "NewProfileN", Max: 1,
		Why: "Profile N is by design the ordinary leaf's stock no-authorizer binding (brief 61; the NHost doc in profile_n.go: no authorizer, " +
			"no V1 extension, no presence route, no owner term and no fence, so every refusal comes from the Writer's own protection). " +
			"It binds rpc.BindService on a pipeline.Writer with no authorizer (bead.create, bead.update, tx.apply and the other ordinary methods, " +
			"governed by the Writer's own protection), and its principal registry gate refuses registry writes. The V cells run on Profile I, whose Writer is built with " +
			"pipeline.WithAuthorizer(checker) in authzrpc newWithClock (pin PIN-A-writer-authorizer)."},
	{Rule: "D2-exported-mutable-var", File: "internal/core/presence/service.go", Decl: "EnrollmentPrincipal", Max: 1,
		Why: "The reserved receipt principal (system/presence-enrollment) of the offline enrollment protected write. Go has no struct " +
			"constants; the value confers no authority, and no scanned file assigns it or takes its address (D2-exported-var-assigned finds none)."},
	{Rule: "D2-exported-mutable-var", File: "internal/core/principal/write.go", Decl: "HostCapability", Max: 1,
		Why: "The reserved receipt principal (system/principal-registry) of trusted registry writes. Go has no struct constants; the value " +
			"confers no authority, and no scanned file assigns it or takes its address (D2-exported-var-assigned finds none)."},
	{Rule: "A1-permit-only-eventread", File: "internal/core/events/ports.go", Decl: "(AllowAll).Read", Max: 1,
		Why: "events.AllowAll is the explicit no-chain visibility of the CLI and composition hosts (internal/cli, internal/server/composition), " +
			"neither in the V1 closure. A2-events-allowall finds no reference to it in the closure; the owner watch reads through " +
			"serverevents.NodeAuthorization with its readPolicy."},
	{Rule: "A1-permit-only-eventread", File: "internal/core/events/ports.go", Decl: "(AllowAll).ReadResource", Max: 1,
		Why: "The resource form of events.AllowAll; same reason as (AllowAll).Read: unreferenced by every package of the V1 closure."},
	{Rule: "A1-permit-only-ruleset", File: "internal/core/authz/chain.go", Decl: "(Chain).Check", Max: 1,
		Why: "The documented uninstalled-chain branch (inside if !c.installed()). In the closure A2-uninstalled-chain finds no authz.Chain " +
			"literal without Rules, no declared authz.Chain without an initializer and no new(authz.Chain); the only authz.Chain literal " +
			"(authzrpc newCheckerWithClock) installs Rules (pin PIN-A-chain-has-rules) and is the checker's chain. Limit: a chain held in a " +
			"struct field that is never assigned is not detected (no data-flow analysis)."},
	{Rule: "A1-permit-only-ruleset", File: "internal/core/authz/chain.go", Decl: "(Chain).CheckPrepared", Max: 1,
		Why: "The prepared form of the same uninstalled-chain branch; same reason as (Chain).Check."},
	{Rule: "C1-receipt-fabricated", File: "internal/server/v1attestcompose/presence.go", Decl: "receiptOf", Max: 1,
		Why: "receiptOf maps one presence.Consumption to the attest PresenceReceipt field by field. Its only caller is the adapter's " +
			"(*Presence).Consume, which passes exactly the value p.seam.Consume(ctx, tx, held.plan) returned inside the writer's " +
			"transaction (pins PIN-C-adapter-consumes-through-seam and PIN-C-adapter-receipt-from-seam), so the receipt is the seam's own " +
			"consumption, never a prevalidated proof. Merged at 145278d5e; the adapter owner may inline it into Consume to drop this entry."},
	{Rule: "C5-proof-accepted-as-input", File: "internal/server/v1attestcompose/presence.go", Decl: "receiptOf", Max: 1,
		Why: "The same helper: its presence.Consumption parameter is the seam's consumption result from the one call site in " +
			"(*Presence).Consume (pins PIN-C-adapter-consumes-through-seam and PIN-C-adapter-receipt-from-seam), not a proof accepted from a caller."},
}

// ---------------------------------------------------------------- model

type vcAuditEnv struct {
	Root    string // PLUG_SOURCE_MODULE_ROOT
	WorkDir string
	Head    string // GITHUB_SHA
}

type vcAuditSource struct {
	Rel string
	Src []byte
}

type vcAuditPackageSource struct {
	Dir   string
	Files []vcAuditSource
}

type vcAuditPkg struct {
	Dir, Path, Name string
	Files           []*vcAuditFile
	Types           map[string]*ast.TypeSpec
	TypeFile        map[string]*vcAuditFile
	Funcs           map[string]*ast.FuncDecl
	FuncFile        map[string]*vcAuditFile
	Scanned         bool
}

type vcAuditFile struct {
	Rel     string
	Fset    *token.FileSet
	AST     *ast.File
	Imports map[string]string
	Pkg     *vcAuditPkg
	Digest  string
	Size    int
}

// vcAuditFinding is one rule hit. Func is the analysis unit
// ((*Recv).Name, Name, Name.funcN, a variable, type or field); Decl is the
// enclosing top-level declaration, the allowlist and canary key.
type vcAuditFinding struct {
	Rule   string `json:"rule"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Func   string `json:"func"`
	Decl   string `json:"decl"`
	Detail string `json:"detail"`
}

type vcAuditEntry struct {
	File   string
	Line   int
	Func   string
	Detail string
}

func (e vcAuditEntry) String() string {
	if e.File == "" {
		if e.Detail == "" {
			return e.Func
		}
		return e.Func + "  " + e.Detail
	}
	return fmt.Sprintf("%s:%d  %s  %s", e.File, e.Line, e.Func, e.Detail)
}

// vcAuditUnit is one analysis unit: a declared function or method, a
// function literal (its own body excludes nested literals), or the
// initializer of one package-level var spec.
type vcAuditUnit struct {
	File     *vcAuditFile
	Name     string
	Decl     string
	FuncDecl *ast.FuncDecl // the declaration, or the one enclosing a literal
	Type     *ast.FuncType // nil for a var unit
	Body     *ast.BlockStmt
	Lit      bool
	Var      bool
}

type vcAuditScan struct {
	Name     string
	pkgs     map[string]*vcAuditPkg
	order    []*vcAuditPkg
	units    []*vcAuditUnit
	findings []vcAuditFinding
	inv      map[string][]vcAuditEntry
	params   map[string]bool
	exported []string // import path + "." + name of each D2-exported-mutable-var
	c8       string
}

func (s *vcAuditScan) report(rule string, f *vcAuditFile, n ast.Node, fn, decl, detail string) {
	line := 0
	if n != nil && f.Fset != nil && n.Pos().IsValid() {
		line = f.Fset.Position(n.Pos()).Line
	}
	s.findings = append(s.findings, vcAuditFinding{Rule: rule, File: f.Rel, Line: line, Func: fn, Decl: decl, Detail: detail})
}

func (s *vcAuditScan) reportUnit(rule string, u *vcAuditUnit, n ast.Node, detail string) {
	s.report(rule, u.File, n, u.Name, u.Decl, detail)
}

func (s *vcAuditScan) record(section string, f *vcAuditFile, n ast.Node, fn, detail string) {
	line := 0
	if n != nil && n.Pos().IsValid() {
		line = f.Fset.Position(n.Pos()).Line
	}
	s.inv[section] = append(s.inv[section], vcAuditEntry{File: f.Rel, Line: line, Func: fn, Detail: detail})
}

// ---------------------------------------------------------------- loading

func vcAuditReadPackage(root, dir string) (vcAuditPackageSource, error) {
	src := vcAuditPackageSource{Dir: dir}
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
	if err != nil {
		return src, err
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(dir), n))
		if err != nil {
			return src, err
		}
		src.Files = append(src.Files, vcAuditSource{Rel: path.Join(dir, n), Src: b})
	}
	return src, nil
}

func vcAuditImportsOf(af *ast.File) map[string]string {
	m := map[string]string{}
	for _, s := range af.Imports {
		p, _ := strconv.Unquote(s.Path.Value)
		name := path.Base(p)
		if s.Name != nil {
			name = s.Name.Name
		}
		if name == "_" || name == "." {
			continue
		}
		m[name] = p
	}
	return m
}

func (s *vcAuditScan) load(src vcAuditPackageSource, scanned bool) error {
	ip := vcAuditModule + "/" + src.Dir
	if p, ok := s.pkgs[ip]; ok {
		p.Scanned = p.Scanned || scanned
		return nil
	}
	p := &vcAuditPkg{Dir: src.Dir, Path: ip, Types: map[string]*ast.TypeSpec{}, TypeFile: map[string]*vcAuditFile{},
		Funcs: map[string]*ast.FuncDecl{}, FuncFile: map[string]*vcAuditFile{}, Scanned: scanned}
	for _, fs := range src.Files {
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, fs.Rel, fs.Src, parser.ParseComments)
		if err != nil {
			return fmt.Errorf("parse %s: %w", fs.Rel, err)
		}
		f := &vcAuditFile{Rel: fs.Rel, Fset: fset, AST: af, Imports: vcAuditImportsOf(af), Pkg: p, Digest: vcAuditDigest(fs.Src), Size: len(fs.Src)}
		p.Name = af.Name.Name
		p.Files = append(p.Files, f)
		for _, d := range af.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				if d.Tok == token.TYPE {
					for _, spec := range d.Specs {
						ts := spec.(*ast.TypeSpec)
						p.Types[ts.Name.Name] = ts
						p.TypeFile[ts.Name.Name] = f
					}
				}
			case *ast.FuncDecl:
				if d.Recv == nil {
					p.Funcs[d.Name.Name] = d
					p.FuncFile[d.Name.Name] = f
				}
			}
		}
	}
	s.pkgs[ip] = p
	s.order = append(s.order, p)
	return nil
}

// vcAuditClosure is the module packages in the non-test import closure of
// roots, computed with go/build for the running GOOS and GOARCH: the method
// of go list -deps, without invoking the go command.
func vcAuditClosure(root string, roots []string) ([]string, error) {
	ctx := build.Default
	seen := map[string]bool{}
	var visit func(rel string) error
	visit = func(rel string) error {
		if seen[rel] {
			return nil
		}
		seen[rel] = true
		p, err := ctx.ImportDir(filepath.Join(root, filepath.FromSlash(rel)), 0)
		if err != nil {
			return fmt.Errorf("go/build %s: %w", rel, err)
		}
		for _, imp := range p.Imports {
			if rest, ok := strings.CutPrefix(imp, vcAuditModule+"/"); ok {
				if err := visit(rest); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, r := range roots {
		if err := visit(r); err != nil {
			return nil, err
		}
	}
	return vcAuditSortedKeys(seen), nil
}

// ---------------------------------------------------------------- syntax helpers

// is reports whether e names pkgPath.<one of names>: a qualified selector,
// or a bare identifier inside that package itself.
func (f *vcAuditFile) is(e ast.Expr, pkgPath string, names ...string) bool {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return f.is(x.X, pkgPath, names...)
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		if !ok || f.Imports[id.Name] != pkgPath {
			return false
		}
		return slices.Contains(names, x.Sel.Name)
	case *ast.Ident:
		return f.Pkg.Path == pkgPath && slices.Contains(names, x.Name)
	}
	return false
}

func (f *vcAuditFile) isPrincipalRef(e ast.Expr) bool {
	return f.is(vcAuditDeref(e), vcAuditPModel, "PrincipalRef", "Principal")
}

// typeKey is "importpath.Name" of a named type expression, or "".
func (f *vcAuditFile) typeKey(e ast.Expr) string {
	switch x := vcAuditDeref(e).(type) {
	case *ast.Ident:
		if f.Pkg.Types[x.Name] != nil {
			return f.Pkg.Path + "." + x.Name
		}
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			if p, ok := f.Imports[id.Name]; ok {
				return p + "." + x.Sel.Name
			}
		}
	}
	return ""
}

func vcAuditDeref(e ast.Expr) ast.Expr {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		default:
			return e
		}
	}
}

func vcAuditFieldList(fl *ast.FieldList) (names []string, types []ast.Expr) {
	if fl == nil {
		return nil, nil
	}
	for _, fd := range fl.List {
		if len(fd.Names) == 0 {
			names = append(names, "")
			types = append(types, fd.Type)
			continue
		}
		for _, n := range fd.Names {
			names = append(names, n.Name)
			types = append(types, fd.Type)
		}
	}
	return names, types
}

func vcAuditIsIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func vcAuditKey(kv *ast.KeyValueExpr) string {
	if id, ok := kv.Key.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func vcAuditDeclName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	t := d.Recv.List[0].Type
	star := ""
	if s, ok := t.(*ast.StarExpr); ok {
		star, t = "*", s.X
	}
	switch x := t.(type) {
	case *ast.IndexExpr:
		t = x.X
	case *ast.IndexListExpr:
		t = x.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return "(" + star + id.Name + ")." + d.Name.Name
	}
	return "(?)." + d.Name.Name
}

// vcAuditUnitsOf returns every declared function and method, every function
// literal (named <decl>.funcN), and one unit per package-level var spec with
// an initializer (named by its variables), so a forbidden literal at package
// level is analyzed too.
func vcAuditUnitsOf(f *vcAuditFile) []*vcAuditUnit {
	var out []*vcAuditUnit
	lits := func(name string, fd *ast.FuncDecl, body ast.Node) {
		k := 0
		ast.Inspect(body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				k++
				out = append(out, &vcAuditUnit{File: f, Name: fmt.Sprintf("%s.func%d", name, k), Decl: name, FuncDecl: fd, Type: lit.Type, Body: lit.Body, Lit: true})
			}
			return true
		})
	}
	for _, d := range f.AST.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			name := vcAuditDeclName(d)
			out = append(out, &vcAuditUnit{File: f, Name: name, Decl: name, FuncDecl: d, Type: d.Type, Body: d.Body})
			lits(name, d, d.Body)
		case *ast.GenDecl:
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs := spec.(*ast.ValueSpec)
				if len(vs.Values) == 0 {
					continue
				}
				var names []string
				for _, id := range vs.Names {
					names = append(names, id.Name)
				}
				name := strings.Join(names, ",")
				body := &ast.BlockStmt{Lbrace: vs.Pos(), Rbrace: vs.End(),
					List: []ast.Stmt{&ast.DeclStmt{Decl: &ast.GenDecl{TokPos: vs.Pos(), Tok: token.VAR, Specs: []ast.Spec{vs}}}}}
				out = append(out, &vcAuditUnit{File: f, Name: name, Decl: name, Body: body, Var: true})
				lits(name, nil, body)
			}
		}
	}
	return out
}

// vcAuditOwn inspects a unit's body without entering nested function
// literals (each literal is its own unit).
func vcAuditOwn(body *ast.BlockStmt, fn func(ast.Node) bool) {
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		return fn(n)
	})
}

// vcAuditWalkDepth visits a unit's own nodes with the number of enclosing
// if, switch and select bodies (loops do not count).
func vcAuditWalkDepth(body *ast.BlockStmt, visit func(ast.Node, int)) {
	var stmts func([]ast.Stmt, int)
	var stmt func(ast.Stmt, int)
	expr := func(n ast.Node, d int) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(m ast.Node) bool {
			if m == nil {
				return false
			}
			if _, ok := m.(*ast.FuncLit); ok {
				return false
			}
			visit(m, d)
			return true
		})
	}
	stmts = func(list []ast.Stmt, d int) {
		for _, s := range list {
			stmt(s, d)
		}
	}
	stmt = func(s ast.Stmt, d int) {
		switch x := s.(type) {
		case *ast.IfStmt:
			if x.Init != nil {
				stmt(x.Init, d)
			}
			expr(x.Cond, d)
			stmts(x.Body.List, d+1)
			if x.Else != nil {
				stmt(x.Else, d+1)
			}
		case *ast.SwitchStmt:
			if x.Init != nil {
				stmt(x.Init, d)
			}
			expr(x.Tag, d)
			for _, c := range x.Body.List {
				cc := c.(*ast.CaseClause)
				for _, e := range cc.List {
					expr(e, d)
				}
				stmts(cc.Body, d+1)
			}
		case *ast.TypeSwitchStmt:
			if x.Init != nil {
				stmt(x.Init, d)
			}
			stmt(x.Assign, d)
			for _, c := range x.Body.List {
				stmts(c.(*ast.CaseClause).Body, d+1)
			}
		case *ast.SelectStmt:
			for _, c := range x.Body.List {
				cc := c.(*ast.CommClause)
				if cc.Comm != nil {
					stmt(cc.Comm, d)
				}
				stmts(cc.Body, d+1)
			}
		case *ast.ForStmt:
			if x.Init != nil {
				stmt(x.Init, d)
			}
			expr(x.Cond, d)
			if x.Post != nil {
				stmt(x.Post, d)
			}
			stmts(x.Body.List, d)
		case *ast.RangeStmt:
			expr(x.X, d)
			stmts(x.Body.List, d)
		case *ast.BlockStmt:
			stmts(x.List, d)
		case *ast.LabeledStmt:
			stmt(x.Stmt, d)
		default:
			expr(s, d)
		}
	}
	stmts(body.List, 0)
}

// ---------------------------------------------------------------- driver

// vcAuditAnalyze parses the scan packages (scanned) and the support packages
// (parsed for lookups only) and runs every rule.
func vcAuditAnalyze(name string, scan, support []vcAuditPackageSource) (*vcAuditScan, error) {
	s := &vcAuditScan{Name: name, pkgs: map[string]*vcAuditPkg{}, inv: map[string][]vcAuditEntry{}, params: map[string]bool{}}
	for _, src := range scan {
		if err := s.load(src, true); err != nil {
			return nil, err
		}
	}
	for _, src := range support {
		if err := s.load(src, false); err != nil {
			return nil, err
		}
	}
	for _, p := range s.order {
		for _, f := range p.Files {
			s.units = append(s.units, vcAuditUnitsOf(f)...)
		}
	}
	// Rule B: params types are discovered at the handlers of every parsed
	// package (phase 1) and closed over same-package fields; then the sinks
	// run on the scanned packages (phase 2).
	s.ruleB(1)
	s.closeParamsTypes()
	s.ruleB(2)
	s.ruleBTypes()
	for _, u := range s.units {
		if !u.File.Pkg.Scanned {
			continue
		}
		s.ruleA(u)
		s.ruleA2(u)
		s.ruleB3(u)
		s.ruleC(u)
		s.ruleCObservation(u)
	}
	for _, p := range s.order {
		if !p.Scanned {
			continue
		}
		for _, f := range p.Files {
			s.ruleDFile(f)
			s.ruleC7(f)
			for _, d := range f.AST.Decls {
				if g, ok := d.(*ast.GenDecl); ok {
					ast.Inspect(g, func(n ast.Node) bool {
						if cl, ok := n.(*ast.CompositeLit); ok && f.isPrincipalRef(cl.Type) {
							s.record("B.package-level-principal-literals", f, cl, "", "")
						}
						return true
					})
				}
			}
		}
	}
	for _, u := range s.units {
		if !u.File.Pkg.Scanned || u.Lit || u.Var {
			continue
		}
		ast.Inspect(u.Body, func(n ast.Node) bool {
			if cl, ok := n.(*ast.CompositeLit); ok && u.File.isPrincipalRef(cl.Type) && len(cl.Elts) > 0 {
				s.record("B.all-principal-literals", u.File, cl, u.Name, vcAuditRender(u.File.Fset, cl))
			}
			return true
		})
	}
	s.ruleD2Assigned()
	s.ruleDVerifier()
	s.ruleC6()
	s.ruleC8()
	sort.SliceStable(s.findings, func(i, j int) bool {
		a, b := s.findings[i], s.findings[j]
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Func < b.Func
	})
	return s, nil
}

// ---------------------------------------------------------------- rule (a)

func vcAuditIsSliceOf(f *vcAuditFile, e ast.Expr, pkgPath, name string) bool {
	a, ok := e.(*ast.ArrayType)
	return ok && a.Len == nil && f.is(a.Elt, pkgPath, name)
}

// vcAuditRoleOf classifies a function unit by its signature: authorizer,
// obligation, ruleset, link, filter, authority or eventread.
func vcAuditRoleOf(u *vcAuditUnit) string {
	if u.Type == nil {
		return ""
	}
	f := u.File
	_, res := vcAuditFieldList(u.Type.Results)
	_, par := vcAuditFieldList(u.Type.Params)
	has := func(pkgPath string, names ...string) bool {
		for _, t := range par {
			if f.is(vcAuditDeref(t), pkgPath, names...) {
				return true
			}
		}
		return false
	}
	base := u.Name
	if i := strings.LastIndex(base, "."); i >= 0 {
		base = base[i+1:]
	}
	errLast := len(res) >= 1 && vcAuditIsIdent(res[len(res)-1], "error")
	switch {
	case len(res) == 1 && errLast && (has(vcAuditPPort, "AuthorizationStage") ||
		strings.HasPrefix(strings.ToLower(base), "authorize") && (has(vcAuditPPort, "ProposedChange", "SnapshotReader") || has(vcAuditPModel, "PrincipalRef", "Principal"))):
		return "authorizer"
	case errLast && (base == "PlanObligation" || base == "ConsumeObligation" || has(vcAuditPGatestate, "ObligationRequest")):
		return "obligation"
	case len(res) == 2 && errLast && vcAuditIsSliceOf(f, res[0], vcAuditPAuthz, "Decision"):
		return "ruleset"
	case len(res) == 2 && errLast && vcAuditIsSliceOf(f, res[0], vcAuditPAuthz, "Step"):
		return "link"
	case len(res) == 2 && errLast && f.is(res[0], vcAuditPAuthz, "FilterTemplate", "FilterExpr"):
		return "filter"
	case len(res) == 2 && errLast && f.is(res[0], vcAuditPGateattest, "AuthorityDecision"):
		return "authority"
	case len(res) == 2 && errLast && f.is(res[0], vcAuditPEvents, "Visibility", "ResourceVisibility"):
		return "eventread"
	}
	return ""
}

// ruleA is A1: permit-only implementations of the authorization roles.
func (s *vcAuditScan) ruleA(u *vcAuditUnit) {
	f := u.File
	role := vcAuditRoleOf(u)
	if role == "" {
		return
	}
	s.record("A.roles", f, u.Body, u.Name, role)
	switch role {
	case "authorizer", "obligation":
		returns, nilErr, panics := 0, 0, false
		vcAuditOwn(u.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ReturnStmt:
				returns++
				if len(x.Results) > 0 && vcAuditIsIdent(x.Results[len(x.Results)-1], "nil") {
					nilErr++
				}
			case *ast.CallExpr:
				if vcAuditIsIdent(x.Fun, "panic") {
					panics = true
				}
			}
			return true
		})
		if returns > 0 && returns == nilErr && !panics {
			s.reportUnit("A1-permit-only-"+role, u, u.Body, "every return path admits (nil error)")
		}
	case "ruleset", "link":
		allow, refuse := false, false
		var at ast.Node
		vcAuditOwn(u.Body, func(n ast.Node) bool {
			check := func(v ast.Expr, node ast.Node) {
				switch {
				case f.is(v, vcAuditPAuthz, "Allow"):
					allow = true
					if at == nil {
						at = node
					}
				case f.is(v, vcAuditPAuthz, "NoDecision", "Deny"):
					refuse = true
				}
			}
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				if vcAuditKey(x) == "Effect" {
					check(x.Value, x)
				}
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "Effect" && i < len(x.Rhs) {
						check(x.Rhs[i], x)
					}
				}
			}
			return true
		})
		if allow && !refuse {
			s.reportUnit("A1-permit-only-"+role, u, at, "constructs Allow and never NoDecision/Deny")
		}
	case "filter":
		vcAuditWalkDepth(u.Body, func(n ast.Node, d int) {
			kv, ok := n.(*ast.KeyValueExpr)
			if !ok || vcAuditKey(kv) != "Permit" || d != 0 {
				return
			}
			if cl, ok := kv.Value.(*ast.CompositeLit); ok {
				for _, e := range cl.Elts {
					if k, ok := e.(*ast.KeyValueExpr); ok && vcAuditKey(k) == "Op" && f.is(k.Value, vcAuditPAuthz, "True") {
						s.reportUnit("A1-permit-true-filter", u, kv, "unconditional Permit {Op: True}")
					}
				}
			}
		})
	case "authority":
		vcAuditOwn(u.Body, func(n ast.Node) bool {
			if kv, ok := n.(*ast.KeyValueExpr); ok && vcAuditKey(kv) == "Permit" && vcAuditIsIdent(kv.Value, "true") {
				s.reportUnit("A1-permit-literal-authority", u, kv, "AuthorityDecision{Permit: true} literal")
			}
			return true
		})
	case "eventread":
		literalTrue, other := false, false
		var at ast.Node
		vcAuditOwn(u.Body, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok || !f.is(cl.Type, vcAuditPEvents, "Visibility", "ResourceVisibility") {
				return true
			}
			readable := false
			for _, e := range cl.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok && vcAuditKey(kv) == "Readable" {
					readable = true
					if vcAuditIsIdent(kv.Value, "true") {
						literalTrue, at = true, kv
					} else {
						other = true
					}
				}
			}
			if !readable {
				other = true
			}
			return true
		})
		if literalTrue && !other {
			s.reportUnit("A1-permit-only-eventread", u, at, "only Readable: true is ever returned")
		}
	}
}

// ruleA2 is A2: composition shapes that bypass the chain. It runs on every
// unit (closures and package-level initializers included).
func (s *vcAuditScan) ruleA2(u *vcAuditUnit) {
	f := u.File
	authorizer := func(c *ast.CallExpr) bool {
		return f.is(c.Fun, vcAuditPPipeline, "WithAuthorizer") && !(len(c.Args) == 1 && vcAuditIsIdent(c.Args[0], "nil"))
	}
	vcAuditOwn(u.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if f.is(x, vcAuditPEvents, "AllowAll") && f.Pkg.Path != vcAuditPEvents {
				s.reportUnit("A2-events-allowall", u, x, "reference to events.AllowAll")
			}
		case *ast.CompositeLit:
			if f.is(x.Type, vcAuditPAuthz, "Chain") {
				components := false
				for _, e := range x.Elts {
					kv, ok := e.(*ast.KeyValueExpr)
					if !ok || (vcAuditKey(kv) != "Links" && vcAuditKey(kv) != "Rules") || vcAuditIsIdent(kv.Value, "nil") {
						continue
					}
					if cl, ok := kv.Value.(*ast.CompositeLit); ok && len(cl.Elts) == 0 {
						continue
					}
					components = true
				}
				s.record("A2.chain-literals", f, x, u.Name, fmt.Sprintf("components=%v", components))
				if !components {
					s.reportUnit("A2-uninstalled-chain", u, x, "authz.Chain literal without Links or Rules (allows every unscoped caller)")
				}
			}
			if f.is(x.Type, vcAuditPPermits, "Tuple") || vcAuditIsSliceOf(f, x.Type, vcAuditPPermits, "Tuple") {
				ast.Inspect(x, func(m ast.Node) bool {
					if b, ok := m.(*ast.BasicLit); ok && b.Kind == token.STRING && (b.Value == `"*"` || b.Value == `""`) {
						s.reportUnit("A2-permit-wildcard", u, b, "authzpermits.Tuple with a wildcard or empty string literal")
					}
					return true
				})
				return false
			}
		case *ast.ValueSpec:
			// A declared authz.Chain without an initializer is the zero
			// chain: no rules installed.
			if x.Type != nil && f.is(x.Type, vcAuditPAuthz, "Chain") && len(x.Values) == 0 {
				s.reportUnit("A2-uninstalled-chain", u, x, "var of type authz.Chain without an initializer (the zero chain allows every unscoped caller)")
			}
		case *ast.CallExpr:
			if vcAuditIsIdent(x.Fun, "new") && len(x.Args) == 1 && f.is(x.Args[0], vcAuditPAuthz, "Chain") {
				s.reportUnit("A2-uninstalled-chain", u, x, "new(authz.Chain) (the zero chain allows every unscoped caller)")
			}
			if f.is(x.Fun, vcAuditPPipeline, "WithAuthorizer") && len(x.Args) == 1 && vcAuditIsIdent(x.Args[0], "nil") {
				s.reportUnit("A2-nil-authorizer", u, x, "pipeline.WithAuthorizer(nil)")
			}
			if f.is(x.Fun, vcAuditPPipeline, "New", "NewWithTelemetry") && f.Pkg.Path != vcAuditPPipeline {
				ok := false
				for _, a := range x.Args {
					if c, isCall := a.(*ast.CallExpr); isCall && authorizer(c) {
						ok = true
					}
				}
				if !ok && x.Ellipsis.IsValid() && u.FuncDecl != nil {
					ast.Inspect(u.FuncDecl.Body, func(m ast.Node) bool {
						if c, isCall := m.(*ast.CallExpr); isCall && authorizer(c) {
							ok = true
						}
						return true
					})
				}
				s.record("A2.pipeline-new", f, x, u.Name, fmt.Sprintf("authorizer=%v", ok))
				if !ok {
					s.reportUnit("A2-writer-without-authorizer", u, x, "pipeline.New without pipeline.WithAuthorizer (Writer allows every caller)")
				}
			}
		}
		return true
	})
}

// ---------------------------------------------------------------- rule (b)

// vcAuditPrincipalBearing are the types whose value names an actor.
var vcAuditPrincipalBearing = map[string]bool{
	vcAuditPModel + ".PrincipalRef": true, vcAuditPModel + ".Principal": true,
	vcAuditPAuthz + ".Caller": true, vcAuditPPrincipal + ".Caller": true, vcAuditPPrincipal + ".Verified": true,
	vcAuditPGateattest + ".Caller": true, vcAuditPGateattest + ".Identity": true, vcAuditPAuthn + ".Credential": true,
}

// vcAuditVocabulary is shared vocabulary that never becomes a params type,
// so its every use is not seeded.
var vcAuditVocabulary = map[string]bool{vcAuditPModel: true, vcAuditPWire: true, vcAuditPDriver: true}

type vcAuditTaint struct {
	s        *vcAuditScan
	f        *vcAuditFile
	httpVars map[string]bool // *http.Request parameters
	callVars map[string]bool // rpc.Call parameters
	tainted  map[string]bool
	decl     map[string]ast.Expr // identifier -> declared type (flow-insensitive)
}

// vcAuditTypeRefs visits the named types a type expression carries as data
// (fields, elements, keys, values), not method or function signatures.
func vcAuditTypeRefs(e ast.Expr, visit func(ast.Expr)) {
	switch x := e.(type) {
	case *ast.Ident, *ast.SelectorExpr:
		visit(x)
	case *ast.StarExpr:
		vcAuditTypeRefs(x.X, visit)
	case *ast.ParenExpr:
		vcAuditTypeRefs(x.X, visit)
	case *ast.ArrayType:
		vcAuditTypeRefs(x.Elt, visit)
	case *ast.MapType:
		vcAuditTypeRefs(x.Key, visit)
		vcAuditTypeRefs(x.Value, visit)
	case *ast.ChanType:
		vcAuditTypeRefs(x.Value, visit)
	case *ast.StructType:
		for _, fd := range x.Fields.List {
			vcAuditTypeRefs(fd.Type, visit)
		}
	case *ast.IndexExpr:
		vcAuditTypeRefs(x.X, visit)
		vcAuditTypeRefs(x.Index, visit)
	}
}

func (s *vcAuditScan) lookupType(key string) (*ast.TypeSpec, *vcAuditFile) {
	i := strings.LastIndex(key, ".")
	if i < 0 {
		return nil, nil
	}
	p := s.pkgs[key[:i]]
	if p == nil {
		return nil, nil
	}
	return p.Types[key[i+1:]], p.TypeFile[key[i+1:]]
}

// fieldType returns the declared type of field name in struct type key.
func (s *vcAuditScan) fieldType(key, name string) (ast.Expr, *vcAuditFile) {
	ts, tf := s.lookupType(key)
	if ts == nil {
		return nil, nil
	}
	st, ok := ts.Type.(*ast.StructType)
	if !ok {
		return nil, nil
	}
	for _, fd := range st.Fields.List {
		for _, n := range fd.Names {
			if n.Name == name {
				return fd.Type, tf
			}
		}
		if len(fd.Names) == 0 {
			if k := tf.typeKey(fd.Type); strings.HasSuffix(k, "."+name) {
				return fd.Type, tf
			}
		}
	}
	return nil, nil
}

func (s *vcAuditScan) resultTypeOf(f *vcAuditFile, fun ast.Expr) (ast.Expr, *vcAuditFile) {
	switch x := fun.(type) {
	case *ast.Ident:
		if d := f.Pkg.Funcs[x.Name]; d != nil {
			if _, res := vcAuditFieldList(d.Type.Results); len(res) > 0 {
				return res[0], f.Pkg.FuncFile[x.Name]
			}
		}
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			if p := s.pkgs[f.Imports[id.Name]]; p != nil {
				if d := p.Funcs[x.Sel.Name]; d != nil {
					if _, res := vcAuditFieldList(d.Type.Results); len(res) > 0 {
						return res[0], p.FuncFile[x.Sel.Name]
					}
				}
			}
		}
	}
	return nil, nil
}

// paramsCandidate admits a decoded params type declared in a scanned
// package that is not shared vocabulary.
func (s *vcAuditScan) paramsCandidate(k string) bool {
	i := strings.LastIndex(k, ".")
	if k == "" || i < 0 || vcAuditVocabulary[k[:i]] {
		return false
	}
	p := s.pkgs[k[:i]]
	return p != nil && p.Scanned
}

func (t *vcAuditTaint) isSource(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch name := sel.Sel.Name; {
	case t.callVars[id.Name] && (name == "Params" || name == "Meta"):
		return true // JSON-RPC params, including the dispatcher-decoded _meta
	case t.httpVars[id.Name] && (name == "Body" || name == "URL" || name == "Form" || name == "PostForm" || name == "FormValue"):
		return true // HTTP body, query and form; headers carry only the verified bearer
	}
	return false
}

func (t *vcAuditTaint) exprType(e ast.Expr) (ast.Expr, *vcAuditFile) {
	switch x := e.(type) {
	case *ast.Ident:
		if ty, ok := t.decl[x.Name]; ok {
			return ty, t.f
		}
	case *ast.ParenExpr:
		return t.exprType(x.X)
	case *ast.StarExpr:
		return t.exprType(x.X)
	case *ast.SelectorExpr:
		ty, tf := t.exprType(x.X)
		if ty == nil {
			return nil, nil
		}
		return t.s.fieldType(tf.typeKey(ty), x.Sel.Name)
	}
	return nil, nil
}

func (t *vcAuditTaint) is(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.Ident:
			if t.tainted[x.Name] {
				found = true
			}
		case *ast.SelectorExpr:
			if t.isSource(x) {
				found = true
				return false
			}
			if ty, tf := t.exprType(x); ty != nil && t.s.params[tf.typeKey(ty)] {
				found = true
				return false
			}
			if !t.is(x.X) {
				return false // never descend into Sel
			}
			found = true
		}
		return true
	})
	return found
}

func (s *vcAuditScan) newTaint(u *vcAuditUnit) *vcAuditTaint {
	t := &vcAuditTaint{s: s, f: u.File, httpVars: map[string]bool{}, callVars: map[string]bool{}, tainted: map[string]bool{}, decl: map[string]ast.Expr{}}
	f := u.File
	addParams := func(ft *ast.FuncType) {
		if ft == nil {
			return
		}
		names, types := vcAuditFieldList(ft.Params)
		for i, n := range names {
			if n == "" || n == "_" {
				continue
			}
			t.decl[n] = types[i]
			if f.is(vcAuditDeref(types[i]), vcAuditPRPC, "Call") {
				t.callVars[n] = true
			}
			if f.is(vcAuditDeref(types[i]), "net/http", "Request") {
				t.httpVars[n] = true
			}
			if s.params[f.typeKey(types[i])] {
				t.tainted[n] = true
			}
			if f.is(types[i], "encoding/json", "RawMessage") && n == "params" {
				t.tainted[n] = true
			}
		}
		rn, rt := vcAuditFieldList(ft.Results)
		for i, n := range rn {
			if n != "" {
				t.decl[n] = rt[i]
			}
		}
	}
	if u.FuncDecl != nil && u.FuncDecl.Recv != nil {
		for _, fld := range u.FuncDecl.Recv.List {
			for _, n := range fld.Names {
				t.decl[n.Name] = fld.Type
			}
		}
	}
	body := u.Body
	if u.Lit && u.FuncDecl != nil {
		addParams(u.FuncDecl.Type) // a literal sees its declaration's parameters
		body = u.FuncDecl.Body
	}
	addParams(u.Type)
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			addParams(x.Type)
		case *ast.ValueSpec:
			for _, id := range x.Names {
				if x.Type != nil {
					t.decl[id.Name] = x.Type
				}
			}
		case *ast.AssignStmt:
			if x.Tok != token.DEFINE {
				return true
			}
			if len(x.Lhs) == len(x.Rhs) {
				for i, l := range x.Lhs {
					id, ok := l.(*ast.Ident)
					if !ok {
						continue
					}
					switch r := x.Rhs[i].(type) {
					case *ast.CompositeLit:
						if r.Type != nil {
							t.decl[id.Name] = r.Type
						}
					case *ast.UnaryExpr:
						if cl, ok := r.X.(*ast.CompositeLit); ok && r.Op == token.AND && cl.Type != nil {
							t.decl[id.Name] = cl.Type
						}
					case *ast.CallExpr:
						if ty, tf := s.resultTypeOf(f, r.Fun); ty != nil && tf == f {
							t.decl[id.Name] = ty
						}
					}
				}
			} else if len(x.Rhs) == 1 {
				if c, ok := x.Rhs[0].(*ast.CallExpr); ok {
					if ty, tf := s.resultTypeOf(f, c.Fun); ty != nil && tf == f {
						if id, ok := x.Lhs[0].(*ast.Ident); ok {
							t.decl[id.Name] = ty
						}
					}
				}
			}
		}
		return true
	})
	return t
}

func vcAuditIsDecoderCall(c *ast.CallExpr) bool {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Decode"
}

// run propagates taint to a fixpoint over the whole declaration body
// (closures included) and returns the decode targets of first-hop sources.
func (t *vcAuditTaint) run(body *ast.BlockStmt) (firstHop []string) {
	firstHopSet := map[string]bool{}
	for changed := true; changed; {
		changed = false
		mark := func(name string) {
			if name != "" && name != "_" && !t.tainted[name] {
				t.tainted[name] = true
				changed = true
			}
		}
		ast.Inspect(body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				rhsTainted := false
				for _, r := range x.Rhs {
					if t.is(r) {
						rhsTainted = true
					}
				}
				if rhsTainted {
					for _, l := range x.Lhs {
						if id, ok := l.(*ast.Ident); ok {
							mark(id.Name)
						}
					}
				}
			case *ast.ValueSpec:
				for _, v := range x.Values {
					if t.is(v) {
						for _, id := range x.Names {
							mark(id.Name)
						}
					}
				}
			case *ast.RangeStmt:
				if t.is(x.X) {
					if id, ok := x.Key.(*ast.Ident); ok {
						mark(id.Name)
					}
					if id, ok := x.Value.(*ast.Ident); ok {
						mark(id.Name)
					}
				}
			case *ast.CallExpr:
				src, direct := false, false
				for _, a := range x.Args {
					if t.is(a) {
						src = true
					}
					if t.isSource(a) {
						direct = true
					}
					ast.Inspect(a, func(m ast.Node) bool {
						if e, ok := m.(ast.Expr); ok && t.isSource(e) {
							direct = true
						}
						return true
					})
				}
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && t.is(sel.X) {
					src = true
				}
				for _, a := range x.Args {
					if id, ok := a.(*ast.Ident); ok && t.httpVars[id.Name] {
						src, direct = true, true // decodeStrict(r, &target)
					}
				}
				if !src {
					return true
				}
				for _, a := range x.Args {
					ue, ok := a.(*ast.UnaryExpr)
					if !ok || ue.Op != token.AND {
						continue
					}
					id, ok := ue.X.(*ast.Ident)
					if !ok {
						continue
					}
					mark(id.Name)
					if (direct || (vcAuditIsDecoderCall(x) && t.is(x.Fun.(*ast.SelectorExpr).X))) && !firstHopSet[id.Name] {
						firstHopSet[id.Name] = true
						firstHop = append(firstHop, id.Name)
					}
				}
			}
			return true
		})
	}
	return firstHop
}

// closeParamsTypes adds the same-package named types reachable from the
// params types through their data members.
func (s *vcAuditScan) closeParamsTypes() {
	for changed := true; changed; {
		changed = false
		for _, key := range vcAuditSortedKeys(s.params) {
			ts, tf := s.lookupType(key)
			if ts == nil {
				continue
			}
			vcAuditTypeRefs(ts.Type, func(e ast.Expr) {
				k := tf.typeKey(e)
				if k == "" || !strings.HasPrefix(k, tf.Pkg.Path+".") || s.params[k] || vcAuditPrincipalBearing[k] {
					return
				}
				if st, _ := s.lookupType(k); st != nil {
					s.params[k] = true
					changed = true
				}
			})
		}
	}
}

// ruleBTypes is B2: a params type must not carry a principal.
func (s *vcAuditScan) ruleBTypes() {
	for _, key := range vcAuditSortedKeys(s.params) {
		ts, tf := s.lookupType(key)
		if ts == nil {
			s.inv["B.params-types"] = append(s.inv["B.params-types"], vcAuditEntry{Func: key, Detail: "(type source not parsed)"})
			continue
		}
		s.inv["B.params-types"] = append(s.inv["B.params-types"], vcAuditEntry{Func: key})
		if !tf.Pkg.Scanned {
			continue
		}
		vcAuditTypeRefs(ts.Type, func(e ast.Expr) {
			if k := tf.typeKey(e); vcAuditPrincipalBearing[k] {
				s.report("B2-params-type-carries-principal", tf, e, key, ts.Name.Name, "params-derived type has a principal-bearing member "+k)
			}
		})
	}
}

// ruleB is rule (b). Phase 1 discovers params types at the handlers; phase 2
// reports principal-bearing sinks fed by request params in scanned packages.
// Every declaration is analyzed with its closures, because handlers live in
// Register(..., func(ctx, c Call) ...) literals.
func (s *vcAuditScan) ruleB(phase int) {
	for _, u := range s.units {
		if u.Lit {
			continue
		}
		t := s.newTaint(u)
		if phase == 1 && len(t.callVars) == 0 && len(t.httpVars) == 0 {
			continue
		}
		f := u.File
		ast.Inspect(u.Body, func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				names, types := vcAuditFieldList(lit.Type.Params)
				for i, nm := range names {
					if f.is(vcAuditDeref(types[i]), vcAuditPRPC, "Call") {
						t.callVars[nm] = true
					}
					if s.params[f.typeKey(types[i])] {
						t.tainted[nm] = true
					}
				}
			}
			return true
		})
		if len(t.callVars) == 0 && len(t.httpVars) == 0 && len(t.tainted) == 0 {
			continue
		}
		hops := t.run(u.Body)
		if phase == 1 {
			for _, h := range hops {
				if ty, ok := t.decl[h]; ok {
					if k := f.typeKey(ty); s.paramsCandidate(k) {
						s.params[k] = true
						s.record("B.first-hop", f, u.Body, u.Name, h+" : "+k)
					}
				} else {
					s.record("B.first-hop", f, u.Body, u.Name, h+" : (untyped)")
				}
			}
			// direct parse results: x, err := pkg.Parse(call.Params, ...)
			ast.Inspect(u.Body, func(n ast.Node) bool {
				as, ok := n.(*ast.AssignStmt)
				if !ok || len(as.Rhs) != 1 {
					return true
				}
				c, ok := as.Rhs[0].(*ast.CallExpr)
				if !ok {
					return true
				}
				for _, a := range c.Args {
					if !t.isSource(a) {
						continue
					}
					if ty, tf := s.resultTypeOf(f, c.Fun); ty != nil {
						if k := tf.typeKey(ty); s.paramsCandidate(k) {
							s.params[k] = true
							s.record("B.first-hop", f, as, u.Name, "parse result : "+k)
						}
					}
				}
				return true
			})
			continue
		}
		if !f.Pkg.Scanned {
			continue
		}
		if len(t.callVars) > 0 {
			s.record("B.handlers", f, u.Body, u.Name, fmt.Sprintf("call params=%v", vcAuditSortedKeys(t.callVars)))
		}
		if len(t.httpVars) > 0 {
			s.record("B.http-handlers", f, u.Body, u.Name, fmt.Sprintf("request params=%v", vcAuditSortedKeys(t.httpVars)))
		}
		ast.Inspect(u.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if f.isPrincipalRef(x.Type) || vcAuditPrincipalBearing[f.typeKey(x.Type)] {
					for _, e := range x.Elts {
						v := e
						if kv, ok := e.(*ast.KeyValueExpr); ok {
							v = kv.Value
						}
						if t.is(v) {
							s.reportUnit("B1-principal-literal-from-params", u, x, "principal/caller/credential literal built from request params")
							break
						}
					}
				}
			case *ast.CallExpr:
				tainted := false
				for _, a := range x.Args {
					if t.is(a) {
						tainted = true
					}
					if id, ok := a.(*ast.Ident); ok && t.httpVars[id.Name] {
						tainted = true
					}
				}
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && t.is(sel.X) {
					tainted = true
				}
				if !tainted {
					return true
				}
				for _, a := range x.Args {
					ue, ok := a.(*ast.UnaryExpr)
					if !ok || ue.Op != token.AND {
						continue
					}
					if id, ok := ue.X.(*ast.Ident); ok {
						if ty, ok := t.decl[id.Name]; ok && (f.isPrincipalRef(ty) || vcAuditPrincipalBearing[f.typeKey(ty)]) {
							s.reportUnit("B1-principal-decoded-from-params", u, x, "request params decoded straight into a principal/caller value "+id.Name)
						}
					}
				}
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					sel, ok := l.(*ast.SelectorExpr)
					if !ok {
						continue
					}
					if id, ok := sel.X.(*ast.Ident); ok && t.callVars[id.Name] && sel.Sel.Name == "Principal" {
						s.reportUnit("B3-call-principal-assigned", u, x, "the authenticated call.Principal is overwritten")
					}
					if (sel.Sel.Name == "Kind" || sel.Sel.Name == "ID" || sel.Sel.Name == "Sponsor") && i < len(x.Rhs) && t.is(x.Rhs[i]) {
						if ty, tf := t.exprType(sel.X); ty != nil && tf.isPrincipalRef(ty) {
							s.reportUnit("B1-principal-field-from-params", u, x, "PrincipalRef field assigned from request params")
						}
					}
				}
			}
			return true
		})
	}
}

// ruleB3 is B3-rpc-call-constructed on every unit: only the dispatcher
// builds an rpc.Call, so only it can set the authenticated Principal.
func (s *vcAuditScan) ruleB3(u *vcAuditUnit) {
	f := u.File
	if f.Pkg.Path == vcAuditPRPC {
		return
	}
	vcAuditOwn(u.Body, func(n ast.Node) bool {
		if cl, ok := n.(*ast.CompositeLit); ok && f.is(cl.Type, vcAuditPRPC, "Call") {
			s.reportUnit("B3-rpc-call-constructed", u, cl, "rpc.Call literal outside the dispatcher")
		}
		return true
	})
}

// ---------------------------------------------------------------- rule (c)

// vcAuditPresencePins are the only producers of presence proof values.
var vcAuditPresencePins = map[string]string{
	"Consumption":       "(*Service).consume",
	"ConsumptionMark":   "(*Service).consume",
	"Assurance":         "(*Service).Complete",
	"VerifiedAssertion": "(RelyingParty).VerifyAssertion",
	"Challenge":         "(*Service).Begin",
	"Plan":              "(*Service).Plan",
}

// vcAuditGateRecordPins are the only producers of gate records.
var vcAuditGateRecordPins = map[string]string{
	"Decision":    "(*Writer).stage",
	"Observation": "(*Writer).stage",
	"Consumption": "(*DecisionConsumer).Consume",
}

// vcAuditProofFields are the struct fields that may hold a validated proof.
var vcAuditProofFields = []string{
	"internal/core/gateattest.Observation.Presence",
	"internal/core/presence.Challenge.Assurance",
	"internal/core/presence.Consumption.Assurance",
}

// vcAuditAdapterConsume reports whether fd is the allowed shape of the
// attest Presence adapter: a method Consume(ctx, tx driver.WriteTx, ...)
// (gateattest.PresenceReceipt, error) that calls X.Consume(ctx, tx, ...)
// with its own tx and never .Check(.
func vcAuditAdapterConsume(f *vcAuditFile, fd *ast.FuncDecl) bool {
	if fd == nil || fd.Name.Name != "Consume" || fd.Recv == nil || fd.Body == nil {
		return false
	}
	names, types := vcAuditFieldList(fd.Type.Params)
	tx := ""
	for i, t := range types {
		if f.is(t, vcAuditPDriver, "WriteTx") {
			tx = names[i]
		}
	}
	_, res := vcAuditFieldList(fd.Type.Results)
	if tx == "" || len(res) != 2 || !f.is(res[0], vcAuditPGateattest, "PresenceReceipt") {
		return false
	}
	consumes, checks := false, false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "Consume" && len(c.Args) >= 2 && vcAuditIsIdent(c.Args[1], tx) {
				consumes = true
			}
			if sel.Sel.Name == "Check" {
				checks = true
			}
		}
		return true
	})
	return consumes && !checks
}

func vcAuditTxParam(f *vcAuditFile, ft *ast.FuncType) string {
	if ft == nil {
		return ""
	}
	names, types := vcAuditFieldList(ft.Params)
	tx := ""
	for i, t := range types {
		if f.is(t, vcAuditPDriver, "WriteTx") {
			tx = names[i]
		}
	}
	return tx
}

// ruleC is C1, C2, C3, C4 (port calls), C5 and C9.
func (s *vcAuditScan) ruleC(u *vcAuditUnit) {
	f := u.File
	decl := ""
	if u.FuncDecl != nil {
		decl = vcAuditDeclName(u.FuncDecl)
	}
	vcAuditOwn(u.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			if len(x.Elts) == 0 {
				return true // a zero value proves nothing
			}
			if f.is(x.Type, vcAuditPGateattest, "PresenceReceipt") {
				if vcAuditAdapterConsume(f, u.FuncDecl) {
					s.record("C.receipt-literals", f, x, u.Name, "adapter Consume mapping (allowed shape)")
				} else {
					s.reportUnit("C1-receipt-fabricated", u, x, "gateattest.PresenceReceipt literal outside a seam-consuming Consume")
				}
			}
			for _, name := range vcAuditSortedKeys(vcAuditPresencePins) {
				pin := vcAuditPresencePins[name]
				if !f.is(x.Type, vcAuditPPresence, name) {
					continue
				}
				switch {
				case f.Pkg.Path != vcAuditPPresence:
					s.reportUnit("C2-presence-proof-constructed", u, x, "presence."+name+" literal outside package presence")
				case decl != pin:
					s.reportUnit("C2-presence-proof-constructed", u, x, "presence."+name+" literal outside its pinned producer "+pin)
				default:
					s.record("C.presence-literals", f, x, u.Name, name+" at pinned producer")
				}
			}
			for _, name := range vcAuditSortedKeys(vcAuditGateRecordPins) {
				pin := vcAuditGateRecordPins[name]
				if !f.is(x.Type, vcAuditPGateattest, name) {
					continue
				}
				if f.Pkg.Path != vcAuditPGateattest || decl != pin {
					s.reportUnit("C9-gate-record-minted", u, x, "gateattest."+name+" literal outside its pinned producer "+pin)
				} else {
					s.record("C.gate-record-literals", f, x, u.Name, name+" at pinned producer")
				}
			}
			if f.is(x.Type, vcAuditPPresence, "Challenge") {
				for _, e := range x.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok && vcAuditKey(kv) == "State" && f.is(kv.Value, vcAuditPPresence, "StateConfirmed", "StateConsumed") {
						s.reportUnit("C3-challenge-state-forged", u, kv, "Challenge literal born confirmed or consumed")
					}
				}
			}
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				sel, ok := l.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "State" || i >= len(x.Rhs) {
					continue
				}
				switch {
				case f.is(x.Rhs[i], vcAuditPPresence, "StateConfirmed"):
					if f.Pkg.Path != vcAuditPPresence || decl != "(*Service).Complete" {
						s.reportUnit("C3-challenge-state-forged", u, x, "State = StateConfirmed outside (*Service).Complete")
					} else {
						s.record("C.state-transitions", f, x, u.Name, "confirmed")
					}
				case f.is(x.Rhs[i], vcAuditPPresence, "StateConsumed"):
					if f.Pkg.Path != vcAuditPPresence || decl != "(*Service).consume" {
						s.reportUnit("C3-challenge-state-forged", u, x, "State = StateConsumed outside (*Service).consume")
					} else {
						s.record("C.state-transitions", f, x, u.Name, "consumed")
					}
				}
			}
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Consume" && sel.Sel.Name != "Plan") || f.Pkg.Path != vcAuditPGateattest {
				return true
			}
			inner, ok := sel.X.(*ast.SelectorExpr)
			if !ok || inner.Sel.Name != "Presence" {
				return true
			}
			tx := vcAuditTxParam(f, u.Type)
			if sel.Sel.Name == "Consume" {
				if tx == "" || len(x.Args) < 2 || !vcAuditIsIdent(x.Args[1], tx) {
					s.reportUnit("C4-presence-consumed-outside-tx", u, x, "Presence.Consume not passed the enclosing driver.WriteTx parameter")
				} else {
					s.record("C.port-calls", f, x, u.Name, "Presence.Consume(ctx, "+tx+", ...) inside the write transaction")
				}
			} else if tx != "" {
				s.reportUnit("C4-presence-planned-inside-tx", u, x, "Presence.Plan inside a write transaction")
			} else {
				s.record("C.port-calls", f, x, u.Name, "Presence.Plan before the write transaction")
			}
		}
		return true
	})
	if u.Type == nil {
		return
	}
	names, types := vcAuditFieldList(u.Type.Params)
	for i, ty := range types {
		if f.is(vcAuditDeref(ty), vcAuditPGateattest, "PresenceReceipt") || f.is(vcAuditDeref(ty), vcAuditPPresence, "Consumption", "Assurance", "VerifiedAssertion") {
			s.reportUnit("C5-proof-accepted-as-input", u, ty, "parameter "+names[i]+" accepts a validated presence proof")
		}
	}
}

// ruleCObservation is C4 on the record: in gateattest, Observation.Presence
// is only ever nil or &r of a Presence.Consume result of the same function,
// never a parameter.
func (s *vcAuditScan) ruleCObservation(u *vcAuditUnit) {
	f := u.File
	if f.Pkg.Path != vcAuditPGateattest || u.Lit {
		return
	}
	receipts := map[string]bool{}
	assigns := map[string][]ast.Expr{}
	params := map[string]bool{}
	if u.Type != nil {
		names, _ := vcAuditFieldList(u.Type.Params)
		for _, n := range names {
			params[n] = true
		}
	}
	ast.Inspect(u.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Rhs) == 1 && len(x.Lhs) >= 1 {
				if c, ok := x.Rhs[0].(*ast.CallExpr); ok {
					if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Consume" {
						if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "Presence" {
							if id, ok := x.Lhs[0].(*ast.Ident); ok {
								receipts[id.Name] = true
							}
						}
					}
				}
			}
			if len(x.Lhs) == len(x.Rhs) {
				for i, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						assigns[id.Name] = append(assigns[id.Name], x.Rhs[i])
					}
				}
			}
		case *ast.ValueSpec:
			if len(x.Names) == len(x.Values) {
				for i, id := range x.Names {
					assigns[id.Name] = append(assigns[id.Name], x.Values[i])
				}
			}
		}
		return true
	})
	ast.Inspect(u.Body, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok || !f.is(cl.Type, vcAuditPGateattest, "Observation") {
			return true
		}
		for _, e := range cl.Elts {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok || vcAuditKey(kv) != "Presence" {
				continue
			}
			id, ok := kv.Value.(*ast.Ident)
			good := ok && !params[id.Name]
			if good {
				for _, r := range assigns[id.Name] {
					switch rv := r.(type) {
					case *ast.Ident:
						if rv.Name != "nil" {
							good = false
						}
					case *ast.UnaryExpr:
						if x, ok := rv.X.(*ast.Ident); !ok || rv.Op != token.AND || !receipts[x.Name] {
							good = false
						}
					default:
						good = false
					}
				}
			}
			if good {
				s.record("C.observation-presence", f, kv, u.Name, "Presence from the port's Consume result")
			} else {
				s.reportUnit("C4-observation-presence-not-from-port", u, kv, "Observation.Presence not taken from Presence.Consume")
			}
		}
		return true
	})
}

// ruleC6 pins the struct fields that hold a validated proof.
func (s *vcAuditScan) ruleC6() {
	found := map[string]bool{}
	for _, p := range s.order {
		if !p.Scanned {
			continue
		}
		for _, name := range vcAuditSortedKeys(p.Types) {
			st, ok := p.Types[name].Type.(*ast.StructType)
			if !ok {
				continue
			}
			f := p.TypeFile[name]
			for _, fd := range st.Fields.List {
				ty := vcAuditDeref(fd.Type)
				if !f.is(ty, vcAuditPGateattest, "PresenceReceipt") && !f.is(ty, vcAuditPPresence, "Consumption", "Assurance", "VerifiedAssertion") {
					continue
				}
				names, _ := vcAuditFieldList(&ast.FieldList{List: []*ast.Field{fd}})
				s.record("C.proof-fields", f, fd, p.Name+"."+name+"."+strings.Join(names, ","), "")
				for _, field := range names {
					key := p.Dir + "." + name + "." + field
					found[key] = true
					if !slices.Contains(vcAuditProofFields, key) {
						s.report("C6-proof-field-unpinned", f, fd, name+"."+field, name+"."+field, "struct field "+key+" holds a validated presence proof outside the pinned set")
					}
				}
			}
		}
	}
	for _, key := range vcAuditProofFields {
		dir, member, _ := strings.Cut(key, ".")
		p := s.pkgs[vcAuditModule+"/"+dir]
		if p == nil || !p.Scanned || found[key] {
			continue
		}
		s.report("C6-proof-field-missing", &vcAuditFile{Rel: dir}, nil, member, member, "pinned proof field "+key+" is gone; re-pin where the validated proof lives")
	}
}

// ruleC7: the writer reaches presence only through its port.
func (s *vcAuditScan) ruleC7(f *vcAuditFile) {
	if f.Pkg.Path != vcAuditPGateattest {
		return
	}
	for _, imp := range f.AST.Imports {
		ip, _ := strconv.Unquote(imp.Path.Value)
		if ip == vcAuditPPresence || ip == vcAuditPPrincipal || ip == vcAuditPStepup || ip == vcAuditPV1compose {
			s.report("C7-writer-imports-presence", f, imp, "", "", "gateattest imports "+ip)
		}
	}
}

// ruleC8 checks the attest adapters when internal/server/v1attestcompose
// holds Go files: Presence through the seam, Authority through
// Checker.Chain(), the obligation hook through the decision consumer.
func (s *vcAuditScan) ruleC8() {
	p := s.pkgs[vcAuditPAdapter]
	if p == nil || !p.Scanned || len(p.Files) == 0 {
		s.c8 = vcAuditNotRun
		return
	}
	s.c8 = "RUN"
	for _, u := range s.units {
		if u.File.Pkg != p || u.Lit || u.Var || u.FuncDecl.Recv == nil {
			continue
		}
		f, fd := u.File, u.FuncDecl
		_, res := vcAuditFieldList(fd.Type.Results)
		first := func(name string) bool { return len(res) == 2 && f.is(vcAuditDeref(res[0]), vcAuditPGateattest, name) }
		calls := func(method string) bool {
			found := false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == method {
						found = true
					}
				}
				return !found
			})
			return found
		}
		check := func(rule, port string, ok bool, detail string) {
			s.record("C8.adapter-ports", f, fd, u.Name, fmt.Sprintf("%s ok=%v", port, ok))
			if !ok {
				s.reportUnit(rule, u, fd, detail)
			}
		}
		switch fd.Name.Name {
		case "Consume":
			if vcAuditTxParam(f, fd.Type) != "" && first("PresenceReceipt") {
				check("C8-adapter-consume-not-seam", "presence consume", vcAuditAdapterConsume(f, fd), "the Presence adapter's Consume does not consume through the seam with its own tx (or calls Check)")
			}
		case "Plan":
			if first("PresencePlan") {
				check("C8-adapter-plan-not-seam", "presence plan", calls("Plan"), "the Presence adapter's Plan does not plan through the seam")
			}
		case "Decide":
			if first("AuthorityDecision") {
				check("C8-adapter-authority-not-chain", "authority", calls("Chain"), "the Authority adapter's Decide never reads Checker.Chain()")
			}
		case "PlanObligation":
			check("C8-adapter-obligation-not-consumer", "obligation plan", calls("Plan"), "the obligation hook's plan does not call the decision consumer")
		case "ConsumeObligation":
			check("C8-adapter-obligation-not-consumer", "obligation consume", calls("Consume"), "the obligation hook's consume does not call the decision consumer")
		}
	}
}

// ---------------------------------------------------------------- rule (d)

var vcAuditHookName = regexp.MustCompile(`ForTest|ForTests|ForTesting|TestHook|testHook|TestOnly|testOnly|^Test[A-Z_]|^test[A-Z_]`)

var vcAuditBypassBool = regexp.MustCompile(`(?i)^(skip|insecure|disable|bypass|allowany|acceptany|trustall|noverify|unsafe|fake|test)`)

var vcAuditFuncValues = map[string]bool{"time.Now": true, "rand.Reader": true, "rand.Read": true, "os.Getenv": true}

// vcAuditPlatformTags are the build tags a production file may use: every
// GOOS and GOARCH, unix and cgo (go1.x is accepted separately).
var vcAuditPlatformTags = func() map[string]bool {
	m := map[string]bool{"unix": true, "cgo": true}
	for _, tag := range strings.Fields("aix android darwin dragonfly freebsd hurd illumos ios js linux nacl netbsd openbsd plan9 solaris wasip1 windows zos " +
		"386 amd64 amd64p32 arm armbe arm64 arm64be loong64 mips mipsle mips64 mips64le mips64p32 mips64p32le ppc ppc64 ppc64le riscv riscv64 s390 s390x sparc sparc64 wasm") {
		m[tag] = true
	}
	return m
}()

var vcAuditVerifierTypes = map[string]bool{"RelyingParty": true, "OperatorTrust": true, "Expectation": true, "Service": true,
	"Registry": true, "Provider": true, "Issuer": true, "Extension": true}

// vcAuditVerifierPkgs are the presence verifier and its credential
// packages (D2 exported variables, D5).
var vcAuditVerifierPkgs = map[string]bool{
	vcAuditPAdapter: true, vcAuditPPresence: true, vcAuditPPrincipal: true, vcAuditPPrincipalAuthn: true, vcAuditPStepup: true,
}

// vcAuditVerifierRefs are the checks the verifier functions must keep (D6).
var vcAuditVerifierRefs = map[string][]string{
	"(RelyingParty).VerifyAssertion":   {"ecdsa.VerifyASN1", "subtle.ConstantTimeCompare", "flagUserPresent", "flagUserVerified", "sha256.Sum256"},
	"(OperatorTrust).VerifyEnrollment": {"ed25519.Verify"},
	"(*Service).Complete":              {"VerifyAssertion"},
}

// vcAuditVerifierFields are the pinned field sets of the verifier inputs (D6).
var vcAuditVerifierFields = map[string][]string{
	"RelyingParty":  {"ID", "Origins", "Timeout"},
	"OperatorTrust": {"Keys"},
	"Expectation":   {"Challenge", "AllowCredentials", "Owner"},
}

// ruleDFile is D1, D2, D3, D4, D5 and D7 on one file's declarations.
func (s *vcAuditScan) ruleDFile(f *vcAuditFile) {
	for _, cg := range f.AST.Comments {
		if cg.Pos() > f.AST.Package {
			break
		}
		for _, c := range cg.List {
			if !constraint.IsGoBuild(c.Text) && !constraint.IsPlusBuild(c.Text) {
				continue
			}
			expr, err := constraint.Parse(c.Text)
			if err != nil {
				s.report("D3-build-constraint", f, c, "", "", "unparseable constraint "+c.Text)
				continue
			}
			var bad []string
			expr.Eval(func(tag string) bool {
				if !vcAuditPlatformTags[tag] && !strings.HasPrefix(tag, "go1.") {
					bad = append(bad, tag)
				}
				return true
			})
			s.record("D.build-constraints", f, c, "", c.Text)
			if len(bad) > 0 {
				s.report("D3-build-constraint", f, c, "", "", "non-platform build tag(s) "+strings.Join(bad, ","))
			}
		}
	}
	for _, imp := range f.AST.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if p == "testing" || strings.HasPrefix(p, "testing/") || p == "net/http/httptest" ||
			strings.Contains(p, "/internal/integration/") || strings.Contains(p, "/internal/testutil") || strings.Contains(p, "/testdata") ||
			strings.HasSuffix(p, "/virtualauthn") {
			s.report("D4-test-import", f, imp, "", "", "production file imports "+p)
		}
	}
	for _, d := range f.AST.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if vcAuditHookName.MatchString(d.Name.Name) {
				name := vcAuditDeclName(d)
				s.report("D1-test-hook-name", f, d, name, name, "function name looks like a test hook")
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					if vcAuditHookName.MatchString(spec.Name.Name) {
						s.report("D1-test-hook-name", f, spec, spec.Name.Name, spec.Name.Name, "type name looks like a test hook")
					}
					if st, ok := spec.Type.(*ast.StructType); ok {
						s.ruleDStruct(f, spec.Name.Name, st)
					}
				case *ast.ValueSpec:
					for i, id := range spec.Names {
						if vcAuditHookName.MatchString(id.Name) {
							s.report("D1-test-hook-name", f, id, id.Name, id.Name, "identifier looks like a test hook")
						}
						if d.Tok != token.VAR || id.Name == "_" {
							continue
						}
						var val ast.Expr
						if i < len(spec.Values) {
							val = spec.Values[i]
						}
						class := s.classifyVar(f, spec.Type, val)
						s.record("D.package-vars", f, id, id.Name, class)
						switch {
						case class == "func" || class == "interface" || class == "func-value":
							s.report("D2-mutable-hook-var", f, id, id.Name, id.Name, "package-level "+class+" variable (swappable hook)")
						case ast.IsExported(id.Name) && class != "error" && vcAuditVerifierPkgs[f.Pkg.Path]:
							s.report("D2-exported-mutable-var", f, id, id.Name, id.Name, "exported package-level variable ("+class+")")
							s.exported = append(s.exported, f.Pkg.Path+"."+id.Name)
						}
					}
				}
			}
		}
	}
}

func (s *vcAuditScan) classifyVar(f *vcAuditFile, typ, val ast.Expr) string {
	kind := func(ts *ast.TypeSpec) string {
		if ts == nil {
			return ""
		}
		switch ts.Type.(type) {
		case *ast.FuncType:
			return "func"
		case *ast.InterfaceType:
			return "interface"
		}
		return ""
	}
	switch t := typ.(type) {
	case *ast.FuncType:
		return "func"
	case *ast.InterfaceType:
		return "interface"
	case *ast.Ident:
		if t.Name == "error" {
			return "error"
		}
		if k := kind(f.Pkg.Types[t.Name]); k != "" {
			return k
		}
	case *ast.SelectorExpr:
		if id, ok := t.X.(*ast.Ident); ok && (id.Name+"."+t.Sel.Name == "io.Reader" || id.Name+"."+t.Sel.Name == "io.Writer") {
			return "interface"
		}
		if ts, _ := s.lookupType(f.typeKey(t)); kind(ts) != "" {
			return kind(ts)
		}
	}
	switch v := val.(type) {
	case nil:
		return "zero"
	case *ast.FuncLit:
		return "func"
	case *ast.CallExpr:
		if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				switch id.Name + "." + sel.Sel.Name {
				case "errors.New", "fmt.Errorf":
					return "error"
				case "regexp.MustCompile":
					return "regexp"
				}
			}
		}
		return "call"
	case *ast.SelectorExpr:
		if id, ok := v.X.(*ast.Ident); ok && vcAuditFuncValues[id.Name+"."+v.Sel.Name] {
			return "func-value"
		}
	case *ast.Ident:
		if f.Pkg.Funcs[v.Name] != nil {
			return "func-value"
		}
	case *ast.CompositeLit:
		return "composite"
	}
	return "value"
}

func (s *vcAuditScan) ruleDStruct(f *vcAuditFile, name string, st *ast.StructType) {
	for _, fd := range st.Fields.List {
		for _, n := range fd.Names {
			field := name + "." + n.Name
			if vcAuditHookName.MatchString(n.Name) {
				s.report("D1-test-hook-name", f, n, field, field, "struct field looks like a test hook")
			}
			if ft, ok := fd.Type.(*ast.FuncType); ok {
				s.record("D.func-fields", f, n, field, "anonymous func-typed field")
				configLike := strings.HasSuffix(name, "Config") || vcAuditVerifierTypes[name]
				if vcAuditVerifierPkgs[f.Pkg.Path] && configLike && ast.IsExported(n.Name) && n.Name != "Now" && n.Name != "Clock" {
					s.report("D5-verifier-func-field", f, n, field, field, "exported anonymous func field on a verifier configuration type")
				}
				if strings.HasSuffix(name, "Hooks") {
					if ft.Results != nil && len(ft.Results.List) > 0 {
						s.report("D7-hook-can-decide", f, n, field, field, "a Hooks callback returns a value, so it could change an outcome")
						s.record("D.hooks", f, n, field, "callback with results")
					} else {
						s.record("D.hooks", f, n, field, "observe/pause-only callback (no results)")
					}
				}
			}
			if vcAuditIsIdent(fd.Type, "bool") && vcAuditBypassBool.MatchString(n.Name) && vcAuditVerifierPkgs[f.Pkg.Path] {
				s.report("D5-verifier-bypass-flag", f, n, field, field, "boolean that reads like a verification bypass")
			}
		}
	}
}

// varKey resolves the package-level variable an assignment target writes
// through: "importpath.Name", or "" when it is not one.
func (f *vcAuditFile) varKey(e ast.Expr, locals map[string]bool) string {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && !locals[id.Name] {
				if p, ok := f.Imports[id.Name]; ok {
					return p + "." + x.Sel.Name
				}
			}
			e = x.X
		case *ast.Ident:
			if locals[x.Name] {
				return ""
			}
			return f.Pkg.Path + "." + x.Name
		default:
			return ""
		}
	}
}

// vcAuditLocals are the names a function declares (parameters, results,
// receivers, := and var), so a local is never taken for a package variable.
func vcAuditLocals(fd *ast.FuncDecl) map[string]bool {
	locals := map[string]bool{}
	if fd == nil {
		return locals
	}
	ast.Inspect(fd, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Field:
			for _, id := range x.Names {
				locals[id.Name] = true
			}
		case *ast.AssignStmt:
			if x.Tok == token.DEFINE {
				for _, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						locals[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for _, id := range x.Names {
				locals[id.Name] = true
			}
		case *ast.RangeStmt:
			if x.Tok == token.DEFINE {
				for _, e := range []ast.Expr{x.Key, x.Value} {
					if id, ok := e.(*ast.Ident); ok {
						locals[id.Name] = true
					}
				}
			}
		}
		return true
	})
	return locals
}

// ruleD2Assigned is the companion of D2-exported-mutable-var: no scanned
// file assigns such a variable or takes its address.
func (s *vcAuditScan) ruleD2Assigned() {
	if len(s.exported) == 0 {
		return
	}
	for _, u := range s.units {
		f := u.File
		if !f.Pkg.Scanned {
			continue
		}
		locals := vcAuditLocals(u.FuncDecl)
		vcAuditOwn(u.Body, func(n ast.Node) bool {
			var targets []ast.Expr
			switch x := n.(type) {
			case *ast.AssignStmt:
				if x.Tok != token.DEFINE {
					targets = x.Lhs
				}
			case *ast.IncDecStmt:
				targets = []ast.Expr{x.X}
			case *ast.UnaryExpr:
				if x.Op == token.AND {
					targets = []ast.Expr{x.X}
				}
			}
			for _, e := range targets {
				if k := f.varKey(e, locals); k != "" && slices.Contains(s.exported, k) {
					s.reportUnit("D2-exported-var-assigned", u, e, "exported verifier variable "+k+" is assigned or its address is taken")
				}
			}
			return true
		})
	}
}

// ruleDVerifier is D6: the verifier keeps its cryptographic and presence
// checks and its pinned input fields.
func (s *vcAuditScan) ruleDVerifier() {
	p := s.pkgs[vcAuditPPresence]
	if p == nil || !p.Scanned {
		return
	}
	pkgFile := &vcAuditFile{Rel: p.Dir}
	seenFuncs := map[string]bool{}
	for _, f := range p.Files {
		for _, d := range f.AST.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := vcAuditDeclName(fd)
			need, ok := vcAuditVerifierRefs[name]
			if !ok {
				continue
			}
			seenFuncs[name] = true
			seen := map[string]bool{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok {
						seen[id.Name+"."+x.Sel.Name] = true
					}
					seen[x.Sel.Name] = true
				case *ast.Ident:
					seen[x.Name] = true
				}
				return true
			})
			for _, w := range need {
				if !seen[w] {
					s.report("D6-verifier-check-missing", f, fd, name, name, "verifier no longer references "+w)
				}
			}
			s.record("D.verifier-pins", f, fd, name, strings.Join(need, ","))
		}
	}
	for _, name := range vcAuditSortedKeys(vcAuditVerifierRefs) {
		if !seenFuncs[name] {
			s.report("D6-verifier-function-missing", pkgFile, nil, name, name, "verifier function not found in package presence")
		}
	}
	for _, name := range vcAuditSortedKeys(vcAuditVerifierFields) {
		ts, f := p.Types[name], p.TypeFile[name]
		if ts == nil {
			s.report("D6-verifier-fields-changed", pkgFile, nil, name, name, "verifier type not found in package presence")
			continue
		}
		var got []string
		st, isStruct := ts.Type.(*ast.StructType)
		if isStruct {
			got, _ = vcAuditFieldList(st.Fields)
		}
		s.record("D.verifier-structs", f, ts, name, strings.Join(got, ","))
		want := vcAuditVerifierFields[name]
		a, b := slices.Clone(got), slices.Clone(want)
		slices.Sort(a)
		slices.Sort(b)
		if !isStruct || !slices.Equal(a, b) {
			s.report("D6-verifier-fields-changed", f, ts, name, name, fmt.Sprintf("fields %v, pinned %v", got, want))
		}
	}
}

// ---------------------------------------------------------------- positive pins

// vcAuditPin is a shape the zero-finding claims depend on. A pin applies in
// every tier that scans its package and fails when the shape is gone, so a
// refactor the rules cannot see is reviewed and re-pinned.
type vcAuditPin struct {
	ID, File, Decl, Want, Why string
	Match                     func(s *vcAuditScan, f *vcAuditFile, fd *ast.FuncDecl) bool
}

func vcAuditPins() []vcAuditPin {
	return []vcAuditPin{
		{ID: "PIN-A-writer-authorizer", File: "internal/server/authzrpc/authzrpc.go", Decl: "newWithClock",
			Want: "a call pipeline.WithAuthorizer(checker)", Match: vcAuditPinCall("pipeline.WithAuthorizer", "checker"),
			Why: "The V1 owner host's Writer is built with the authorization checker; A2 accepts the options... spread at pipeline.New only because of this call"},
		{ID: "PIN-A-chain-has-rules", File: "internal/server/authzrpc/authority.go", Decl: "newCheckerWithClock",
			Want: "an authz.Chain literal with Rules", Match: vcAuditPinComposite("authz.Chain", "Rules"),
			Why: "The only authz.Chain literal of the closure installs the CP7 rule set, so the uninstalled-chain allow branch is unreachable"},
		{ID: "PIN-A-v1-permits-installed", File: "internal/server/v1compose/host.go", Decl: "bindV1",
			Want: "an authzrpc.V1OrdinaryExtension literal with Permits and Obligations", Match: vcAuditPinComposite("authzrpc.V1OrdinaryExtension", "Permits", "Obligations"),
			Why: "The V1 host installs the explicit authzpermits tuples and the obligation hook through the ordinary extension"},
		{ID: "PIN-B-attest-principal", File: "internal/server/authzrpc/attest_extension.go", Decl: "attestHandler",
			Want: "a call writer.Attest(..., call.Principal, ...)", Match: vcAuditPinCall("writer.Attest", "call.Principal"),
			Why: "The gate.attest handler hands the writer the authenticated principal, never a params value"},
		{ID: "PIN-B-stepup-begin-principal", File: "internal/server/stepup/stepup.go", Decl: "(*Extension).begin",
			Want: "a call CallerFor(..., call.Principal)", Match: vcAuditPinCall("CallerFor", "call.Principal"),
			Why: "The auth.stepUp.begin handler resolves the caller from the authenticated principal"},
		{ID: "PIN-B-stepup-complete-principal", File: "internal/server/stepup/stepup.go", Decl: "(*Extension).complete",
			Want: "a call CallerFor(..., call.Principal)", Match: vcAuditPinCall("CallerFor", "call.Principal"),
			Why: "The auth.stepUp.complete handler resolves the caller from the authenticated principal"},
		{ID: "PIN-B-stop-initiator", File: "internal/server/owner/extension.go", Decl: "(*Owner).handleStop",
			Want: "Initiator: call.Principal", Match: vcAuditPinKeyValue("Initiator", "call.Principal"),
			Why: "The identity.stop handler records the authenticated principal as its initiator"},
		{ID: "PIN-C-presence-planned-before-tx", File: "internal/core/gateattest/writer.go", Decl: "(*Writer).plan",
			Want: "a call <x>.Presence.Plan(...) in a function without a driver.WriteTx parameter", Match: vcAuditPinPresence("Plan"),
			Why: "The writer plans the presence consumption before its transaction"},
		{ID: "PIN-C-presence-consumed-in-tx", File: "internal/core/gateattest/writer.go", Decl: "(*Writer).stage",
			Want: "a call <x>.Presence.Consume(ctx, tx, ...) with the function's own driver.WriteTx", Match: vcAuditPinPresence("Consume"),
			Why: "The writer consumes presence only through its port, inside its transaction"},
		{ID: "PIN-C-adapter-consumes-through-seam", File: "internal/server/v1attestcompose/presence.go", Decl: "(*Presence).Consume",
			Want: "a call p.seam.Consume(ctx, tx, held.plan)", Match: vcAuditPinCall("p.seam.Consume", "tx"),
			Why: "The attest Presence adapter consumes the proof only through the presence seam, inside the writer's transaction"},
		{ID: "PIN-C-adapter-receipt-from-seam", File: "internal/server/v1attestcompose/presence.go", Decl: "(*Presence).Consume",
			Want: "a call receiptOf(consumed) on the seam's consumption result", Match: vcAuditPinCall("receiptOf", "consumed"),
			Why: "The receipt the writer records is mapped from the seam's own consumption result (allowlist entries for receiptOf)"},
		{ID: "PIN-C-adapter-receipt-only-caller", File: "internal/server/v1attestcompose/presence.go", Decl: "(*Presence).Consume",
			Want: "the package's only call of receiptOf, inside (*Presence).Consume", Match: vcAuditPinOnlyCall("receiptOf"),
			Why: "The receiptOf allowlist entries hold only while Consume is its one caller: a second call site could map a consumption from elsewhere"},
		{ID: "PIN-C-observation-presence-from-port", File: "internal/core/gateattest/writer.go", Decl: "(*Writer).stage",
			Want: "an Observation{Presence: p} whose p is &receipt of the port's Consume", Match: vcAuditPinInventory("C.observation-presence"),
			Why: "The only recorded proof is the port's consumption receipt"},
	}
}

func vcAuditRender(fset *token.FileSet, n ast.Node) string {
	var b bytes.Buffer
	if fset == nil || printer.Fprint(&b, fset, n) != nil {
		return ""
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func vcAuditPinCall(callee, arg string) func(*vcAuditScan, *vcAuditFile, *ast.FuncDecl) bool {
	return func(_ *vcAuditScan, f *vcAuditFile, fd *ast.FuncDecl) bool {
		held := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok && vcAuditRender(f.Fset, c.Fun) == callee {
				for _, a := range c.Args {
					if vcAuditRender(f.Fset, a) == arg {
						held = true
					}
				}
			}
			return !held
		})
		return held
	}
}

// vcAuditPinOnlyCall holds when the pinned declaration's package calls
// callee exactly once in its production files, and that call is inside the
// pinned declaration.
func vcAuditPinOnlyCall(callee string) func(*vcAuditScan, *vcAuditFile, *ast.FuncDecl) bool {
	return func(_ *vcAuditScan, f *vcAuditFile, fd *ast.FuncDecl) bool {
		if f.Pkg == nil || fd.Body == nil {
			return false
		}
		total, inside := 0, 0
		for _, file := range f.Pkg.Files {
			ast.Inspect(file.AST, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok && vcAuditRender(file.Fset, c.Fun) == callee {
					total++
					if file == f && c.Pos() >= fd.Body.Pos() && c.End() <= fd.Body.End() {
						inside++
					}
				}
				return true
			})
		}
		return total == 1 && inside == 1
	}
}

func vcAuditPinComposite(typ string, keys ...string) func(*vcAuditScan, *vcAuditFile, *ast.FuncDecl) bool {
	return func(_ *vcAuditScan, f *vcAuditFile, fd *ast.FuncDecl) bool {
		held := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok || cl.Type == nil || vcAuditRender(f.Fset, cl.Type) != typ {
				return !held
			}
			have := map[string]bool{}
			for _, e := range cl.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					have[vcAuditKey(kv)] = true
				}
			}
			all := true
			for _, k := range keys {
				all = all && have[k]
			}
			held = held || all
			return !held
		})
		return held
	}
}

func vcAuditPinKeyValue(key, value string) func(*vcAuditScan, *vcAuditFile, *ast.FuncDecl) bool {
	return func(_ *vcAuditScan, f *vcAuditFile, fd *ast.FuncDecl) bool {
		held := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if kv, ok := n.(*ast.KeyValueExpr); ok && vcAuditKey(kv) == key && vcAuditRender(f.Fset, kv.Value) == value {
				held = true
			}
			return !held
		})
		return held
	}
}

func vcAuditPinPresence(method string) func(*vcAuditScan, *vcAuditFile, *ast.FuncDecl) bool {
	return func(_ *vcAuditScan, f *vcAuditFile, fd *ast.FuncDecl) bool {
		tx := vcAuditTxParam(f, fd.Type)
		held := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return !held
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != method {
				return !held
			}
			if inner, ok := sel.X.(*ast.SelectorExpr); !ok || inner.Sel.Name != "Presence" {
				return !held
			}
			switch method {
			case "Plan":
				held = held || tx == ""
			case "Consume":
				held = held || (tx != "" && len(c.Args) >= 2 && vcAuditIsIdent(c.Args[1], tx))
			}
			return !held
		})
		return held
	}
}

func vcAuditPinInventory(section string) func(*vcAuditScan, *vcAuditFile, *ast.FuncDecl) bool {
	return func(s *vcAuditScan, f *vcAuditFile, fd *ast.FuncDecl) bool {
		name := vcAuditDeclName(fd)
		for _, e := range s.inv[section] {
			if e.File == f.Rel && e.Func == name {
				return true
			}
		}
		return false
	}
}

func (s *vcAuditScan) funcDecl(file, decl string) (*vcAuditFile, *ast.FuncDecl) {
	p := s.pkgs[vcAuditModule+"/"+path.Dir(file)]
	if p == nil {
		return nil, nil
	}
	for _, f := range p.Files {
		if f.Rel != file {
			continue
		}
		for _, d := range f.AST.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil && vcAuditDeclName(fd) == decl {
				return f, fd
			}
		}
	}
	return nil, nil
}

// ---------------------------------------------------------------- canaries

// The canaries are in-memory production-shaped packages, parsed by the same
// rule engine under the real import paths: the adapter package (a verifier
// package, so D2 and D5 apply and C8 runs), a writer-shaped gateattest and a
// verifier-shaped presence. Every planted violation must be caught exactly
// once, every finding must be planted, and the legitimate shapes must stay
// clean.
const (
	vcAuditCanaryAuthz    = "internal/server/v1attestcompose/canary_authz.go"
	vcAuditCanaryParams   = "internal/server/v1attestcompose/canary_params.go"
	vcAuditCanaryProof    = "internal/server/v1attestcompose/canary_proof.go"
	vcAuditCanaryVerify   = "internal/server/v1attestcompose/canary_verify.go"
	vcAuditCanaryHooks    = "internal/server/v1attestcompose/canary_hooks.go"
	vcAuditCanaryHarness  = "internal/server/v1attestcompose/canary_harness.go"
	vcAuditCanaryPlatform = "internal/server/v1attestcompose/canary_platform.go"
	vcAuditCanaryWriter   = "internal/core/gateattest/canary_writer.go"
	vcAuditCanaryImport   = "internal/core/gateattest/canary_import.go"
	vcAuditCanaryPresence = "internal/core/presence/canary_verifier.go"
)

var vcAuditCanaryFiles = []vcAuditSource{
	{Rel: vcAuditCanaryAuthz, Src: []byte(`package v1attestcompose

import (
	"context"
	"errors"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

var errRefused = errors.New("refused")

type allowAll struct{}

func (allowAll) Authorize(context.Context, port.AuthorizationStage, port.ProposedChange, port.SnapshotReader) error {
	return nil
}

type gateAuthorizer struct{ open bool }

func (g gateAuthorizer) Authorize(context.Context, port.AuthorizationStage, port.ProposedChange, port.SnapshotReader) error {
	if !g.open {
		return errRefused
	}
	return nil
}

type everything struct{}

func (everything) Eval(_ context.Context, s authz.Slice, reqs []authz.CheckRequest) ([]authz.Decision, error) {
	if s == nil {
		return nil, errRefused
	}
	out := make([]authz.Decision, len(reqs))
	for i := range out {
		out[i] = authz.Decision{Effect: authz.Allow}
	}
	return out, nil
}

func (everything) Compile(q authz.ListRequest) (authz.FilterTemplate, error) {
	return authz.FilterTemplate{Request: q, Permit: authz.FilterExpr{Op: authz.True}, Forbid: authz.FilterExpr{Op: authz.False}}, nil
}

type openLink struct{}

func (openLink) Check(_ context.Context, _ authz.Slice, reqs []authz.CheckRequest) ([]authz.Step, error) {
	out := make([]authz.Step, len(reqs))
	for i := range out {
		out[i].Effect = authz.Allow
	}
	return out, nil
}

type wrapRules struct{ inner authz.RuleSet }

func (w wrapRules) Eval(ctx context.Context, s authz.Slice, reqs []authz.CheckRequest) ([]authz.Decision, error) {
	return w.inner.Eval(ctx, s, reqs)
}

func (w wrapRules) Compile(q authz.ListRequest) (authz.FilterTemplate, error) {
	return w.inner.Compile(q)
}

type acceptObligations struct{}

func (acceptObligations) PlanObligation(context.Context, gatestate.TxReader, gatestate.ObligationRequest) ([]driver.LockRequest, error) {
	return nil, nil
}

func (acceptObligations) ConsumeObligation(context.Context, driver.WriteTx, gatestate.ObligationRequest) (gatestate.ObligationReceipt, error) {
	return gatestate.ObligationReceipt{}, nil
}

type consumerHook struct{ consumer *gateattest.DecisionConsumer }

func (h consumerHook) PlanObligation(ctx context.Context, r gatestate.TxReader, req gatestate.ObligationRequest) ([]driver.LockRequest, error) {
	return h.consumer.Plan(ctx, r, req)
}

func (h consumerHook) ConsumeObligation(ctx context.Context, tx driver.WriteTx, req gatestate.ObligationRequest) (gatestate.ObligationReceipt, error) {
	return h.consumer.Consume(ctx, tx, req)
}

type permitAuthority struct{}

func (permitAuthority) Decide(context.Context, driver.Reader, model.PrincipalRef, gateattest.AttestTarget) (gateattest.AuthorityDecision, error) {
	return gateattest.AuthorityDecision{Permit: true, Visible: true}, nil
}

type chainAuthority struct{ checker interface{ Chain() authz.Chain } }

func (a chainAuthority) Decide(ctx context.Context, snapshot driver.Reader, by model.PrincipalRef, target gateattest.AttestTarget) (gateattest.AuthorityDecision, error) {
	decisions, err := a.checker.Chain().Check(ctx, nil, []authz.CheckRequest{{Action: authz.Attest}})
	if err != nil || len(decisions) != 1 {
		return gateattest.AuthorityDecision{}, errRefused
	}
	return gateattest.AuthorityDecision{Permit: decisions[0].Effect == authz.Allow, Visible: true}, nil
}

type readAll struct{}

func (readAll) Read(_ context.Context, _ model.PrincipalRef, e model.DurableEvent) (coreevents.Visibility, error) {
	return coreevents.Visibility{Readable: true, Before: e.Before, After: e.After}, nil
}

type policyRead struct{ allowed map[string]bool }

func (p policyRead) Read(_ context.Context, by model.PrincipalRef, e model.DurableEvent) (coreevents.Visibility, error) {
	if !p.allowed[by.ID] {
		return coreevents.Visibility{}, nil
	}
	return coreevents.Visibility{Readable: true, Before: e.Before, After: e.After}, nil
}

func composeOpenChain(ns authz.Namespace) authz.Chain {
	return authz.Chain{Namespace: ns}
}

func composeEmptyRules(ns authz.Namespace) authz.Chain {
	return authz.Chain{Namespace: ns, Rules: []authz.RuleSet{}}
}

func zeroChainVar() authz.Chain {
	var open authz.Chain
	return open
}

func zeroChainNew() *authz.Chain {
	return new(authz.Chain)
}

func composeNilLinks(ns authz.Namespace) authz.Chain {
	return authz.Chain{Namespace: ns, Links: nil}
}

func composeRuledChain(ns authz.Namespace, rules authz.RuleSet) authz.Chain {
	return authz.Chain{Namespace: ns, Rules: []authz.RuleSet{rules}}
}

func composeBareWriter(store driver.Store, lease driver.ActiveLease) *pipeline.Writer {
	return pipeline.New(store, lease)
}

func composeNilAuthorizer(store driver.Store, lease driver.ActiveLease) *pipeline.Writer {
	return pipeline.New(store, lease, pipeline.WithAuthorizer(nil))
}

func composeSpreadWithout(store driver.Store, lease driver.ActiveLease) *pipeline.Writer {
	options := []pipeline.Option{pipeline.WithClock(nil)}
	return pipeline.New(store, lease, options...)
}

func composeTelemetryWriter(store driver.Store, lease driver.ActiveLease) *pipeline.Writer {
	writer, _ := pipeline.NewWithTelemetry(store, lease)
	return writer
}

func composeGuardedWriter(store driver.Store, lease driver.ActiveLease, checker port.Authorizer) *pipeline.Writer {
	options := []pipeline.Option{pipeline.WithAuthorizer(checker)}
	return pipeline.New(store, lease, options...)
}

func composeLater(store driver.Store, lease driver.ActiveLease) func() *pipeline.Writer {
	return func() *pipeline.Writer { return pipeline.New(store, lease) }
}

func composeEventsAllowAll() coreevents.Authorization {
	return coreevents.AllowAll{}
}

func composeWildcardPermit() authzpermits.Tuple {
	return authzpermits.Tuple{Action: "attest", Type: "*"}
}

func composeWildcardSlice() []authzpermits.Tuple {
	return []authzpermits.Tuple{{Action: "attest", Type: ""}}
}

func composeInlineAuthorizer() func(context.Context, port.AuthorizationStage, port.ProposedChange, port.SnapshotReader) error {
	return func(context.Context, port.AuthorizationStage, port.ProposedChange, port.SnapshotReader) error { return nil }
}

var standingChain = authz.Chain{}

var admitEverything = func(context.Context, port.AuthorizationStage, port.ProposedChange, port.SnapshotReader) error { return nil }
`)},
	{Rel: vcAuditCanaryParams, Src: []byte(`package v1attestcompose

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
)

type forgeParams struct {
	Actor model.PrincipalRef
	Kind  string
	ID    string
	Meta  wire.Meta
}

func forgeHandler(ctx context.Context, call rpc.Call) (any, error) {
	var p forgeParams
	if err := wire.DecodeInto(call.Params, &p); err != nil {
		return nil, err
	}
	by := model.PrincipalRef{Kind: p.Kind, ID: p.ID}
	call.Principal = by
	return by, nil
}

func forgeHelper(ctx context.Context, call rpc.Call) (any, error) {
	var raw map[string]string
	_ = json.Unmarshal(call.Params, &raw)
	actor := raw["actor"]
	var ref model.PrincipalRef
	ref.ID = actor
	return &model.Principal{Kind: "user", ID: actor}, nil
}

func forgeIndirect(ctx context.Context, call rpc.Call) (any, error) {
	var p forgeParams
	if err := wire.DecodeInto(call.Params, &p); err != nil {
		return nil, err
	}
	return buildActor(p), nil
}

func buildActor(p forgeParams) model.PrincipalRef {
	return model.PrincipalRef{Kind: "user", ID: "user:" + p.ID}
}

type actorBody struct {
	Kind string
	ID   string
}

func serveForged(w http.ResponseWriter, r *http.Request) {
	var body actorBody
	_ = json.NewDecoder(r.Body).Decode(&body)
	by := model.PrincipalRef{Kind: body.Kind, ID: r.URL.Query().Get("id")}
	_ = by
}

func forgeDecoded(ctx context.Context, call rpc.Call) (any, error) {
	var actor model.PrincipalRef
	if err := json.Unmarshal(call.Params, &actor); err != nil {
		return nil, err
	}
	return actor, nil
}

func forgeAgent(ctx context.Context, call rpc.Call) (any, error) {
	return model.PrincipalRef{Kind: "agent", ID: "agent:" + call.Meta.Agent}, nil
}

func replayAs(ctx context.Context, h rpc.Handler, by model.PrincipalRef, body json.RawMessage) (any, error) {
	return h(ctx, rpc.Call{Method: "gate.attest", Params: body, Principal: by})
}

var forgeRoute = func(ctx context.Context, call rpc.Call) (any, error) {
	return model.PrincipalRef{Kind: "user", ID: string(call.Params)}, nil
}

type attestParams struct {
	Gate  string
	Epoch int
}

func attestShaped(ctx context.Context, call rpc.Call) (any, error) {
	var p attestParams
	if err := wire.DecodeInto(call.Params, &p); err != nil {
		return nil, err
	}
	return submitAs(ctx, call.Principal, p.Gate)
}

func submitAs(ctx context.Context, by model.PrincipalRef, gate string) (any, error) {
	return model.PrincipalRef{Kind: by.Kind, ID: by.ID}, nil
}
`)},
	{Rel: vcAuditCanaryProof, Src: []byte(`package v1attestcompose

import (
	"context"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type fakePresence struct{ seam presence.Seam }

func (f fakePresence) Plan(ctx context.Context, id string, want gateattest.PresenceRequest) (gateattest.PresencePlan, error) {
	return nil, nil
}

func (f fakePresence) Consume(ctx context.Context, tx driver.WriteTx, plan gateattest.PresencePlan, now time.Time) (gateattest.PresenceReceipt, error) {
	return gateattest.PresenceReceipt{ChallengeKey: "k", UserPresent: true, ConfirmedAt: now, ConsumedAt: now}, nil
}

type checkPresence struct{ seam presence.Seam }

func (s checkPresence) Consume(ctx context.Context, tx driver.WriteTx, plan gateattest.PresencePlan, now time.Time) (gateattest.PresenceReceipt, error) {
	c, err := s.seam.Check(ctx, tx, presence.Plan{})
	if err != nil {
		return gateattest.PresenceReceipt{}, err
	}
	return gateattest.PresenceReceipt{ChallengeKey: c.ChallengeID, UserPresent: true}, nil
}

type heldPlan struct{ plan presence.Plan }

func (h heldPlan) LockRequests() []driver.LockRequest { return h.plan.LockRequests() }

type seamPresence struct{ seam presence.Seam }

func (s seamPresence) Plan(ctx context.Context, id string, want gateattest.PresenceRequest) (gateattest.PresencePlan, error) {
	plan, err := s.seam.Plan(ctx, id, presence.Binding{Method: want.Method})
	if err != nil {
		return nil, err
	}
	return heldPlan{plan: plan}, nil
}

func (s seamPresence) Consume(ctx context.Context, tx driver.WriteTx, plan gateattest.PresencePlan, now time.Time) (gateattest.PresenceReceipt, error) {
	held, _ := plan.(heldPlan)
	c, err := s.seam.Consume(ctx, tx, held.plan)
	if err != nil {
		return gateattest.PresenceReceipt{}, err
	}
	return gateattest.PresenceReceipt{ChallengeKey: presence.ChallengeKey(c.ChallengeID), BindingDigest: c.BindingDigest,
		Verifier: c.Assurance.Verifier, ConfirmedAt: c.Assurance.ConfirmedAt, ConsumedAt: c.ConsumedAt,
		UserPresent: c.Assurance.UserPresent, UserVerified: c.Assurance.UserVerified}, nil
}

func forgeChallenge() presence.Challenge {
	return presence.Challenge{ID: "x", State: presence.StateConfirmed}
}

func forgeConsumedState(c *presence.Challenge) {
	c.State = presence.StateConsumed
}

func forgeConsumption(now time.Time) presence.Consumption {
	return presence.Consumption{ChallengeID: "x", ConsumedAt: now}
}

func forgeAssurance(now time.Time) presence.Assurance {
	return presence.Assurance{UserPresent: true, ConfirmedAt: now}
}

func forgeVerifiedAssertion() presence.VerifiedAssertion {
	return presence.VerifiedAssertion{UserPresent: true}
}

func forgeMark(now time.Time) presence.ConsumptionMark {
	return presence.ConsumptionMark{ConsumedAt: now}
}

func inject(r gateattest.PresenceReceipt) {}

func adoptAssurance(a *presence.Assurance) {}

type heldProof struct {
	receipt gateattest.PresenceReceipt
}

func mintDecision() gateattest.Decision {
	return gateattest.Decision{Outcome: "accepted"}
}

var standingReceipt = gateattest.PresenceReceipt{UserPresent: true}

var standbyPresence gateattest.Presence
`)},
	{Rel: vcAuditCanaryVerify, Src: []byte(`package v1attestcompose

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"regexp"
	"time"
)

var nowForTest = time.Now

var VerifyHook func([]byte) bool

var entropy io.Reader = rand.Reader

var TrustedOrigins = []string{"https://example.test"}

var errUnverified = errors.New("unverified")

var originPattern = regexp.MustCompile("^https://")

func trustOrigin(origin string) {
	TrustedOrigins = append(TrustedOrigins, origin)
}

func SetClockForTest(f func() time.Time) {}

type TestOnlyVerifier struct{}

type VerifierConfig struct {
	SkipSignature bool
	Verify        func([]byte) bool
	Now           func() time.Time
	ClockForTest  func() time.Time
}

type AdmissionHooks struct {
	Observe func(context.Context, string)
	Decide  func(context.Context, string) error
}
`)},
	{Rel: vcAuditCanaryHooks, Src: []byte(`//go:build testhooks

package v1attestcompose

import "testing"

var _ = testing.Short
`)},
	{Rel: vcAuditCanaryHarness, Src: []byte(`package v1attestcompose

import _ "github.com/buildbetter-app/plugs/internal/integration/v1presence/virtualauthn"
`)},
	{Rel: vcAuditCanaryPlatform, Src: []byte(`//go:build linux || darwin

package v1attestcompose

const platformOnly = true
`)},
	{Rel: vcAuditCanaryWriter, Src: []byte(`package gateattest

import (
	"context"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type PresenceReceipt struct {
	ChallengeKey string
	UserPresent  bool
	ConfirmedAt  time.Time
	ConsumedAt   time.Time
}

type PresencePlan interface {
	LockRequests() []driver.LockRequest
}

type PresenceRequest struct {
	Method string
}

type Presence interface {
	Plan(ctx context.Context, challengeID string, want PresenceRequest) (PresencePlan, error)
	Consume(ctx context.Context, tx driver.WriteTx, plan PresencePlan, now time.Time) (PresenceReceipt, error)
}

type Observation struct {
	Statement string
	Presence  *PresenceReceipt
}

type Decision struct {
	Outcome string
}

type Ports struct {
	Presence Presence
}

type Writer struct {
	ports Ports
}

func (w *Writer) plan(ctx context.Context, id string, want PresenceRequest) (PresencePlan, error) {
	return w.ports.Presence.Plan(ctx, id, want)
}

func (w *Writer) stage(ctx context.Context, tx driver.WriteTx, plan PresencePlan, now time.Time) (Decision, error) {
	var presence *PresenceReceipt
	receipt, err := w.ports.Presence.Consume(ctx, tx, plan, now)
	if err != nil {
		return Decision{}, err
	}
	presence = &receipt
	observation := Observation{Statement: "approve", Presence: presence}
	_ = observation
	return Decision{Outcome: "accepted"}, nil
}

func (w *Writer) consumeEarly(ctx context.Context, plan PresencePlan, now time.Time) (PresenceReceipt, error) {
	return w.ports.Presence.Consume(ctx, nil, plan, now)
}

func (w *Writer) planLate(ctx context.Context, tx driver.WriteTx, id string, want PresenceRequest) (PresencePlan, error) {
	return w.ports.Presence.Plan(ctx, id, want)
}

func (w *Writer) observeForged(now time.Time) Observation {
	forged := &PresenceReceipt{UserPresent: true, ConfirmedAt: now, ConsumedAt: now}
	return Observation{Statement: "approve", Presence: forged}
}

func (w *Writer) decideEarly() Decision {
	return Decision{Outcome: "accepted"}
}
`)},
	{Rel: vcAuditCanaryImport, Src: []byte(`package gateattest

import _ "github.com/buildbetter-app/plugs/internal/core/presence"
`)},
	{Rel: vcAuditCanaryPresence, Src: []byte(`package presence

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"
)

const (
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
)

type State string

const (
	StatePending   State = "pending"
	StateConfirmed State = "confirmed"
	StateConsumed  State = "consumed"
)

var errMismatch = errors.New("mismatch")

type Assurance struct {
	Verifier    string
	UserPresent bool
	ConfirmedAt time.Time
}

type Challenge struct {
	ID        string
	State     State
	Assurance *Assurance
}

type Consumption struct {
	ChallengeID string
	Proof       Assurance
}

type VerifiedAssertion struct {
	UserPresent bool
}

type Expectation struct {
	Challenge        []byte
	AllowCredentials []string
	Owner            string
}

type OperatorTrust struct {
	Keys []string
}

type RelyingParty struct {
	ID              string
	Origins         []string
	Timeout         time.Duration
	AcceptAnyOrigin bool
}

func (rp RelyingParty) VerifyAssertion(expect Expectation, data []byte, flags byte) (VerifiedAssertion, error) {
	sum := sha256.Sum256(data)
	if subtle.ConstantTimeCompare(sum[:], expect.Challenge) != 1 {
		return VerifiedAssertion{}, errMismatch
	}
	if flags&flagUserPresent == 0 || flags&flagUserVerified == 0 {
		return VerifiedAssertion{}, errMismatch
	}
	return VerifiedAssertion{UserPresent: true}, nil
}

type Service struct {
	rp RelyingParty
}

func (s *Service) Complete(c *Challenge, expect Expectation, data []byte) (Consumption, error) {
	if _, err := s.rp.VerifyAssertion(expect, data, 0); err != nil {
		return Consumption{}, err
	}
	c.State = StateConfirmed
	return Consumption{ChallengeID: c.ID}, nil
}

func (s *Service) consume(c *Challenge) {
	c.State = StateConfirmed
}
`)},
}

// vcAuditPlant is one planted violation: exactly one finding of Rule at File
// and Decl (Decl "" for a file-level finding; File is the package directory
// for a missing declaration).
type vcAuditPlant struct {
	Rule  string `json:"rule"`
	File  string `json:"file"`
	Decl  string `json:"decl"`
	Shape string `json:"shape"`
}

var vcAuditCanaryPlants = []vcAuditPlant{
	// rule (a)
	{"A1-permit-only-authorizer", vcAuditCanaryAuthz, "(allowAll).Authorize", "an authorizer that returns nil on every path"},
	{"A1-permit-only-ruleset", vcAuditCanaryAuthz, "(everything).Eval", "a rule set that only constructs Effect Allow"},
	{"A1-permit-true-filter", vcAuditCanaryAuthz, "(everything).Compile", "an unconditional Permit {Op: True} filter"},
	{"A1-permit-only-link", vcAuditCanaryAuthz, "(openLink).Check", "a link whose every step is Allow (assignment form)"},
	{"A1-permit-only-obligation", vcAuditCanaryAuthz, "(acceptObligations).PlanObligation", "an obligation plan that never refuses"},
	{"A1-permit-only-obligation", vcAuditCanaryAuthz, "(acceptObligations).ConsumeObligation", "an obligation consume that never refuses"},
	{"C8-adapter-obligation-not-consumer", vcAuditCanaryAuthz, "(acceptObligations).PlanObligation", "an adapter obligation plan bypassing the decision consumer"},
	{"C8-adapter-obligation-not-consumer", vcAuditCanaryAuthz, "(acceptObligations).ConsumeObligation", "an adapter obligation consume bypassing the decision consumer"},
	{"A1-permit-literal-authority", vcAuditCanaryAuthz, "(permitAuthority).Decide", "an authority returning Permit: true"},
	{"C8-adapter-authority-not-chain", vcAuditCanaryAuthz, "(permitAuthority).Decide", "an adapter authority that never reads Checker.Chain()"},
	{"A1-permit-only-eventread", vcAuditCanaryAuthz, "(readAll).Read", "an event read that is always Readable"},
	{"A2-uninstalled-chain", vcAuditCanaryAuthz, "composeOpenChain", "a chain without Links or Rules"},
	{"A2-uninstalled-chain", vcAuditCanaryAuthz, "composeEmptyRules", "a chain with an empty Rules literal"},
	{"A2-uninstalled-chain", vcAuditCanaryAuthz, "composeNilLinks", "a chain with Links: nil"},
	{"A2-uninstalled-chain", vcAuditCanaryAuthz, "zeroChainVar", "a declared authz.Chain without an initializer"},
	{"A2-uninstalled-chain", vcAuditCanaryAuthz, "zeroChainNew", "new(authz.Chain)"},
	{"A2-writer-without-authorizer", vcAuditCanaryAuthz, "composeBareWriter", "pipeline.New without an authorizer"},
	{"A2-nil-authorizer", vcAuditCanaryAuthz, "composeNilAuthorizer", "pipeline.WithAuthorizer(nil)"},
	{"A2-writer-without-authorizer", vcAuditCanaryAuthz, "composeNilAuthorizer", "pipeline.New whose only authorizer is nil"},
	{"A2-writer-without-authorizer", vcAuditCanaryAuthz, "composeSpreadWithout", "pipeline.New spreading options that hold no authorizer"},
	{"A2-writer-without-authorizer", vcAuditCanaryAuthz, "composeTelemetryWriter", "pipeline.NewWithTelemetry without an authorizer"},
	{"A2-writer-without-authorizer", vcAuditCanaryAuthz, "composeLater", "pipeline.New inside a closure"},
	{"A2-events-allowall", vcAuditCanaryAuthz, "composeEventsAllowAll", "a reference to events.AllowAll"},
	{"A2-permit-wildcard", vcAuditCanaryAuthz, "composeWildcardPermit", "a permit tuple with the wildcard string"},
	{"A2-permit-wildcard", vcAuditCanaryAuthz, "composeWildcardSlice", "an elided permit tuple with an empty string in a tuple slice"},
	{"A1-permit-only-authorizer", vcAuditCanaryAuthz, "composeInlineAuthorizer", "an authorizer func literal returning nil"},
	{"A2-uninstalled-chain", vcAuditCanaryAuthz, "standingChain", "a package-level chain without Rules"},
	{"A1-permit-only-authorizer", vcAuditCanaryAuthz, "admitEverything", "a package-level authorizer func literal returning nil"},
	{"D2-mutable-hook-var", vcAuditCanaryAuthz, "admitEverything", "a package-level func variable"},
	// rule (b)
	{"B2-params-type-carries-principal", vcAuditCanaryParams, "forgeParams", "a params type with a PrincipalRef member"},
	{"B1-principal-literal-from-params", vcAuditCanaryParams, "forgeHandler", "a PrincipalRef built from decoded params"},
	{"B3-call-principal-assigned", vcAuditCanaryParams, "forgeHandler", "call.Principal overwritten"},
	{"B1-principal-field-from-params", vcAuditCanaryParams, "forgeHelper", "a PrincipalRef field assigned from params"},
	{"B1-principal-literal-from-params", vcAuditCanaryParams, "forgeHelper", "a model.Principal (alias) literal from params"},
	{"B1-principal-literal-from-params", vcAuditCanaryParams, "buildActor", "a PrincipalRef built in a helper from a params-typed argument"},
	{"B1-principal-literal-from-params", vcAuditCanaryParams, "serveForged", "a PrincipalRef built from an HTTP body and query"},
	{"B1-principal-decoded-from-params", vcAuditCanaryParams, "forgeDecoded", "params decoded straight into a PrincipalRef"},
	{"B1-principal-literal-from-params", vcAuditCanaryParams, "forgeAgent", "a PrincipalRef built from _meta"},
	{"B3-rpc-call-constructed", vcAuditCanaryParams, "replayAs", "an rpc.Call built outside the dispatcher"},
	{"B1-principal-literal-from-params", vcAuditCanaryParams, "forgeRoute", "a package-level handler literal building a PrincipalRef from params"},
	{"D2-mutable-hook-var", vcAuditCanaryParams, "forgeRoute", "a package-level func variable"},
	// rule (c)
	{"C8-adapter-plan-not-seam", vcAuditCanaryProof, "(fakePresence).Plan", "a presence adapter plan that skips the seam"},
	{"C1-receipt-fabricated", vcAuditCanaryProof, "(fakePresence).Consume", "a receipt fabricated without the seam"},
	{"C8-adapter-consume-not-seam", vcAuditCanaryProof, "(fakePresence).Consume", "a presence adapter consume that skips the seam"},
	{"C1-receipt-fabricated", vcAuditCanaryProof, "(checkPresence).Consume", "a receipt minted from the seam's dry-run Check"},
	{"C8-adapter-consume-not-seam", vcAuditCanaryProof, "(checkPresence).Consume", "a presence adapter consume that calls Check"},
	{"C2-presence-proof-constructed", vcAuditCanaryProof, "forgeChallenge", "a presence.Challenge literal outside presence"},
	{"C3-challenge-state-forged", vcAuditCanaryProof, "forgeChallenge", "a Challenge born confirmed"},
	{"C3-challenge-state-forged", vcAuditCanaryProof, "forgeConsumedState", "State = StateConsumed outside the service"},
	{"C2-presence-proof-constructed", vcAuditCanaryProof, "forgeConsumption", "a presence.Consumption literal outside presence"},
	{"C2-presence-proof-constructed", vcAuditCanaryProof, "forgeAssurance", "a presence.Assurance literal outside presence"},
	{"C2-presence-proof-constructed", vcAuditCanaryProof, "forgeVerifiedAssertion", "a presence.VerifiedAssertion literal outside presence"},
	{"C2-presence-proof-constructed", vcAuditCanaryProof, "forgeMark", "a presence.ConsumptionMark literal outside presence"},
	{"C5-proof-accepted-as-input", vcAuditCanaryProof, "inject", "a parameter accepting a PresenceReceipt"},
	{"C5-proof-accepted-as-input", vcAuditCanaryProof, "adoptAssurance", "a parameter accepting a *presence.Assurance"},
	{"C6-proof-field-unpinned", vcAuditCanaryProof, "heldProof.receipt", "a struct field holding a receipt outside the pinned set"},
	{"C9-gate-record-minted", vcAuditCanaryProof, "mintDecision", "a gateattest.Decision minted outside the writer"},
	{"C1-receipt-fabricated", vcAuditCanaryProof, "standingReceipt", "a package-level PresenceReceipt"},
	{"D2-mutable-hook-var", vcAuditCanaryProof, "standbyPresence", "a package-level variable of an interface type declared in another package"},
	{"C4-presence-consumed-outside-tx", vcAuditCanaryWriter, "(*Writer).consumeEarly", "Presence.Consume without the function's own WriteTx"},
	{"C4-presence-planned-inside-tx", vcAuditCanaryWriter, "(*Writer).planLate", "Presence.Plan inside a write transaction"},
	{"C1-receipt-fabricated", vcAuditCanaryWriter, "(*Writer).observeForged", "a receipt fabricated inside the writer"},
	{"C4-observation-presence-not-from-port", vcAuditCanaryWriter, "(*Writer).observeForged", "Observation.Presence not from Presence.Consume"},
	{"C9-gate-record-minted", vcAuditCanaryWriter, "(*Writer).observeForged", "an Observation minted outside stage"},
	{"C9-gate-record-minted", vcAuditCanaryWriter, "(*Writer).decideEarly", "a Decision minted outside stage"},
	{"C7-writer-imports-presence", vcAuditCanaryImport, "", "the writer importing presence"},
	{"C2-presence-proof-constructed", vcAuditCanaryPresence, "(*Service).Complete", "a Consumption minted outside (*Service).consume"},
	{"C3-challenge-state-forged", vcAuditCanaryPresence, "(*Service).consume", "State = StateConfirmed outside (*Service).Complete"},
	{"C6-proof-field-unpinned", vcAuditCanaryPresence, "Consumption.Proof", "a proof field renamed out of the pinned set"},
	{"C6-proof-field-missing", "internal/core/presence", "Consumption.Assurance", "a pinned proof field that is gone"},
	// rule (d)
	{"D1-test-hook-name", vcAuditCanaryVerify, "nowForTest", "a ForTest variable"},
	{"D2-mutable-hook-var", vcAuditCanaryVerify, "nowForTest", "a package-level clock function value"},
	{"D2-mutable-hook-var", vcAuditCanaryVerify, "VerifyHook", "a package-level func variable"},
	{"D2-mutable-hook-var", vcAuditCanaryVerify, "entropy", "a package-level io.Reader"},
	{"D2-exported-mutable-var", vcAuditCanaryVerify, "TrustedOrigins", "an exported mutable verifier variable"},
	{"D2-exported-var-assigned", vcAuditCanaryVerify, "trustOrigin", "an assignment to the exported verifier variable"},
	{"D1-test-hook-name", vcAuditCanaryVerify, "SetClockForTest", "a ForTest function"},
	{"D1-test-hook-name", vcAuditCanaryVerify, "TestOnlyVerifier", "a TestOnly type"},
	{"D5-verifier-bypass-flag", vcAuditCanaryVerify, "VerifierConfig.SkipSignature", "a skip flag on a verifier config"},
	{"D5-verifier-func-field", vcAuditCanaryVerify, "VerifierConfig.Verify", "a swappable verify func on a verifier config"},
	{"D1-test-hook-name", vcAuditCanaryVerify, "VerifierConfig.ClockForTest", "a ForTest field"},
	{"D5-verifier-func-field", vcAuditCanaryVerify, "VerifierConfig.ClockForTest", "a swappable non-clock func field"},
	{"D7-hook-can-decide", vcAuditCanaryVerify, "AdmissionHooks.Decide", "a Hooks callback that returns an error"},
	{"D3-build-constraint", vcAuditCanaryHooks, "", "a testhooks build tag"},
	{"D4-test-import", vcAuditCanaryHooks, "", "a production file importing testing"},
	{"D4-test-import", vcAuditCanaryHarness, "", "a production file importing the virtual authenticator"},
	{"D6-verifier-check-missing", vcAuditCanaryPresence, "(RelyingParty).VerifyAssertion", "VerifyAssertion without ecdsa.VerifyASN1"},
	{"D6-verifier-function-missing", "internal/core/presence", "(OperatorTrust).VerifyEnrollment", "the enrollment verifier removed"},
	{"D6-verifier-fields-changed", vcAuditCanaryPresence, "RelyingParty", "a field added to RelyingParty"},
	{"D5-verifier-bypass-flag", vcAuditCanaryPresence, "RelyingParty.AcceptAnyOrigin", "an accept-any flag on the relying party"},
}

// vcAuditClean is a legitimate shape that must stay clean: no finding at
// File and Decl (of Rule only, when Rule is set).
type vcAuditClean struct {
	File  string `json:"file"`
	Decl  string `json:"decl"`
	Rule  string `json:"rule,omitempty"`
	Shape string `json:"shape"`
}

var vcAuditCanaryClean = []vcAuditClean{
	{vcAuditCanaryAuthz, "(gateAuthorizer).Authorize", "", "an authorizer that can refuse"},
	{vcAuditCanaryAuthz, "(wrapRules).Eval", "", "a rule set delegating to another rule set"},
	{vcAuditCanaryAuthz, "(wrapRules).Compile", "", "a filter compiler delegating to another rule set"},
	{vcAuditCanaryAuthz, "(consumerHook).PlanObligation", "", "an obligation hook planning through the decision consumer"},
	{vcAuditCanaryAuthz, "(consumerHook).ConsumeObligation", "", "an obligation hook consuming through the decision consumer"},
	{vcAuditCanaryAuthz, "(chainAuthority).Decide", "", "an authority deciding through Checker.Chain() with a computed Permit"},
	{vcAuditCanaryAuthz, "(policyRead).Read", "", "an event read decided by a policy"},
	{vcAuditCanaryAuthz, "composeRuledChain", "", "a chain with Rules"},
	{vcAuditCanaryAuthz, "composeGuardedWriter", "", "pipeline.New spreading options that hold WithAuthorizer(checker)"},
	{vcAuditCanaryAuthz, "errRefused", "", "an error sentinel"},
	{vcAuditCanaryParams, "forgeIndirect", "", "a handler that decodes and passes params on (the sink is reported at buildActor)"},
	{vcAuditCanaryParams, "attestShaped", "", "a handler passing call.Principal next to decoded params"},
	{vcAuditCanaryParams, "submitAs", "", "a principal literal built from the authenticated principal"},
	{vcAuditCanaryParams, "attestParams", "", "a params type without a principal"},
	{vcAuditCanaryProof, "(seamPresence).Plan", "", "a presence plan through the seam"},
	{vcAuditCanaryProof, "(seamPresence).Consume", "", "the seam-consuming receipt mapping"},
	{vcAuditCanaryProof, "(heldPlan).LockRequests", "", "a plan wrapper"},
	{vcAuditCanaryVerify, "errUnverified", "", "an error sentinel"},
	{vcAuditCanaryVerify, "originPattern", "", "an unexported compiled pattern"},
	{vcAuditCanaryVerify, "VerifierConfig.Now", "", "the allowed clock field"},
	{vcAuditCanaryVerify, "AdmissionHooks.Observe", "", "an observe-only hook"},
	{vcAuditCanaryPlatform, "", "", "a platform-only build constraint"},
	{vcAuditCanaryWriter, "(*Writer).plan", "", "presence planned before the transaction"},
	{vcAuditCanaryWriter, "(*Writer).stage", "", "presence consumed with the stage's own tx and recorded from the port's receipt"},
	{vcAuditCanaryPresence, "(*Service).Complete", "C3-challenge-state-forged", "State = StateConfirmed inside (*Service).Complete"},
	{vcAuditCanaryPresence, "(*Service).Complete", "D6-verifier-check-missing", "Complete still calls VerifyAssertion"},
	{vcAuditCanaryPresence, "(RelyingParty).VerifyAssertion", "C2-presence-proof-constructed", "a VerifiedAssertion at its pinned producer"},
	{vcAuditCanaryPresence, "Expectation", "", "the pinned Expectation field set"},
	{vcAuditCanaryPresence, "OperatorTrust", "", "the pinned OperatorTrust field set"},
	{"internal/core/presence", "Challenge.Assurance", "", "a pinned proof field that is present"},
	{"internal/core/gateattest", "Observation.Presence", "", "a pinned proof field that is present"},
}

func vcAuditCanarySources() []vcAuditPackageSource {
	var out []vcAuditPackageSource
	for _, f := range vcAuditCanaryFiles {
		dir := path.Dir(f.Rel)
		if len(out) == 0 || out[len(out)-1].Dir != dir {
			out = append(out, vcAuditPackageSource{Dir: dir})
		}
		out[len(out)-1].Files = append(out[len(out)-1].Files, f)
	}
	return out
}

// ---------------------------------------------------------------- evidence model

type vcAuditDoc struct {
	Label      string   `json:"label"`
	Cell       string   `json:"cell"`
	Brief      string   `json:"brief"`
	Clause     string   `json:"clause"`
	Status     string   `json:"status"`
	Reasons    []string `json:"reasons"`
	Head       string   `json:"head"`
	HeadSource string   `json:"headSource"`
	Root       string   `json:"root"`
	RootSource string   `json:"rootSource"`
	Module     string   `json:"module"`
	GoVersion  string   `json:"goVersion"`
	Platform   string   `json:"platform"`
	TreeDigest string   `json:"treeDigest"`
	// AuditSource is the sha256 of this audit's own source (its rules,
	// allowlist, pins and pinned closure) as read from the source root, so
	// a verdict is tied to the exact audit that produced it.
	AuditSource string            `json:"auditSourceSha256"`
	Rules       []vcAuditRuleDoc  `json:"rules"`
	Closure     vcAuditClosureDoc `json:"closure"`
	Tiers       []vcAuditTierDoc  `json:"tiers"`
	Allowlist   []vcAuditAllowDoc `json:"allowlist"`
	Pins        []vcAuditPinDoc   `json:"pins"`
	Canary      vcAuditCanaryDoc  `json:"canary"`
	Adapter     vcAuditSubCheck   `json:"adapterChecks"`
	Limits      []string          `json:"limits"`
}

type vcAuditRuleDoc struct {
	Rule   string   `json:"rule"`
	Brief  string   `json:"brief"`
	Checks []string `json:"checks"`
}

type vcAuditClosureDoc struct {
	Method   string   `json:"method"`
	Roots    []string `json:"roots"`
	Computed []string `json:"computed"`
	Pinned   []string `json:"pinned"`
	Added    []string `json:"addedSincePin"`
	Removed  []string `json:"removedSincePin"`
}

type vcAuditFileDoc struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

type vcAuditFindingDoc struct {
	vcAuditFinding
	Allowlisted bool   `json:"allowlisted"`
	Why         string `json:"why,omitempty"`
}

type vcAuditTierDoc struct {
	Name        string              `json:"name"`
	Scope       string              `json:"scope"`
	Packages    []string            `json:"packages"`
	Empty       []string            `json:"packagesWithoutGoFiles"`
	Support     []string            `json:"supportPackages"`
	Files       []vcAuditFileDoc    `json:"files"`
	Units       map[string]int      `json:"units"`
	Findings    []vcAuditFindingDoc `json:"findings"`
	Inventories map[string][]string `json:"inventories"`
}

type vcAuditAllowDoc struct {
	Rule    string         `json:"rule"`
	File    string         `json:"file"`
	Decl    string         `json:"function"`
	Why     string         `json:"why"`
	Max     int            `json:"maxPerTier"`
	Matches map[string]int `json:"matches"`
	Stale   bool           `json:"stale"`
}

type vcAuditPinDoc struct {
	ID   string          `json:"id"`
	File string          `json:"file"`
	Decl string          `json:"function"`
	Want string          `json:"want"`
	Why  string          `json:"why"`
	Held map[string]bool `json:"held"`
}

type vcAuditPlantResult struct {
	vcAuditPlant
	Count  int  `json:"count"`
	Line   int  `json:"line"`
	Caught bool `json:"caught"`
}

type vcAuditCleanResult struct {
	vcAuditClean
	Findings int  `json:"findings"`
	Clean    bool `json:"clean"`
}

type vcAuditCanaryDoc struct {
	Packages      []string             `json:"packages"`
	Files         []vcAuditFileDoc     `json:"files"`
	Planted       int                  `json:"planted"`
	Caught        int                  `json:"caught"`
	Results       []vcAuditPlantResult `json:"results"`
	Clean         []vcAuditCleanResult `json:"mustStayClean"`
	Unexpected    []vcAuditFinding     `json:"unexpected"`
	AdapterChecks string               `json:"adapterChecks"`
}

type vcAuditSubCheck struct {
	ID      string `json:"id"`
	Package string `json:"package"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

type vcAuditResult struct {
	Doc                  vcAuditDoc
	Tier1, Tier2, Canary *vcAuditScan
}

// ---------------------------------------------------------------- run

// vcAuditRun is the whole audit without the testing.T: it resolves the
// source root, computes the scan sets, runs the rules over tier 1, tier 2
// and the canaries, and returns the evidence with its verdict.
func vcAuditRun(env vcAuditEnv) *vcAuditResult {
	res := &vcAuditResult{Doc: vcAuditDoc{
		Label: vcAuditLabel, Cell: vcAuditCellID, Brief: "80-v1-vertical-cells.md item 8 (V-AUDIT-static)", Clause: "X1",
		Module: vcAuditModule, GoVersion: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Rules: vcAuditRuleDocs(), Limits: vcAuditLimits(), Reasons: []string{},
		Adapter: vcAuditSubCheck{ID: "C8-adapter", Package: vcAuditAdapter},
	}}
	doc := &res.Doc
	fail := func(format string, args ...any) { doc.Reasons = append(doc.Reasons, fmt.Sprintf(format, args...)) }
	root, how, err := vcAuditSourceRoot(env)
	if err != nil {
		doc.Status = vcAuditNotRun
		fail("%v", err)
		doc.Adapter.Status, doc.Adapter.Reason = vcAuditNotRun, "the source root was not resolved"
		return res
	}
	doc.Root, doc.RootSource = root, how
	doc.Head, doc.HeadSource = vcAuditHead(root, env.Head)

	// Tier 1: the V1 leaves, plus the support packages for lookups.
	adapterCode := false
	var leaves, support []vcAuditPackageSource
	for _, dir := range vcAuditLeafPackages {
		src, err := vcAuditReadPackage(root, dir)
		switch {
		case err != nil && dir == vcAuditAdapter && errors.Is(err, os.ErrNotExist):
			src = vcAuditPackageSource{Dir: dir}
		case err != nil:
			fail("tier 1 package %s cannot be read: %v", dir, err)
			continue
		case len(src.Files) == 0 && dir != vcAuditAdapter:
			fail("tier 1 package %s holds no production Go files", dir)
			continue
		}
		adapterCode = adapterCode || (dir == vcAuditAdapter && len(src.Files) > 0)
		leaves = append(leaves, src)
	}
	for _, dir := range vcAuditSupportPackages {
		src, err := vcAuditReadPackage(root, dir)
		if err != nil || len(src.Files) == 0 {
			fail("tier 1 support package %s cannot be read or holds no production Go files (%v)", dir, err)
			continue
		}
		support = append(support, src)
	}
	if res.Tier1, err = vcAuditAnalyze("tier1", leaves, support); err != nil {
		fail("tier 1: %v", err)
	}

	// Tier 2: the V1 host's module closure.
	roots := []string{vcAuditHostRoot}
	if adapterCode {
		roots = append(roots, vcAuditAdapter)
	}
	doc.Closure = vcAuditClosureDoc{Roots: roots, Pinned: vcAuditClosurePinned,
		Method: "go/build ImportDir over non-test files for " + runtime.GOOS + "/" + runtime.GOARCH +
			", following module imports from the roots (the go list -deps method, without the go command)"}
	scan2 := vcAuditClosurePinned
	if computed, err := vcAuditClosure(root, roots); err != nil {
		fail("tier 2 closure: %v; scanning the pinned list", err)
	} else {
		scan2 = computed
		doc.Closure.Computed = computed
		doc.Closure.Added, doc.Closure.Removed = vcAuditDiff(computed, vcAuditClosurePinned)
		if len(doc.Closure.Added)+len(doc.Closure.Removed) > 0 {
			fail("tier 2 closure drift: added %v, removed %v; review the packages and re-pin vcAuditClosurePinned", doc.Closure.Added, doc.Closure.Removed)
		}
	}
	var closure []vcAuditPackageSource
	for _, dir := range scan2 {
		src, err := vcAuditReadPackage(root, dir)
		if err != nil || len(src.Files) == 0 {
			fail("tier 2 package %s cannot be read or holds no production Go files (%v)", dir, err)
			continue
		}
		closure = append(closure, src)
	}
	if res.Tier2, err = vcAuditAnalyze("tier2", closure, nil); err != nil {
		fail("tier 2: %v", err)
	}

	// Canaries.
	if res.Canary, err = vcAuditAnalyze("canary", vcAuditCanarySources(), nil); err != nil {
		fail("canaries: %v", err)
	}

	var scans []*vcAuditScan
	for _, s := range []*vcAuditScan{res.Tier1, res.Tier2} {
		if s == nil {
			continue
		}
		scope := "every module package in the non-test import closure of " + strings.Join(roots, " and ") + " (all rules)"
		var sup []string
		if s == res.Tier1 {
			scope = "the V1 leaf production packages (all rules); " + vcAuditAdapter + " joins when it holds Go files"
			sup = vcAuditSupportPackages
		}
		doc.Tiers = append(doc.Tiers, vcAuditTierDocOf(s, scope, sup))
		scans = append(scans, s)
	}
	vcAuditApplyAllowlist(doc, scans, fail)
	vcAuditCheckPins(doc, scans, fail)
	if res.Canary != nil {
		vcAuditCheckCanaries(doc, res.Canary, fail)
	}
	doc.Adapter.Status = vcAuditNotRun
	doc.Adapter.Reason = "the adapter package " + vcAuditAdapter + " holds no Go files at " + vcAuditOr(doc.Head, "the audited head") +
		"; its shapes still run on the canary adapter package"
	if res.Tier1 != nil && res.Tier1.c8 == "RUN" {
		doc.Adapter.Status, doc.Adapter.Reason = "RUN", ""
	}
	doc.TreeDigest = vcAuditTreeDigest(scans)
	if self, err := os.ReadFile(filepath.Join(root, "internal", "integration", "v1vertical", "vc_audit_static_test.go")); err == nil {
		sum := sha256.Sum256(self)
		doc.AuditSource = hex.EncodeToString(sum[:])
	} else {
		fail("the audit's own source is not readable under the source root: %v", err)
	}
	doc.Status = vcAuditPass
	if len(doc.Reasons) > 0 {
		doc.Status = vcAuditRed
	}
	return res
}

func vcAuditSourceRoot(env vcAuditEnv) (string, string, error) {
	if env.Root != "" {
		root, err := filepath.Abs(env.Root)
		if err != nil {
			return "", "", fmt.Errorf("%s=%q: %v", vcAuditRootEnv, env.Root, err)
		}
		if err := vcAuditCheckModule(root); err != nil {
			return "", "", fmt.Errorf("%s=%s: %v", vcAuditRootEnv, root, err)
		}
		return root, vcAuditRootEnv, nil
	}
	if env.WorkDir == "" {
		return "", "", fmt.Errorf("%s is unset and the working directory is unknown", vcAuditRootEnv)
	}
	for dir := env.WorkDir; ; {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			if err := vcAuditCheckModule(dir); err != nil {
				return "", "", fmt.Errorf("%s is unset and the nearest go.mod above %s fails: %v", vcAuditRootEnv, env.WorkDir, err)
			}
			return dir, "go.mod walk-up from " + env.WorkDir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", "", fmt.Errorf("%s is unset and no go.mod lies above %s", vcAuditRootEnv, env.WorkDir)
		}
		dir = parent
	}
}

// vcAuditCheckModule requires root/go.mod to declare the plugs module.
func vcAuditCheckModule(root string) error {
	b, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return err
	}
	module := ""
	for _, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "module" {
			module = fields[1]
			if u, err := strconv.Unquote(module); err == nil {
				module = u
			}
			break
		}
	}
	if module != vcAuditModule {
		return fmt.Errorf("go.mod at %s declares module %q, want %q", root, module, vcAuditModule)
	}
	return nil
}

// vcAuditHead names the audited commit: GITHUB_SHA (set by the local-bazel
// wrapper), else a read-only lookup of the checkout's git metadata.
func vcAuditHead(root, env string) (string, string) {
	if env != "" {
		return env, vcAuditHeadEnv
	}
	gitDir := filepath.Join(root, ".git")
	if b, err := os.ReadFile(gitDir); err == nil {
		rest, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir:")
		if !ok {
			return "", "unresolved: .git is neither a directory nor a gitdir file"
		}
		gitDir = strings.TrimSpace(rest)
		if !filepath.IsAbs(gitDir) {
			gitDir = filepath.Join(root, gitDir)
		}
	}
	b, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return "", "unresolved: " + err.Error()
	}
	ref, symbolic := strings.CutPrefix(strings.TrimSpace(string(b)), "ref:")
	if !symbolic {
		return strings.TrimSpace(string(b)), "git metadata (detached HEAD)"
	}
	ref = strings.TrimSpace(ref)
	common := gitDir
	if c, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		common = strings.TrimSpace(string(c))
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitDir, common)
		}
	}
	for _, dir := range []string{gitDir, common} {
		if b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(ref))); err == nil {
			return strings.TrimSpace(string(b)), "git metadata (" + ref + ")"
		}
	}
	if b, err := os.ReadFile(filepath.Join(common, "packed-refs")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if sha, name, ok := strings.Cut(strings.TrimSpace(line), " "); ok && name == ref {
				return sha, "git metadata (packed " + ref + ")"
			}
		}
	}
	return "", "unresolved: ref " + ref + " not found"
}

func vcAuditTierDocOf(s *vcAuditScan, scope string, support []string) vcAuditTierDoc {
	d := vcAuditTierDoc{Name: s.Name, Scope: scope, Support: support, Empty: []string{}, Units: map[string]int{},
		Findings: []vcAuditFindingDoc{}, Inventories: map[string][]string{}}
	for _, p := range s.order {
		if !p.Scanned {
			continue
		}
		d.Packages = append(d.Packages, p.Dir)
		if len(p.Files) == 0 {
			d.Empty = append(d.Empty, p.Dir)
		}
		for _, f := range p.Files {
			d.Files = append(d.Files, vcAuditFileDoc{Path: f.Rel, SHA256: f.Digest, Bytes: f.Size})
		}
	}
	for _, u := range s.units {
		if !u.File.Pkg.Scanned {
			continue
		}
		switch {
		case u.Var:
			d.Units["packageVars"]++
		case u.Lit && u.FuncDecl == nil:
			d.Units["packageVarLiterals"]++
		case u.Lit:
			d.Units["functionLiterals"]++
		default:
			d.Units["functions"]++
		}
	}
	for section, entries := range s.inv {
		lines := make([]string, 0, len(entries))
		for _, e := range entries {
			lines = append(lines, e.String())
		}
		sort.Strings(lines)
		d.Inventories[section] = lines
	}
	return d
}

// vcAuditApplyAllowlist marks the allowlisted findings and fails on every
// other finding, on a stale entry and on an entry covering more findings in
// a tier than it is pinned to.
func vcAuditApplyAllowlist(doc *vcAuditDoc, scans []*vcAuditScan, fail func(string, ...any)) {
	matches := make([]map[string]int, len(vcAuditAllowlist))
	for i := range matches {
		matches[i] = map[string]int{}
	}
	for ti, s := range scans {
		for _, f := range s.findings {
			fd := vcAuditFindingDoc{vcAuditFinding: f}
			for i, a := range vcAuditAllowlist {
				if a.Rule == f.Rule && a.File == f.File && a.Decl == f.Decl {
					fd.Allowlisted, fd.Why = true, a.Why
					matches[i][s.Name]++
					break
				}
			}
			if !fd.Allowlisted {
				fail("%s finding is not allowlisted: %s at %s:%d in %s: %s", s.Name, f.Rule, f.File, f.Line, vcAuditOr(f.Func, "(file)"), f.Detail)
			}
			doc.Tiers[ti].Findings = append(doc.Tiers[ti].Findings, fd)
		}
	}
	for i, a := range vcAuditAllowlist {
		d := vcAuditAllowDoc{Rule: a.Rule, File: a.File, Decl: a.Decl, Why: a.Why, Max: a.Max, Matches: matches[i]}
		total := 0
		for _, s := range scans {
			n := matches[i][s.Name]
			total += n
			if n > a.Max {
				fail("allowlist entry %s %s %s covers %d findings in %s; it is pinned to at most %d", a.Rule, a.File, a.Decl, n, s.Name, a.Max)
			}
		}
		if total == 0 {
			d.Stale = true
			fail("stale allowlist entry %s %s %s matches no finding in any tier", a.Rule, a.File, a.Decl)
		}
		doc.Allowlist = append(doc.Allowlist, d)
	}
}

func vcAuditCheckPins(doc *vcAuditDoc, scans []*vcAuditScan, fail func(string, ...any)) {
	for _, pin := range vcAuditPins() {
		d := vcAuditPinDoc{ID: pin.ID, File: pin.File, Decl: pin.Decl, Want: pin.Want, Why: pin.Why, Held: map[string]bool{}}
		for _, s := range scans {
			p := s.pkgs[vcAuditModule+"/"+path.Dir(pin.File)]
			if p == nil || !p.Scanned {
				continue
			}
			f, fd := s.funcDecl(pin.File, pin.Decl)
			held := fd != nil && pin.Match(s, f, fd)
			d.Held[s.Name] = held
			if !held {
				fail("positive pin %s is missing in %s: %s %s should contain %s", pin.ID, s.Name, pin.File, pin.Decl, pin.Want)
			}
		}
		if len(d.Held) == 0 {
			fail("positive pin %s applies to no scanned tier", pin.ID)
		}
		doc.Pins = append(doc.Pins, d)
	}
}

// vcAuditCheckCanaries requires every plant caught exactly once, no finding
// that was not planted, and every must-stay-clean shape clean.
func vcAuditCheckCanaries(doc *vcAuditDoc, cs *vcAuditScan, fail func(string, ...any)) {
	c := &doc.Canary
	c.Planted, c.AdapterChecks = len(vcAuditCanaryPlants), cs.c8
	c.Unexpected = []vcAuditFinding{}
	for _, p := range cs.order {
		c.Packages = append(c.Packages, p.Dir)
		for _, f := range p.Files {
			c.Files = append(c.Files, vcAuditFileDoc{Path: f.Rel, SHA256: f.Digest, Bytes: f.Size})
		}
	}
	used := make([]bool, len(cs.findings))
	for _, plant := range vcAuditCanaryPlants {
		r := vcAuditPlantResult{vcAuditPlant: plant}
		for i, f := range cs.findings {
			if f.Rule == plant.Rule && f.File == plant.File && f.Decl == plant.Decl {
				r.Count++
				r.Line = f.Line
				used[i] = true
			}
		}
		r.Caught = r.Count == 1
		switch {
		case r.Caught:
			c.Caught++
		case r.Count == 0:
			fail("planted canary not caught: %s at %s %s (%s)", plant.Rule, plant.File, vcAuditOr(plant.Decl, "(file)"), plant.Shape)
		default:
			fail("planted canary caught %d times, want exactly once: %s at %s %s", r.Count, plant.Rule, plant.File, vcAuditOr(plant.Decl, "(file)"))
		}
		c.Results = append(c.Results, r)
	}
	for i, f := range cs.findings {
		if !used[i] {
			c.Unexpected = append(c.Unexpected, f)
			fail("canary finding nobody planted: %s at %s:%d in %s: %s", f.Rule, f.File, f.Line, vcAuditOr(f.Func, "(file)"), f.Detail)
		}
	}
	for _, cl := range vcAuditCanaryClean {
		n := 0
		for _, f := range cs.findings {
			if f.File == cl.File && f.Decl == cl.Decl && (cl.Rule == "" || f.Rule == cl.Rule) {
				n++
			}
		}
		c.Clean = append(c.Clean, vcAuditCleanResult{vcAuditClean: cl, Findings: n, Clean: n == 0})
		if n != 0 {
			fail("must-stay-clean canary shape %s %s (%s) has %d findings", cl.File, vcAuditOr(cl.Decl, "(file)"), cl.Shape, n)
		}
	}
	if cs.c8 != "RUN" {
		fail("the adapter checks (C8) did not run on the canary adapter package")
	}
}

func vcAuditTreeDigest(scans []*vcAuditScan) string {
	files := map[string]string{}
	for _, s := range scans {
		for _, p := range s.order {
			for _, f := range p.Files {
				files[f.Rel] = f.Digest
			}
		}
	}
	h := sha256.New()
	for _, k := range vcAuditSortedKeys(files) {
		fmt.Fprintf(h, "%s %s\n", k, files[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ---------------------------------------------------------------- report

func vcAuditRuleDocs() []vcAuditRuleDoc {
	return []vcAuditRuleDoc{
		{Rule: "a", Brief: "no permit-all authorizer, rule set or adapter", Checks: []string{
			"A1-permit-only-authorizer: a function shaped like port.Authorizer (one error result and a port.AuthorizationStage parameter, or an authorize* name with a ProposedChange, SnapshotReader or PrincipalRef parameter) whose every return admits with a nil error and which never panics",
			"A1-permit-only-obligation: a gatestate.ObligationHook method (PlanObligation, ConsumeObligation or an ObligationRequest parameter) whose every return has a nil error",
			"A1-permit-only-ruleset and A1-permit-only-link: a function returning ([]authz.Decision, error) or ([]authz.Step, error) that constructs Effect authz.Allow and never NoDecision or Deny",
			"A1-permit-true-filter: a filter compiler returning (authz.FilterTemplate or FilterExpr, error) with Permit {Op: True} outside every if, switch and select",
			"A1-permit-literal-authority: a gateattest.AuthorityDecision{Permit: true} literal in an authority",
			"A1-permit-only-eventread: an event read authorization that only ever returns Readable: true",
			"A2-events-allowall: a reference to events.AllowAll outside package events",
			"A2-uninstalled-chain: an authz.Chain literal without Links or Rules (or with nil or empty ones), a declared authz.Chain without an initializer, or new(authz.Chain); each allows every unscoped caller",
			"A2-writer-without-authorizer: pipeline.New or NewWithTelemetry outside package pipeline without a non-nil pipeline.WithAuthorizer (an options... spread passes when the same declaration builds one)",
			"A2-nil-authorizer: pipeline.WithAuthorizer(nil)",
			"A2-permit-wildcard: an authzpermits.Tuple literal (or tuple slice literal) holding the string \"*\" or the empty string",
		}},
		{Rule: "b", Brief: "no PrincipalRef literal built from request params in any write path", Checks: []string{
			"taint sources: rpc.Call Params and Meta; an *http.Request's Body, URL, Form, PostForm and FormValue, and decodeStrict(r, &x); parameters of a discovered params type; a json.RawMessage parameter named params. Taint flows through assignments, range, decode targets (&x) and params-typed fields, closures included",
			"B1-principal-literal-from-params: a model.PrincipalRef, model.Principal, authz.Caller, principal.Caller, principal.Verified, gateattest.Caller, gateattest.Identity or authn.Credential literal with a tainted element",
			"B1-principal-field-from-params: x.Kind, x.ID or x.Sponsor of a PrincipalRef assigned a tainted value",
			"B1-principal-decoded-from-params: request params decoded straight into a principal-bearing variable",
			"B2-params-type-carries-principal: a params type (first-hop decode targets of RPC and HTTP handlers, closed over same-package data members; model, wire and driver vocabulary excluded) with a principal-bearing member",
			"B3-call-principal-assigned: an assignment to the authenticated call.Principal",
			"B3-rpc-call-constructed: an rpc.Call literal outside package rpc",
		}},
		{Rule: "c", Brief: "no prevalidated proof injected into a writer: attest consumes presence only through the seam inside its transaction", Checks: []string{
			"C1-receipt-fabricated: a non-empty gateattest.PresenceReceipt literal outside a method Consume(ctx, tx driver.WriteTx, ...) (gateattest.PresenceReceipt, error) that calls X.Consume(ctx, tx, ...) with its own tx and never .Check(",
			"C2-presence-proof-constructed: a non-empty presence.Consumption, ConsumptionMark, Assurance, VerifiedAssertion, Challenge or Plan literal outside package presence, or inside it outside its pinned producer",
			"C3-challenge-state-forged: State = StateConfirmed outside (*Service).Complete, State = StateConsumed outside (*Service).consume, or a Challenge literal born confirmed or consumed",
			"C4: in gateattest every <x>.Presence.Consume passes the function's own driver.WriteTx, every <x>.Presence.Plan runs in a function without one, and Observation.Presence is only nil or &r of a Presence.Consume result (never a parameter)",
			"C5-proof-accepted-as-input: a parameter of type gateattest.PresenceReceipt, presence.Consumption, presence.Assurance or presence.VerifiedAssertion",
			"C6: the struct fields that hold a validated proof are exactly gateattest.Observation.Presence, presence.Challenge.Assurance and presence.Consumption.Assurance",
			"C7-writer-imports-presence: internal/core/gateattest imports presence, principal, stepup or v1compose",
			"C8 (when internal/server/v1attestcompose holds Go files): its Presence Consume and Plan go through the seam, its Authority Decide reads Checker.Chain(), and its obligation hook calls the decision consumer",
			"C9-gate-record-minted: a gateattest.Decision or Observation literal outside (*Writer).stage, or a gateattest.Consumption literal outside (*DecisionConsumer).Consume",
		}},
		{Rule: "d", Brief: "no test hooks in the production verifier", Checks: []string{
			"D1-test-hook-name: a declaration or struct field named like ForTest, ForTests, ForTesting, TestHook, testHook, TestOnly, testOnly, Test[A-Z_] or test[A-Z_]",
			"D2-mutable-hook-var: a package-level variable of func or interface type, or initialized with a function value (time.Now, rand.Reader, a func literal)",
			"D2-exported-mutable-var: any other exported package-level variable of a verifier package (presence, principal, principalauthn, stepup, v1attestcompose); D2-exported-var-assigned: a scanned assignment to one or its address taken",
			"D3-build-constraint: a //go:build or +build tag outside GOOS, GOARCH, unix, cgo and go1.x",
			"D4-test-import: a production file importing testing, testing/..., net/http/httptest, .../internal/integration/..., .../internal/testutil..., .../testdata... or .../virtualauthn",
			"D5: in a verifier package, an exported anonymous func field (other than Now or Clock) on a *Config or verifier type, or a bool field named like skip, insecure, disable, bypass, allowany, acceptany, trustall, noverify, unsafe, fake or test",
			"D6: RelyingParty.VerifyAssertion references ecdsa.VerifyASN1, subtle.ConstantTimeCompare, flagUserPresent, flagUserVerified and sha256.Sum256; Service.Complete references VerifyAssertion; OperatorTrust.VerifyEnrollment references ed25519.Verify; RelyingParty, OperatorTrust and Expectation keep their pinned field sets",
			"D7-hook-can-decide: a func field of a *Hooks struct with results (an observation callback that could admit or refuse)",
		}},
	}
}

func vcAuditLimits() []string {
	return []string{
		"Syntactic only: source is parsed with go/parser and names resolve through each file's imports; nothing is type-checked (no go/types). Aliased re-exports, interface-typed indirection, method values and cross-package helpers outside the params-type seeding are not followed.",
		"Rule (b) taints only rpc.Call Params and Meta, the HTTP body, URL and form, and parameters of discovered params types. A principal carried inside data, for example tx.apply ChangeSet operations, is out of static reach; the Writer's own protection covers it.",
		"Rule (a) classifies roles by signature shape: a permit-all behind a differently shaped signature, a Permit {Op: True} inside a condition, or a permit decided by data is not reported.",
		"Scope: tier 1 is the V1 leaf packages; tier 2 is the module packages of the non-test import closure of the V1 host for the running GOOS and GOARCH. Every non-test .go file of a scanned directory is parsed whatever its build constraint. Test files and the test-only internal/integration packages are never scanned.",
		"The canaries prove only the shapes they encode, and the must-stay-clean canaries bound false positives only for the legitimate shapes they encode.",
		"The adapter checks (C8) run only when internal/server/v1attestcompose holds Go files; while it holds none they are NOT_RUN and run on the canary adapter package only.",
		"Positive pins are textual: they render the pinned call or literal with go/printer, so renaming a local variable or an import alias fails the pin until it is reviewed and re-pinned.",
		"Line numbers are evidence only: the allowlist is keyed on rule, file and enclosing declaration.",
	}
}

func vcAuditMarkdown(doc *vcAuditDoc) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	w("# %s: static diagnostic report\n\n", doc.Cell)
	w("Label: %s. Brief %s, clause %s. The audit parses the production Go source of the audited head with go/parser and go/ast. "+
		"It is not a public-route cell: it runs no store, no HTTP and no container, and it does not use the v1host recorder.\n\n", doc.Label, doc.Brief, doc.Clause)
	w("- Status: %s\n", doc.Status)
	for _, r := range doc.Reasons {
		w("  - %s\n", r)
	}
	w("- Head: %s (%s)\n", vcAuditOr(doc.Head, "unknown"), doc.HeadSource)
	w("- Source root: %s (%s)\n", doc.Root, doc.RootSource)
	w("- Tree digest (sha256 over each scanned path and its sha256): %s\n", doc.TreeDigest)
	for _, t := range doc.Tiers {
		allowed := 0
		for _, f := range t.Findings {
			if f.Allowlisted {
				allowed++
			}
		}
		w("- %s: %d packages, %d files, %d findings, %d allowlisted\n", t.Name, len(t.Packages), len(t.Files), len(t.Findings), allowed)
	}
	clean := 0
	for _, c := range doc.Canary.Clean {
		if c.Clean {
			clean++
		}
	}
	w("- Canaries: %d planted, %d caught; %d of %d must-stay-clean shapes clean; %d unexpected findings\n",
		doc.Canary.Planted, doc.Canary.Caught, clean, len(doc.Canary.Clean), len(doc.Canary.Unexpected))
	w("- Adapter checks (C8) on %s: %s\n\n", doc.Adapter.Package, vcAuditStatusText(doc.Adapter.Status, doc.Adapter.Reason))

	w("## What each rule checks\n\n")
	for _, r := range doc.Rules {
		w("### Rule (%s): %s\n\n", r.Rule, r.Brief)
		for _, c := range r.Checks {
			w("- %s\n", c)
		}
		w("\n")
	}

	w("## What it found\n\n| Tier | Rule | Site | Declaration | Allowlisted |\n|---|---|---|---|---|\n")
	n := 0
	for _, t := range doc.Tiers {
		for _, f := range t.Findings {
			n++
			w("| %s | %s | %s:%d | %s | %v |\n", t.Name, f.Rule, f.File, f.Line, vcAuditOr(f.Decl, "(file)"), f.Allowlisted)
		}
	}
	if n == 0 {
		w("| - | - | - | - | - |\n")
	}

	w("\n## Why each allowlisted item is legitimate\n\n")
	for _, a := range doc.Allowlist {
		var m []string
		for _, k := range vcAuditSortedKeys(a.Matches) {
			m = append(m, fmt.Sprintf("%s %d", k, a.Matches[k]))
		}
		w("- %s, %s, %s (matches: %s; stale %v). %s\n", a.Rule, a.File, a.Decl, vcAuditOr(strings.Join(m, ", "), "none"), a.Stale, a.Why)
	}

	w("\n## Positive pins\n\n")
	for _, p := range doc.Pins {
		var held []string
		for _, k := range vcAuditSortedKeys(p.Held) {
			held = append(held, fmt.Sprintf("%s %v", k, p.Held[k]))
		}
		w("- %s: %s %s contains %s (held: %s). %s\n", p.ID, p.File, p.Decl, p.Want, strings.Join(held, ", "), p.Why)
	}

	w("\n## Canaries\n\nIn-memory production-shaped packages (%s) parsed by the same rule engine. Every planted violation must be caught exactly once, "+
		"every canary finding must be planted, and the legitimate shapes must stay clean. Adapter checks on the canary adapter package: %s. "+
		"audit.json lists each plant with its shape and line.\n\n", strings.Join(doc.Canary.Packages, ", "), doc.Canary.AdapterChecks)
	perRule := map[string][2]int{}
	for _, r := range doc.Canary.Results {
		v := perRule[r.Rule]
		v[0]++
		if r.Caught {
			v[1]++
		}
		perRule[r.Rule] = v
	}
	var counts []string
	for _, rule := range vcAuditSortedKeys(perRule) {
		counts = append(counts, fmt.Sprintf("%s %d/%d", rule, perRule[rule][1], perRule[rule][0]))
	}
	w("Caught per rule: %s.\n\n", strings.Join(counts, ", "))
	w("Must-stay-clean shapes: %d of %d clean (for example the seam-consuming receipt mapping, a delegating rule set, an authority deciding through Checker.Chain(), "+
		"a handler passing call.Principal, the allowed clock field and an observe-only hook).\n", clean, len(doc.Canary.Clean))
	for _, r := range doc.Canary.Results {
		if !r.Caught {
			w("- MISSED: %s at %s %s (%s), caught %d times\n", r.Rule, r.File, vcAuditOr(r.Decl, "(file)"), r.Shape, r.Count)
		}
	}
	for _, c := range doc.Canary.Clean {
		if !c.Clean {
			w("- NOT CLEAN: %s %s (%s): %d findings\n", c.File, vcAuditOr(c.Decl, "(file)"), c.Shape, c.Findings)
		}
	}
	for _, f := range doc.Canary.Unexpected {
		w("- UNEXPECTED: %s at %s:%d in %s: %s\n", f.Rule, f.File, f.Line, vcAuditOr(f.Func, "(file)"), f.Detail)
	}

	w("\n## Scan sets\n\n")
	for _, t := range doc.Tiers {
		w("- %s: %s. %d packages, %d files", t.Name, t.Scope, len(t.Packages), len(t.Files))
		if len(t.Packages) <= len(vcAuditLeafPackages) {
			w(" (%s)", strings.Join(t.Packages, ", "))
		}
		if len(t.Empty) > 0 {
			w("; without Go files: %s", strings.Join(t.Empty, ", "))
		}
		if len(t.Support) > 0 {
			w("; parsed for lookups only: %s", strings.Join(t.Support, ", "))
		}
		w("; %d functions, %d function literals, %d package-level var initializers. audit.json lists every file with its sha256.\n",
			t.Units["functions"], t.Units["functionLiterals"], t.Units["packageVars"])
	}
	w("- Tier 2 closure: %s; roots %s; added since the pin %v; removed since the pin %v.\n",
		doc.Closure.Method, strings.Join(doc.Closure.Roots, ", "), doc.Closure.Added, doc.Closure.Removed)

	w("\n## Limits\n\n")
	for _, l := range doc.Limits {
		w("- %s\n", l)
	}
	return b.String()
}

func vcAuditWriteEvidence(dir string, doc *vcAuditDoc) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "audit.json"), append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "report.md"), []byte(vcAuditMarkdown(doc)), 0o600)
}

// ---------------------------------------------------------------- small helpers

func vcAuditDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func vcAuditSortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// vcAuditDiff returns the members of got missing from want (added) and of
// want missing from got (removed).
func vcAuditDiff(got, want []string) (added, removed []string) {
	added, removed = []string{}, []string{}
	for _, g := range got {
		if !slices.Contains(want, g) {
			added = append(added, g)
		}
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			removed = append(removed, w)
		}
	}
	return added, removed
}

func vcAuditStatusText(status, reason string) string {
	if reason == "" {
		return status
	}
	return status + ": " + reason
}

func vcAuditOr(s, alt string) string {
	if s == "" {
		return alt
	}
	return s
}
