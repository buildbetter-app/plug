package service

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEdition2GProductionCallGraphAudit statically verifies the Edition-2
// single-evaluator invariant (edition-2-schema.md §Edition execution and
// compatibility evidence):
//
//  1. Every Format-G runtime file and function across ontology, pipeline, and
//     service dispatches exclusively through edition2.Catalog (Edition2G()) and
//     NEVER calls legacy edition-1 transition/guard helpers (ontology.Validate,
//     ontology.ValidateCloseSettlement, ontology.Transition, ontology.Defaults,
//     Effective.CreateStatus, Effective.LifecycleStatus, Effective.SlotStatus,
//     Effective.ApproveGate, Effective.ReportGate).
//  2. Every production call site of those legacy edition-1 helpers in service
//     is unreachable when Edition2Mode() is true (either directly guarded by
//     Edition2Mode() in the enclosing function, or in a pre-G/V1-only helper
//     whose every caller already dispatched Edition2Mode() before invoking it).
//  3. Zero production files in ontology, pipeline, or service import held
//     Profile I / vpindex / vp_* packages.
func TestEdition2GProductionCallGraphAudit(t *testing.T) {
	coreDir := locateInternalCoreDir(t)

	legacyOntologyFuncs := map[string]bool{
		"Validate":                true,
		"ValidateCloseSettlement": true,
		"Transition":              true,
		"Defaults":                true,
	}
	legacyEffectiveMethods := map[string]bool{
		"CreateStatus":    true,
		"LifecycleStatus": true,
		"SlotStatus":      true,
		"ApproveGate":     true,
		"ReportGate":      true,
	}

	gRuntimeFiles := map[string]bool{
		"ontology/edition2_g_runtime.go": true,
		"pipeline/edition2_g.go":         true,
		"service/edition2_g_facts.go":    true,
		"service/edition2_g_runtime.go":  true,
		"service/edition2_g_queues.go":   true,
	}

	// Pre-G/V1-only helpers in service whose callers must already guard
	// Edition2Mode() before calling them.
	preGOnlyServiceHelpers := map[string]bool{
		"normalizeGate":           true,
		"normalizeEdition2Create": true,
	}

	type funcInfo struct {
		pkg           string
		file          string
		recv          string
		name          string
		decl          *ast.FuncDecl
		fset          *token.FileSet
		checksGMode   bool
		callsLegacy   []string
		callsGMode    bool
		directCallees map[string]bool
	}

	var allFuncs []*funcInfo
	serviceFuncsByName := map[string]*funcInfo{}

	for _, pkg := range []string{"ontology", "pipeline", "service"} {
		dir := filepath.Join(coreDir, pkg)
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		fset := token.NewFileSet()
		parsedCount := 0
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			relPath := pkg + "/" + entry.Name()
			fullPath := filepath.Join(dir, entry.Name())
			file, err := parser.ParseFile(fset, fullPath, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", fullPath, err)
			}
			parsedCount++

			// Invariant 3: zero vpindex / vp_* imports.
			for _, imp := range file.Imports {
				path := strings.Trim(imp.Path.Value, `"`)
				if strings.Contains(path, "vpindex") || strings.Contains(path, "/vp_") {
					t.Errorf("forbidden Profile I / vp import %q in %s", path, relPath)
				}
			}

			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				info := &funcInfo{
					pkg:           pkg,
					file:          relPath,
					recv:          funcReceiverName(fn),
					name:          fn.Name.Name,
					decl:          fn,
					fset:          fset,
					directCallees: map[string]bool{},
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						if ident, isIdent := call.Fun.(*ast.Ident); isIdent {
							info.directCallees[ident.Name] = true
							if pkg == "ontology" && legacyOntologyFuncs[ident.Name] {
								info.callsLegacy = append(info.callsLegacy, ident.Name)
							}
						}
						return true
					}
					methodName := sel.Sel.Name
					info.directCallees[methodName] = true
					if methodName == "Edition2Mode" || methodName == "Edition2G" {
						info.checksGMode = true
						info.callsGMode = true
					}
					if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "ontology" {
						if legacyOntologyFuncs[methodName] {
							info.callsLegacy = append(info.callsLegacy, "ontology."+methodName)
						}
					} else if legacyEffectiveMethods[methodName] {
						// Exclude Service.ApproveGate/ReportGate and Ontology.CreateStatus
						// self-delegation; inspect calls on Effective or receivers that are not
						// Service/Ontology methods of the same name.
						if isLegacyEffectiveCall(pkg, sel) {
							info.callsLegacy = append(info.callsLegacy, methodName)
						}
					}
					return true
				})
				allFuncs = append(allFuncs, info)
				if pkg == "service" {
					key := info.name
					if info.recv != "" {
						key = info.recv + "." + info.name
					}
					serviceFuncsByName[key] = info
				}
			}
		}
		if parsedCount == 0 {
			t.Fatalf("expected production .go files in %s", dir)
		}
	}

	// Verify Invariant 1: ZERO legacy edition-1 calls inside any Format-G runtime
	// file or Format-G execution function.
	gFileFuncCount := 0
	for _, fn := range allFuncs {
		inGFile := gRuntimeFiles[fn.file]
		if inGFile {
			gFileFuncCount++
		}
		// applyLegacyWriteEffects in pipeline/edition2_g.go is explicitly the
		// non-G mixed-batch fallback invoked only when !effective.Edition2Mode().
		if fn.file == "pipeline/edition2_g.go" && fn.name == "applyLegacyWriteEffects" {
			continue
		}
		isGFunc := inGFile || strings.Contains(fn.name, "Edition2G") || strings.Contains(fn.name, "FormatG")
		if isGFunc && len(fn.callsLegacy) > 0 {
			t.Errorf("Format-G execution function %s (%s) invokes forbidden legacy edition-1 helper(s): %v", fn.name, fn.file, fn.callsLegacy)
		}
	}
	if gFileFuncCount == 0 {
		t.Fatal("audit scanned zero functions in Format-G runtime files")
	}

	// Verify Invariant 2: EVERY production function in service that calls a
	// legacy edition-1 helper either directly checks Edition2Mode() first, or is
	// a verified pre-G-only helper whose every caller in service checks
	// Edition2Mode() before invoking it.
	for _, fn := range allFuncs {
		if fn.pkg != "service" || len(fn.callsLegacy) == 0 {
			continue
		}
		if preGOnlyServiceHelpers[fn.name] {
			callers := 0
			for _, other := range allFuncs {
				if other.pkg == "service" && other.directCallees[fn.name] {
					callers++
					if !other.checksGMode {
						t.Errorf("pre-G helper %s (%s) called by %s (%s) without Edition2Mode() dispatch guard", fn.name, fn.file, other.name, other.file)
					}
				}
			}
			if callers == 0 {
				t.Errorf("pre-G helper %s (%s) has no callers in service", fn.name, fn.file)
			}
			continue
		}
		if !fn.checksGMode {
			t.Errorf("service production function %s (%s) invokes legacy edition-1 helper(s) %v without an Edition2Mode() dispatch guard", fn.name, fn.file, fn.callsLegacy)
		}
		// Verify that Edition2Mode() appears lexically BEFORE the first legacy call
		// in the function (preventing fallthrough on G stores).
		if errMsg := verifyGModePrecedesLegacy(fn.decl, fn.fset, legacyOntologyFuncs, legacyEffectiveMethods); errMsg != "" {
			t.Errorf("service production function %s (%s): %s", fn.name, fn.file, errMsg)
		}
	}

	// Ensure key Format-G entry points actually dispatch through Edition2G/Edition2Mode.
	for _, required := range []string{
		"Ontology.CloseStatuses",
		"Ontology.CreateStatus",
		"Ontology.Normalize",
		"Ontology.validate",
		"Ontology.closeSettlement",
		"Ontology.validateHierarchyParents",
	} {
		fn, ok := serviceFuncsByName[required]
		if !ok {
			t.Fatalf("missing expected service entry point %q", required)
		}
		if !fn.checksGMode {
			t.Errorf("service entry point %q must dispatch through Edition2Mode()", required)
		}
	}
}

func funcReceiverName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	expr := fn.Recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func isLegacyEffectiveCall(pkg string, sel *ast.SelectorExpr) bool {
	name := sel.Sel.Name
	// Service.ApproveGate / Service.ReportGate are RPC domain handlers on *Service,
	// not ontology.Effective.ApproveGate/ReportGate.
	if name == "ApproveGate" || name == "ReportGate" {
		if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "s" || id.Name == "svc") {
			return false
		}
	}
	// o.CreateStatus in service calls Ontology.CreateStatus, which itself is audited.
	if pkg == "service" && name == "CreateStatus" {
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == "o" {
			return false
		}
	}
	return true
}

func verifyGModePrecedesLegacy(fn *ast.FuncDecl, fset *token.FileSet, legacyFuncs, legacyMethods map[string]bool) string {
	firstGMode := token.NoPos
	firstLegacy := token.NoPos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pos := call.Pos()
		if sel.Sel.Name == "Edition2Mode" || sel.Sel.Name == "Edition2G" {
			if firstGMode == token.NoPos || pos < firstGMode {
				firstGMode = pos
			}
			return true
		}
		isLegacy := false
		if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "ontology" && legacyFuncs[sel.Sel.Name] {
			isLegacy = true
		} else if legacyMethods[sel.Sel.Name] && isLegacyEffectiveCall("service", sel) {
			isLegacy = true
		}
		if isLegacy && (firstLegacy == token.NoPos || pos < firstLegacy) {
			firstLegacy = pos
		}
		return true
	})
	if firstLegacy != token.NoPos && (firstGMode == token.NoPos || firstGMode > firstLegacy) {
		return "legacy edition-1 call appears before Edition2Mode() check at " + fset.Position(firstLegacy).String()
	}
	return ""
}

func locateInternalCoreDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := wd
	for i := 0; i < 6; i++ {
		cand := filepath.Join(dir, "internal", "core")
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			return cand
		}
		if filepath.Base(dir) == "core" && filepath.Base(filepath.Dir(dir)) == "internal" {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("could not locate internal/core from working directory %q", wd)
	return ""
}
