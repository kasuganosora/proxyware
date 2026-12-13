package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// The capability table is a contract, not documentation: every declared Call
// must actually reach the kernel. This parses the real source instead of
// trusting a hand-written inventory, so a placeholder capability that returns
// a constant fails the build.
func TestEveryControlCapabilityReachesTheKernel(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "control_caps.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var table *ast.FuncDecl
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "controlCapabilities" {
			table = fn
		}
	}
	if table == nil || table.Body == nil {
		t.Fatal("controlCapabilities not found")
	}
	var ret *ast.ReturnStmt
	ast.Inspect(table.Body, func(n ast.Node) bool {
		if r, ok := n.(*ast.ReturnStmt); ok && ret == nil {
			ret = r
		}
		return true
	})
	if ret == nil || len(ret.Results) != 1 {
		t.Fatal("capability table does not return one literal")
	}
	lit, ok := ret.Results[0].(*ast.CompositeLit)
	if !ok {
		t.Fatalf("capability table return is %T", ret.Results[0])
	}
	// A capability may reach the kernel through a host-layer helper such as
	// mustRecord. Resolve those helpers from their real bodies too, otherwise
	// the audit would mistake an indirection for a placeholder.
	helpers := kernelCapabilityHelpers(t, fset)
	checked := 0
	for _, elt := range lit.Elts {
		cl, ok := elt.(*ast.CompositeLit)
		if !ok {
			t.Fatalf("capability entry is %T", elt)
		}
		name := ""
		var callBody *ast.BlockStmt
		for _, kv := range cl.Elts {
			e, ok := kv.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := e.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch key.Name {
			case "Name":
				if v, ok := e.Value.(*ast.BasicLit); ok {
					name = strings.Trim(v.Value, `"`)
				}
			case "Call":
				if fn, ok := e.Value.(*ast.FuncLit); ok {
					callBody = fn.Body
				}
			}
		}
		if name == "" || callBody == nil {
			t.Fatalf("capability entry missing Name or Call: %+v", elt)
		}
		kernelCalls := 0
		ast.Inspect(callBody, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && helpers[id.Name] {
					kernelCalls++
				}
			}
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch x := sel.X.(type) {
			case *ast.Ident:
				if x.Name == "capture" {
					kernelCalls++
				}
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == "s" &&
					(x.Sel.Name == "proxy" || x.Sel.Name == "store") {
					kernelCalls++
				}
			}
			// status reads the control plane's own counters through the
			// shared server, which is also a real kernel-backed state source.
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "s" && sel.Sel.Name == "apiStatus" {
				kernelCalls++
			}
			return true
		})
		if kernelCalls == 0 {
			t.Errorf("capability %q has no kernel call in its Call body", name)
		}
		checked++
	}
	if checked < 30 {
		t.Errorf("only %d capabilities were checked", checked)
	}
	t.Logf("control capability contract: %d/%d capabilities reach the kernel", checked, checked)
}

// kernelCapabilityHelpers collects host-layer functions whose bodies really
// touch the kernel. A helper that stops doing so simply drops out of the set,
// so the audit cannot be satisfied by a stub.
func kernelCapabilityHelpers(t *testing.T, fset *token.FileSet) map[string]bool {
	t.Helper()
	f, err := parser.ParseFile(fset, "control.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "capture" {
				out[fn.Name.Name] = true
			}
			if inner, ok := sel.X.(*ast.SelectorExpr); ok {
				if id, ok := inner.X.(*ast.Ident); ok && id.Name == "s" &&
					(inner.Sel.Name == "proxy" || inner.Sel.Name == "store") {
					out[fn.Name.Name] = true
				}
			}
			return true
		})
	}
	if !out["mustRecord"] {
		t.Error("mustRecord no longer reaches the kernel")
	}
	return out
}
