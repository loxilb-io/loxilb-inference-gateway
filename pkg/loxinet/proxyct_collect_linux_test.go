//go:build linux

package loxinet

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func setU32[T ~uint32](p *T, v uint32) { *p = T(v) }

// Concurrent passes (the rules ticker, the metrics collector and the
// conntrack API run them together) must each get exactly their own entries.
func TestProxyCtCollectConcurrentPasses(t *testing.T) {
	const passes, rounds, entries = 8, 200, 64
	var wg sync.WaitGroup
	for p := 1; p <= passes; p++ {
		wg.Add(1)
		go func(rid uint32) {
			defer wg.Done()
			walk := func() {
				for i := 0; i < entries; i++ {
					e := new(proxtCT)
					setU32(&e.rid, rid)
					goProxyEntCollector(e)
				}
			}
			for r := 0; r < rounds; r++ {
				got := collectProxyCt(walk)
				if len(got) != entries {
					t.Errorf("pass of rule %d: %d entries, want %d", rid, len(got), entries)
					return
				}
				for _, ct := range got {
					if ct == nil || ct.RuleID != rid {
						t.Errorf("pass of rule %d: an entry that is not its own: %+v", rid, ct)
						return
					}
				}
			}
		}(uint32(p))
	}
	wg.Wait()
}

// The shared slice is used only inside the collector callback and the locked
// pass, and nothing in Go calls the callback outside a pass.
func TestProxyCtInfoUsedOnlyUnderTheLock(t *testing.T) {
	names, _ := filepath.Glob("*.go")
	uses, calls, locked, fset := map[string]int{}, 0, false, token.NewFileSet()
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			where := "(top level)"
			if fd, ok := d.(*ast.FuncDecl); ok {
				where = fd.Name.Name
			}
			ast.Inspect(d, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Ident:
					if x.Name == "proxyCtInfo" {
						uses[where]++
					}
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "goProxyEntCollector" {
						calls++
					}
					if s, ok := x.Fun.(*ast.SelectorExpr); ok && where == "collectProxyCt" && s.Sel.Name == "Lock" {
						id, ok := s.X.(*ast.Ident)
						locked = locked || (ok && id.Name == "proxyCtMu")
					}
				}
				return true
			})
		}
	}
	if len(uses) != 3 || uses["(top level)"] != 1 || uses["goProxyEntCollector"] == 0 || uses["collectProxyCt"] == 0 || calls != 0 || !locked {
		t.Fatalf("proxyCtInfo uses by function %v; Go calls of goProxyEntCollector %d; collectProxyCt locks proxyCtMu: %v", uses, calls, locked)
	}
}
