package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// This is the reproducible form of the kernel↔GUI boundary audit. It parses
// the real source instead of trusting a hand-written inventory, so a new
// exported kernel capability that nobody consumes (or a removed GUI wiring)
// fails the build rather than silently widening the boundary.

type auditFile struct {
	path    string
	kernel  bool // capture/ production file
	guiCLI  bool // root or panel/ production file
	isTest  bool
	idents  map[string]int
	exports []string
}

func loadAuditFiles(t *testing.T) ([]auditFile, string) {
	t.Helper()
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	var files []auditFile
	fset := token.NewFileSet()
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if strings.HasPrefix(info.Name(), ".") || info.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		a := auditFile{
			path:   rel,
			kernel: strings.HasPrefix(rel, "capture"+string(os.PathSeparator)) && !strings.HasSuffix(rel, "_test.go"),
			guiCLI: !strings.Contains(rel, string(os.PathSeparator)) ||
				(strings.HasPrefix(rel, "panel"+string(os.PathSeparator)) && !strings.HasSuffix(rel, "_test.go")),
			isTest: strings.HasSuffix(rel, "_test.go"),
			idents: make(map[string]int),
		}
		// Root-level and panel test files are alsoGUI/CLI sources; mark them
		// separately so the reachability contract only counts production code.
		if a.isTest {
			a.guiCLI = false
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				a.idents[id.Name]++
			}
			return true
		})
		if a.kernel {
			for _, d := range f.Decls {
				switch decl := d.(type) {
				case *ast.FuncDecl:
					if decl.Name.IsExported() {
						a.exports = append(a.exports, decl.Name.Name)
					}
				case *ast.GenDecl:
					for _, spec := range decl.Specs {
						switch s := spec.(type) {
						case *ast.TypeSpec:
							if s.Name.IsExported() {
								a.exports = append(a.exports, s.Name.Name)
							}
						case *ast.ValueSpec:
							for _, n := range s.Names {
								if n.IsExported() {
									a.exports = append(a.exports, n.Name)
								}
							}
						}
					}
				}
			}
		}
		files = append(files, a)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files, root
}

func countUses(files []auditFile, name string, includeTests bool) int {
	n := 0
	for _, f := range files {
		if f.isTest && !includeTests {
			continue
		}
		n += f.idents[name]
	}
	return n
}

// Standard-library interface implementations are called through the
// interface (encoding/json sees json.Marshaler, not "MarshalJSON"), so a
// single identifier occurrence is correct for them rather than dead API.
var interfaceImplNames = map[string]bool{
	"MarshalJSON": true, "UnmarshalJSON": true,
	"MarshalText": true, "UnmarshalText": true,
	"MarshalBinary": true, "UnmarshalBinary": true,
	"Scan": true, "Value": true,
	// net.Addr / net.Conn / net.Error implementations are called through
	// the interface by net/http, never by name in production wiring.
	"Network":          true,
	"SetWriteDeadline": true,
	"Temporary":        true,
}

func TestKernelExportsHaveProductionConsumers(t *testing.T) {
	files, _ := loadAuditFiles(t)
	exports := make(map[string]bool)
	for _, f := range files {
		for _, name := range f.exports {
			exports[name] = true
		}
	}
	// A declaration is one identifier occurrence in production code. Any
	// exported capability with only that single occurrence is dead API.
	var orphans []string
	internal, wired := 0, 0
	for name := range exports {
		if interfaceImplNames[name] {
			wired++
			continue
		}
		prod := countUses(files, name, false)
		if prod <= 1 {
			orphans = append(orphans, name)
			continue
		}
		gui := 0
		for _, f := range files {
			if f.guiCLI {
				gui += f.idents[name]
			}
		}
		if gui > 0 {
			wired++
		} else {
			internal++
		}
	}
	sort.Strings(orphans)
	if len(orphans) > 0 {
		t.Fatalf("exported kernel API with no production consumer: %v", orphans)
	}
	t.Logf("kernel boundary audit: %d exported symbols, 0 orphans, %d GUI/CLI-wired, %d kernel-internal",
		len(exports), wired, internal)
}

// The capabilities the product promises to expose through the GUI or CLI.
// Each name must be referenced by production wiring AND by a regression test,
// so a rewiring that drops a capability cannot pass the suite unnoticed.
var boundaryContract = []string{
	"EnableMITM", "DisableMITM", "MITMEnabled", "MITMHosts", "SetMITMHosts",
	"SpoolDir", "SetSpoolDir", "SpooledBody", "HasSpooledBody",
	"Restore", "RestoreHAR", "ImportHAR", "ExportHAR", "ExportCSV", "ExportMarkdown",
	"Annotate", "AddTag", "Delete", "DeleteMatching", "Clear", "SetMaxSessions",
	"ReplayCustom", "ReplayID", "ReplaySpecFromRecord", "SetTimeout", "Timeout",
	"Upsert", "Remove", "SetEnabled", "PendingList", "Resolve",
	"SystemProxyConfigFromAddr", "SystemProxyGuide", "ApplySystemProxy",
	"RestoreSystemProxy", "SetPath", "ImportJSON", "ExportJSON",
	"Snippet", "ParseSnippetKind", "SnippetKinds",
	"ReplayBatch", "ReplayBatchOptions", "Normalise",
	"SetThrottle", "Throttle", "ThrottlePresets", "ParseThrottlePreset",
	"ContentTypeLabel", "ProtocolLabel", "FilterRecords",
	"SetTools", "Tools", "SetNoCaching", "NoCaching", "SetBlockCookies", "BlockCookies",
	"Config", "ProxyConfig", "ApplyConfig", "ExportConfig", "ImportConfig",
	"ExportJSONIDs", "SetPinned", "PinnedCount",
	"FilterPreset", "FilterPresets",
	"UpstreamConfig", "SetUpstream", "Upstream", "ProbeUpstream", "Status",
	"TUNConfig", "DefaultTUNConfig", "SetTUN", "TUN", "StartTUN", "StopTUN",
	"ProbeTUN", "TUNStatus", "TUNStatusLabel", "TUNGuide", "TUNSupported",
	"TUNRule", "TUNRuleActions", "TUNExclusionsFor", "TUNUDPConfig",
	"OnboardingInfo", "OnboardingGuide", "ClientCertRule", "SetClientCerts", "ClientCerts",
	"WSFrameRule", "SetWSFrameRules", "WSFrameRules", "InjectWSFrame",
	"ScriptRule", "ScriptGuide", "MockRule", "MockFromRecord",
	"PostmanOptions", "BuildPostmanCollection", "ExportPostman",
}

func TestKernelBoundaryContractIsWiredAndTested(t *testing.T) {
	files, _ := loadAuditFiles(t)
	var unWired, unTested []string
	for _, name := range boundaryContract {
		wired := 0
		for _, f := range files {
			if f.guiCLI {
				wired += f.idents[name]
			}
		}
		tested := 0
		for _, f := range files {
			if f.isTest {
				tested += f.idents[name]
			}
		}
		if wired == 0 {
			unWired = append(unWired, name)
		}
		if tested == 0 {
			unTested = append(unTested, name)
		}
	}
	if len(unWired) > 0 || len(unTested) > 0 {
		t.Fatalf("boundary contract broken: no GUI/CLI wiring %v; no regression reference %v",
			unWired, unTested)
	}
	t.Logf("kernel boundary contract: %d/%d capabilities wired and covered",
		len(boundaryContract), len(boundaryContract))
}
