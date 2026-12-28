// Copyright 2026 Vasiliy Vdovin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rscl

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "github.com/pequin/rscl"

// licenseHeader is the exact header every Go file must start with.
const licenseHeader = "// Copyright 2026 Vasiliy Vdovin\n" +
	"//\n" +
	"// Licensed under the Apache License, Version 2.0 (the \"License\");\n" +
	"// you may not use this file except in compliance with the License.\n" +
	"// You may obtain a copy of the License at\n" +
	"//\n" +
	"//     http://www.apache.org/licenses/LICENSE-2.0\n" +
	"//\n" +
	"// Unless required by applicable law or agreed to in writing, software\n" +
	"// distributed under the License is distributed on an \"AS IS\" BASIS,\n" +
	"// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.\n" +
	"// See the License for the specific language governing permissions and\n" +
	"// limitations under the License.\n\n"

// sourceFileName matches the Go source file names allowed in the module.
var sourceFileName = regexp.MustCompile(`^[a-z0-9_]+\.go$`)

// requiredIgnorePatterns lists the entries the module's .gitignore must contain.
var requiredIgnorePatterns = []string{
	"*.exe", "*.test", "*.out", "coverage.txt", "bin/", "dist/", "vendor/",
	"go.work", "go.work.sum",
	".DS_Store", "Thumbs.db", "desktop.ini", ".vscode/", ".idea/", "*.swp", "*.swo",
	".env", ".env.*", "*.pem", "*.key",
	"AGENTS.md", "ARCHITECTURE.md", "CLAUDE.md", "GEMINI.md", ".agents/", ".cursor*", ".windsurf/",
}

// localArtifact reports whether name is an untracked, git-ignored build or
// test output that a developer may have produced locally.
func localArtifact(name string) bool {
	for _, p := range []string{"*.exe", "*.test", "*.out", "coverage.txt"} {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// TestRepositoryPurity guards the module as a standalone public repository:
// a fixed root layout, zero dependencies (standard library imports only),
// the Apache 2.0 license and header, no panic calls in production code, and
// uniform UTF-8/LF formatting.
func TestRepositoryPurity(t *testing.T) {
	root := os.DirFS(".")

	allowedRoot := map[string]bool{
		".gitignore": true, "LICENSE": true, "README.md": true, "go.mod": true,
		"internal/": true, "testdata/": true,
	}
	entries, err := fs.ReadDir(root, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			name += "/"
		}
		switch {
		case name == ".git/":
		case allowedRoot[name], sourceFileName.MatchString(name), localArtifact(name):
		default:
			t.Errorf("unexpected entry %q in module root", name)
		}
	}
	for _, name := range []string{".gitignore", "LICENSE", "README.md", "go.mod"} {
		if _, err := fs.Stat(root, name); err != nil {
			t.Errorf("required file %q is missing", name)
		}
	}

	var goFiles []string
	err = fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || (strings.HasPrefix(p, "testdata") && p != "testdata") {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && !strings.HasPrefix(p, "testdata/") {
			if !sourceFileName.MatchString(d.Name()) {
				t.Errorf("Go file %q has a non-canonical name", p)
			}
			goFiles = append(goFiles, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("go.mod", func(t *testing.T) {
		lines := strings.Split(string(readFile(t, root, "go.mod")), "\n")
		if strings.TrimSpace(lines[0]) != "module "+modulePath {
			t.Errorf("go.mod must start with %q", "module "+modulePath)
		}
		for i, line := range lines {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			switch fields[0] {
			case "require", "replace", "exclude", "tool", "toolchain":
				t.Errorf("go.mod line %d declares %q; the module must have zero dependencies", i+1, fields[0])
			case "go":
				if len(fields) != 2 || fields[1] != "1.25" {
					t.Errorf("go.mod line %d: want \"go 1.25\", got %q", i+1, line)
				}
			}
		}
	})

	t.Run("LICENSE", func(t *testing.T) {
		data := string(readFile(t, root, "LICENSE"))
		for _, want := range []string{"Apache License", "Version 2.0", "Copyright 2026 Vasiliy Vdovin"} {
			if !strings.Contains(data, want) {
				t.Errorf("LICENSE does not contain %q", want)
			}
		}
	})

	t.Run(".gitignore", func(t *testing.T) {
		present := map[string]bool{}
		for _, line := range strings.Split(string(readFile(t, root, ".gitignore")), "\n") {
			present[strings.TrimSpace(line)] = true
		}
		for _, p := range requiredIgnorePatterns {
			if !present[p] {
				t.Errorf(".gitignore is missing %q", p)
			}
		}
	})

	t.Run("sources", func(t *testing.T) {
		fset := token.NewFileSet()
		for _, name := range goFiles {
			data := readFile(t, root, name)
			if !bytes.HasPrefix(data, []byte(licenseHeader)) {
				t.Errorf("%s is missing the standard 13-line Apache 2.0 header", name)
			}
			f, err := parser.ParseFile(fset, name, data, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range f.Imports {
				p, _ := strconv.Unquote(imp.Path.Value)
				first, _, _ := strings.Cut(p, "/")
				if strings.Contains(first, ".") && p != modulePath && !strings.HasPrefix(p, modulePath+"/") {
					t.Errorf("%s imports %q; only the standard library is allowed", name, p)
				}
			}
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "panic" {
						t.Errorf("%s: production code calls panic", fset.Position(call.Pos()))
					}
				}
				return true
			})
		}
	})

	t.Run("formatting", func(t *testing.T) {
		for _, name := range append([]string{".gitignore", "LICENSE", "README.md", "go.mod"}, goFiles...) {
			data := readFile(t, root, name)
			switch {
			case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
				t.Errorf("%s starts with a UTF-8 byte order mark", name)
			case bytes.IndexByte(data, '\r') >= 0:
				t.Errorf("%s contains CR characters; use LF line endings", name)
			case !bytes.HasSuffix(data, []byte("\n")) || bytes.HasSuffix(data, []byte("\n\n")):
				t.Errorf("%s must end with exactly one trailing newline", name)
			}
		}
	})
}

func readFile(t *testing.T, root fs.FS, name string) []byte {
	t.Helper()
	data, err := fs.ReadFile(root, name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
