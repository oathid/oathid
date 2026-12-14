// Command vectors makes the contract test vectors in api/vectors. The sources are
// the OpenAPI document api/openapi/flow.yaml, the flow samples of the server
// (internal/flow, ContractSamples) and the cases in cases.go. The command validates
// each vector against the schemas of flow.yaml. The SDKs copy api/vectors together
// with api/openapi, from the same commit. api/vectors/README.md gives the format.
//
//	go run ./scripts/vectors          write the files in api/vectors
//	go run ./scripts/vectors -check   compare the files, and stop with exit
//	                                  status 1 if one is different
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// formatVersion is the version of the format of the vector files. Increase it for
// a change that an SDK cannot read with the earlier version, for example a removed
// or renamed member. A new member or a new file does not change it.
const formatVersion = 1

// readme is the hand-written file of api/vectors. The command does not change it.
const readme = "README.md"

func main() {
	check := flag.Bool("check", false, "compare the files with the result, and do not write them")
	root := flag.String("root", ".", "the root folder of the repository")
	flag.Parse()
	if err := run(*root, *check); err != nil {
		fmt.Fprintln(os.Stderr, "vectors:", err)
		os.Exit(1)
	}
}

func run(root string, check bool) error {
	files, err := build(root)
	if err != nil {
		return err
	}
	dir := filepath.Join(root, "api", "vectors")
	if check {
		diffs, err := compare(dir, files)
		if err != nil {
			return err
		}
		if len(diffs) > 0 {
			for _, d := range diffs {
				fmt.Fprintln(os.Stderr, "vectors:", d)
			}
			return errors.New("api/vectors is not the result of the program. Run \"go run ./scripts/vectors\" and commit api/vectors")
		}
		fmt.Printf("vectors: the %d files of api/vectors agree with the program.\n", len(files))
		return nil
	}
	return write(dir, files)
}

// vectorFile is the common form of a vector file.
type vectorFile struct {
	Format      int    `json:"format"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
	Vectors     any    `json:"vectors"`
}

// encode returns the JSON text of v: two spaces for each level, the characters <,
// > and & as they are, and a newline at the end.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// build makes all vector files. The key is the file name.
func build(root string) (map[string][]byte, error) {
	s, err := loadSpec(filepath.Join(root, "api", "openapi", "flow.yaml"))
	if err != nil {
		return nil, err
	}
	type part struct {
		name, kind, desc string
		make             func(*spec) (any, int, error)
	}
	parts := []part{
		{"flows.json", "response", "Flow objects from the step builders of the server: each step of each flow type, and the completed and ended flows. It also has the flows of the contract that the server does not make at this time (the contract cases).", buildFlows},
		{"compat.json", "response", "Responses with fields and values that the contract does not have. Each SDK must accept them.", buildCompat},
		{"problems.json", "response", "Error responses: each problem code of the server, OAuth errors of the token endpoint and the step-up challenge of RFC 9470.", buildProblems},
		{"requests.json", "request", "Requests of native mode: the start, the submit bodies, the reads and the cancel, with their headers.", buildRequests},
		{"pkce.json", "pkce", "PKCE S256 challenges (RFC 7636), with the example of appendix B.", buildPKCE},
		{"base64url.json", "base64url", "base64url values without padding (RFC 4648, section 5), as WebAuthn uses them.", buildBase64url},
		{"webauthn.json", "webauthn", "The binary members of the passkey options, and the JSON form of a new credential and of an assertion.", buildWebAuthn},
		{"www-authenticate.json", "www-authenticate", "WWW-Authenticate headers and the result of the parse for the step-up challenge (RFC 9470).", buildWWWAuthenticate},
	}
	files := map[string][]byte{}
	type indexEntry struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		Vectors int    `json:"vectors"`
	}
	var entries []indexEntry
	for _, p := range parts {
		v, n, err := p.make(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.name, err)
		}
		text, err := encode(vectorFile{Format: formatVersion, Kind: p.kind, Description: p.desc, Vectors: v})
		if err != nil {
			return nil, err
		}
		files[p.name] = text
		entries = append(entries, indexEntry{Name: p.name, Kind: p.kind, Vectors: n})
	}
	index, err := encode(struct {
		Format    int               `json:"format"`
		Generator string            `json:"generator"`
		OpenAPI   map[string]string `json:"openapi"`
		Files     []indexEntry      `json:"files"`
	}{formatVersion, "go run ./scripts/vectors", map[string]string{"flow.yaml": s.Version}, entries})
	if err != nil {
		return nil, err
	}
	files["index.json"] = index
	return files, nil
}

// compare returns the differences between the files in dir and the result.
func compare(dir string, files map[string][]byte) ([]string, error) {
	var diffs []string
	for _, name := range sortedKeys(files) {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			diffs = append(diffs, name+": the file does not exist")
			continue
		}
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(got, files[name]) {
			diffs = append(diffs, name+": "+firstDifference(got, files[name]))
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if _, ok := files[e.Name()]; !ok && e.Name() != readme {
			diffs = append(diffs, e.Name()+": the program does not make this file")
		}
	}
	return diffs, nil
}

// firstDifference tells the first line that is different.
func firstDifference(got, want []byte) string {
	g, w := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
	for i := 0; i < len(g) && i < len(w); i++ {
		if g[i] != w[i] {
			return fmt.Sprintf("line %d is %q, the program gives %q", i+1, strings.TrimSpace(g[i]), strings.TrimSpace(w[i]))
		}
	}
	return fmt.Sprintf("the file has %d lines, the program gives %d", len(g), len(w))
}

// write writes the files in dir and removes the other files, except the README.
func write(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if _, ok := files[e.Name()]; !ok && e.Name() != readme && !e.IsDir() {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	for _, name := range sortedKeys(files) {
		if err := os.WriteFile(filepath.Join(dir, name), files[name], 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("vectors: wrote %d files in %s.\n", len(files), dir)
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
