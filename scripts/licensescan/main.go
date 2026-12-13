// Command licensescan checks the licenses of the Go dependencies against
// .github/license-policy.json.
//
// Usage:
//
//	go run github.com/google/go-licenses/v2@v2.0.1 report ./... --ignore github.com/oathid/oathid > report.csv
//	go list -m -f '{{.Path}} {{.Version}}' all > modules.txt
//	go run ./scripts/licensescan -report report.csv -modules modules.txt
//
// The report of go-licenses has the columns package, license URL and license.
// The modules file gives the version of each module. The scan fails if a
// package has a license that is not in "allowed" and has no matching
// exception. An exception names a module. It covers the packages of that
// module. An exception with a version applies only to that exact version.
// Thus a newer version of the module fails the scan.
package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Policy is the content of .github/license-policy.json.
type Policy struct {
	Allowed    []string    `json:"allowed"`
	Exceptions []Exception `json:"exceptions"`
}

// Exception permits one license for one module, and optionally one version.
type Exception struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version,omitempty"`
	License   string `json:"license"`
}

// Dependency is one row of the report, with the version of its module.
type Dependency struct {
	Package string
	Version string
	License string
}

func main() {
	policyFile := flag.String("policy", ".github/license-policy.json", "the license policy")
	reportFile := flag.String("report", "", "the CSV report of go-licenses")
	modulesFile := flag.String("modules", "", "the output of: go list -m -f '{{.Path}} {{.Version}}' all")
	flag.Parse()
	if *reportFile == "" {
		fmt.Fprintln(os.Stderr, "usage: licensescan -report report.csv [-modules modules.txt] [-policy file]")
		os.Exit(2)
	}
	if err := run(*policyFile, *reportFile, *modulesFile, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(policyFile, reportFile, modulesFile string, out io.Writer) error {
	policy, err := readPolicy(policyFile)
	if err != nil {
		return err
	}
	modules, err := readModules(modulesFile)
	if err != nil {
		return err
	}
	deps, err := readReport(reportFile, modules)
	if err != nil {
		return err
	}
	failures := Check(policy, deps)
	fmt.Fprintf(out, "go: %d packages scanned\n", len(deps))
	if len(failures) > 0 {
		msg := fmt.Sprintf("%d dependencies have a license that the policy does not allow:\n  - %s\n"+
			"Remove the dependency, or add an exception with a cause to %s.",
			len(failures), strings.Join(failures, "\n  - "), policyFile)
		return errors.New(msg)
	}
	fmt.Fprintln(out, "License scan: all dependencies pass.")
	return nil
}

// Check gives one line for each dependency that the policy does not allow.
func Check(policy Policy, deps []Dependency) []string {
	allowed := map[string]bool{}
	for _, id := range policy.Allowed {
		allowed[id] = true
	}
	var failures []string
	for _, d := range deps {
		license := d.License
		if license == "" {
			license = "UNKNOWN"
		}
		ok := passes(license, func(id string) bool {
			return allowed[id] || isException(policy, d, id)
		})
		if !ok {
			failures = append(failures, fmt.Sprintf("%s@%s has the license %q", d.Package, d.Version, license))
		}
	}
	return failures
}

func isException(policy Policy, d Dependency, license string) bool {
	for _, e := range policy.Exceptions {
		if e.Ecosystem != "go" || e.License != license {
			continue
		}
		if d.Package != e.Package && !strings.HasPrefix(d.Package, e.Package+"/") {
			continue
		}
		if e.Version != "" && e.Version != d.Version {
			continue
		}
		return true
	}
	return false
}

// passes evaluates an SPDX expression. AND binds before OR.
func passes(expr string, check func(string) bool) bool {
	expr = strings.TrimSpace(expr)
	expr = strings.TrimSuffix(strings.TrimPrefix(expr, "("), ")")
	if parts := splitWord(expr, "OR"); len(parts) > 1 {
		for _, p := range parts {
			if passes(p, check) {
				return true
			}
		}
		return false
	}
	if parts := splitWord(expr, "AND"); len(parts) > 1 {
		for _, p := range parts {
			if !passes(p, check) {
				return false
			}
		}
		return true
	}
	return check(strings.Trim(expr, "() "))
}

func splitWord(expr, word string) []string {
	return regexp.MustCompile(`(?i)\s+`+word+`\s+`).Split(expr, -1)
}

func readPolicy(file string) (Policy, error) {
	var p Policy
	b, err := os.ReadFile(file)
	if err != nil {
		return p, fmt.Errorf("read the policy: %w", err)
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, fmt.Errorf("parse the policy %s: %w", file, err)
	}
	return p, nil
}

type module struct{ path, version string }

func readModules(file string) ([]module, error) {
	if file == "" {
		return nil, nil
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("read the modules: %w", err)
	}
	defer f.Close()
	var mods []module
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 2 {
			mods = append(mods, module{fields[0], fields[1]})
		}
	}
	// The longest module path first, thus a nested module wins.
	sort.Slice(mods, func(i, j int) bool { return len(mods[i].path) > len(mods[j].path) })
	return mods, s.Err()
}

var urlVersion = regexp.MustCompile(`/blob/(?:[^/]+/)?(v[^/]+)/|/\+/(v[^:]+):`)

func versionOf(mods []module, pkg, url string) string {
	for _, m := range mods {
		if pkg == m.path || strings.HasPrefix(pkg, m.path+"/") {
			return m.version
		}
	}
	// Examples: .../blob/v0.3.1/LICENSE and .../+/v0.57.0:LICENSE
	if m := urlVersion.FindStringSubmatch(url); m != nil {
		if m[1] != "" {
			return m[1]
		}
		return m[2]
	}
	return ""
}

func readReport(file string, mods []module) ([]Dependency, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("read the report: %w", err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("parse the report %s: %w", file, err)
	}
	deps := make([]Dependency, 0, len(rows))
	for _, row := range rows {
		if len(row) < 3 {
			continue
		}
		deps = append(deps, Dependency{Package: row[0], Version: versionOf(mods, row[0], row[1]), License: row[2]})
	}
	return deps, nil
}
