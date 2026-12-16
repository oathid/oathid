package module_test

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// moduleSource is a module of a different Go module. It implements keys.Driver/v1
// and needs the core API version VERSION.
const moduleSource = `package acme

import (
	"context"
	"crypto"
	"errors"

	"github.com/oathid/oathid/ext/keys"
	"github.com/oathid/oathid/module"
)

type driver struct{}

func (driver) Generate(context.Context, keys.Key) (keys.Generated, error) {
	return keys.Generated{}, errors.New("not used")
}

func (driver) Signer(context.Context, keys.Key, []byte) (crypto.Signer, error) {
	return nil, errors.New("not used")
}

func init() {
	module.Register(module.KeyDriverV1, module.Info[keys.Driver]{
		ID:      "keys.acme",
		CoreAPI: module.VERSION,
		New:     func(module.Context) (keys.Driver, error) { return driver{}, nil },
	})
}
`

// goVersion returns the go line of the go.mod file of the core.
func goVersion(t *testing.T, root string) string {
	t.Helper()
	f, err := os.Open(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "go "); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatal("go.mod has no go line")
	return ""
}

// buildModule writes a Go module that imports the core from this repository, and
// runs "go build" for it. It returns the output and the error of the build.
func buildModule(t *testing.T, version string) (string, error) {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must have the go command")
		}
		t.Skip("no go command")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	goMod := "module example.com/acme\n\ngo " + goVersion(t, root) + "\n\n" +
		"require github.com/oathid/oathid v0.0.0\n\n" +
		"replace github.com/oathid/oathid => " + root + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(moduleSource, "VERSION", version)
	if err := os.WriteFile(filepath.Join(dir, "acme.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(goBin, "build", "./...")
	cmd.Dir = dir
	// The build uses only the local files: no proxy, no workspace, no download of a
	// toolchain.
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOFLAGS=")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// A module of a different Go module builds with each core API version of the core.
func TestModuleWithCoreAPIOfTheCoreBuilds(t *testing.T) {
	for _, v := range []string{"CoreAPIv1_0", "CoreAPIv1_1", "CoreAPIv1_2", "CoreAPIv1_3", "CoreAPIv1_4"} {
		if out, err := buildModule(t, v); err != nil {
			t.Fatalf("%s: the build failed: %v\n%s", v, err, out)
		}
	}
}

// If a module needs a core API version that the core does not have, the Go compiler
// stops the build, and the message names the version.
func TestModuleWithNewerCoreAPIStopsTheBuild(t *testing.T) {
	out, err := buildModule(t, "CoreAPIv1_5")
	if err == nil {
		t.Fatalf("the build did not stop:\n%s", out)
	}
	if !strings.Contains(out, "undefined: module.CoreAPIv1_5") {
		t.Fatalf("the message does not name the core API version:\n%s", out)
	}
}
