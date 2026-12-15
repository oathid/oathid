package oathidcmd

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/oathid/oathid/module"
)

// modFolder returns a folder with a go.mod file for the module path.
func modFolder(t *testing.T, path string) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module "+path+" // a comment\n\ngo 1.27\n")
	return dir
}

func TestParseWith(t *testing.T) {
	dir, core, empty := modFolder(t, "example.com/acme"), modFolder(t, CorePath), t.TempDir()
	for _, tc := range []struct {
		in   string
		want with
	}{
		{"example.com/acme", with{path: "example.com/acme"}},
		{"example.com/acme@v1.2.0", with{path: "example.com/acme", version: "v1.2.0"}},
		{"example.com/acme/keys/hsm@latest", with{path: "example.com/acme/keys/hsm", version: "latest"}},
		{"example.com/acme=" + dir, with{path: "example.com/acme", dir: dir, modPath: "example.com/acme"}},
		{"example.com/acme/keys=" + dir, with{path: "example.com/acme/keys", dir: dir, modPath: "example.com/acme"}},
		{CorePath + "=" + core, with{path: CorePath, dir: core, modPath: CorePath}},
	} {
		got, err := parseWith(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("parseWith(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{
		"",
		"-toolexec=/bin/sh",         // a flag of the go command
		"example.com/acme@-x",       // a flag in the version
		"example.com/acme@",         // no version
		"example.com/a cme@v1.0.0",  // a space
		"example.com/acme\"@v1.0.0", // a quote in the generated source
		"example.com/acme@v1.0.0=" + dir,
		"example.com/acme=",
		"example.com/acme=" + filepath.Join(dir, "missing"),
		"example.com/acme=" + empty,   // no go.mod
		"example.com/other=" + dir,    // a different module
		"example.com/acmex=" + dir,    // the same
		CorePath + "=" + dir,          // not the core
		CorePath + "@v0.6.0",          // the version of the core is --oathid
		CorePath + "/ext/keys@v0.6.0", // the same
		CorePath + "/ext/keys=" + dir, // a package of the core in a folder
	} {
		if got, err := parseWith(in); err == nil {
			t.Errorf("parseWith(%q) = %+v, want an error", in, got)
		}
	}
}

func TestBuildPlan(t *testing.T) {
	dir, core, beta2 := modFolder(t, "example.com/beta"), modFolder(t, CorePath), modFolder(t, "example.com/beta")
	var stderr bytes.Buffer
	p, err := newBuildPlan(BuildInfo{Version: "0.6.0"}, []string{
		"--with", "example.com/acme@v1.2.0",
		"--with", "example.com/beta=" + dir,
		"--with", "example.com/beta/keys=" + dir,
		"--with", "example.com/gamma",
		"--output", "oathid-custom",
	}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if p.core != "v0.6.0" || p.coreDir != "" {
		t.Errorf("core: %q %q", p.core, p.coreDir)
	}
	if want, _ := filepath.Abs("oathid-custom"); p.output != want {
		t.Errorf("output: %q, want %q", p.output, want)
	}
	if got, want := p.getArgs(), []string{CorePath + "@v0.6.0", "example.com/acme@v1.2.0", "example.com/gamma"}; !slices.Equal(got, want) {
		t.Errorf("go get: %q, want %q", got, want)
	}
	src := string(p.mainSource())
	for _, s := range []string{
		"package main\n",
		"\t\"github.com/oathid/oathid/oathidcmd\"\n",
		"\t_ \"example.com/acme\"\n",
		"\t_ \"example.com/beta\"\n",
		"\t_ \"example.com/beta/keys\"\n",
		"\t_ \"example.com/gamma\"\n",
		"oathidcmd.Main(oathidcmd.BuildInfo{})",
	} {
		if !strings.Contains(src, s) {
			t.Errorf("main.go has no %q:\n%s", s, src)
		}
	}
	if got, want := p.replaceLines(), "replace example.com/beta => \""+dir+"\"\n"; got != want {
		t.Errorf("replace: %q, want %q", got, want)
	}

	// For a folder, the binary is the file oathid in the folder.
	for _, out := range []string{dir, dir + "/"} {
		p, err := newBuildPlan(BuildInfo{Version: "0.6.0"}, []string{"--output", out}, &stderr)
		if want := filepath.Join(filepath.Clean(out), "oathid"); err != nil || p.output != want {
			t.Errorf("--output %s: %q, %v; want %q", out, p.output, err, want)
		}
	}

	// A local folder of the core replaces the core, and the main package does not
	// import the core as a module.
	p, err = newBuildPlan(BuildInfo{Version: "dev"}, []string{"--with", CorePath + "=" + core}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if p.core != "" || p.coreDir != core || len(p.mods) != 0 {
		t.Errorf("local core: %+v", p)
	}
	if got := p.getArgs(); got != nil {
		t.Errorf("go get: %q", got)
	}

	// --oathid sets the version. A query other than a version number stays as it is.
	for in, want := range map[string]string{"0.7.1": "v0.7.1", "v0.7.1": "v0.7.1", "1.4": "v1.4", "1.5.0-rc.1": "v1.5.0-rc.1", "latest": "latest", "0314de4": "0314de4"} {
		p, err := newBuildPlan(BuildInfo{Version: "0.6.0"}, []string{"--oathid", in}, &stderr)
		if err != nil || p.core != want {
			t.Errorf("--oathid %s: %q, %v; want %q", in, p.core, err, want)
		}
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--oathid", "0.6.0", "--output", exe}, // the binary that runs
		{},                                     // a dev binary without --oathid
		{"--oathid", "dev"},                    // not a release
		{"--oathid", "-x"},                     // not a version
		{"--oathid", "0.6.0", "--with", CorePath + "=" + core},                                                 // two sources of the core
		{"--oathid", "0.6.0", "--with", "example.com/beta=" + dir, "--with", "example.com/beta/keys=" + beta2}, // one module in two folders
		{"--oathid", "0.6.0", "--with", "example.com/beta=" + dir, "--with", "example.com/beta/keys@v1.0.0"},   // a folder and a version
		{"--oathid", "0.6.0", "--output", filepath.Join(dir, "missing", "oathid")},                             // no folder
		{"--oathid", "0.6.0", "--output", filepath.Join(dir, "missing") + "/"},                                 // the same
		{"--oathid", "0.6.0", "example.com/acme"},                                                              // not a flag
		{"--oathid", "0.6.0", "--with", "example.com/acme", "--with", "example.com/acme@v1.0.0"},
		{"--oathid", "0.6.0", "--output", ""},
	} {
		if p, err := newBuildPlan(BuildInfo{Version: "dev"}, args, &stderr); err == nil {
			t.Errorf("%q: %+v, want an error", args, p)
		}
	}
}

// The message of a module that is not compatible names the module, the core API
// version that it needs and the core API versions of the core.
func TestIncompatibleMessage(t *testing.T) {
	core := t.TempDir()
	writeFile(t, filepath.Join(core, "module", "module.go"), "package module\n\nvar (\n\tCoreAPIv1_1 = 1\n\tCoreAPIv1_0 = 0\n)\n\nvar other = 2\n")
	writeFile(t, filepath.Join(core, "module", "x_test.go"), "package module\n\nvar CoreAPIv9_9 = 0\n")
	p := buildPlan{core: "v0.6.0", mods: []with{{path: "example.com/acme", version: "v1.0.0"}}}
	out := "# example.com/acme/keys\nkeys/keys.go:12:3: undefined: module.CoreAPIv1_2\n"
	got := incompatible(out, p, goModule{Version: "v0.6.0", Dir: core})
	for _, s := range []string{
		"the module example.com/acme is not compatible with OathID v0.6.0.",
		"The module must have the core API version 1.2. OathID v0.6.0 has the core API versions 1.0, 1.1.",
		"Use a release of OathID with the core API version 1.2, or a release of the module for the core API version 1.1.",
	} {
		if !strings.Contains(got, s) {
			t.Errorf("the message has no %q:\n%s", s, got)
		}
	}
	if got := incompatible("# example.com/acme\nacme.go:1:1: undefined: foo\n", p, goModule{Dir: core}); got != "" {
		t.Errorf("a different error: %q", got)
	}
}

// If a module must have a newer release of OathID than the release of the build, the
// message names the module and the two releases.
func TestNewerCoreMessage(t *testing.T) {
	p := buildPlan{core: "v1.4.0"}
	for _, out := range []string{
		"go: example.com/acme@v1.2.0 requires github.com/oathid/oathid@v1.5.0, not github.com/oathid/oathid@v1.4.0\n",
		"go: version constraints conflict:\n\texample.com/acme@v1.2.0 requires github.com/oathid/oathid@v1.5.0, but v1.4.0 is requested\n",
	} {
		got := newerCore(out, p)
		want := "the module example.com/acme@v1.2.0 must have OathID v1.5.0 or newer, and the build has OathID v1.4.0.\n" +
			"  Give --oathid=v1.5.0, or give a release of the module for OathID v1.4.0."
		if got != want {
			t.Errorf("newerCore(%q):\ngot  %q\nwant %q", out, got, want)
		}
	}
	if got := newerCore("go: example.com/acme@v1.2.0 requires example.com/beta@v2.0.0, not example.com/beta@v1.0.0\n", p); got != "" {
		t.Errorf("a different module: %q", got)
	}
}

// go.sum of the build has the go.sum of the core and of each module in a local
// folder. Thus the go command does not get their checksums from the checksum
// database. A go.sum without a newline at the end does not join two lines.
func TestSeedSum(t *testing.T) {
	core, acme, beta, build := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(core, "go.sum"), "example.com/x v1.0.0 h1:x=")
	writeFile(t, filepath.Join(acme, "go.sum"), "example.com/y v1.0.0 h1:y=\n")
	p := buildPlan{coreDir: core, mods: []with{{path: "example.com/acme", dir: acme}, {path: "example.com/beta", dir: beta}}}
	core2, err := (builder{dir: build}).seedSum(&p)
	if err != nil {
		t.Fatal(err)
	}
	if core2 != (goModule{Dir: core, GoMod: filepath.Join(core, "go.mod")}) {
		t.Errorf("core: %+v", core2)
	}
	got, err := os.ReadFile(filepath.Join(build, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "example.com/x v1.0.0 h1:x=\nexample.com/y v1.0.0 h1:y=\n"; string(got) != want {
		t.Errorf("go.sum: %q, want %q", got, want)
	}
}

// A flag error has one message: the caller writes it. -h writes the usage.
func TestBuildFlagErrors(t *testing.T) {
	var stderr bytes.Buffer
	if _, err := newBuildPlan(BuildInfo{Version: "0.6.0"}, []string{"--with", "-x"}, &stderr); err == nil || stderr.Len() != 0 {
		t.Errorf("error %v, stderr %q", err, stderr.String())
	}
	if err := runBuild(BuildInfo{Version: "0.6.0"}, []string{"-h"}, &stderr, &stderr); err != nil || !strings.Contains(stderr.String(), "-with") {
		t.Errorf("-h: error %v, stderr %q", err, stderr.String())
	}
}

// If "go build -mod=mod" changes the release of the core, the build stops. The
// message names the module in the local folder that needs the newer release.
func TestCheckCore(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command")
	}
	build, acme := t.TempDir(), modFolder(t, "example.com/acme")
	writeFile(t, filepath.Join(build, "go.mod"), "module oathid\n\ngo 1.27\n\nrequire "+CorePath+" v1.5.0\n")
	writeFile(t, filepath.Join(acme, "go.mod"), "module example.com/acme\n\ngo 1.27\n\nrequire "+CorePath+" v1.5.0\n")
	b := builder{goBin: goBin, dir: build, env: append(os.Environ(), "GOWORK=off"), stderr: io.Discard}
	mods := []with{{path: "example.com/acme", dir: acme, modPath: "example.com/acme"}}
	err = b.checkCore(buildPlan{core: "v1.4.0", mods: mods})
	want := "the module example.com/acme in " + acme + " must have OathID v1.5.0 or newer, and the build has OathID v1.4.0."
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("got %v, want %q", err, want)
	}
	for _, p := range []buildPlan{{core: "v1.5.0", mods: mods}, {coreDir: acme, mods: mods}} {
		if err := b.checkCore(p); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
}

func writeFile(t *testing.T, name, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// acmeSource is a module of a different Go module. It implements keys.Driver/v1,
// has the module ID "ID" and must have the core API version VERSION.
const acmeSource = `package acme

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
		ID:      "ID",
		CoreAPI: module.VERSION,
		New:     func(module.Context) (keys.Driver, error) { return driver{}, nil },
	})
}
`

// acme returns the source of the module.
func acme(id, version string) string {
	return strings.NewReplacer(`"ID"`, strconv.Quote(id), "VERSION", version).Replace(acmeSource)
}

// customBuild runs "oathid build" with the core of this repository and the module in
// src. The build writes the file binary. The build has no access to the
// internet: no module proxy, no checksum database (a proxy that refuses each
// connection), no download of a toolchain. The modules come from the local Go
// module cache.
func customBuild(t *testing.T, src, goflags, binary string) (stdout string, err error) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must have the go command")
		}
		t.Skip("no go command")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	modDir := t.TempDir()
	writeFile(t, filepath.Join(modDir, "go.mod"), "module example.com/acme\n\ngo "+goVersion(t, root)+"\n\nrequire github.com/oathid/oathid v0.0.0\n")
	writeFile(t, filepath.Join(modDir, "acme.go"), src)
	for k, v := range map[string]string{
		"GOPROXY":     "off",
		"GOFLAGS":     goflags,
		"GOWORK":      "off",
		"GOTOOLCHAIN": "local",
		"HTTPS_PROXY": "http://127.0.0.1:9",
		"HTTP_PROXY":  "http://127.0.0.1:9",
		"NO_PROXY":    "",
	} {
		t.Setenv(k, v)
	}
	var out, errOut bytes.Buffer
	err = run(BuildInfo{Version: "dev"}, []string{
		"build",
		"--with", CorePath + "=" + root,
		"--with", "example.com/acme=" + modDir,
		"--output", binary,
	}, &out, &errOut)
	t.Logf("stderr of the build:\n%s", errOut.String())
	return out.String(), err
}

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

// coreAPIName returns the name of the variable of a core API version, for example
// CoreAPIv1_0.
func coreAPIName(major, minor int) string { return fmt.Sprintf("CoreAPIv%d_%d", major, minor) }

// A build with a test module makes a binary, without access to the internet, and
// "oathid version" of the binary lists the module. The build operates with the
// default GOFLAGS and with -mod=mod.
func TestBuildMakesBinaryWithModule(t *testing.T) {
	for _, goflags := range []string{"", "-mod=mod"} {
		t.Run("GOFLAGS="+goflags, func(t *testing.T) { testBuildMakesBinary(t, goflags) })
	}
}

func testBuildMakesBinary(t *testing.T, goflags string) {
	v := module.CoreAPI()
	binary := filepath.Join(t.TempDir(), "oathid")
	stdout, err := customBuild(t, acme("keys.acme", coreAPIName(v.Major(), v.Minor())), goflags, binary)
	if err != nil {
		t.Fatalf("the build failed: %v", err)
	}
	acme := regexp.MustCompile(`(?m)^  keys\.acme +keys\.Driver/v1 +` + regexp.QuoteMeta(v.String()) + `$`)
	// The build shows the modules of the new binary.
	if !acme.MatchString(stdout) {
		t.Errorf("the output of the build does not list keys.acme:\n%s", stdout)
	}
	out, err := exec.Command(binary, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("oathid version: %v\n%s", err, out)
	}
	for _, re := range []*regexp.Regexp{acme, regexp.MustCompile(`(?m)^  keys\.local +keys\.Driver/v1 +1\.2$`)} {
		if !re.Match(out) {
			t.Errorf("oathid version does not match %s:\n%s", re, out)
		}
	}
}

// A build with a module that must have a newer core API version stops, and the
// message names the module, the version of the module and the versions of the core.
// The build does not replace the output file.
func TestBuildWithIncompatibleModuleStops(t *testing.T) {
	v := module.CoreAPI()
	binary := filepath.Join(t.TempDir(), "oathid")
	writeFile(t, binary, "the previous binary")
	_, err := customBuild(t, acme("keys.acme", coreAPIName(v.Major(), v.Minor()+1)), "-mod=mod", binary)
	if err == nil {
		t.Fatal("the build did not stop")
	}
	for _, s := range []string{
		"the module example.com/acme is not compatible with OathID in ",
		fmt.Sprintf("The module must have the core API version %d.%d.", v.Major(), v.Minor()+1),
		"has the core API versions ",
		fmt.Sprintf("or a release of the module for the core API version %s.", v),
	} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("the message has no %q:\n%v", s, err)
		}
	}
	if data, err := os.ReadFile(binary); err != nil || string(data) != "the previous binary" {
		t.Errorf("the build changed the output file: %q, %v", data, err)
	}
}

// If the new binary does not start, the build stops and does not replace the output
// file. Here the module has the ID of the built-in key driver.
func TestBuildWithBinaryThatDoesNotStart(t *testing.T) {
	v := module.CoreAPI()
	binary := filepath.Join(t.TempDir(), "oathid")
	writeFile(t, binary, "the previous binary")
	_, err := customBuild(t, acme("keys.local", coreAPIName(v.Major(), v.Minor())), "", binary)
	if err == nil || !strings.Contains(err.Error(), "the new binary did not start, and the command did not write it") {
		t.Fatalf("the build did not stop: %v", err)
	}
	if data, err := os.ReadFile(binary); err != nil || string(data) != "the previous binary" {
		t.Errorf("the build changed the output file: %q, %v", data, err)
	}
}
