package oathidcmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// "oathid build" makes a custom binary with more modules, as xcaddy does for Caddy
// (record 0011). It writes a temporary Go module. The package main of that Go module
// imports this package and the package of each module. Then it runs the go command.
// The Go toolchain must be on the computer.

// with is one value of --with.
type with struct {
	// path is the package path of the module. For a local folder, it is the module
	// path of the folder.
	path string
	// version is the version query for "go get", for example v1.2.0. It is empty
	// for a local folder, or if the build uses the newest version.
	version string
	// dir is the absolute path of the local folder, or empty.
	dir string
	// modPath is the module path in the go.mod file of the local folder. path is
	// modPath or a package in it.
	modPath string
}

// The characters of a package path and of a version that the build accepts. The
// first character is not "-": the go command must not read a value as a flag.
var (
	pathRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~+-]*(/[A-Za-z0-9._~+-]+)*$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+/-]*$`)
	// numericRe matches a version without the "v", for example 1.4.0 or 1.4.
	numericRe = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?([-+][0-9A-Za-z.+-]*)?$`)
)

// parseWith reads a value of --with: <path>, <path>@<version> or <path>=<folder>.
func parseWith(s string) (with, error) {
	spec, dir, hasDir := strings.Cut(s, "=")
	path, version, hasVersion := strings.Cut(spec, "@")
	if !pathRe.MatchString(path) {
		return with{}, fmt.Errorf("--with %q: %q is not a Go package path", s, path)
	}
	if hasVersion && !versionRe.MatchString(version) {
		return with{}, fmt.Errorf("--with %q: %q is not a version", s, version)
	}
	if path == CorePath && !hasDir {
		return with{}, fmt.Errorf("--with %q: use --oathid to set the OathID version", s)
	}
	if strings.HasPrefix(path, CorePath+"/") && (hasVersion || hasDir) {
		return with{}, fmt.Errorf("--with %q: a package of OathID has the version of OathID: use --oathid, or %s=<folder>", s, CorePath)
	}
	w := with{path: path, version: version}
	if hasDir {
		if hasVersion {
			return with{}, fmt.Errorf("--with %q: give a version or a local folder, not the two", s)
		}
		if dir == "" {
			return with{}, fmt.Errorf("--with %q: the local folder is empty", s)
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			return with{}, fmt.Errorf("--with %q: %w", s, err)
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			return with{}, fmt.Errorf("--with %q: %s is not a folder", s, abs)
		}
		mp, err := modulePath(abs)
		if err != nil {
			return with{}, fmt.Errorf("--with %q: %w", s, err)
		}
		if path != mp && !strings.HasPrefix(path, mp+"/") {
			return with{}, fmt.Errorf("--with %q: the folder has the module %s: give that module path or a package in it", s, mp)
		}
		w.dir, w.modPath = abs, mp
	}
	return w, nil
}

// modulePath returns the module path of the go.mod file in dir.
func modulePath(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "module" {
			if p, err := strconv.Unquote(f[1]); err == nil {
				return p, nil
			}
			return f[1], nil
		}
	}
	return "", fmt.Errorf("%s has no module line", filepath.Join(dir, "go.mod"))
}

// withList is the flag --with. It can occur more than one time.
type withList []with

func (l *withList) String() string { return "" }

func (l *withList) Set(s string) error {
	w, err := parseWith(s)
	if err != nil {
		return err
	}
	for _, o := range *l {
		if o.path == w.path {
			return fmt.Errorf("--with %q: %s occurs two times", s, w.path)
		}
	}
	*l = append(*l, w)
	return nil
}

// buildPlan is the input of a build.
type buildPlan struct {
	// core is the version query of the core. It is empty if a --with value
	// replaces the core with a local folder.
	core string
	// coreDir is the local folder of the core, or empty.
	coreDir string
	// coreFromBinary tells that core is the version of this binary, not the value
	// of --oathid.
	coreFromBinary bool
	// mods are the modules, without the core.
	mods []with
	// output is the absolute path of the binary.
	output string
}

// newBuildPlan reads the flags of "oathid build".
func newBuildPlan(b BuildInfo, args []string, stderr io.Writer) (buildPlan, error) {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	// The caller writes the error. Only -h writes the usage.
	fs.SetOutput(io.Discard)
	var mods withList
	fs.Var(&mods, "with", "a module: `PATH[@VERSION]` or PATH=FOLDER (more than one is permitted)")
	core := fs.String("oathid", "", "the OathID `VERSION` of the build (default: the version of this binary)")
	output := fs.String("output", "oathid", "the `FILE` of the binary")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(stderr)
			fs.Usage()
		}
		return buildPlan{}, err
	}
	if fs.NArg() > 0 {
		return buildPlan{}, fmt.Errorf("unknown argument %q: use --with", fs.Arg(0))
	}
	var p buildPlan
	dirs := map[string]string{}
	for _, w := range mods {
		if w.dir != "" {
			if d, ok := dirs[w.modPath]; ok && d != w.dir {
				return buildPlan{}, fmt.Errorf("--with: the module %s is in two folders: %s and %s", w.modPath, d, w.dir)
			}
			dirs[w.modPath] = w.dir
		}
	}
	for _, w := range mods {
		if w.dir != "" || w.version == "" {
			continue
		}
		for mp, d := range dirs {
			if w.path == mp || strings.HasPrefix(w.path, mp+"/") {
				return buildPlan{}, fmt.Errorf("--with %s@%s: the module %s is in the folder %s: give the package without a version", w.path, w.version, mp, d)
			}
		}
	}
	for _, w := range mods {
		if w.path == CorePath {
			p.coreDir = w.dir
			continue
		}
		p.mods = append(p.mods, w)
	}
	if p.coreDir != "" {
		if *core != "" {
			return buildPlan{}, errors.New("give --oathid or a local folder of OathID in --with, not the two")
		}
	} else {
		p.core = *core
		if p.core == "" {
			p.core, p.coreFromBinary = b.Version, true
		}
		if p.coreFromBinary && (p.core == "" || p.core == "dev") {
			return buildPlan{}, errors.New("this binary has no release version: give the OathID version with --oathid, for example --oathid=1.4.0")
		}
		if p.core == "dev" || !versionRe.MatchString(p.core) {
			return buildPlan{}, fmt.Errorf("--oathid %q is not a version", p.core)
		}
		// A release has no "v" in the output of "oathid version". A Go module
		// version starts with "v".
		if numericRe.MatchString(p.core) {
			p.core = "v" + p.core
		}
	}
	if *output == "" {
		return buildPlan{}, errors.New("--output is empty")
	}
	out, err := filepath.Abs(*output)
	if err != nil {
		return buildPlan{}, err
	}
	// For a folder, the binary is the file "oathid" in the folder.
	if fi, err := os.Stat(out); (err == nil && fi.IsDir()) || strings.HasSuffix(*output, "/") || strings.HasSuffix(*output, string(filepath.Separator)) {
		out = filepath.Join(out, "oathid")
	}
	if fi, err := os.Stat(filepath.Dir(out)); err != nil || !fi.IsDir() {
		return buildPlan{}, fmt.Errorf("--output %s: the folder %s does not exist", *output, filepath.Dir(out))
	}
	if isExecutable(out) {
		return buildPlan{}, fmt.Errorf("--output %s is the file of this binary: give a different file", *output)
	}
	p.output = out
	return p, nil
}

// isExecutable tells if the file is the binary of this process.
func isExecutable(file string) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	a, err := os.Stat(exe)
	if err != nil {
		return false
	}
	b, err := os.Stat(file)
	return err == nil && os.SameFile(a, b)
}

// coreName names the core of the build for the operator.
func (p buildPlan) coreName() string {
	if p.coreDir != "" {
		return "OathID in " + p.coreDir
	}
	return "OathID " + p.core
}

// String describes the build for the operator.
func (p buildPlan) String() string {
	var b strings.Builder
	b.WriteString(p.coreName())
	for i, m := range p.mods {
		if i == 0 {
			b.WriteString(" with ")
		} else {
			b.WriteString(", ")
		}
		switch {
		case m.dir != "":
			b.WriteString(m.path + " in " + m.dir)
		case m.version != "":
			b.WriteString(m.path + "@" + m.version)
		default:
			b.WriteString(m.path)
		}
	}
	return b.String()
}

// mainSource returns the main package of the custom binary.
func (p buildPlan) mainSource() []byte {
	var b bytes.Buffer
	b.WriteString("// Code generated by \"oathid build\". DO NOT EDIT.\n\npackage main\n\nimport (\n")
	fmt.Fprintf(&b, "\t%s\n", strconv.Quote(CorePath+"/oathidcmd"))
	if len(p.mods) > 0 {
		b.WriteString("\n")
	}
	for _, m := range p.mods {
		fmt.Fprintf(&b, "\t_ %s\n", strconv.Quote(m.path))
	}
	b.WriteString(")\n\nfunc main() { oathidcmd.Main(oathidcmd.BuildInfo{}) }\n")
	return b.Bytes()
}

// replaceLines returns the replace directives of the local folders for go.mod.
func (p buildPlan) replaceLines() string {
	var b strings.Builder
	if p.coreDir != "" {
		fmt.Fprintf(&b, "replace %s => %s\n", CorePath, strconv.Quote(p.coreDir))
	}
	done := map[string]bool{}
	for _, m := range p.mods {
		if m.dir != "" && !done[m.modPath] {
			done[m.modPath] = true
			fmt.Fprintf(&b, "replace %s => %s\n", m.modPath, strconv.Quote(m.dir))
		}
	}
	return b.String()
}

// getArgs returns the arguments of "go get": the core with its version and each
// module that is not in a local folder. A module without a version gets its newest
// version. The core is in the same command: thus "go get" does not change the version
// of the core. If a module must have a newer release of the core, "go get" stops. If
// all modules are in local folders, getArgs returns nil: the build does not run "go
// get". The build then examines the version of the core after "go build"
// (checkCore).
func (p buildPlan) getArgs() []string {
	var args []string
	for _, m := range p.mods {
		switch {
		case m.dir != "":
		case m.version != "":
			args = append(args, m.path+"@"+m.version)
		default:
			args = append(args, m.path)
		}
	}
	if len(args) == 0 {
		return nil
	}
	if p.core != "" {
		args = append([]string{CorePath + "@" + p.core}, args...)
	}
	return args
}

// builder runs the go command in the folder of the temporary Go module.
type builder struct {
	goBin  string
	dir    string
	env    []string
	stderr io.Writer
}

// run runs the go command and returns its output. If the go command fails and
// explain gives no message for the output, run writes the output to stderr and
// returns the error of the go command. Else it returns the message of explain.
func (b builder) run(explain func(out string) string, args ...string) error {
	var out bytes.Buffer
	cmd := exec.Command(b.goBin, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = b.dir, b.env, &out, &out
	if err := cmd.Run(); err != nil {
		if explain != nil {
			if msg := explain(out.String()); msg != "" {
				return errors.New(msg)
			}
		}
		b.stderr.Write(out.Bytes())
		return fmt.Errorf("go %s: %w", args[0], err)
	}
	return nil
}

// output runs the go command and returns its standard output. If the go command
// fails, output writes the standard error to stderr.
func (b builder) output(args ...string) ([]byte, error) {
	var errOut bytes.Buffer
	cmd := exec.Command(b.goBin, args...)
	cmd.Dir, cmd.Env, cmd.Stderr = b.dir, b.env, &errOut
	out, err := cmd.Output()
	if err != nil {
		b.stderr.Write(errOut.Bytes())
		return out, fmt.Errorf("go %s: %w", args[0], err)
	}
	return out, nil
}

// runBuild is the command "oathid build".
func runBuild(bi BuildInfo, args []string, stdout, stderr io.Writer) error {
	p, err := newBuildPlan(bi, args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		return errors.New("build: the go command is not on the PATH: install the Go toolchain to make a custom binary")
	}
	dir, err := os.MkdirTemp("", "oathid-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	env := append(os.Environ(), "GOWORK=off")
	// The release binaries are static. If a module uses cgo, the operator sets
	// CGO_ENABLED=1.
	if _, ok := os.LookupEnv("CGO_ENABLED"); !ok {
		env = append(env, "CGO_ENABLED=0")
	}
	b := builder{goBin: goBin, dir: dir, env: env, stderr: stderr}
	t, err := b.target()
	if err != nil {
		return fmt.Errorf("build: %w", err)
	}
	fmt.Fprintf(stderr, "oathid build: %s\n", p)
	// The command writes the output file only after a successful build and start.
	// Thus a failed build does not replace a binary that operates.
	bin := filepath.Join(dir, "oathid")
	if t.goos == "windows" {
		bin += ".exe"
		if filepath.Ext(p.output) == "" {
			p.output += ".exe"
			if isExecutable(p.output) {
				return fmt.Errorf("--output %s is the file of this binary: give a different file", p.output)
			}
		}
	}
	if err := build(b, p, bin); err != nil {
		return fmt.Errorf("build: %w", err)
	}
	if err := showModules(t, bin, stdout, stderr); err != nil {
		return fmt.Errorf("build: %w", err)
	}
	if err := install(bin, p.output); err != nil {
		return fmt.Errorf("build: %w", err)
	}
	fmt.Fprintf(stderr, "oathid build: wrote %s\n", p.output)
	return nil
}

// install copies the binary to dst. It writes a temporary file in the folder of dst
// and renames it. Thus dst is never a part of a file.
func install(src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	_, err = io.Copy(tmp, in)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

// build writes the temporary Go module and makes the binary bin.
//
// The go.mod file of the temporary Go module has the requirements of the go.mod file
// of the core, and go.sum has the checksums of the core (seedSum). Thus the go
// command finds all packages of the core in the requirements, and does not load the
// full module graph. The build then needs only the modules of a build of the core.
// "go get" loads the full module graph: the build runs it only for a module that is
// not in a local folder.
func build(b builder, p buildPlan, bin string) error {
	if err := os.WriteFile(filepath.Join(b.dir, "main.go"), p.mainSource(), 0o600); err != nil {
		return err
	}
	if err := b.run(nil, "mod", "init", "oathid"); err != nil {
		return err
	}
	core, err := b.seedSum(&p)
	if err != nil {
		return err
	}
	if err := b.require(p, core); err != nil {
		return err
	}
	if r := p.replaceLines(); r != "" {
		f, err := os.OpenFile(filepath.Join(b.dir, "go.mod"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, err = f.WriteString("\n" + r)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	if args := p.getArgs(); len(args) > 0 {
		explain := func(out string) string { return newerCore(out, p) }
		if err := b.run(explain, append([]string{"get"}, args...)...); err != nil {
			return err
		}
	}
	// With -mod=mod, the go command adds a requirement that go.mod does not have, for
	// example a dependency of a module in a local folder.
	explain := func(out string) string {
		if msg := incompatible(out, p, core); msg != "" {
			return msg
		}
		if strings.Contains(out, "package "+CorePath+"/oathidcmd") {
			return p.coreName() + " does not have the package oathidcmd: use a newer release of OathID"
		}
		return ""
	}
	if err := b.run(explain, "build", "-mod=mod", "-trimpath", "-ldflags=-s -w", "-o", bin, "."); err != nil {
		return err
	}
	return b.checkCore(p)
}

// goModFile is the part of the output of "go mod edit -json" that the build reads.
type goModFile struct {
	Require []struct{ Path, Version string }
}

// readGoMod reads a go.mod file with "go mod edit -json".
func (b builder) readGoMod(file string) (goModFile, error) {
	out, err := b.output("mod", "edit", "-json", file)
	if err != nil {
		return goModFile{}, err
	}
	var gm goModFile
	if err := json.Unmarshal(out, &gm); err != nil {
		return goModFile{}, fmt.Errorf("go mod edit: %w", err)
	}
	return gm, nil
}

// coreRequirement returns the version of the core in the requirements, or "".
func (gm goModFile) coreRequirement() string {
	for _, r := range gm.Require {
		if r.Path == CorePath {
			return r.Version
		}
	}
	return ""
}

// checkCore makes sure that the build has the release of the core that the operator
// gives. A dependency of a module in a local folder can need a newer release. Then
// "go build -mod=mod" changes the version of the core in go.mod.
func (b builder) checkCore(p buildPlan) error {
	if p.core == "" {
		return nil
	}
	gm, err := b.readGoMod(filepath.Join(b.dir, "go.mod"))
	if err != nil {
		return err
	}
	got := gm.coreRequirement()
	if got == p.core {
		return nil
	}
	name := "a module"
	for _, m := range p.mods {
		if m.dir == "" {
			continue
		}
		if mg, err := b.readGoMod(filepath.Join(m.dir, "go.mod")); err == nil && mg.coreRequirement() == got {
			name = "the module " + m.modPath + " in " + m.dir
			break
		}
	}
	return fmt.Errorf("%s must have OathID %s or newer, and the build has OathID %s.\n"+
		"  Give --oathid=%s, or give a release of the module for OathID %s.", name, got, p.core, got, p.core)
}

// goModule is the core module of the build.
type goModule struct {
	// Version is the version of the core, or empty for a local folder.
	Version string
	// Dir is the folder of the core.
	Dir string
	// GoMod is the go.mod file of the core.
	GoMod string
}

// require adds the requirements to go.mod: the core, the requirements of the go.mod
// file of the core, and each module in a local folder.
func (b builder) require(p buildPlan, core goModule) error {
	gm, err := b.readGoMod(core.GoMod)
	if err != nil {
		return err
	}
	version := core.Version
	if version == "" {
		// A replacement without a version applies to each version.
		version = "v0.0.0"
	}
	args := []string{"mod", "edit", "-require=" + CorePath + "@" + version}
	have := map[string]bool{CorePath: true}
	for _, r := range gm.Require {
		if !have[r.Path] {
			have[r.Path] = true
			args = append(args, "-require="+r.Path+"@"+r.Version)
		}
	}
	for _, m := range p.mods {
		if m.dir != "" && !have[m.modPath] {
			have[m.modPath] = true
			args = append(args, "-require="+m.modPath+"@v0.0.0")
		}
	}
	return b.run(nil, args...)
}

// seedSum writes go.sum of the temporary Go module from the go.sum of the core, the
// checksums of the core and the go.sum of each module in a local folder. Thus the go
// command verifies these dependencies with the checksums of the release and of the
// modules, and does not get data from the checksum database. The build can then
// operate without access to the internet. For a version query of the core, seedSum
// sets p.core to the version that the query selects. seedSum returns the core module.
func (b builder) seedSum(p *buildPlan) (goModule, error) {
	var sum bytes.Buffer
	add := func(data []byte) {
		sum.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			sum.WriteByte('\n')
		}
	}
	var core goModule
	if p.coreDir != "" {
		data, err := os.ReadFile(filepath.Join(p.coreDir, "go.sum"))
		if err != nil {
			return goModule{}, err
		}
		add(data)
		core = goModule{Dir: p.coreDir, GoMod: filepath.Join(p.coreDir, "go.mod")}
	} else {
		out, runErr := b.output("mod", "download", "-json", CorePath+"@"+p.core)
		// On an error, the JSON object has the message in Error.
		var m struct{ Version, Dir, GoMod, Sum, GoModSum, Error string }
		if err := json.Unmarshal(out, &m); err != nil || m.Error != "" || runErr != nil {
			switch {
			case m.Error != "":
				err = fmt.Errorf("go mod download: %s", m.Error)
			case runErr != nil:
				err = runErr
			default:
				err = fmt.Errorf("go mod download: %w", err)
			}
			if p.coreFromBinary {
				err = fmt.Errorf("%w: the version %s of this binary is possibly not an OathID release: give the release with --oathid", err, p.core)
			}
			return goModule{}, err
		}
		data, err := os.ReadFile(filepath.Join(m.Dir, "go.sum"))
		if err != nil {
			return goModule{}, err
		}
		add(data)
		add(fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", CorePath, m.Version, m.Sum, CorePath, m.Version, m.GoModSum))
		p.core = m.Version
		core = goModule{Version: m.Version, Dir: m.Dir, GoMod: m.GoMod}
	}
	for _, w := range p.mods {
		if w.dir == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(w.dir, "go.sum"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return goModule{}, err
		}
		add(data)
	}
	return core, os.WriteFile(filepath.Join(b.dir, "go.sum"), sum.Bytes(), 0o600)
}

// newerCoreRe finds the error of "go get" if a module must have a newer release of
// the core than the release of the build. The go command gives one of these forms:
//
//	example.com/acme@v1.2.0 requires github.com/oathid/oathid@v1.5.0, not github.com/oathid/oathid@v1.4.0
//	example.com/acme@v1.2.0 requires github.com/oathid/oathid@v1.5.0, but v1.4.0 is requested
var newerCoreRe = regexp.MustCompile(`(\S+) (?:indirectly )?requires ` + regexp.QuoteMeta(CorePath) + `@(\S+), (?:not ` +
	regexp.QuoteMeta(CorePath) + `@(\S+)|but (\S+) is requested)`)

// newerCore reads the output of "go get". If a module must have a newer release of
// the core, it returns a message that names the module and the two releases. Else it
// returns an empty string. The build does not change the release of the core: the
// binary has the release that the operator gives.
func newerCore(out string, p buildPlan) string {
	m := newerCoreRe.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	have := m[3] + m[4]
	return fmt.Sprintf("the module %s must have OathID %s or newer, and the build has OathID %s.\n"+
		"  Give --oathid=%s, or give a release of the module for OathID %s.", m[1], m[2], have, m[2], have)
}

// undefinedAPIRe finds the compiler error of a module that must have a core API
// version that the core does not have: "undefined: module.CoreAPIv1_1".
var undefinedAPIRe = regexp.MustCompile(`undefined: (?:[A-Za-z_][A-Za-z0-9_]*\.)?CoreAPIv(\d+)_(\d+)\b`)

// incompatible reads the output of "go build". If a module must have a core API
// version that the core does not have, it returns a message. The message names the
// module, the version that the module must have and the versions of the core. Else
// it returns an empty string.
func incompatible(out string, p buildPlan, core goModule) string {
	type need struct{ name, version string }
	var needs []need
	seen := map[need]bool{}
	pkg := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if s, ok := strings.CutPrefix(line, "# "); ok {
			pkg = strings.TrimSpace(s)
			continue
		}
		m := undefinedAPIRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n := need{name: "the package " + pkg, version: m[1] + "." + m[2]}
		if w, ok := p.owner(pkg); ok {
			n.name = "the module " + w.path
		}
		if !seen[n] {
			seen[n] = true
			needs = append(needs, n)
		}
	}
	if len(needs) == 0 {
		return ""
	}
	coreName := "OathID " + core.Version
	if p.coreDir != "" {
		coreName = p.coreName()
	}
	vs, _ := coreAPIVersions(core.Dir)
	var b strings.Builder
	for i, n := range needs {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "%s is not compatible with %s.\n", n.name, coreName)
		if len(vs) > 0 {
			fmt.Fprintf(&b, "  The module must have the core API version %s. %s has the core API versions %s.\n", n.version, coreName, strings.Join(vs, ", "))
			fmt.Fprintf(&b, "  Use a release of OathID with the core API version %s, or a release of the module for the core API version %s.", n.version, vs[len(vs)-1])
		} else {
			fmt.Fprintf(&b, "  The module must have the core API version %s. %s does not have it.\n", n.version, coreName)
			fmt.Fprintf(&b, "  Use a release of OathID with the core API version %s, or an older release of the module.", n.version)
		}
	}
	return b.String()
}

// owner returns the --with value of the package: the longest path that is the
// package or a parent of it.
func (p buildPlan) owner(pkg string) (with, bool) {
	var best with
	found := false
	for _, m := range p.mods {
		if (pkg == m.path || strings.HasPrefix(pkg, m.path+"/")) && len(m.path) > len(best.path) {
			best, found = m, true
		}
	}
	return best, found
}

// coreAPIRe matches the name of a core API version variable.
var coreAPIRe = regexp.MustCompile(`^CoreAPIv(\d+)_(\d+)$`)

// coreAPIVersions reads the core API versions of the core in dir: the variables
// CoreAPIv<major>_<minor> of the package module.
func coreAPIVersions(dir string) ([]string, error) {
	if dir == "" {
		return nil, errors.New("no folder")
	}
	files, err := filepath.Glob(filepath.Join(dir, "module", "*.go"))
	if err != nil {
		return nil, err
	}
	type ver struct{ major, minor int }
	var vs []ver
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range af.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, s := range gd.Specs {
				for _, n := range s.(*ast.ValueSpec).Names {
					if m := coreAPIRe.FindStringSubmatch(n.Name); m != nil {
						major, _ := strconv.Atoi(m[1])
						minor, _ := strconv.Atoi(m[2])
						vs = append(vs, ver{major, minor})
					}
				}
			}
		}
	}
	sort.Slice(vs, func(i, j int) bool {
		if vs[i].major != vs[j].major {
			return vs[i].major < vs[j].major
		}
		return vs[i].minor < vs[j].minor
	})
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = fmt.Sprintf("%d.%d", v.major, v.minor)
	}
	return out, nil
}

// target is the system of the binary and the system of this computer.
type target struct{ goos, goarch, hostOS, hostArch string }

// target returns the system of the binary and of this computer from "go env".
func (b builder) target() (target, error) {
	out, err := b.output("env", "GOOS", "GOARCH", "GOHOSTOS", "GOHOSTARCH")
	if err != nil {
		return target{}, err
	}
	f := strings.Fields(string(out))
	if len(f) != 4 {
		return target{}, fmt.Errorf("go env: unknown output %q", out)
	}
	return target{f[0], f[1], f[2], f[3]}, nil
}

// startTimeout is the maximum time of "oathid version" with the new binary.
const startTimeout = time.Minute

// showModules runs "oathid version" with the new binary. The output gives the
// modules of the binary and their warnings. A binary for a different system cannot
// run on this computer: then showModules only writes a note.
func showModules(t target, bin string, stdout, stderr io.Writer) error {
	if t.goos != t.hostOS || t.goarch != t.hostArch {
		fmt.Fprintf(stderr, "oathid build: the binary is for %s/%s: run \"oathid version\" on that system to see its modules\n", t.goos, t.goarch)
		return nil
	}
	// A binary that stops here (for example, two modules with the same module
	// ID) does not start the server either.
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "version")
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("no result in %s", startTimeout)
		}
		return fmt.Errorf("the new binary did not start, and the command did not write it: %w", err)
	}
	return nil
}
