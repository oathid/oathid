package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// planSpec is a plan name with its variant, as in the scripts of the suite:
// name[key=value][key=value].
type planSpec struct {
	Name    string
	Variant map[string]string
}

var planPattern = regexp.MustCompile(`^([a-z0-9-]+)((?:\[[a-z_]+=[A-Za-z0-9_.:-]+\])*)$`)

func parsePlan(s string) (planSpec, error) {
	m := planPattern.FindStringSubmatch(s)
	if m == nil {
		return planSpec{}, fmt.Errorf("the plan %q is not name[key=value]...", s)
	}
	p := planSpec{Name: m[1], Variant: map[string]string{}}
	for _, kv := range strings.Split(strings.Trim(m[2], "[]"), "][") {
		if kv == "" {
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		p.Variant[k] = v
	}
	return p, nil
}

type runParams struct {
	Plans         []planSpec
	Config        []byte
	Expectations  []*expectation
	OutDir        string
	Only          string // A path.Match pattern of the test modules to run. Empty: all.
	ModuleTimeout time.Duration
}

// run runs the plans and returns the outcomes of the modules. An API error of
// one module gives that module the status ERROR, and the run continues. The
// errors that stop a plan (the plan cannot be made, the export fails) are in the
// returned list of errors.
func run(ctx context.Context, s *suite, p runParams, log io.Writer) ([]module, []error) {
	var mods []module
	var errs []error
	for _, spec := range p.Plans {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		plan, err := s.createPlan(ctx, spec.Name, spec.Variant, p.Config)
		if err != nil {
			errs = append(errs, fmt.Errorf("make the plan %s: %w", spec.Name, err))
			continue
		}
		fmt.Fprintf(log, "plan %s: %s, %d modules\n", spec.Name, plan.ID, len(plan.Modules))
		ran := 0
		for _, pm := range plan.Modules {
			if ctx.Err() != nil {
				break
			}
			if p.Only != "" {
				if ok, _ := path.Match(p.Only, pm.TestModule); !ok {
					continue
				}
			}
			mods = append(mods, runOne(ctx, s, spec.Name, plan.ID, pm.TestModule, pm.Variant, p.ModuleTimeout, log))
			ran++
		}
		// The suite has no export for a plan without a module run (-only).
		if p.OutDir != "" && ran > 0 {
			if err := s.export(context.WithoutCancel(ctx), plan.ID, p.OutDir); err != nil {
				errs = append(errs, fmt.Errorf("export of the plan %s: %w", spec.Name, err))
			}
		}
	}
	if p.Only != "" && len(mods) == 0 {
		errs = append(errs, fmt.Errorf("no test module matches %q", p.Only))
	}
	return mods, errs
}

// runOne runs one test module and reads its log.
func runOne(ctx context.Context, s *suite, plan, planID, test string, variant map[string]string, timeout time.Duration, log io.Writer) module {
	begin := time.Now()
	m := module{Plan: plan, Test: test}
	id, info, err := s.runModule(ctx, planID, test, variant, timeout)
	m.ID, m.Status, m.Result = id, info.Status, info.Result
	if err == nil {
		var entries []logEntry
		if entries, err = s.logs(ctx, id); err == nil {
			m.Findings, m.Notes = findings(entries)
		}
	}
	if err != nil {
		m.Status, m.Notes = "ERROR", append(m.Notes, err.Error())
	}
	fmt.Fprintf(log, "  %-8s %-60s %s %.0fs\n", m.Result, m.Test, m.Status, time.Since(begin).Seconds())
	return m
}

func runCommand(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	suiteURL := fs.String("suite", "https://127.0.0.1:8443", "the URL of the suite")
	configFile := fs.String("config", "", "the configuration of the test plans (from setup)")
	expectedFile := fs.String("expected", "scripts/conformance/expected.txt", "the file of expected results")
	outDir := fs.String("out", "", "the folder for the exports of the suite and the report")
	only := fs.String("only", "", "run only the test modules that match this pattern")
	timeout := fs.Duration("module-timeout", 4*time.Minute, "the time limit of one test module")
	wait := fs.Duration("wait", 3*time.Minute, "the time to wait for the suite")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configFile == "" || fs.NArg() == 0 {
		return errors.New("usage: driver run -config FILE [flags] PLAN...")
	}
	var plans []planSpec
	for _, a := range fs.Args() {
		p, err := parsePlan(a)
		if err != nil {
			return err
		}
		plans = append(plans, p)
	}
	config, err := os.ReadFile(*configFile)
	if err != nil {
		return err
	}
	f, err := os.Open(*expectedFile)
	if err != nil {
		return err
	}
	exps, err := parseExpectations(f)
	f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", *expectedFile, err)
	}
	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			return err
		}
	}
	s := &suite{
		base: strings.TrimRight(*suiteURL, "/") + "/",
		http: &http.Client{
			Timeout: 2 * time.Minute,
			// The suite runs on this computer with a self-signed certificate.
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // local test server
		},
	}
	if err := s.waitReady(ctx, *wait); err != nil {
		return err
	}
	mods, runErrs := run(ctx, s, runParams{
		Plans: plans, Config: config, Expectations: exps, OutDir: *outDir, Only: *only, ModuleTimeout: *timeout,
	}, stdout)
	report, problems := evaluate(mods, exps)
	for _, err := range runErrs {
		problems = append(problems, err.Error())
	}
	text := "Results of the OpenID conformance suite\n\n" + strings.Join(report, "\n") + "\n"
	if len(problems) > 0 {
		text += fmt.Sprintf("\n%d problems:\n  - %s\n", len(problems), strings.Join(problems, "\n  - "))
	} else {
		text += fmt.Sprintf("\nAll %d test modules passed, or have an expected result with a cause.\n", len(mods))
	}
	fmt.Fprint(stdout, "\n"+text)
	if *outDir != "" {
		if err := os.WriteFile(filepath.Join(*outDir, "report.txt"), []byte(text), 0o644); err != nil {
			return err
		}
	}
	if sum := os.Getenv("GITHUB_STEP_SUMMARY"); sum != "" {
		if f, err := os.OpenFile(sum, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
			fmt.Fprintf(f, "## OpenID conformance suite\n\n```text\n%s```\n", text)
			f.Close()
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d problems in the conformance results", len(problems))
	}
	return nil
}
