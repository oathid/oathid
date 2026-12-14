package main

import (
	"bufio"
	"fmt"
	"io"
	"path"
	"strings"
)

// expectation is one line of the file of expected results:
//
//	<test module> <result> <condition> <cause>
//
// The test module can have the wildcards of path.Match. The result is failure,
// warning, skipped or review. The condition is the "src" of the log entry for a
// failure or a warning, and "-" for skipped and review. The cause is the rest of
// the line. It is necessary.
type expectation struct {
	Test      string
	Result    string
	Condition string
	Cause     string
	Line      int
	used      bool
}

var expectedResults = map[string]bool{"failure": true, "warning": true, "skipped": true, "review": true}

func parseExpectations(r io.Reader) ([]*expectation, error) {
	var out []*expectation
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			return nil, fmt.Errorf("line %d: use <test module> <result> <condition> <cause>", n)
		}
		e := &expectation{Test: f[0], Result: f[1], Condition: f[2], Line: n, Cause: afterFields(line, 3)}
		if _, err := path.Match(e.Test, ""); err != nil {
			return nil, fmt.Errorf("line %d: the test module pattern is not valid: %w", n, err)
		}
		if !expectedResults[e.Result] {
			return nil, fmt.Errorf("line %d: the result %q is not failure, warning, skipped or review", n, e.Result)
		}
		isModule := e.Result == "skipped" || e.Result == "review"
		if isModule != (e.Condition == "-") {
			return nil, fmt.Errorf(`line %d: use the condition "-" for skipped and review, and only for them`, n)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// finding is a log entry with the result FAILURE or WARNING.
type finding struct {
	Result    string // "failure" or "warning"
	Condition string
	Message   string
	Block     string
}

// module is the outcome of one test module.
type module struct {
	Plan     string
	Test     string
	ID       string
	Status   string
	Result   string
	Findings []finding
	Notes    []string // Messages of the log for a skipped module.
}

// findings returns the failures and the warnings of a log, with the message of
// their block.
func findings(entries []logEntry) ([]finding, []string) {
	blocks := map[string]string{}
	var out []finding
	var notes []string
	for _, e := range entries {
		if e.StartBlock && e.Src == "-START-BLOCK-" {
			blocks[e.BlockID] = e.Msg
			continue
		}
		switch e.Result {
		case "FAILURE", "WARNING":
			out = append(out, finding{
				Result: strings.ToLower(e.Result), Condition: e.Src, Message: e.Msg, Block: blocks[e.BlockID],
			})
		case "SKIPPED":
			notes = append(notes, e.Msg)
		}
	}
	return out, notes
}

// evaluate compares the outcomes with the expectations. It returns the report
// lines and the problems. Each problem makes the job fail.
func evaluate(mods []module, exps []*expectation) (report, problems []string) {
	match := func(test, result, condition string) *expectation {
		for _, e := range exps {
			if ok, _ := path.Match(e.Test, test); ok && e.Result == result && e.Condition == condition {
				e.used = true
				return e
			}
		}
		return nil
	}
	ran := map[string]bool{}
	for _, m := range mods {
		ran[m.Test] = true
		report = append(report, fmt.Sprintf("%-8s %s (%s, %s)", m.Result, m.Test, m.Plan, m.ID))
		failures := 0
		for _, f := range m.Findings {
			if f.Result == "failure" {
				failures++
			}
		}
		// A failure that stops a module gives the status INTERRUPTED. Other
		// interruptions are problems.
		switch {
		case m.Status == "FINISHED", m.Status == "INTERRUPTED" && failures > 0:
		default:
			problems = append(problems, fmt.Sprintf("%s: the module did not finish (status %s) %s", m.Test, m.Status, strings.Join(m.Notes, " ")))
		}
		for _, f := range m.Findings {
			if e := match(m.Test, f.Result, f.Condition); e != nil {
				report = append(report, fmt.Sprintf("         %s %s: %s\n           cause: %s", f.Result, f.Condition, f.Message, e.Cause))
				continue
			}
			report = append(report, fmt.Sprintf("         UNEXPECTED %s %s: %s", f.Result, f.Condition, f.Message))
			problems = append(problems, fmt.Sprintf("%s: unexpected %s of %s: %s (block: %q)", m.Test, f.Result, f.Condition, f.Message, f.Block))
		}
		switch m.Result {
		case "PASSED", "WARNING":
		case "FAILED":
			if failures == 0 {
				problems = append(problems, fmt.Sprintf("%s: the result is FAILED, but the log has no failure", m.Test))
			}
		case "SKIPPED", "REVIEW":
			r := strings.ToLower(m.Result)
			if e := match(m.Test, r, "-"); e != nil {
				report = append(report, fmt.Sprintf("         %s: %s\n           cause: %s", r, strings.Join(m.Notes, " "), e.Cause))
			} else {
				problems = append(problems, fmt.Sprintf("%s: unexpected result %s %s", m.Test, m.Result, strings.Join(m.Notes, " ")))
			}
		default:
			problems = append(problems, fmt.Sprintf("%s: unknown result %q", m.Test, m.Result))
		}
	}
	for _, e := range exps {
		if e.used {
			continue
		}
		for test := range ran {
			if ok, _ := path.Match(e.Test, test); ok {
				problems = append(problems, fmt.Sprintf("line %d of the expected results did not occur: %s %s %s",
					e.Line, e.Test, e.Result, e.Condition))
				break
			}
		}
	}
	return report, problems
}

// afterFields returns the text of line after its first n fields.
func afterFields(line string, n int) string {
	rest := line
	for range n {
		rest = strings.TrimLeft(rest, " \t")
		i := strings.IndexAny(rest, " \t")
		if i < 0 {
			return ""
		}
		rest = rest[i:]
	}
	return strings.TrimSpace(rest)
}
