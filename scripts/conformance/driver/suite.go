package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// suite is a client of the REST API of the conformance suite. The suite runs in
// dev mode, thus the API does not use a token.
type suite struct {
	base string // With a "/" at the end.
	http *http.Client
}

// planInfo is the response of the API when it makes a plan.
type planInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Modules []struct {
		TestModule string            `json:"testModule"`
		Variant    map[string]string `json:"variant"`
	} `json:"modules"`
}

// moduleInfo is the status and the result of a test module.
type moduleInfo struct {
	TestName string `json:"testName"`
	Status   string `json:"status"`
	Result   string `json:"result"`
}

// logEntry is one entry of the log of a test module.
type logEntry struct {
	Src        string `json:"src"`
	Msg        string `json:"msg"`
	Result     string `json:"result"`
	BlockID    string `json:"blockId"`
	StartBlock bool   `json:"startBlock"`
}

func (s *suite) do(ctx context.Context, method, path string, q url.Values, body []byte, want int, out any) error {
	u := s.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	// The API accepts JSON only, also for a POST without a body.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != want {
		return fmt.Errorf("%s %s: status %d, want %d: %.500s", method, path, resp.StatusCode, want, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return nil
}

// waitReady waits until the API answers.
func (s *suite) waitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := s.do(ctx, http.MethodGet, "api/plan", url.Values{"length": {"1"}}, nil, http.StatusOK, nil)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the suite is not ready after %s: %w", timeout, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func (s *suite) createPlan(ctx context.Context, name string, variant map[string]string, config []byte) (planInfo, error) {
	q := url.Values{"planName": {name}}
	if len(variant) > 0 {
		v, _ := json.Marshal(variant)
		q.Set("variant", string(v))
	}
	var p planInfo
	err := s.do(ctx, http.MethodPost, "api/plan", q, config, http.StatusCreated, &p)
	return p, err
}

func (s *suite) createModule(ctx context.Context, planID, test string, variant map[string]string) (string, error) {
	q := url.Values{"test": {test}, "plan": {planID}}
	if len(variant) > 0 {
		v, _ := json.Marshal(variant)
		q.Set("variant", string(v))
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := s.do(ctx, http.MethodPost, "api/runner", q, nil, http.StatusCreated, &out); err != nil {
		return "", err
	}
	return out.ID, nil
}

func (s *suite) info(ctx context.Context, id string) (moduleInfo, error) {
	var m moduleInfo
	err := s.do(ctx, http.MethodGet, "api/info/"+url.PathEscape(id), nil, nil, http.StatusOK, &m)
	return m, err
}

func (s *suite) start(ctx context.Context, id string) error {
	return s.do(ctx, http.MethodPost, "api/runner/"+url.PathEscape(id), nil, nil, http.StatusOK, nil)
}

func (s *suite) stop(ctx context.Context, id string) error {
	return s.do(ctx, http.MethodDelete, "api/runner/"+url.PathEscape(id), nil, nil, http.StatusOK, nil)
}

func (s *suite) logs(ctx context.Context, id string) ([]logEntry, error) {
	var l []logEntry
	err := s.do(ctx, http.MethodGet, "api/log/"+url.PathEscape(id), nil, nil, http.StatusOK, &l)
	return l, err
}

// runModule makes a test module of the plan, starts it if necessary and waits
// until it finishes. A module that does not finish in the timeout gets the
// status TIMEOUT.
func (s *suite) runModule(ctx context.Context, planID, test string, variant map[string]string, timeout time.Duration) (string, moduleInfo, error) {
	id, err := s.createModule(ctx, planID, test, variant)
	if err != nil {
		return "", moduleInfo{}, err
	}
	deadline := time.Now().Add(timeout)
	started := false
	for {
		m, err := s.info(ctx, id)
		if err != nil {
			return id, moduleInfo{}, err
		}
		switch m.Status {
		case "FINISHED", "INTERRUPTED":
			return id, m, nil
		case "CONFIGURED":
			// Most modules start without a request. A module that waits for a
			// person to do a step before the start gets the start request. The
			// suite ignores it for a module that started, and the module can
			// also finish before the request: thus an error here is not fatal.
			// The next polls give the status, or the timeout stops the module.
			if !started {
				_ = s.start(ctx, id)
				started = true
			}
		}
		if time.Now().After(deadline) {
			_ = s.stop(ctx, id)
			m.Status = "TIMEOUT"
			return id, m, nil
		}
		select {
		case <-ctx.Done():
			_ = s.stop(context.WithoutCancel(ctx), id)
			return id, m, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// export writes the export (JSON) and the HTML export of a plan to dir.
func (s *suite) export(ctx context.Context, planID, dir string) error {
	for _, kind := range []string{"export", "exporthtml"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+"api/plan/"+kind+"/"+url.PathEscape(planID), nil)
		if err != nil {
			return err
		}
		resp, err := s.http.Do(req)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s of plan %s: status %d", kind, planID, resp.StatusCode)
		}
		name := fmt.Sprintf("%s-%s.zip", planID, strings.TrimPrefix(kind, "export"))
		if kind == "export" {
			name = planID + "-json.zip"
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}
