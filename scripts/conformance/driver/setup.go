package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// admin is a client of the Admin API of oathid.
type admin struct {
	base string
	key  string
	http *http.Client
}

// call sends a JSON request and decodes the JSON response. It returns the
// response headers.
func (a *admin) call(ctx context.Context, method, path string, hdr map[string]string, in, out any, want int) (http.Header, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.key)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != want {
		return nil, fmt.Errorf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, want, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return nil, fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return resp.Header, nil
}

// waitReady waits for the readiness endpoint of the admin listener.
func (a *admin) waitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/health/ready", nil)
		if err != nil {
			return err
		}
		resp, err := a.http.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("oathid is not ready after %s", timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// relaxedRiskPolicy has no velocity limits. Each test module signs in the same
// identity from the same address, more often than the default policy permits.
var relaxedRiskPolicy = map[string]any{
	"ip_velocity":         map[string]int{"window_seconds": 1, "delay_threshold": 1000000, "block_threshold": 1000000},
	"identifier_velocity": map[string]int{"window_seconds": 1, "delay_threshold": 1000000, "block_threshold": 1000000},
	"ip_identifiers":      map[string]int{"window_seconds": 1, "delay_threshold": 1000000, "block_threshold": 1000000},
	"code_guessing":       map[string]int{"max_failures": 1000000, "lock_seconds": 1, "free_codes": 1000000, "max_code_wait_seconds": 0},
	"delay_ms":            0,
}

// setupParams are the values of the setup.
type setupParams struct {
	Issuer   string // The issuer of the conformance tenant, for example https://oathid.test.
	SuiteURL string // The base URL of the suite, for example https://localhost.emobix.co.uk:8443.
	Alias    string // The alias of the test plans: part of the redirect URI.
}

type client struct {
	ID     string `json:"client_id"`
	Secret string `json:"client_secret"`
}

// setup makes the tenant, the risk policy and the clients, and returns the
// configuration of the test plans.
func setup(ctx context.Context, a *admin, p setupParams) (map[string]any, error) {
	u, err := url.Parse(p.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
		return nil, fmt.Errorf("the issuer %q must be an https URL without a path", p.Issuer)
	}
	var ten struct {
		ID string `json:"id"`
	}
	if _, err := a.call(ctx, http.MethodPost, "/admin/v1/tenants", nil, map[string]any{
		"slug": "conformance", "name": "Conformance", "domain": u.Host, "issuer": p.Issuer, "ui_url": p.Issuer,
		"settings": map[string]any{
			"email_from": "OathID Conformance <no-reply@" + u.Hostname() + ">",
			"webauthn":   map[string]any{"rp_id": u.Hostname(), "rp_name": "OathID Conformance", "origins": []string{p.Issuer}},
		},
	}, &ten, http.StatusCreated); err != nil {
		return nil, fmt.Errorf("make the tenant: %w", err)
	}
	tpath := "/admin/v1/tenants/" + url.PathEscape(ten.ID)
	h, err := a.call(ctx, http.MethodGet, tpath+"/risk-policy", nil, nil, nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("read the risk policy: %w", err)
	}
	if _, err := a.call(ctx, http.MethodPut, tpath+"/risk-policy", map[string]string{"If-Match": h.Get("ETag")},
		relaxedRiskPolicy, nil, http.StatusOK); err != nil {
		return nil, fmt.Errorf("change the risk policy: %w", err)
	}
	base := strings.TrimRight(p.SuiteURL, "/") + "/test/a/" + p.Alias
	// The clients 1 and 2 have client_secret_basic. The module
	// oidcc-server-client-secret-post uses the third client, with client_secret_post.
	methods := []string{"client_secret_basic", "client_secret_basic", "client_secret_post"}
	var clients []client
	for i, method := range methods {
		n := i + 1
		var c struct {
			ID     string `json:"id"`
			Secret string `json:"client_secret"`
		}
		// Release 0.1 gives codes only to first-party clients (known limit 1).
		if _, err := a.call(ctx, http.MethodPost, tpath+"/clients", nil, map[string]any{
			"id": fmt.Sprintf("cli_conformance_%d", n), "name": fmt.Sprintf("Conformance client %d", n),
			"first_party": true, "redirect_uris": []string{base + "/callback"},
			"post_logout_redirect_uris":  []string{base + "/post_logout_redirect"},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"scopes":                     []string{"openid", "profile", "email", "offline_access"},
			"token_endpoint_auth_method": method,
		}, &c, http.StatusCreated); err != nil {
			return nil, fmt.Errorf("make client %d: %w", n, err)
		}
		if c.ID == "" || c.Secret == "" {
			return nil, fmt.Errorf("client %d has no ID or no secret", n)
		}
		clients = append(clients, client{ID: c.ID, Secret: c.Secret})
	}
	return planConfig(p, clients[0], clients[1], clients[2]), nil
}

// planConfig is the configuration of the test plans. The browser of the suite
// clicks the button of the sign-in page (scripts/conformance/signin) and waits
// for the callback page of the suite.
func planConfig(p setupParams, c1, c2, post client) map[string]any {
	callback := "*/test/a/" + p.Alias + "/callback*"
	signIn := map[string]any{
		"task": "Sign in", "optional": true, "match": p.Issuer + "/sign-in*",
		"commands": [][]any{
			// For prompt=login and max_age, the suite asks for an image of the
			// sign-in page. The page source fills this placeholder.
			{"wait", "id", "sign-in", 10, "Sign in", "update-image-placeholder-optional"},
			{"click", "id", "sign-in"},
		},
	}
	// prompt=login and max_age send the browser to the step-up page. It has the
	// same button.
	stepUp := map[string]any{
		"task": "Step up", "optional": true, "match": p.Issuer + "/step-up*",
		"commands": signIn["commands"],
	}
	complete := map[string]any{
		"task": "Verify complete", "match": callback,
		"commands": [][]any{{"wait", "id", "submission_complete", 10}},
	}
	errorPage := func(text string) map[string]any {
		return map[string]any{"browser": []any{map[string]any{
			"match": p.Issuer + "/oauth2/authorize*",
			"tasks": []any{map[string]any{
				"task": "Expect an error page", "match": p.Issuer + "/oauth2/authorize*",
				"commands": [][]any{{"wait", "xpath", "//*", 10, text, "update-image-placeholder"}},
			}},
		}}}
	}
	return map[string]any{
		"alias":       p.Alias,
		"description": "OathID conformance job",
		"server":      map[string]any{"discoveryUrl": p.Issuer + "/.well-known/openid-configuration"},
		"client":      map[string]any{"client_id": c1.ID, "client_secret": c1.Secret},
		"client2":     map[string]any{"client_id": c2.ID, "client_secret": c2.Secret},
		// The module oidcc-server-client-secret-post uses this client.
		"client_secret_post": map[string]any{"client_id": post.ID, "client_secret": post.Secret},
		"browser": []any{map[string]any{
			"match": p.Issuer + "/oauth2/authorize*",
			"tasks": []any{signIn, stepUp, complete},
		}},
		// Two modules expect an error page for a redirect URI that is not
		// registered. The page source fills the image placeholder.
		"override": map[string]any{
			"oidcc-ensure-registered-redirect-uri":          errorPage("redirect_uri"),
			"oidcc-ensure-request-object-with-redirect-uri": errorPage("redirect_uri"),
		},
	}
}

func setupCommand(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	adminURL := fs.String("admin", "http://127.0.0.1:8081", "the admin listener of oathid")
	issuer := fs.String("issuer", "https://oathid.test", "the issuer of the conformance tenant")
	suiteURL := fs.String("suite-url", "https://localhost.emobix.co.uk:8443", "the base URL of the suite, as its browser sees it")
	alias := fs.String("alias", "oathid", "the alias of the test plans")
	out := fs.String("out", "", "the file for the configuration of the test plans")
	wait := fs.Duration("wait", 2*time.Minute, "the time to wait for oathid")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key := os.Getenv("OATHID_DEV_ADMIN_KEY")
	if key == "" || *out == "" {
		return errors.New("set OATHID_DEV_ADMIN_KEY and -out")
	}
	a := &admin{base: strings.TrimRight(*adminURL, "/"), key: key, http: &http.Client{Timeout: 30 * time.Second}}
	if err := a.waitReady(ctx, *wait); err != nil {
		return err
	}
	cfg, err := setup(ctx, a, setupParams{Issuer: *issuer, SuiteURL: *suiteURL, Alias: *alias})
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "setup: the tenant of %s, the risk policy and 3 clients are ready; the configuration is in %s\n", *issuer, *out)
	return nil
}
