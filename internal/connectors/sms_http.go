package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/module"
)

// SMSHTTP sends each SMS to the HTTP API of an SMS gateway with a request template.
const SMSHTTP = "sms.http"

// The content types of the body of sms.http.
const (
	contentJSON = "application/json"
	contentForm = "application/x-www-form-urlencoded"
)

// smsHTTPSchema is the configuration schema of sms.http. The member url gives the
// host of the gateway (x-oathid-host). The member auth_secret names the tenant
// secret with the value of the header auth_header, for example an API key.
const smsHTTPSchema = `{
	"type": "object",
	"properties": {
		"url": {"type": "string", "maxLength": 2048, "pattern": "^https?://", "x-oathid-host": true,
			"description": "The URL of the API of the SMS gateway. Only the dev role accepts http."},
		"method": {"enum": ["POST", "PUT"], "default": "POST"},
		"content_type": {"enum": ["application/json", "application/x-www-form-urlencoded"], "default": "application/json"},
		"body": {"type": "string", "minLength": 1, "maxLength": 8192,
			"description": "The body template. The placeholders {{to}}, {{text}} and {{kind}} get the phone number, the text and the kind of the message, escaped for the content type."},
		"headers": {"type": "object", "maxProperties": 20,
			"propertyNames": {"pattern": "^[A-Za-z0-9-]{1,64}$"},
			"additionalProperties": {"type": "string", "maxLength": 1024, "pattern": "^[^\\r\\n]*$"},
			"description": "Headers without a secret value."},
		"auth_header": {"type": "string", "pattern": "^[A-Za-z0-9-]{1,64}$",
			"description": "The header that gets the value of the tenant secret auth_secret, for example Authorization."},
		"auth_secret": {"type": "string", "x-oathid-secret": true,
			"description": "The name of the tenant secret with the full value of the header auth_header."}
	},
	"required": ["url", "body"],
	"dependentRequired": {"auth_header": ["auth_secret"], "auth_secret": ["auth_header"]},
	"additionalProperties": false
}`

func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{
		ID:           SMSHTTP,
		CoreAPI:      module.CoreAPIv1_3,
		Name:         "HTTP gateway",
		ConfigSchema: json.RawMessage(smsHTTPSchema),
		New:          func(c module.Context) (sms.Sender, error) { return &smsHTTP{c: c}, nil },
	})
}

// smsHTTP is the module sms.http.
type smsHTTP struct {
	c module.Context
}

// httpConfig is the configuration of sms.http for a tenant.
type httpConfig struct {
	URL         string            `json:"url"`
	Method      string            `json:"method"`
	ContentType string            `json:"content_type"`
	Body        string            `json:"body"`
	Headers     map[string]string `json:"headers"`
	AuthHeader  string            `json:"auth_header"`
	AuthSecret  string            `json:"auth_secret"`
}

// maxGatewayReply is the part of the reply of a gateway that the module reads. It
// does not keep the reply: the reply can contain the phone number.
const maxGatewayReply = 64 << 10

func (s *smsHTTP) Send(ctx context.Context, m sms.Message) error {
	var cfg httpConfig
	if len(m.Config) > 0 {
		if err := json.Unmarshal(m.Config, &cfg); err != nil {
			return errors.New("sms.http: the module configuration is not valid")
		}
	}
	if cfg.URL == "" || cfg.Body == "" {
		return errors.New("sms.http: the module configuration has no url or no body")
	}
	if cfg.Method == "" {
		cfg.Method = http.MethodPost
	}
	if cfg.ContentType == "" {
		cfg.ContentType = contentJSON
	}
	body, err := renderBody(cfg.Body, cfg.ContentType, map[string]string{"to": m.To, "text": m.Text, "kind": m.Kind})
	if err != nil {
		return err
	}
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return errors.New("sms.http: the url of the module configuration is not valid")
	}
	client, err := s.c.TenantHTTPClient(ctx, m.TenantID)
	if err != nil {
		return fmt.Errorf("sms.http: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, cfg.Method, cfg.URL, strings.NewReader(body))
	if err != nil {
		return errors.New("sms.http: the request is not valid")
	}
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", cfg.ContentType)
	if cfg.AuthHeader != "" {
		v, err := s.c.Secret(ctx, m.TenantID, cfg.AuthSecret)
		if err != nil {
			return fmt.Errorf("sms.http: read the secret of the header %s: %w", cfg.AuthHeader, err)
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("sms.http: the secret of the header %s is not a valid header value", cfg.AuthHeader)
		}
		req.Header.Set(cfg.AuthHeader, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("sms.http: send the request to %s: %w", u.Hostname(), withoutURL(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxGatewayReply))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("sms.http: the gateway %s returned the status %d", u.Hostname(), resp.StatusCode)
	}
	return nil
}

// withoutURL returns the cause of a client error without the URL. The path and the
// query of the URL can contain data that must not go to the log.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// placeholderRe is a placeholder of a body template, for example {{text}}.
var placeholderRe = regexp.MustCompile(`\{\{\s*([A-Za-z_]+)\s*\}\}`)

// probe is the value of each placeholder for the check of a JSON template. Its
// quotation mark makes the body not valid if a placeholder is not in a JSON string.
// Its first letter makes the body not valid if a backslash of the template is
// immediately before the placeholder.
const probe = `p"`

// renderBody puts the values into the placeholders of the body template. It escapes
// each value for the content type, thus a value cannot change the structure of the
// body:
//   - application/json: JSON string escaping. Each placeholder must be in a JSON
//     string of the template, and the body must be valid JSON.
//   - application/x-www-form-urlencoded: form encoding of each value.
//
// The errors do not contain a value: a value is personal data or a code.
func renderBody(tmpl, contentType string, values map[string]string) (string, error) {
	var esc func(string) string
	switch contentType {
	case contentJSON:
		esc = jsonEscape
	case contentForm:
		esc = url.QueryEscape
	default:
		return "", errors.New("sms.http: the content type of the module configuration is not supported")
	}
	probes := map[string]string{}
	for k := range values {
		probes[k] = probe
	}
	check, err := fill(tmpl, probes, esc)
	if err != nil {
		return "", err
	}
	switch contentType {
	case contentJSON:
		if !json.Valid([]byte(check)) {
			return "", errors.New("sms.http: the body template is not valid JSON, or a placeholder is not in a JSON string")
		}
	case contentForm:
		if _, err := url.ParseQuery(check); err != nil {
			return "", errors.New("sms.http: the body template is not a valid form")
		}
	}
	body, err := fill(tmpl, values, esc)
	if err != nil {
		return "", err
	}
	if contentType == contentJSON && !json.Valid([]byte(body)) {
		return "", errors.New("sms.http: the body is not valid JSON")
	}
	return body, nil
}

// fill replaces each placeholder of the template with the escaped value.
func fill(tmpl string, values map[string]string, esc func(string) string) (string, error) {
	var unknown string
	out := placeholderRe.ReplaceAllStringFunc(tmpl, func(p string) string {
		name := placeholderRe.FindStringSubmatch(p)[1]
		v, ok := values[name]
		if !ok {
			unknown = name[:min(len(name), 32)]
			return p
		}
		return esc(v)
	})
	if unknown != "" {
		return "", fmt.Errorf("sms.http: the body template has the unknown placeholder %q: use to, text or kind", unknown)
	}
	return out, nil
}

// jsonEscape returns the content of a JSON string with the value, without the
// quotation marks.
func jsonEscape(v string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	out := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	return string(out[1 : len(out)-1])
}
