package connectors

import (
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

// SMSTwilio sends each SMS through the Messaging API of Twilio.
const SMSTwilio = "sms.twilio"

// twilioHost is the host of the REST API of Twilio.
const twilioHost = "api.twilio.com"

// smsTwilioSchema is the configuration schema of sms.twilio. The member auth_token
// names the tenant secret with the auth token of the account. The sender is a phone
// number or an alphanumeric sender ID (from), or a messaging service
// (messaging_service_sid).
const smsTwilioSchema = `{
	"type": "object",
	"properties": {
		"account_sid": {"type": "string", "pattern": "^AC[0-9a-fA-F]{32}$",
			"description": "The account SID."},
		"auth_token": {"type": "string", "x-oathid-secret": true,
			"description": "The name of the tenant secret with the auth token of the account."},
		"from": {"type": "string", "pattern": "^(\\+[1-9][0-9]{6,14}|[A-Za-z0-9 ]{1,11})$",
			"description": "The sender: a phone number in the E.164 format, a short code or an alphanumeric sender ID."},
		"messaging_service_sid": {"type": "string", "pattern": "^MG[0-9a-fA-F]{32}$",
			"description": "The SID of the messaging service that selects the sender."}
	},
	"required": ["account_sid", "auth_token"],
	"if": {"required": ["messaging_service_sid"]},
	"then": {"not": {"required": ["from"]}},
	"else": {"required": ["from"]},
	"additionalProperties": false
}`

func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{
		ID:           SMSTwilio,
		CoreAPI:      module.CoreAPIv1_3,
		Name:         "Twilio",
		Hosts:        []string{twilioHost},
		ConfigSchema: json.RawMessage(smsTwilioSchema),
		New:          func(c module.Context) (sms.Sender, error) { return &smsTwilio{c: c}, nil },
	})
}

// smsTwilio is the module sms.twilio. It uses the REST API of Twilio
// (POST /2010-04-01/Accounts/{AccountSid}/Messages.json) without the SDK of Twilio.
type smsTwilio struct {
	c module.Context
}

// twilioConfig is the configuration of sms.twilio for a tenant.
type twilioConfig struct {
	AccountSID          string `json:"account_sid"`
	AuthToken           string `json:"auth_token"`
	From                string `json:"from"`
	MessagingServiceSID string `json:"messaging_service_sid"`
}

// accountSIDRe is an account SID. The SID goes into the path of the URL.
var accountSIDRe = regexp.MustCompile(`^AC[0-9a-fA-F]{32}$`)

func (s *smsTwilio) Send(ctx context.Context, m sms.Message) error {
	var cfg twilioConfig
	if len(m.Config) > 0 {
		if err := json.Unmarshal(m.Config, &cfg); err != nil {
			return errors.New("sms.twilio: the module configuration is not valid")
		}
	}
	if !accountSIDRe.MatchString(cfg.AccountSID) || cfg.AuthToken == "" || (cfg.From == "") == (cfg.MessagingServiceSID == "") {
		return errors.New("sms.twilio: the module configuration must have account_sid, auth_token, and from or messaging_service_sid")
	}
	token, err := s.c.Secret(ctx, m.TenantID, cfg.AuthToken)
	if err != nil {
		return fmt.Errorf("sms.twilio: read the auth token: %w", err)
	}
	form := url.Values{"To": {m.To}, "Body": {m.Text}}
	if cfg.MessagingServiceSID != "" {
		form.Set("MessagingServiceSid", cfg.MessagingServiceSID)
	} else {
		form.Set("From", cfg.From)
	}
	client, err := s.c.TenantHTTPClient(ctx, m.TenantID)
	if err != nil {
		return fmt.Errorf("sms.twilio: %w", err)
	}
	endpoint := "https://" + twilioHost + "/2010-04-01/Accounts/" + cfg.AccountSID + "/Messages.json"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("sms.twilio: the request is not valid")
	}
	req.Header.Set("Content-Type", contentForm)
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(cfg.AccountSID, token)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("sms.twilio: send the request: %w", withoutURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxGatewayReply))
		return nil
	}
	// The message of a Twilio error can contain the phone number: the error has
	// only the status and the error code of Twilio.
	var e struct {
		Code int `json:"code"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, maxGatewayReply)).Decode(&e)
	if e.Code != 0 {
		return fmt.Errorf("sms.twilio: the Twilio API returned the status %d with the error code %d", resp.StatusCode, e.Code)
	}
	return fmt.Errorf("sms.twilio: the Twilio API returned the status %d", resp.StatusCode)
}
