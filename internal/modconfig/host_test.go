package modconfig_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/internal/modconfig"
	"github.com/oathid/oathid/module"
)

func init() {
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_hosts", CoreAPI: module.CoreAPIv1_3, New: newSender,
		ConfigSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"url": {"type": "string", "x-oathid-host": true},
				"relay": {"type": "string", "x-oathid-host": true},
				"region": {"type": "string"}
			},
			"additionalProperties": false
		}`)})
}

// Host returns the host of a URL or of a host with an optional port, in the form
// of module.MatchHost. A value without a valid host is an error.
func TestHost(t *testing.T) {
	for _, c := range []struct {
		value, host, scheme string
	}{
		{"https://sms.example.com/send?x=1", "sms.example.com", "https"},
		{"HTTP://SMS.Example.COM.:8080/", "sms.example.com", "http"},
		{"ldaps://dir.example.com", "dir.example.com", "ldaps"},
		{"https://192.0.2.10/send", "192.0.2.10", "https"},
		{"https://[2001:DB8::1]:8443/send", "2001:db8::1", "https"},
		{"smsc.example.com", "smsc.example.com", ""},
		{"smsc.example.com:2775", "smsc.example.com", ""},
		{"192.0.2.10:2775", "192.0.2.10", ""},
		{"2001:db8::1", "2001:db8::1", ""},
		{"[2001:db8::1]", "2001:db8::1", ""},
		{"[2001:db8::1]:2775", "2001:db8::1", ""},
		{"localhost", "localhost", ""},
		{"https://sms.example.com/send?next=https://[2001:db8::1]/", "sms.example.com", "https"},
	} {
		h, scheme, err := modconfig.Host(c.value)
		if err != nil || h != c.host || scheme != c.scheme {
			t.Errorf("Host(%q) = %q, %q, %v; want %q, %q", c.value, h, scheme, err, c.host, c.scheme)
		}
	}
	for _, v := range []string{
		"", "https://", "https:///path", "https://user:pw@sms.example.com/", "https://token@sms.example.com/",
		"https://sms.example.com:0/", "https://sms.example.com:99999/", "smsc.example.com:", "smsc.example.com:x",
		"smsc.example.com:2775:1", "*.example.com", "https://*.example.com/", "sms example.com", "smsc.example.com/path",
		"fe80::1%eth0", "https://sms_gw.example.com/", "0.0.1", string(make([]byte, 2049)),
		"[sms.example.com]", "[sms.example.com]:2775", "[192.0.2.10]:2775", "https://[sms.example.com]/", "[2001:db8::1",
	} {
		if h, _, err := modconfig.Host(v); err == nil {
			t.Errorf("Host(%q) = %q, want an error", v, h)
		}
	}
}

// Validate refuses a value of a member with "x-oathid-host": true without a valid
// host, with the pointer of the member.
func TestValidateHosts(t *testing.T) {
	got, err := modconfig.Validate("email.test_hosts", json.RawMessage(`{"url": "https://u:p@mail.example.com/", "relay": "relay.example.com:25"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Pointer != "/url" || got[0].Detail == "" {
		t.Fatalf("errors %+v", got)
	}
	if got, err := modconfig.Validate("email.test_hosts", json.RawMessage(`{"url": "https://mail.example.com/", "relay": "relay.example.com:25"}`)); err != nil || got != nil {
		t.Fatalf("valid configuration: %+v %v", got, err)
	}
}

// HostRefs returns the hosts of the configurations of the slots, for the module of
// each slot.
func TestHostRefs(t *testing.T) {
	modules := map[string]string{module.SlotEmailSender: "email.test_hosts"}
	configs := map[string]json.RawMessage{
		module.SlotEmailSender: json.RawMessage(`{"url": "https://Mail.Example.com/send", "relay": "not a host", "region": "eu"}`),
	}
	want := []modconfig.HostRef{{Slot: module.SlotEmailSender, Module: "email.test_hosts", Member: "url", Host: "mail.example.com", Scheme: "https"}}
	if got := modconfig.HostRefs(modules, configs); !reflect.DeepEqual(got, want) {
		t.Fatalf("HostRefs = %+v, want %+v", got, want)
	}
	// The built-in module of the slot has no host members.
	if got := modconfig.HostRefs(nil, configs); got != nil {
		t.Fatalf("HostRefs of the built-in module = %+v", got)
	}
}
