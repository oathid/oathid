package flow

import (
	"slices"
	"testing"
	"time"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// The upstream amr has the RFC 8176 values of the provider, except mfa (record 0032,
// item 74).
func TestUpstreamAMR(t *testing.T) {
	acct := social.Account{Claims: map[string]any{"amr": []any{"pwd", "mfa", "custom", "otp", "pwd", 7}}}
	oidc := &store.Connection{Type: "oidc"}
	if got := upstreamAMR(oidc, acct); !slices.Equal(got, []string{"pwd", "otp"}) {
		t.Errorf("amr %v", got)
	}
	if got := upstreamAMR(oidc, social.Account{Claims: map[string]any{}}); len(got) != 0 {
		t.Errorf("amr without the claim %v", got)
	}
	// The claims of a SAML account are attributes of the identity provider. An
	// attribute with the name amr gives no AMR value.
	if got := upstreamAMR(&store.Connection{Type: "saml"}, acct); len(got) != 0 {
		t.Errorf("amr of a SAML account %v", got)
	}
}

// An upstream sign-in with a password or an email code stays AAL1. A second factor
// gives AAL2.
func TestUpstreamFactorLevel(t *testing.T) {
	for _, tc := range []struct {
		methods []string
		want    string
	}{
		{[]string{methodConnection}, session.AAL1},
		{[]string{methodConnection, methodEmailCode}, session.AAL1},
		{[]string{methodConnection, methodPassword}, session.AAL1},
		{[]string{methodConnection, methodSMSCode}, session.AAL1},
		{[]string{methodConnection, methodTOTP}, session.AAL2},
		{[]string{methodConnection, methodSecurityKey}, session.AAL2},
	} {
		var a authState
		for _, m := range tc.methods {
			a.add(factor{Method: m})
		}
		if got := a.acr(); got != tc.want {
			t.Errorf("%v: acr %s, want %s", tc.methods, got, tc.want)
		}
		if got := slices.Contains(a.amr(), "mfa"); got != (tc.want == session.AAL2) {
			t.Errorf("%v: mfa %v", tc.methods, got)
		}
	}
}

func TestMapTraits(t *testing.T) {
	c := &store.Connection{Config: store.ConnectionConfig{Mapping: map[string]string{"email": "mail", "name": "display", "nick": "missing", "age": "years"}}}
	got := mapTraits(c, map[string]any{"mail": " ada@example.com ", "display": "", "years": 36, "other": "x"})
	if len(got) != 2 || got["email"] != "ada@example.com" || got["age"] != 36 {
		t.Errorf("traits %v", got)
	}
	// Without a map, the default map applies.
	got = mapTraits(&store.Connection{}, map[string]any{"email": "ada@example.com", "name": nil})
	if len(got) != 1 || got["email"] != "ada@example.com" {
		t.Errorf("traits with the default map %v", got)
	}
}

// An email address of the account is proved only if the connection trusts the email
// claim and the provider marks the address as verified (record 0032, item 12).
func TestUpstreamProved(t *testing.T) {
	trusted := &store.Connection{TrustEmailVerified: true}
	verified := social.Account{Claims: map[string]any{"email": "Ada@Example.com", "email_verified": true}}
	if got := upstreamProved(trusted, verified); got != "ada@example.com" {
		t.Errorf("trusted and verified: %q", got)
	}
	for name, tc := range map[string]struct {
		c    *store.Connection
		acct social.Account
	}{
		"not trusted":          {&store.Connection{}, verified},
		"not verified":         {trusted, social.Account{Claims: map[string]any{"email": "ada@example.com", "email_verified": false}}},
		"verified as a string": {trusted, social.Account{Claims: map[string]any{"email": "ada@example.com", "email_verified": "true"}}},
		"not an address":       {trusted, social.Account{Claims: map[string]any{"email": "ada", "email_verified": true}}},
		"no email claim":       {trusted, social.Account{Claims: map[string]any{"email_verified": true}}},
	} {
		if got := upstreamProved(tc.c, tc.acct); got != "" {
			t.Errorf("%s: %q, want no address", name, got)
		}
	}
}

func TestSplitValue(t *testing.T) {
	if id, secret, ok := splitValue("flw_01ABC.c2VjcmV0"); !ok || id != "flw_01ABC" || secret != "c2VjcmV0" {
		t.Errorf("valid value: %q %q %v", id, secret, ok)
	}
	for _, v := range []string{"", "flw_01ABC", "flw_01ABC.", ".secret", "con_01ABC.secret", "flw_01-ABC.secret", "flw_" + string(make([]byte, 300))} {
		if _, _, ok := splitValue(v); ok {
			t.Errorf("splitValue(%q) is valid", v)
		}
	}
}

// A failure of an upstream sign-in changes the flow only if the flow still has that
// sign-in. A different start at the same time keeps its state.
func TestFailedAttemptCurrent(t *testing.T) {
	began := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	flowAt := func(mode, step string) *store.Flow { return &store.Flow{Mode: mode, Step: &step} }
	upstream := func(hash string, started time.Time) *flowData {
		return &flowData{Upstream: &upstreamState{StateHash: []byte(hash), StartedAt: started}}
	}
	start := afterStart(stepIdentifier, began)
	callback := afterCallbackOf(upstreamState{StateHash: []byte("a")})
	for _, tc := range []struct {
		name    string
		attempt failedAttempt
		f       *store.Flow
		d       *flowData
		want    bool
	}{
		{"start, no upstream state", start, flowAt(modeBrowser, stepIdentifier), &flowData{}, true},
		{"start, an older upstream state", start, flowAt(modeBrowser, stepIdentifier), upstream("b", began.Add(-time.Minute)), true},
		{"start, a newer start", start, flowAt(modeBrowser, stepIdentifier), upstream("b", began.Add(time.Second)), false},
		{"start, a native start at the same time", start, flowAt(modeNative, stepConnectionReturn), upstream("b", began.Add(time.Second)), false},
		{"start, a different step", start, flowAt(modeBrowser, stepCode), &flowData{}, false},
		{"browser callback, state removed", callback, flowAt(modeBrowser, stepConnection), &flowData{}, true},
		{"browser callback, a new start", callback, flowAt(modeBrowser, stepConnection), upstream("b", began), false},
		{"native callback, same state", callback, flowAt(modeNative, stepConnectionReturn), upstream("a", began), true},
		{"native callback, cancelled", callback, flowAt(modeNative, stepIdentifier), &flowData{}, false},
		{"native callback, a new start", callback, flowAt(modeNative, stepConnectionReturn), upstream("b", began), false},
	} {
		if got := tc.attempt.current(tc.f, tc.d); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The step-up through a connection needs an auth_time after the start (record 0032,
// item 75).
func TestFreshSignIn(t *testing.T) {
	started := time.Now()
	for _, tc := range []struct {
		name string
		v    any
		want bool
	}{
		{"after the start", float64(started.Add(time.Second).Unix()), true},
		{"in the clock skew", float64(started.Add(-30 * time.Second).Unix()), true},
		{"before the start", float64(started.Add(-2 * time.Minute).Unix()), false},
		{"no value", nil, false},
		{"a string", "1765876800", false},
		{"zero", float64(0), false},
	} {
		claims := map[string]any{}
		if tc.v != nil {
			claims["auth_time"] = tc.v
		}
		if got := freshSignIn(social.Account{Claims: claims}, started); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
