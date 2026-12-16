package admin

import (
	"context"

	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/intel"
	"github.com/oathid/oathid/internal/store"
)

// The warning codes of the read of a tenant (admin.yaml, the member warnings of
// Tenant). The admin UI shows each code with the key warning.<code>.
const (
	warningBreachedPasswordsMissing = "breached_passwords_missing"
	warningMigrateCredentialTiming  = "migrate_credential_timing"
	warningSMSSMPPPlaintext         = "sms_smpp_plaintext"
)

// warningCheck finds one problem of the configuration of a tenant.
type warningCheck struct {
	code    string
	applies func(a *API, ctx context.Context, t *store.Tenant) (bool, error)
}

// warningChecks are the checks of the read of a tenant, in the order of the
// response. A new warning code is one more entry.
var warningChecks = []warningCheck{
	{warningBreachedPasswordsMissing, (*API).breachedPasswordsMissing},
	{warningMigrateCredentialTiming, (*API).migrateCredentialTiming},
	{warningSMSSMPPPlaintext, (*API).smsSMPPPlaintext},
}

// tenantWarnings returns the codes of the warnings of the tenant. The list is empty
// if no warning applies.
func (a *API) tenantWarnings(ctx context.Context, t *store.Tenant) ([]string, error) {
	out := []string{}
	for _, c := range warningChecks {
		ok, err := c.applies(a, ctx, t)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, c.code)
		}
	}
	return out, nil
}

// breachedPasswordsMissing tells if a flow definition of the tenant has the method
// password while no bundle of the type breached_passwords is loaded.
func (a *API) breachedPasswordsMissing(ctx context.Context, t *store.Tenant) (bool, error) {
	if a.d.Intel != nil && a.d.Intel.Loaded(intel.TypeBreachedPasswords) {
		return false, nil
	}
	return a.d.Store.Q().FlowMethodUsed(ctx, t.ID, "password")
}

// migrateCredentialTiming tells if the tenant has a migrate_credential hook and the
// sign-in form uniform. The time of the hook call can then show that an identifier is
// not in the store (record 0032, item 41).
func (a *API) migrateCredentialTiming(_ context.Context, t *store.Tenant) (bool, error) {
	return t.Settings.Hooks.MigrateCredential.Configured() && t.Settings.UniformSignIn(), nil
}

// smsSMPPPlaintext tells if the tenant uses sms.smpp with "tls": false. The system
// ID and the password then go over the link without encryption (record 0032, item
// 82).
func (a *API) smsSMPPPlaintext(_ context.Context, t *store.Tenant) (bool, error) {
	return connectors.SMPPPlaintext(t.Settings.Modules, t.Settings.ModuleConfig), nil
}
