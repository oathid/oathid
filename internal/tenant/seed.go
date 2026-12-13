package tenant

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
)

// Create inserts a tenant with its default identity schema and its signing keys.
// Call it in a transaction.
func Create(ctx context.Context, q *store.Q, km *keys.Manager, t *store.Tenant) error {
	if t.ID == "" {
		t.ID = id.New(id.Tenant)
	}
	if err := q.CreateTenant(ctx, t); err != nil {
		return err
	}
	if err := q.CreateSchema(ctx, &store.IdentitySchema{
		TenantID: t.ID, ID: store.DefaultSchemaID, Name: "Default", Schema: []byte(store.DefaultSchema),
	}); err != nil {
		return err
	}
	return km.Ensure(ctx, q, t.ID)
}

// The values of the dev seed. The other streams use them.
const (
	DevSlug          = "dev"
	DevDomain        = "localhost:8000"
	DevIssuer        = "http://localhost:8000"
	DevUIURL         = "http://localhost:8000"
	DevClientID      = "cli_sample"
	DevAdminKeyID    = "key_dev"
	DevSampleOrigin  = "http://localhost:3001"
	DevSampleRedirct = "http://localhost:3001/callback"
)

// SeedDev adds the dev tenant, the sample client and the dev admin key if they do not
// exist.
func SeedDev(ctx context.Context, s *store.Store, km *keys.Manager, devAdminKey string) error {
	return s.Tx(ctx, func(q *store.Q) error {
		t, err := q.GetTenantBySlug(ctx, DevSlug)
		if errors.Is(err, store.ErrNotFound) {
			domain := DevDomain
			t = &store.Tenant{
				Slug: DevSlug, Name: "Dev", Domain: &domain, Issuer: DevIssuer, UIURL: DevUIURL,
				Settings: store.TenantSettings{
					EmailFrom: "OathID Dev <no-reply@localhost>",
					WebAuthn: store.WebAuthnConf{
						RPID: "localhost", RPName: "OathID Dev",
						Origins: []string{"http://localhost:8000", DevSampleOrigin},
					},
				},
			}
			if err := Create(ctx, q, km, t); err != nil {
				return fmt.Errorf("seed the dev tenant: %w", err)
			}
		} else if err != nil {
			return err
		} else if err := km.Ensure(ctx, q, t.ID); err != nil {
			return err
		}
		if _, err := q.GetClient(ctx, t.ID, DevClientID); errors.Is(err, store.ErrNotFound) {
			if err := q.CreateClient(ctx, &store.Client{
				TenantID: t.ID, ID: DevClientID, Name: "Sample app", FirstParty: true,
				RedirectURIs:            []string{DevSampleRedirct},
				PostLogoutRedirectURIs:  []string{DevSampleOrigin + "/"},
				AllowedOrigins:          []string{"http://localhost:8000", DevSampleOrigin},
				GrantTypes:              []string{"authorization_code", "refresh_token"},
				Scopes:                  []string{"openid", "profile", "email", "offline_access"},
				TokenEndpointAuthMethod: "none",
				IDTokenAlg:              "RS256",
			}); err != nil {
				return fmt.Errorf("seed the sample client: %w", err)
			}
		} else if err != nil {
			return err
		}
		if devAdminKey != "" {
			if !strings.HasPrefix(devAdminKey, "oak_") {
				return errors.New("OATHID_DEV_ADMIN_KEY must start with oak_")
			}
			if _, err := q.GetAPIKeyByHash(ctx, id.Hash(devAdminKey)); errors.Is(err, store.ErrNotFound) {
				if err := q.CreateAPIKey(ctx, &store.APIKey{
					ID: DevAdminKeyID, Name: "Dev admin key", Role: "owner", KeyHash: id.Hash(devAdminKey),
				}); err != nil && !errors.Is(err, store.ErrDuplicate) {
					return fmt.Errorf("seed the dev admin key: %w", err)
				}
			} else if err != nil {
				return err
			}
		}
		return nil
	})
}
