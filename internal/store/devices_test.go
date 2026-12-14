package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// deviceFixture makes a tenant and the identities idn_one and idn_two.
func deviceFixture(t *testing.T) (*store.Store, *store.Tenant) {
	t.Helper()
	ctx := context.Background()
	s := storetest.New(t)
	q := s.Q()
	ten := &store.Tenant{ID: "ten_dev", Slug: "dev1", Name: "Dev", Issuer: "https://dev1.example.com", UIURL: "https://dev1.example.com/ui"}
	if err := q.CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	for _, idn := range []string{"idn_one", "idn_two"} {
		if err := q.CreateIdentity(ctx, &store.Identity{TenantID: ten.ID, ID: idn, SchemaID: store.DefaultSchemaID,
			State: "active", Traits: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	return s, ten
}

func newDevice(t *testing.T, q *store.Q, ten *store.Tenant, deviceID, identityID string, lastUsed time.Time) *store.Device {
	t.Helper()
	d := &store.Device{TenantID: ten.ID, ID: deviceID, IdentityID: identityID, SecretHash: []byte("hash-" + deviceID),
		CreatedAt: lastUsed, ExpiresAt: lastUsed.Add(365 * 24 * time.Hour)}
	if err := q.CreateDevice(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestDeviceRecords makes sure of the rotation, the revocation, the list of the
// active devices and the limit of active devices of an identity.
func TestDeviceRecords(t *testing.T) {
	ctx := context.Background()
	s, ten := deviceFixture(t)
	q := s.Q()
	now := time.Now().UTC().Truncate(time.Second)
	d := newDevice(t, q, ten, "dvc_1", "idn_one", now.Add(-time.Hour))
	if !d.Active(now) || !d.LastUsedAt.Equal(now.Add(-time.Hour)) {
		t.Fatalf("new device %+v", d)
	}
	// The rotation sets a new secret hash, a new end and the last use.
	ua := "Browser/2"
	d.SecretHash, d.UserAgent, d.LastUsedAt, d.ExpiresAt = []byte("new"), &ua, now, now.Add(48*time.Hour)
	if err := q.RotateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err := q.GetDevice(ctx, ten.ID, "dvc_1")
	if err != nil || string(got.SecretHash) != "new" || *got.UserAgent != ua || !got.ExpiresAt.Equal(now.Add(48*time.Hour)) {
		t.Fatalf("rotated device %+v %v", got, err)
	}
	// A revoked device gets no rotation and stays revoked.
	if ok, err := q.RevokeDevice(ctx, ten.ID, "dvc_1", now); err != nil || !ok {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if ok, err := q.RevokeDevice(ctx, ten.ID, "dvc_1", now); err != nil || ok {
		t.Fatalf("second revoke: %v %v", ok, err)
	}
	if err := q.RotateDevice(ctx, d); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rotation of a revoked device: %v", err)
	}
	// The list has only the active devices of the identity.
	newDevice(t, q, ten, "dvc_2", "idn_one", now)
	newDevice(t, q, ten, "dvc_3", "idn_two", now)
	expired := newDevice(t, q, ten, "dvc_4", "idn_one", now.Add(-400*24*time.Hour))
	if expired.Active(now) {
		t.Fatal("expired device is active")
	}
	list, next, err := q.ListDevices(ctx, ten.ID, "idn_one", time.Now(), store.Page{})
	if err != nil || next != "" || len(list) != 1 || list[0].ID != "dvc_2" {
		t.Fatalf("list %v %q %v", list, next, err)
	}
	ids, err := q.ListDeviceIDs(ctx, ten.ID, "idn_one")
	if err != nil || len(ids) != 3 {
		t.Fatalf("all devices %v %v", ids, err)
	}
	// The limit keeps the device keepID and the other active devices that were used
	// last. The device keepID stays also if it has the oldest time.
	for i := 0; i < 4; i++ {
		newDevice(t, q, ten, fmt.Sprintf("dvc_5%d", i), "idn_one", now.Add(time.Duration(i)*time.Minute))
	}
	keep := newDevice(t, q, ten, "dvc_0keep", "idn_one", now.Add(-time.Minute))
	revoked, err := q.RevokeExcessDevices(ctx, ten.ID, "idn_one", keep.ID, 3, now)
	if err != nil || len(revoked) != 3 {
		t.Fatalf("excess %v %v", revoked, err)
	}
	list, _, err = q.ListDevices(ctx, ten.ID, "idn_one", time.Now(), store.Page{})
	if err != nil || len(list) != 3 || list[0].ID != "dvc_53" || list[1].ID != "dvc_52" || list[2].ID != keep.ID {
		t.Fatalf("list after the limit %v %v", list, err)
	}
}

// TestDeviceCleanup makes sure that the cleanup removes the devices that expired or
// were revoked more than one day ago, and keeps the others.
func TestDeviceCleanup(t *testing.T) {
	ctx := context.Background()
	s, ten := deviceFixture(t)
	q := s.Q()
	now := time.Now().UTC()
	newDevice(t, q, ten, "dvc_active", "idn_one", now)
	newDevice(t, q, ten, "dvc_old", "idn_one", now.Add(-366*24*time.Hour-2*time.Hour))
	newDevice(t, q, ten, "dvc_revoked", "idn_one", now)
	newDevice(t, q, ten, "dvc_recent", "idn_one", now)
	if _, err := q.RevokeDevice(ctx, ten.ID, "dvc_revoked", now.Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := q.RevokeDevice(ctx, ten.ID, "dvc_recent", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := q.DeleteExpired(ctx, ten.ID, now); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"dvc_active": true, "dvc_old": false, "dvc_revoked": false, "dvc_recent": true} {
		_, err := q.GetDevice(ctx, ten.ID, id)
		if got := err == nil; got != want || (err != nil && !errors.Is(err, store.ErrNotFound)) {
			t.Fatalf("%s: kept %v, want %v (%v)", id, got, want, err)
		}
	}
}

// TestPreviousIdentityDelete makes sure of the deletion of an identity by the previous
// release on the schema of all migrations (record 0025). The previous release does not
// know the table devices, but its deletion removes the devices of the identity.
func TestPreviousIdentityDelete(t *testing.T) {
	ctx := context.Background()
	s, ten := deviceFixture(t)
	q := s.Q()
	newDevice(t, q, ten, "dvc_a", "idn_one", time.Now().UTC())
	newDevice(t, q, ten, "dvc_b", "idn_two", time.Now().UTC())
	// The SQL of DeleteIdentity of the previous release.
	if _, err := s.Pool().Exec(ctx, `DELETE FROM identities WHERE tenant_id = $1 AND id = $2`, ten.ID, "idn_one"); err != nil {
		t.Fatal(err)
	}
	if _, err := q.GetDevice(ctx, ten.ID, "dvc_a"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("device of the deleted identity: %v", err)
	}
	if _, err := q.GetDevice(ctx, ten.ID, "dvc_b"); err != nil {
		t.Fatalf("device of a different identity: %v", err)
	}
	// The deletion of this release removes the devices too.
	if err := q.DeleteIdentity(ctx, ten.ID, "idn_two"); err != nil {
		t.Fatal(err)
	}
	if ids, err := q.ListDeviceIDs(ctx, ten.ID, "idn_two"); err != nil || len(ids) != 0 {
		t.Fatalf("devices after the deletion %v %v", ids, err)
	}
}
