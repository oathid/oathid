package store_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

// TestClientNativeApps makes sure that the native apps of a client are written and
// read, and that ListNativeApps gives only the first-party clients with an app.
func TestClientNativeApps(t *testing.T) {
	ctx := context.Background()
	s, ten := consentFixture(t)
	q := s.Q()
	fp := "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
	android := []store.AndroidApp{{PackageName: "com.example.app", SHA256CertFingerprints: []string{fp}}}
	native := &store.Client{TenantID: ten.ID, ID: "cli_native", Name: "Native", FirstParty: true, TokenEndpointAuthMethod: "none",
		IOSAppIDs: []string{"ABCDE12345.com.example.app"}, AndroidApps: android}
	third := &store.Client{TenantID: ten.ID, ID: "cli_third", Name: "Third", TokenEndpointAuthMethod: "none",
		IOSAppIDs: []string{"ZZZZZ99999.com.other.app"}}
	for _, c := range []*store.Client{native, third} {
		if err := q.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	got, err := q.GetClient(ctx, ten.ID, "cli_native")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.IOSAppIDs, native.IOSAppIDs) || !reflect.DeepEqual(got.AndroidApps, android) {
		t.Fatalf("read back: %v %v", got.IOSAppIDs, got.AndroidApps)
	}
	list, err := q.ListNativeApps(ctx, ten.ID)
	if err != nil || len(list) != 1 || list[0].ID != "cli_native" {
		t.Fatalf("ListNativeApps: %v %v", list, err)
	}
	// An update removes the apps: the client is not in the list.
	got.IOSAppIDs, got.AndroidApps = nil, nil
	if err := q.UpdateClient(ctx, got, got.Version); err != nil {
		t.Fatal(err)
	}
	if got.IOSAppIDs == nil || got.AndroidApps == nil {
		t.Fatal("an update gave nil lists")
	}
	list, err = q.ListNativeApps(ctx, ten.ID)
	if err != nil || len(list) != 0 {
		t.Fatalf("ListNativeApps after the update: %v %v", list, err)
	}
}
