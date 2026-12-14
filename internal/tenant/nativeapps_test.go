package tenant

import (
	"context"
	"reflect"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

// The fingerprint of the example of the Android documentation, and its origin
// (base64url of the 32 bytes, without padding).
const (
	docFingerprint = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
	docOrigin      = "android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PROU"
	seqFingerprint = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"
	seqOrigin      = "android:apk-key-hash:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
)

func TestAndroidOrigin(t *testing.T) {
	for in, want := range map[string]string{
		docFingerprint: docOrigin,
		seqFingerprint: seqOrigin,
		// Lowercase hex gives the same bytes.
		"14:6d:e9:83:c5:73:06:50:d8:ee:b9:95:2f:34:fc:64:16:a0:83:42:e6:1d:be:a8:8a:04:96:b2:3f:cf:44:e5": docOrigin,
		// A SHA-1 fingerprint (20 bytes) and text that is not hex give no origin.
		"14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42": "",
		"not a fingerprint": "",
		"":                  "",
	} {
		if got := AndroidOrigin(in); got != want {
			t.Errorf("AndroidOrigin(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNativeAppsOf(t *testing.T) {
	clients := []*store.Client{
		{ID: "cli_b", FirstParty: true, IOSAppIDs: []string{"ABCDE12345.com.example.b", "ABCDE12345.com.example.a"},
			AndroidApps: []store.AndroidApp{{PackageName: "com.example.b", SHA256CertFingerprints: []string{seqFingerprint}}}},
		{ID: "cli_a", FirstParty: true, IOSAppIDs: []string{"ABCDE12345.com.example.a"},
			AndroidApps: []store.AndroidApp{
				{PackageName: "com.example.b", SHA256CertFingerprints: []string{docFingerprint, seqFingerprint}},
				{PackageName: "com.example.a", SHA256CertFingerprints: []string{"14:6d:e9:83:c5:73:06:50:d8:ee:b9:95:2f:34:fc:64:16:a0:83:42:e6:1d:be:a8:8a:04:96:b2:3f:cf:44:e5"}},
			}},
		// A client without the first-party flag has no native apps, also if its
		// row has apps.
		{ID: "cli_third", FirstParty: false, IOSAppIDs: []string{"ZZZZZ99999.com.evil"},
			AndroidApps: []store.AndroidApp{{PackageName: "com.evil", SHA256CertFingerprints: []string{seqFingerprint}}}},
	}
	got := nativeAppsOf(clients)
	want := NativeApps{
		IOSAppIDs: []string{"ABCDE12345.com.example.a", "ABCDE12345.com.example.b"},
		Android: []store.AndroidApp{
			{PackageName: "com.example.a", SHA256CertFingerprints: []string{docFingerprint}},
			{PackageName: "com.example.b", SHA256CertFingerprints: []string{seqFingerprint, docFingerprint}},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if o := got.AndroidOrigins(); !reflect.DeepEqual(o, []string{seqOrigin, docOrigin}) {
		t.Fatalf("origins: %v", o)
	}
	empty := nativeAppsOf(nil)
	if empty.IOSAppIDs == nil || empty.Android == nil || len(empty.AndroidOrigins()) != 0 {
		t.Fatalf("no clients: %+v", empty)
	}
}

func TestNativeAppsNilResolver(t *testing.T) {
	var r *Resolver
	apps, err := r.NativeApps(context.Background(), &store.Tenant{ID: "ten_x"})
	if err != nil || len(apps.IOSAppIDs) != 0 || len(apps.Android) != 0 {
		t.Fatalf("nil resolver: %+v %v", apps, err)
	}
}
