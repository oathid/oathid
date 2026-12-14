# Use passkeys in native apps

This guide shows how an iOS app and an Android app use the passkeys of a tenant. The
app does the passkey ceremony of a `passkey` node with the API of the platform. The
Swift SDK and the Kotlin SDK do this ceremony.

The platform lets an app use the passkeys of a domain only if the domain names the app:

| Platform | File on the domain | Content |
|---|---|---|
| iOS | `/.well-known/apple-app-site-association` | The service `webcredentials` with the app IDs |
| Android | `/.well-known/assetlinks.json` | The relation `delegate_permission/common.get_login_creds` with the package name and the certificate fingerprints |

OathID makes the two files from the native apps of the first-party clients of the
tenant. The WebAuthn check of the tenant also accepts the origin of each Android app.

## Before you start

- The client must have the first-party flag. Only a first-party client can start a
  native flow. A client without the flag cannot have native apps.
- Apple and Google read the files only at the root of the domain of the relying party
  (the RP ID). OathID serves the files at the root of the host of the issuer:
  `https://{host}/.well-known/...`.
  - A tenant with its own domain gets its files there.
  - A tenant with the `/t/{slug}` prefix shares its host with other tenants. Use a
    tenant domain for passkeys in native apps.
  - If the tenant value `webauthn.rp_id` is a different domain, for example the
    parent domain, put the two files on that domain. Copy them from OathID.

## 1. Get the values of the apps

- **iOS.** The app ID is the Team ID and the bundle ID, with a period between them:
  `ABCDE12345.com.example.app`. The Apple Developer account gives the Team ID.
- **Android.** Get the package name and the SHA-256 fingerprint of each signing
  certificate. If Google Play signs the app, use the certificate of the app signing
  key in Play Console. For a key store of your own, use this command:

  ```bash
  keytool -list -v -keystore release.jks -alias release
  ```

  The fingerprint has 32 bytes in hex, with a colon between two bytes.

## 2. Add the apps to the client

Send the apps in `ios_app_ids` and `android_apps` of the client:

```bash
curl -X PATCH "https://admin.example.com/admin/v1/tenants/$TENANT/clients/cli_mobile" \
  -H "Authorization: Bearer $OATHID_API_KEY" \
  -H "Content-Type: application/merge-patch+json" \
  -H "If-Match: \"v3\"" \
  -d '{
    "ios_app_ids": ["ABCDE12345.com.example.app"],
    "android_apps": [{
      "package_name": "com.example.app",
      "sha256_cert_fingerprints": ["14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"]
    }]
  }'
```

A client has a maximum of 20 iOS apps and 20 Android apps. An Android app has a
maximum of 10 fingerprints.

## 3. Examine the files

```bash
curl -i https://login.example.com/.well-known/apple-app-site-association
```

```bash
curl -i https://login.example.com/.well-known/assetlinks.json
```

Each response has the status 200 and the media type `application/json`, without a
redirect. The files have the apps of all first-party clients of the tenant. After a
change of a client, the files change in a maximum of 10 seconds. The responses have
`Cache-Control: public, max-age=300`. Apple and Google also keep copies of the files
for some time.

## 4. Configure the apps

- **iOS.** Add the associated domain `webcredentials:login.example.com` to the
  entitlements of the app. Associated domains are available only with a membership of
  the Apple Developer Program.
- **Android.** Credential Manager reads `assetlinks.json` of the RP ID. No other
  configuration of the app is necessary for passkeys.

## Origins of the WebAuthn check

An Android app sends the origin `android:apk-key-hash:` with the base64url form of the
SHA-256 fingerprint, without padding. The WebAuthn check of the tenant accepts these
origins:

- The web origins: the tenant value `webauthn.origins`, or the origins of the issuer
  and of the UI URL if that value is empty.
- The origin of each fingerprint of the Android apps of the first-party clients.

Thus you do not add the Android origins to `webauthn.origins`. If you set
`webauthn.origins`, it must contain each web origin, because it replaces the default
web origins. An iOS app sends the origin `https://` and the RP ID, which is a web
origin.
