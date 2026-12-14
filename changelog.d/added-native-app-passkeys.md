- Native apps can use the passkeys of a tenant. A first-party client has the new
  fields `ios_app_ids` and `android_apps` in the Admin API. The server serves
  `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json` with
  the apps of the first-party clients of the tenant. The WebAuthn check accepts the
  origin `android:apk-key-hash:` of each Android app, together with the web origins.
  The guide `docs/how-to/native-app-passkeys.md` gives the steps.
