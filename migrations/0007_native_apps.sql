-- Native apps of a client, for passkeys in native apps (issue #156, SDK plan
-- decision D-10). The server makes the files /.well-known/apple-app-site-association
-- and /.well-known/assetlinks.json from these columns, and the WebAuthn check accepts
-- the Android origin of each Android app. Only first-party clients use them.
--
-- ios_app_ids are the app IDs of the iOS apps: "<Team ID>.<bundle ID>". They are
-- IDs, thus they use the collation "C" (see 0001_init.sql).
-- android_apps is a JSON array of objects with the members package_name and
-- sha256_cert_fingerprints, as in assetlinks.json.
--
-- Compatibility: the queries of the previous release name their columns, and its
-- INSERT gives the new columns their defaults. The columns have constant defaults,
-- thus the ALTER does not rewrite the table. The lock timeout stops the migration if
-- it waits too long for the lock of the table.

SET LOCAL lock_timeout = '5s';

ALTER TABLE clients ADD COLUMN ios_app_ids text[] COLLATE "C" NOT NULL DEFAULT '{}';
ALTER TABLE clients ADD COLUMN android_apps jsonb NOT NULL DEFAULT '[]';
