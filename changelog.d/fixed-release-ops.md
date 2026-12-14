- An image that you build with `deploy/oathid.Dockerfile` or with the Compose stack
  shows its version, commit and build date. Set them with the build arguments
  `VERSION`, `COMMIT` and `DATE`, or with `OATHID_VERSION`, `OATHID_COMMIT` and
  `OATHID_DATE` in Compose. `oathid version` shows them, and the OCI labels have the
  same values. Without these values, the version is `dev`, also in a binary that
  `go build` makes without `-ldflags`.
