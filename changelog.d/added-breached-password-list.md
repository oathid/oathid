- OathID refuses a new password that is in a list of breached passwords. OathID ships
  no list: the command `oathid intel build` makes a signed bundle from the SHA-1 file
  of Pwned Passwords, and `oathid intel keygen` makes the signing keys. The server
  loads the bundles of `OATHID_INTEL_DIR` and examines their signatures with the keys
  of `OATHID_INTEL_PUBLIC_KEYS`. An air-gapped site carries the bundle file.
- The read of one tenant in the Admin API gives the member `warnings`. The code
  `breached_passwords_missing` tells that a flow of the tenant has passwords and no
  list of breached passwords is loaded.
