- `GET /v1/devices` lists the known devices of the current identity, and
  `DELETE /v1/devices/{device_id}` revokes one of them (with the header
  `X-OathID-CSRF` in browser mode). The audit event of a revocation is
  `device.revoked`. An identity has at most 50 active devices: a new device revokes
  the device with the oldest last use.
- The data export of an identity has the list `devices`. The deletion of an identity
  removes its devices and the counters of its devices.
- The metric `oathid_device_cookie_checks_total` counts the device cookies that the
  flows examine, by `result` (`valid`, `invalid`, `revoked`, `expired`, `mismatch`).
