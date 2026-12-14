- The metric `oathid_forwarded_header_ignored_total` (label `listener`) counts the
  requests with `X-Forwarded-For` from a loopback, private or link-local peer that is
  not in `OATHID_TRUSTED_PROXIES`. After such a request, `GET /health/ready` gives the
  optional list `warnings` with `x_forwarded_for_ignored`.
