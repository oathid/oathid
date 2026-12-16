- OathID writes the copy of an event `api_key.created` or `api_key.revoked` in a
  tenant without the IP address and the trace ID. The audit record of the install
  keeps these values. The copies from before this release keep the values in the
  database. The audit lists of a tenant do not show them. The audit lists show the
  same events as before.
