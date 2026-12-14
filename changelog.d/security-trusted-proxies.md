- OathID reads `X-Forwarded-For` only from a TCP peer in the new list
  `OATHID_TRUSTED_PROXIES` (default: empty). Before, OathID read it from each peer
  on a loopback, private or link-local address. Thus a client on such an address
  could select its address, for example to escape a block of the risk engine or a
  rate limit. The risk engine, the rate limits and the audit events use the same
  client address. With a trusted peer, the client address is the rightmost address
  of the header that is not in the list. If the header comes from a loopback,
  private or link-local peer that is not in the list, OathID logs one warning.
