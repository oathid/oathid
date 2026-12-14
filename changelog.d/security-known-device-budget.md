- During an attack on an email address, its owner keeps email codes on a known device.
  After each sign-in in a browser, OathID sets the device cookie
  `__Host-oathid_device` (`oathid_device` with an `http` issuer) for 365 days. A
  browser with a valid device cookie of the identity of the address uses the counters
  of the device for these rules:
  - the wait between codes
  - the delay after incorrect codes
  - the `identifier_velocity` count.
- The block of a source after incorrect codes does not stop a known device. The codes
  and the incorrect codes of the device do not count for the shared budget of the
  address. They also do not count for the source. The limit of 5 tries for each code
  stays.
- A device has a budget of the same size as an address: at most 19 codes and 95
  guesses in 24 hours. Each new sign-in in the same browser gives the device a new
  secret, thus a stolen copy of the previous cookie stops. A forged, unknown,
  expired, revoked or foreign device cookie gets the shared budget. A code to a new
  address (the change of the email address) always uses the shared budget. The
  unlock of the Admin API also removes the counters of the devices of the identity.
