- The periodic cleanup of the worker did not run: each run stopped with a database
  error. The cleanup removes these items again:
  - the expired flows, authorization requests, refresh tokens and client assertions
  - the risk signals after one day
  - the outbox entries after 7 days, when they are delivered or stopped
  - the stored idempotent responses after 24 hours.
