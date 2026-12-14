- The cleanup of the worker deletes in batches of 1,000 rows. It waits 50 milliseconds
  between two batches of one table, and each batch has a time limit of 30 seconds.
  Thus one long statement does not hold locks or write much WAL on a large database.
  One run deletes at most 1,000 batches for each table. Thus the first cleanup after
  the upgrade deletes the expired rows of all earlier runs in batches, over one or
  more runs. An error of one table does not stop the cleanup of the other tables. The
  cleanup stops when the process stops. The repair of the signing keys runs before the
  deletes.
