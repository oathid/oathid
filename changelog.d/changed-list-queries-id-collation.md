- The queries of the lists use the collation "C" of the text ID columns, and do not
  set a collation of their own. The migration `0003_id_collation` of release 0.2.0
  sets this collation. The order of the lists and the query plans do not change.
  `oathid serve` applies the pending migrations before it starts. Thus an update
  from a release before 0.2.0 also gives the lists in byte order. No operator action
  is necessary.
