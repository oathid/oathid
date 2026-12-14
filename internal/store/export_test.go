package store

// NewQ returns queries that run on db. Tests use it to record the SQL text and the
// arguments of the queries.
func NewQ(db DBTX) *Q { return &Q{db: db} }
