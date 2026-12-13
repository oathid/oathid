package store

import "context"

// CountPendingOutboxByKind counts the outbox entries that wait for delivery, by
// kind, over all tenants. Only the metrics use it: the query has no tenant ID,
// because the gauge is a count for the full process.
func (q *Q) CountPendingOutboxByKind(ctx context.Context) (map[string]int64, error) {
	rows, err := q.db.Query(ctx, `SELECT kind, count(*) FROM outbox
		WHERE delivered_at IS NULL AND failed_at IS NULL GROUP BY kind`)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var kind string
		var n int64
		if err := rows.Scan(&kind, &n); err != nil {
			return nil, err
		}
		out[kind] = n
	}
	return out, rows.Err()
}
