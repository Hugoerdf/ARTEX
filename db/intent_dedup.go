package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// normalizeIntentSummary is the deterministic identity of a planner intent:
// case and whitespace only. Digits and punctuation are kept, so intents that
// differ in a port, count, id or path are different intents and are never
// merged (unlike the stagnation fingerprint, which collapses digits).
func normalizeIntentSummary(summary string) string {
	return strings.Join(strings.Fields(strings.ToLower(summary)), " ")
}

func intentIdentity(expID int64, summary string, anchors []int64) string {
	seen := map[int64]bool{}
	ids := make([]int64, 0, len(anchors))
	for _, a := range anchors {
		if a > 0 && !seen[a] {
			seen[a] = true
			ids = append(ids, a)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(id, 10)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%s", expID, normalizeIntentSummary(summary), strings.Join(parts, ","))))
	return hex.EncodeToString(sum[:])
}

// addIntentDedup inserts an open intent unless an identical active intent
// (open/running/paused, same normalized summary and same anchor set) already
// exists in this exploration, in which case its id is returned. The check
// and insert run in one transaction under an advisory lock keyed by the
// deterministic identity, so concurrent planner rounds and retries cannot
// create duplicates. A finished intent does not block a genuinely new one.
// Only AddPlannerIntent (the planner tool path) reaches this; plain
// AddIntent repeats are legitimate distinct intents and never collapse.
func (s *ExplorationStore) addIntentDedup(payload map[string]any, priority int, anchors []int64, origin string) (int64, error) {
	summary, _ := payload["summary"].(string)
	if normalizeIntentSummary(summary) == "" {
		return s.AddNode("intent", payload, priority, "open", origin, anchors)
	}
	identity := intentIdentity(s.expID, summary, anchors)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(hashtext($1))`, "intent:"+identity); err != nil {
		return 0, err
	}
	rows, err := tx.Query(`
SELECT n.id, COALESCE(n.payload->>'summary',''),
       COALESCE((SELECT array_agg(a.asset_id ORDER BY a.asset_id) FROM exploration_anchors a WHERE a.node_id=n.id), '{}')
FROM exploration_nodes n
WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state IN ('open','running','paused')
ORDER BY n.id`, s.expID)
	if err != nil {
		return 0, err
	}
	var existing int64
	for rows.Next() {
		var id int64
		var sum string
		var anch []int64
		if err := rows.Scan(&id, &sum, pqInt64Array(&anch)); err != nil {
			rows.Close()
			return 0, err
		}
		if intentIdentity(s.expID, sum, anch) == identity {
			existing = id
			break
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if existing > 0 {
		return existing, tx.Commit()
	}
	id, err := s.addNodeTx(tx, "intent", payload, priority, "open", origin, anchors)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// pqInt64Array scans a Postgres bigint[] without importing lib/pq: pgx's
// stdlib driver returns []int64 for bigint arrays, database/sql may hand a
// []byte text form depending on the driver, so accept both.
type int64ArrayScanner struct{ dst *[]int64 }

func pqInt64Array(dst *[]int64) sql.Scanner { return int64ArrayScanner{dst} }

func (a int64ArrayScanner) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*a.dst = nil
	case []int64:
		*a.dst = append((*a.dst)[:0], v...)
	case []byte:
		return a.Scan(string(v))
	case string:
		s := strings.Trim(v, "{}")
		*a.dst = nil
		if s == "" {
			return nil
		}
		for _, part := range strings.Split(s, ",") {
			n, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
			if err != nil {
				return err
			}
			*a.dst = append(*a.dst, n)
		}
	default:
		return fmt.Errorf("unsupported bigint array type %T", src)
	}
	return nil
}
