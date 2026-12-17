package db

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// normalizeIntentSummary is the summary part of a planner intent's identity:
// case and whitespace only. Digits and punctuation are kept, so intents that
// differ in a port, count, id or path are different intents and are never
// merged (unlike the stagnation fingerprint, which collapses digits).
func normalizeIntentSummary(summary string) string {
	return strings.Join(strings.Fields(strings.ToLower(summary)), " ")
}

// Intent identity (delivery E1) is semantic, not summary-only. Two planner
// submissions are the same intent only when every field that changes the
// meaning or the execution matches: normalized summary, anchor assets,
// parent fact/finding provenance, priority, origin, not_before schedule,
// wait_for_lease, gains, consumes, and any other payload key a future
// planner field adds. Collapsing on summary+anchors alone silently dropped
// Planner decisions (a delayed or higher-priority re-plan, a different
// capability contract, different provenance) into whichever row came first.
//
// Priority is part of the identity by explicit rule: a re-plan at a
// different priority is a different intent, never a silent mutation of (or
// silent loss to) the existing row, which may already be running.
//
// Derived payload keys are excluded: not_before is represented by its
// canonical not_before_unix instant, and the *_shadow_warning keys are
// consequences of gate/capability state at submission time, not Planner
// decisions, so a retry after that state changes still dedups.
func intentIdentity(expID int64, payload map[string]any, priority int, anchors []int64, origin string) (string, error) {
	canon, err := canonicalIntentPayload(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintf(h, "%d\x00%d\x00%s\x00%s\x00%s", expID, priority, origin, canon, joinIDs(anchors))
	return hex.EncodeToString(h.Sum(nil)), nil
}

func joinIDs(ids []int64) string {
	seen := map[int64]bool{}
	uniq := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	sort.Slice(uniq, func(i, j int) bool { return uniq[i] < uniq[j] })
	parts := make([]string, len(uniq))
	for i, id := range uniq {
		parts[i] = strconv.FormatInt(id, 10)
	}
	return strings.Join(parts, ",")
}

// canonicalIntentPayload renders the semantic payload deterministically:
// summary normalized, id lists (asset_ids, parent_ids) as sorted sets,
// gains/consumes as sorted sets of canonical JSON values, schedule as the
// not_before_unix instant, derived warnings dropped, every other key kept
// canonical so new semantic fields join the identity automatically.
func canonicalIntentPayload(payload map[string]any) (string, error) {
	out := make(map[string]any, len(payload))
	for k, v := range payload {
		switch k {
		case "summary":
			s, _ := v.(string)
			out[k] = normalizeIntentSummary(s)
		case "not_before":
			// Represented by not_before_unix below.
		case "not_before_unix":
			n, err := canonicalNumber(v)
			if err != nil {
				return "", fmt.Errorf("not_before_unix: %w", err)
			}
			out[k] = n
		case "asset_ids", "parent_ids":
			ids, err := canonicalIDList(v)
			if err != nil {
				return "", fmt.Errorf("%s: %w", k, err)
			}
			if ids != "" {
				out[k] = ids
			}
		case "gains", "consumes":
			set, err := canonicalJSONSet(v)
			if err != nil {
				return "", fmt.Errorf("%s: %w", k, err)
			}
			if set != "" {
				out[k] = set
			}
		case "capability_shadow_warning", "gate_constant_shadow_warning":
			// Derived at submission time; not a Planner decision.
		default:
			c, err := canonicalJSONValue(v)
			if err != nil {
				return "", fmt.Errorf("%s: %w", k, err)
			}
			out[k] = c
		}
	}
	if _, ok := out["not_before_unix"]; !ok {
		if raw, present := payload["not_before"]; present {
			// Rows written before not_before_unix existed, or payloads that
			// bypassed normalizeIntentSchedule: derive the same instant.
			s, _ := raw.(string)
			due, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return "", fmt.Errorf("not_before must be an RFC3339 timestamp with timezone: %w", err)
			}
			sec := due.Unix()
			if due.Nanosecond() != 0 {
				sec++
			}
			out["not_before_unix"] = strconv.FormatInt(sec, 10)
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// canonicalJSONValue round-trips a value through JSON with UseNumber so
// in-memory forms ([]json.RawMessage, []int64, int) and rows read back from
// JSONB ([]any, json.Number) canonicalize identically. Map keys marshal in
// sorted order; numbers normalize through int64 when integral.
func canonicalJSONValue(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return nil, err
	}
	return normalizeJSONNumbers(decoded), nil
}

func normalizeJSONNumbers(v any) any {
	switch t := v.(type) {
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return n
		}
		if f, err := t.Float64(); err == nil {
			return f
		}
		return t.String()
	case map[string]any:
		for k, e := range t {
			t[k] = normalizeJSONNumbers(e)
		}
		return t
	case []any:
		for i, e := range t {
			t[i] = normalizeJSONNumbers(e)
		}
		return t
	default:
		return v
	}
}

func canonicalNumber(v any) (string, error) {
	c, err := canonicalJSONValue(v)
	if err != nil {
		return "", err
	}
	switch n := c.(type) {
	case int64:
		return strconv.FormatInt(n, 10), nil
	case float64:
		return strconv.FormatFloat(n, 'g', -1, 64), nil
	default:
		return "", fmt.Errorf("not a number: %T", v)
	}
}

func canonicalIDList(v any) (string, error) {
	c, err := canonicalJSONValue(v)
	if err != nil {
		return "", err
	}
	items, ok := c.([]any)
	if !ok {
		return "", fmt.Errorf("not a list: %T", v)
	}
	ids := make([]int64, 0, len(items))
	for _, item := range items {
		n, ok := item.(int64)
		if !ok {
			return "", fmt.Errorf("id is not an integer: %v", item)
		}
		ids = append(ids, n)
	}
	return joinIDs(ids), nil
}

// canonicalJSONSet renders gains/consumes as a sorted set: declaration
// order and repeats do not change the capability contract.
func canonicalJSONSet(v any) (string, error) {
	c, err := canonicalJSONValue(v)
	if err != nil {
		return "", err
	}
	items, ok := c.([]any)
	if !ok {
		return "", fmt.Errorf("not a list: %T", v)
	}
	seen := map[string]bool{}
	parts := make([]string, 0, len(items))
	for _, item := range items {
		raw, err := json.Marshal(item)
		if err != nil {
			return "", err
		}
		if !seen[string(raw)] {
			seen[string(raw)] = true
			parts = append(parts, string(raw))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "\x00"), nil
}

// addIntentDedup inserts an open planner intent unless a semantically
// identical active intent (open/running/paused, same intentIdentity) already
// exists in this exploration, in which case its id is returned. The check
// and insert run in one transaction under a 64-bit advisory lock keyed by
// the identity hash, so concurrent planner rounds and retries cannot create
// duplicates; a lock-key collision only serializes unrelated intents, it
// never merges them (identity comparison is exact). A finished intent does
// not block a genuinely new one. Only AddPlannerIntent (the planner tool
// path) reaches this; plain AddIntent repeats are legitimate distinct
// intents and never collapse.
//
// Provenance is part of the same transaction: parent fact/finding edges are
// inserted with the node, and on a dedup hit any missing parent edge is
// unioned in deliberately. Link failures abort the whole submission instead
// of being ignored, so an intent never exists without its claimed lineage.
func (s *ExplorationStore) addIntentDedup(payload map[string]any, priority int, anchors, parents []int64, origin string) (int64, error) {
	summary, _ := payload["summary"].(string)
	if normalizeIntentSummary(summary) == "" {
		return s.insertPlannerIntent(payload, priority, anchors, parents, origin)
	}
	identity, err := intentIdentity(s.expID, payload, priority, anchors, origin)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	lockKey := int64(binary.BigEndian.Uint64(mustHex(identity)[:8]))
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return 0, err
	}
	rows, err := tx.Query(`
SELECT n.id, n.payload::text, n.priority, COALESCE(n.origin,''),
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
		var rawPayload, rowOrigin string
		var rowPriority int
		var anch []int64
		if err := rows.Scan(&id, &rawPayload, &rowPriority, &rowOrigin, pqInt64Array(&anch)); err != nil {
			rows.Close()
			return 0, err
		}
		var rowPayload map[string]any
		dec := json.NewDecoder(strings.NewReader(rawPayload))
		dec.UseNumber()
		if err := dec.Decode(&rowPayload); err != nil {
			rows.Close()
			return 0, fmt.Errorf("intent %d payload: %w", id, err)
		}
		rowIdentity, err := intentIdentity(s.expID, rowPayload, rowPriority, anch, rowOrigin)
		if err != nil {
			rows.Close()
			return 0, err
		}
		if rowIdentity == identity {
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
		if err := linkIntentParentsTx(tx, s.expID, existing, parents); err != nil {
			return 0, err
		}
		return existing, tx.Commit()
	}
	id, err := s.addNodeTx(tx, "intent", payload, priority, "open", origin, anchors)
	if err != nil {
		return 0, err
	}
	if err := linkIntentParentsTx(tx, s.expID, id, parents); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err) // identity is hex by construction
	}
	return b
}

func linkIntentParentsTx(tx *sql.Tx, expID, intentID int64, parents []int64) error {
	for _, parent := range parents {
		if parent <= 0 {
			continue
		}
		if _, err := tx.Exec(`
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, expID, parent, RelDerivedFrom, intentID); err != nil {
			return fmt.Errorf("link parent %d to intent %d: %w", parent, intentID, err)
		}
	}
	return nil
}

// insertPlannerIntent creates the node and its provenance edges atomically,
// without dedup (empty-summary submissions the planner tool rejects earlier
// anyway keep their previous never-collapse behaviour).
func (s *ExplorationStore) insertPlannerIntent(payload map[string]any, priority int, anchors, parents []int64, origin string) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	id, err := s.addNodeTx(tx, "intent", payload, priority, "open", origin, anchors)
	if err != nil {
		return 0, err
	}
	if err := linkIntentParentsTx(tx, s.expID, id, parents); err != nil {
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
