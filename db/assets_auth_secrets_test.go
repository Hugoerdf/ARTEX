package db

import (
	"encoding/json"
	"strings"
	"testing"
)

// Canary: a discovered password must not appear in the persisted value, the
// merge must dedupe like the old SQL DISTINCT ON, and the round trip must
// preserve every entry.
func TestMergedSealedAuthCanaryAndMerge(t *testing.T) {
	canary := "canary-password-9f27"
	first, err := mergedSealedAuth("[]", []map[string]any{
		{"type": "basic", "username": "admin", "password": canary},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !isSealed(colAssetAuth, first) || strings.Contains(first, canary) || strings.Contains(first, `"admin"`) {
		t.Fatalf("auth not sealed / canary leaked: %s", first)
	}
	// Same entry again (dedup) plus a new one: still 2 entries total.
	merged, err := mergedSealedAuth(first, []map[string]any{
		{"password": canary, "username": "admin", "type": "basic"},
		{"type": "bearer", "token": "tok-canary-41"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(merged, canary) || strings.Contains(merged, "tok-canary-41") {
		t.Fatalf("canary leaked after merge: %s", merged)
	}
	plain, err := openSecret(colAssetAuth, merged)
	if err != nil {
		t.Fatal(err)
	}
	var items []map[string]any
	if err := json.Unmarshal([]byte(plain), &items); err != nil || len(items) != 2 {
		t.Fatalf("round trip: %d items, err %v, plain %s", len(items), err, plain)
	}
	if items[0]["password"] != canary || items[1]["token"] != "tok-canary-41" {
		t.Fatalf("round trip lost credentials: %s", plain)
	}
}

// Legacy plaintext rows (pre-backfill) merge and come back sealed; an empty
// auth stays the plain empty array.
func TestMergedSealedAuthLegacyAndEmpty(t *testing.T) {
	legacy := `[{"username":"root","password":"legacy-canary-7"}]`
	out, err := mergedSealedAuth(legacy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !isSealed(colAssetAuth, out) || strings.Contains(out, "legacy-canary-7") {
		t.Fatalf("legacy row not sealed on upsert: %s", out)
	}
	plain, err := openSecret(colAssetAuth, legacy) // read path before backfill
	if err != nil || plain != legacy {
		t.Fatalf("legacy read: %q %v", plain, err)
	}
	if out, err := mergedSealedAuth("[]", nil); err != nil || out != "[]" {
		t.Fatalf("empty auth: %q %v", out, err)
	}
}

// assets.auth must be registered for backfill, key check and rotation.
func TestAssetAuthRegisteredAsSecretColumn(t *testing.T) {
	for _, c := range secretColumns {
		if c == colAssetAuth {
			if c.aad() != "assets.auth" || !c.json {
				t.Fatalf("colAssetAuth: %+v", c)
			}
			return
		}
	}
	t.Fatal("colAssetAuth missing from secretColumns")
}
