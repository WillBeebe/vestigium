package vestigium_test

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/vestigium"
)

func mustTime(t *testing.T, raw string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		t.Fatalf("parse time %q: %v", raw, err)
	}
	return parsed.UTC()
}

func TestAddProvenanceAndPersistReopen(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")

	g := vestigium.New()

	// Uppercase hex SHA-256 should be accepted and normalized to lowercase.
	rootDigestUpper := strings.ToUpper(vestigium.DigestString("root-evidence"))
	root, err := g.Add(vestigium.ClaimInput{
		ID:             "root",
		Statement:      "Primary source dataset verified",
		EvidenceSHA256: rootDigestUpper,
		Author:         "collector-agent",
		Confidence:     0.95,
		Expiry:         exp,
	}, t0)
	if err != nil {
		t.Fatalf("add root: %v", err)
	}
	if root.EvidenceSHA256 != strings.ToLower(rootDigestUpper) {
		t.Fatalf("expected lowercase sha256, got %q", root.EvidenceSHA256)
	}
	if root.Revision != 1 {
		t.Fatalf("expected revision 1, got %d", root.Revision)
	}

	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "mid-a",
		EvidenceSHA256: vestigium.DigestString("mid-a-evidence"),
		Author:         "analyst-a",
		Dependencies:   []string{"root"},
		Confidence:     0.9,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("add mid-a: %v", err)
	}
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "mid-b",
		EvidenceSHA256: vestigium.DigestString("mid-b-evidence"),
		Author:         "analyst-b",
		Dependencies:   []string{"root"},
		Confidence:     0.88,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("add mid-b: %v", err)
	}
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "diamond-leaf",
		EvidenceSHA256: vestigium.DigestString("leaf-evidence"),
		Author:         "synthesizer",
		Dependencies:   []string{"mid-b", "mid-a"},
		Confidence:     0.85,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("add diamond-leaf: %v", err)
	}

	graphPath := filepath.Join(t.TempDir(), "nested", "memory.json")
	if err := vestigium.Save(graphPath, g); err != nil {
		t.Fatalf("save graph: %v", err)
	}

	// Ensure no leftover temp files exist in parent directory.
	entries, err := os.ReadDir(filepath.Dir(graphPath))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "memory.json" {
		t.Fatalf("unexpected files after atomic save: %v", entries)
	}

	// Verify schema version on disk.
	raw, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	var disk struct {
		Schema string            `json:"schema"`
		Claims []vestigium.Claim `json:"claims"`
	}
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatalf("unmarshal disk json: %v", err)
	}
	if disk.Schema != vestigium.SchemaVersion {
		t.Fatalf("schema = %q, want %q", disk.Schema, vestigium.SchemaVersion)
	}
	if len(disk.Claims) != 4 {
		t.Fatalf("claims len = %d, want 4", len(disk.Claims))
	}

	reopened, err := vestigium.Load(graphPath)
	if err != nil {
		t.Fatalf("load graph: %v", err)
	}
	if reopened.Len() != 4 {
		t.Fatalf("reopened len = %d, want 4", reopened.Len())
	}

	prov, err := reopened.Provenance("diamond-leaf", t0)
	if err != nil {
		t.Fatalf("provenance: %v", err)
	}
	if prov.Stale || prov.Expired {
		t.Fatalf("expected fresh diamond-leaf, got stale=%v expired=%v", prov.Stale, prov.Expired)
	}
	if prov.Depth != 2 {
		t.Fatalf("depth = %d, want 2", prov.Depth)
	}
	if !slices.Equal(prov.DirectDependencies, []string{"mid-a", "mid-b"}) {
		t.Fatalf("direct deps = %v, want [mid-a mid-b]", prov.DirectDependencies)
	}
	if len(prov.Ancestors) != 3 {
		t.Fatalf("ancestors len = %d, want 3", len(prov.Ancestors))
	}
	if prov.Ancestors[0].ID != "root" || prov.Ancestors[1].ID != "mid-a" || prov.Ancestors[2].ID != "mid-b" {
		t.Fatalf("unexpected ancestor order: %+v", prov.Ancestors)
	}
	if prov.Ancestors[1].SnapshotRevision != 1 || prov.Ancestors[2].SnapshotRevision != 1 {
		t.Fatalf("expected direct dependency snapshots on provenance nodes: %+v", prov.Ancestors)
	}
	if len(prov.Edges) != 4 {
		t.Fatalf("edges len = %d, want 4", len(prov.Edges))
	}
}

func TestUpstreamRevisionTransitiveInvalidationAndRevalidation(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	t1 := mustTime(t, "2026-12-13T10:15:00Z")
	t2 := mustTime(t, "2026-12-13T10:30:00Z")
	t3 := mustTime(t, "2026-12-13T10:45:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")

	g := vestigium.New()
	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "upstream",
		EvidenceSHA256: vestigium.DigestString("v1"),
		Author:         "agent-1",
		Confidence:     0.95,
		Expiry:         exp,
	}, t0)
	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "mid",
		EvidenceSHA256: vestigium.DigestString("mid-v1"),
		Author:         "agent-2",
		Dependencies:   []string{"upstream"},
		Confidence:     0.90,
		Expiry:         exp,
	}, t0)
	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "leaf",
		EvidenceSHA256: vestigium.DigestString("leaf-v1"),
		Author:         "agent-3",
		Dependencies:   []string{"mid"},
		Confidence:     0.85,
		Expiry:         exp,
	}, t0)
	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "unrelated",
		EvidenceSHA256: vestigium.DigestString("side-v1"),
		Author:         "agent-4",
		Confidence:     0.99,
		Expiry:         exp,
	}, t0)

	newDigest := vestigium.DigestString("v2")
	res, err := g.Revise(vestigium.ClaimRevision{
		ID:             "upstream",
		EvidenceSHA256: &newDigest,
	}, t1)
	if err != nil {
		t.Fatalf("revise upstream: %v", err)
	}
	if res.Claim.Revision != 2 || res.PreviousRevision != 1 {
		t.Fatalf("unexpected revision transition: %+v", res)
	}
	if !slices.Equal(res.InvalidatedDependents, []string{"mid", "leaf"}) {
		t.Fatalf("invalidated = %v, want [mid leaf]", res.InvalidatedDependents)
	}

	// Persist and reopen to verify revision-driven staleness survives disk round-trip.
	path := filepath.Join(t.TempDir(), "state.json")
	if err := vestigium.Save(path, g); err != nil {
		t.Fatalf("save: %v", err)
	}
	g, err = vestigium.Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}

	queue, err := g.RevalidationQueue(t1)
	if err != nil {
		t.Fatalf("queue: %v", err)
	}
	if len(queue) != 2 {
		t.Fatalf("queue len = %d, want 2", len(queue))
	}
	if queue[0].ClaimID != "mid" || queue[0].Priority != 1 || queue[0].Depth != 1 {
		t.Fatalf("queue[0] = %+v, want mid depth 1", queue[0])
	}
	if len(queue[0].BlockingDependencies) != 0 {
		t.Fatalf("mid should have no blocking stale deps, got %v", queue[0].BlockingDependencies)
	}
	if queue[1].ClaimID != "leaf" || queue[1].Priority != 2 || queue[1].Depth != 2 {
		t.Fatalf("queue[1] = %+v, want leaf depth 2", queue[1])
	}
	if !slices.Equal(queue[1].BlockingDependencies, []string{"mid"}) {
		t.Fatalf("leaf blocking deps = %v, want [mid]", queue[1].BlockingDependencies)
	}

	// Revalidate mid against upstream@rev2; mid becomes fresh while leaf stays stale.
	midV2 := vestigium.DigestString("mid-v2")
	if _, err := g.Revise(vestigium.ClaimRevision{
		ID:             "mid",
		EvidenceSHA256: &midV2,
	}, t2); err != nil {
		t.Fatalf("revise mid: %v", err)
	}
	queue2, err := g.RevalidationQueue(t2)
	if err != nil {
		t.Fatalf("queue2: %v", err)
	}
	if len(queue2) != 1 || queue2[0].ClaimID != "leaf" {
		t.Fatalf("queue2 = %+v, want only [leaf]", queue2)
	}
	if queue2[0].Reasons[0].Kind != vestigium.ReasonUpstreamRevised || queue2[0].Reasons[0].SourceID != "mid" {
		t.Fatalf("leaf reason after mid revalidation = %+v, want upstream_revised from mid", queue2[0].Reasons)
	}

	// Revalidate leaf with unchanged digest (re-attestation) clears queue completely.
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "leaf"}, t3); err != nil {
		t.Fatalf("revalidate leaf: %v", err)
	}
	queue3, err := g.RevalidationQueue(t3)
	if err != nil {
		t.Fatalf("queue3: %v", err)
	}
	if len(queue3) != 0 {
		t.Fatalf("expected empty queue after revalidating leaf, got %+v", queue3)
	}
}

func TestExpiryTransitiveStalenessAndQueueOrdering(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	g := vestigium.New()

	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "early-root",
		EvidenceSHA256: vestigium.DigestString("early"),
		Author:         "a",
		Confidence:     0.9,
		Expiry:         mustTime(t, "2026-12-13T11:00:00Z"),
	}, t0)
	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "source-root",
		EvidenceSHA256: vestigium.DigestString("src"),
		Author:         "a",
		Confidence:     0.9,
		Expiry:         mustTime(t, "2026-12-13T12:00:00Z"),
	}, t0)
	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "mid-claim",
		EvidenceSHA256: vestigium.DigestString("mid"),
		Author:         "b",
		Dependencies:   []string{"source-root"},
		Confidence:     0.8,
		Expiry:         mustTime(t, "2026-12-13T20:00:00Z"),
	}, t0)
	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "leaf-claim",
		EvidenceSHA256: vestigium.DigestString("leaf"),
		Author:         "c",
		Dependencies:   []string{"mid-claim"},
		Confidence:     0.7,
		Expiry:         mustTime(t, "2026-12-13T20:00:00Z"),
	}, t0)

	// 1ns before early-root expiry: nothing stale.
	beforeEarly := mustTime(t, "2026-12-13T10:59:59.999999999Z")
	q0, err := g.RevalidationQueue(beforeEarly)
	if err != nil {
		t.Fatalf("queue before expiry: %v", err)
	}
	if len(q0) != 0 {
		t.Fatalf("expected 0 stale claims before expiry, got %d", len(q0))
	}

	// Exactly at early-root expiry: only early-root is stale.
	atEarly := mustTime(t, "2026-12-13T11:00:00Z")
	q1, err := g.RevalidationQueue(atEarly)
	if err != nil {
		t.Fatalf("queue at early expiry: %v", err)
	}
	if len(q1) != 1 || q1[0].ClaimID != "early-root" || !q1[0].Expired {
		t.Fatalf("expected only expired early-root, got %+v", q1)
	}

	// At source-root expiry: early-root (depth 0, 11:00), source-root (depth 0, 12:00),
	// mid-claim (depth 1), leaf-claim (depth 2).
	atSource := mustTime(t, "2026-12-13T12:00:00Z")
	q2, err := g.RevalidationQueue(atSource)
	if err != nil {
		t.Fatalf("queue at source expiry: %v", err)
	}
	gotIDs := make([]string, 0, len(q2))
	for _, item := range q2 {
		gotIDs = append(gotIDs, item.ClaimID)
	}
	wantIDs := []string{"early-root", "source-root", "mid-claim", "leaf-claim"}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("queue order = %v, want %v", gotIDs, wantIDs)
	}
	if q2[3].Reasons[0].Kind != vestigium.ReasonUpstreamExpired || q2[3].Reasons[0].SourceID != "source-root" || q2[3].Reasons[0].ViaID != "mid-claim" {
		t.Fatalf("unexpected transitive expiry reason on leaf: %+v", q2[3].Reasons)
	}

	staleStatuses, err := g.StaleAt(atSource)
	if err != nil {
		t.Fatalf("stale at: %v", err)
	}
	if len(staleStatuses) != 4 {
		t.Fatalf("stale statuses len = %d, want 4", len(staleStatuses))
	}
}

func TestSnapshotMismatchDetectedAfterExternalEdit(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")

	g := vestigium.New()
	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "a",
		EvidenceSHA256: vestigium.DigestString("a-v1"),
		Author:         "agent",
		Confidence:     0.9,
		Expiry:         exp,
	}, t0)
	_, _ = g.Add(vestigium.ClaimInput{
		ID:             "b",
		EvidenceSHA256: vestigium.DigestString("b-v1"),
		Author:         "agent",
		Dependencies:   []string{"a"},
		Confidence:     0.9,
		Expiry:         exp,
	}, t0)

	raw, err := vestigium.MarshalJSONGraph(g)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Replace only claim a's current evidence_sha256 in the persisted JSON without marking b stale.
	tampered := strings.Replace(string(raw), vestigium.DigestString("a-v1"), vestigium.DigestString("a-tampered"), 1)
	reopened, err := vestigium.UnmarshalJSONGraph([]byte(tampered))
	if err != nil {
		t.Fatalf("unmarshal tampered: %v", err)
	}
	q, err := reopened.RevalidationQueue(t0)
	if err != nil {
		t.Fatalf("queue: %v", err)
	}
	if len(q) != 1 || q[0].ClaimID != "b" || q[0].Reasons[0].Kind != vestigium.ReasonUpstreamRevised {
		t.Fatalf("expected snapshot mismatch to flag b stale, got %+v", q)
	}
}

func TestRejectCyclesOnAddReviseAndLoad(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")
	sha := vestigium.DigestString("ev")

	g := vestigium.New()

	// Self-dependency on Add.
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "self",
		EvidenceSHA256: sha,
		Author:         "a",
		Dependencies:   []string{"self"},
		Confidence:     0.5,
		Expiry:         exp,
	}, t0); !errors.Is(err, vestigium.ErrCycle) {
		t.Fatalf("expected ErrCycle for self-dependency, got %v", err)
	}

	_, _ = g.Add(vestigium.ClaimInput{ID: "a", EvidenceSHA256: sha, Author: "u", Confidence: 0.9, Expiry: exp}, t0)
	_, _ = g.Add(vestigium.ClaimInput{ID: "b", EvidenceSHA256: sha, Author: "u", Dependencies: []string{"a"}, Confidence: 0.9, Expiry: exp}, t0)
	_, _ = g.Add(vestigium.ClaimInput{ID: "c", EvidenceSHA256: sha, Author: "u", Dependencies: []string{"b"}, Confidence: 0.9, Expiry: exp}, t0)

	// 3-node cycle via Revise: making a depend on c must fail without mutating a.
	badDeps := []string{"c"}
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "a", Dependencies: &badDeps}, t0.Add(time.Minute)); !errors.Is(err, vestigium.ErrCycle) {
		t.Fatalf("expected ErrCycle on 3-node cycle revise, got %v", err)
	}
	aClaim, ok := g.Get("a")
	if !ok || aClaim.Revision != 1 || len(aClaim.Dependencies) != 0 {
		t.Fatalf("failed cycle revise mutated claim a: %+v", aClaim)
	}

	// Self-cycle via Revise.
	selfDep := []string{"a"}
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "a", Dependencies: &selfDep}, t0.Add(time.Minute)); !errors.Is(err, vestigium.ErrCycle) {
		t.Fatalf("expected ErrCycle on self revise, got %v", err)
	}

	// Cycle in persisted JSON rejected on Load / Unmarshal.
	cyclicJSON := `{
  "schema": "vestigium/v1",
  "claims": [
    {
      "id": "x",
      "evidence_sha256": "` + sha + `",
      "author": "u",
      "dependencies": ["y"],
      "confidence": 0.8,
      "expiry": "2026-12-14T10:00:00Z",
      "revision": 1,
      "created_at": "2026-12-13T10:00:00Z",
      "updated_at": "2026-12-13T10:00:00Z",
      "stale": false
    },
    {
      "id": "y",
      "evidence_sha256": "` + sha + `",
      "author": "u",
      "dependencies": ["x"],
      "confidence": 0.8,
      "expiry": "2026-12-14T10:00:00Z",
      "revision": 1,
      "created_at": "2026-12-13T10:00:00Z",
      "updated_at": "2026-12-13T10:00:00Z",
      "stale": false
    }
  ]
}`
	if _, err := vestigium.UnmarshalJSONGraph([]byte(cyclicJSON)); !errors.Is(err, vestigium.ErrCycle) {
		t.Fatalf("expected ErrCycle on loading cyclic JSON, got %v", err)
	}
}

func TestRejectMissingReferencesAndInvalidInputs(t *testing.T) {
	t0 := mustTime(t, "2026-12-13T10:00:00Z")
	exp := mustTime(t, "2026-12-14T10:00:00Z")
	sha := vestigium.DigestString("valid")

	g := vestigium.New()
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "base",
		EvidenceSHA256: sha,
		Author:         "author",
		Confidence:     0.8,
		Expiry:         exp,
	}, t0); err != nil {
		t.Fatalf("add base: %v", err)
	}

	cases := []struct {
		name string
		in   vestigium.ClaimInput
		now  time.Time
		want error
	}{
		{"zero_now", vestigium.ClaimInput{ID: "c1", EvidenceSHA256: sha, Author: "a", Confidence: 0.5, Expiry: exp}, time.Time{}, vestigium.ErrInvalidTime},
		{"empty_id", vestigium.ClaimInput{ID: "", EvidenceSHA256: sha, Author: "a", Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"bad_id_space", vestigium.ClaimInput{ID: "bad id", EvidenceSHA256: sha, Author: "a", Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"bad_id_comma", vestigium.ClaimInput{ID: "bad,id", EvidenceSHA256: sha, Author: "a", Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"bad_id_leading_dash", vestigium.ClaimInput{ID: "-bad", EvidenceSHA256: sha, Author: "a", Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"duplicate_id", vestigium.ClaimInput{ID: "base", EvidenceSHA256: sha, Author: "a", Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrDuplicateClaim},
		{"short_sha", vestigium.ClaimInput{ID: "c2", EvidenceSHA256: "deadbeef", Author: "a", Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"non_hex_sha", vestigium.ClaimInput{ID: "c3", EvidenceSHA256: strings.Repeat("z", 64), Author: "a", Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"empty_author", vestigium.ClaimInput{ID: "c4", EvidenceSHA256: sha, Author: "   ", Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"control_author", vestigium.ClaimInput{ID: "c5", EvidenceSHA256: sha, Author: "bad\nauthor", Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"negative_conf", vestigium.ClaimInput{ID: "c6", EvidenceSHA256: sha, Author: "a", Confidence: -0.01, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"over_one_conf", vestigium.ClaimInput{ID: "c7", EvidenceSHA256: sha, Author: "a", Confidence: 1.01, Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"nan_conf", vestigium.ClaimInput{ID: "c8", EvidenceSHA256: sha, Author: "a", Confidence: math.NaN(), Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"inf_conf", vestigium.ClaimInput{ID: "c9", EvidenceSHA256: sha, Author: "a", Confidence: math.Inf(1), Expiry: exp}, t0, vestigium.ErrInvalidInput},
		{"zero_expiry", vestigium.ClaimInput{ID: "c10", EvidenceSHA256: sha, Author: "a", Confidence: 0.5, Expiry: time.Time{}}, t0, vestigium.ErrInvalidInput},
		{"missing_dep", vestigium.ClaimInput{ID: "c11", EvidenceSHA256: sha, Author: "a", Dependencies: []string{"does-not-exist"}, Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrMissingReference},
		{"duplicate_dep", vestigium.ClaimInput{ID: "c12", EvidenceSHA256: sha, Author: "a", Dependencies: []string{"base", "base"}, Confidence: 0.5, Expiry: exp}, t0, vestigium.ErrInvalidInput},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := g.Add(tc.in, tc.now)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Add(%s) err = %v, want %v", tc.name, err, tc.want)
			}
		})
	}

	// Missing claim errors on Revise and Provenance.
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "ghost"}, t0); !errors.Is(err, vestigium.ErrClaimNotFound) {
		t.Fatalf("revise ghost err = %v, want ErrClaimNotFound", err)
	}
	if _, err := g.Provenance("ghost", t0); !errors.Is(err, vestigium.ErrClaimNotFound) {
		t.Fatalf("provenance ghost err = %v, want ErrClaimNotFound", err)
	}
	// Missing dependency on Revise.
	missingDeps := []string{"ghost"}
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "base", Dependencies: &missingDeps}, t0); !errors.Is(err, vestigium.ErrMissingReference) {
		t.Fatalf("revise missing dep err = %v, want ErrMissingReference", err)
	}
	// Zero now on query methods.
	if _, err := g.RevalidationQueue(time.Time{}); !errors.Is(err, vestigium.ErrInvalidTime) {
		t.Fatalf("RevalidationQueue(zero) err = %v, want ErrInvalidTime", err)
	}
	if _, err := g.Provenance("base", time.Time{}); !errors.Is(err, vestigium.ErrInvalidTime) {
		t.Fatalf("Provenance(zero) err = %v, want ErrInvalidTime", err)
	}
}

func TestRejectCorruptAndUnsupportedPersistedGraphs(t *testing.T) {
	sha := vestigium.DigestString("ok")

	badPayloads := []struct {
		name string
		raw  string
		want error
	}{
		{"empty", "", vestigium.ErrCorruptGraph},
		{"not_json", "{broken", vestigium.ErrCorruptGraph},
		{"unknown_field", `{"schema":"vestigium/v1","extra":1,"claims":[]}`, vestigium.ErrCorruptGraph},
		{"trailing_garbage", `{"schema":"vestigium/v1","claims":[]} {"extra":true}`, vestigium.ErrCorruptGraph},
		{"wrong_schema", `{"schema":"vestigium/v99","claims":[]}`, vestigium.ErrUnsupportedSchema},
		{"missing_schema", `{"claims":[]}`, vestigium.ErrUnsupportedSchema},
		{"dangling_dep", `{"schema":"vestigium/v1","claims":[{"id":"a","evidence_sha256":"` + sha + `","author":"u","dependencies":["missing"],"confidence":0.9,"expiry":"2026-12-14T00:00:00Z","revision":1}]}`, vestigium.ErrMissingReference},
		{"duplicate_claim", `{"schema":"vestigium/v1","claims":[{"id":"a","evidence_sha256":"` + sha + `","author":"u","dependencies":[],"confidence":0.9,"expiry":"2026-12-14T00:00:00Z","revision":1},{"id":"a","evidence_sha256":"` + sha + `","author":"u","dependencies":[],"confidence":0.9,"expiry":"2026-12-14T00:00:00Z","revision":1}]}`, vestigium.ErrCorruptGraph},
		{"zero_revision", `{"schema":"vestigium/v1","claims":[{"id":"a","evidence_sha256":"` + sha + `","author":"u","dependencies":[],"confidence":0.9,"expiry":"2026-12-14T00:00:00Z","revision":0}]}`, vestigium.ErrInvalidInput},
	}

	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			_, err := vestigium.UnmarshalJSONGraph([]byte(tc.raw))
			if !errors.Is(err, tc.want) {
				t.Fatalf("UnmarshalJSONGraph(%s) err = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestOpenOrCreateAndDigestFile(t *testing.T) {
	dir := t.TempDir()
	graphPath := filepath.Join(dir, "new.json")

	g, err := vestigium.OpenOrCreate(graphPath)
	if err != nil {
		t.Fatalf("OpenOrCreate missing file: %v", err)
	}
	if g.Len() != 0 {
		t.Fatalf("expected empty graph, got len %d", g.Len())
	}

	evPath := filepath.Join(dir, "evidence.txt")
	if err := os.WriteFile(evPath, []byte("verified artifact payload"), 0o644); err != nil {
		t.Fatalf("write evidence: %v", err)
	}
	gotDigest, err := vestigium.DigestFile(evPath)
	if err != nil {
		t.Fatalf("DigestFile: %v", err)
	}
	wantDigest := vestigium.DigestString("verified artifact payload")
	if gotDigest != wantDigest {
		t.Fatalf("DigestFile = %q, want %q", gotDigest, wantDigest)
	}
}
