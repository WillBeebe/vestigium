package vestigium_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/vestigium"
)

func addDiffTestClaim(t *testing.T, g *vestigium.Graph, in vestigium.ClaimInput, now time.Time) vestigium.Claim {
	t.Helper()
	c, err := g.Add(in, now)
	if err != nil {
		t.Fatalf("Add(%s): %v", in.ID, err)
	}
	return c
}

func assertGraphUnchanged(t *testing.T, label string, g *vestigium.Graph, wantJSON []byte) {
	t.Helper()
	gotJSON, err := vestigium.MarshalJSONGraph(g)
	if err != nil {
		t.Fatalf("MarshalJSONGraph(%s): %v", label, err)
	}
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("graph %s was mutated by read-only query", label)
	}
}

func findChangeByID(t *testing.T, res vestigium.EvidenceDiffResult, id string) vestigium.EvidenceChange {
	t.Helper()
	for _, ch := range res.Changes {
		if ch.ClaimID == id {
			return ch
		}
	}
	t.Fatalf("claim %q not found in diff changes: %+v", id, res.Changes)
	return vestigium.EvidenceChange{}
}

func TestDiffEvidenceDiamondAndDisconnectedBranch(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	t1 := mustTime(t, "2026-12-20T10:30:00Z")
	exp := mustTime(t, "2026-12-21T10:00:00Z")

	g := vestigium.New()
	rootV1 := vestigium.DigestString("diamond-root-v1")
	rootV2 := vestigium.DigestString("diamond-root-v2")
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "root", EvidenceSHA256: rootV1, Author: "src", Confidence: 0.95, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "mid-a", EvidenceSHA256: vestigium.DigestString("mid-a-v1"), Author: "a",
		Dependencies: []string{"root"}, Confidence: 0.9, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "mid-b", EvidenceSHA256: vestigium.DigestString("mid-b-v1"), Author: "b",
		Dependencies: []string{"root"}, Confidence: 0.9, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "leaf", EvidenceSHA256: vestigium.DigestString("leaf-v1"), Author: "c",
		Dependencies: []string{"mid-b", "mid-a"}, Confidence: 0.85, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "unrelated-root", EvidenceSHA256: vestigium.DigestString("u-root"), Author: "u", Confidence: 0.99, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "unrelated-leaf", EvidenceSHA256: vestigium.DigestString("u-leaf"), Author: "u",
		Dependencies: []string{"unrelated-root"}, Confidence: 0.99, Expiry: exp,
	}, t0)

	before := g.Clone()
	beforeBytes, err := vestigium.MarshalJSONGraph(before)
	if err != nil {
		t.Fatalf("marshal before: %v", err)
	}

	if _, err := g.Revise(vestigium.ClaimRevision{ID: "root", EvidenceSHA256: &rootV2}, t1); err != nil {
		t.Fatalf("revise root: %v", err)
	}
	afterBytes, err := vestigium.MarshalJSONGraph(g)
	if err != nil {
		t.Fatalf("marshal after: %v", err)
	}

	res, err := g.EvidenceDiff(before, t1, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("EvidenceDiff: %v", err)
	}

	assertGraphUnchanged(t, "before", before, beforeBytes)
	assertGraphUnchanged(t, "after", g, afterBytes)

	if res.TotalChanges != 4 || res.UpdatedCurrentCount != 1 || res.StaleRootCount != 0 || res.StaleDescendantCount != 3 {
		t.Fatalf("unexpected diff counts: %+v", res)
	}

	gotOrder := make([]string, 0, len(res.Changes))
	var staleOrder []string
	for _, ch := range res.Changes {
		gotOrder = append(gotOrder, ch.ClaimID)
		if ch.RequiresRevalidation {
			staleOrder = append(staleOrder, ch.ClaimID)
		}
	}
	wantOrder := []string{"root", "mid-a", "mid-b", "leaf"}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("order = %v, want %v", gotOrder, wantOrder)
	}

	// Verify parity with RevalidationQueue and StaleAt ordering.
	queue, err := g.RevalidationQueue(t1)
	if err != nil {
		t.Fatalf("RevalidationQueue: %v", err)
	}
	staleAt, err := g.StaleAt(t1)
	if err != nil {
		t.Fatalf("StaleAt: %v", err)
	}
	if len(queue) != len(staleOrder) || len(staleAt) != len(staleOrder) {
		t.Fatalf("stale len mismatch: diff=%d queue=%d staleAt=%d", len(staleOrder), len(queue), len(staleAt))
	}
	for i := range queue {
		if staleOrder[i] != queue[i].ClaimID || staleOrder[i] != staleAt[i].Claim.ID {
			t.Fatalf("stale ordering mismatch at %d: diff=%s queue=%s staleAt=%s", i, staleOrder[i], queue[i].ClaimID, staleAt[i].Claim.ID)
		}
	}

	rootCh := findChangeByID(t, res, "root")
	if rootCh.Kind != vestigium.ChangeUpdatedCurrent || !rootCh.Current || rootCh.Stale || rootCh.RequiresRevalidation {
		t.Fatalf("root should be updated_current without revalidation: %+v", rootCh)
	}
	if rootCh.PriorRevision != 1 || rootCh.CurrentRevision != 2 || rootCh.PriorEvidenceSHA256 != rootV1 || rootCh.CurrentEvidenceSHA256 != rootV2 {
		t.Fatalf("root revisions/digests mismatch: %+v", rootCh)
	}

	midA := findChangeByID(t, res, "mid-a")
	if midA.Kind != vestigium.ChangeStaleDescendant || !midA.Stale || !midA.RequiresRevalidation {
		t.Fatalf("mid-a should be stale descendant: %+v", midA)
	}
	if midA.PinnedPriorRevision != 1 || midA.PinnedCurrentRevision != 2 || midA.PinnedPriorEvidenceSHA256 != rootV1 || midA.PinnedCurrentEvidenceSHA256 != rootV2 {
		t.Fatalf("mid-a pinned cause mismatch: %+v", midA)
	}
	if midA.ImmediateCause != "root" || !slices.Equal(midA.DependencyPath, []string{"root", "mid-a"}) {
		t.Fatalf("mid-a path mismatch: %+v", midA)
	}

	leafCh := findChangeByID(t, res, "leaf")
	if leafCh.Kind != vestigium.ChangeStaleDescendant || leafCh.Depth != 2 || len(leafCh.StaleReasons) != 2 || len(leafCh.Causes) != 2 {
		t.Fatalf("leaf should preserve both diamond causes once: %+v", leafCh)
	}
	if !slices.Equal(leafCh.RootClaimIDs, []string{"root"}) || !slices.Equal(leafCh.ImmediateCauses, []string{"mid-a", "mid-b"}) {
		t.Fatalf("leaf roots/immediate causes mismatch: %+v", leafCh)
	}
	wantPaths := [][]string{
		{"root", "mid-a", "leaf"},
		{"root", "mid-b", "leaf"},
	}
	if !reflect.DeepEqual(leafCh.DependencyPaths, wantPaths) {
		t.Fatalf("leaf dependency paths = %v, want %v", leafCh.DependencyPaths, wantPaths)
	}

	// Verify Provenance report agrees with diff ancestor set and staleness.
	prov, err := g.Provenance("leaf", t1)
	if err != nil {
		t.Fatalf("Provenance(leaf): %v", err)
	}
	if !prov.Stale || prov.Depth != leafCh.Depth || len(prov.Ancestors) != 3 {
		t.Fatalf("Provenance(leaf) mismatch: %+v", prov)
	}
}

func TestDiffEvidenceRevokedIdentity(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	t1 := mustTime(t, "2026-12-20T10:15:00Z")
	exp := mustTime(t, "2026-12-21T10:00:00Z")

	g := vestigium.New()
	shaA := vestigium.DigestString("a-ev")
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "root-a", EvidenceSHA256: shaA, Author: "builder-a", SignerID: "key-a", Confidence: 0.95, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "mid-a", EvidenceSHA256: vestigium.DigestString("mid-a"), Author: "builder-b", SignerID: "key-b",
		Dependencies: []string{"root-a"}, Confidence: 0.9, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "leaf-a", EvidenceSHA256: vestigium.DigestString("leaf-a"), Author: "builder-c", SignerID: "key-c",
		Dependencies: []string{"mid-a"}, Confidence: 0.85, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "root-b", EvidenceSHA256: vestigium.DigestString("b-ev"), Author: "builder-b", SignerID: "key-b",
		Confidence: 0.95, Expiry: exp,
	}, t0)

	before := g.Clone()
	if _, err := g.RevokeIdentity("key-a", "compromised signing key", "rev-2026-01", t1); err != nil {
		t.Fatalf("RevokeIdentity: %v", err)
	}

	res, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("DiffEvidence: %v", err)
	}
	if res.TotalChanges != 3 || res.StaleRootCount != 1 || res.StaleDescendantCount != 2 {
		t.Fatalf("unexpected revoke diff counts: %+v", res)
	}

	ra := findChangeByID(t, res, "root-a")
	if ra.Kind != vestigium.ChangeRevokedRoot || !ra.Revoked || !ra.Stale || ra.Current {
		t.Fatalf("root-a should be revoked_root: %+v", ra)
	}
	if ra.PriorRevision != 1 || ra.CurrentRevision != 1 || ra.CurrentEvidenceSHA256 != shaA {
		t.Fatalf("revocation must preserve revision/digest while recording revocation: %+v", ra)
	}
	if len(ra.StaleReasons) != 1 || ra.StaleReasons[0].Kind != vestigium.ReasonRevoked {
		t.Fatalf("root-a reasons = %+v, want revoked", ra.StaleReasons)
	}

	la := findChangeByID(t, res, "leaf-a")
	if la.Kind != vestigium.ChangeStaleDescendant || la.RootClaimID != "root-a" || la.ImmediateCause != "mid-a" {
		t.Fatalf("leaf-a unexpected cause: %+v", la)
	}
	if len(la.StaleReasons) != 1 || la.StaleReasons[0].Kind != vestigium.ReasonUpstreamRevoked {
		t.Fatalf("leaf-a reasons = %+v, want upstream_revoked", la.StaleReasons)
	}
	if !slices.Equal(la.DependencyPath, []string{"root-a", "mid-a", "leaf-a"}) {
		t.Fatalf("leaf-a path = %v", la.DependencyPath)
	}
}

func TestDiffEvidenceStaleAncestorAndMultipleReasons(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	t1 := mustTime(t, "2026-12-20T10:10:00Z")
	t2 := mustTime(t, "2026-12-20T10:20:00Z")
	exp := mustTime(t, "2026-12-21T10:00:00Z")

	g := vestigium.New()
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "root-a", EvidenceSHA256: vestigium.DigestString("ra1"), Author: "a", Confidence: 0.9, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "root-b", EvidenceSHA256: vestigium.DigestString("rb1"), Author: "b", Confidence: 0.9, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "mid", EvidenceSHA256: vestigium.DigestString("m1"), Author: "m",
		Dependencies: []string{"root-a"}, Confidence: 0.9, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "leaf", EvidenceSHA256: vestigium.DigestString("l1"), Author: "l",
		Dependencies: []string{"mid", "root-b"}, Confidence: 0.9, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "side", EvidenceSHA256: vestigium.DigestString("s1"), Author: "s", Confidence: 0.9, Expiry: exp,
	}, t0)

	base := g.Clone()

	ra2 := vestigium.DigestString("ra2")
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "root-a", EvidenceSHA256: &ra2}, t1); err != nil {
		t.Fatalf("revise root-a: %v", err)
	}
	afterStep1 := g.Clone()

	// Step 2: revoke root-b (adding a second independent stale reason to leaf)
	// while also revising unrelated side claim.
	if _, err := g.RevokeClaim("root-b", "invalidated input", "ref-b", t2); err != nil {
		t.Fatalf("revoke root-b: %v", err)
	}
	side2 := vestigium.DigestString("s2")
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "side", EvidenceSHA256: &side2}, t2); err != nil {
		t.Fatalf("revise side: %v", err)
	}

	// Incremental diff from afterStep1 -> g should exclude unchanged root-a and mid,
	// while including leaf because leaf gained a new independent reason (root-b).
	inc, err := vestigium.DiffEvidence(afterStep1, g, t2, vestigium.EvidenceDiffOptions{
		BeforeEvaluatedAt: t1,
	})
	if err != nil {
		t.Fatalf("incremental diff: %v", err)
	}
	incIDs := make([]string, 0, len(inc.Changes))
	for _, ch := range inc.Changes {
		incIDs = append(incIDs, ch.ClaimID)
	}
	if !slices.Equal(incIDs, []string{"root-b", "side", "leaf"}) {
		t.Fatalf("incremental order = %v, want [root-b side leaf]", incIDs)
	}
	leafInc := findChangeByID(t, inc, "leaf")
	if len(leafInc.StaleReasons) != 2 || len(leafInc.Causes) != 2 {
		t.Fatalf("leaf should retain both independent stale reasons once: %+v", leafInc)
	}
	if !slices.Equal(leafInc.RootClaimIDs, []string{"root-a", "root-b"}) {
		t.Fatalf("leaf root_claim_ids = %v, want [root-a root-b]", leafInc.RootClaimIDs)
	}
	if !slices.Equal(leafInc.ImmediateCauses, []string{"mid", "root-b"}) {
		t.Fatalf("leaf immediate_causes = %v, want [mid root-b]", leafInc.ImmediateCauses)
	}

	// Also verify cumulative diff from base -> g includes all affected claims once.
	cum, err := vestigium.DiffEvidence(base, g, t2, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("cumulative diff: %v", err)
	}
	if cum.TotalChanges != 5 {
		t.Fatalf("cumulative total_changes = %d, want 5", cum.TotalChanges)
	}
}

func TestDiffEvidenceExpiredRootExactBoundary(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	tExp := mustTime(t, "2026-12-20T11:00:00Z")
	later := mustTime(t, "2026-12-20T20:00:00Z")

	g := vestigium.New()
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "exp-root", EvidenceSHA256: vestigium.DigestString("er"), Author: "a", Confidence: 0.9, Expiry: tExp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "mid", EvidenceSHA256: vestigium.DigestString("m"), Author: "b",
		Dependencies: []string{"exp-root"}, Confidence: 0.9, Expiry: later,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "leaf", EvidenceSHA256: vestigium.DigestString("l"), Author: "c",
		Dependencies: []string{"mid"}, Confidence: 0.9, Expiry: later,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "fresh-branch", EvidenceSHA256: vestigium.DigestString("f"), Author: "d", Confidence: 0.9, Expiry: later,
	}, t0)

	before := g.Clone()

	// 1ns before expiry boundary: time-only diff must be empty.
	beforeBoundary := tExp.Add(-time.Nanosecond)
	resBefore, err := vestigium.DiffEvidence(before, g, beforeBoundary, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("DiffEvidence before boundary: %v", err)
	}
	if resBefore.TotalChanges != 0 || len(resBefore.Changes) != 0 {
		t.Fatalf("expected 0 changes 1ns before expiry, got %+v", resBefore.Changes)
	}

	// Exact expiry boundary with identical snapshot (time-only expiry): reports exp-root, mid, leaf.
	resAt, err := vestigium.DiffEvidence(before, g, tExp, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("DiffEvidence at exact boundary: %v", err)
	}
	if resAt.TotalChanges != 3 || resAt.StaleRootCount != 1 || resAt.StaleDescendantCount != 2 {
		t.Fatalf("unexpected exact-boundary counts: %+v", resAt)
	}
	ids := []string{resAt.Changes[0].ClaimID, resAt.Changes[1].ClaimID, resAt.Changes[2].ClaimID}
	if !slices.Equal(ids, []string{"exp-root", "mid", "leaf"}) {
		t.Fatalf("boundary order = %v, want [exp-root mid leaf]", ids)
	}
	if resAt.Changes[0].Kind != vestigium.ChangeExpiredRoot || !resAt.Changes[0].Expired || !resAt.Changes[0].Stale {
		t.Fatalf("exp-root change = %+v, want expired_root", resAt.Changes[0])
	}
	if resAt.Changes[2].StaleReasons[0].Kind != vestigium.ReasonUpstreamExpired ||
		!slices.Equal(resAt.Changes[2].DependencyPath, []string{"exp-root", "mid", "leaf"}) {
		t.Fatalf("leaf expiry path/reasons = %+v", resAt.Changes[2])
	}

	// Explicit BeforeEvaluatedAt at tExp -> no new changes at tExp + 1m.
	resSame, err := vestigium.DiffEvidence(before, g, tExp.Add(time.Minute), vestigium.EvidenceDiffOptions{
		BeforeEvaluatedAt: tExp,
	})
	if err != nil {
		t.Fatalf("DiffEvidence after already expired: %v", err)
	}
	if resSame.TotalChanges != 0 {
		t.Fatalf("expected 0 new changes when already expired at BeforeEvaluatedAt, got %+v", resSame)
	}
}

func TestDiffEvidenceCorrectedContentAndRevalidationLifecycle(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	t1 := mustTime(t, "2026-12-20T10:10:00Z")
	t2 := mustTime(t, "2026-12-20T10:20:00Z")
	t3 := mustTime(t, "2026-12-20T10:30:00Z")
	exp := mustTime(t, "2026-12-21T10:00:00Z")

	g := vestigium.New()
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "root", EvidenceSHA256: vestigium.DigestString("r1"), Author: "a", Confidence: 0.9, Expiry: exp}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "mid", EvidenceSHA256: vestigium.DigestString("m1"), Author: "b", Dependencies: []string{"root"}, Confidence: 0.9, Expiry: exp}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "leaf", EvidenceSHA256: vestigium.DigestString("l1"), Author: "c", Dependencies: []string{"mid"}, Confidence: 0.9, Expiry: exp}, t0)

	s0 := g.Clone()

	// Step 1: root content corrected (r1 -> r2_corrected).
	r2 := vestigium.DigestString("r2_corrected")
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "root", EvidenceSHA256: &r2}, t1); err != nil {
		t.Fatalf("revise root: %v", err)
	}
	s1 := g.Clone()

	// Step 2: mid corrected to match root@rev2.
	m2 := vestigium.DigestString("m2_corrected")
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "mid", EvidenceSHA256: &m2}, t2); err != nil {
		t.Fatalf("revise mid: %v", err)
	}
	s2 := g.Clone()

	d12, err := vestigium.DiffEvidence(s1, s2, t2, vestigium.EvidenceDiffOptions{BeforeEvaluatedAt: t1})
	if err != nil {
		t.Fatalf("diff s1->s2: %v", err)
	}
	if d12.TotalChanges != 2 || d12.UpdatedCurrentCount != 1 || d12.StaleDescendantCount != 1 {
		t.Fatalf("unexpected s1->s2 counts: %+v", d12)
	}
	midCh := findChangeByID(t, d12, "mid")
	if midCh.Kind != vestigium.ChangeUpdatedCurrent || midCh.Stale || midCh.PriorRevision != 1 || midCh.CurrentRevision != 2 {
		t.Fatalf("mid should be updated_current after correction: %+v", midCh)
	}
	leafCh := findChangeByID(t, d12, "leaf")
	if leafCh.Kind != vestigium.ChangeStaleDescendant || leafCh.RootClaimID != "mid" || leafCh.PinnedPriorRevision != 1 || leafCh.PinnedCurrentRevision != 2 {
		t.Fatalf("leaf should now depend on corrected mid@rev2: %+v", leafCh)
	}

	// Step 3: leaf re-attested against mid@rev2 -> zero stale claims remain.
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "leaf"}, t3); err != nil {
		t.Fatalf("revise leaf: %v", err)
	}
	d23, err := vestigium.DiffEvidence(s2, g, t3, vestigium.EvidenceDiffOptions{BeforeEvaluatedAt: t2})
	if err != nil {
		t.Fatalf("diff s2->s3: %v", err)
	}
	if d23.TotalChanges != 1 || d23.UpdatedCurrentCount != 1 || d23.StaleRootCount != 0 || d23.StaleDescendantCount != 0 {
		t.Fatalf("unexpected s2->s3 counts: %+v", d23)
	}
	if d23.Changes[0].ClaimID != "leaf" || d23.Changes[0].Kind != vestigium.ChangeUpdatedCurrent || d23.Changes[0].RequiresRevalidation {
		t.Fatalf("leaf should be updated_current at s3: %+v", d23.Changes[0])
	}

	// Original s0 -> s3 shows all three updated_current with 0 stale claims.
	d03, err := vestigium.DiffEvidence(s0, g, t3, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("diff s0->s3: %v", err)
	}
	if d03.UpdatedCurrentCount != 3 || d03.StaleDescendantCount != 0 || d03.StaleRootCount != 0 {
		t.Fatalf("expected all 3 claims current from s0->s3: %+v", d03)
	}
}

func TestDiffEvidenceGenuineMismatch(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	t1 := mustTime(t, "2026-12-20T10:15:00Z")
	exp := mustTime(t, "2026-12-21T10:00:00Z")

	// Case A: Speculum signed_mismatch verdict.
	g := vestigium.New()
	sha1 := vestigium.DigestString("artifact-ok")
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "artifact", EvidenceSHA256: sha1, Author: "speculum", Verdict: "reproduced", Confidence: 0.99, Expiry: exp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "deploy", EvidenceSHA256: vestigium.DigestString("deploy-v1"), Author: "release",
		Dependencies: []string{"artifact"}, Confidence: 0.95, Expiry: exp,
	}, t0)
	before := g.Clone()

	mismatchVerdict := "signed_mismatch"
	shaBad := vestigium.DigestString("artifact-mismatch")
	if _, err := g.Revise(vestigium.ClaimRevision{
		ID: "artifact", EvidenceSHA256: &shaBad, Verdict: &mismatchVerdict,
	}, t1); err != nil {
		t.Fatalf("revise mismatch: %v", err)
	}
	resA, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("DiffEvidence mismatch: %v", err)
	}
	art := findChangeByID(t, resA, "artifact")
	if art.Kind != vestigium.ChangeMismatchRoot || !art.Stale || len(art.StaleReasons) != 1 || art.StaleReasons[0].Kind != vestigium.ReasonSpeculumMismatch {
		t.Fatalf("expected mismatch_root with speculum_mismatch, got %+v", art)
	}
	dep := findChangeByID(t, resA, "deploy")
	if dep.Kind != vestigium.ChangeStaleDescendant || dep.RootClaimID != "artifact" || len(dep.StaleReasons) != 2 ||
		dep.StaleReasons[0].Kind != vestigium.ReasonUpstreamRevised || dep.StaleReasons[1].Kind != vestigium.ReasonUpstreamStale {
		t.Fatalf("deploy mismatch descendant = %+v", dep)
	}
	if !reflect.DeepEqual(dep.DependencyPaths, [][]string{{"artifact", "deploy"}}) {
		t.Fatalf("deploy duplicate dependency paths should be deduplicated: %v", dep.DependencyPaths)
	}

	// Case B: External digest tamper without revision bump (pinned snapshot mismatch).
	g2 := vestigium.New()
	origA := vestigium.DigestString("orig-a")
	tamperedA := vestigium.DigestString("tampered-a")
	addDiffTestClaim(t, g2, vestigium.ClaimInput{ID: "a", EvidenceSHA256: origA, Author: "u", Confidence: 0.9, Expiry: exp}, t0)
	addDiffTestClaim(t, g2, vestigium.ClaimInput{ID: "b", EvidenceSHA256: vestigium.DigestString("b"), Author: "u", Dependencies: []string{"a"}, Confidence: 0.9, Expiry: exp}, t0)
	addDiffTestClaim(t, g2, vestigium.ClaimInput{ID: "c", EvidenceSHA256: vestigium.DigestString("c"), Author: "u", Dependencies: []string{"b"}, Confidence: 0.9, Expiry: exp}, t0)

	raw, err := vestigium.MarshalJSONGraph(g2)
	if err != nil {
		t.Fatalf("marshal g2: %v", err)
	}
	tamperedJSON := strings.Replace(string(raw), origA, tamperedA, 1)
	tamperedGraph, err := vestigium.UnmarshalJSONGraph([]byte(tamperedJSON))
	if err != nil {
		t.Fatalf("unmarshal tampered: %v", err)
	}
	resB, err := vestigium.DiffEvidence(g2, tamperedGraph, t0, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("DiffEvidence tampered: %v", err)
	}
	bCh := findChangeByID(t, resB, "b")
	if bCh.PinnedPriorRevision != 1 || bCh.PinnedCurrentRevision != 1 || bCh.PinnedPriorEvidenceSHA256 != origA || bCh.PinnedCurrentEvidenceSHA256 != tamperedA {
		t.Fatalf("b should report exact digest mismatch across identical revision: %+v", bCh)
	}
	cCh := findChangeByID(t, resB, "c")
	if cCh.PinnedPriorEvidenceSHA256 != origA || cCh.PinnedCurrentEvidenceSHA256 != tamperedA {
		t.Fatalf("c should report transitive root digest mismatch: %+v", cCh)
	}
}

func TestDiffEvidenceLateSupersededRecheck(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	t1 := mustTime(t, "2026-12-20T10:10:00Z")
	t2 := mustTime(t, "2026-12-20T10:20:00Z")
	t3 := mustTime(t, "2026-12-20T10:30:00Z")
	exp := mustTime(t, "2026-12-21T10:00:00Z")

	g := vestigium.New()
	sha1 := vestigium.DigestString("r1")
	sha2 := vestigium.DigestString("r2")
	sha3 := vestigium.DigestString("r3")
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "root", EvidenceSHA256: sha1, Author: "a", Confidence: 0.9, Expiry: exp}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "mid", EvidenceSHA256: vestigium.DigestString("m1"), Author: "b", Dependencies: []string{"root"}, Confidence: 0.9, Expiry: exp}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "leaf", EvidenceSHA256: vestigium.DigestString("l1"), Author: "c", Dependencies: []string{"mid"}, Confidence: 0.9, Expiry: exp}, t0)

	// Recheck dispatched when root moves to rev 2.
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "root", EvidenceSHA256: &sha2}, t1); err != nil {
		t.Fatalf("revise root->2: %v", err)
	}
	dispatchSnap := g.Clone()

	// While late recheck is running against rev 2, root advances again to rev 3.
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "root", EvidenceSHA256: &sha3}, t2); err != nil {
		t.Fatalf("revise root->3: %v", err)
	}

	diff, err := vestigium.DiffEvidence(dispatchSnap, g, t3, vestigium.EvidenceDiffOptions{BeforeEvaluatedAt: t1})
	if err != nil {
		t.Fatalf("DiffEvidence superseded: %v", err)
	}
	if diff.TotalChanges != 3 {
		t.Fatalf("expected all 3 claims reported when root superseded mid-recheck, got %+v", diff)
	}
	rootCh := findChangeByID(t, diff, "root")
	if rootCh.PriorRevision != 2 || rootCh.CurrentRevision != 3 || rootCh.CurrentEvidenceSHA256 != sha3 {
		t.Fatalf("root should move 2->3: %+v", rootCh)
	}
	midCh := findChangeByID(t, diff, "mid")
	if midCh.PinnedPriorRevision != 1 || midCh.PinnedCurrentRevision != 3 || midCh.PinnedCurrentEvidenceSHA256 != sha3 {
		t.Fatalf("mid pinned against rev 1 should see current rev 3: %+v", midCh)
	}
	leafCh := findChangeByID(t, diff, "leaf")
	if leafCh.PinnedPriorRevision != 2 || leafCh.PinnedCurrentRevision != 3 || leafCh.PinnedPriorEvidenceSHA256 != sha2 || leafCh.PinnedCurrentEvidenceSHA256 != sha3 {
		t.Fatalf("leaf must detect superseded dispatch rev 2 -> 3 even though mid remained stale: %+v", leafCh)
	}
}

func TestDiffEvidencePaginationHeadAndTimeBinding(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	t1 := mustTime(t, "2026-12-20T10:10:00Z")
	exp := mustTime(t, "2026-12-21T10:00:00Z")

	g := vestigium.New()
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "root", EvidenceSHA256: vestigium.DigestString("r1"), Author: "a", Confidence: 0.9, Expiry: exp}, t0)
	for i := 1; i <= 5; i++ {
		addDiffTestClaim(t, g, vestigium.ClaimInput{
			ID: fmt.Sprintf("child-%02d", i), EvidenceSHA256: vestigium.DigestString(fmt.Sprintf("c%d", i)),
			Author: "b", Dependencies: []string{"root"}, Confidence: 0.9, Expiry: exp,
		}, t0)
	}
	before := g.Clone()
	r2 := vestigium.DigestString("r2")
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "root", EvidenceSHA256: &r2}, t1); err != nil {
		t.Fatalf("revise root: %v", err)
	}

	full, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("full diff: %v", err)
	}
	if full.TotalChanges != 6 {
		t.Fatalf("total_changes = %d, want 6", full.TotalChanges)
	}

	// Complete pagination with PageSize=2 must reconstruct full.Changes identically.
	var collected []vestigium.EvidenceChange
	cursor := ""
	pages := 0
	for {
		pageRes, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{
			PageSize: 2,
			Cursor:   cursor,
		})
		if err != nil {
			t.Fatalf("page %d: %v", pages, err)
		}
		pages++
		collected = append(collected, pageRes.Changes...)
		if !pageRes.Page.HasMore {
			if pageRes.Page.NextCursor != "" {
				t.Fatalf("final page should have empty next_cursor")
			}
			break
		}
		cursor = pageRes.Page.NextCursor
	}
	if pages != 3 || !reflect.DeepEqual(collected, full.Changes) {
		t.Fatalf("paginated changes mismatch: pages=%d len=%d", pages, len(collected))
	}

	// Start page 1, mutate after graph head (even adding an unrelated claim), reject page 2 cleanly.
	p1, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{PageSize: 2})
	if err != nil || !p1.Page.HasMore {
		t.Fatalf("page 1 err=%v hasMore=%v", err, p1.Page.HasMore)
	}

	// Reject evaluation instant change mid-pagination.
	if partial, err := vestigium.DiffEvidence(before, g, t1.Add(time.Second), vestigium.EvidenceDiffOptions{
		PageSize: 2, Cursor: p1.Page.NextCursor,
	}); !errors.Is(err, vestigium.ErrPaginationMismatch) || len(partial.Changes) != 0 {
		t.Fatalf("expected ErrPaginationMismatch with 0 partial changes on instant change, got err=%v len=%d", err, len(partial.Changes))
	}

	// Reject filter change mid-pagination.
	if partial, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{
		PageSize: 2, Cursor: p1.Page.NextCursor, RootClaimIDs: []string{"root"},
	}); !errors.Is(err, vestigium.ErrPaginationMismatch) || len(partial.Changes) != 0 {
		t.Fatalf("expected ErrPaginationMismatch on filter change, got err=%v len=%d", err, len(partial.Changes))
	}

	// Mutate after graph -> ErrGraphHeadChanged and zero partial results.
	afterMutated := g.Clone()
	addDiffTestClaim(t, afterMutated, vestigium.ClaimInput{
		ID: "late-unrelated", EvidenceSHA256: vestigium.DigestString("late"), Author: "u", Confidence: 0.9, Expiry: exp,
	}, t1)
	if partial, err := vestigium.DiffEvidence(before, afterMutated, t1, vestigium.EvidenceDiffOptions{
		PageSize: 2, Cursor: p1.Page.NextCursor,
	}); !errors.Is(err, vestigium.ErrGraphHeadChanged) || len(partial.Changes) != 0 {
		t.Fatalf("expected ErrGraphHeadChanged on after mutation, got err=%v len=%d", err, len(partial.Changes))
	}

	// Mutate before graph -> ErrGraphHeadChanged and zero partial results.
	beforeMutated := before.Clone()
	addDiffTestClaim(t, beforeMutated, vestigium.ClaimInput{
		ID: "late-before", EvidenceSHA256: vestigium.DigestString("lb"), Author: "u", Confidence: 0.9, Expiry: exp,
	}, t0)
	if partial, err := vestigium.DiffEvidence(beforeMutated, g, t1, vestigium.EvidenceDiffOptions{
		PageSize: 2, Cursor: p1.Page.NextCursor,
	}); !errors.Is(err, vestigium.ErrGraphHeadChanged) || len(partial.Changes) != 0 {
		t.Fatalf("expected ErrGraphHeadChanged on before mutation, got err=%v len=%d", err, len(partial.Changes))
	}

	// Explicit expected head mismatch and malformed cursor rejections.
	if _, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{
		ExpectedAfterHead: vestigium.DigestString("wrong-head"),
	}); !errors.Is(err, vestigium.ErrGraphHeadChanged) {
		t.Fatalf("expected ErrGraphHeadChanged for ExpectedAfterHead, got %v", err)
	}
	if _, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{
		Cursor: "bad-cursor",
	}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for malformed cursor, got %v", err)
	}
}

func TestDiffEvidenceExplicitWalkAndPayloadBounds(t *testing.T) {
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	t1 := mustTime(t, "2026-12-20T10:10:00Z")
	exp := mustTime(t, "2026-12-21T10:00:00Z")

	g := vestigium.New()
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "n0", EvidenceSHA256: vestigium.DigestString("n0"), Author: "a", Confidence: 0.9, Expiry: exp}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "n1", EvidenceSHA256: vestigium.DigestString("n1"), Author: "a", Dependencies: []string{"n0"}, Confidence: 0.9, Expiry: exp}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{ID: "n2", EvidenceSHA256: vestigium.DigestString("n2"), Author: "a", Dependencies: []string{"n1"}, Confidence: 0.9, Expiry: exp}, t0)
	before := g.Clone()

	n0v2 := vestigium.DigestString("n0-v2")
	if _, err := g.Revise(vestigium.ClaimRevision{ID: "n0", EvidenceSHA256: &n0v2}, t1); err != nil {
		t.Fatalf("revise n0: %v", err)
	}

	// Depth bound: n2 has depth 2, so MaxWalkDepth=1 must fail closed.
	if _, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{MaxWalkDepth: 1}); !errors.Is(err, vestigium.ErrBoundExceeded) {
		t.Fatalf("expected ErrBoundExceeded for MaxWalkDepth=1, got %v", err)
	}
	// Exact boundary MaxWalkDepth=2 must pass.
	if _, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{MaxWalkDepth: 2}); err != nil {
		t.Fatalf("expected MaxWalkDepth=2 to succeed, got %v", err)
	}

	// Walk steps bound.
	if _, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{MaxWalkSteps: 2}); !errors.Is(err, vestigium.ErrBoundExceeded) {
		t.Fatalf("expected ErrBoundExceeded for MaxWalkSteps=2, got %v", err)
	}

	// Payload bound: 3 items exceed 2500 bytes, while PageSize=1 fits within 2500 bytes.
	if _, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{MaxPayloadBytes: 2500}); !errors.Is(err, vestigium.ErrBoundExceeded) {
		t.Fatalf("expected ErrBoundExceeded for tight MaxPayloadBytes, got %v", err)
	}
	p1, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{
		PageSize:        1,
		MaxPayloadBytes: 2500,
	})
	if err != nil {
		t.Fatalf("paginated bounded diff failed: %v", err)
	}
	if p1.Bounds.PayloadBytes <= 0 || p1.Bounds.PayloadBytes > 2500 {
		t.Fatalf("unexpected reported PayloadBytes=%d", p1.Bounds.PayloadBytes)
	}

	// RootClaimIDs filter isolates only the matching root subgraph.
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "side-root", EvidenceSHA256: vestigium.DigestString("sr"), Author: "s", Confidence: 0.9, Expiry: exp,
	}, t1)
	filtered, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{
		RootClaimIDs: []string{"side-root"},
	})
	if err != nil {
		t.Fatalf("filtered diff failed: %v", err)
	}
	if filtered.TotalChanges != 1 || filtered.Changes[0].ClaimID != "side-root" {
		t.Fatalf("filtered diff = %+v, want only side-root", filtered)
	}

	// Input validation negative cases.
	if _, err := vestigium.DiffEvidence(nil, g, t1, vestigium.EvidenceDiffOptions{}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("nil before err=%v", err)
	}
	if _, err := vestigium.DiffEvidence(before, g, time.Time{}, vestigium.EvidenceDiffOptions{}); !errors.Is(err, vestigium.ErrInvalidTime) {
		t.Fatalf("zero time err=%v", err)
	}
	if _, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{BeforeEvaluatedAt: t1.Add(time.Second)}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("before > now err=%v", err)
	}
	if _, err := vestigium.DiffEvidence(before, g, t1, vestigium.EvidenceDiffOptions{PageSize: -1}); !errors.Is(err, vestigium.ErrInvalidInput) {
		t.Fatalf("negative page size err=%v", err)
	}
}

func buildL01SyntheticFixtureGraphs(t *testing.T) (before, after *vestigium.Graph, beforeAt, evalAt time.Time) {
	t.Helper()
	t0 := mustTime(t, "2026-12-20T10:00:00Z")
	tExp := mustTime(t, "2026-12-20T12:00:00Z")
	tLater := mustTime(t, "2026-12-21T10:00:00Z")

	g := vestigium.New()
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "alpha-source", Statement: "Synthetic alpha observation set v1",
		EvidenceSHA256: vestigium.DigestString("l01:alpha-source:v1"), Author: "memoria-observer",
		ComponentKind: "observation", Confidence: 0.98, Expiry: tLater,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "alpha-expiry-gate", Statement: "Synthetic alpha attestation window",
		EvidenceSHA256: vestigium.DigestString("l01:alpha-expiry-gate:v1"), Author: "memoria-policy",
		ComponentKind: "attestation", Confidence: 0.95, Expiry: tExp,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "alpha-policy", Statement: "Synthetic alpha policy projection",
		EvidenceSHA256: vestigium.DigestString("l01:alpha-policy:v1"), Author: "memoria-policy",
		Dependencies: []string{"alpha-source"}, ComponentKind: "policy", Confidence: 0.94, Expiry: tLater,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "alpha-stats", Statement: "Synthetic alpha count projection",
		EvidenceSHA256: vestigium.DigestString("l01:alpha-stats:v1"), Author: "memoria-stats",
		Dependencies: []string{"alpha-source"}, ComponentKind: "projection", Confidence: 0.93, Expiry: tLater,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "alpha-view", Statement: "Synthetic alpha combined room view",
		EvidenceSHA256: vestigium.DigestString("l01:alpha-view:v1"), Author: "memoria-view",
		Dependencies:  []string{"alpha-policy", "alpha-stats", "alpha-expiry-gate"},
		ComponentKind: "projection", Confidence: 0.91, Expiry: tLater,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "beta-source", Statement: "Disconnected synthetic beta observation",
		EvidenceSHA256: vestigium.DigestString("l01:beta-source:v1"), Author: "memoria-observer",
		ComponentKind: "observation", Confidence: 0.99, Expiry: tLater,
	}, t0)
	addDiffTestClaim(t, g, vestigium.ClaimInput{
		ID: "beta-projection", Statement: "Disconnected synthetic beta view",
		EvidenceSHA256: vestigium.DigestString("l01:beta-projection:v1"), Author: "memoria-view",
		Dependencies: []string{"beta-source"}, ComponentKind: "projection", Confidence: 0.99, Expiry: tLater,
	}, t0)

	before = g.Clone()
	revAt := mustTime(t, "2026-12-20T11:00:00Z")
	alphaV2 := vestigium.DigestString("l01:alpha-source:v2")
	revisedStmt := "Synthetic alpha observation set v2"
	if _, err := g.Revise(vestigium.ClaimRevision{
		ID: "alpha-source", Statement: &revisedStmt, EvidenceSHA256: &alphaV2,
	}, revAt); err != nil {
		t.Fatalf("revise alpha-source: %v", err)
	}
	return before, g, t0, tExp
}

func TestDiffEvidenceReopenParityAndSyntheticL01Fixture(t *testing.T) {
	before, after, beforeAt, evalAt := buildL01SyntheticFixtureGraphs(t)

	inMem, err := vestigium.DiffEvidence(before, after, evalAt, vestigium.EvidenceDiffOptions{
		BeforeEvaluatedAt: beforeAt,
	})
	if err != nil {
		t.Fatalf("DiffEvidence in-memory: %v", err)
	}

	dir := t.TempDir()
	beforePath := filepath.Join(dir, "before.json")
	afterPath := filepath.Join(dir, "after.json")
	if err := vestigium.Save(beforePath, before); err != nil {
		t.Fatalf("Save before: %v", err)
	}
	if err := vestigium.Save(afterPath, after); err != nil {
		t.Fatalf("Save after: %v", err)
	}
	reopenedBefore, err := vestigium.Load(beforePath)
	if err != nil {
		t.Fatalf("Load before: %v", err)
	}
	reopenedAfter, err := vestigium.Load(afterPath)
	if err != nil {
		t.Fatalf("Load after: %v", err)
	}

	reopenedRes, err := vestigium.DiffEvidence(reopenedBefore, reopenedAfter, evalAt, vestigium.EvidenceDiffOptions{
		BeforeEvaluatedAt: beforeAt,
	})
	if err != nil {
		t.Fatalf("DiffEvidence reopened: %v", err)
	}
	if !reflect.DeepEqual(inMem, reopenedRes) {
		t.Fatalf("reopened diff differs from in-memory diff:\ninMem=%+v\nreopened=%+v", inMem, reopenedRes)
	}

	// Verify reopened pagination and empty-graph diff.
	inMemP1, err := vestigium.DiffEvidence(before, after, evalAt, vestigium.EvidenceDiffOptions{
		BeforeEvaluatedAt: beforeAt,
		PageSize:          2,
	})
	if err != nil {
		t.Fatalf("inMemP1: %v", err)
	}
	reopenedP1, err := vestigium.DiffEvidence(reopenedBefore, reopenedAfter, evalAt, vestigium.EvidenceDiffOptions{
		BeforeEvaluatedAt: beforeAt,
		PageSize:          2,
	})
	if err != nil {
		t.Fatalf("reopenedP1: %v", err)
	}
	if !reflect.DeepEqual(inMemP1, reopenedP1) {
		t.Fatalf("reopened page 1 differs from in-memory page 1")
	}
	emptyDiff, err := vestigium.DiffEvidence(vestigium.New(), vestigium.New(), evalAt, vestigium.EvidenceDiffOptions{})
	if err != nil {
		t.Fatalf("empty graph diff: %v", err)
	}
	if emptyDiff.TotalChanges != 0 || len(emptyDiff.Changes) != 0 {
		t.Fatalf("expected empty diff on empty graphs, got %+v", emptyDiff)
	}

	encoded, err := json.MarshalIndent(reopenedRes, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}
	encoded = append(encoded, '\n')

	fixturePath := filepath.Join("testdata", "v01-l01-evidence-diff.json")
	if os.Getenv("VESTIGIUM_UPDATE_FIXTURES") == "1" {
		if err := os.MkdirAll(filepath.Dir(fixturePath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(fixturePath, encoded, 0o644); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
	}

	wantBytes, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture %s: %v", fixturePath, err)
	}
	if !bytes.Equal(encoded, wantBytes) {
		t.Fatalf("synthetic L01 fixture %s does not match deterministic output (sha256 got=%s want=%s)",
			fixturePath, vestigium.DigestBytes(encoded), vestigium.DigestBytes(wantBytes))
	}

	// Verify neutral boundary guarantees and shape on the parsed fixture.
	var decoded vestigium.EvidenceDiffResult
	if err := json.Unmarshal(wantBytes, &decoded); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if decoded.Schema != vestigium.EvidenceDiffSchema {
		t.Fatalf("fixture schema = %q, want %q", decoded.Schema, vestigium.EvidenceDiffSchema)
	}
	if decoded.TotalChanges != 5 || decoded.UpdatedCurrentCount != 1 || decoded.StaleRootCount != 1 || decoded.StaleDescendantCount != 3 {
		t.Fatalf("unexpected fixture summary counts: %+v", decoded)
	}
	for _, ch := range decoded.Changes {
		if strings.HasPrefix(ch.ClaimID, "beta-") {
			t.Fatalf("disconnected branch %q must not appear in L01 fixture", ch.ClaimID)
		}
	}
	viewCh := findChangeByID(t, decoded, "alpha-view")
	if len(viewCh.StaleReasons) != 3 || len(viewCh.Causes) != 3 {
		t.Fatalf("alpha-view should have 3 independent causes, got %+v", viewCh)
	}
}
